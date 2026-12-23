package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/lib/pq"
)

type releaseOperationAdapter struct{ pg *PGStore }

// ReleaseOperationInput is the typed input for both native and Agent Release
// requests. Targets are resolved from the authoritative task and batches.
type ReleaseOperationInput struct {
	ConfirmTaskName string     `json:"confirm_task_name,omitempty"`
	SkipCanary      bool       `json:"skip_canary,omitempty"`
	BatchID         string     `json:"batch_id,omitempty"`
	DeviceID        string     `json:"device_id,omitempty"`
	Revision        *time.Time `json:"revision,omitempty"`
	MaintenanceEnd  *time.Time `json:"maintenance_end,omitempty"`
}

type releasePlan struct {
	ID, Name, FileID, FileType, UpgradeKind       string
	Strategy, InstallArgs, InstallSuccessCodes    string
	PreUninstallCommand, PreUninstallWaitKey      string
	PreUninstallTimeout, BatchInterval, BatchSize int
	Generation                                    int64
	Batches                                       []releasePlanBatch
	Artifact                                      releasePlanArtifact
	Input                                         ReleaseOperationInput
}

type releasePlanBatch struct {
	ID, Strategy          string
	Number, BatchInterval int
	Seed                  bool
	Members               []string
}

type releasePlanArtifact struct {
	ID, Name, HTTPURL, ScopeMode, ScopeKey, ScopeValue, Platform, Purpose, Version string
	Size                                                                           int64
	Models                                                                         []string
}

type releasePlanRow struct {
	plan        releasePlan
	status      string
	file        *File
	artifactSHA [32]byte
}

type releasePlanMember struct {
	batchID, deviceID, fileID, status, batchStatus string
	seed, previouslyReserved                       bool
}

func decodeReleaseOperationInput(spec operationSpec) (ReleaseOperationInput, error) {
	var in ReleaseOperationInput
	if len(spec.Input) != 0 {
		decoder := json.NewDecoder(bytes.NewReader(spec.Input))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&in) != nil || decoder.Decode(new(any)) != io.EOF {
			return in, ErrOperationInvalid
		}
	}
	if !operationUUID(spec.ObjectID) {
		return in, ErrOperationInvalid
	}
	switch spec.Verb {
	case OperationReleaseStart, OperationReleaseResume:
		if in.BatchID != "" || in.DeviceID != "" || in.Revision != nil {
			return in, ErrOperationInvalid
		}
	case OperationReleaseAttend:
		if !operationUUID(in.BatchID) || !validOperationText(in.DeviceID, 100) || in.Revision == nil ||
			in.ConfirmTaskName != "" || in.SkipCanary || in.MaintenanceEnd != nil {
			return in, ErrOperationInvalid
		}
	default:
		return in, ErrOperationInvalid
	}
	return in, nil
}

func lockReleaseOperationTaskFence(ctx context.Context, tx *sql.Tx, taskID string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('operation:release:' || $1,0))`, taskID)
	return err
}

func lockReleaseOperationTaskForRequest(ctx context.Context, tx *sql.Tx, requestID string) error {
	var taskID string
	err := tx.QueryRowContext(ctx, `SELECT convert_from(snapshot,'UTF8')::jsonb #>> '{Operation,Spec,ObjectID}'
		FROM ops.operation_requests WHERE id=$1 AND kind='software_release'`, requestID).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !operationUUID(taskID) {
		return ErrOperationInvalid
	}
	return lockReleaseOperationTaskFence(ctx, tx, taskID)
}

func lockReleaseOperationTaskForCommand(ctx context.Context, tx *sql.Tx, commandID string) error {
	var requestID string
	err := tx.QueryRowContext(ctx, `SELECT request_id::text FROM ops.operation_domain_bindings
		WHERE command_id=$1 AND kind='software_release'`, commandID).Scan(&requestID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return lockReleaseOperationTaskForRequest(ctx, tx, requestID)
}

func (a releaseOperationAdapter) resolve(ctx context.Context, tx *sql.Tx, _ operationActor, spec operationSpec) (operationSpec, error) {
	in, err := decodeReleaseOperationInput(spec)
	if err != nil {
		return operationSpec{}, err
	}
	if err := lockReleaseOperationTaskFence(ctx, tx, spec.ObjectID); err != nil {
		return operationSpec{}, err
	}
	var ids []string
	if spec.Verb == OperationReleaseAttend {
		ids = []string{in.DeviceID}
	} else {
		ids, err = releasePlanTargetIDs(ctx, tx, spec.ObjectID)
		if err != nil {
			return operationSpec{}, err
		}
	}
	if slices.ContainsFunc(ids, device.IsTaskLabDevice) {
		return operationSpec{}, ErrOperationTarget
	}
	if len(spec.DeviceIDs) != 0 && !slices.Equal(SortedUniqueStrings(spec.DeviceIDs), ids) {
		return operationSpec{}, ErrOperationTarget
	}
	spec.DeviceIDs = ids
	if in.MaintenanceEnd != nil {
		bound := in.MaintenanceEnd.UTC().Truncate(time.Microsecond)
		in.MaintenanceEnd = &bound
	}
	if in.Revision != nil {
		revision := in.Revision.UTC()
		in.Revision = &revision
	}
	spec.Input, err = json.Marshal(in)
	return spec, err
}

func releasePlanTargetIDs(ctx context.Context, tx *sql.Tx, taskID string) ([]string, error) {
	ids, err := operationRows(ctx, tx, `SELECT device_id FROM (
		SELECT DISTINCT d.device_id FROM delivery.release_batches b
		JOIN delivery.release_batch_devices d USING (batch_id) WHERE b.task_id=$1
		) AS targets ORDER BY device_id COLLATE "C"`, func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, taskID)
	if err == nil && len(ids) == 0 {
		err = ErrOperationTarget
	}
	return ids, err
}

func readReleasePlan(ctx context.Context, tx *sql.Tx, taskID string, in ReleaseOperationInput) (releasePlanRow, []releasePlanMember, error) {
	var row releasePlanRow
	p := &row.plan
	p.ID, p.Input = taskID, in
	err := tx.QueryRowContext(ctx, `SELECT name,COALESCE(file_id::text,''),file_type,COALESCE(upgrade_kind,''),
		strategy,COALESCE(batch_interval_minutes,0),batch_size,status,install_args,install_success_codes,
		pre_uninstall_command,pre_uninstall_wait_registry_key_gone,pre_uninstall_timeout_seconds,dispatch_generation
		FROM delivery.release_tasks WHERE task_id=$1 FOR UPDATE`, taskID).
		Scan(&p.Name, &p.FileID, &p.FileType, &p.UpgradeKind, &p.Strategy, &p.BatchInterval, &p.BatchSize, &row.status,
			&p.InstallArgs, &p.InstallSuccessCodes, &p.PreUninstallCommand, &p.PreUninstallWaitKey, &p.PreUninstallTimeout, &p.Generation)
	if errors.Is(err, sql.ErrNoRows) || err == nil && p.FileID == "" {
		return row, nil, ErrOperationTarget
	}
	if err != nil {
		return row, nil, err
	}
	f, err := scanFile(tx.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM delivery.files WHERE file_id=$1 FOR SHARE`, p.FileID))
	if errors.Is(err, sql.ErrNoRows) {
		return row, nil, ErrOperationTarget
	}
	if err != nil {
		return row, nil, err
	}
	if ValidateReleaseFileBinding(f, p.UpgradeKind) != nil || f.FileType != p.FileType ||
		p.FileType == "windows_app" && strings.EqualFold(filepath.Ext(f.FileName), ".zip") &&
			(p.InstallArgs != "" || in.DeviceID != "") {
		return row, nil, ErrOperationTarget
	}
	sha, err := hex.DecodeString(f.SHA256)
	if err != nil || len(sha) != len(row.artifactSHA) {
		return row, nil, ErrOperationTarget
	}
	copy(row.artifactSHA[:], sha)
	row.file = f
	p.Artifact = releasePlanArtifact{ID: f.FileID, Name: f.FileName, HTTPURL: f.HTTPURL, ScopeMode: f.CatalogMode(),
		ScopeKey: f.ScopeKey, ScopeValue: f.ScopeValue, Platform: f.Platform, Purpose: f.Purpose, Version: f.ArtifactVersion,
		Size: f.FileSize, Models: SortedUniqueStrings(f.TargetModels)}
	batches, err := operationRows(ctx, tx, `SELECT batch_id::text,batch_number,is_seed_batch,strategy,
		COALESCE(batch_interval_minutes,0)
		FROM delivery.release_batches WHERE task_id=$1 ORDER BY is_seed_batch DESC,batch_number FOR SHARE`,
		func(rows *sql.Rows, b *releasePlanBatch) error {
			return rows.Scan(&b.ID, &b.Number, &b.Seed, &b.Strategy, &b.BatchInterval)
		}, taskID)
	if err != nil {
		return row, nil, err
	}
	members, err := operationRows(ctx, tx, `SELECT b.batch_id::text,d.device_id,d.file_id::text,d.status,b.status,b.is_seed_batch,
		EXISTS(SELECT FROM ops.commands c WHERE c.device_id=d.device_id AND c.command_type IN ('download_ready','release_download_v1')
		  AND (c.sent_at IS NOT NULL OR c.status IN ('sent','effect_unknown','executing','completed'))
		  AND (CASE WHEN pg_input_is_valid(c.payload_json,'jsonb') THEN c.payload_json::jsonb->>'batch_id' END)=b.batch_id::text)
		FROM delivery.release_batches b JOIN delivery.release_batch_devices d USING (batch_id)
		WHERE b.task_id=$1 ORDER BY b.is_seed_batch DESC,b.batch_number,d.device_id COLLATE "C"`,
		func(rows *sql.Rows, m *releasePlanMember) error {
			return rows.Scan(&m.batchID, &m.deviceID, &m.fileID, &m.status, &m.batchStatus, &m.seed, &m.previouslyReserved)
		}, taskID)
	if err != nil {
		return row, nil, err
	}
	batchIndexes := make(map[string]int, len(batches))
	for i, b := range batches {
		batchIndexes[b.ID] = i
	}
	for _, m := range members {
		i := batchIndexes[m.batchID]
		if m.fileID != p.FileID {
			return row, nil, ErrOperationTarget
		}
		batches[i].Members = append(batches[i].Members, m.deviceID)
	}
	for _, b := range batches {
		if len(b.Members) == 0 {
			return row, nil, ErrOperationTarget
		}
	}
	p.Batches = batches
	return row, members, nil
}

func authorizeReleasePlan(ctx context.Context, tx *sql.Tx, actor operationActor, row releasePlanRow, allIDs []string) ([32]byte, error) {
	return authorizeReleaseTaskScope(ctx, tx, actor, row, allIDs, []string{"file.read", "release.lifecycle"})
}

func authorizeReleaseTaskScope(ctx context.Context, tx *sql.Tx, actor operationActor, row releasePlanRow, allIDs, catalogActions []string) ([32]byte, error) {
	var artifactAuthority [32]byte
	devices, err := readRBACDeviceTargets(ctx, tx, allIDs)
	if err != nil {
		return [32]byte{}, err
	}
	if len(devices) != len(allIDs) {
		return [32]byte{}, ErrOperationTarget
	}
	org, err := readOperationOrganization(ctx, tx, devices)
	if err != nil {
		return [32]byte{}, err
	}
	if _, err := operationAuthority(ctx, tx, actor, []string{"device.read", "release.lifecycle"}, devices, org); err != nil {
		return [32]byte{}, err
	}
	for _, action := range catalogActions {
		scope, err := ReadRBACNodeProjectionTx(ctx, tx, actor.user, action)
		if err != nil {
			return [32]byte{}, err
		}
		if !FileCatalogScopeForRBAC(scope).Allows(*row.file) {
			return [32]byte{}, ErrOperationDenied
		}
		if action == "file.read" {
			artifactAuthority = scope.Digest
		}
	}
	if row.file.CatalogMode() == FileRestricted {
		valid, err := otaFilePartitionValid(ctx, tx, FileRestricted, row.file.ScopeKey, row.file.ScopeValue)
		if err != nil {
			return [32]byte{}, err
		}
		if !valid {
			return [32]byte{}, ErrOperationDenied
		}
		var count int
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM fleet.device_labels
			WHERE device_id=ANY($1::text[]) AND key=$2 AND value=$3`, pq.Array(allIDs), row.file.ScopeKey, row.file.ScopeValue).Scan(&count)
		if err != nil {
			return [32]byte{}, err
		}
		if count != len(allIDs) {
			return [32]byte{}, ErrOperationDenied
		}
	}
	return artifactAuthority, nil
}

func (a releaseOperationAdapter) evidence(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) (operationDomainEvidence, error) {
	return a.planEvidence(ctx, tx, actor, spec, nil)
}

func (a releaseOperationAdapter) currentEvidence(ctx context.Context, tx *sql.Tx, actor operationActor, r operationRecord) (operationDomainEvidence, error) {
	return a.planEvidence(ctx, tx, actor, r.snapshot.Spec, &r)
}

func (a releaseOperationAdapter) planEvidence(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec, frozen *operationRecord) (operationDomainEvidence, error) {
	var ev operationDomainEvidence
	in, err := decodeReleaseOperationInput(spec)
	if err != nil {
		return ev, err
	}
	row, members, err := readReleasePlan(ctx, tx, spec.ObjectID, in)
	if err != nil {
		return ev, err
	}
	if a.pg != nil && a.pg.strictDownloads && !strictPlan(row) {
		return ev, ErrOperationTarget
	}
	allIDs, err := releasePlanTargetIDs(ctx, tx, spec.ObjectID)
	if err != nil {
		return ev, err
	}
	ev.ArtifactAuthoritySHA256, err = authorizeReleasePlan(ctx, tx, actor, row, allIDs)
	if err != nil {
		return ev, err
	}
	var seeds []string
	for _, batch := range row.plan.Batches {
		if batch.Seed {
			seeds = append(seeds, batch.Members...)
		}
	}
	if len(seeds) > 0 {
		var count int
		err := tx.QueryRowContext(ctx, `SELECT count(*) FROM fleet.device_labels
			WHERE device_id=ANY($1::text[]) AND key=$2 AND value=$3`, pq.Array(seeds), SuperSeedRoleKey, SuperSeedRoleValue).Scan(&count)
		if err != nil {
			return ev, err
		}
		if count != len(seeds) {
			return ev, ErrOperationTarget
		}
	}
	if spec.Verb == OperationReleaseAttend {
		if row.status != "running" || !slices.Equal(spec.DeviceIDs, []string{in.DeviceID}) {
			return ev, ErrOperationTarget
		}
		if err := validateReleaseAttendancePlan(ctx, tx, in, members); err != nil {
			return ev, err
		}
		ev.Slots = []operationEffectSlot{{in.DeviceID, releaseAttendanceSlot(in.BatchID)}}
	} else {
		phase := "draft"
		if spec.Verb == OperationReleaseResume {
			phase = "paused"
		}
		if frozen != nil && (frozen.State == operationQueued || frozen.State == operationInProgress) {
			phase = "running"
		}
		if row.status != phase || !slices.Equal(spec.DeviceIDs, allIDs) ||
			row.plan.InstallArgs != "" && row.plan.Name != in.ConfirmTaskName ||
			row.plan.InstallArgs == "" && (in.ConfirmTaskName != "" || in.SkipCanary) {
			return ev, ErrOperationTarget
		}
		if frozen != nil && phase == "running" {
			ev.Slots = frozen.snapshot.Evidence.Slots
		} else {
			for _, m := range members {
				if (m.status == "pending" || m.status == "retrying") && !m.previouslyReserved {
					ev.Slots = append(ev.Slots, operationEffectSlot{m.deviceID, releaseBatchSlot(m.batchID)})
				}
			}
		}
	}
	if in.MaintenanceEnd != nil {
		ev.MaintenanceEnd = *in.MaintenanceEnd
	}
	ev.ObjectSHA256, err = operationDigest(row.plan)
	ev.ArtifactSHA256 = row.artifactSHA
	if row.file.ExpiresAt != nil {
		ev.ArtifactExpiresAt = *row.file.ExpiresAt
	}
	return ev, err
}

func releaseBatchSlot(id string) string      { return "release.batch:" + id }
func releaseAttendanceSlot(id string) string { return "release.attend:" + id }

func releaseOperationCommandSlot(cmd device.Command) (string, error) {
	payload, err := releasePayloadForCommand(cmd)
	if err != nil {
		return "", err
	}
	if (cmd.CommandType != "download_ready" && cmd.CommandType != StrictDownload) || !operationUUID(payload.BatchID) {
		return "", ErrOperationInvalid
	}
	return releaseBatchSlot(payload.BatchID), nil
}
