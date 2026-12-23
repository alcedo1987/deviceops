package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
)

func (a releaseOperationAdapter) submitted(ctx context.Context, tx *sql.Tx, r operationRecord) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,release_task_id)
		VALUES($1,'software_release',$2)`, r.ID, r.snapshot.Spec.ObjectID)
	return err
}

func (a releaseOperationAdapter) enqueue(ctx context.Context, tx *sql.Tx, env operationEnvelope) error {
	spec := env.Spec
	in, err := decodeReleaseOperationInput(spec)
	if err != nil {
		return err
	}
	row, members, err := readReleasePlan(ctx, tx, spec.ObjectID, in)
	if err != nil {
		return err
	}
	digest, err := operationDigest(row.plan)
	if err != nil {
		return err
	}
	if digest != env.Evidence.ObjectSHA256 || row.artifactSHA != env.Evidence.ArtifactSHA256 {
		return ErrOperationConflict
	}
	if spec.Verb == OperationReleaseAttend {
		return queueReleaseOperationAttendance(ctx, tx, env.Record, in, row, members)
	}
	phase := "draft"
	if spec.Verb == OperationReleaseResume {
		phase = "paused"
	}
	if err := updateOperationRow(ctx, tx, `UPDATE delivery.release_tasks SET status='running',
		started_at=COALESCE(started_at,clock_timestamp()),updated_at=clock_timestamp()
		WHERE task_id=$1 AND status=$2 AND dispatch_generation=$3`, spec.ObjectID, phase, row.plan.Generation); err != nil {
		return err
	}
	for _, b := range row.plan.Batches {
		if !b.Seed {
			continue
		}
		if _, err := a.queuePlanBatch(ctx, tx, env.Record, row, b, members); err != nil {
			return err
		}
	}
	return nil
}

type ReleasePlanPush struct {
	BatchID         string
	ConfirmTaskName string
	SkipCanary      bool
}

type ReleasePlanPushResult struct {
	Queued   int  `json:"queued"`
	Replayed bool `json:"replayed"`
}

func (s *PGStore) PushReleaseOperationBatch(ctx context.Context, credential RBACManagementActor, taskID string, in ReleasePlanPush) (ReleasePlanPushResult, error) {
	var out ReleasePlanPushResult
	if !operationUUID(taskID) || !operationUUID(in.BatchID) {
		return out, ErrOperationInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	actor, err := authenticateOperationActor(ctx, tx, credential)
	if err != nil {
		return out, err
	}
	if err := lockReleaseOperationTaskFence(ctx, tx, taskID); err != nil {
		return out, err
	}
	var requestID string
	err = tx.QueryRowContext(ctx, `SELECT r.id::text FROM ops.operation_domain_bindings b
		JOIN ops.operation_requests r ON r.id=b.request_id WHERE b.release_task_id=$1
		AND r.verb IN ('release.start','release.resume')
		AND r.state IN ('queued','in_progress','completed','partially_completed','failed','outcome_unknown') AND r.reason_code=''
		ORDER BY r.created_at DESC,r.id DESC LIMIT 1`, taskID).Scan(&requestID)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrOperationConflict
	}
	if err != nil {
		return out, err
	}
	r, err := lockOperationRecord(ctx, tx, requestID)
	if err != nil {
		return out, err
	}
	spec := r.snapshot.Spec
	frozen, err := decodeReleaseOperationInput(spec)
	if err != nil {
		return out, err
	}
	if frozen.ConfirmTaskName != in.ConfirmTaskName || frozen.SkipCanary != in.SkipCanary {
		return out, ErrOperationConflict
	}
	row, members, err := readReleasePlan(ctx, tx, taskID, frozen)
	if err != nil {
		return out, err
	}
	if _, err := authorizeReleasePlan(ctx, tx, actor, row, spec.DeviceIDs); err != nil {
		return out, err
	}

	index := slices.IndexFunc(row.plan.Batches, func(batch releasePlanBatch) bool { return batch.ID == in.BatchID })
	if index < 0 || row.plan.Batches[index].Seed {
		return out, ErrOperationTarget
	}
	var advanced bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.operation_domain_bindings
		WHERE request_id=$1 AND release_batch_id=$2)`, r.ID, in.BatchID).Scan(&advanced)
	if err != nil {
		return out, err
	}
	if advanced {
		digest, err := operationDigest(row.plan)
		if err != nil {
			return out, err
		}
		if digest != r.snapshot.Evidence.ObjectSHA256 || row.artifactSHA != r.snapshot.Evidence.ArtifactSHA256 {
			return out, ErrOperationConflict
		}
		out.Replayed = true
		return out, tx.Commit()
	}
	if r.State != operationQueued && r.State != operationInProgress {
		return out, ErrOperationConflict
	}
	version, reason, err := productionOperationReview(s).validateCurrent(ctx, tx, r)
	if err != nil {
		return out, err
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return out, err
	}
	state := operationInvalidated
	if expiry := operationExpiry(r, now); expiry != "" {
		reason, state = expiry, operationExpired
	}
	if reason != "" {
		if err := invalidateOperation(ctx, tx, &r, version, actor.user, state, reason); err != nil {
			return out, err
		}
		if err := (releaseOperationAdapter{s}).closed(ctx, tx, r); err != nil {
			return out, err
		}
		if err := advanceOperationEvents(ctx, tx); err != nil {
			return out, err
		}
		if err := tx.Commit(); err != nil {
			return out, err
		}
		return out, ErrOperationConflict
	}
	for _, earlier := range row.plan.Batches[:index] {
		if earlier.Seed {
			continue
		}
		effectSlot := releaseBatchSlot(earlier.ID)
		mustAdvance := slices.ContainsFunc(r.snapshot.Evidence.Slots, func(p operationEffectSlot) bool { return p.Slot == effectSlot })
		if !mustAdvance {
			continue
		}
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.operation_domain_bindings
			WHERE request_id=$1 AND release_batch_id=$2)`, r.ID, earlier.ID).Scan(&advanced)
		if err != nil {
			return out, err
		}
		if !advanced {
			return out, ErrOperationConflict
		}
	}
	if row.plan.InstallArgs != "" && !frozen.SkipCanary {
		earlier := make(map[string]bool)
		for _, b := range row.plan.Batches[:index] {
			if !b.Seed {
				earlier[b.ID] = true
			}
		}
		if len(earlier) > 0 && !slices.ContainsFunc(members, func(m releasePlanMember) bool {
			return earlier[m.batchID] && (m.status == "installed" || m.status == "succeeded")
		}) {
			return out, ErrOperationConflict
		}
	}
	out.Queued, err = (releaseOperationAdapter{s}).queuePlanBatch(ctx, tx, r, row, row.plan.Batches[index], members)
	if err != nil {
		return out, err
	}
	if err := writeOperationAudit(ctx, tx, r.ID, version, actor.user, "release.push", r.State, r.State, ""); err != nil {
		return out, err
	}
	if err := advanceOperationEvents(ctx, tx); err != nil {
		return out, err
	}
	return out, tx.Commit()
}

func (a releaseOperationAdapter) queuePlanBatch(ctx context.Context, tx *sql.Tx, r operationRecord, row releasePlanRow,
	batch releasePlanBatch, members []releasePlanMember) (int, error) {
	slot := releaseBatchSlot(batch.ID)
	count := 0
	for _, m := range members {
		if batch.ID != m.batchID || m.status != "pending" && m.status != "retrying" ||
			!slices.Contains(r.snapshot.Evidence.Slots, operationEffectSlot{m.deviceID, slot}) {
			continue
		}
		var pending bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.operation_permits
			WHERE request_id=$1 AND verb=$2 AND device_id=$3 AND effect_slot=$4 AND state='queued')`,
			r.ID, r.snapshot.Spec.Verb, m.deviceID, slot).Scan(&pending); err != nil {
			return 0, err
		}
		if !pending {
			continue
		}
		now, err := operationClock(ctx, tx)
		if err != nil {
			return 0, err
		}
		timeout := min(int64(r.DispatchExpiresAt.Sub(now)/time.Second), 3600)
		if timeout < 1 {
			return 0, ErrOperationConflict
		}
		cmd, err := releasePlanDownloadCommand(row, batch, m.deviceID, now, timeout)
		if err == nil && a.pg.strictDownloads {
			if !strictPlan(row) || batch.Seed {
				return 0, ErrOperationTarget
			}
			cmd.CommandType = StrictDownload
			cmd.PayloadJSON = strictManifest(row)
		}
		if err != nil {
			return 0, err
		}
		auth := CommandActor{UserID: r.initiator.user, SessionID: r.initiator.session}
		if err := a.pg.queueCommandWithAuthorityTx(ctx, tx, cmd, "release.lifecycle", &auth, evaluateReleasePlanCommand); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,command_id)
			VALUES($1,'software_release',$2)`, r.ID, cmd.CommandID); err != nil {
			return 0, err
		}
		count++
	}
	if count == 0 && !batch.Seed {
		return 0, ErrOperationConflict
	}
	if count > 0 {
		if err := updateOperationRow(ctx, tx, `UPDATE delivery.release_batches SET
			status='pushing',started_at=COALESCE(started_at,clock_timestamp()),updated_at=clock_timestamp()
			WHERE batch_id=$1 AND status IN ('pending','pushing')`, batch.ID); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,release_batch_id)
			VALUES($1,'software_release',$2)`, r.ID, batch.ID); err != nil {
			return 0, err
		}
	}
	return count, nil
}

func releasePlanDownloadCommand(row releasePlanRow, batch releasePlanBatch, deviceID string, now time.Time, timeout int64) (device.Command, error) {
	p := row.plan
	file := row.file
	payload := map[string]any{"batch_id": batch.ID, "file_id": file.FileID, "file_type": p.FileType, "download_url": file.HTTPURL,
		"sha256": file.SHA256, "file_size": file.FileSize, "torrent_url": "", "magnet_uri": ""}
	if file.InfoHash != "" && file.TorrentPath != "" && strings.HasSuffix(file.HTTPURL, "/download") {
		payload["torrent_url"] = strings.TrimSuffix(file.HTTPURL, "/download") + "/torrent"
	}
	if ext := releasePlanPackageExt(p.FileType, file.FileName); ext != "" {
		payload["package_ext"] = ext
	}
	if !batch.Seed && p.InstallArgs != "" {
		codes := p.InstallSuccessCodes
		if codes == "" {
			codes = "0"
		}
		payload["install_args"], payload["install_success_codes"] = p.InstallArgs, codes
	}
	if !batch.Seed && p.PreUninstallCommand != "" {
		payload["pre_uninstall_command"] = p.PreUninstallCommand
		if p.PreUninstallWaitKey != "" {
			payload["pre_uninstall_wait_registry_key_gone"] = p.PreUninstallWaitKey
		}
		if p.PreUninstallTimeout > 0 {
			payload["pre_uninstall_timeout_seconds"] = p.PreUninstallTimeout
		}
	}
	raw, err := json.Marshal(payload)
	id := uuid.NewString()
	return device.Command{ID: "CMD-" + id, CommandID: id, DeviceID: deviceID, CommandType: "download_ready", PayloadJSON: string(raw),
		Status: device.CommandStatusPending, TimeoutSeconds: timeout, IssuedAt: now.UnixMilli()}, err
}

func releasePlanPackageExt(fileType, name string) string {
	if fileType != "windows_app" || strings.ContainsAny(name, "/\\:") || strings.ContainsFunc(name, unicode.IsControl) {
		return ""
	}
	switch ext := strings.ToLower(filepath.Ext(name)); ext {
	case ".msi", ".exe", ".zip":
		return ext
	default:
		return ""
	}
}

func evaluateReleasePlanCommand(dev *device.Device, cmd device.Command) error {
	config, err := capability.ConfigFromEnv(os.Getenv)
	if err != nil {
		return err
	}
	gate, err := capability.NewLifecycleGate(config, nil)
	if err != nil {
		return err
	}
	platform := dev.Platform
	if strings.TrimSpace(platform) == "" {
		platform = dev.Type
	}
	facts := capability.Facts{Platform: platform, SupportedFeatures: dev.Capabilities.SupportedFeatures, CapabilitiesReceivedAt: dev.CapabilitiesReceivedAt}
	actions := []capability.Action{capability.ActionReleaseInstallAttended}
	if cmd.CommandType == StrictDownload {
		if !strictCapable(dev) {
			return ErrCommandAuthorityDenied
		}
		actions = []capability.Action{capability.ActionReleaseDownload}
	} else if cmd.CommandType == "download_ready" {
		var payload struct {
			InstallArgs string `json:"install_args"`
		}
		if err := json.Unmarshal([]byte(cmd.PayloadJSON), &payload); err != nil {
			return err
		}
		actions = []capability.Action{capability.ActionReleaseDownload}
		if payload.InstallArgs != "" {
			actions = append(actions, capability.ActionReleaseInstallSilent)
		}
	}
	for _, action := range actions {
		decision, allowed := gate.Allows(action, facts, time.Now())
		if !allowed {
			return &capability.CommandDeniedError{Decision: decision}
		}
	}
	return nil
}

func (s *PGStore) PauseReleaseOperation(ctx context.Context, taskID, userID string) error {
	if !operationUUID(taskID) || userID == "" {
		return ErrOperationInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockReleaseOperationTaskFence(ctx, tx, taskID); err != nil {
		return err
	}
	ids, err := releasePlanTargetIDs(ctx, tx, taskID)
	if err != nil {
		return err
	}
	if err := operationTargetLock(ctx, tx, ids); err != nil {
		return err
	}
	row, _, err := readReleasePlan(ctx, tx, taskID, ReleaseOperationInput{})
	if err != nil {
		return err
	}
	if _, err := authorizeReleaseTaskScope(ctx, tx, operationActor{user: userID}, row, ids, []string{"release.lifecycle"}); err != nil {
		return err
	}
	if row.status == "paused" {
		return tx.Commit()
	}
	if row.status != "running" {
		return ErrOperationConflict
	}
	_, _, readOnly, err := readOperationFence(ctx, tx)
	if err != nil {
		return err
	}
	if readOnly {
		return ErrOperationDenied
	}
	if err := updateOperationRow(ctx, tx, `UPDATE delivery.release_tasks SET status='paused',
		dispatch_generation=dispatch_generation+1,paused_at=clock_timestamp(),updated_at=clock_timestamp()
		WHERE task_id=$1 AND status='running'`, taskID); err != nil {
		return err
	}

	requests, err := operationRows(ctx, tx, `SELECT r.id::text FROM ops.operation_domain_bindings b
		JOIN ops.operation_requests r ON r.id=b.request_id WHERE b.release_task_id=$1
		AND r.state IN ('awaiting_confirmation','awaiting_review','queued','in_progress') AND r.reason_code=''
		ORDER BY r.id`, func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, taskID)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE delivery.release_attended_attempts a
		SET state='dispatch_failed',resolved_at=clock_timestamp(),result_code='RELEASE_PAUSED'
		WHERE a.state='dispatching' AND EXISTS(SELECT FROM ops.operation_domain_bindings b
		JOIN ops.operation_permits p ON p.request_id=b.request_id WHERE b.release_task_id=$1
		 AND p.request_id=a.attempt_id AND p.verb='release.attend_install' AND p.state='queued')`, taskID); err != nil {
		return err
	}
	commandIDs, err := operationRows(ctx, tx, `SELECT c.command_id::text FROM ops.commands c
		LEFT JOIN ops.command_authority ca USING(command_id)
		WHERE c.status='pending' AND c.sent_at IS NULL AND COALESCE(ca.settlement_state,'pending')='pending'
		AND (EXISTS(SELECT FROM ops.operation_domain_bindings cb
			JOIN ops.operation_domain_bindings tb ON cb.request_id=tb.request_id
			WHERE cb.command_id=c.command_id AND tb.release_task_id=$1)
		OR (c.command_type='download_ready' AND EXISTS (SELECT FROM delivery.release_batches b
			JOIN delivery.release_batch_devices d USING(batch_id)
			WHERE b.task_id=$1 AND d.device_id=c.device_id AND CASE WHEN pg_input_is_valid(c.payload_json,'jsonb')
				THEN c.payload_json::jsonb->>'batch_id'=b.batch_id::text
				 AND c.payload_json::jsonb->>'file_id'=d.file_id::text END)))`,
		func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, taskID)
	if err != nil {
		return err
	}
	for _, id := range commandIDs {
		if err := rejectUnauthorizedCommand(ctx, tx, id, "RELEASE_PAUSED"); err != nil {
			return err
		}
	}
	policy, err := readOperationPolicy(ctx, tx)
	if err != nil {
		return err
	}
	for _, id := range requests {
		r, err := lockOperationRecord(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := invalidateOperation(ctx, tx, &r, policy.Version, userID, operationInvalidated, "RELEASE_PAUSED"); err != nil {
			return err
		}
		if err := cancelStrictTransfer(ctx, tx, &r, row); err != nil {
			return err
		}
	}
	if len(requests) > 0 {
		if err := advanceOperationEvents(ctx, tx); err != nil {
			return err
		}
	}
	return tx.Commit()
}
