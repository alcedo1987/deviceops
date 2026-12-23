package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"
)

// OTAOperationInput is the typed input for an OTA stage or a phase request.
// Stage uses the reviewed file, requested targets and maintenance window.
// A subsequent phase takes its target from the attempt rather than the caller.
type OTAOperationInput struct {
	FileID          string `json:"file_id,omitempty"`
	WindowStart     string `json:"window_start,omitempty"`
	WindowEnd       string `json:"window_end,omitempty"`
	IANATimeZone    string `json:"iana_zone,omitempty"`
	BatchSize       int    `json:"batch_size,omitempty"`
	PreviewSHA256   string `json:"preview_sha256,omitempty"`
	AttemptID       string `json:"attempt_id,omitempty"`
	ExpectedVersion int64  `json:"expected_job_version,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

type otaOperationAdapter struct{ pg *PGStore }

func decodeOTAOperationInput(spec operationSpec) (OTAOperationInput, error) {
	var input OTAOperationInput
	// Browser versions are decimal strings. Accept the original numeric
	// fixture/native representation exactly, without decoding through float64.
	type inputFields OTAOperationInput
	wire := struct {
		*inputFields
		Version json.RawMessage `json:"expected_job_version,omitempty"`
	}{inputFields: (*inputFields)(&input)}
	decoder := json.NewDecoder(bytes.NewReader(spec.Input))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || decoder.Decode(new(any)) != io.EOF {
		return input, ErrOperationInvalid
	}
	if len(wire.Version) != 0 {
		value := string(wire.Version)
		if wire.Version[0] == '"' && json.Unmarshal(wire.Version, &value) != nil {
			return input, ErrOperationInvalid
		}
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil || parsed < 1 || strconv.FormatInt(parsed, 10) != value {
			return input, ErrOperationInvalid
		}
		input.ExpectedVersion = parsed
	}
	if spec.Verb == OperationOTAStage {
		if input.FileID != spec.ObjectID || input.AttemptID != "" || input.ExpectedVersion != 0 || input.Reason != "" {
			return input, ErrOperationInvalid
		}
	} else if input.FileID != "" || input.WindowStart != "" || input.WindowEnd != "" || input.IANATimeZone != "" ||
		input.BatchSize != 0 || input.PreviewSHA256 != "" || !canonicalAccountUUID(input.AttemptID) ||
		input.ExpectedVersion < 1 || !otaReason(input.Reason) || !canonicalAccountUUID(spec.ObjectID) {
		return input, ErrOperationInvalid
	}
	return input, nil
}

func (in OTAOperationInput) stageInput(ids []string) (OTAJobInput, error) {
	from, fromErr := time.Parse(time.RFC3339Nano, in.WindowStart)
	to, toErr := time.Parse(time.RFC3339Nano, in.WindowEnd)
	if fromErr != nil || toErr != nil {
		return OTAJobInput{}, ErrOperationInvalid
	}
	return otaWindowInput(OTAJobInput{ArtifactID: in.FileID, DeviceIDs: ids, WindowStart: from, WindowEnd: to,
		IANATimeZone: in.IANATimeZone, BatchSize: in.BatchSize})
}

func otaOperationPhase(verb OperationVerb) string {
	switch verb {
	case OperationOTAApply:
		return OTAApply
	case OperationOTAReboot:
		return OTAReboot
	case OperationOTARecover:
		return OTARecover
	default:
		return ""
	}
}

func otaOperationVerb(action string) OperationVerb {
	switch action {
	case OTAStage:
		return OperationOTAStage
	case OTAApply:
		return OperationOTAApply
	case OTAReboot:
		return OperationOTAReboot
	case OTARecover:
		return OperationOTARecover
	default:
		return ""
	}
}

func otaOperationSlot(verb OperationVerb) string { return string(verb) }

func (a otaOperationAdapter) resolve(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) (operationSpec, error) {
	in, err := decodeOTAOperationInput(spec)
	if err != nil {
		return spec, err
	}
	if spec.Verb == OperationOTAStage {
		original, err := in.stageInput(spec.intakeDeviceIDs())
		if err != nil {
			return spec, operationOTAError(err)
		}
		if err := authorizeOTAStageRoster(ctx, tx, actor, spec, original.DeviceIDs); err != nil {
			return spec, err
		}
		if len(spec.RequestedDeviceIDs) != 0 {
			// Submit locks and independently reconstructs the preview from
			// the signed original input before writing any domain record.
			return spec, nil
		}
		_, targets, err := otaJobPreviewForAction(ctx, tx, otaActor{id: actor.user}, original, otaActionCreate, false)
		if err != nil {
			return spec, operationOTAError(err)
		}
		if len(targets) == 0 {
			return spec, ErrOperationTarget
		}
		spec.RequestedDeviceIDs = original.DeviceIDs
		spec.DeviceIDs = otaSelectedTargets(targets)
		return spec, nil
	}
	attempt, err := otaLoadAttempt(ctx, tx, in.AttemptID, false)
	if err != nil || attempt.JobID != spec.ObjectID {
		if err == nil {
			err = ErrOperationTarget
		}
		return spec, operationOTAError(err)
	}
	if len(spec.DeviceIDs) != 0 && !slices.Equal(spec.DeviceIDs, []string{attempt.DeviceID}) {
		return spec, ErrOperationInvalid
	}
	spec.DeviceIDs = []string{attempt.DeviceID}
	return spec, nil
}

func (spec operationSpec) intakeDeviceIDs() []string {
	if len(spec.RequestedDeviceIDs) != 0 {
		return spec.RequestedDeviceIDs
	}
	return spec.DeviceIDs
}

func authorizeOTAStageRoster(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec, requested []string) error {
	targets, err := readRBACDeviceTargets(ctx, tx, requested)
	if err != nil {
		return err
	}
	if len(targets) != len(requested) {
		return ErrOperationTarget
	}
	organization, err := readOperationOrganization(ctx, tx, targets)
	if err != nil {
		return err
	}
	_, err = operationAuthority(ctx, tx, actor, operationInitiatorActions(spec), targets, organization)
	return err
}

func otaSelectedTargets(targets []otaTargetSnapshot) []string {
	ids := make([]string, 0, len(targets))
	for _, target := range targets {
		ids = append(ids, target.DeviceID)
	}
	return ids
}

func operationOTAError(err error) error {
	switch {
	case errors.Is(err, ErrOTAInvalid):
		return ErrOperationInvalid
	case errors.Is(err, ErrOTAForbidden), errors.Is(err, ErrAuthTokenNotFound):
		return ErrOperationDenied
	case errors.Is(err, ErrOTANotFound), errors.Is(err, ErrOTAUnavailable), errors.Is(err, ErrOTAConflict), errors.Is(err, ErrOTADeviceBusy):
		return ErrOperationTarget
	default:
		return err
	}
}

type otaStagePreparation struct {
	in       OTAJobInput
	artifact OTAArtifact
	manifest otaManifest
	preview  OTAJobPreview
	targets  []otaTargetSnapshot
}

func prepareOTAStage(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec, input OTAOperationInput) (otaStagePreparation, error) {
	var plan otaStagePreparation
	in, err := input.stageInput(spec.intakeDeviceIDs())
	if err != nil {
		return plan, operationOTAError(err)
	}
	plan.in = in
	if err := authorizeOTAStageRoster(ctx, tx, actor, spec, in.DeviceIDs); err != nil {
		return plan, err
	}
	p, targets, err := otaJobPreview(ctx, tx, otaActor{id: actor.user}, in, true)
	if err != nil {
		return plan, operationOTAError(err)
	}
	if len(targets) == 0 || !slices.Equal(otaSelectedTargets(targets), spec.DeviceIDs) ||
		input.PreviewSHA256 != "" && input.PreviewSHA256 != hex.EncodeToString(p.PreviewDigest[:]) {
		return plan, ErrOperationTarget
	}
	plan.preview, plan.targets = p, targets
	artifact, file, err := otaLoadArtifact(ctx, tx, in.ArtifactID, true)
	if err != nil {
		return plan, operationOTAError(err)
	}
	now, err := otaNow(ctx, tx)
	if err != nil {
		return plan, err
	}
	manifest, err := otaValidateArtifactTrust(ctx, tx, artifact, file, now, true)
	plan.artifact, plan.manifest = artifact, manifest
	return plan, operationOTAError(err)
}

func (p otaStagePreparation) evidence() (operationDomainEvidence, error) {
	sha, err := otaDigest(struct {
		Input             OTAJobInput
		Manifest, Targets [32]byte
		Excluded          []OTAExcludedTarget
	}{p.in, p.artifact.ManifestSHA256, p.preview.FrozenTargetDigest, p.preview.Excluded})
	if err != nil {
		return operationDomainEvidence{}, err
	}
	e := operationDomainEvidence{ObjectSHA256: sha, ArtifactSHA256: p.artifact.BlobSHA256, BaselineSHA256: p.preview.FrozenTargetDigest,
		MaintenanceEnd: p.in.WindowEnd, ArtifactExpiresAt: time.UnixMilli(p.manifest.ValidUntil).UTC(), DispatchEnd: p.in.WindowEnd,
		OTAExcluded: p.preview.Excluded}
	for _, target := range p.targets {
		e.Slots = append(e.Slots, operationEffectSlot{DeviceID: target.DeviceID, Slot: otaOperationSlot(OperationOTAStage)})
	}
	return e, nil
}

type otaPhasePreparation struct {
	job      OTAJob
	artifact OTAArtifact
	file     File
	attempt  otaAttempt
	manifest otaManifest
	auth     RBACActionAuthority
	hash     [32]byte
	now      time.Time
	phase    string
}

func prepareOTAPhase(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec, input OTAOperationInput) (otaPhasePreparation, error) {
	var plan otaPhasePreparation
	var err error
	plan.job, plan.artifact, plan.file, plan.attempt, err = otaPhaseContext(ctx, tx, spec.ObjectID, input.AttemptID)
	if err != nil {
		return plan, operationOTAError(err)
	}
	if !slices.Equal(spec.DeviceIDs, []string{plan.attempt.DeviceID}) {
		return plan, ErrOperationTarget
	}
	plan.phase = otaOperationPhase(spec.Verb)
	action := otaActionFor(plan.phase, "request")
	domainActor := otaActor{id: actor.user}
	if err := otaFileACL(ctx, tx, domainActor, action, plan.file); err != nil {
		return plan, operationOTAError(err)
	}
	plan.auth, err = otaAuthority(ctx, tx, domainActor, action, spec.DeviceIDs)
	if err != nil {
		return plan, operationOTAError(err)
	}
	plan.now, err = otaNow(ctx, tx)
	if err != nil {
		return plan, err
	}
	plan.manifest, err = otaValidateArtifactTrust(ctx, tx, plan.artifact, plan.file, plan.now, true)
	if err != nil {
		return plan, operationOTAError(err)
	}
	if _, err = otaReadBoundDevice(ctx, tx, plan.job.ID, plan.attempt.DeviceID, plan.artifact.Profile, nil); err != nil {
		return plan, operationOTAError(err)
	}
	plan.hash, err = otaApprovalDigest(plan.job, plan.artifact, plan.attempt, plan.phase)
	return plan, err
}

func (p otaPhasePreparation) evidence(verb OperationVerb) (operationDomainEvidence, error) {
	hash, err := otaDigest(struct {
		Binding          [32]byte
		PreBoot          [32]byte
		RequestAuthority [32]byte
	}{p.hash, p.attempt.PreBoot, p.auth.Digest})
	return operationDomainEvidence{ObjectSHA256: p.hash, ArtifactSHA256: p.artifact.BlobSHA256, BaselineSHA256: hash,
		MaintenanceEnd: p.job.WindowEnd, ArtifactExpiresAt: time.UnixMilli(p.manifest.ValidUntil).UTC(), DispatchEnd: p.job.WindowEnd,
		Slots: []operationEffectSlot{{DeviceID: p.attempt.DeviceID, Slot: otaOperationSlot(verb)}}}, err
}

func (a otaOperationAdapter) evidence(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) (operationDomainEvidence, error) {
	in, err := decodeOTAOperationInput(spec)
	if err != nil {
		return operationDomainEvidence{}, err
	}
	if spec.Verb == OperationOTAStage {
		prepared, err := prepareOTAStage(ctx, tx, actor, spec, in)
		if err != nil {
			return operationDomainEvidence{}, err
		}
		return prepared.evidence()
	}
	prepared, err := prepareOTAPhase(ctx, tx, actor, spec, in)
	if err != nil {
		return operationDomainEvidence{}, err
	}
	if prepared.job.RowVersion != in.ExpectedVersion || !otaPhaseAvailable(prepared.job, prepared.attempt, prepared.phase, prepared.artifact.Profile, prepared.now) {
		return operationDomainEvidence{}, ErrOperationTarget
	}
	return prepared.evidence(spec.Verb)
}

func (a otaOperationAdapter) currentEvidence(ctx context.Context, tx *sql.Tx, actor operationActor, record operationRecord) (operationDomainEvidence, error) {
	spec := record.snapshot.Spec
	if spec.Verb == OperationOTAStage {
		switch record.State {
		case operationQueued, operationInProgress:
			return a.currentStageEvidence(ctx, tx, actor, record)
		default:
			return a.evidence(ctx, tx, actor, spec)
		}
	}
	in, err := decodeOTAOperationInput(spec)
	if err != nil {
		return operationDomainEvidence{}, err
	}
	p, err := prepareOTAPhase(ctx, tx, actor, spec, in)
	if err != nil {
		return operationDomainEvidence{}, err
	}
	linked, err := otaBoundApproval(ctx, tx, record.ID)
	if err != nil {
		return operationDomainEvidence{}, err
	}
	approval, who, _, _, _, digest, err := otaLoadApproval(ctx, tx, linked, true)
	if err != nil {
		return operationDomainEvidence{}, operationOTAError(err)
	}
	if approval.JobID != p.job.ID || approval.AttemptID != p.attempt.ID || approval.Phase != p.phase || who != actor.user ||
		p.hash != digest || !p.now.Before(approval.ValidUntil) {
		return operationDomainEvidence{}, ErrOperationTarget
	}
	if record.State == operationAwaitReview {
		if approval.ApprovedAt != nil || p.job.RowVersion != approval.Revision ||
			!otaPhaseAvailable(p.job, p.attempt, p.phase, p.artifact.Profile, p.now) {
			return operationDomainEvidence{}, ErrOperationTarget
		}
	} else if approval.ApprovedAt == nil ||
		(p.job.Status != "ACTIVE" && !(p.phase == OTARecover && p.job.Status == "STOPPED")) ||
		!otaReservedPhaseState(p.phase, p.attempt.Status) {
		return operationDomainEvidence{}, ErrOperationTarget
	}
	return p.evidence(spec.Verb)
}

func otaReservedPhaseState(phase, state string) bool {
	switch phase {
	case OTAApply:
		return state == "READY" || state == "APPLY_MAY_HAVE_STARTED"
	case OTAReboot:
		return state == "APPLIED_PENDING_REBOOT" || state == "REBOOT_MAY_HAVE_STARTED"
	case OTARecover:
		return state == "RECOVERY_PENDING"
	default:
		return false
	}
}

func (a otaOperationAdapter) currentStageEvidence(ctx context.Context, tx *sql.Tx, actor operationActor, record operationRecord) (operationDomainEvidence, error) {
	var binding string
	err := tx.QueryRowContext(ctx, `SELECT ota_job_id::text FROM ops.operation_domain_bindings WHERE request_id=$1 AND ota_job_id IS NOT NULL`, record.ID).Scan(&binding)
	if err != nil {
		return operationDomainEvidence{}, operationOTAError(otaErrNotFound(err))
	}
	job, creator, err := otaLoadJob(ctx, tx, binding, true)
	if err != nil {
		return operationDomainEvidence{}, operationOTAError(err)
	}
	frozen := record.snapshot.Evidence
	if creator != actor.user || (job.Status != "APPROVED_FOR_STAGE" && job.Status != "ACTIVE") ||
		job.TargetSetDigest != frozen.BaselineSHA256 || !job.WindowEnd.Equal(frozen.MaintenanceEnd) {
		return operationDomainEvidence{}, ErrOperationTarget
	}
	in, err := decodeOTAOperationInput(record.snapshot.Spec)
	if err != nil {
		return operationDomainEvidence{}, err
	}
	input, err := in.stageInput(record.snapshot.Spec.intakeDeviceIDs())
	if err != nil || job.ArtifactID != input.ArtifactID || job.WindowRevision != 1 || job.BatchSize != input.BatchSize ||
		!job.WindowStart.Equal(input.WindowStart) || job.IANATimeZone != input.IANATimeZone {
		return operationDomainEvidence{}, ErrOperationTarget
	}
	artifact, file, err := otaLoadArtifact(ctx, tx, job.ArtifactID, true)
	if err != nil {
		return operationDomainEvidence{}, operationOTAError(err)
	}
	if err := otaFileACL(ctx, tx, otaActor{id: actor.user}, otaActionCreate, file); err != nil {
		return operationDomainEvidence{}, operationOTAError(err)
	}
	now, err := otaNow(ctx, tx)
	if err != nil {
		return operationDomainEvidence{}, err
	}
	manifest, err := otaValidateArtifactTrust(ctx, tx, artifact, file, now, true)
	if err != nil {
		return operationDomainEvidence{}, operationOTAError(err)
	}
	rows, err := otaLoadJobTargets(ctx, tx, job.ID, artifact)
	if err != nil {
		return operationDomainEvidence{}, err
	}
	if len(rows) != len(frozen.Slots) {
		return operationDomainEvidence{}, ErrOperationTarget
	}
	for i, slot := range frozen.Slots {
		if rows[i].DeviceID != slot.DeviceID || rows[i].Order != i+1 || rows[i].IsCanary != (i == 0) || rows[i].Status == "REMOVED" {
			return operationDomainEvidence{}, ErrOperationTarget
		}
	}
	frozen.ArtifactSHA256, frozen.ArtifactExpiresAt = artifact.BlobSHA256, time.UnixMilli(manifest.ValidUntil).UTC()
	return frozen, nil
}

func otaBoundApproval(ctx context.Context, tx *sql.Tx, request string) (string, error) {
	var approval string
	err := tx.QueryRowContext(ctx, `SELECT ota_approval_id::text FROM ops.operation_domain_bindings WHERE request_id=$1 AND ota_approval_id IS NOT NULL`,
		request).Scan(&approval)
	return approval, operationOTAError(otaErrNotFound(err))
}

func (a otaOperationAdapter) submitted(ctx context.Context, tx *sql.Tx, record operationRecord) error {
	spec := record.snapshot.Spec
	if spec.Verb == OperationOTAStage {
		return nil
	}
	in, err := decodeOTAOperationInput(spec)
	if err != nil {
		return err
	}
	p, err := prepareOTAPhase(ctx, tx, record.initiator, spec, in)
	if err != nil {
		return err
	}
	if p.job.RowVersion != in.ExpectedVersion || !otaPhaseAvailable(p.job, p.attempt, p.phase, p.artifact.Profile, p.now) {
		return ErrOperationConflict
	}
	var pending bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM delivery.terminal_ota_approvals a
		WHERE a.job_id=$1 AND a.target_selector=$2 AND a.phase=$3 AND a.valid_until>clock_timestamp()
		AND NOT EXISTS (SELECT FROM delivery.terminal_ota_outbox o WHERE o.approval_id=a.approval_id AND o.closed_at IS NOT NULL)
		AND NOT EXISTS (SELECT FROM ops.operation_domain_bindings b JOIN ops.operation_requests r ON r.id=b.request_id
			WHERE b.ota_approval_id=a.approval_id AND r.state IN ('withdrawn','rejected','expired','invalidated')))`,
		p.job.ID, p.attempt.ID, p.phase).Scan(&pending)
	if err != nil {
		return err
	}
	if pending {
		return ErrOperationConflict
	}
	id := uuid.NewString()
	// The approval's dispatch validity remains independent of the review deadline.
	_, err = tx.ExecContext(ctx, `INSERT INTO delivery.terminal_ota_approvals
		(approval_id,job_id,target_selector,phase,revision,requester_id,requester_auth_rev,binding_sha256,valid_until)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, id, p.job.ID, p.attempt.ID, p.phase, p.job.RowVersion+1,
		record.initiator.user, p.auth.Version, p.hash[:], record.DispatchExpiresAt)
	if err != nil {
		return operationOTAError(otaErrConflict(err))
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,ota_approval_id)
		VALUES($1,'ota_upgrade',$2)`, record.ID, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_jobs SET row_version=row_version+1 WHERE job_id=$1`, p.job.ID); err != nil {
		return err
	}
	return otaAudit(ctx, tx, record.initiator.user, p.job.ID, p.attempt.ID, otaActionFor(p.phase, "request"),
		p.attempt.Status, p.attempt.Status, in.Reason)
}

func (a otaOperationAdapter) authorizeReviewer(ctx context.Context, tx *sql.Tx, actor operationActor, record operationRecord) error {
	spec := record.snapshot.Spec
	artifactID, action := spec.ObjectID, otaActionCreate
	if spec.Verb != OperationOTAStage {
		job, _, err := otaLoadJob(ctx, tx, spec.ObjectID, false)
		if err != nil {
			return operationOTAError(err)
		}
		artifactID, action = job.ArtifactID, otaActionFor(otaOperationPhase(spec.Verb), "approve")
	}
	_, file, err := otaLoadArtifact(ctx, tx, artifactID, false)
	if err != nil {
		return operationOTAError(err)
	}
	// Stage has no domain approve role. Its reviewer needs independent file
	// visibility rather than the initiator's contrary stage-create permission.
	if spec.Verb == OperationOTAStage {
		return operationOTAError(otaFileACL(ctx, tx, otaActor{id: actor.user}, otaActionRead, file))
	}
	return operationOTAError(otaFileACL(ctx, tx, otaActor{id: actor.user}, action, file))
}

func (a otaOperationAdapter) enqueue(ctx context.Context, tx *sql.Tx, e operationEnvelope) error {
	in, err := decodeOTAOperationInput(e.Spec)
	if err != nil {
		return err
	}
	if e.Spec.Verb == OperationOTAStage {
		p, err := prepareOTAStage(ctx, tx, e.Record.initiator, e.Spec, in)
		if err != nil {
			return err
		}
		job := uuid.NewString()
		if err := insertReviewedOTAJob(ctx, tx, job, e.Record.initiator.user, p); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,ota_job_id)
			VALUES($1,'ota_upgrade',$2)`, e.RequestID, job)
		return err
	}
	p, err := prepareOTAPhase(ctx, tx, e.Record.initiator, e.Spec, in)
	if err != nil {
		return err
	}
	approvalID, err := otaBoundApproval(ctx, tx, e.RequestID)
	if err != nil {
		return err
	}
	action := otaActionFor(p.phase, "approve")
	auth, err := otaAuthority(ctx, tx, otaActor{id: e.Decider.user}, action, e.Spec.DeviceIDs)
	if err != nil {
		return operationOTAError(err)
	}
	var reason string
	if err := tx.QueryRowContext(ctx, `SELECT reason FROM ops.operation_decisions WHERE request_id=$1 AND decision='approve'`, e.RequestID).Scan(&reason); err != nil {
		return err
	}
	if err := updateOperationRow(ctx, tx, `UPDATE delivery.terminal_ota_approvals
		SET approver_id=$2,approver_auth_rev=$3,approved_at=$4
		WHERE approval_id=$1 AND approved_at IS NULL AND requester_id=$5 AND valid_until>$4`,
		approvalID, e.Decider.user, auth.Version, p.now, e.Record.initiator.user); err != nil {
		return err
	}
	if err := otaEnqueue(ctx, tx, p.attempt, p.phase, approvalID, "", p.now); err != nil {
		return err
	}
	next := p.attempt.Status
	switch p.phase {
	case OTAApply:
		next = "READY"
	case OTARecover:
		next = "RECOVERY_PENDING"
	}
	return otaSetState(ctx, tx, p.job, p.attempt, next, action, reason, e.Decider.user)
}

func insertReviewedOTAJob(ctx context.Context, tx *sql.Tx, id, initiator string, p otaStagePreparation) error {
	in := p.in
	_, err := tx.ExecContext(ctx, `INSERT INTO delivery.terminal_ota_jobs
		(job_id,file_id,created_by,row_version,window_rev,window_start,window_end,iana_zone,target_set_digest,batch_size,status)
		VALUES($1,$2,$3,1,1,$4,$5,$6,$7,$8,'APPROVED_FOR_STAGE')`,
		id, in.ArtifactID, initiator, in.WindowStart, in.WindowEnd, in.IANATimeZone, p.preview.FrozenTargetDigest[:], in.BatchSize)
	if err != nil {
		return otaErrConflict(err)
	}
	for i, v := range p.targets {
		if _, err := tx.ExecContext(ctx, `INSERT INTO delivery.terminal_ota_targets(job_id,device_id,enrollment_id,enrollment_approved_at,
			enrollment_token_sha256,target_order,target_binding_sha256,is_canary) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			id, v.DeviceID, v.EnrollmentID, v.ApprovedAt, v.TokenSHA[:], i+1, v.BindingSHA[:], i == 0); err != nil {
			return err
		}
	}
	return otaAudit(ctx, tx, initiator, id, "", otaActionCreate, "", "APPROVED_FOR_STAGE", "PREVIEW_REVALIDATED")
}

// OTAOperationRequestForApproval resolves the exact domain alias to its
// operation under the same-session authority required by the decision API.
func (s *PGStore) OTAOperationRequestForApproval(ctx context.Context, actor RBACManagementActor, jobID, approvalID string) (string, OperationVerb, error) {
	if !canonicalAccountUUID(jobID) || !canonicalAccountUUID(approvalID) {
		return "", "", ErrOTANotFound
	}
	tx, err := beginDeviceEffectTx(ctx, s.db, sql.LevelReadCommitted)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	who, err := authenticateOperationActor(ctx, tx, actor)
	if err != nil {
		return "", "", err
	}
	var id, phase string
	err = tx.QueryRowContext(ctx, `SELECT b.request_id::text,a.phase FROM ops.operation_domain_bindings b
		JOIN delivery.terminal_ota_approvals a ON a.approval_id=b.ota_approval_id
		WHERE a.job_id=$1 AND a.approval_id=$2`, jobID, approvalID).Scan(&id, &phase)
	if err != nil {
		return "", "", otaErrNotFound(err)
	}
	r, err := lockOperationRecord(ctx, tx, id)
	if err != nil {
		return "", "", err
	}
	verb := otaOperationVerb(phase)
	if verb == "" || r.snapshot.Spec.Verb != verb || r.snapshot.Spec.ObjectID != jobID {
		return "", "", ErrOTANotFound
	}
	if who.user == r.initiator.user {
		return "", "", ErrOperationSelfApproval
	}
	if _, _, err := authorizeOperationDecision(ctx, tx, who, r); err != nil {
		return "", "", err
	}
	return id, verb, tx.Commit()
}

func (a otaOperationAdapter) closed(ctx context.Context, tx *sql.Tx, record operationRecord) error {
	if record.snapshot.Spec.Verb == OperationOTAStage {
		_, err := tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_jobs j
			SET status='STOPPED',row_version=row_version+1 WHERE j.status IN ('APPROVED_FOR_STAGE','ACTIVE')
			  AND EXISTS (SELECT FROM ops.operation_domain_bindings b WHERE b.request_id=$1 AND b.ota_job_id=j.job_id)`, record.ID)
		return err
	}
	// An unauthorized pending intent remains auditable. A pre-grant command
	// can close, while already-issued grants retain their receipt path.
	_, err := tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_outbox o SET closed_at=clock_timestamp()
		WHERE o.closed_at IS NULL AND EXISTS (SELECT FROM ops.operation_domain_bindings b
			WHERE b.request_id=$1 AND b.ota_approval_id=o.approval_id)
		  AND NOT EXISTS (SELECT FROM delivery.terminal_ota_step_grants g WHERE g.command_id=o.command_id)`, record.ID)
	return err
}
