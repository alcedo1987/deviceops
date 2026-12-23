package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const (
	operationAwaitConfirm = "awaiting_confirmation"
	operationAwaitReview  = "awaiting_review"
	operationAuthorized   = "authorized"
	operationQueued       = "queued"
	operationInProgress   = "in_progress"
	operationWithdrawn    = "withdrawn"
	operationRejected     = "rejected"
	operationExpired      = "expired"
	operationInvalidated  = "invalidated"
)

// operationReview owns the authorization, decision and permit transaction.
// Production and isolated tests use the same state machine.
type operationReview struct {
	pg      *PGStore
	adapter operationEffectAdapter
}

type operationPreview struct {
	spec         operationSpec
	otaExcluded  []OTAExcludedTarget
	result       OperationPolicyResult
	candidateSHA [32]byte
	authzVersion int64
	session      string
	expires      time.Time
}

type operationReceipt struct {
	ID                string
	State             string
	Revision          int64
	SnapshotSHA256    [32]byte
	ReviewExpiresAt   time.Time
	DispatchExpiresAt time.Time
	ReasonCode        string
}

type operationRecord struct {
	operationReceipt
	snapshot  operationSnapshot
	initiator operationActor
	created   time.Time
}

type operationFrozenSnapshot struct {
	Version             int
	Operation           operationSnapshot
	InitiatorUser       string
	InitiatorSession    string
	InitiatorGeneration time.Time
	ReviewExpiresAt     time.Time
	DispatchExpiresAt   time.Time
}

func (r operationReview) preview(ctx context.Context, actor RBACManagementActor, spec operationSpec) (operationPreview, error) {
	tx, err := beginDeviceEffectTx(ctx, r.pg.db, sql.LevelReadCommitted)
	if err != nil {
		return operationPreview{}, err
	}
	defer tx.Rollback()
	a, err := authenticateOperationActor(ctx, tx, actor)
	if err != nil {
		return operationPreview{}, err
	}
	spec, err = r.resolveSpec(ctx, tx, a, spec)
	if err != nil {
		return operationPreview{}, err
	}
	if err := operationTargetLock(ctx, tx, spec.intakeDeviceIDs()); err != nil {
		return operationPreview{}, err
	}
	targets, err := readOperationTargets(ctx, tx, spec)
	if err != nil {
		return operationPreview{}, err
	}
	snap, authz, err := operationSnapshotFor(ctx, tx, r.adapter, a, spec, targets)
	if err != nil {
		return operationPreview{}, err
	}
	hash, err := operationDigest(snap)
	if err != nil {
		return operationPreview{}, err
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return operationPreview{}, err
	}
	return operationPreview{spec: spec, otaExcluded: snap.Evidence.OTAExcluded, result: snap.Policy, candidateSHA: hash, authzVersion: authz, session: a.session,
		expires: operationEarliest(now.Add(5*time.Minute), a.expires, snap.Evidence.ShortReviewEnd, snap.Evidence.ReviewEnd, snap.Evidence.MaintenanceEnd, snap.Evidence.ArtifactExpiresAt)}, tx.Commit()
}

func (r operationReview) submit(ctx context.Context, credential RBACManagementActor, proof operationPreview, idempotencyKey string) (operationReceipt, error) {
	var empty operationReceipt
	if !operationUUID(idempotencyKey) || !operationUUID(proof.session) {
		return empty, ErrOperationInvalid
	}
	spec, err := proof.spec.canonical()
	if err != nil {
		return empty, err
	}
	tx, err := beginDeviceEffectTx(ctx, r.pg.db, sql.LevelReadCommitted)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	actor, err := authenticateOperationActor(ctx, tx, credential)
	if err != nil {
		return empty, err
	}
	if actor.session != proof.session {
		return empty, ErrOperationDenied
	}
	if err := r.lockDomainFence(ctx, tx, actor, spec); err != nil {
		return empty, err
	}
	scope := spec.ObjectID
	if scope == "" {
		scope = spec.Source + ":" + spec.ThreadID + ":" + spec.DeviceIDs[0]
		if spec.Verb == OperationRebootBatch {
			scope = spec.Source + ":" + spec.ThreadID + ":batch"
		}
	}
	key := operationReceiptKey{actor.user, string(spec.Verb), scope, idempotencyKey}
	if err := lockOperationReceipt(ctx, tx, key); err != nil {
		return empty, err
	}
	if err := operationTargetLock(ctx, tx, spec.intakeDeviceIDs()); err != nil {
		return empty, err
	}
	targets, err := readOperationTargets(ctx, tx, spec)
	if err != nil {
		return empty, err
	}
	if _, err := operationAuthority(ctx, tx, actor, operationInitiatorActions(spec), targets.devices, targets.org); err != nil {
		return empty, err
	}
	if err := checkOperationSource(ctx, tx, actor, spec); err != nil {
		return empty, err
	}
	inputHash, err := operationDigest(struct {
		Spec      operationSpec
		Candidate [32]byte
		Authz     int64
		Session   string
	}{spec, proof.candidateSHA, proof.authzVersion, proof.session})
	if err != nil {
		return empty, err
	}
	var receipt operationReceipt
	if found, err := readOperationReceipt(ctx, tx, key, inputHash, &receipt); found || err != nil {
		return receipt, err
	}
	snap, authz, err := operationSnapshotFor(ctx, tx, r.adapter, actor, spec, targets)
	if err != nil {
		return empty, err
	}
	current, err := operationDigest(snap)
	if err != nil {
		return empty, err
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return empty, err
	}
	if authz != proof.authzVersion || current != proof.candidateSHA || !now.Before(proof.expires) {
		return empty, ErrOperationConflict
	}
	record, err := insertOperationRequest(ctx, tx, actor, snap, targets, now)
	if err != nil {
		return empty, err
	}
	if err := writeOperationAudit(ctx, tx, record.ID, snap.Policy.PolicyVersion, actor.user, "request.submit", "", record.State, ""); err != nil {
		return empty, err
	}
	if err := r.submitDomain(ctx, tx, record); err != nil {
		return empty, err
	}
	if record.State == operationAuthorized {
		if err := r.queue(ctx, tx, &record, snap.Policy.PolicyVersion, actor); err != nil {
			return empty, err
		}
	} else if reason, confirmed := nativeConfigGesture(ctx, spec); confirmed && record.State == operationAwaitConfirm {
		version, err := r.recordDecision(ctx, tx, &record, actor, "confirm", reason, [32]byte{})
		if err != nil {
			return empty, err
		}
		return finishOperationMutation(ctx, tx, key, inputHash, record, version)
	}
	return finishOperationMutation(ctx, tx, key, inputHash, record, snap.Policy.PolicyVersion)
}

func insertOperationRequest(ctx context.Context, tx *sql.Tx, actor operationActor, snap operationSnapshot, targets operationTargetContext, now time.Time) (operationRecord, error) {
	kind := operationKindForVerb(snap.Spec.Verb)
	r := operationRecord{initiator: actor, created: now, snapshot: snap}
	r.ID, r.State, r.Revision = uuid.NewString(), operationAuthorized, 1
	switch snap.Policy.EffectiveMode {
	case OperationSelfConfirm:
		r.State = operationAwaitConfirm
	case OperationDualReview:
		r.State = operationAwaitReview
	}
	r.ReviewExpiresAt = operationEarliest(now.Add(operationReviewWindow(kind, snap.Policy.EffectiveMode)),
		actor.expires, snap.Evidence.ReviewEnd, snap.Evidence.MaintenanceEnd, snap.Evidence.ArtifactExpiresAt)
	if snap.Policy.EffectiveMode != OperationDualReview {
		r.ReviewExpiresAt = operationEarliest(r.ReviewExpiresAt, snap.Evidence.ShortReviewEnd)
	}
	r.DispatchExpiresAt = operationEarliest(actor.expires, snap.Evidence.MaintenanceEnd, snap.Evidence.ArtifactExpiresAt, snap.Evidence.DispatchEnd)
	if !now.Before(r.ReviewExpiresAt) || !now.Before(r.DispatchExpiresAt) {
		return operationRecord{}, ErrOperationConflict
	}
	raw, err := json.Marshal(operationFrozenSnapshot{1, snap, actor.user, actor.session, actor.generation, r.ReviewExpiresAt, r.DispatchExpiresAt})
	if err != nil {
		return operationRecord{}, err
	}
	r.SnapshotSHA256 = sha256.Sum256(raw)
	_, err = tx.ExecContext(ctx, `INSERT INTO ops.operation_requests(id,source,kind,verb,initiator_user_id,initiator_session_id,
		initiator_generation,initiator_authority_sha256,policy_version,policy_mode,effective_mode,emergency_generation,
		target_count,targets_sha256,snapshot,snapshot_sha256,review_expires_at,dispatch_expires_at,state,thread_id,source_ordinal,created_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,NULLIF($20,'')::uuid,NULLIF($21,0),$22)`,
		r.ID, snap.Spec.Source, kind, snap.Spec.Verb, actor.user, actor.session, actor.generation, snap.InitiatorAuthoritySHA256[:],
		snap.Policy.PolicyVersion, snap.Policy.PolicyMode, snap.Policy.EffectiveMode, snap.EmergencyGeneration,
		snap.Policy.TargetCount, snap.TargetsSHA256[:], raw, r.SnapshotSHA256[:], r.ReviewExpiresAt, r.DispatchExpiresAt,
		r.State, snap.Spec.ThreadID, snap.Spec.SourceOrdinal, now)
	if err != nil {
		return operationRecord{}, err
	}
	rows, _, err := targets.seal()
	if err != nil {
		return operationRecord{}, err
	}
	for i, target := range targets.live {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_targets(request_id,device_id,instance_id,protection_generation,snapshot)
			VALUES($1,$2,$3,$4,$5)`, r.ID, target.Policy.DeviceID, target.Policy.InstanceID, target.ProtectionGeneration, rows[i]); err != nil {
			return operationRecord{}, err
		}
	}
	return r, nil
}

type operationDecisionInput struct {
	source           string
	verb             OperationVerb
	ExpectedRevision int64
	SnapshotSHA256   [32]byte
	IdempotencyKey   string
	Reason           string
}

func (r operationReview) confirm(ctx context.Context, actor RBACManagementActor, id string, in operationDecisionInput) (operationReceipt, error) {
	return r.mutate(ctx, actor, id, "confirm", in)
}

func (r operationReview) decide(ctx context.Context, actor RBACManagementActor, id string, approve bool, in operationDecisionInput) (operationReceipt, error) {
	event := "reject"
	if approve {
		event = "approve"
	}
	return r.mutate(ctx, actor, id, event, in)
}

func (r operationReview) withdraw(ctx context.Context, actor RBACManagementActor, id string, in operationDecisionInput) (operationReceipt, error) {
	return r.mutate(ctx, actor, id, "withdraw", in)
}

func (r operationReview) mutate(ctx context.Context, credential RBACManagementActor, id, event string, in operationDecisionInput) (operationReceipt, error) {
	var empty operationReceipt
	if !operationUUID(id) || !operationUUID(in.IdempotencyKey) || in.ExpectedRevision < 1 || !validOperationText(in.Reason, 280) {
		return empty, ErrOperationInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, r.pg.db, sql.LevelReadCommitted)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	actor, err := authenticateOperationActor(ctx, tx, credential)
	if err != nil {
		return empty, err
	}
	if isProductionOperationReview(r.adapter) {
		if err := lockReleaseOperationTaskForRequest(ctx, tx, id); err != nil {
			return empty, err
		}
	}
	record, err := lockOperationRecord(ctx, tx, id)
	if err != nil {
		return empty, err
	}
	spec := record.snapshot.Spec
	if in.source != "" && spec.Source != in.source || in.verb != "" && spec.Verb != in.verb {
		return empty, ErrOperationTarget
	}
	dualDecision := event == "approve" || event == "reject"
	if dualDecision && record.snapshot.Policy.EffectiveMode == OperationDualReview && actor.user == record.initiator.user {
		return empty, ErrOperationSelfApproval
	}
	if !dualDecision && (actor.user != record.initiator.user || actor.session != record.initiator.session ||
		!actor.generation.Equal(record.initiator.generation)) {
		return empty, ErrOperationDenied
	}
	if (event == "confirm" || event == "approve") && !operationHTTPAllowsDispatch(ctx, spec.Verb) {
		return empty, ErrOperationDenied
	}
	var deciderAuth [32]byte
	targetRetired := false
	if dualDecision {
		deciderAuth, targetRetired, err = authorizeOperationDecision(ctx, tx, actor, record)
		if err != nil {
			return empty, err
		}
	}
	if dualDecision && !targetRetired {
		if err := r.domainReviewer(ctx, tx, actor, record); err != nil {
			return empty, err
		}
	}
	key := operationReceiptKey{actor.user, event, id, in.IdempotencyKey}
	inputHash, err := operationDigest(struct {
		Session string
		Input   operationDecisionInput
	}{actor.session, in})
	if err != nil {
		return empty, err
	}
	var previous operationReceipt
	if found, err := readOperationReceipt(ctx, tx, key, inputHash, &previous); found || err != nil {
		if err == nil && event == "confirm" {
			targets, err := readOperationTargets(ctx, tx, spec)
			if errors.Is(err, ErrOperationTarget) && (previous.State == operationExpired || previous.State == operationInvalidated) {
				return previous, nil
			}
			if err != nil {
				return empty, err
			}
			if _, err := operationAuthority(ctx, tx, actor, operationInitiatorActions(spec), targets.devices, targets.org); err != nil {
				return empty, err
			}
		}
		return previous, err
	}
	if in.ExpectedRevision != record.Revision || (in.SnapshotSHA256 != record.SnapshotSHA256 && !(event == "withdraw" && in.SnapshotSHA256 == [32]byte{})) {
		return empty, ErrOperationConflict
	}
	var state string
	switch event {
	case "confirm":
		state = operationAwaitConfirm
	case "approve", "reject":
		state = operationAwaitReview
	case "withdraw":
		if !operationCanWithdraw(record.State) {
			return empty, ErrOperationConflict
		}
		state = record.State
	default:
		return empty, ErrOperationInvalid
	}
	if record.State != state {
		return empty, ErrOperationConflict
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return empty, err
	}
	version := record.snapshot.Policy.PolicyVersion
	if reason := operationExpiry(record, now); reason != "" {
		err = invalidateOperation(ctx, tx, &record, version, actor.user, operationExpired, reason)
	} else if event == "withdraw" {
		err = closeOperation(ctx, tx, &record, version, actor.user, operationWithdrawn, "", in.Reason)
	} else if targetRetired {
		err = invalidateOperation(ctx, tx, &record, version, actor.user, operationInvalidated, "TARGET_RETIRED")
	} else {
		version, err = r.recordDecision(ctx, tx, &record, actor, event, in.Reason, deciderAuth)
	}
	if err != nil {
		return empty, err
	}
	if record.ReasonCode != "" || record.State == operationRejected || record.State == operationWithdrawn {
		if err := r.closeDomain(ctx, tx, record); err != nil {
			return empty, err
		}
	}
	return finishOperationMutation(ctx, tx, key, inputHash, record, version)
}

func (r operationReview) recordDecision(ctx context.Context, tx *sql.Tx, record *operationRecord, actor operationActor, event, reason string, deciderAuth [32]byte) (int64, error) {
	version, invalid, err := r.validateCurrent(ctx, tx, *record)
	if err != nil {
		return version, err
	}
	if invalid != "" {
		return version, invalidateOperation(ctx, tx, record, version, actor.user, operationInvalidated, invalid)
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return version, err
	}
	if expiry := operationExpiry(*record, now); expiry != "" {
		return version, invalidateOperation(ctx, tx, record, version, actor.user, operationExpired, expiry)
	}
	if event != "reject" {
		if d, ok := domainAdapter(r.adapter, record.snapshot.Spec).(interface {
			approveEvidence(context.Context, *sql.Tx, operationRecord) (string, error)
		}); ok {
			cause, err := d.approveEvidence(ctx, tx, *record)
			if err != nil {
				return version, err
			}
			if cause != "" {
				return version, invalidateOperation(ctx, tx, record, version, actor.user, operationInvalidated, cause)
			}
		}
	}
	decision := "approve"
	if event == "reject" {
		decision = "reject"
	}
	if event == "confirm" {
		deciderAuth = record.snapshot.InitiatorAuthoritySHA256
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ops.operation_decisions(request_id,initiator_user_id,effective_mode,snapshot_sha256,decider_user_id,
		decider_session_id,decider_generation,authority_sha256,decision,reason,policy_version,decided_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, record.ID, record.initiator.user, record.snapshot.Policy.EffectiveMode,
		record.SnapshotSHA256[:], actor.user, actor.session, actor.generation, deciderAuth[:], decision, reason, version, now)
	if err != nil {
		return version, err
	}
	if decision == "reject" {
		return version, moveOperation(ctx, tx, record, version, actor.user, event, operationRejected, "", reason)
	}
	if err := moveOperation(ctx, tx, record, version, actor.user, event, operationAuthorized, "", reason); err != nil {
		return version, err
	}
	return version, r.queue(ctx, tx, record, version, actor)
}

func (r operationReview) queue(ctx context.Context, tx *sql.Tx, record *operationRecord, version int64, actor operationActor) error {
	snap := record.snapshot
	for _, effect := range snap.Evidence.Slots {
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_permits(request_id,verb,device_id,effect_slot,state)
			VALUES($1,$2,$3,$4,'queued')`, record.ID, snap.Spec.Verb, effect.DeviceID, effect.Slot); err != nil {
			return err
		}
	}
	if err := r.adapter.enqueue(ctx, tx, operationEnvelope{RequestID: record.ID, Spec: snap.Spec, Evidence: snap.Evidence, SnapshotSHA256: record.SnapshotSHA256, Record: *record, Decider: actor}); err != nil {
		return err
	}
	return moveOperation(ctx, tx, record, version, actor.user, "request.queue", operationQueued, "", "")
}

func operationCanWithdraw(state string) bool {
	return state == operationAwaitConfirm || state == operationAwaitReview || state == operationAuthorized || state == operationQueued
}

func operationExpiry(r operationRecord, now time.Time) string {
	if (r.State == operationAwaitConfirm || r.State == operationAwaitReview) && !now.Before(r.ReviewExpiresAt) {
		return "REVIEW_EXPIRED"
	}
	if !now.Before(r.DispatchExpiresAt) {
		return "DISPATCH_EXPIRED"
	}
	return ""
}

func operationClock(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var now time.Time
	err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now)
	return now.UTC(), err
}

func lockOperationRecord(ctx context.Context, tx *sql.Tx, id string) (operationRecord, error) {
	var out operationRecord
	ids, err := operationRows(ctx, tx, `SELECT device_id FROM ops.operation_targets WHERE request_id=$1 ORDER BY device_id COLLATE "C"`,
		func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, id)
	if err != nil {
		return out, err
	}
	if len(ids) == 0 {
		return out, ErrOperationTarget
	}
	// Missing live device rows are diagnosed by revalidation after the request
	// lock. Historical targets remain readable and their queued effects close.
	if err := operationTargetLock(ctx, tx, ids); err != nil && !errors.Is(err, ErrOperationTarget) {
		return out, err
	}
	return readOperationRecord(ctx, tx, id, true)
}

func readOperationRecord(ctx context.Context, tx *sql.Tx, id string, lock bool) (operationRecord, error) {
	var out operationRecord
	var raw, hash []byte
	q := `SELECT id::text,state,revision,reason_code,snapshot,snapshot_sha256,created_at,
		review_expires_at,dispatch_expires_at,initiator_user_id,initiator_session_id::text,initiator_generation
		FROM ops.operation_requests WHERE id=$1`
	if lock {
		q += " FOR NO KEY UPDATE"
	}
	err := tx.QueryRowContext(ctx, q, id).Scan(&out.ID, &out.State, &out.Revision, &out.ReasonCode, &raw,
		&hash, &out.created, &out.ReviewExpiresAt, &out.DispatchExpiresAt, &out.initiator.user, &out.initiator.session, &out.initiator.generation)
	if err != nil {
		return out, err
	}
	var frozen operationFrozenSnapshot
	digest := sha256.Sum256(raw)
	if err := json.Unmarshal(raw, &frozen); err != nil {
		return out, err
	}
	if frozen.Version != 1 || !bytes.Equal(digest[:], hash) || frozen.InitiatorUser != out.initiator.user ||
		frozen.InitiatorSession != out.initiator.session || !frozen.InitiatorGeneration.Equal(out.initiator.generation) ||
		!frozen.ReviewExpiresAt.Equal(out.ReviewExpiresAt) || !frozen.DispatchExpiresAt.Equal(out.DispatchExpiresAt) {
		return out, fmt.Errorf("invalid frozen operation snapshot")
	}
	out.snapshot, out.SnapshotSHA256 = frozen.Operation, digest
	return out, nil
}

func moveOperation(ctx context.Context, tx *sql.Tx, r *operationRecord, version int64, actor, event, state, code, reason string) error {
	if err := updateOperationRow(ctx, tx, `UPDATE ops.operation_requests SET state=$3,revision=revision+1,reason_code=$4
		WHERE id=$1 AND revision=$2`, r.ID, r.Revision, state, code); err != nil {
		return err
	}
	if err := writeOperationAudit(ctx, tx, r.ID, version, actor, event, r.State, state, reason); err != nil {
		return err
	}
	r.State, r.Revision, r.ReasonCode = state, r.Revision+1, code
	return nil
}

func closeOperation(ctx context.Context, tx *sql.Tx, r *operationRecord, version int64, actor, state, code, reason string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE ops.operation_permits SET state='cancelled' WHERE request_id=$1 AND state='queued'`, r.ID); err != nil {
		return err
	}
	event := state
	if r.State == operationInProgress {
		state = operationInProgress
		outcome, err := readOperationOutcome(ctx, tx, r.ID)
		if err != nil {
			return err
		}
		if outcome != "" {
			state = outcome
		}
	}
	return moveOperation(ctx, tx, r, version, actor, "request."+event, state, code, reason)
}

func invalidateOperation(ctx context.Context, tx *sql.Tx, r *operationRecord, version int64, actor, state, code string) error {
	return closeOperation(ctx, tx, r, version, actor, state, code, code)
}

func finishOperationMutation(ctx context.Context, tx *sql.Tx, key operationReceiptKey, hash [32]byte, record operationRecord, version int64) (operationReceipt, error) {
	if err := appendOperationReceipt(ctx, tx, key, hash, record.ID, version, record.operationReceipt); err != nil {
		return operationReceipt{}, err
	}
	if err := advanceOperationEvents(ctx, tx); err != nil {
		return operationReceipt{}, err
	}
	if err := tx.Commit(); err != nil {
		return operationReceipt{}, err
	}
	return record.operationReceipt, nil
}
