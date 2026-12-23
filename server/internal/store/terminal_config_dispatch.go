package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"math"
	"slices"
	"strings"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
)

const configAttemptColumns = `id::text,task_id::text,device_id,command_id::text,COALESCE(original_command_id::text,''),
	actor_id,op,state,COALESCE(generation::text,''),phase_seq,target_key,session_digest,deadline_at,created_at`

type configAttempt struct {
	TerminalConfigAttempt
	created time.Time
}

func scanConfigAttempt(row configScanner) (configAttempt, error) {
	var a configAttempt
	err := row.Scan(&a.ID, &a.TaskID, &a.DeviceID, &a.CommandID, &a.OriginalCommandID, &a.ActorID, &a.Op, &a.State, &a.Generation,
		&a.PhaseSeq, &a.TargetKey, &a.SessionDigest, &a.DeadlineAt, &a.created)
	return a, err
}

func loadConfigDispatch(ctx context.Context, tx *sql.Tx, attemptID string) (TerminalConfigDispatch, configAttempt, error) {
	var out TerminalConfigDispatch
	a, err := scanConfigAttempt(tx.QueryRowContext(ctx, `SELECT `+configAttemptColumns+` FROM ops.terminal_config_attempts WHERE id=$1`, attemptID))
	if err != nil {
		return out, a, err
	}
	out.Attempt = a.TerminalConfigAttempt
	t, err := scanConfigTarget(tx.QueryRowContext(ctx, `SELECT `+configTargetColumns+configTargetJoins+`
		WHERE t.task_id=$1 AND t.device_id=$2`, a.TaskID, a.DeviceID))
	if err != nil {
		return out, a, err
	}
	out.Target = t
	out.Task, err = scanConfigTask(tx.QueryRowContext(ctx, `SELECT id::text,actor_id,kind,reason,created_at,spec,1,'{}'::jsonb
		FROM ops.terminal_config_tasks WHERE id=$1`, a.TaskID))
	return out, a, err
}

// A dispatch, result or rollback locks the target before the attempt to keep
// their respective row/version and history transitions ordered.
func lockConfigCommand(ctx context.Context, tx *sql.Tx, deviceID, commandID string) (TerminalConfigDispatch, configAttempt, error) {
	if err := configDeviceEffectLock(ctx, tx, []string{deviceID}); err != nil {
		return TerminalConfigDispatch{}, configAttempt{}, err
	}
	var id string
	err := tx.QueryRowContext(ctx, `SELECT a.id::text FROM ops.terminal_config_attempts a
	  JOIN ops.terminal_config_targets t ON t.task_id=a.task_id AND t.device_id=a.device_id
	  WHERE a.device_id=$1 AND a.command_id=$2 FOR UPDATE OF t`, deviceID, commandID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return TerminalConfigDispatch{}, configAttempt{}, ErrTerminalConfigNotFound
	}
	if err != nil {
		return TerminalConfigDispatch{}, configAttempt{}, err
	}
	return loadConfigDispatch(ctx, tx, id)
}

func configQueueState(op, state string) string {
	if op == "rollback" && state == "QUEUED" {
		return "ROLLBACK_QUEUED"
	}
	return state
}

func configUnknown(op string) string {
	if op == "rollback" {
		return "ROLLBACK_UNKNOWN"
	}
	return "UNKNOWN"
}

func configSetAttempt(ctx context.Context, tx *sql.Tx, a configAttempt, state, action, reason string) error {
	_, err := tx.ExecContext(ctx, `UPDATE ops.terminal_config_attempts SET state=$2,reserve_until=NULL,
		updated_at=clock_timestamp() WHERE id=$1`, a.ID, state)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE ops.terminal_config_targets SET state=$3,row_version=row_version+1,
		updated_at=clock_timestamp() WHERE task_id=$1 AND device_id=$2`, a.TaskID, a.DeviceID, configQueueState(a.Op, state))
	if err != nil {
		return err
	}
	return recordConfigAudit(ctx, tx, a.TaskID, a.DeviceID, a.ID, "system", "config_carrier", action, reason, configQueueState(a.Op, a.State), configQueueState(a.Op, state))
}

const configInFlight = `('SENT','VALIDATED','BACKED_UP','REPLACED','ROLLBACK_VALIDATED','RESTORED')`

func expireConfigDispatch(ctx context.Context, tx *sql.Tx, deviceID, generation string) error {
	rows, err := tx.QueryContext(ctx, `SELECT a.id::text FROM ops.terminal_config_attempts a
		JOIN ops.terminal_config_targets t ON t.task_id=a.task_id AND t.device_id=a.device_id
		WHERE a.device_id=$1 AND ((a.state='QUEUED' AND a.deadline_at<=clock_timestamp())
			OR (a.state='RESERVED' AND a.reserve_until<=clock_timestamp())
			OR (a.state IN `+configInFlight+` AND (a.deadline_at<=clock_timestamp() OR a.generation<>$2)))
		ORDER BY a.created_at,a.id LIMIT 50 FOR UPDATE OF t SKIP LOCKED`, deviceID, generation)
	if err != nil {
		return err
	}
	var pending []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	for _, id := range pending {
		a, err := scanConfigAttempt(tx.QueryRowContext(ctx, `SELECT `+configAttemptColumns+` FROM ops.terminal_config_attempts WHERE id=$1`, id))
		if err != nil {
			return err
		}
		if a.State == "QUEUED" {
			err = configSetAttempt(ctx, tx, a, "EXPIRED", "expired", "dispatch_deadline_elapsed")
		} else {
			err = configSetAttempt(ctx, tx, a, configUnknown(a.Op), "delivery_uncertain", "dispatch_lease_elapsed")
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *PGStore) configDispatchAuthority(ctx context.Context, tx *sql.Tx, p TerminalConfigDispatch) error {
	actor := TerminalConfigActor{UserID: p.Attempt.ActorID, SessionDigest: p.Attempt.SessionDigest}
	action := "config.confirm"
	if p.Attempt.Op == "rollback" {
		action = "config.rollback"
	}
	_, scope, err := configAuthority(ctx, tx, actor, action)
	if err != nil {
		return err
	}
	if err := matchConfigAttemptAuthority(ctx, tx, p.Attempt); err != nil {
		return err
	}
	info, err := readConfigDevice(ctx, tx, p.Target.DeviceID)
	if err != nil {
		return err
	}
	stamp, err := configDeviceScopeHash(info)
	if err != nil {
		return err
	}
	if !bytes.Equal(stamp, p.Target.Spec.ScopeSHA256) {
		return ErrTerminalConfigNotFound
	}
	return s.validateConfigDispatchTarget(ctx, tx, actor, scope, p.Task.Spec, p.Target.Spec, info, time.Now(), p.Attempt.Op == "apply", nil)
}

func configDispatchDenied(err error) (string, string) {
	switch {
	case errors.Is(err, ErrTerminalConfigForbidden), errors.Is(err, ErrTerminalConfigNotFound), errors.Is(err, ErrTerminalPolicyForbidden):
		return "SKIPPED_SCOPE", "authority_changed"
	case errors.Is(err, ErrTerminalConfigConflict), errors.Is(err, ErrTerminalConfigInvalid):
		return "SKIPPED_UNSUPPORTED", "binding_or_capability_changed"
	}
	return "", ""
}

// ReserveTerminalConfigAttempt runs inside the carrier's shared ScopeAuthority
// section. The validator may materialize a bounded original, but may not send.
func (s *PGStore) ReserveTerminalConfigAttempt(ctx context.Context, deviceID, generation string, allowApply bool,
	validate TerminalConfigDispatchValidation) (*TerminalConfigDispatch, error) {
	if !configID(deviceID, 100) || !canonicalAccountUUID(generation) || validate == nil {
		return nil, ErrTerminalConfigInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var foundID, foundOp, foundKind string
	err = tx.QueryRowContext(ctx, `SELECT a.id::text,a.op,j.kind FROM ops.terminal_config_attempts a
		JOIN ops.terminal_config_tasks j ON j.id=a.task_id
		WHERE a.device_id=$1 AND a.state='QUEUED' AND a.deadline_at>clock_timestamp()
		  AND ($2 OR a.op='rollback') ORDER BY a.deadline_at,a.id LIMIT 1`, deviceID, allowApply).
		Scan(&foundID, &foundOp, &foundKind)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var reviewed bool
	var review operationRecord
	if foundOp == "apply" && foundKind == TerminalConfigBusinessKind {
		review, err = lockBoundOperationTx(ctx, tx, "config_attempt_id", foundID, OperationConfigConfirm)
		if err != nil && !errors.Is(err, ErrOperationTarget) && !errors.Is(err, sql.ErrNoRows) && !errors.Is(err, ErrOperationDenied) {
			return nil, err
		}
		reviewed = err == nil
	}
	if err := configDeviceEffectLock(ctx, tx, []string{deviceID}); err != nil {
		return nil, err
	}
	if err := expireConfigDispatch(ctx, tx, deviceID, generation); err != nil {
		return nil, err
	}
	if err := configDeviceEffectAvailable(ctx, tx, deviceID); err != nil {
		if errors.Is(err, ErrTerminalConfigConflict) {
			return nil, tx.Commit()
		}
		return nil, err
	}
	var id string
	err = tx.QueryRowContext(ctx, `SELECT a.id::text FROM ops.terminal_config_attempts a
		JOIN ops.terminal_config_targets t ON t.task_id=a.task_id AND t.device_id=a.device_id
		WHERE a.device_id=$1 AND a.state='QUEUED' AND a.deadline_at>clock_timestamp()
		  AND ($2 OR a.op='rollback')
		ORDER BY a.deadline_at,a.id LIMIT 1 FOR UPDATE OF t SKIP LOCKED`, deviceID, allowApply).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if err != nil {
		return nil, err
	}
	p, a, err := loadConfigDispatch(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	if a.State != "QUEUED" || id != foundID {
		return nil, tx.Commit()
	}
	if p.Task.Kind == TerminalConfigBusinessKind && a.Op == "apply" {
		if !reviewed {
			if err := configSetAttempt(ctx, tx, a, "SKIPPED_SCOPE", "blocked", "operation_review_missing"); err != nil {
				return nil, err
			}
			return nil, tx.Commit()
		}
		proof, _ := ctx.Value(configReviewContextKey{}).(configReviewContext)
		if proof.claimDevice != deviceID {
			return nil, tx.Commit()
		}
		var origin string
		if err := tx.QueryRowContext(ctx, `SELECT origin_preview_id::text FROM ops.terminal_config_tasks WHERE id=$1`, a.TaskID).Scan(&origin); err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(proof.observations, func(observation TerminalConfigReviewObservation) bool {
			return observation.PreviewID == origin && observation.DeviceID == deviceID
		}) {
			// The stream may still have a baseline for a just-finished
			// request. That evidence must neither admit nor close this one.
			return nil, tx.Commit()
		}
		allowed, err := claimBoundOperationTx(ctx, s, tx, "config_attempt_id", id, deviceID, configOperationSlot, false, OperationConfigConfirm)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, tx.Commit()
		}
	}
	err = s.configDispatchAuthority(ctx, tx, p)
	if err == nil {
		// The validator also reads RBAC. Reuse the reservation transaction
		// so those reads neither start a nested transaction nor take another lock.
		validationCtx := context.WithValue(ctx, scopeReadTxKey{}, scopeReadTx{db: s.db, tx: tx})
		err = validate(validationCtx, tx, p)
	}
	if err != nil {
		state, reason := configDispatchDenied(err)
		if state == "" {
			return nil, err
		}
		if err := configSetAttempt(ctx, tx, a, state, "blocked", reason); err != nil {
			return nil, err
		}
		if reviewed {
			var version int64
			if err := tx.QueryRowContext(ctx, `SELECT policy_version FROM ops.operation_policy_head WHERE id=1`).Scan(&version); err != nil {
				return nil, err
			}
			if err := invalidateOperation(ctx, tx, &review, version, "", operationInvalidated, "DOMAIN_FENCE_CHANGED"); err != nil {
				return nil, err
			}
			// The skipped attempt keeps its domain reason. Close only the
			// other queued attempts and preserve any already reserved target.
			if err := (configOperationAdapter{pg: s}).closed(ctx, tx, review); err != nil {
				return nil, err
			}
			if err := advanceOperationEvents(ctx, tx); err != nil {
				return nil, err
			}
		}
		return nil, tx.Commit()
	}
	if reviewed {
		allowed, err := claimBoundOperationTx(ctx, s, tx, "config_attempt_id", id, deviceID, configOperationSlot, true, OperationConfigConfirm)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return nil, tx.Commit()
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE ops.terminal_config_attempts SET state='RESERVED',generation=$2,
		reserve_until=LEAST(deadline_at,clock_timestamp()+interval '15 seconds'),updated_at=clock_timestamp()
		WHERE id=$1 AND state='QUEUED' AND deadline_at>clock_timestamp()`, id, generation)
	if err != nil {
		return nil, err
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return nil, err
	}
	if changed != 1 {
		// Do not commit the operation permit if the domain reservation
		// did not advance (for example at the deadline boundary).
		return nil, nil
	}
	_, err = tx.ExecContext(ctx, `UPDATE ops.terminal_config_targets SET state='RESERVED',row_version=row_version+1,
		updated_at=clock_timestamp() WHERE task_id=$1 AND device_id=$2`, a.TaskID, a.DeviceID)
	if err != nil {
		return nil, err
	}
	if err := recordConfigAudit(ctx, tx, a.TaskID, a.DeviceID, a.ID, "system", "config_carrier", "reserved", "",
		configQueueState(a.Op, a.State), "RESERVED"); err != nil {
		return nil, err
	}
	p.Attempt.State, p.Attempt.Generation = "RESERVED", generation
	return &p, tx.Commit()
}

func configReceiptOperation(ctx context.Context, tx *sql.Tx, deviceID, commandID string) (operationRecord, error) {
	var attempt string
	err := tx.QueryRowContext(ctx, `SELECT b.config_attempt_id::text FROM ops.operation_domain_bindings b
		JOIN ops.terminal_config_attempts a ON a.id=b.config_attempt_id
		WHERE a.device_id=$1 AND a.command_id=$2 AND a.op='apply'`, deviceID, commandID).Scan(&attempt)
	if errors.Is(err, sql.ErrNoRows) {
		return operationRecord{}, nil
	}
	if err != nil {
		return operationRecord{}, err
	}
	return lockBoundOperationTx(ctx, tx, "config_attempt_id", attempt, OperationConfigConfirm)
}

func settleConfigReview(ctx context.Context, tx *sql.Tx, operation operationRecord, deviceID, state string) error {
	if operation.ID == "" {
		return nil
	}
	var outcome string
	switch state {
	case "APPLIED", "NO_CHANGE", "RELOADED", "APPLIED_PENDING_REBOOT":
		outcome = "succeeded"
	case "FAILED_BEFORE_WRITE", "RELOAD_FAILED", "STALE_BASELINE", "SKIPPED_UNSUPPORTED", "SKIPPED_SCOPE", "EXPIRED":
		outcome = "failed"
	case "UNKNOWN":
		outcome = "unknown"
	default:
		return nil
	}
	changed, err := settleOperationPermitTx(ctx, tx, &operation, deviceID, configOperationSlot, outcome)
	if err != nil || !changed {
		return err
	}
	return advanceOperationEvents(ctx, tx)
}

func (s *PGStore) FinishTerminalConfigAttempt(ctx context.Context, deviceID, generation, commandID, outcome string) error {
	if !configID(deviceID, 100) || !canonicalAccountUUID(generation) || !canonicalAccountUUID(commandID) ||
		!slices.Contains([]string{"sent", "delivery_uncertain", "blocked"}, outcome) {
		return ErrTerminalConfigInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	operation, err := configReceiptOperation(ctx, tx, deviceID, commandID)
	if err != nil {
		return err
	}
	_, a, err := lockConfigCommand(ctx, tx, deviceID, commandID)
	if err != nil {
		return err
	}
	if a.Generation != generation {
		return ErrTerminalConfigConflict
	}
	if a.State != "RESERVED" {
		return tx.Commit() // A device result may have won the race with Send.
	}
	state, reason := "SENT", ""
	switch outcome {
	case "delivery_uncertain":
		state, reason = configUnknown(a.Op), "send_not_proven"
	case "blocked":
		state, reason = "SKIPPED_UNSUPPORTED", "transport_revalidation"
	}
	if err := configSetAttempt(ctx, tx, a, state, outcome, reason); err != nil {
		return err
	}
	if err := settleConfigReview(ctx, tx, operation, deviceID, state); err != nil {
		return err
	}
	return tx.Commit()
}

func configReceiptNames(receipt *v1.TerminalConfigReceipt) (string, string, bool) {
	if receipt == nil || receipt.GetVersion() != 1 {
		return "", "", false
	}
	name, ok := strings.CutPrefix(receipt.GetPhase().String(), "TERMINAL_CONFIG_PHASE_")
	code, known := strings.CutPrefix(receipt.GetErrorCode().String(), "TERMINAL_CONFIG_ERROR_")
	return name, code, ok && known
}

func configReceiptProgress(op, kind, before, after string) bool {
	unknown := configUnknown(op)
	if before == unknown && after == unknown {
		return false
	}
	current := -1
	switch before {
	case "RESERVED", "SENT", unknown:
		current = 0
	case "VALIDATED", "ROLLBACK_VALIDATED":
		current = 1
	case "BACKED_UP", "RESTORED":
		current = 2
	case "REPLACED":
		current = 3
	}
	if current < 0 {
		return false
	}
	if op == "rollback" {
		switch after {
		case "ROLLBACK_VALIDATED":
			return current < 1 && before != unknown
		case "RESTORED":
			return current < 2 && before != unknown
		case "ROLLED_BACK", "ROLLBACK_CONFLICT", "RESTORED_RELOAD_FAILED", "ROLLBACK_UNKNOWN":
			return true
		}
		return false
	}
	if kind == TerminalConfigRuntimeKind {
		return slices.Contains([]string{"APPLIED", "NO_CHANGE", "STALE_BASELINE", "FAILED_BEFORE_WRITE", "UNKNOWN"}, after)
	}
	switch after {
	case "VALIDATED":
		return current < 1 && before != unknown
	case "BACKED_UP":
		return current < 2 && before != unknown
	case "REPLACED":
		return current < 3 && before != unknown
	case "RELOADED", "APPLIED_PENDING_REBOOT", "RELOAD_FAILED", "UNKNOWN":
		return true
	case "NO_CHANGE", "STALE_BASELINE", "FAILED_BEFORE_WRITE":
		return current < 3
	}
	return false
}

func configReceiptMatches(p TerminalConfigDispatch, r *v1.TerminalConfigReceipt, phase string) bool {
	want, backup := p.Target.TargetSHA256, p.Target.BaselineSHA256
	if p.Attempt.Op == "rollback" {
		want, backup = p.Target.BackupSHA256, p.Target.BackupSHA256
	}
	if b := r.GetBackupSha256(); len(b) != 0 && (p.Task.Kind == TerminalConfigRuntimeKind || !bytes.Equal(backup, b)) {
		return false
	}
	if t := r.GetTargetSha256(); len(t) != 0 && !bytes.Equal(want, t) {
		return false
	}
	if o := r.GetObservedSha256(); len(o) != 0 && !configDigest(o) {
		return false
	}
	switch phase {
	case "BACKED_UP":
		return configDigest(r.GetBackupSha256()) && configDigest(r.GetTargetSha256())
	case "REPLACED", "RELOADED", "APPLIED_PENDING_REBOOT", "RELOAD_FAILED", "RESTORED", "ROLLED_BACK", "RESTORED_RELOAD_FAILED":
		return configDigest(r.GetBackupSha256()) && configDigest(r.GetTargetSha256()) && bytes.Equal(want, r.GetObservedSha256())
	case "NO_CHANGE", "APPLIED":
		return len(r.GetBackupSha256()) == 0 && configDigest(r.GetTargetSha256()) && bytes.Equal(want, r.GetObservedSha256())
	default:
		return true
	}
}

func configOptionalDigest(value []byte) []byte {
	if len(value) == 0 {
		return nil
	}
	return value
}

func persistConfigReceipt(ctx context.Context, tx *sql.Tx, p TerminalConfigDispatch, a configAttempt, seq uint64,
	receipt *v1.TerminalConfigReceipt, digest [32]byte, reconcile bool) error {
	phase, code, ok := configReceiptNames(receipt)
	if !ok || seq > math.MaxInt32 || seq != a.PhaseSeq+1 || !configReceiptProgress(a.Op, p.Task.Kind, a.State, phase) ||
		!configReceiptMatches(p, receipt, phase) {
		return ErrTerminalConfigConflict
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO ops.terminal_config_receipts
		(attempt_id,seq,phase,error_code,body_sha256,backup_sha256,target_sha256,observed_sha256)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, a.ID, seq, phase, code, digest[:],
		configOptionalDigest(receipt.GetBackupSha256()), configOptionalDigest(receipt.GetTargetSha256()),
		configOptionalDigest(receipt.GetObservedSha256()))
	if err != nil {
		return configMutationError(err)
	}
	_, err = tx.ExecContext(ctx, `UPDATE ops.terminal_config_attempts SET state=$2,phase_seq=$3,reserve_until=NULL,
		updated_at=clock_timestamp() WHERE id=$1`, a.ID, phase, seq)
	if err != nil {
		return err
	}
	var rollback *time.Time
	if p.Task.Kind == TerminalConfigBusinessKind && a.Op == "apply" && configBusinessApplied(phase) &&
		configDigest(receipt.GetBackupSha256()) {
		deadline := a.created.Add(TerminalConfigRollbackTTL)
		rollback = &deadline
	}
	// A rollback's digest describes restoring the original, while the target
	// row's frozen desired and backup digests keep the approval evidence.
	var backup []byte
	if a.Op == "apply" {
		backup = configOptionalDigest(receipt.GetBackupSha256())
	}
	_, err = tx.ExecContext(ctx, `UPDATE ops.terminal_config_targets SET state=$3,row_version=row_version+1,
		updated_at=clock_timestamp(),backup_sha256=COALESCE($4,backup_sha256),
		rollback_until=CASE WHEN $3 IN ('ROLLED_BACK','RESTORED_RELOAD_FAILED') THEN NULL ELSE COALESCE($5,rollback_until) END
		WHERE task_id=$1 AND device_id=$2`, a.TaskID, a.DeviceID, phase, backup, rollback)
	if err != nil {
		return err
	}
	action := "receipt"
	if reconcile {
		action = "reconcile"
	}
	return recordConfigAudit(ctx, tx, a.TaskID, a.DeviceID, a.ID, "device", a.DeviceID, action, code, a.State, phase)
}

func (s *PGStore) RecordTerminalConfigAttemptReceipt(ctx context.Context, deviceID, generation string, result *v1.CommandResult, digest [32]byte) error {
	r := result.GetTerminalConfig()
	if r == nil || result.GetDeviceId() != deviceID || !configID(deviceID, 100) || !canonicalAccountUUID(generation) ||
		!canonicalAccountUUID(result.GetCommandId()) || r.GetSeq() == 0 || r.GetSeq() > math.MaxInt32 {
		return ErrTerminalConfigInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	operation, err := configReceiptOperation(ctx, tx, deviceID, result.GetCommandId())
	if err != nil {
		return err
	}
	p, a, err := lockConfigCommand(ctx, tx, deviceID, result.GetCommandId())
	if err != nil {
		return err
	}
	if a.Generation != generation || r.GetTaskId() != a.TaskID || r.GetAttemptId() != a.ID {
		return ErrTerminalConfigConflict
	}
	if r.GetSeq() <= a.PhaseSeq {
		var previous []byte
		err := tx.QueryRowContext(ctx, `SELECT body_sha256 FROM ops.terminal_config_receipts WHERE attempt_id=$1 AND seq=$2`,
			a.ID, r.GetSeq()).Scan(&previous)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !bytes.Equal(previous, digest[:]) {
			return ErrTerminalConfigConflict
		}
		if err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := persistConfigReceipt(ctx, tx, p, a, r.GetSeq(), r, digest, false); err != nil {
		return err
	}
	phase, _, _ := configReceiptNames(r)
	if err := settleConfigReview(ctx, tx, operation, deviceID, phase); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PGStore) TerminalConfigCommandKnown(ctx context.Context, id string) (bool, error) {
	if !canonicalAccountUUID(id) || s == nil || s.db == nil {
		return false, nil
	}
	var result bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM ops.terminal_config_attempts WHERE command_id=$1)`, id).Scan(&result)
	return result, err
}

func (s *PGStore) HasTerminalConfigRecovery(ctx context.Context) (bool, error) {
	if s == nil || s.db == nil {
		return false, nil
	}
	var result bool
	err := s.db.QueryRowContext(ctx, `SELECT
		EXISTS(SELECT 1 FROM ops.terminal_config_attempts WHERE state IN
			('RESERVED','SENT','VALIDATED','BACKED_UP','REPLACED','UNKNOWN','ROLLBACK_VALIDATED','RESTORED','ROLLBACK_UNKNOWN')
			OR (op='rollback' AND state='QUEUED' AND deadline_at>clock_timestamp()))
		OR EXISTS(SELECT 1 FROM ops.terminal_config_targets WHERE rollback_until>clock_timestamp()
		  AND state IN ('RELOADED','APPLIED_PENDING_REBOOT','RELOAD_FAILED'))`).Scan(&result)
	return result, err
}

func (s *PGStore) NextTerminalConfigReconcile(ctx context.Context, deviceID string) (*TerminalConfigDispatch, error) {
	if !configID(deviceID, 100) {
		return nil, ErrTerminalConfigInvalid
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var id string
	err = tx.QueryRowContext(ctx, `SELECT id::text FROM ops.terminal_config_attempts
		WHERE device_id=$1 AND state IN ('UNKNOWN','ROLLBACK_UNKNOWN') ORDER BY updated_at,id LIMIT 1`, deviceID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, tx.Commit()
	}
	if err != nil {
		return nil, err
	}
	out, _, err := loadConfigDispatch(ctx, tx, id)
	if err != nil {
		return nil, err
	}
	return &out, tx.Commit()
}

func (s *PGStore) RecordTerminalConfigReconcile(ctx context.Context, deviceID string, original TerminalConfigDispatch,
	receipt *v1.TerminalConfigReceipt, digest [32]byte) error {
	if !configID(deviceID, 100) || !canonicalAccountUUID(original.Attempt.CommandID) {
		return ErrTerminalConfigInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	operation, err := configReceiptOperation(ctx, tx, deviceID, original.Attempt.CommandID)
	if err != nil {
		return err
	}
	p, a, err := lockConfigCommand(ctx, tx, deviceID, original.Attempt.CommandID)
	if err != nil {
		return err
	}
	if a.ID != original.Attempt.ID || a.TaskID != original.Attempt.TaskID || a.Op != original.Attempt.Op {
		return ErrTerminalConfigConflict
	}
	if a.State != configUnknown(a.Op) {
		return tx.Commit()
	}
	phase, _, ok := configReceiptNames(receipt)
	if !ok {
		return ErrTerminalConfigInvalid
	}
	if phase == "UNKNOWN" || phase == "ROLLBACK_UNKNOWN" {
		// Move this attempt to the back of the device's reconcile queue.
		// The unchanged device observation does not advance its history.
		if _, err := tx.ExecContext(ctx, `UPDATE ops.terminal_config_attempts SET updated_at=clock_timestamp() WHERE id=$1`, a.ID); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := persistConfigReceipt(ctx, tx, p, a, a.PhaseSeq+1, receipt, digest, true); err != nil {
		return err
	}
	if err := settleConfigReview(ctx, tx, operation, deviceID, phase); err != nil {
		return err
	}
	return tx.Commit()
}
