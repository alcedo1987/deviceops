package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
)

// Serialize writes for a path across tasks as well as writes to the same target
// row. Confirm acquires multiple target locks in sorted device order.
func lockConfigTarget(ctx context.Context, tx *sql.Tx, deviceID string, key []byte) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('deviceops terminal config target'),hashtext($1))`,
		deviceID+"/"+hex.EncodeToString(key))
	return err
}

// These states provide no evidence that an attempt changed the target. Unknown
// and in-flight attempts remain in the query so older content cannot be presumed.
const configPossibleWrite = `state NOT IN ('NO_CHANGE','FAILED_BEFORE_WRITE','SKIPPED_UNSUPPORTED',
	'SKIPPED_SCOPE','EXPIRED','STALE_BASELINE','ROLLBACK_CONFLICT')`

func (s *PGStore) QueueTerminalConfigRollback(ctx context.Context, actor TerminalConfigActor, in TerminalConfigRollbackInput) (TerminalConfigAttempt, error) {
	var out TerminalConfigAttempt
	if !canonicalAccountUUID(in.TaskID) || !configID(in.DeviceID, 100) {
		return out, ErrTerminalConfigNotFound
	}
	if !canonicalAccountUUID(in.OriginalCommandID) || !canonicalAccountUUID(in.IdempotencyKey) ||
		!configRevision(in.ExpectedVersion) || !configDigest(in.BackupSHA256) || !configReason(in.Reason) {
		return out, ErrTerminalConfigInvalid
	}
	requestHash, err := configHash(struct {
		Command string
		Reason  string
		Version uint64
		Backup  []byte
	}{in.OriginalCommandID, in.Reason, in.ExpectedVersion, in.BackupSHA256})
	if err != nil {
		return out, err
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	_, scope, err := configAuthority(ctx, tx, actor, "config.rollback")
	if err != nil {
		return out, err
	}
	if err := configDeviceEffectLock(ctx, tx, []string{in.DeviceID}); err != nil {
		return out, err
	}
	if err := configDeviceEffectAvailable(ctx, tx, in.DeviceID); err != nil {
		return out, err
	}
	authority, err := configOperationAuthority(ctx, tx, actor.UserID, "rollback", []string{in.DeviceID})
	if err != nil {
		return out, err
	}
	task, err := readConfigTaskView(ctx, tx, scope, in.TaskID)
	if err != nil {
		return out, err
	}
	key := TerminalConfigTargetKey(task.Spec)
	if err := lockConfigTarget(ctx, tx, in.DeviceID, key); err != nil {
		return out, err
	}
	nodes, err := marshalRBACSelectors(scope.Nodes)
	if err != nil {
		return out, err
	}
	target, err := scanConfigTarget(tx.QueryRowContext(ctx, `SELECT `+configTargetColumns+configTargetJoins+
		` WHERE `+configVisibility+` AND t.task_id=$3 AND t.device_id=$4 FOR UPDATE OF t`, scope.Global, nodes, in.TaskID, in.DeviceID))
	if err != nil {
		return out, err
	}
	var previousHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id::text,command_id::text,original_command_id::text,actor_id,state,deadline_at,request_sha256
		FROM ops.terminal_config_attempts WHERE task_id=$1 AND device_id=$2 AND op='rollback' AND idempotency_key=$3`,
		in.TaskID, in.DeviceID, in.IdempotencyKey).Scan(&out.ID, &out.CommandID, &out.OriginalCommandID, &out.ActorID, &out.State, &out.DeadlineAt, &previousHash)
	out.TaskID, out.DeviceID, out.Op, out.TargetKey = in.TaskID, in.DeviceID, "rollback", key
	if err == nil {
		if out.ActorID != actor.UserID || !bytes.Equal(previousHash, requestHash) {
			return TerminalConfigAttempt{}, ErrTerminalConfigConflict
		}
		return out, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return TerminalConfigAttempt{}, err
	}
	if task.Kind != TerminalConfigBusinessKind || task.Spec.Binding == nil || !configCanRollback(target, time.Now()) ||
		target.RowVersion != in.ExpectedVersion || target.OriginalCommandID != in.OriginalCommandID ||
		!bytes.Equal(target.BackupSHA256, in.BackupSHA256) {
		return TerminalConfigAttempt{}, ErrTerminalConfigConflict
	}
	var latest string
	err = tx.QueryRowContext(ctx, `SELECT command_id::text FROM ops.terminal_config_attempts
		WHERE device_id=$1 AND target_key=$2 AND `+configPossibleWrite+
		` ORDER BY created_at DESC,id DESC LIMIT 1`, in.DeviceID, key).Scan(&latest)
	if errors.Is(err, sql.ErrNoRows) || err == nil && latest != in.OriginalCommandID {
		return TerminalConfigAttempt{}, ErrTerminalConfigConflict
	}
	if err != nil {
		return TerminalConfigAttempt{}, err
	}
	info, err := readConfigDevice(ctx, tx, in.DeviceID)
	if err != nil {
		return TerminalConfigAttempt{}, err
	}
	scopeSHA, err := configDeviceScopeHash(info)
	if err != nil {
		return TerminalConfigAttempt{}, err
	}
	if !bytes.Equal(scopeSHA, target.Spec.ScopeSHA256) {
		return TerminalConfigAttempt{}, ErrTerminalConfigNotFound
	}
	if err := s.validateConfigDispatchTarget(ctx, tx, actor, scope, task.Spec, target.Spec, info, time.Now(), false, nil); err != nil {
		return TerminalConfigAttempt{}, err
	}
	out.ID, out.ActorID, out.OriginalCommandID, out.State = uuid.NewString(), actor.UserID, in.OriginalCommandID, "QUEUED"
	err = insertConfigAttempt(ctx, tx, out.ID, in.TaskID, in.DeviceID, key, out.Op, out.OriginalCommandID, actor, in.IdempotencyKey, requestHash)
	if err != nil {
		return TerminalConfigAttempt{}, err
	}
	if err := freezeConfigAttemptAuthority(ctx, tx, out.ID, authority); err != nil {
		return TerminalConfigAttempt{}, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT command_id::text,deadline_at FROM ops.terminal_config_attempts WHERE id=$1`, out.ID).
		Scan(&out.CommandID, &out.DeadlineAt); err != nil {
		return TerminalConfigAttempt{}, err
	}
	res, err := tx.ExecContext(ctx, `UPDATE ops.terminal_config_targets
		SET state='ROLLBACK_QUEUED',row_version=row_version+1,updated_at=clock_timestamp()
		WHERE task_id=$1 AND device_id=$2 AND row_version=$3 AND rollback_until>clock_timestamp()`,
		in.TaskID, in.DeviceID, in.ExpectedVersion)
	if err != nil {
		return TerminalConfigAttempt{}, err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		if err != nil {
			return TerminalConfigAttempt{}, err
		}
		return TerminalConfigAttempt{}, ErrTerminalConfigConflict
	}
	if err := recordConfigAudit(ctx, tx, in.TaskID, in.DeviceID, out.ID, "human", actor.UserID, "rollback_queued",
		in.Reason, target.State, "ROLLBACK_QUEUED"); err != nil {
		return TerminalConfigAttempt{}, err
	}
	return out, tx.Commit()
}

// A Diff requires the latest approved write to have conclusively installed the
// observed digest. The caller must still authorize and rehash both raw artifacts.
func (s *PGStore) FindTerminalConfigBaselineArtifact(ctx context.Context, actor TerminalConfigActor, deviceID string, targetKey, observed []byte) (string, error) {
	if !configID(deviceID, 100) || !configDigest(targetKey) || !configDigest(observed) {
		return "", ErrTerminalConfigNotFound
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	action := "config.preview.read"
	if rbacRequestAction(ctx, "config") == "config.preview" {
		action = "config.preview"
	}
	_, _, err = configAuthority(ctx, tx, actor, action)
	if err != nil {
		return "", err
	}
	if _, err := configRBACAction(ctx, tx, actor.UserID, action, []string{deviceID}); err != nil {
		return "", err
	}
	info, err := readConfigDevice(ctx, tx, deviceID)
	if err != nil {
		return "", err
	}
	if _, err := configRBACAction(ctx, tx, actor.UserID, "device.read", []string{deviceID}); err != nil {
		return "", err
	}
	scopeSHA, err := configDeviceScopeHash(info)
	if err != nil {
		return "", err
	}
	var id, op, state string
	var safeTarget TerminalConfigPreviewTarget
	var snapshot, expected, receipt []byte
	err = tx.QueryRowContext(ctx, `WITH latest AS (
		SELECT id,task_id,device_id,op,state,phase_seq FROM ops.terminal_config_attempts WHERE device_id=$1 AND target_key=$2 AND `+
		configPossibleWrite+` ORDER BY created_at DESC,id DESC LIMIT 1
	) SELECT COALESCE(c.spec->>'artifact_id',''),a.op,a.state,t.scope_snapshot,t.target_sha256,r.observed_sha256
	FROM latest a JOIN ops.terminal_config_targets t ON t.task_id=a.task_id AND t.device_id=a.device_id
	JOIN ops.terminal_config_tasks c ON c.id=a.task_id
	LEFT JOIN ops.terminal_config_receipts r ON r.attempt_id=a.id AND r.seq=a.phase_seq`, deviceID, targetKey).
		Scan(&id, &op, &state, &snapshot, &expected, &receipt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrTerminalConfigNotFound
	}
	if err != nil {
		return "", err
	}
	if err := json.Unmarshal(snapshot, &safeTarget); err != nil {
		return "", err
	}
	if op != "apply" || !configBusinessApplied(state) || !canonicalAccountUUID(id) ||
		!bytes.Equal(scopeSHA, safeTarget.ScopeSHA256) || !bytes.Equal(expected, observed) || !bytes.Equal(receipt, observed) {
		return "", ErrTerminalConfigNotFound
	}
	return id, tx.Commit()
}
