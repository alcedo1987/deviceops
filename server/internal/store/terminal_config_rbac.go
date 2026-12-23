package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/lib/pq"
)

// Store calls that already hold the request's Scope lease use its connection
// instead of reserving another one. Direct/background callers keep the
// respective pre-existing Scope ownership rules.
func beginDomainScopeTx(ctx context.Context, db *sql.DB, opts *sql.TxOptions) (*sql.Tx, error) {
	if lease, ok := ctx.Value(scopeLeaseKey{}).(*scopeLease); ok && lease.db == db && lease.active.Load() {
		return lease.conn.BeginTx(ctx, opts)
	}
	return db.BeginTx(ctx, opts)
}

func configRBACAction(ctx context.Context, tx *sql.Tx, userID, action string, devices []string) (RBACActionAuthority, error) {
	authority, err := ReadRBACActionAuthorityTx(ctx, tx, userID, action, devices)
	if err != nil {
		return authority, err
	}
	if !authority.Allowed {
		if len(devices) != 0 {
			return authority, ErrTerminalConfigNotFound
		}
		return authority, ErrTerminalConfigForbidden
	}
	if authority.Version <= 0 {
		return authority, ErrRBACPolicyUnavailable
	}
	return authority, nil
}

type configRBACSnapshot struct {
	Format  string
	Version int64
	Actions []configRBACActionStamp
}

type configRBACActionStamp struct {
	Action string
	Digest [32]byte
}

func configOperationAuthority(ctx context.Context, tx *sql.Tx, userID, operation string, devices []string) ([]byte, error) {
	actions := []string{"device.read", "config.confirm", "config.preview", "config.preview.read"}
	switch operation {
	case "apply":
	case "preview":
		actions = []string{"device.read", "config.preview"}
	case "rollback":
		actions = []string{"device.read", "config.rollback"}
	default:
		return nil, ErrTerminalConfigInvalid
	}
	snapshot := configRBACSnapshot{Format: "terminal-config-rbac-v1"}
	for _, action := range actions {
		authority, err := configRBACAction(ctx, tx, userID, action, devices)
		if err != nil {
			return nil, err
		}
		if snapshot.Version != 0 && snapshot.Version != authority.Version {
			return nil, ErrRBACPolicyUnavailable
		}
		snapshot.Version = authority.Version
		snapshot.Actions = append(snapshot.Actions, configRBACActionStamp{action, authority.Digest})
	}
	return configHash(snapshot)
}

func configPreviewDeviceIDs(spec TerminalConfigPreviewSpec) []string {
	ids := make([]string, 0, len(spec.Targets))
	for _, row := range spec.Targets {
		ids = append(ids, row.DeviceID)
	}
	return ids
}

func freezeConfigAttemptAuthority(ctx context.Context, tx *sql.Tx, attempt string, digest []byte) error {
	if digest == nil {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO ops.terminal_config_attempt_authority(attempt_id,authority_sha256)
		VALUES($1,$2)`, attempt, digest)
	return err
}

func matchConfigAttemptAuthority(ctx context.Context, tx *sql.Tx, attempt TerminalConfigAttempt) error {
	var frozen []byte
	err := tx.QueryRowContext(ctx, `SELECT authority_sha256 FROM ops.terminal_config_attempt_authority
		WHERE attempt_id=$1`, attempt.ID).Scan(&frozen)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrTerminalConfigForbidden
	}
	if err != nil {
		return err
	}
	devices := []string{attempt.DeviceID}
	if attempt.Op == "apply" {
		// Confirmation seals the whole task roster, including unsupported
		// targets. Recheck the same set before each delivery.
		err := tx.QueryRowContext(ctx, `SELECT ARRAY(SELECT device_id FROM ops.terminal_config_targets
			WHERE task_id=$1 ORDER BY device_id)`, attempt.TaskID).Scan(pq.Array(&devices))
		if err != nil {
			return err
		}
		if !slices.Contains(devices, attempt.DeviceID) {
			return ErrTerminalConfigForbidden
		}
	}
	current, err := configOperationAuthority(ctx, tx, attempt.ActorID, attempt.Op, devices)
	if err != nil {
		return err
	}
	if !bytes.Equal(frozen, current) {
		return ErrTerminalConfigForbidden
	}
	return nil
}
