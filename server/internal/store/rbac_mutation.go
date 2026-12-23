package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"

	"github.com/QF1987/terminal-agent-go/internal/authbarrier"
)

// withRBACMutation serializes writers in advisory, process, then row order.
// A management request passes the existing lease in ctx. Direct callers obtain
// one here. The callback uses the transaction on the advisory lock connection.
func withRBACMutation(ctx context.Context, db *sql.DB, run func(*sql.Tx) error) error {
	var result error
	err := withPGScopeAuthorityContext(ctx, db, true, func(held context.Context, conn *sql.Conn) {
		defer authbarrier.BeginMutation()()
		tx, err := conn.BeginTx(held, nil)
		if err != nil {
			result = err
			return
		}
		defer tx.Rollback()
		var version int64
		if err := tx.QueryRowContext(held, `SELECT authz_version FROM iam.rbac_authority WHERE id=1 FOR UPDATE`).Scan(&version); err != nil {
			result = fmt.Errorf("lock RBAC authority: %w", err)
			return
		}
		if err := run(tx); err != nil {
			result = err
			return
		}
		result = tx.Commit()
	})
	if err != nil {
		return err
	}
	return result
}

func bumpRBACVersion(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	return err
}

func (s *PGStore) withRBACGroupingTx(ctx context.Context, run func(*sql.Tx, *bool) error) error {
	return withRBACMutation(ctx, s.db, func(tx *sql.Tx) error {
		if err := requireRBACAuthorityWritable(ctx, tx); err != nil {
			return err
		}
		var changed bool
		if err := run(tx, &changed); err != nil {
			return err
		}
		if changed {
			return bumpRBACVersion(ctx, tx)
		}
		return nil
	})
}

func accumulateSQLChange(changed *bool, exec func(context.Context, string, ...any) (sql.Result, error), ctx context.Context, query string, args ...any) error {
	result, err := exec(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil {
		*changed = *changed || n > 0
	}
	return err
}

func requireRBACAuthorityWritable(ctx context.Context, tx *sql.Tx) error {
	var enabled bool
	if err := tx.QueryRowContext(ctx, `SELECT emergency_read_only FROM iam.rbac_authority WHERE id=1`).Scan(&enabled); err != nil {
		return err
	}
	if enabled {
		return ErrRBACEmergencyReadOnly
	}
	return nil
}

func (s *PGStore) SetRBACEmergencyReadOnly(ctx context.Context, req RBACMutationRequest, enabled bool) (RBACMutationReceipt, error) {
	route := rbacMutationRoute{method: "PUT", path: rbacMutationPath + "/emergency-read-only",
		operation: rbacEmergencyReadOnlyOperation, action: "role.manage", status: 200}
	body := struct {
		Enabled bool `json:"enabled"`
	}{enabled}
	digest, err := rbacCanonicalMutation(route, req.ExpectedAuthzVersion, body)
	if err != nil {
		return RBACMutationReceipt{}, err
	}
	return s.mutateRBAC(ctx, req, route, body, nil, func(tx *sql.Tx) (rbacMutationChange, error) {
		var version int64
		err := tx.QueryRowContext(ctx, `SELECT iam.set_rbac_emergency_read_only($1,$2,$3,$4,$5,$6)`,
			req.ActorUserID, hex.EncodeToString(req.SessionDigest[:]), req.ExpectedAuthzVersion, enabled, req.RequestID, digest[:]).Scan(&version)
		return rbacMutationChange{subjectRef: "authority", auditedVersion: version}, err
	})
}

func requireUnprotectedRBACUser(ctx context.Context, tx *sql.Tx, id string) error {
	var protected bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM iam.rbac_bindings b
		JOIN iam.rbac_roles r ON r.id=b.role_id WHERE b.user_id=$1 AND r.builtin_key=$2)`, id, RBACProtectedRoleKey).Scan(&protected)
	if err != nil {
		return err
	}
	if protected {
		return ErrRBACLastAdmin
	}
	return nil
}

func setRBACUserDisabledTx(ctx context.Context, tx *sql.Tx, id string, disabled bool) (int64, error) {
	if err := requireUnprotectedRBACUser(ctx, tx, id); err != nil {
		return 0, err
	}
	var revision int64
	err := tx.QueryRowContext(ctx, `UPDATE iam.users SET rbac_disabled_at=CASE WHEN $2 THEN clock_timestamp() END,
		rbac_revision=rbac_revision+1 WHERE id=$1 RETURNING rbac_revision`, id, disabled).Scan(&revision)
	if err != nil || !disabled {
		return revision, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE iam.auth_tokens SET revoked_at=statement_timestamp(),
		expires_at=LEAST(expires_at,statement_timestamp())
		WHERE user_id=$1 AND session_id IS NOT NULL AND revoked_at IS NULL`, id); err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM iam.auth_tokens WHERE user_id=$1 AND session_id IS NULL`, id)
	return revision, err
}

type RBACMemberStatusInput struct {
	ExpectedRevision int64 `json:"expected_revision,string"`
	Disabled         bool  `json:"disabled"`
}

func (s *PGStore) SetRBACMemberDisabled(ctx context.Context, req RBACMutationRequest, id string, in RBACMemberStatusInput) (RBACMutationReceipt, error) {
	segment, valid := RBACMemberRouteID(id)
	if !valid || in.ExpectedRevision <= 0 {
		return RBACMutationReceipt{}, ErrRBACMutationInvalid
	}
	return s.mutateRBAC(ctx, req, orgMutationRoute("PATCH", "rbac.member.status", "/members/"+segment+"/status", 200), in,
		func(tx *sql.Tx) error {
			return readRBACHumanTarget(ctx, tx, id, false, true)
		}, func(tx *sql.Tx) (rbacMutationChange, error) {
			var revision int64
			var disabled bool
			err := tx.QueryRowContext(ctx, `SELECT rbac_revision,rbac_disabled_at IS NOT NULL
				FROM iam.users WHERE id=$1 AND principal_kind='human' FOR UPDATE`, id).Scan(&revision, &disabled)
			if err != nil {
				return rbacMutationChange{}, rbacNotFound(err)
			}
			if revision != in.ExpectedRevision {
				return rbacMutationChange{}, ErrRBACMutationConflict
			}
			if disabled == in.Disabled {
				return rbacMutationChange{subjectRef: id, unchanged: true}, nil
			}
			next, err := setRBACUserDisabledTx(ctx, tx, id, in.Disabled)
			return rbacMutationChange{subjectRef: id, auditRef: rbacMembershipAuditRef(id), changesAuthorization: true,
				before: &rbacAuditState{Revision: revision, Disabled: &disabled},
				after:  &rbacAuditState{Revision: next, Disabled: &in.Disabled}}, err
		})
}

// SetUserRBACDisabled is for a trusted caller with its own authorization. The
// ordinary management API uses SetRBACMemberDisabled to record the actor.
func (s *PGStore) SetUserRBACDisabled(ctx context.Context, id string, disabled bool) error {
	return rbacMutationError(withRBACMutation(ctx, s.db, func(tx *sql.Tx) error {
		if err := requireRBACAuthorityWritable(ctx, tx); err != nil {
			return err
		}
		before, wasDisabled, err := readPrincipalForChange(ctx, tx, id)
		if err != nil || wasDisabled == disabled {
			return err
		}
		if _, err := setRBACUserDisabledTx(ctx, tx, id, disabled); err != nil {
			return err
		}
		return finishPrincipalChange(ctx, tx, before, wasDisabled)
	}))
}

// DeleteRBACUser uses the same invariant as role and suspension writes. The
// account foreign keys remove live data and leave historical audit rows intact.
func (s *PGStore) DeleteRBACUser(ctx context.Context, id string) error {
	return rbacMutationError(withRBACMutation(ctx, s.db, func(tx *sql.Tx) error {
		if err := requireRBACAuthorityWritable(ctx, tx); err != nil {
			return err
		}
		before, disabled, err := readPrincipalForChange(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := requireUnprotectedRBACUser(ctx, tx, id); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM iam.users WHERE id=$1`, id); err != nil {
			return err
		}
		return finishPrincipalChange(ctx, tx, before, disabled)
	}))
}
