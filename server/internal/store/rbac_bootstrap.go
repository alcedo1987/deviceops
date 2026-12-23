package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrRBACLastAdmin means a change would leave no protected global human administrator.
var ErrRBACLastAdmin = errors.New("RBAC requires an effective global human administrator")

// requireActiveGlobalAdmin checks this invariant under the caller's authority
// lock. The obsolete users.role and scope_mode fields cannot satisfy it.
func requireActiveGlobalAdmin(ctx context.Context, tx *sql.Tx) error {
	var valid bool
	err := tx.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM iam.rbac_bindings b JOIN iam.rbac_roles r ON r.id=b.role_id
			WHERE r.builtin_key=$1) = 1
		AND EXISTS (SELECT 1 FROM iam.users u
			JOIN iam.rbac_bindings b ON b.user_id=u.id AND b.selector='global'
			JOIN iam.rbac_roles r ON r.id=b.role_id AND r.builtin_key=$1 AND r.retired_at IS NULL
			WHERE u.id=$2 AND u.principal_kind='human' AND u.service_target='' AND u.rbac_disabled_at IS NULL
			AND (SELECT count(*) FROM iam.rbac_role_actions ra JOIN iam.rbac_actions a ON a.action=ra.action
				WHERE ra.role_id=r.id AND NOT a.custom_assignable AND NOT a.reserved
				AND a.action IN ('role.manage','membership.manage')) = 2)`,
		RBACProtectedRoleKey, RBACProtectedUserID).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return ErrRBACLastAdmin
	}
	return nil
}

func bootstrapRBAC(ctx context.Context, tx *sql.Tx) (string, error) {
	if err := seedRBACActions(ctx, tx); err != nil {
		return "", fmt.Errorf("seed RBAC actions: %w", err)
	}
	adminLog, err := seedAdminUser(ctx, tx)
	if err != nil {
		return "", err
	}
	if adminLog != "" {
		if _, err := tx.ExecContext(ctx, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector)
			SELECT $2,id,'global' FROM iam.rbac_roles WHERE builtin_key=$1 AND retired_at IS NULL`,
			RBACProtectedRoleKey, RBACProtectedUserID); err != nil {
			return "", fmt.Errorf("bind initial RBAC administrator: %w", err)
		}
		if err := bumpRBACVersion(ctx, tx); err != nil {
			return "", err
		}
	}
	if err := requireActiveGlobalAdmin(ctx, tx); err != nil {
		return "", fmt.Errorf("verify RBAC administrator: %w", err)
	}
	return adminLog, nil
}
