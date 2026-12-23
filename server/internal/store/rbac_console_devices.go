package store

import (
	"context"
	"database/sql"
	"slices"
)

// ReadConsoleDeviceActions projects each visible device independently, with
// one batch of device labels and one organization snapshot for the page.
func (s *PGStore) ReadConsoleDeviceActions(ctx context.Context, userID string, deviceIDs, actions []string) (map[string][]string, error) {
	out := make(map[string][]string, len(deviceIDs))
	if len(deviceIDs) == 0 {
		return out, nil
	}
	err := s.readScopeAuthorization(ctx, func(ctx context.Context, tx *sql.Tx) error {
		p, err := readRBACPrincipal(ctx, tx, userID)
		if err != nil {
			return err
		}
		if p.disabled || p.kind != PrincipalHuman || p.serviceTarget != "" {
			return ErrAuthTokenNotFound
		}
		var readOnly bool
		err = tx.QueryRowContext(ctx, "SELECT emergency_read_only FROM iam.rbac_authority WHERE id=1").Scan(&readOnly)
		if err != nil {
			return err
		}
		if err := checkRBACActionRegistry(ctx, tx); err != nil {
			return err
		}
		bindings, err := readRBACSubjectActions(ctx, tx, userID)
		if err != nil {
			return err
		}
		eligible := make([]string, 0, len(actions))
		scopeBindings := slices.Clone(bindings["device.read"])
		for _, action := range actions {
			d, known := rbacActions[action]
			if !known {
				return ErrRBACPolicyUnavailable
			}
			if d.reserved || len(bindings[action]) == 0 || readOnly && d.sideEffectKind != RBACEffectRead {
				continue
			}
			eligible = append(eligible, action)
			scopeBindings = append(scopeBindings, bindings[action]...)
		}
		slices.Sort(eligible)
		targets, err := readRBACDeviceTargets(ctx, tx, deviceIDs)
		if err != nil {
			return err
		}
		org, err := readRBACOrganization(ctx, tx, scopeBindings, targets)
		if err != nil {
			return err
		}
		for i, target := range targets {
			exact := targets[i : i+1]
			if !rbacBindingsAllow(bindings["device.read"], exact, org) {
				continue
			}
			allowed := []string{}
			for _, action := range eligible {
				if rbacBindingsAllow(bindings[action], exact, org) {
					allowed = append(allowed, action)
				}
			}
			out[target.id] = allowed
		}
		return nil
	})
	return out, err
}
