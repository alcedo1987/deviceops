package store

import (
	"context"
	"database/sql"
	"slices"

	"github.com/lib/pq"
)

// Read only the changed device's effective project and leading contiguous
// path, as evaluated by the reporting/authorization projection.
func readEnrollmentMemberships(ctx context.Context, tx *sql.Tx, deviceID string) (map[string][]LabelValue, error) {
	rows, err := tx.QueryContext(ctx, `SELECT project_id,path_keys,path_values
		FROM reporting.device_organization_memberships_v WHERE device_id=$1`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	memberships := make(map[string][]LabelValue)
	for rows.Next() {
		var project string
		var keys, values []string
		if err := rows.Scan(&project, pq.Array(&keys), pq.Array(&values)); err != nil {
			return nil, err
		}
		if len(keys) != len(values) {
			return nil, ErrRBACPolicyUnavailable
		}
		path := make([]LabelValue, len(keys))
		for i, key := range keys {
			path[i] = LabelValue{Key: key, Value: values[i]}
		}
		memberships[project] = path
	}
	return memberships, rows.Err()
}

// A new member does not invalidate historical observations. Replacing a
// member's old effective path does; extending it only does if an existing
// exact grant used the old path. Must run under withRBACMutation, in the same
// transaction as the label write and before its one version bump.
// A nil accumulator signals a caller that has already guaranteed a new device.
func recordEnrollmentMembershipShrink(ctx context.Context, tx *sql.Tx, deviceID string, before map[string][]LabelValue, shrank *bool) error {
	if shrank == nil || *shrank || len(before) == 0 {
		return nil
	}
	after, err := readEnrollmentMemberships(ctx, tx, deviceID)
	if err != nil {
		return err
	}
	for project, old := range before {
		path, exists := after[project]
		if !exists || len(path) < len(old) || !slices.Equal(old, path[:len(old)]) {
			*shrank = true
			return nil
		}
		if len(path) == len(old) {
			continue
		}
		// Membership in a subtree remains valid on extension. An exact
		// selector, however, matches the complete path, including roots.
		node := OrganizationNodeID(project, old)
		var exact bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM iam.rbac_bindings b
			JOIN iam.users u ON u.id=b.user_id AND u.rbac_disabled_at IS NULL
			JOIN iam.rbac_roles r ON r.id=b.role_id AND r.retired_at IS NULL
			JOIN iam.rbac_role_actions a ON a.role_id=r.id AND a.action IN ('device.read','device.organization.read')
			WHERE b.selector='device_node' AND NOT b.descendants AND b.project_id=$1 AND b.node_id=$2
		)`, project, node).Scan(&exact)
		if err != nil {
			return err
		}
		if exact {
			*shrank = true
			return nil
		}
	}
	return nil
}
