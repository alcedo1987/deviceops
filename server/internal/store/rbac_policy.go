package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/lib/pq"
)

var ErrRBACPolicyUnavailable = errors.New("rbac policy unavailable")
var ErrRBACRouteUnregistered = errors.New("rbac route unregistered")

// RBACDecision describes only authorization. An allow has no response status.
type RBACDecision struct {
	Allowed bool
	Status  int
}

var rbacAllow = RBACDecision{Allowed: true}

func rbacDeny(status int) RBACDecision { return RBACDecision{Status: status} }

type RBACPolicyRequest struct {
	Route  RBACRouteKey
	Family RBACRouteFamily
}

// evaluateRBACRoute applies enforce admission to a canonical human route.
// The domain resolver must still check any resource from a row or body.
func evaluateRBACRoute(ctx context.Context, tx *sql.Tx, route RBACRoute, userID string, deviceIDs []string) (RBACDecision, error) {
	if route.Resolver == RBACResolveCarrier || route.Resolver == RBACResolveTyped || route.Resolver == RBACResolveDashboardShare {
		return rbacDeny(403), nil
	}
	state, err := readRBACActionState(ctx, tx, userID, route.Action)
	if err != nil {
		return rbacDeny(503), err
	}
	if !state.activeHuman {
		return rbacDeny(401), nil
	}
	if state.emergencyReadOnly && route.SideEffectKind == RBACEffectSettlement {
		// Only signed evidence for an already reserved operation reaches this
		// route. Its owner continues to verify the grant, equipment and receipt.
		state.available = !state.definition.reserved
	} else if state.emergencyReadOnly && route.Write && route.Resolver != RBACResolveSelf {
		return rbacDeny(403), nil
	}
	if !state.available {
		return rbacDeny(403), nil
	}
	if len(deviceIDs) == 0 && (route.Resolver == RBACResolveCollection || route.Resolver == RBACResolveObject) {
		capability, err := state.capability(ctx, tx)
		if err != nil {
			return rbacDeny(503), err
		}
		if capability.Allowed {
			return rbacAllow, nil
		}
		return rbacDeny(403), nil
	}
	if route.Resolver == RBACResolveDevice && len(deviceIDs) != 1 {
		return rbacDeny(503), ErrRBACPolicyUnavailable
	}
	authority, err := state.authority(ctx, tx, deviceIDs)
	if err != nil {
		return rbacDeny(503), err
	}
	if authority.Allowed {
		return rbacAllow, nil
	}
	if len(deviceIDs) > 0 && len(state.bindings) > 0 {
		return rbacDeny(404), nil
	}
	return rbacDeny(403), nil
}

type rbacPrincipal struct {
	kind, serviceTarget string
	disabled            bool
}

func readRBACPrincipal(ctx context.Context, tx *sql.Tx, id string) (rbacPrincipal, error) {
	var p rbacPrincipal
	err := tx.QueryRowContext(ctx, `SELECT principal_kind,service_target,rbac_disabled_at IS NOT NULL
		FROM iam.users WHERE id=$1`, id).Scan(&p.kind, &p.serviceTarget, &p.disabled)
	return p, err
}

type rbacBinding struct {
	selector, project, node, roleID string
	id, grantGeneration, builtin    string
	descendants, action             bool
}

func readRBACBindings(ctx context.Context, tx *sql.Tx, route RBACRoute, user, _ string) ([]rbacBinding, error) {
	definition, ok := rbacActions[route.Action]
	if !ok || definition.resource != route.Resource || definition.custom != route.CustomAssignable {
		return nil, errRBACRegistryDrift
	}
	var kind RBACResourceKind
	var effect RBACSideEffectKind
	var custom, reserved bool
	err := tx.QueryRowContext(ctx, `SELECT resource_kind,custom_assignable,side_effect_kind,reserved FROM iam.rbac_actions WHERE action=$1`,
		route.Action).Scan(&kind, &custom, &effect, &reserved)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (kind != definition.resource || custom != definition.custom ||
		effect != definition.sideEffectKind || reserved != definition.reserved) {
		return nil, errRBACRegistryDrift
	}
	if err != nil || reserved {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT b.selector,b.project_id,b.node_id,b.descendants,b.role_id::text,
			b.id::text,a.grant_generation::text,COALESCE(r.builtin_key,'')
		FROM iam.rbac_bindings b JOIN iam.rbac_roles r ON r.id=b.role_id AND r.retired_at IS NULL
		JOIN iam.rbac_role_actions a ON a.role_id=r.id AND a.action=$2
		WHERE b.user_id=$1`, user, route.Action)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var bindings []rbacBinding
	for rows.Next() {
		var b rbacBinding
		var builtIn string
		if err := rows.Scan(&b.selector, &b.project, &b.node, &b.descendants, &b.roleID, &b.id, &b.grantGeneration, &builtIn); err != nil {
			return nil, err
		}
		if !rbacStoredBindingValid(user, builtIn, b, definition) {
			return nil, errRBACRegistryDrift
		}
		if b.selector == "device_node" && (definition.requiresGlobal || route.requireGlobal) {
			continue
		}
		b.action = true
		bindings = append(bindings, b)
	}
	return bindings, rows.Err()
}

func rbacStoredBindingValid(user, builtIn string, binding rbacBinding, action rbacAction) bool {
	if builtIn == RBACProtectedRoleKey {
		return user == RBACProtectedUserID && binding.selector == "global" &&
			binding.project == "" && binding.node == "" && !binding.descendants && protectedRBACAction(action)
	}
	switch {
	case builtIn != "" || !action.custom || action.reserved:
		return false
	case binding.selector == "global":
		return binding.project == "" && binding.node == "" && !binding.descendants
	case binding.selector == "device_node":
		return validRBACDeviceNode(binding.project, binding.node)
	default:
		return false
	}
}

func hasGlobalRBACBinding(bindings []rbacBinding) bool {
	return slices.ContainsFunc(bindings, func(binding rbacBinding) bool {
		return binding.action && binding.selector == "global"
	})
}

type rbacDeviceTarget struct {
	id     string
	labels map[string]string
}

func readRBACDeviceTargets(ctx context.Context, tx *sql.Tx, ids []string) ([]rbacDeviceTarget, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT d.id,
			COALESCE((SELECT jsonb_object_agg(dl.key,dl.value) FROM fleet.device_labels dl WHERE dl.device_id=d.id),'{}'::jsonb)
		FROM fleet.devices d WHERE d.id=ANY($1::text[])`, pq.Array(ids))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []rbacDeviceTarget
	for rows.Next() {
		var target rbacDeviceTarget
		var labels []byte
		if err := rows.Scan(&target.id, &labels); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(labels, &target.labels); err != nil {
			return nil, err
		}
		result = append(result, target)
	}
	return result, rows.Err()
}

func readRBACOrganization(ctx context.Context, tx *sql.Tx, bindings []rbacBinding, targets []rbacDeviceTarget) (organizationSnapshot, error) {
	if !slices.ContainsFunc(bindings, func(b rbacBinding) bool { return b.selector == "device_node" }) {
		return organizationSnapshot{}, nil
	}
	projects, err := readOrganizationProjects(ctx, tx)
	if err != nil {
		return organizationSnapshot{}, err
	}
	dimensions, err := readOrganizationDimensions(ctx, tx)
	if err != nil {
		return organizationSnapshot{}, err
	}
	paths, err := readOrganizationPaths(ctx, tx)
	if err != nil {
		return organizationSnapshot{}, err
	}
	records := make([]organizationDeviceRecord, 0, len(targets))
	for _, target := range targets {
		records = append(records, organizationDeviceRecord{device: device.Device{ID: target.id}, labels: target.labels})
	}
	return projectOrganizationSnapshot(projects, dimensions, paths, records, OrganizationScope{Global: true}), nil
}

// Combine only complete action/selector grants. In a multi-target operation
// each target needs at least one matching pair; role capabilities and paths
// are never flattened into independent unions.
func rbacBindingsAllow(bindings []rbacBinding, targets []rbacDeviceTarget, org organizationSnapshot) bool {
	if hasGlobalRBACBinding(bindings) {
		return true
	}
	if len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		found := false
		for _, b := range bindings {
			if !b.action || b.selector != "device_node" {
				continue
			}
			entry := org.nodes[b.node]
			membership, hasProject := org.memberships[target.id][b.project]
			if entry == nil || !entry.node.PolicyBindable || entry.node.ProjectID != b.project || !hasProject {
				continue
			}
			path := entry.node.Path
			if rbacPathIncludes(path, membership.Path, b.descendants) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
