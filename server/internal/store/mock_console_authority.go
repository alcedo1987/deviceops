package store

import (
	"encoding/hex"
	"slices"
)

// ConsoleFixtureAuthority exposes explicit action data for the in-memory
// console fixtures. Their account setup predates the PostgreSQL RBAC schema.
func (*MockStore) ConsoleFixtureAuthority(user *User, options RBACAuthorityOptions) RBACAuthorityView {
	view := RBACAuthorityView{
		Version: 1, Capabilities: []string{}, Scopes: make(map[string]RBACAuthorityScope),
	}
	if user == nil || user.PrincipalKind != PrincipalHuman || user.ShareScope != nil {
		return view
	}
	global := user.ScopeMode == ScopeGlobal
	partitions := make([]UserLabelGrant, 0, len(user.LabelGrants))
	for _, grant := range user.LabelGrants {
		partitions = append(partitions, UserLabelGrant{Key: grant.Key, Value: grant.Value})
	}
	for action, definition := range rbacActions {
		if definition.reserved || !options.includes(action, jarvisDraftGate{}) {
			continue
		}
		self := definition.resource == RBACResourceAccount
		if !self && (!slices.Contains(definition.roles, user.Role) ||
			!global && (definition.requiresGlobal || len(user.LabelGrants) == 0)) {
			continue
		}
		view.Capabilities = append(view.Capabilities, action)
		scope := RBACAuthorityScope{Global: !self && global, Nodes: []RBACAuthorityNode{}, Partitions: []UserLabelGrant{}}
		if !self && !global {
			scope.Partitions = partitions
		}
		view.Scopes[action] = scope
	}
	slices.Sort(view.Capabilities)
	view.ManagementEnabled = options.Management
	view.RoleCatalogRead = view.Scopes["role.manage"].Global
	digest := hashRBACProjection(user.ID, "mock-console", nil, nil)
	view.Digest = hex.EncodeToString(digest[:])
	return view
}
