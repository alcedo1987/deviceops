package store

import (
	"slices"
	"strings"
	"testing"
)

func TestRBACPolicyRegistryCoverage(t *testing.T) {
	// Pin representative exact route/resolver pairs from the tracked router,
	// C-1/2/4/5/7/8 parsers and separate carrier.
	for _, f := range []struct {
		method, path, action string
		family               RBACRouteFamily
		resolver             RBACResourceResolver
	}{
		{"GET", "/api/v1/ops/devices", "device.read", RBACFamilyDevice, RBACResolveCollection},
		{"GET", "/api/v1/ops/devices/{device_id}/stats", "device.monitor.read", RBACFamilyDevice, RBACResolveDevice},
		{"GET", "/api/v1/ops/devices/{device_id}/terminal/network", "device.read", RBACFamilyDevice, RBACResolveDevice},
		{"GET", "/api/v1/ops/catalog/file-download", "file.read", RBACFamilyCatalog, RBACResolveObject},
		{"GET", "/api/v1/files/{file_id}/torrent", "file.distribution", RBACFamilyCatalog, RBACResolveCarrier},
		{"GET", "/api/v1/ops/releases/{task_id}/batches/{batch_id}/attendance", "release.read", RBACFamilyRelease, RBACResolveObject},
		{"POST", "/api/v1/ops/enrollments/approve", "enrollment.approve", RBACFamilyEnrollment, RBACResolveObject},
		{"GET", "/remote-desktop/sessions/{session_id}/connection", "remote_desktop.connection", RBACFamilyRemote, RBACResolveCarrier},
		{"POST", "/api/v1/ops/jarvis/recovery/{id}/health", "governance.recovery.write", RBACFamilyGovernance, RBACResolveObject},
		{"GET", "/api/v1/ops/devices/{device_id}/terminal-file-listings/{listing_id}", "terminal_file.listing.read", RBACFamilyTerminalFile, RBACResolveDevice},
		{"GET", "/api/v1/ops/terminal-file-pulls/{pull_id}/download", "terminal_file.content.read", RBACFamilyTerminalFile, RBACResolveObject},
		{"DELETE", "/api/v1/ops/terminal-file-pulls/{pull_id}", "terminal_file.delete", RBACFamilyTerminalFile, RBACResolveObject},
		{"GET", "/api/v1/ops/catalog/terminal-policy-audit", "terminal_policy.read", RBACFamilyPolicy, RBACResolveGlobal},
		{"GET", "/api/v1/ops/devices/{device_id}/terminal-file-pull-policies", "terminal_policy.applicable.read", RBACFamilyPolicy, RBACResolveDevice},
		{"POST", "/api/v1/ops/auth/password", "account.password.change", RBACFamilyAccount, RBACResolveSelf},
		{"DELETE", "/api/v1/ops/auth/sessions/{session_id}", "account.session.revoke", RBACFamilyAccount, RBACResolveSelf},
		{"POST", "/dashboard/logout", "account.session.revoke", RBACFamilyAccount, RBACResolveSelf},
		{"POST", "/api/v1/auth/logout", "account.session.revoke", RBACFamilyAccount, RBACResolveSelf},
		{"POST", "/api/v1/ops/setup/sessions/approve", "setup.approve", RBACFamilySetup, RBACResolveObject},
		{"POST", "/setup/api/redeem", "setup.boundary", RBACFamilySetup, RBACResolveCarrier},
		{"GET", "/api/v1/ops/config-deployments/previews/{preview_id}", "config.preview.read", RBACFamilyConfig, RBACResolveObject},
		{"POST", "/api/v1/ops/config-deployments/{task_id}/targets/{device_id}/rollback", "config.rollback", RBACFamilyConfig, RBACResolveObject},
		{"POST", "/api/v1/ops/jarvis/agent/threads/{thread_id}/queries", "agent.thread.write", RBACFamilyAgent, RBACResolveObject},
		{"GET", "/api/v1/ops/jarvis/agent/threads/{thread_id}/turns", "agent.thread.read", RBACFamilyAgent, RBACResolveObject},
		{"POST", "/api/v1/ops/jarvis/buddy/query", "agent.tool.read", RBACFamilyAgent, RBACResolveObject},
		{"POST", "/api/v1/dashboard/share", "", RBACFamilyRelease, RBACResolveDashboardShare},
		{"GET", "/api/v1/ops/jarvis/agent/threads/{thread_id}/runs/{run_id}/stream", "agent.thread.read", RBACFamilyAgent, RBACResolveObject},
		{"POST", "/jarvis-agent-worker/v1/tool-read", "agent.worker", RBACFamilyAgent, RBACResolveCarrier},
	} {
		got, ok := rbacRoutes[RBACRouteKey{f.method, f.path}]
		if !ok || got.Action != f.action || got.Family != f.family || got.Resolver != f.resolver {
			t.Errorf("%s %s: %+v", f.method, f.path, got)
		}
	}
	for _, action := range []string{"role.manage", "membership.manage"} {
		def := rbacActions[action]
		if def.custom || def.resource != RBACResourceGlobal || !protectedRBACAction(def) {
			t.Errorf("unsafe management action %s: %+v", action, def)
		}
	}
	for _, retired := range []RBACRouteKey{
		{"POST", "/api/v1/ops/auth/logout"},
		{"POST", "/api/v1/ops/batch/reboot"},
		{"POST", "/api/v1/ops/auth/grant"}, {"POST", "/api/v1/ops/auth/revoke"},
		{"POST", "/api/v1/ops/catalog/user-grants"}, {"POST", "/api/v1/ops/catalog/user-revoke"},
		{"POST", "/api/v1/ops/devices/{device_id}/firmware/upgrade"},
	} {
		if _, ok := rbacRoutes[retired]; ok {
			t.Errorf("obsolete route in explicit authorization registry: %v", retired)
		}
	}
	if _, ok := rbacRoutes[RBACRouteKey{"GET", "/api/v1/ops/devices/synthetic-device"}]; ok {
		t.Fatal("unchecked concrete path unexpectedly resolved to a trusted pattern")
	}
	otaActions := []string{"ota.read", "ota.artifact.publish", "ota.artifact.revoke", "ota.job.preview", "ota.job.create", "ota.stop",
		"ota.apply.request", "ota.apply.approve", "ota.reboot.request", "ota.reboot.approve", "ota.recover.request", "ota.recover.approve"}
	for _, action := range otaActions {
		def := rbacActions[action]
		if def.resource != RBACResourceOTA || !def.custom || len(def.roles) != 0 {
			t.Errorf("unexpected default OTA grant for %s: %+v", action, def)
		}
	}
	for action := range rbacActions {
		if strings.HasPrefix(action, "ota.") && !slices.Contains(otaActions, action) ||
			strings.HasPrefix(action, "mole.") && !slices.Contains([]string{"mole.read", "mole.process.read", "mole.process.manage"}, action) {
			t.Errorf("unregistered future action: %s", action)
		}
		if rbacActions[action].delegatedRead != (action == "terminal_file.listing.read") {
			t.Errorf("unexpected delegated-read capability for %s", action)
		}
	}
	listing := RBACRouteKey{"GET", "/api/v1/ops/devices/{device_id}/terminal-file-listings/{listing_id}"}
	for key, route := range rbacRoutes {
		if route.AllowDelegatedRead != (key == listing) {
			t.Errorf("unexpected delegated read on %+v", key)
		}
	}
	if route := rbacRoutes[listing]; route.Write || !route.CustomAssignable || !slices.Equal(route.Roles, []string{"admin", "operator"}) {
		t.Errorf("listing changed its built-in role boundary: %+v", route)
	}
	routes := RBACRoutes()
	for i := range routes {
		if len(routes[i].Roles) != 0 {
			routes[i].Roles[0] = "not-a-role"
			if rbacRoutes[routes[i].Key].Roles[0] == "not-a-role" {
				t.Fatal("exported inventory mutates policy")
			}
			break
		}
	}
}

func TestRBACActionEffectsAndReservations(t *testing.T) {
	for action, effect := range map[string]RBACSideEffectKind{
		"device.reboot": RBACEffectDispatch, "release.lifecycle": RBACEffectMixed,
		"config.confirm": RBACEffectDispatch, "config.rollback": RBACEffectEmergencyStop,
		"ota.stop": RBACEffectEmergencyStop, "ota.apply.approve": RBACEffectDispatch,
		"account.session.read": RBACEffectRead, "role.manage": RBACEffectControl,
	} {
		if got := rbacActions[action].sideEffectKind; got != effect {
			t.Errorf("action %q effect = %q, want %q", action, got, effect)
		}
	}
	for route, effect := range map[RBACRouteKey]RBACSideEffectKind{
		{"POST", "/api/v1/ops/releases/{task_id}/pause"}:  RBACEffectEmergencyStop,
		{"POST", "/api/v1/ops/releases/{task_id}/resume"}: RBACEffectDispatch,
	} {
		if got := rbacRoutes[route].SideEffectKind; got != effect {
			t.Errorf("route %v effect = %q, want %q", route, got, effect)
		}
	}
	for _, action := range step5OperationActions() {
		def, found := rbacActions[action]
		manager := action == RBACActionOperationReviewPolicyManage
		if !found || def.reserved || !def.custom || def.resource != RBACResourceAgent ||
			def.sideEffectKind != RBACEffectControl || def.requiresGlobal != manager ||
			protectedRBACAction(def) != manager || (!manager && len(def.roles) != 0) {
			t.Errorf("incorrect Step 5A action %q: %+v", action, def)
		}
	}
}

func step5OperationActions() []string {
	return []string{
		"operation.reboot.draft.create", "operation.reboot.review.decide",
		"operation.software_release.draft.create", "operation.software_release.review.decide",
		"operation.ota_upgrade.draft.create", "operation.ota_upgrade.review.decide",
		"operation.config_file_deploy.draft.create", "operation.config_file_deploy.review.decide",
		"operation.review_policy.manage", "agent.action_draft.approve",
	}
}

func TestRBACPolicyPairsStayTogether(t *testing.T) {
	const project = "synthetic-project"
	p := []LabelValue{{Key: "region", Value: "synthetic-a"}}
	leaf := append(slices.Clone(p), LabelValue{Key: "site", Value: "synthetic-site"})
	q := []LabelValue{{Key: "region", Value: "synthetic-b"}}
	nodeA, nodeB := OrganizationNodeID(project, p), OrganizationNodeID(project, q)
	org := organizationSnapshot{
		nodes: map[string]*organizationTreeNode{
			nodeA: {node: OrganizationNode{ProjectID: project, Path: p, PolicyBindable: true}},
			nodeB: {node: OrganizationNode{ProjectID: project, Path: q, PolicyBindable: true}},
		},
		memberships: map[string]map[string]OrganizationMembership{
			"a": {project: {ProjectID: project, Path: leaf}},
			"b": {project: {ProjectID: project, Path: q}},
		},
	}
	a := rbacBinding{selector: "device_node", project: project, node: nodeA, descendants: true, action: true}
	b := rbacBinding{selector: "device_node", project: project, node: nodeB, action: true}
	withoutAAction, withoutDescendants, retiredA := a, a, a
	withoutAAction.action = false
	withoutDescendants.descendants = false
	retiredA.node = OrganizationNodeID(project, leaf) // no live registration

	for _, f := range []struct {
		title    string
		bindings []rbacBinding
		targets  []rbacDeviceTarget
		want     bool
	}{
		{"complete match", []rbacBinding{a}, []rbacDeviceTarget{{id: "a"}}, true},
		{"no action/selector cross-product", []rbacBinding{withoutAAction, b}, []rbacDeviceTarget{{id: "a"}}, false},
		{"descendants opt-in", []rbacBinding{withoutDescendants}, []rbacDeviceTarget{{id: "a"}}, false},
		{"exact leaf", []rbacBinding{b}, []rbacDeviceTarget{{id: "b"}}, true},
		{"deleted/dynamic node", []rbacBinding{retiredA}, []rbacDeviceTarget{{id: "a"}}, false},
		{"bulk requires each target", []rbacBinding{a}, []rbacDeviceTarget{{id: "a"}, {id: "b"}}, false},
		{"bulk combines complete grants", []rbacBinding{a, b}, []rbacDeviceTarget{{id: "a"}, {id: "b"}}, true},
		{"node grant cannot bless a global or unbound object", []rbacBinding{a}, nil, false},
		{"explicit global resolves non-device scope", []rbacBinding{{selector: "global", action: true}}, nil, true},
		{"obsolete selector never authorizes", []rbacBinding{{selector: "legacy_current", action: true}}, nil, false},
	} {
		t.Run(f.title, func(t *testing.T) {
			if got := rbacBindingsAllow(f.bindings, f.targets, org); got != f.want {
				t.Fatalf("got %t, want %t", got, f.want)
			}
		})
	}
}
