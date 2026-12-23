package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
)

type RBACRouteFamily string
type RBACResourceKind string
type RBACResourceResolver string
type RBACSideEffectKind string

const (
	RBACEffectRead          RBACSideEffectKind = "read"
	RBACEffectControl       RBACSideEffectKind = "control"
	RBACEffectDispatch      RBACSideEffectKind = "dispatch"
	RBACEffectEmergencyStop RBACSideEffectKind = "emergency_stop"
	RBACEffectMixed         RBACSideEffectKind = "mixed"
	RBACEffectSettlement    RBACSideEffectKind = "settlement"

	RBACProtectedRoleKey = "superadmin"
	RBACProtectedUserID  = "user-admin"
)

const RBACActionTerminalFileListingRead = "terminal_file.listing.read"
const RBACActionOperationReviewPolicyManage = "operation.review_policy.manage"
const RBACActionJarvisStatsRead = "agent.stats.read"

const (
	RBACActionDraftCreate  = "agent.action_draft.create"
	RBACActionDraftRead    = "agent.action_draft.read"
	RBACActionDraftConfirm = "agent.action_draft.confirm"
	RBACActionDraftCancel  = "agent.action_draft.cancel"
	RBACActionDraftApprove = "agent.action_draft.approve"
)

const (
	RBACFamilyDevice       RBACRouteFamily = "device"
	RBACFamilyRelease      RBACRouteFamily = "release"
	RBACFamilyCatalog      RBACRouteFamily = "catalog"
	RBACFamilyEnrollment   RBACRouteFamily = "enrollment"
	RBACFamilyRemote       RBACRouteFamily = "remote_desktop"
	RBACFamilyGovernance   RBACRouteFamily = "governance"
	RBACFamilyTerminalFile RBACRouteFamily = "terminal_file"
	RBACFamilyPolicy       RBACRouteFamily = "terminal_policy"
	RBACFamilyAccount      RBACRouteFamily = "account"
	RBACFamilySetup        RBACRouteFamily = "setup"
	RBACFamilyConfig       RBACRouteFamily = "config"
	RBACFamilyAgent        RBACRouteFamily = "agent"
	RBACFamilyMole         RBACRouteFamily = "mole"
	RBACFamilyOTA          RBACRouteFamily = "ota"
	RBACFamilyActionDraft  RBACRouteFamily = "agent_action_draft"
	RBACFamilyDraftReview  RBACRouteFamily = "agent_action_draft_review"

	RBACResourceDevice     RBACResourceKind = "device"
	RBACResourceRelease    RBACResourceKind = "release"
	RBACResourceFile       RBACResourceKind = "file"
	RBACResourceGlobal     RBACResourceKind = "global"
	RBACResourceEnrollment RBACResourceKind = "enrollment"
	RBACResourceRemote     RBACResourceKind = "remote_desktop"
	RBACResourceGovernance RBACResourceKind = "governance"
	RBACResourcePull       RBACResourceKind = "terminal_file"
	RBACResourcePolicy     RBACResourceKind = "terminal_policy"
	RBACResourceAccount    RBACResourceKind = "account"
	RBACResourceSetup      RBACResourceKind = "setup"
	RBACResourceConfig     RBACResourceKind = "config"
	RBACResourceAgent      RBACResourceKind = "agent"
	RBACResourceOTA        RBACResourceKind = "ota"

	// Adapters resolve canonical routes. They also recheck the legacy object
	// boundary independently before supplying facts from the same transaction.
	RBACResolveDevice         RBACResourceResolver = "device"
	RBACResolveCollection     RBACResourceResolver = "collection"
	RBACResolveObject         RBACResourceResolver = "object"
	RBACResolveGlobal         RBACResourceResolver = "global"
	RBACResolveSelf           RBACResourceResolver = "self"
	RBACResolveCarrier        RBACResourceResolver = "carrier"
	RBACResolveTyped          RBACResourceResolver = "typed"
	RBACResolveDashboardShare RBACResourceResolver = "dashboard_share_page"
)

type RBACRouteKey struct {
	Method  string
	Pattern string
}

type RBACRoute struct {
	Key                RBACRouteKey
	Family             RBACRouteFamily
	Action             string
	Resource           RBACResourceKind
	Resolver           RBACResourceResolver
	Write              bool
	SideEffectKind     RBACSideEffectKind
	CustomAssignable   bool
	AllowDelegatedRead bool
	Roles              []string

	// These flags preserve gates which a role/selector cannot replace.
	requireGlobal bool
	legacySpecial bool
}

type rbacAction struct {
	resource       RBACResourceKind
	custom         bool
	delegatedRead  bool
	roles          []string
	requiresGlobal bool
	reserved       bool
	sideEffectKind RBACSideEffectKind
}

type rbacRouteClass struct {
	family        RBACRouteFamily
	resource      RBACResourceKind
	resolver      RBACResourceResolver
	roles         []string
	custom        bool
	delegatedRead bool
	write         bool
	requireGlobal bool
	legacySpecial bool
}

var rbacRoutes, rbacActions = buildRBACRegistry()

var rbacOperationReviewKinds = [...]string{"reboot", "software_release", "ota_upgrade", "config_file_deploy"}

func buildRBACRegistry() (map[RBACRouteKey]RBACRoute, map[string]rbacAction) {
	routes := make(map[RBACRouteKey]RBACRoute)
	actions := make(map[string]rbacAction)
	read := []string{"admin", "operator", "viewer"}
	write := []string{"admin", "operator"}
	admin := []string{"admin"}
	// Management and internal tool actions have their own exact route or worker
	// registry. They still share the persisted built-in capability catalog.
	actions["org.read"] = rbacAction{resource: RBACResourceGlobal, roles: admin, requiresGlobal: true, sideEffectKind: RBACEffectRead}
	actions["rbac.audit.read"] = rbacAction{resource: RBACResourceGlobal, roles: admin, requiresGlobal: true, sideEffectKind: RBACEffectRead}
	actions["agent.tool.read"] = rbacAction{resource: RBACResourceAgent, custom: true, roles: write, sideEffectKind: RBACEffectRead}
	// Mole never falls back to legacy permission or joins the old route switches.
	actions["mole.read"] = rbacAction{resource: RBACResourceDevice, custom: true, roles: read, sideEffectKind: RBACEffectRead}
	actions["mole.process.read"] = rbacAction{resource: RBACResourceDevice, custom: true, roles: write, sideEffectKind: RBACEffectRead}
	actions["mole.process.manage"] = rbacAction{resource: RBACResourceDevice, custom: true, roles: write, sideEffectKind: RBACEffectControl}
	// OTA checks its dedicated file and device fences in the owning transaction.
	// An installed base role never acquires an OTA action by migration.
	for _, action := range []string{otaActionRead, otaActionPublish, otaActionRevoke, otaActionPreview, otaActionCreate, otaActionStop,
		"ota.apply.request", "ota.apply.approve", "ota.reboot.request", "ota.reboot.approve", "ota.recover.request", "ota.recover.approve"} {
		actions[action] = rbacAction{resource: RBACResourceOTA, custom: true,
			requiresGlobal: action == otaActionPublish || action == otaActionRevoke,
			sideEffectKind: rbacActionEffect(action, action != otaActionRead && action != otaActionPreview)}
	}

	add := func(class rbacRouteClass, action string, patterns ...string) {
		definition := rbacAction{resource: class.resource, custom: class.custom, delegatedRead: class.delegatedRead, roles: class.roles,
			requiresGlobal: class.requireGlobal, sideEffectKind: rbacActionEffect(action, class.write)}
		if existing, ok := actions[action]; ok && (existing.resource != definition.resource ||
			existing.custom != definition.custom || existing.delegatedRead != definition.delegatedRead ||
			existing.requiresGlobal != definition.requiresGlobal || existing.sideEffectKind != definition.sideEffectKind || !slices.Equal(existing.roles, definition.roles)) {
			panic("inconsistent RBAC action definition: " + action)
		}
		actions[action] = definition
		for _, pattern := range patterns {
			method, route, ok := strings.Cut(pattern, " ")
			if !ok || route == "" || route[0] != '/' {
				panic("invalid canonical RBAC route")
			}
			if class.delegatedRead && (method != "GET" || class.write || !class.custom || class.resolver != RBACResolveDevice) {
				panic("invalid delegated read RBAC route: " + pattern)
			}
			key := RBACRouteKey{method, route}
			if _, found := routes[key]; found {
				panic("duplicate canonical RBAC route: " + pattern)
			}
			routes[key] = RBACRoute{Key: key, Family: class.family, Action: action,
				Resource: class.resource, Resolver: class.resolver, Write: class.write,
				SideEffectKind:   rbacRouteEffect(action, route, definition.sideEffectKind),
				CustomAssignable: class.custom, AllowDelegatedRead: class.delegatedRead, Roles: class.roles,
				requireGlobal: class.requireGlobal, legacySpecial: class.legacySpecial}
		}
	}
	scope := func(f RBACRouteFamily, k RBACResourceKind, r RBACResourceResolver, w bool) rbacRouteClass {
		if w {
			return rbacRouteClass{family: f, resource: k, resolver: r, roles: write, custom: true, write: true}
		}
		return rbacRouteClass{family: f, resource: k, resolver: r, roles: read, custom: true}
	}
	global := func(f RBACRouteFamily, k RBACResourceKind, roles []string, w, legacy bool) rbacRouteClass {
		return rbacRouteClass{family: f, resource: k, resolver: RBACResolveGlobal, roles: roles,
			write: w, requireGlobal: true, legacySpecial: legacy}
	}
	special := func(f RBACRouteFamily, k RBACResourceKind) rbacRouteClass {
		return rbacRouteClass{family: f, resource: k, resolver: RBACResolveCarrier, legacySpecial: true}
	}
	allowLegacyRead := func(c rbacRouteClass) rbacRouteClass {
		c.legacySpecial = true
		return c
	}
	collection := func(c rbacRouteClass) rbacRouteClass {
		c.resolver = RBACResolveCollection
		return c
	}
	const ops = "/api/v1/ops"
	const devices = ops + "/devices"
	const dev = devices + "/{device_id}"
	const catalog = ops + "/catalog"

	detail := allowLegacyRead(scope(RBACFamilyDevice, RBACResourceDevice, RBACResolveDevice, false))
	deviceList := allowLegacyRead(scope(RBACFamilyDevice, RBACResourceDevice, RBACResolveCollection, false))
	deviceWrite := scope(RBACFamilyDevice, RBACResourceDevice, RBACResolveDevice, true)
	add(detail, "device.read", "GET "+dev, "GET "+dev+"/terminal", "GET "+dev+"/terminal/network",
		"GET /dashboard/devices/{device_id}", "GET /api/v1/reports/devices/{device_id}")
	add(deviceList, "device.read", "GET "+devices, "GET /dashboard/devices", "GET /dashboard/extensions/{extension}")
	add(detail, "device.monitor.read", "GET "+dev+"/stats")
	add(deviceList, "device.monitor.read", "GET "+ops+"/logs", "GET "+ops+"/monitor/status", "GET "+ops+"/monitor/alerts",
		"GET "+catalog+"/status", "GET "+catalog+"/alerts", "GET "+catalog+"/logs", "GET "+ops+"/firmware/check")
	add(deviceList, "device.organization.read", "GET "+catalog+"/organization-tree")
	add(detail, "device.label.read", "GET "+ops+"/grouping/devices/{device_id}", "GET "+ops+"/p2p/resolve/{device_id}")
	add(deviceWrite, "device.reboot", "POST "+dev+"/reboot")
	add(collection(deviceWrite), "device.reboot", "POST "+ops+"/devices/reboot-batch")
	add(deviceWrite, "device.tag.write", "POST "+ops+"/grouping/devices/{device_id}/tags", "DELETE "+ops+"/grouping/devices/{device_id}/tags/{tag}")

	fileRead := allowLegacyRead(scope(RBACFamilyCatalog, RBACResourceFile, RBACResolveObject, false))
	fileWrite := scope(RBACFamilyCatalog, RBACResourceFile, RBACResolveObject, true)
	add(collection(fileRead), "file.read", "GET /api/v1/files", "GET "+catalog+"/files")
	add(fileRead, "file.read", "GET /api/v1/files/{file_id}", "GET "+catalog+"/file-download")
	add(fileWrite, "file.upload", "POST /api/v1/files/upload", "POST "+catalog+"/files")
	add(fileWrite, "file.metadata.write", "PATCH "+catalog+"/files")
	add(special(RBACFamilyCatalog, RBACResourceFile), "file.distribution",
		"GET /api/v1/files/{file_id}/download", "GET /api/v1/files/{file_id}/torrent", "GET /api/v1/tracker/announce",
		"GET /bootstrap/{token}")

	catalogRead := global(RBACFamilyCatalog, RBACResourceGlobal, read, false, true)
	catalogAdmin := global(RBACFamilyCatalog, RBACResourceGlobal, admin, true, false)
	add(catalogRead, "catalog.read", "GET "+ops+"/grouping/label-keys", "GET "+ops+"/grouping/label-keys/{key}/values",
		"GET "+ops+"/grouping/projects", "GET "+ops+"/grouping/projects/{project_id}", "GET "+catalog+"/label-keys",
		"GET "+catalog+"/label-values", "GET "+catalog+"/projects", "GET "+ops+"/p2p/policies", "GET "+ops+"/p2p/selector-options",
		"GET "+ops+"/p2p/policies/{policy_id}", "GET "+catalog+"/p2p-policies")
	add(catalogAdmin, "catalog.write",
		"POST "+ops+"/grouping/label-keys", "DELETE "+ops+"/grouping/label-keys/{key}",
		"POST "+ops+"/grouping/label-keys/{key}/values", "DELETE "+ops+"/grouping/label-keys/{key}/values/{value}",
		"POST "+ops+"/grouping/devices/{device_id}/labels", "DELETE "+ops+"/grouping/devices/{device_id}/labels/{key}",
		"POST "+ops+"/grouping/projects", "DELETE "+ops+"/grouping/projects/{project_id}", "POST "+ops+"/grouping/batch-label",
		"POST "+ops+"/grouping/import-region", "POST "+ops+"/grouping/cluster-lan",
		"POST "+ops+"/p2p/policies", "POST "+ops+"/p2p/policies/import", "PUT "+ops+"/p2p/policies/{policy_id}", "DELETE "+ops+"/p2p/policies/{policy_id}",
		"POST "+catalog+"/label-keys", "DELETE "+catalog+"/label-keys", "POST "+catalog+"/label-values", "DELETE "+catalog+"/label-values",
		"POST "+catalog+"/projects", "DELETE "+catalog+"/projects", "POST "+catalog+"/organization-tree",
		"POST "+catalog+"/p2p-policies", "PUT "+catalog+"/p2p-policies", "DELETE "+catalog+"/p2p-policies", "POST "+catalog+"/policy-import")
	add(global(RBACFamilyCatalog, RBACResourceGlobal, admin, false, false), "membership.read",
		"GET "+ops+"/auth/users", "GET "+catalog+"/users")
	add(catalogAdmin, "membership.manage", "POST "+ops+"/auth/users", "POST "+catalog+"/users")
	add(catalogAdmin, "role.manage")

	releaseRead := allowLegacyRead(scope(RBACFamilyRelease, RBACResourceRelease, RBACResolveObject, false))
	releaseWrite := scope(RBACFamilyRelease, RBACResourceRelease, RBACResolveObject, true)
	shareKey := RBACRouteKey{"POST", "/api/v1/dashboard/share"}
	routes[shareKey] = RBACRoute{Key: shareKey, Family: RBACFamilyRelease,
		Resolver: RBACResolveDashboardShare, Resource: RBACResourceGlobal, Write: true, SideEffectKind: RBACEffectControl}
	add(collection(releaseRead), "release.read", "GET /api/v1/releases", "GET "+ops+"/releases",
		"GET /api/v1/reports/tasks", "GET /dashboard/")
	add(releaseRead, "release.read", "GET /api/v1/reports/tasks/{task_id}/batches/{batch_id}", "GET /dashboard/tasks/{task_id}",
		"GET /dashboard/batches/{batch_id}")
	add(scope(RBACFamilyRelease, RBACResourceRelease, RBACResolveDevice, false), "release.read", "GET "+dev+"/release-batches")
	add(releaseWrite, "release.create", "POST "+ops+"/releases")
	draftFilesKey := RBACRouteKey{"GET", ops + "/releases/draft-files"}
	routes[draftFilesKey] = RBACRoute{Key: draftFilesKey, Family: RBACFamilyRelease, Action: "release.create",
		Resource: RBACResourceRelease, Resolver: RBACResolveCollection, SideEffectKind: RBACEffectRead,
		CustomAssignable: true, Roles: write}
	for _, base := range []string{"/api/v1/releases/{task_id}", ops + "/releases/{task_id}"} {
		batch := base + "/batches/{batch_id}"
		add(releaseRead, "release.read", "GET "+base)
		add(releaseWrite, "release.lifecycle", "POST "+base+"/pause", "POST "+batch+"/complete-batch")
		if strings.HasPrefix(base, ops+"/") {
			add(releaseWrite, "release.lifecycle", "POST "+base+"/start", "POST "+base+"/resume",
				"POST "+batch+"/push", "POST "+batch+"/devices/{device_id}/attend-install")
		}
	}
	add(releaseRead, "release.read", "GET /api/v1/releases/{task_id}/batches", "GET /api/v1/releases/{task_id}/batches/{batch_id}/devices",
		"GET "+ops+"/releases/{task_id}/batches/{batch_id}", "GET "+ops+"/releases/{task_id}/batches/{batch_id}/attendance")
	add(global(RBACFamilyRelease, RBACResourceGlobal, read, false, false), "reports.bandwidth.read",
		"GET /api/v1/reports/bandwidth", "GET /dashboard/bandwidth", "GET "+ops+"/reports/bandwidth")
	add(allowLegacyRead(scope(RBACFamilyRelease, RBACResourceDevice, RBACResolveCollection, false)), "reports.p2p.read",
		"GET /api/v1/reports/p2p", "GET /dashboard/p2p", "GET "+ops+"/reports/p2p")

	enrollmentRead := scope(RBACFamilyEnrollment, RBACResourceEnrollment, RBACResolveObject, false)
	enrollmentWrite := scope(RBACFamilyEnrollment, RBACResourceEnrollment, RBACResolveObject, true)
	add(collection(enrollmentRead), "enrollment.read", "GET "+ops+"/enrollments")
	add(enrollmentWrite, "enrollment.approve", "POST "+ops+"/enrollments/approve")
	add(global(RBACFamilyEnrollment, RBACResourceEnrollment, read, false, true), "enrollment.catalog.read",
		"GET /dashboard/enrollments", "GET /dashboard/enrollment-keys", "GET "+ops+"/enrollment-keys", "GET "+ops+"/enrollment-keys/{key_id}/events",
		"GET "+ops+"/bootstrap-links", "GET "+ops+"/bootstrap-links/{link_id}/events")
	add(global(RBACFamilyEnrollment, RBACResourceEnrollment, write, true, false), "enrollment.manage",
		"POST "+ops+"/enrollments/reject", "POST "+ops+"/enrollments/{device_id}/revoke", "POST "+ops+"/enrollment-keys",
		"POST "+ops+"/enrollment-keys/{key_id}/rotate", "POST "+ops+"/enrollment-keys/{key_id}/revoke",
		"POST "+ops+"/bootstrap-links", "POST "+ops+"/bootstrap-links/{link_id}/revoke", "POST "+ops+"/bootstrap-links/package-upload")

	const legacyRemote = "/api/v1/remote-desktop"
	const remote = ops + "/remote-desktop/sessions"
	add(scope(RBACFamilyRemote, RBACResourceRemote, RBACResolveDevice, false), "remote_desktop.audit.read", "GET "+dev+"/remote-desktop-audit")
	add(scope(RBACFamilyRemote, RBACResourceRemote, RBACResolveObject, true), "remote_desktop.session.manage",
		"POST "+legacyRemote+"/sessions", "POST "+legacyRemote+"/sessions/{session_id}/confirm", "POST "+legacyRemote+"/sessions/{session_id}/end",
		"POST "+legacyRemote+"/sessions/{session_id}/extend", "POST "+remote, "POST "+remote+"/{session_id}/confirm")
	add(special(RBACFamilyRemote, RBACResourceRemote), "remote_desktop.connection",
		"GET /remote-desktop/connect", "GET /remote-desktop/sessions/{session_id}/connection")

	accountRead := rbacRouteClass{family: RBACFamilyAccount, resource: RBACResourceAccount, resolver: RBACResolveSelf, roles: read}
	accountWrite := accountRead
	accountWrite.write = true // C-7 self-service is available to viewer and needs no device grant.
	add(accountWrite, "account.password.change", "POST "+ops+"/auth/password")
	add(accountRead, "account.session.read", "GET "+ops+"/auth/sessions", "GET "+ops+"/auth/whoami", "GET /api/v1/auth/whoami", "GET "+ops+"/jarvis/capabilities")
	add(accountRead, "account.session.read", "GET "+ops+"/auth/authority-events")
	add(accountWrite, "account.session.revoke", "DELETE "+ops+"/auth/sessions/{session_id}", "POST /api/v1/auth/logout", "POST /dashboard/logout")

	const pulls = ops + "/terminal-file-pulls"
	pullRead := scope(RBACFamilyTerminalFile, RBACResourcePull, RBACResolveObject, false)
	pullWrite := scope(RBACFamilyTerminalFile, RBACResourcePull, RBACResolveObject, true)
	pullContent := pullRead
	pullContent.roles = write // The handler also rechecks policy/short download grant.
	fileListingRead := scope(RBACFamilyTerminalFile, RBACResourcePull, RBACResolveDevice, false)
	fileListingRead.roles = write // Older listings were only readable by a writer.
	fileListingRead.delegatedRead = true
	add(collection(pullRead), "terminal_file.read", "GET "+pulls)
	add(pullRead, "terminal_file.read", "GET "+pulls+"/{pull_id}", "GET "+pulls+"/{pull_id}/audit")
	add(fileListingRead, RBACActionTerminalFileListingRead, "GET "+dev+"/terminal-file-listings/{listing_id}")
	add(pullWrite, "terminal_file.create", "POST "+dev+"/terminal-file-listings", "POST "+dev+"/terminal-file-pulls")
	add(pullContent, "terminal_file.content.read", "GET "+pulls+"/{pull_id}/preview", "GET "+pulls+"/{pull_id}/download")
	add(pullWrite, "terminal_file.delete", "DELETE "+pulls+"/{pull_id}")

	policyRead := global(RBACFamilyPolicy, RBACResourcePolicy, read, false, false)
	policyWrite := global(RBACFamilyPolicy, RBACResourcePolicy, admin, true, false)
	for _, name := range []string{"terminal-file-pull-policies", "terminal-app-config-profiles", "terminal-parameter-definitions", "terminal-parameter-templates"} {
		p := catalog + "/" + name
		add(policyRead, "terminal_policy.read", "GET "+p)
		add(policyWrite, "terminal_policy.write", "POST "+p, "PUT "+p, "DELETE "+p)
	}
	add(policyRead, "terminal_policy.read", "GET "+catalog+"/terminal-policy-audit")
	add(scope(RBACFamilyPolicy, RBACResourcePolicy, RBACResolveDevice, false), "terminal_policy.applicable.read", "GET "+dev+"/terminal-file-pull-policies")

	const setup = ops + "/setup"
	setupRead := scope(RBACFamilySetup, RBACResourceSetup, RBACResolveObject, false)
	setupWrite := scope(RBACFamilySetup, RBACResourceSetup, RBACResolveObject, true)
	add(collection(setupRead), "setup.read", "GET "+setup+"/codes", "GET "+setup+"/kits", "GET "+setup+"/sessions")
	add(setupRead, "setup.read", "GET "+setup+"/sessions/{session_id}")
	add(setupWrite, "setup.issue", "POST "+setup+"/codes", "POST "+setup+"/codes/{code_id}/revoke")
	add(setupWrite, "setup.approve", "POST "+setup+"/sessions/approve")
	add(setupWrite, "setup.kit.upload", "POST "+setup+"/kits")
	add(special(RBACFamilySetup, RBACResourceSetup), "setup.boundary",
		"POST /setup/api/redeem", "POST /setup/api/handoff", "POST /setup/api/artifact", "POST /setup/api/android/pair",
		"GET /setup/api/status/{session_id}", "POST /setup/api/report/{session_id}")

	const config = ops + "/config-deployments"
	configRead := scope(RBACFamilyConfig, RBACResourceConfig, RBACResolveObject, false)
	configWrite := scope(RBACFamilyConfig, RBACResourceConfig, RBACResolveObject, true)
	configPreviewRead := configRead
	configPreviewRead.roles = write
	add(collection(configRead), "config.read", "GET "+config, "GET "+config+"/{task_id}/targets", "GET "+config+"/{task_id}/audit")
	add(configRead, "config.read", "GET "+config+"/{task_id}")
	add(configPreviewRead, "config.preview.read", "GET "+config+"/options", "GET "+config+"/previews/{preview_id}")
	add(configWrite, "config.preview", "POST "+config+"/previews")
	add(configWrite, "config.confirm", "POST "+config)
	add(configWrite, "config.rollback", "POST "+config+"/{task_id}/targets/{device_id}/rollback")

	const agent = ops + "/jarvis/agent/threads"
	agentRead := scope(RBACFamilyAgent, RBACResourceAgent, RBACResolveObject, false)
	agentWrite := scope(RBACFamilyAgent, RBACResourceAgent, RBACResolveObject, true)
	add(collection(agentRead), "agent.thread.read", "GET "+agent)
	add(agentRead, "agent.thread.read", "GET "+agent+"/{thread_id}", "GET "+agent+"/{thread_id}/turns", "GET "+agent+"/{thread_id}/turns/{ordinal}", "GET "+agent+"/{thread_id}/runs/{run_id}",
		"GET "+agent+"/{thread_id}/runs/{run_id}/stream")
	add(agentWrite, "agent.thread.write", "POST "+agent, "POST "+agent+"/{thread_id}/turns", "POST "+agent+"/{thread_id}/queries", "POST "+agent+"/{thread_id}/archive",
		"POST "+agent+"/{thread_id}/restore", "DELETE "+agent+"/{thread_id}", "PUT "+agent+"/{thread_id}/turns/{ordinal}/feedback")
	agentStats := global(RBACFamilyAgent, RBACResourceGlobal, nil, false, false)
	agentStats.custom = true // requires an explicit global grant, including for platform administrators
	add(agentStats, RBACActionJarvisStatsRead, "GET "+ops+"/jarvis/agent/stats")
	add(agentWrite, "agent.run.cancel", "POST "+agent+"/{thread_id}/runs/{run_id}/cancel")
	toolRead := agentWrite
	toolRead.write = false
	add(toolRead, "agent.tool.read", "POST "+ops+"/jarvis/buddy/query") // human authority delegated to the current run
	add(special(RBACFamilyAgent, RBACResourceAgent), "agent.worker",
		"POST /jarvis-agent-worker/v1/pull", "POST /jarvis-agent-worker/v1/renew", "POST /jarvis-agent-worker/v1/readback",
		"POST /jarvis-agent-worker/v1/checkpoint", "POST /jarvis-agent-worker/v1/tool-read")

	const draft = agent + "/{thread_id}/action-drafts"
	const draftObject = draft + "/{draft_id}"
	const review = ops + "/jarvis/agent/action-draft-reviews"
	draftRead := rbacRouteClass{family: RBACFamilyActionDraft, resource: RBACResourceAgent, resolver: RBACResolveObject, roles: write, custom: true}
	draftWrite := draftRead
	draftWrite.write = true
	add(draftWrite, RBACActionDraftCreate, "POST "+draft)
	add(collection(draftRead), RBACActionDraftRead, "GET "+draft)
	add(draftRead, RBACActionDraftRead, "GET "+draftObject, "GET "+draftObject+"/preview")
	add(draftWrite, RBACActionDraftConfirm, "POST "+draftObject+"/confirm")
	add(draftWrite, RBACActionDraftCancel, "POST "+draftObject+"/cancel")
	reviewRead := rbacRouteClass{family: RBACFamilyDraftReview, resource: RBACResourceAgent, resolver: RBACResolveObject}
	reviewWrite := reviewRead
	reviewWrite.write = true
	add(collection(reviewRead), RBACActionDraftApprove, "GET "+review)
	add(reviewRead, RBACActionDraftApprove, "GET "+review+"/{request_id}/preview")
	add(reviewWrite, RBACActionDraftApprove, "POST "+review+"/{request_id}/decision")

	const gov = ops + "/jarvis"
	govRead := scope(RBACFamilyGovernance, RBACResourceGovernance, RBACResolveObject, false)
	govWrite := scope(RBACFamilyGovernance, RBACResourceGovernance, RBACResolveObject, true)
	govWrite.custom = false
	add(govRead, "governance.read", "GET "+gov+"/recovery", "GET "+gov+"/recovery/{id}", "GET "+gov+"/recovery/{id}/proposal",
		"GET "+gov+"/recovery/{id}/execution", "GET "+gov+"/catalog/tracks", "GET "+gov+"/catalog/signers", "GET "+gov+"/catalog",
		"GET "+gov+"/catalog/{track}/{sequence}", "GET "+gov+"/catalog/{track}/{sequence}/original", "GET "+gov+"/canary",
		"GET "+gov+"/canary/{id}", "GET "+gov+"/canary/{id}/evidence", "GET "+gov+"/shadow/device-rules", "GET "+gov+"/shadow/rules",
		"GET "+gov+"/shadow/events", "GET "+gov+"/shadow/events/{id}", "GET "+gov+"/incidents", "GET "+gov+"/incidents/{id}",
		"GET "+ops+"/recovery", "GET "+ops+"/recovery/{event_id}", "GET "+ops+"/recovery/{event_id}/proposal", "GET /dashboard/recovery")
	add(special(RBACFamilyGovernance, RBACResourceGovernance), "governance.lab.boundary",
		"GET "+ops+"/intelligence/summary", "GET "+ops+"/intelligence/recovery",
		"GET "+ops+"/recovery/{event_id}/cases", "GET "+ops+"/intelligence/recovery/{event_id}/cases",
		"GET "+ops+"/release-review/catalog", "GET "+ops+"/release-review/catalog/{id}", "GET "+ops+"/release-review/catalog/{id}/original",
		"GET "+ops+"/release-review/plans/{id}", "GET "+ops+"/release-review/plans/{id}/original",
		"GET "+ops+"/shadow-oncall", "GET "+ops+"/shadow-oncall/{id}", "GET /dashboard/incidents",
		"GET /dashboard/incidents/share", "GET "+ops+"/incidents", "GET "+ops+"/intelligence/incidents")
	add(govWrite, "governance.recovery.write", "POST "+gov+"/recovery", "POST "+gov+"/recovery/{id}/approve", "POST "+gov+"/recovery/{id}/dispatch",
		"POST "+gov+"/recovery/{id}/health", "POST "+gov+"/shadow/events/{id}/recovery", "POST "+ops+"/recovery/approve")
	add(govWrite, "governance.catalog.write", "POST "+gov+"/catalog/signers", "POST "+gov+"/catalog", "POST "+gov+"/catalog/{track}/{sequence}/withdraw")
	add(govWrite, "governance.canary.write", "POST "+gov+"/canary", "POST "+gov+"/canary/{id}/advance")
	add(govWrite, "governance.shadow.write", "POST "+gov+"/shadow/rules", "PUT "+gov+"/shadow/rules/{id}", "POST "+gov+"/shadow/evaluate",
		"POST "+gov+"/shadow/events/{id}/state")
	add(govWrite, "governance.incident.write", "POST "+gov+"/incidents", "PUT "+gov+"/incidents/{id}/links")
	// Typed parsers and dedicated carrier handlers own credential and resource
	// resolution. These entries record their actual methods and action owners.
	registerTyped := func(family RBACRouteFamily, resource RBACResourceKind, resolver RBACResourceResolver,
		action string, effect RBACSideEffectKind, patterns ...string) {
		for _, pattern := range patterns {
			method, path, ok := strings.Cut(pattern, " ")
			key := RBACRouteKey{method, path}
			if _, exists := routes[key]; !ok || exists {
				panic("invalid or duplicate typed RBAC route: " + pattern)
			}
			routes[key] = RBACRoute{Key: key, Family: family, Action: action, Resource: resource, Resolver: resolver,
				Write: effect != RBACEffectRead, SideEffectKind: effect, CustomAssignable: actions[action].custom}
		}
	}
	mole := dev + "/mole"
	registerTyped(RBACFamilyMole, RBACResourceDevice, RBACResolveTyped, "mole.read", RBACEffectRead, "GET "+mole)
	registerTyped(RBACFamilyMole, RBACResourceDevice, RBACResolveTyped, "mole.process.read", RBACEffectRead, "GET "+mole+"/processes")
	registerTyped(RBACFamilyMole, RBACResourceDevice, RBACResolveTyped, "mole.process.manage", RBACEffectRead, "GET "+mole+"/process-profile")
	registerTyped(RBACFamilyMole, RBACResourceDevice, RBACResolveTyped, "mole.process.manage", RBACEffectControl, "PUT "+mole+"/process-profile")

	ota := ops + "/ota"
	registerTyped(RBACFamilyOTA, RBACResourceOTA, RBACResolveTyped, otaActionRead, RBACEffectRead, "GET "+ota+"/artifacts",
		"GET "+ota+"/artifacts/{id}", "GET "+ota+"/jobs", "GET "+ota+"/jobs/{id}", "GET "+ota+"/jobs/{id}/targets/{device_id}")
	registerTyped(RBACFamilyOTA, RBACResourceOTA, RBACResolveTyped, otaActionPublish, RBACEffectControl, "POST "+ota+"/artifacts")
	registerTyped(RBACFamilyOTA, RBACResourceOTA, RBACResolveTyped, otaActionRevoke, RBACEffectControl, "POST "+ota+"/artifacts/{id}/revoke")
	registerTyped(RBACFamilyOTA, RBACResourceOTA, RBACResolveTyped, otaActionPreview, RBACEffectRead, "POST "+ota+"/jobs/preview")
	registerTyped(RBACFamilyOTA, RBACResourceOTA, RBACResolveTyped, otaActionCreate, RBACEffectDispatch, "POST "+ota+"/jobs")
	registerTyped(RBACFamilyOTA, RBACResourceOTA, RBACResolveTyped, otaActionStop, RBACEffectEmergencyStop, "POST "+ota+"/jobs/{id}/stop")
	// The operation's actual phase selects the request/approval action inside
	// the owner transaction, similar to share's page-selected action.
	registerTyped(RBACFamilyOTA, RBACResourceOTA, RBACResolveTyped, "", RBACEffectControl, "POST "+ota+"/jobs/{id}/phase-requests")
	registerTyped(RBACFamilyOTA, RBACResourceOTA, RBACResolveTyped, "", RBACEffectDispatch, "POST "+ota+"/jobs/{id}/phase-requests/{approval_id}/approve")

	const iam = ops + "/rbac"
	registerTyped(RBACFamilyAccount, RBACResourceGlobal, RBACResolveTyped, "role.manage", RBACEffectRead,
		"GET "+iam+"/actions", "GET "+iam+"/roles", "GET "+iam+"/roles/{id}")
	registerTyped(RBACFamilyAccount, RBACResourceGlobal, RBACResolveTyped, "role.manage", RBACEffectControl,
		"POST "+iam+"/roles", "PATCH "+iam+"/roles/{id}", "DELETE "+iam+"/roles/{id}", "PUT "+iam+"/emergency-read-only")
	registerTyped(RBACFamilyAccount, RBACResourceGlobal, RBACResolveTyped, "membership.read", RBACEffectRead,
		"GET "+iam+"/members/{id}/bindings", "GET "+iam+"/members/{id}/effective-access",
		"GET "+iam+"/org-units/{id}/defaults")
	registerTyped(RBACFamilyAccount, RBACResourceGlobal, RBACResolveTyped, "membership.manage", RBACEffectRead,
		"POST "+iam+"/members/{id}/assignment/preview")
	registerTyped(RBACFamilyAccount, RBACResourceGlobal, RBACResolveTyped, "membership.manage", RBACEffectControl,
		"PUT "+iam+"/members/{id}", "DELETE "+iam+"/members/{id}", "PUT "+iam+"/members/{id}/assignment",
		"PATCH "+iam+"/members/{id}/status", "POST "+iam+"/members/{id}/bindings", "DELETE "+iam+"/members/{id}/bindings/{binding}")
	registerTyped(RBACFamilyAccount, RBACResourceGlobal, RBACResolveTyped, "org.read", RBACEffectRead,
		"GET "+iam+"/members", "GET "+iam+"/org-units", "GET "+iam+"/org-units/{id}/members")
	registerTyped(RBACFamilyAccount, RBACResourceGlobal, RBACResolveTyped, "membership.manage", RBACEffectControl,
		"POST "+iam+"/org-units", "PATCH "+iam+"/org-units/{id}", "DELETE "+iam+"/org-units/{id}", "PUT "+iam+"/org-units/{id}/defaults")
	registerTyped(RBACFamilyAccount, RBACResourceGlobal, RBACResolveTyped, "rbac.audit.read", RBACEffectRead, "GET "+iam+"/audit")

	deviceCarrier := "/api/v1/devices/{device_id}"
	registerTyped(RBACFamilyDevice, RBACResourceDevice, RBACResolveCarrier, "", RBACEffectDispatch, "GET "+deviceCarrier+"/poll")
	registerTyped(RBACFamilyDevice, RBACResourceDevice, RBACResolveCarrier, "", RBACEffectSettlement,
		"POST "+deviceCarrier+"/report", "POST "+deviceCarrier+"/release_status")
	// The action can be delegated now. The Draft review HTTP route remains
	// disabled until its domain adapter is connected.
	reviewAction := actions[RBACActionDraftApprove]
	reviewAction.custom = true
	actions[RBACActionDraftApprove] = reviewAction
	for _, kind := range rbacOperationReviewKinds {
		definition := rbacAction{resource: RBACResourceAgent, custom: true, sideEffectKind: RBACEffectControl}
		actions["operation."+kind+".draft.create"] = definition
		actions["operation."+kind+".review.decide"] = definition
	}
	actions[RBACActionOperationReviewPolicyManage] = rbacAction{
		resource: RBACResourceAgent, custom: true, roles: admin, requiresGlobal: true, sideEffectKind: RBACEffectControl,
	}
	return routes, actions
}

func rbacActionEffect(action string, write bool) RBACSideEffectKind {
	switch action {
	case "release.lifecycle":
		return RBACEffectMixed
	case "device.reboot", "release.create", "config.confirm", RBACActionDraftConfirm,
		"ota.apply.approve", "ota.reboot.approve", "ota.recover.approve":
		return RBACEffectDispatch
	case "config.rollback", otaActionStop:
		return RBACEffectEmergencyStop
	case "agent.tool.read":
		return RBACEffectRead
	case RBACActionDraftApprove:
		return RBACEffectControl
	}
	if write {
		return RBACEffectControl
	}
	return RBACEffectRead
}

func rbacRouteEffect(action string, pattern string, effect RBACSideEffectKind) RBACSideEffectKind {
	if action == "governance.recovery.write" && strings.HasSuffix(pattern, "/health") {
		return RBACEffectSettlement
	}
	if action == "release.lifecycle" {
		switch {
		case strings.HasSuffix(pattern, "/pause"):
			return RBACEffectEmergencyStop
		case strings.HasSuffix(pattern, "/complete-batch"):
			return RBACEffectControl
		default:
			return RBACEffectDispatch
		}
	}
	return effect
}

// RBACRoutes returns canonical patterns for trusted adapters, never arbitrary
// request paths. No HTTP registrations are made by this inventory.
func RBACRoutes() []RBACRoute {
	result := make([]RBACRoute, 0, len(rbacRoutes))
	for _, route := range rbacRoutes {
		route.Roles = slices.Clone(route.Roles)
		result = append(result, route)
	}
	slices.SortFunc(result, func(a, b RBACRoute) int {
		if n := strings.Compare(a.Key.Pattern, b.Key.Pattern); n != 0 {
			return n
		}
		return strings.Compare(a.Key.Method, b.Key.Method)
	})
	return result
}

var errRBACRegistryDrift = errors.New("rbac action catalog drift")

// seedRBACActions installs the code-owned catalog and protected action matrix.
// The editable templates are initialized by bootstrapRBAC only when created.
func seedRBACActions(ctx context.Context, tx *sql.Tx) error {
	keys := make([]string, 0, len(rbacActions))
	for action := range rbacActions {
		keys = append(keys, action)
	}
	slices.Sort(keys)
	for _, action := range keys {
		def := rbacActions[action]
		if _, err := tx.ExecContext(ctx, `INSERT INTO iam.rbac_actions(action,resource_kind,custom_assignable,side_effect_kind,reserved)
			VALUES ($1,$2,$3,$4,$5) ON CONFLICT (action) DO NOTHING`, action, def.resource, def.custom, def.sideEffectKind, def.reserved); err != nil {
			return err
		}
		if protectedRBACAction(def) {
			if _, err := tx.ExecContext(ctx, `INSERT INTO iam.rbac_role_actions(role_id,action)
				SELECT id,$2 FROM iam.rbac_roles WHERE builtin_key=$1 AND retired_at IS NULL
				  AND NOT EXISTS (SELECT FROM iam.rbac_role_actions WHERE role_id=rbac_roles.id AND action=$2)
				ON CONFLICT (role_id,action) DO NOTHING`, RBACProtectedRoleKey, action); err != nil {
				return err
			}
		}
	}
	return checkRBACActionRegistry(ctx, tx)
}

func protectedRBACAction(def rbacAction) bool {
	return !def.reserved && def.resource != RBACResourceOTA && slices.Contains(def.roles, "admin")
}

func checkRBACActionRegistry(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT action,resource_kind,custom_assignable,side_effect_kind,reserved FROM iam.rbac_actions`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var count int
	for rows.Next() {
		var name string
		var kind RBACResourceKind
		var effect RBACSideEffectKind
		var custom, reserved bool
		if err := rows.Scan(&name, &kind, &custom, &effect, &reserved); err != nil {
			return err
		}
		def, ok := rbacActions[name]
		if !ok || def.resource != kind || def.custom != custom || def.sideEffectKind != effect || def.reserved != reserved {
			return errRBACRegistryDrift
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if count != len(rbacActions) {
		return errRBACRegistryDrift
	}

	matrix, err := tx.QueryContext(ctx, `SELECT r.builtin_key,COALESCE(ra.action,''),r.retired_at IS NULL
		FROM iam.rbac_roles r LEFT JOIN iam.rbac_role_actions ra ON ra.role_id=r.id WHERE r.builtin_key IS NOT NULL`)
	if err != nil {
		return err
	}
	defer matrix.Close()
	expected := 0
	for _, def := range rbacActions {
		if protectedRBACAction(def) {
			expected++
		}
	}
	count = 0
	for matrix.Next() {
		var role, action string
		var active bool
		if err := matrix.Scan(&role, &action, &active); err != nil {
			return err
		}
		if !active || role != RBACProtectedRoleKey || !protectedRBACAction(rbacActions[action]) {
			return errRBACRegistryDrift
		}
		count++
	}
	if err := matrix.Err(); err != nil {
		return err
	}
	if count != expected {
		return errRBACRegistryDrift
	}
	return nil
}
