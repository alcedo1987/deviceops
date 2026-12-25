package server

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/contracts/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type unifiedDashboardKey struct{}

// EnableUnifiedDashboard registers console capabilities on the production gateway.
func (srv *Server) EnableUnifiedDashboard() { srv.unifiedDashboard = true }

func (srv *Server) consoleEnabled() bool {
	return srv.unifiedDashboard || srv.recoveryPreviewEnabled()
}

func isGlobalConsoleView(view string) bool {
	return view == "enrollment-keys" || view == "bootstrap-links" || view == "bandwidth"
}

type consolePageRoute struct {
	view             string
	tab              string
	standalone       bool
	legacyReviewLink bool
	implicitTab      bool
	deviceDetail     bool
}

type consoleRouteAlias struct {
	view string
	tab  string
}

var consoleViewAliases = map[string]consoleRouteAlias{
	"status":          {view: "overview"},
	"tasks":           {view: "release", tab: "software"},
	"enrollments":     {view: "enrollment", tab: "register"},
	"enrollment-keys": {view: "enrollment", tab: "credentials"},
	"bootstrap-links": {view: "enrollment", tab: "credentials"},
	"logs":            {view: "alerts", tab: "logs"},
	"incidents":       {view: "events"},
	"catalog":         {view: "signing", tab: "entries"},
	"projects":        {view: "organization", tab: "dimensions"},
	"label-keys":      {view: "organization", tab: "labels"},
	"users":           {view: "people", tab: "members"},
	"bandwidth":       {view: "p2p", tab: "bandwidth"},
	"p2p-policies":    {view: "p2p", tab: "policy"},
}

// The first tab is the canonical default when the URL omits it. Devices keep
// their existing optional detail tab, and the React shell owns the root choice.
var consoleViewTabs = map[string][]string{
	"overview": nil, "agent": nil, "agent-stats": nil, "ai-settings": nil, "events": nil, "recovery": nil, "canary": nil,
	"devices":      {"running", "batches", "activity", "capabilities", "terminal-files"},
	"release":      {"software", "config", "ota"},
	"files":        {"published", "pulls"},
	"enrollment":   {"register", "fast", "credentials"},
	"alerts":       {"alerts", "logs"},
	"shadow":       {"events", "rules"},
	"signing":      {"entries", "signers"},
	"organization": {"tree", "dimensions", "labels"},
	"people":       {"members", "roles", "policies", "audit"},
	"operations":   {"approvals", "policy"},
	"p2p":          {"monitor", "bandwidth", "policy"},
	"profile":      {"account", "permissions", "preferences", "sessions", "security"},

	"terminal-policy": {"pull", "apps", "params"},
}

func parseConsolePageRoute(rawQuery string) (consolePageRoute, bool) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return consolePageRoute{}, false
	}
	for key, values := range q {
		if len(values) != 1 || !validOrganizationSearch(key) || !validOrganizationSearch(values[0]) {
			return consolePageRoute{}, false
		}
	}
	rawView := q.Get("view")
	switch {
	case len(q) == 0:
		return consolePageRoute{}, true
	case !q.Has("view"), rawView == "recovery" && (q.Has("event_id") || q.Has("version")):
		return consolePageRoute{standalone: true}, validStandaloneRecoveryQuery(q)
	}

	view, tab := rawView, q.Get("tab")
	if alias, ok := consoleViewAliases[rawView]; ok {
		view = alias.view
		if tab == "" {
			tab = alias.tab
		}
		switch rawView {
		case "enrollments", "enrollment-keys", "bootstrap-links", "logs",
			"projects", "label-keys", "bandwidth", "p2p-policies":
			if tab != alias.tab {
				return consolePageRoute{}, false
			}
		}
	}
	tabs, known := consoleViewTabs[view]
	if !known || q.Has("tab") && (q.Get("tab") == "" || !oneOfConsoleTabs(tab, tabs...)) {
		return consolePageRoute{}, false
	}
	if tab == "" && len(tabs) != 0 && view != "devices" {
		tab = tabs[0]
	}
	route := consolePageRoute{view: view, tab: tab, implicitTab: view == rawView && len(q) == 1, deviceDetail: q.Has("device_id"),
		legacyReviewLink: (view == "canary" || view == "signing") && q.Has("revision") && q.Has("sha256")}
	return route, route.validFilters(rawView, q)
}

func validStandaloneRecoveryQuery(q url.Values) bool {
	for name := range q {
		if !oneOfConsoleTabs(name, "view", "event_id", "version", "state") {
			return false
		}
	}
	return (!q.Has("event_id") || labrecovery.ValidEvent(q.Get("event_id"))) &&
		(!q.Has("version") || q.Has("event_id") && labrecovery.ValidDigest(q.Get("version"))) &&
		(!q.Has("state") || oneOfConsoleTabs(q.Get("state"), recoveryStates...))
}

func (r consolePageRoute) validFilters(rawView string, q url.Values) bool {
	for key, values := range q {
		if key == "view" || key == "tab" {
			continue
		}
		if !r.filterAllowed(rawView, key) || !r.validFilter(key, values[0]) {
			return false
		}
	}
	if q.Has("batch_id") && !q.Has("task_id") {
		return false
	}
	if r.view == "devices" && q.Has("device_id") &&
		(q.Has("device_id_eq") || q.Has("name_eq") || q.Has("name_contains") || q.Has("project_id")) {
		return false
	}
	if q.Has("attendance") && !q.Has("batch_id") {
		return false
	}
	if q.Has("from") || q.Has("to") {
		start, startErr := time.Parse(time.RFC3339, q.Get("from"))
		end, endErr := time.Parse(time.RFC3339, q.Get("to"))
		return startErr == nil && endErr == nil && start.Before(end)
	}
	if q.Has("revision") || q.Has("sha256") {
		return !q.Has("track") && !q.Has("sequence") && q.Has("revision") && q.Has("sha256") && releasereview.ValidID(q.Get("id"))
	}
	if q.Has("id") && (r.view == "signing" || !jarvisUUID(q.Get("id"))) {
		return false
	}
	return !q.Has("sequence") || q.Has("track")
}

func (r consolePageRoute) filterAllowed(rawView, key string) bool {
	switch r.view {
	case "devices":
		return r.allowsManagementFilter(key) || oneOfConsoleTabs(key, "device_id_eq", "name_eq", "name_contains", "project_id")
	case "release":
		if r.tab == "config" {
			return oneOfConsoleTabs(key, "config_task_id", "config_kind", "config_page")
		}
		if r.tab == "ota" {
			return key == "ota_task_id"
		}
		return r.allowsManagementFilter(key) || r.tab == "software" && key == "attendance"
	case "files":
		if r.tab == "pulls" {
			return oneOfConsoleTabs(key, "id", "device_id", "org_node_id", "q", "stage")
		}
		return r.tab == "published" && oneOfConsoleTabs(key, "file_type", "purpose", "platform", "target_model", "scope_mode", "scope_key", "scope_value", "q", "org_node_id")
	case "enrollment":
		switch r.tab {
		case "register":
			return administrationFilter("enrollments", key)
		case "credentials":
			if rawView == "bootstrap-links" {
				return key == "include_revoked"
			}
			return administrationFilter("enrollment-keys", key)
		}
	case "alerts":
		return oneOfConsoleTabs(key, "device_id", "q", "severity", "days", "org_node_id")
	case "organization":
		return r.tab == "tree" && oneOfConsoleTabs(key, "org_node_id", "q")
	case "p2p":
		return r.tab == "monitor" && administrationFilter("p2p", key)
	case "agent":
		return key == "id"
	case "operations":
		return r.tab == "approvals" && key == "id"
	case "events":
		return oneOfConsoleTabs(key, "id", "q", "offset")
	case "shadow":
		return r.tab == "events" && oneOfConsoleTabs(key, "id", "offset")
	case "recovery":
		return oneOfConsoleTabs(key, "id", "offset", "state")
	case "canary":
		return oneOfConsoleTabs(key, "id", "offset", "revision", "sha256")
	case "signing":
		return r.tab == "entries" && oneOfConsoleTabs(key, "track", "sequence", "offset", "id", "revision", "sha256") ||
			r.tab == "signers" && key == "offset"
	}
	return false
}

func (r consolePageRoute) validFilter(key, value string) bool {
	switch key {
	case "config_task_id", "ota_task_id":
		return validTerminalFileUUID(value)
	case "config_kind":
		return oneOfConsoleTabs(value, configKindRuntime, configKindBusiness)
	case "config_page":
		n, err := strconv.Atoi(value)
		return err == nil && n > 0 && n <= 10000 && strconv.Itoa(n) == value
	case "task_id", "batch_id", "installer_key_id":
		return validManagementID(value)
	case "device_id", "device_id_eq":
		return validManagementDeviceID(value)
	case "name_eq", "name_contains":
		return strings.TrimSpace(value) != ""
	case "project_id":
		return strings.TrimSpace(value) != "" && utf8.RuneCountInString(value) <= 64
	case "org_node_id":
		return validOrganizationNodeID(value)
	case "track":
		return releasereview.ValidID(value)
	case "sha256":
		return labrecovery.ValidDigest(value)
	case "id":
		return value != ""
	case "offset", "sequence", "revision", "days":
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || strconv.FormatInt(n, 10) != value {
			return false
		}
		switch key {
		case "offset":
			return n >= 0 && n <= 10000
		case "days":
			return n >= 1 && n <= 30
		default:
			return n >= 1 && n <= 9007199254740991
		}
	case "include_revoked":
		return value == "true" || value == "false"
	case "platform":
		return oneOfConsoleTabs(value, "android", "windows", "linux", "macos") || r.view == "devices" && value == "unknown"
	case "stage":
		return terminalFilePullStage(value)
	case "file_type":
		return oneOfConsoleTabs(value, "apk", "system", "windows_app")
	case "severity":
		return oneOfConsoleTabs(value, "low", "medium", "high", "critical")
	case "attendance":
		return oneOfConsoleTabs(value, "needs_attended", "attending")
	case "status":
		switch r.view {
		case "devices":
			return oneOfConsoleTabs(value, "online", "offline", "error", "maintenance")
		case "release":
			return oneOfConsoleTabs(value, "draft", "running", "paused", "completed", "cancelled")
		case "enrollment":
			return oneOfConsoleTabs(value, "pending", "active", "rejected", "revoked")
		}
	}
	return true
}

func (r consolePageRoute) allowedFor(view store.RBACAuthorityView, modules *recoveryPreviewModules) bool {
	if r.allowsTab(view, modules) {
		return true
	}
	if !r.implicitTab || r.view == "devices" {
		return false
	}
	for _, tab := range consoleViewTabs[r.view] {
		r.tab = tab
		if r.allowsTab(view, modules) {
			return true
		}
	}
	return false
}

func (r consolePageRoute) allowsTab(view store.RBACAuthorityView, modules *recoveryPreviewModules) bool {
	has := func(action string) bool { return slices.Contains(view.Capabilities, action) }
	if report, ok := reports[r.view]; ok {
		return modules != nil && slices.Contains(modules.reports, report.ID) && has("device.read")
	}
	if r.standalone || r.legacyReviewLink {
		return has("governance.read")
	}
	if modules != nil && !r.moduleAvailable(view, *modules) {
		return false
	}
	switch r.view {
	case "", "profile":
		return has("account.session.read")
	case "overview":
		return has("device.read") || has("device.monitor.read") || has("release.read") ||
			has("enrollment.read") || has("governance.read")
	case "agent":
		return has("agent.thread.read")
	case "agent-stats":
		return modules != nil && has(store.RBACActionJarvisStatsRead) && view.Scopes[store.RBACActionJarvisStatsRead].Global
	case "ai-settings":
		return modules != nil && modules.aiSettings && view.Scopes["role.manage"].Global && view.Scopes["membership.manage"].Global
	case "events", "recovery", "canary":
		return has("governance.read")
	case "signing":
		return has("governance.read") && view.Scopes["governance.read"].Global
	case "shadow":
		return has("governance.read") && (r.tab != "rules" || view.Scopes["governance.read"].Global)
	case "devices":
		if r.deviceDetail && !has("device.read") {
			return false
		}
		switch r.tab {
		case "batches":
			return has("release.read")
		case "activity":
			return has("remote_desktop.audit.read") || has("device.monitor.read")
		case "capabilities":
			return has("device.label.read")
		case "terminal-files":
			return has("terminal_file.read")
		default:
			return has("device.read")
		}
	case "release":
		switch r.tab {
		case "config":
			return has("config.read")
		case "ota":
			return has("ota.read")
		default:
			return has("release.read")
		}
	case "files":
		if r.tab == "pulls" {
			return has("terminal_file.read")
		}
		return has("file.read")
	case "enrollment":
		switch r.tab {
		case "fast":
			return has("setup.read")
		case "credentials":
			return has("enrollment.catalog.read")
		default:
			return has("enrollment.read")
		}
	case "alerts":
		return has("device.monitor.read")
	case "organization":
		if r.tab == "tree" {
			return has("device.organization.read")
		}
		return has("catalog.read")
	case "operations":
		if r.tab == "policy" {
			return has(store.RBACActionOperationReviewPolicyManage) && view.Scopes[store.RBACActionOperationReviewPolicyManage].Global
		}
		return slices.ContainsFunc(view.Capabilities, func(action string) bool {
			for _, kind := range []string{"reboot", "software_release", "ota_upgrade", "config_file_deploy"} {
				if action == "operation."+kind+".draft.create" || action == "operation."+kind+".review.decide" {
					return true
				}
			}
			return action == store.RBACActionDraftApprove
		})
	case "people":
		switch r.tab {
		case "roles":
			return view.RoleCatalogRead
		case "audit":
			return has("rbac.audit.read")
		case "policies":
			return has("org.read")
		default:
			return has("membership.read")
		}
	case "p2p":
		switch r.tab {
		case "bandwidth":
			return has("reports.bandwidth.read")
		case "policy":
			return has("catalog.read")
		default:
			return has("reports.p2p.read")
		}
	case "terminal-policy":
		return has("terminal_policy.read")
	default:
		return false
	}
}

func (r consolePageRoute) moduleAvailable(view store.RBACAuthorityView, m recoveryPreviewModules) bool {
	switch r.view {
	case "agent", "agent-stats":
		return m.agentChat
	case "ai-settings":
		return m.aiSettings
	case "events":
		return m.businessJarvis || m.multiEntry
	case "recovery":
		return m.businessJarvis || m.recovery
	case "shadow":
		return m.businessJarvis || r.tab != "rules" && m.shadowOncall
	case "canary", "signing":
		return m.businessJarvis || m.releaseReview
	case "people":
		return view.ManagementEnabled
	case "terminal-policy":
		return m.terminalPolicy
	case "devices":
		return r.tab != "terminal-files" || m.terminalFilePull
	case "files":
		return r.tab != "pulls" || m.terminalFilePull
	case "enrollment":
		return r.tab != "fast" || m.setup
	case "release":
		switch r.tab {
		case "config":
			return m.terminalConfig
		case "ota":
			return m.ota
		}
	}
	return true
}

func administrationFilter(view, key string) bool {
	switch view {
	case "enrollments", "enrollment":
		switch key {
		case "status", "device_id", "installer_key_id", "batch_label", "label_key", "label_value", "org_node_id", "q":
			return true
		}
	case "enrollment-keys":
		return key == "batch_label" || key == "label_key" || key == "label_value" || key == "include_revoked"
	case "bootstrap-links":
		return key == "include_revoked"
	case "p2p":
		return key == "from" || key == "to" || strings.HasPrefix(key, "label.") && len(key) > len("label.")
	}
	return false
}

func (srv *Server) dashboardEntry(board http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		standalone := r.URL.Path == "/dashboard/recovery" && srv.recoveryPreviewEnabled() && !srv.unifiedDashboard
		if (!srv.unifiedDashboard && !standalone) || !recoveryPreviewBrowserSession(r) ||
			len(r.Header.Values("Authorization")) != 0 ||
			r.URL.RawPath != "" || r.URL.Query().Has("grant") {
			board(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		q := make(url.Values)
		path := r.URL.Path
		switch {
		case path == "/dashboard/":
			if r.URL.RawQuery != "" {
				route, valid := parseConsolePageRoute(r.URL.RawQuery)
				if !valid || route.standalone {
					http.NotFound(w, r)
					return
				}
				q = r.URL.Query()
			}
		case r.PathValue("task_id") != "":
			if !validManagementID(r.PathValue("task_id")) {
				http.NotFound(w, r)
				return
			}
			q.Set("view", "tasks")
			q.Set("task_id", r.PathValue("task_id"))
		case r.PathValue("batch_id") != "":
			batch, err := srv.store.GetReleaseBatchByID(r.PathValue("batch_id"))
			if err != nil || batch == nil || !validManagementID(batch.BatchID) || !validManagementID(batch.TaskID) {
				http.NotFound(w, r)
				return
			}
			q.Set("view", "tasks")
			q.Set("task_id", batch.TaskID)
			q.Set("batch_id", batch.BatchID)
		case path == "/dashboard/devices" || r.PathValue("device_id") != "":
			q.Set("view", "devices")
			if id := r.PathValue("device_id"); id != "" {
				if !validManagementDeviceID(id) {
					// Preserve historical device identifiers on the read-only board.
					board(w, r)
					return
				}
				q.Set("device_id", id)
			}
		case path == "/dashboard/recovery":
			if r.URL.RawQuery == "" {
				if !standalone {
					q.Set("view", "recovery")
				}
				break
			}
			route, valid := parseConsolePageRoute(r.URL.RawQuery)
			if !valid || !route.standalone {
				http.NotFound(w, r)
				return
			}
			q = r.URL.Query()
		default:
			view := strings.TrimPrefix(path, "/dashboard/")
			if !isGlobalConsoleView(view) && view != "p2p" && view != "enrollments" {
				http.NotFound(w, r)
				return
			}
			input, err := url.ParseQuery(r.URL.RawQuery)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			q.Set("view", view)
			for key, values := range input {
				if len(values) != 1 {
					http.NotFound(w, r)
					return
				}
				if administrationFilter(view, key) {
					q[key] = values
				}
			}
			if view == "enrollment-keys" && input.Get("revoked") == "true" {
				q.Set("include_revoked", "true")
			}
			if view == "p2p" && (input.Get("from") != "" || input.Get("to") != "") {
				from, to, ok := parseDashboardP2PTimeWindow(w, r)
				if !ok {
					return
				}
				q.Set("from", from.Format(time.RFC3339Nano))
				q.Set("to", to.Format(time.RFC3339Nano))
			}
			if _, valid := parseConsolePageRoute(q.Encode()); !valid {
				http.NotFound(w, r)
				return
			}
		}
		target := recoveryPreviewPath
		if len(q) != 0 {
			target += "?" + q.Encode()
		}
		http.Redirect(w, r, target, http.StatusFound)
	}
}

func (srv *Server) administrationPreview(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !srv.unifiedDashboard || !isDashboardAdministrationRoute(r) {
			writeError(w, http.StatusNotFound, "NOT_FOUND", "管理入口不存在")
			return
		}
		if r.Context().Value(managementCookieKey{}) != true {
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard")
			return
		}
		next(w, r)
	}
}
