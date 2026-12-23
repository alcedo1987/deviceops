package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const jarvisBuddyPath = "/api/v1/ops/jarvis/buddy/query"

type jarvisBuddyReader interface {
	Execute(context.Context, jarvisquery.AuthzQueryPlan, string) (jarvisquery.Result, error)
	ResolveOrganizations(context.Context, jarvisquery.Scope, string, *jarvisquery.Organization) ([]jarvisquery.Organization, error)
}

type jarvisBuddyRequest struct {
	Input        string `json:"input"`
	Editing      bool   `json:"editing"`
	Organization *struct {
		ProjectID string `json:"project_id"`
		OrgNodeID string `json:"org_node_id"`
	} `json:"organization,omitempty"`
}

type jarvisBuddyReply struct {
	Message  string                     `json:"message"`
	Delivery string                     `json:"delivery"`
	Target   string                     `json:"target,omitempty"`
	Filters  []jarvisquery.Filter       `json:"filters,omitempty"`
	Options  []jarvisquery.Organization `json:"options,omitempty"`
	Result   *jarvisquery.Result        `json:"result,omitempty"`
}

func (srv *Server) EnableJarvisBuddy(reader *store.JarvisQueryReader) {
	srv.jarvisBuddy = nil
	if reader != nil {
		srv.jarvisBuddy = reader
	}
}

func (srv *Server) handleJarvisBuddy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !srv.unifiedDashboard || srv.recovery != nil {
		http.NotFound(w, r)
		return
	}
	if !jarvisAgentSameOrigin(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "Jarvis 浮窗需要同源请求")
		return
	}
	if accountCookieDigest(r) == "" || len(r.Header.Values("Authorization")) != 0 {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请先登录 Dashboard")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	var req jarvisBuddyRequest
	if err := decodeJarvisAgentBrowser(ctx, w, r, 4<<10, &req); err != nil {
		writeJarvisAgentError(w, err)
		return
	}
	req.Input = strings.TrimSpace(req.Input)
	if req.Input == "" || len(req.Input) > 1024 || !utf8.ValidString(req.Input) ||
		strings.IndexFunc(req.Input, unicode.IsControl) >= 0 ||
		req.Organization != nil && (!validOrganizationProjectID(req.Organization.ProjectID) || !validOrganizationNodeID(req.Organization.OrgNodeID)) {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "浮窗查询参数无效")
		return
	}
	if err := withRequestScope(ctx, srv.store, false, func(held context.Context) {
		srv.queryJarvisBuddy(w, r.WithContext(held), req)
	}); err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "当前设备授权暂不可验证")
	}
}

func (srv *Server) queryJarvisBuddy(w http.ResponseWriter, r *http.Request, req jarvisBuddyRequest) {
	u, actor, err := jarvisAgentBrowserIdentity(r, srv.store)
	if err != nil {
		writeJarvisAgentError(w, err)
		return
	}
	r = withCredential(r, u, actor.SessionSHA)
	touchAuthenticatedAccountSession(r, srv.store)
	pg, ok := srv.store.(*store.PGStore)
	if !ok {
		writeJarvisBuddyUnavailable(w)
		return
	}
	projections, err := pg.ReadRBACNodeProjections(r.Context(), actor.UserID, "agent.tool.read", "device.read",
		"remote_desktop.session.manage", "device.organization.read", "enrollment.catalog.read")
	if err != nil {
		writeJarvisBuddyUnavailable(w)
		return
	}
	device := projections["device.read"]
	if !device.Allowed() || !projections["agent.tool.read"].Allowed() {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "账号没有当前设备读取授权")
		return
	}
	scope := jarvisDeviceQueryScope(device)
	intent, err := jarvisquery.ResolveIntent(r.Context(), srv.JarvisRetriever(), req.Input,
		jarvisquery.AuthorizedCatalog(scope, projections["remote_desktop.session.manage"].Allowed(), projections["enrollment.catalog.read"].Allowed()))
	switch {
	case errors.Is(err, jarvisquery.ErrForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "当前账号没有该操作权限")
		return
	case err != nil:
		writeJarvisBuddyUnavailable(w)
		return
	case req.Organization != nil && intent.Organization == "":
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "此查询没有待选择的组织")
		return
	case intent.Target == "":
		writeJSON(w, http.StatusOK, jarvisBuddyHandoff())
		return
	case intent.Query == nil:
		writeJSON(w, http.StatusOK, jarvisBuddyReply{Message: "已找到对应页面。", Delivery: "auto_navigate", Target: intent.Target})
		return
	}

	started := time.Now()
	queryID := uuid.NewString()
	// Audit executed dataset attempts, including dependency failures, using
	// only catalog identifiers and timing. Navigation and handoff have no audit.
	record := func(status string) bool {
		auditCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Second)
		defer cancel()
		return pg.AppendJarvisBuddyQueryAudit(auditCtx, u.ID, queryID, intent.Query.DatasetID,
			intent.Query.Action, status, time.Since(started)) == nil
	}
	if srv.jarvisBuddy == nil {
		record("UNAVAILABLE")
		writeJarvisBuddyUnavailable(w)
		return
	}
	var organization *jarvisquery.Organization
	if intent.Organization != "" {
		if !projections["device.organization.read"].Allowed() {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "当前账号没有设备组织读取授权")
			return
		}
		var choice *jarvisquery.Organization
		if req.Organization != nil {
			choice = &jarvisquery.Organization{ProjectID: req.Organization.ProjectID, OrgNodeID: req.Organization.OrgNodeID}
		}
		resolveCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		matches, err := srv.resolveJarvisReportingOrganizations(resolveCtx, actor.UserID, intent.Organization, choice, "agent.tool.read")
		cancel()
		switch {
		case err != nil:
			record("UNAVAILABLE")
			writeJarvisBuddyUnavailable(w)
			return
		case len(matches) == 0 && choice != nil:
			writeError(w, http.StatusForbidden, "FORBIDDEN", "所选组织已不可用")
			return
		case len(matches) == 0:
			reply := jarvisBuddyHandoff()
			reply.Message = "当前可见范围内未找到匹配的组织，可在 Agent 控制台补充条件。"
			writeJSON(w, http.StatusOK, reply)
			return
		case len(matches) > 1:
			writeJSON(w, http.StatusOK, jarvisBuddyReply{
				Message: "找到多个同名组织，请选择组织路径。", Delivery: "clarify", Options: matches,
			})
			return
		}
		organization = &matches[0]
		intent.Query.Filters = append(intent.Query.Filters,
			jarvisquery.Filter{Field: "project_id", Op: "eq", Value: organization.ProjectID},
			jarvisquery.Filter{Field: "org_node_id", Op: "eq", Value: organization.OrgNodeID})
	}
	plan, err := jarvisquery.NewPlan(*intent.Query, scope)
	if err != nil {
		if errors.Is(err, jarvisquery.ErrForbidden) {
			writeError(w, http.StatusForbidden, "FORBIDDEN", "当前设备查询超出授权")
		} else {
			writeJSON(w, http.StatusOK, jarvisBuddyHandoff())
		}
		return
	}

	queryCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	result, err := srv.executeJarvisReporting(queryCtx, actor, plan.Query(), scope, queryID, "agent.tool.read")
	cancel()
	switch {
	case errors.Is(err, jarvisquery.ErrForbidden) || errors.Is(err, store.ErrJarvisDatasetForbidden):
		record("FORBIDDEN")
		writeError(w, http.StatusForbidden, "FORBIDDEN", "当前设备查询超出授权")
	case err != nil:
		record("UNAVAILABLE")
		writeJarvisBuddyUnavailable(w)
	case !record(result.ResultStatus):
		writeJarvisBuddyUnavailable(w)
	default:
		if intent.Remote {
			writeJSON(w, http.StatusOK, jarvisBuddyReply{Message: "请选择在线设备，开始预检。", Delivery: "open_remote_picker",
				Target: intent.Target, Filters: result.Filters})
			return
		}
		delivery := "auto_navigate"
		if req.Editing && !intent.ExplicitAction && intent.Query.Action == jarvisquery.Aggregate {
			delivery = "suggest_button"
		}
		writeJSON(w, http.StatusOK, jarvisBuddyReply{Message: jarvisBuddySummary(result, organization), Delivery: delivery,
			Target: intent.Target, Filters: result.Filters, Result: &result})
	}
}

func jarvisBuddyHandoff() jarvisBuddyReply {
	return jarvisBuddyReply{Message: "这个问题需要进一步分析，可以在 Agent 控制台继续。", Delivery: "handoff_to_console"}
}

func writeJarvisBuddyUnavailable(w http.ResponseWriter) {
	writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "设备查询暂不可用，请稍后重试")
}

func jarvisBuddySummary(result jarvisquery.Result, org *jarvisquery.Organization) string {
	device := "设备"
	platform := map[string]string{"windows": "Windows", "macos": "macOS", "linux": "Linux", "android": "Android", "unknown": "未知平台"}
	status := map[string]string{"online": "在线", "offline": "离线", "error": "故障", "maintenance": "维护中"}
	var conditions []string
	if org != nil {
		path := strings.Join(org.OrgPath, " / ")
		if path == "" {
			path = org.ProjectName
		}
		if path != "" {
			conditions = append(conditions, path)
		}
	}
	for _, filter := range result.Filters {
		switch filter.Field {
		case "platform":
			device = " " + platform[filter.Value] + " 设备"
		case "status":
			conditions = append(conditions, status[filter.Value])
		}
	}
	message := fmt.Sprintf("共有 %d 台%s", result.Totals[jarvisquery.DeviceCount], device)
	if len(conditions) > 0 {
		message += "（" + strings.Join(conditions, "、") + "）"
	}
	return message + "。"
}
