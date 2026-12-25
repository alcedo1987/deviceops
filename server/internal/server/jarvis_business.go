package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"github.com/QF1987/terminal-agent-go/internal/features"
	"io"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const jarvisBusinessRoot = "/api/v1/ops/jarvis"

type businessJarvis struct {
	server *Server
	pg     *store.PGStore
}

// These exact patterns are shared by the login-cookie and application routers.
var businessJarvisRoutes = []struct {
	pattern string
	handler func(businessJarvis, http.ResponseWriter, *http.Request)
}{
	{"GET /capabilities", businessJarvis.capabilities},
	{"GET /recovery", businessJarvis.recoveries},
	{"POST /recovery", businessJarvis.proposeRecovery},
	{"GET /recovery/{id}", businessJarvis.recovery},
	{"GET /recovery/{id}/proposal", businessJarvis.originalProposal},
	{"POST /recovery/{id}/approve", businessJarvis.approveRecovery},
	{"POST /recovery/{id}/dispatch", businessJarvis.dispatchReboot},
	{"GET /recovery/{id}/execution", businessJarvis.rebootExecution},
	{"POST /recovery/{id}/health", businessJarvis.verifyRebootHealth},
	{"GET /catalog/tracks", businessJarvis.catalogTracks},
	{"GET /catalog/signers", businessJarvis.catalogSigners},
	{"POST /catalog/signers", businessJarvis.registerSigner},
	{"GET /catalog", businessJarvis.catalog},
	{"POST /catalog", businessJarvis.registerCatalog},
	{"GET /catalog/{track}/{sequence}", businessJarvis.catalogEntry},
	{"GET /catalog/{track}/{sequence}/original", businessJarvis.catalogOriginal},
	{"POST /catalog/{track}/{sequence}/withdraw", businessJarvis.withdrawCatalog},
	{"GET /canary", businessJarvis.canaries},
	{"POST /canary", businessJarvis.createCanary},
	{"GET /canary/{id}", businessJarvis.canary},
	{"GET /canary/{id}/evidence", businessJarvis.canaryOriginal},
	{"POST /canary/{id}/advance", businessJarvis.advanceCanary},
	{"GET /shadow/device-rules", businessJarvis.shadowDeviceRules},
	{"GET /shadow/rules", businessJarvis.shadowRules},
	{"POST /shadow/rules", businessJarvis.createShadowRule},
	{"PUT /shadow/rules/{id}", businessJarvis.enableShadowRule},
	{"POST /shadow/evaluate", businessJarvis.evaluateShadow},
	{"GET /shadow/events", businessJarvis.shadowEvents},
	{"GET /shadow/events/{id}", businessJarvis.shadowEvent},
	{"POST /shadow/events/{id}/state", businessJarvis.changeShadowState},
	{"POST /shadow/events/{id}/recovery", businessJarvis.shadowRecovery},
	{"GET /incidents", businessJarvis.incidents},
	{"POST /incidents", businessJarvis.createIncident},
	{"GET /incidents/{id}", businessJarvis.incident},
	{"PUT /incidents/{id}/links", businessJarvis.linkIncident},
}

func businessJarvisPattern(pattern string) string {
	method, route, _ := strings.Cut(pattern, " ")
	return method + " " + jarvisBusinessRoot + route
}

var businessJarvisMatcher = func() *http.ServeMux {
	mux := http.NewServeMux()
	for _, route := range businessJarvisRoutes {
		mux.HandleFunc(businessJarvisPattern(route.pattern), http.NotFound)
	}
	return mux
}()

func isBusinessJarvisPath(rawPath string) bool {
	cleanPath := path.Clean(rawPath)
	return cleanPath == jarvisBusinessRoot || strings.HasPrefix(cleanPath, jarvisBusinessRoot+"/")
}

func isBusinessJarvisRoute(r *http.Request) bool {
	if r.URL.RawPath != "" || r.URL.Path != path.Clean(r.URL.Path) {
		return false
	}
	_, pattern := businessJarvisMatcher.Handler(r)
	// ServeMux's GET also matches HEAD. Require the registered method.
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	return strings.HasPrefix(pattern, method+" ")
}

func (srv *Server) businessJarvis() businessJarvis {
	pg, _ := srv.store.(*store.PGStore)
	if !features.Full || !srv.unifiedDashboard || srv.recovery != nil {
		pg = nil
	}
	return businessJarvis{server: srv, pg: pg}
}

func (srv *Server) registerBusinessJarvis(mux *http.ServeMux) {
	api := srv.businessJarvis()
	if api.pg == nil {
		return
	}
	for _, route := range businessJarvisRoutes {
		mux.HandleFunc(businessJarvisPattern(route.pattern), func(w http.ResponseWriter, r *http.Request) {
			p := principalFromRequest(r)
			if !p.human || p.share || p.explicit == nil {
				writeError(w, http.StatusForbidden, "FORBIDDEN", "Jarvis requires an authorized human principal")
				return
			}
			route.handler(api, w, r)
		})
	}
}

func jarvisDecode(w http.ResponseWriter, r *http.Request, body any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(body); err != nil || d.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid JSON request")
		return false
	}
	return true
}

func jarvisReply(w http.ResponseWriter, status int, value any, err error) {
	switch {
	case err == nil:
		writeJSON(w, status, value)
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "NOT_FOUND", "object is not visible")
	case errors.Is(err, store.ErrJarvisInput):
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "invalid Jarvis input")
	case errors.Is(err, store.ErrJarvisConflict):
		writeError(w, http.StatusConflict, "CONFLICT", "state, scope binding or evidence changed")
	default:
		writeError(w, http.StatusServiceUnavailable, "STORE_UNAVAILABLE", "Jarvis store is unavailable")
	}
}

func jarvisUUID(raw string) bool {
	parsed, err := uuid.Parse(raw)
	return err == nil && parsed.String() == raw && parsed != uuid.Nil
}

func jarvisID(w http.ResponseWriter, r *http.Request) string {
	id := r.PathValue("id")
	if !jarvisUUID(id) {
		jarvisReply(w, 0, nil, sql.ErrNoRows)
		return ""
	}
	return id
}

func jarvisOffset(w http.ResponseWriter, r *http.Request) (int, bool) {
	raw := r.URL.Query().Get("offset")
	if raw == "" {
		return 0, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 10000 {
		jarvisReply(w, 0, nil, store.ErrJarvisInput)
		return 0, false
	}
	return n, true
}

func (a businessJarvis) visibleDevices(w http.ResponseWriter, r *http.Request) (bool, []string, bool) {
	if principalFromRequest(r).global {
		return true, nil, true
	}
	devices, err := a.server.scopedDevices(r, device.DeviceFilters{})
	if err != nil {
		jarvisReply(w, 0, nil, err)
		return false, nil, false
	}
	out := make([]string, 0, len(devices))
	for _, d := range devices {
		out = append(out, d.ID)
	}
	return false, out, true
}

func (a businessJarvis) capabilities(w http.ResponseWriter, r *http.Request) {
	u := UserFromContext(r)
	view, err := a.pg.ReadRBACHumanAuthorityView(r.Context(), u.ID, credentialDigest(r), a.server.consoleAuthorityOptions(r))
	if err != nil {
		writeRBACManagementError(w, err)
		return
	}
	has := func(action string) bool { return slices.Contains(view.Capabilities, action) }
	agentRead := a.server.jarvisAgentStore() != nil && accountCookieDigest(r) != "" && has("agent.thread.read")
	agentWrite := agentRead && has("agent.thread.write")
	globalGovernance := view.Scopes["governance.read"].Global
	aiManage := a.server.jarvisLLMManager() != nil && accountCookieDigest(r) != "" &&
		view.Scopes["role.manage"].Global && view.Scopes["membership.manage"].Global
	response := map[string]any{
		"agent_chat": agentRead, "agent_chat_write": agentWrite,
		"agent_worker":      agentRead && a.server.jarvisWorkerEnabled.Load(),
		"ai_settings_manage": aiManage,
		"planner_mode":      a.server.jarvisPlannerMode(),
		"embedding_mode":    a.server.jarvisEmbeddingMode(),
		"recovery": has("governance.read"), "shadow_oncall": has("governance.read"),
		"incidents": has("governance.read"), "canary": has("governance.read"),
		"catalog": globalGovernance, "shadow_rules": globalGovernance,
		"device_write": has("device.reboot"), "governance_write": has("governance.recovery.write"),
		"recovery_dispatch": a.server.jarvisRebootEnabled && has("governance.recovery.write") && has("device.reboot") && has("device.read"),
	}
	addConsoleAuthorityFields(response, view)
	writeJSON(w, http.StatusOK, response)
}

func requireJarvisGlobal(w http.ResponseWriter, r *http.Request) bool {
	if principalFromRequest(r).global {
		return true
	}
	writeError(w, http.StatusForbidden, "FORBIDDEN", "catalog or rule configuration requires explicit global scope")
	return false
}
