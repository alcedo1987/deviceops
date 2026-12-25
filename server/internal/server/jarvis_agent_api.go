package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/QF1987/terminal-agent-go/internal/features"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	jarvisAgentRoot       = "/api/v1/ops/jarvis/agent"
	jarvisAgentTextLimit  = 8 << 10
	jarvisAgentMaxSafeInt = 1<<53 - 1
)

type jarvisAgentRoute struct {
	action, thread, run string
	draft               jarvisDraftRoute
	turnOrdinal         int64
}

func jarvisAgentNamespace(raw string) bool {
	for _, p := range []string{raw, path.Clean(raw)} {
		if p == jarvisAgentRoot || strings.HasPrefix(p, jarvisAgentRoot+"/") {
			return true
		}
	}
	return false
}

func parseJarvisAgentRoute(r *http.Request) (jarvisAgentRoute, bool) {
	var route jarvisAgentRoute
	if r.URL.RawPath != "" || r.URL.Path != path.Clean(r.URL.Path) {
		return route, false
	}
	if r.Method == http.MethodGet && r.URL.Path == jarvisAgentRoot+"/stats" {
		return jarvisAgentRoute{action: "stats"}, true
	}
	if draft, claimed := parseJarvisDraftRoute(r); claimed {
		route.draft, route.thread = draft, draft.thread
		return route, draft.action != ""
	}
	rest, ok := strings.CutPrefix(r.URL.Path, jarvisAgentRoot+"/threads")
	if !ok {
		return route, false
	}
	if rest == "" {
		switch r.Method {
		case http.MethodGet:
			return jarvisAgentRoute{action: "list"}, true
		case http.MethodPost:
			return jarvisAgentRoute{action: "create"}, true
		default:
			return route, false
		}
	}
	rest, ok = strings.CutPrefix(rest, "/")
	if !ok {
		return route, false
	}
	parts := strings.Split(rest, "/")
	if !jarvisUUID(parts[0]) {
		return route, false
	}
	route.thread = parts[0]
	switch len(parts) {
	case 1:
		switch r.Method {
		case http.MethodGet:
			route.action = "thread"
		case http.MethodDelete:
			route.action = "delete"
		}
	case 2:
		switch {
		case r.Method == http.MethodGet && parts[1] == "turns":
			route.action = "query-history"
		case r.Method == http.MethodPost && parts[1] == "queries":
			route.action = "query"
		case r.Method == http.MethodPost && oneOfConsoleTabs(parts[1], "turns", "archive", "restore"):
			route.action = parts[1]
		}
	case 3, 4:
		if parts[1] == "turns" {
			action := ""
			switch {
			case len(parts) == 3 && r.Method == http.MethodGet:
				action = "query-turn"
			case len(parts) == 4 && parts[3] == "feedback" && r.Method == http.MethodPut:
				action = "feedback"
			default:
				return route, false
			}
			ordinal, err := strconv.ParseInt(parts[2], 10, 64)
			if err != nil || ordinal <= 0 || ordinal > jarvisAgentMaxSafeInt || strconv.FormatInt(ordinal, 10) != parts[2] {
				return route, false
			}
			route.action, route.turnOrdinal = action, ordinal
			return route, true
		}
		if parts[1] != "runs" || !jarvisUUID(parts[2]) {
			return route, false
		}
		route.run = parts[2]
		switch {
		case len(parts) == 3 && r.Method == http.MethodGet:
			route.action = "run"
		case len(parts) == 4 && parts[3] == "stream" && r.Method == http.MethodGet:
			route.action = "stream"
		case len(parts) == 4 && parts[3] == "cancel" && r.Method == http.MethodPost:
			route.action = "cancel"
		}
	}
	return route, route.action != ""
}

func jarvisAgentSameOrigin(r *http.Request) bool {
	sites := r.Header.Values("Sec-Fetch-Site")
	if len(sites) != 1 || sites[0] != "same-origin" {
		return false
	}
	return r.Method == http.MethodGet && len(r.Header.Values("Origin")) == 0 || sameOriginDashboardWrite(r)
}

type jarvisAgentBrowserStore interface {
	store.ScopeAuthority
	ResolveJarvisAgentActor(context.Context, string) (store.JarvisAgentActor, error)
	CheckJarvisAgentActor(context.Context, store.JarvisAgentActor, bool) error
	CreateJarvisAgentThread(context.Context, store.JarvisAgentActor, string, string) (store.JarvisAgentThread, error)
	ListJarvisAgentThreads(context.Context, store.JarvisAgentActor, store.JarvisAgentListQuery) (store.JarvisAgentThreadPage, error)
	GetJarvisAgentThread(context.Context, store.JarvisAgentActor, string, store.JarvisAgentMessageQuery) (store.JarvisAgentThread, error)
	CreateJarvisAgentTurn(context.Context, store.JarvisAgentActor, string, store.JarvisAgentTurnInput) (store.JarvisAgentRun, error)
	SetJarvisAgentThreadState(context.Context, store.JarvisAgentActor, string, string, uint64) (store.JarvisAgentThread, error)
	GetJarvisAgentRun(context.Context, store.JarvisAgentActor, string, string) (store.JarvisAgentRun, error)
	ReadJarvisAgentStream(context.Context, store.JarvisAgentActor, string, string, uint64, int) (store.JarvisAgentStreamBatch, error)
	CancelJarvisAgentRun(context.Context, store.JarvisAgentActor, string, string, uint64) (store.JarvisAgentRun, error)
}

type jarvisTraceSinkValue struct{ sink TraceSink }

func (srv *Server) EnableJarvisAgentChat() {
	// Keep the disposable recovery dashboard separate from the formal Agent.
	srv.jarvisTraceMu.Lock()
	defer srv.jarvisTraceMu.Unlock()
	if srv.jarvisTraceClosing {
		return
	}
	if srv.currentJarvisTraceSink() == nil {
		sink, _ := jarvisTraceConfiguration(os.Getenv)
		srv.jarvisTracePublished.Store(&jarvisTraceSinkValue{sink: sink})
	}
	srv.jarvisAgentEnabled.Store(true)
	srv.jarvisWorkerEnabled.Store(true)
}

func (srv *Server) DisableJarvisAgentChat() {
	srv.jarvisAgentEnabled.Store(false)
	srv.jarvisWorkerEnabled.Store(false)
}

// SetJarvisWorkerEnabled controls whether the standalone LangGraph investigation
// worker is deployed. Console chat & native Go queries remain available even when false.
func (srv *Server) SetJarvisWorkerEnabled(on bool) {
	srv.jarvisWorkerEnabled.Store(on)
}

func (srv *Server) currentJarvisTraceSink() TraceSink {
	if srv.jarvisTraceSink != nil {
		return srv.jarvisTraceSink
	}
	if loaded := srv.jarvisTracePublished.Load(); loaded != nil {
		return loaded.sink
	}
	return nil
}

// StopJarvisTraceAdmissions seals the trace queue before the HTTP producers shut down.
func (srv *Server) StopJarvisTraceAdmissions() {
	srv.jarvisTraceMu.Lock()
	defer srv.jarvisTraceMu.Unlock()
	if srv.jarvisTraceClosing {
		return
	}
	srv.jarvisTraceClosing = true
	if sink, ok := srv.currentJarvisTraceSink().(interface{ StopAccepting() }); ok {
		sink.StopAccepting()
	}
}

// CloseJarvisTrace waits for the shared exporter drain within the shutdown budget.
func (srv *Server) CloseJarvisTrace(ctx context.Context) {
	srv.StopJarvisTraceAdmissions()
	if sink, ok := srv.currentJarvisTraceSink().(interface{ Close(context.Context) }); ok {
		drain, cancel := context.WithTimeout(ctx, jarvisTraceDrainBudget)
		defer cancel()
		sink.Close(drain)
	}
}

func (srv *Server) jarvisAgentStore() jarvisAgentBrowserStore {
	if !features.Full || !srv.jarvisAgentEnabled.Load() || !srv.unifiedDashboard || srv.recovery != nil {
		return nil
	}
	pg, ok := srv.store.(*store.PGStore)
	if !ok || pg == nil {
		return nil
	}
	return pg
}

var errJarvisAgentLogin = errors.New("dashboard browser session required")

func jarvisAgentBrowserIdentity(r *http.Request, st store.Store) (*store.User, store.JarvisAgentActor, error) {
	digest := accountCookieDigest(r)
	if st == nil || digest == "" || len(r.Header.Values("X-Device-ID")) != 0 || len(r.Header.Values("X-Device-Token")) != 0 {
		return nil, store.JarvisAgentActor{}, errJarvisAgentLogin
	}
	lookup := st.GetUserByToken
	if pg, ok := st.(*store.PGStore); ok {
		lookup = func(tokenHash string) (*store.User, error) {
			return pg.GetUserByTokenContext(r.Context(), tokenHash)
		}
	}
	u, err := lookup(digest)
	if errors.Is(err, store.ErrAuthTokenNotFound) || err == nil && (u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope != nil) {
		return nil, store.JarvisAgentActor{}, errJarvisAgentLogin
	}
	if err != nil {
		return nil, store.JarvisAgentActor{}, err
	}
	return u, store.JarvisAgentActor{UserID: u.ID, SessionSHA: digest}, nil
}

func (srv *Server) jarvisAgentCapabilities(r *http.Request) (bool, bool) {
	st := srv.jarvisAgentStore()
	u := UserFromContext(r)
	p := principalFromRequest(r)
	digest := accountCookieDigest(r)
	if st == nil || u == nil || !p.human || p.share || digest == "" || digest != credentialDigest(r) {
		return false, false
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	actor := store.JarvisAgentActor{UserID: u.ID, SessionSHA: digest}
	if err := st.CheckJarvisAgentActor(ctx, actor, false); err != nil {
		return false, false
	}
	return true, st.CheckJarvisAgentActor(ctx, actor, true) == nil
}

func (srv *Server) registerJarvisAgent(mux *http.ServeMux) {
	mux.HandleFunc(jarvisAgentRoot+"/", srv.handleJarvisAgent)
}

func writeJarvisAgentError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errJarvisAgentLogin), errors.Is(err, store.ErrAuthTokenNotFound):
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "Dashboard browser session required")
	case errors.Is(err, store.ErrJarvisAgentNotFound):
		writeError(w, http.StatusNotFound, "NOT_FOUND", "Agent object is not visible")
	case errors.Is(err, store.ErrJarvisDatasetForbidden):
		writeError(w, http.StatusForbidden, store.JarvisDatasetForbidden, "当前账号无权查询此数据集。")
	case errors.Is(err, store.ErrJarvisAgentForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "Agent operation not authorized")
	case errors.Is(err, store.ErrJarvisAgentCursor):
		writeError(w, http.StatusConflict, "CURSOR_RESET", "Read current Agent state before reconnecting")
	case errors.Is(err, store.ErrJarvisAgentConflict):
		writeError(w, http.StatusConflict, "CONFLICT", "Agent state or revision changed")
	case errors.Is(err, store.ErrJarvisAgentFenced):
		writeError(w, http.StatusConflict, "FENCED", "Worker lease is no longer current")
	case errors.Is(err, errJarvisAgentSize):
		writeError(w, http.StatusRequestEntityTooLarge, "REQUEST_TOO_LARGE", "Agent request exceeds limit")
	case errors.Is(err, errJarvisAgentReadTimeout):
		writeError(w, http.StatusRequestTimeout, "REQUEST_TIMEOUT", "Agent request body timed out")
	case errors.Is(err, store.ErrJarvisAgentInvalid):
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid Agent input")
	default:
		writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", "Agent service is unavailable")
	}
}

var (
	errJarvisAgentSize        = errors.New("agent payload exceeds limit")
	errJarvisAgentReadTimeout = errors.New("agent body read timed out")
)

func decodeJarvisAgent(w http.ResponseWriter, r *http.Request, size int64, value any) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, size))
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			return errJarvisAgentSize
		}
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return errJarvisAgentReadTimeout
		}
		return store.ErrJarvisAgentInvalid
	}
	if !configJSON(body, value) {
		return store.ErrJarvisAgentInvalid
	}
	return nil
}

func decodeJarvisAgentBrowser(ctx context.Context, w http.ResponseWriter, r *http.Request, size int64, value any) error {
	until, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	deadlineErr := controller.SetReadDeadline(until)
	// In-process recorders have no connection to stall. A production writer
	// must expose the underlying connection's read deadline.
	if deadlineErr != nil && (!errors.Is(deadlineErr, http.ErrNotSupported) || r.Context().Value(http.ServerContextKey) != nil) {
		return deadlineErr
	}
	err := decodeJarvisAgent(w, r, size, value)
	if err == nil && deadlineErr == nil {
		_ = controller.SetReadDeadline(time.Time{})
	}
	return err
}

func jarvisAgentListQuery(r *http.Request, threads bool) (store.JarvisAgentListQuery, error) {
	q := store.JarvisAgentListQuery{Bucket: "active", Limit: 20}
	if len(r.URL.RawQuery) > 2048 {
		return q, store.ErrJarvisAgentInvalid
	}
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return q, store.ErrJarvisAgentInvalid
	}
	for field, entries := range values {
		if len(entries) != 1 {
			return q, store.ErrJarvisAgentInvalid
		}
		v := entries[0]
		switch field {
		case "bucket":
			if !threads || !oneOfConsoleTabs(v, "active", "archived") {
				return q, store.ErrJarvisAgentInvalid
			}
			q.Bucket = v
		case "q":
			if !threads || len(v) > 256 || !configText([]byte(v)) || v != strings.TrimSpace(v) {
				return q, store.ErrJarvisAgentInvalid
			}
			q.Q = v
		case "limit":
			if !oneOfConsoleTabs(v, "10", "20", "50") {
				return q, store.ErrJarvisAgentInvalid
			}
			q.Limit, _ = strconv.Atoi(v)
		case "cursor":
			if v == "" || len(v) > 1024 || !configText([]byte(v)) || v != strings.TrimSpace(v) {
				return q, store.ErrJarvisAgentInvalid
			}
			q.Cursor = v
		default:
			return q, store.ErrJarvisAgentInvalid
		}
	}
	return q, nil
}

func (srv *Server) handleJarvisAgent(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	route, valid := parseJarvisAgentRoute(r)
	if valid && route.draft.action != "" && srv.unifiedDashboard {
		srv.handleJarvisActionDraft(w, r, route.draft)
		return
	}
	st := srv.jarvisAgentStore()
	if !valid || !srv.unifiedDashboard || st == nil {
		http.NotFound(w, r)
		return
	}
	if route.action == "feedback" && !jarvisConsoleFeedbackEnabled() {
		http.NotFound(w, r)
		return
	}
	if !jarvisAgentSameOrigin(r) {
		if route.action == "query" {
			jarvisConsoleEvents.WithLabelValues("admission", "cross_origin").Inc()
		}
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "Agent requires a same-origin browser request")
		return
	}
	if route.action == "stats" {
		srv.handleJarvisConsoleStats(w, r)
		return
	}
	if route.action == "query" || route.action == "query-history" || route.action == "query-turn" || route.action == "feedback" {
		srv.handleJarvisConsole(w, r, route)
		return
	}
	if route.action != "list" && route.action != "thread" && (r.URL.RawQuery != "" || r.URL.ForceQuery) {
		writeJarvisAgentError(w, store.ErrJarvisAgentInvalid)
		return
	}
	if route.action == "stream" {
		srv.streamJarvisAgent(w, r, st, route)
		return
	}
	u := UserFromContext(r)
	p := principalFromRequest(r)
	digest := accountCookieDigest(r)
	if u == nil || digest == "" || digest != credentialDigest(r) || !p.human || p.share {
		writeJarvisAgentError(w, errJarvisAgentLogin)
		return
	}
	write := r.Method != http.MethodGet && r.Method != http.MethodHead
	actor := store.JarvisAgentActor{UserID: u.ID, SessionSHA: digest}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if route.action != "cancel" {
		if err := st.CheckJarvisAgentActor(ctx, actor, write); err != nil {
			writeJarvisAgentError(w, err)
			return
		}
	}
	if route.action == "turns" && !srv.jarvisWorkerEnabled.Load() {
		writeError(w, http.StatusServiceUnavailable, "WORKER_NOT_CONFIGURED", "独立深度调查 Worker 未部署；基础设备查询、智能问答与操作草稿可直接使用。")
		return
	}
	value, code, err := jarvisAgentAPI(ctx, w, r, st, actor, route)
	if err != nil {
		writeJarvisAgentError(w, err)
		return
	}
	writeJSON(w, code, value)
}

func jarvisAgentAPI(ctx context.Context, w http.ResponseWriter, r *http.Request, st jarvisAgentBrowserStore,
	actor store.JarvisAgentActor, route jarvisAgentRoute) (any, int, error) {
	switch route.action {
	case "list", "thread":
		q, err := jarvisAgentListQuery(r, route.action == "list")
		if err != nil {
			return nil, 0, err
		}
		if route.action == "list" {
			value, err := st.ListJarvisAgentThreads(ctx, actor, q)
			return value, http.StatusOK, err
		}
		value, err := st.GetJarvisAgentThread(ctx, actor, route.thread, store.JarvisAgentMessageQuery{Cursor: q.Cursor, Limit: q.Limit})
		return value, http.StatusOK, err
	case "create":
		var request struct {
			RequestID string `json:"request_id"`
			Title     string `json:"title"`
		}
		if err := decodeJarvisAgentBrowser(ctx, w, r, 4<<10, &request); err != nil {
			return nil, 0, err
		}
		if !jarvisUUID(request.RequestID) || len(request.Title) > 256 || !configText([]byte(request.Title)) {
			return nil, 0, store.ErrJarvisAgentInvalid
		}
		value, err := st.CreateJarvisAgentThread(ctx, actor, request.RequestID, request.Title)
		return value, http.StatusCreated, err
	case "turns":
		var in struct {
			RequestID        string `json:"request_id"`
			ExpectedRevision uint64 `json:"expected_revision"`
			Text             string `json:"text"`
			DeviceID         string `json:"device_id"`
			Intent           string `json:"intent"`
		}
		// The limit is on the UTF-8 text. Escaping JSON can require six wire
		// bytes for each input byte, plus the fixed envelope.
		if err := decodeJarvisAgentBrowser(ctx, w, r, jarvisAgentTextLimit*6+1024, &in); err != nil {
			return nil, 0, err
		}
		if len(in.Text) > jarvisAgentTextLimit {
			return nil, 0, errJarvisAgentSize
		}
		if in.Intent == "" {
			in.Intent = "read_only"
		}
		if !jarvisUUID(in.RequestID) || !jarvisAgentRevision(in.ExpectedRevision) || !configText([]byte(in.Text)) ||
			strings.TrimSpace(in.Text) == "" || !oneOfConsoleTabs(in.Intent, "read_only", "draft_recovery") ||
			in.DeviceID != "" && !validManagementDeviceID(in.DeviceID) || in.Intent == "draft_recovery" && in.DeviceID == "" {
			return nil, 0, store.ErrJarvisAgentInvalid
		}
		run, err := st.CreateJarvisAgentTurn(ctx, actor, route.thread, store.JarvisAgentTurnInput{
			RequestID: in.RequestID, ExpectedRevision: in.ExpectedRevision, Text: in.Text, DeviceID: in.DeviceID, Intent: in.Intent,
		})
		return map[string]any{"run_id": run.ID, "thread_id": run.ThreadID, "state": run.State, "last_event_id": run.LastEventID}, http.StatusAccepted, err
	case "run":
		value, err := st.GetJarvisAgentRun(ctx, actor, route.thread, route.run)
		return value, http.StatusOK, err
	default:
		var request struct {
			ExpectedRevision uint64 `json:"expected_revision"`
		}
		if err := decodeJarvisAgentBrowser(ctx, w, r, 1024, &request); err != nil {
			return nil, 0, err
		}
		if !jarvisAgentRevision(request.ExpectedRevision) {
			return nil, 0, store.ErrJarvisAgentInvalid
		}
		if route.action == "cancel" {
			value, err := st.CancelJarvisAgentRun(ctx, actor, route.thread, route.run, request.ExpectedRevision)
			return value, http.StatusOK, err
		}
		value, err := st.SetJarvisAgentThreadState(ctx, actor, route.thread, route.action, request.ExpectedRevision)
		return value, http.StatusOK, err
	}
}

func jarvisAgentRevision(n uint64) bool { return n > 0 && n <= jarvisAgentMaxSafeInt }

func exactJarvisAgentJSON(raw []byte, keys ...string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != len(keys) {
		return false
	}
	for _, key := range keys {
		field, ok := fields[key]
		if !ok || bytes.Equal(bytes.TrimSpace(field), []byte("null")) {
			return false
		}
	}
	return true
}
