package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	jarvisConsoleWorkBudget             = 12 * time.Second
	jarvisConsoleMultiDatasetWorkBudget = 18 * time.Second
	jarvisMonitorStatusPath             = "/api/v1/ops/monitor/status"
	jarvisConsoleCollectionV2Env        = "JARVIS_CONSOLE_COLLECTION_V2"
)

// The optional module policy is supplied by isolated authorization fixtures.
type jarvisConsoleModulePolicyKey struct{}

type jarvisConsoleRequest struct {
	RequestID        string                  `json:"request_id"`
	Text             string                  `json:"text"`
	Intent           string                  `json:"intent"`
	ParentOrdinal    int64                   `json:"parent_ordinal,omitempty"`
	ClearField       string                  `json:"clear_field,omitempty"`
	Requery          bool                    `json:"requery,omitempty"`
	Organization     *jarvisConsoleOrgChoice `json:"organization,omitempty"`
	OptionID         string                  `json:"option_id,omitempty"`
	RecommendationID string                  `json:"recommendation_id,omitempty"`
}

func (r *jarvisConsoleRequest) UnmarshalJSON(data []byte) error {
	type requestBody jarvisConsoleRequest
	var body requestBody
	if !configJSON(data, &body) {
		return store.ErrJarvisAgentInvalid
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return err
	}
	if _, hasRecommendation := fields["recommendation_id"]; hasRecommendation {
		if body.RecommendationID == "" {
			return store.ErrJarvisAgentInvalid
		}
		for _, key := range []string{"option_id", "clear_field", "requery", "organization"} {
			if _, present := fields[key]; present {
				return store.ErrJarvisAgentInvalid
			}
		}
	}
	*r = jarvisConsoleRequest(body)
	return nil
}

type jarvisConsoleOrgChoice struct {
	ProjectID string `json:"project_id"`
	OrgNodeID string `json:"org_node_id"`
}

type jarvisConsoleDisplay struct {
	Message         string                            `json:"message,omitempty"`
	ErrorCode       string                            `json:"error_code,omitempty"`
	Conditions      []jarvisquery.Condition           `json:"conditions,omitempty"`
	Organization    *jarvisquery.Organization         `json:"organization,omitempty"`
	Options         []jarvisquery.Organization        `json:"options,omitempty"`
	ClarifyKind     string                            `json:"clarify_kind,omitempty"`
	Choices         []jarvisquery.ClarificationChoice `json:"choices,omitempty"`
	Explanation     *jarvisConsoleExplanation         `json:"explanation,omitempty"`
	Recommendations []jarvisConsoleRecommendation     `json:"recommendations,omitempty"`
}

type jarvisConsoleAccess struct {
	actor            store.JarvisAgentActor
	scope            jarvisquery.Scope
	device           bool
	organization     bool
	deviceErr        error
	organizationErr  error
	remote           bool
	remoteErr        error
	release, monitor store.JarvisConsoleModuleAccess
}

func (a jarvisConsoleAccess) checkOrganization() error {
	if a.organizationErr != nil {
		return a.organizationErr
	}
	if !a.organization {
		return store.ErrJarvisAgentForbidden
	}
	return nil
}

func (a jarvisConsoleAccess) checkDataset(dataset string) error {
	if a.deviceErr != nil {
		return a.deviceErr
	}
	if !a.device {
		return store.ErrJarvisDatasetForbidden
	}
	var access store.JarvisConsoleModuleAccess
	switch dataset {
	case jarvisquery.DatasetDevices:
		return nil
	case jarvisquery.DatasetDeliveryOutcomes:
		access = a.release
	case jarvisquery.DatasetDeviceHealth, jarvisquery.DatasetFaultEvents:
		access = a.monitor
	default:
		return jarvisquery.ErrInvalidPlan
	}
	if access.Unavailable {
		return store.ErrRBACPolicyUnavailable
	}
	if !access.Allowed {
		return store.ErrJarvisDatasetForbidden
	}
	return nil
}

func checkJarvisConsoleModule(r *http.Request, st store.Store, path string) store.JarvisConsoleModuleAccess {
	native := r.Clone(r.Context())
	native.Method, native.URL = http.MethodGet, &url.URL{Path: path}
	check := checkRBACRuntimeRequest
	if fixture, ok := r.Context().Value(jarvisConsoleModulePolicyKey{}).(func(*http.Request, store.Store) (*http.Request, int, error)); ok {
		check = fixture
	}
	_, status, err := check(native, st)
	return store.JarvisConsoleModuleAccess{
		Allowed: status == 0 && err == nil, Unavailable: err != nil,
	}
}

func (srv *Server) EnableJarvisConsolePlanner(planner jarvisquery.Planner) {
	srv.jarvisRuntimeMu.Lock()
	srv.jarvisConsolePlanner = planner
	srv.jarvisRuntimeMu.Unlock()
}

func (srv *Server) currentJarvisConsolePlanner() jarvisquery.Planner {
	srv.jarvisRuntimeMu.RLock()
	planner := srv.jarvisConsolePlanner
	srv.jarvisRuntimeMu.RUnlock()
	return planner
}

func (srv *Server) withJarvisConsoleAccess(ctx context.Context, source *http.Request, thread string, write bool,
	run func(context.Context, jarvisConsoleAccess) error,
) error {
	var phaseErr error
	err := withRequestScope(ctx, srv.store, false, func(held context.Context) {
		r := source.WithContext(held)
		u, actor, err := jarvisAgentBrowserIdentity(r, srv.store)
		if err != nil {
			phaseErr = err
			return
		}
		r = withCredential(r, u, actor.SessionSHA)
		pg, ok := srv.store.(*store.PGStore)
		if !ok {
			phaseErr = store.ErrRBACPolicyUnavailable
			return
		}
		threadAction := "agent.thread.read"
		if write {
			threadAction = "agent.thread.write"
		}
		projections, err := pg.ReadRBACNodeProjections(held, actor.UserID, threadAction, "device.read")
		if err != nil {
			phaseErr = err
			return
		}
		if !projections[threadAction].Allowed() {
			phaseErr = store.ErrJarvisAgentForbidden
			return
		}
		device := projections["device.read"]
		organization, orgErr := pg.ReadRBACNodeProjection(held, actor.UserID, "device.organization.read")
		remote, remoteErr := pg.ReadRBACNodeProjection(held, actor.UserID, "remote_desktop.session.manage")
		release, releaseErr := pg.ReadRBACNodeProjection(held, actor.UserID, "release.read")
		monitor, monitorErr := pg.ReadRBACNodeProjection(held, actor.UserID, "device.monitor.read")
		access := jarvisConsoleAccess{
			actor: actor, scope: jarvisDeviceQueryScope(device), device: device.Allowed(),
			organization: organization.Allowed(), organizationErr: orgErr,
			remote: remote.Allowed(), remoteErr: remoteErr,
			release: store.JarvisConsoleModuleAccess{Allowed: release.Allowed(), Unavailable: releaseErr != nil},
			monitor: store.JarvisConsoleModuleAccess{Allowed: monitor.Allowed(), Unavailable: monitorErr != nil},
		}
		if _, installed := r.Context().Value(jarvisConsoleModulePolicyKey{}).(func(*http.Request, store.Store) (*http.Request, int, error)); installed {
			access.release = checkJarvisConsoleModule(r, srv.store, dashboardReleaseCreatePath)
			access.monitor = checkJarvisConsoleModule(r, srv.store, jarvisMonitorStatusPath)
		}
		phase := store.WithJarvisConsoleRemoteAuthority(held, access.remote)
		phase = store.WithJarvisConsoleModules(phase, access.release, access.monitor)
		phase = store.WithJarvisConsoleFeedback(phase, jarvisConsoleFeedbackEnabled())
		// Deploy V2 readers on every replica before enabling new writes.
		phase = store.WithJarvisConsoleCollections(phase, os.Getenv(jarvisConsoleCollectionV2Env) == "1")
		phaseErr = run(store.WithJarvisConsoleDisclosure(phase, access.device, access.organization), access)
	})
	if err != nil {
		return err
	}
	return phaseErr
}

func (srv *Server) handleJarvisConsole(w http.ResponseWriter, r *http.Request, route jarvisAgentRoute) {
	if accountCookieDigest(r) == "" || len(r.Header.Values("Authorization")) != 0 {
		if route.action == "query" {
			recordJarvisAdmissionRejection(errJarvisAgentLogin)
		}
		writeJarvisAgentError(w, errJarvisAgentLogin)
		return
	}
	pg := srv.store.(*store.PGStore)
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if route.action == "query-history" {
		before, limit, err := jarvisConsolePageQuery(r)
		if err == nil {
			err = srv.withJarvisConsoleAccess(ctx, r, route.thread, false, func(c context.Context, a jarvisConsoleAccess) error {
				page, err := pg.ListJarvisConsoleTurns(c, a.actor, route.thread, before, limit)
				if err != nil {
					return err
				}
				for i := range page.Items {
					page.Items[i] = validateJarvisConsoleTurnDTO(jarvisRemoteHistoryTurn(page.Items[i]))
				}
				writeJSON(w, http.StatusOK, page)
				return nil
			})
			if err == nil {
				return
			}
		}
		writeJarvisAgentError(w, err)
		return
	}

	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		if route.action == "query" {
			recordJarvisAdmissionRejection(store.ErrJarvisAgentInvalid)
		}
		writeJarvisAgentError(w, store.ErrJarvisAgentInvalid)
		return
	}
	if route.action == "feedback" {
		srv.handleJarvisConsoleFeedback(ctx, w, r, route)
		return
	}
	if route.action == "query-turn" {
		err := srv.withJarvisConsoleAccess(ctx, r, route.thread, false, func(c context.Context, a jarvisConsoleAccess) error {
			turn, err := pg.GetJarvisConsoleTurn(c, a.actor, route.thread, route.turnOrdinal)
			if err != nil {
				return err
			}
			writeJSON(w, http.StatusOK, validateJarvisConsoleTurnDTO(jarvisRemoteHistoryTurn(turn)))
			return nil
		})
		if err != nil {
			writeJarvisAgentError(w, err)
		}
		return
	}
	var req jarvisConsoleRequest
	if err := decodeJarvisAgentBrowser(ctx, w, r, 16<<10, &req); err != nil {
		recordJarvisAdmissionRejection(err)
		writeJarvisAgentError(w, err)
		return
	}
	if !req.valid() {
		recordJarvisAdmissionRejection(store.ErrJarvisAgentInvalid)
		writeJarvisAgentError(w, store.ErrJarvisAgentInvalid)
		return
	}
	params, err := json.Marshal(req)
	if err != nil {
		recordJarvisAdmissionRejection(err)
		writeJarvisAgentError(w, err)
		return
	}
	var admission store.JarvisConsoleAdmission
	var access jarvisConsoleAccess
	req.Text = strings.TrimSpace(req.Text)
	text := req.Text
	if text == "" && req.RecommendationID == "" {
		text = "按所选条件重新查询"
		if req.Organization != nil {
			text = "选择组织后查询"
		} else if req.OptionID != "" {
			text = "按所选澄清条件查询"
		}
	}
	err = srv.withJarvisConsoleAccess(ctx, r, route.thread, true, func(c context.Context, a jarvisConsoleAccess) error {
		if a.deviceErr != nil {
			return a.deviceErr
		}
		if req.Organization != nil {
			if err := a.checkOrganization(); err != nil {
				return err
			}
		}
		if req.Intent == "remote_select" && a.remoteErr != nil {
			return a.remoteErr
		}
		if !a.device && req.Intent == "query" && req.OptionID == "" {
			return store.ErrJarvisDatasetForbidden
		}
		if !a.device || req.Intent == "remote_select" && !a.remote {
			return store.ErrJarvisAgentForbidden
		}
		access = a
		var admitErr error
		admission, admitErr = pg.AdmitJarvisConsoleTurn(c, a.actor, route.thread, store.JarvisConsoleTurnInput{
			RequestID: req.RequestID, Text: text, Kind: req.Intent, ParentOrdinal: req.ParentOrdinal, OptionID: req.OptionID, Parameters: params,
			RecommendationID: req.RecommendationID,
		})
		if admitErr == nil && admission.Replay && !writeJarvisConsoleTerminalError(w, admission.Turn) {
			code := http.StatusOK
			if admission.Turn.Status == "pending" {
				code = http.StatusAccepted
			}
			writeJSON(w, code, validateJarvisConsoleTurnDTO(jarvisRemoteHistoryTurn(admission.Turn)))
		}
		return admitErr
	})
	cancel()
	if err != nil {
		recordJarvisAdmissionRejection(err)
		writeJarvisAgentError(w, err)
		return
	}
	if admission.Replay {
		return
	}

	// Persist the terminal outcome even if the browser navigates away. Model
	// calls run outside the short authorization and reporting snapshots.
	budget := jarvisConsoleWorkBudget
	if access.release.Allowed || access.monitor.Allowed {
		budget = jarvisConsoleMultiDatasetWorkBudget
	}
	work, stop := context.WithTimeout(context.WithoutCancel(r.Context()), budget)
	defer stop()
	result := srv.runJarvisConsole(work, r, route.thread, req, access, admission, admission.Previous)
	observation := jarvisTerminalObservation(result, req.Text, admission.Previous)
	result.Observation = &observation
	finish, done := context.WithTimeout(context.WithoutCancel(r.Context()), 4*time.Second)
	defer done()
	err = srv.withJarvisConsoleAccess(finish, r, route.thread, false, func(c context.Context, a jarvisConsoleAccess) error {
		turn, err := pg.CompleteJarvisConsoleTurn(c, a.actor, route.thread, admission.Turn.ID, result)
		if err != nil {
			return err
		}
		srv.recordJarvisTerminal(c, turn, result.Planner)
		if writeJarvisConsoleTerminalError(w, turn) {
			return nil
		}
		if turn.Masked && req.RecommendationID != "" {
			return store.ErrJarvisDatasetForbidden
		}
		if result.Planner.FallbackReason == jarvisquery.PermissionDenied || result.Kind == "remote_select" && result.AuditStatus == "FORBIDDEN" ||
			turn.Masked && (req.OptionID != "" || result.Clarification != nil) {
			return store.ErrJarvisAgentForbidden
		}
		var remoteInteractive bool
		if !turn.Masked && a.remote && turn.Status == "completed" && turn.Query != nil && turn.Query.RemoteSelection {
			remoteInteractive, _ = pg.JarvisRemoteSelectionActive(c, a.actor, route.thread, turn.Ordinal, true)
		}
		if !remoteInteractive {
			turn = jarvisRemoteHistoryTurn(turn)
		}
		writeJSON(w, http.StatusOK, jarvisConsoleTurnResponse(r, turn, true, remoteInteractive))
		return nil
	})
	if err != nil {
		writeJarvisAgentError(w, err)
	}
}

func writeJarvisConsoleTerminalError(w http.ResponseWriter, turn store.JarvisConsoleTurn) bool {
	switch turn.DatasetFailure {
	case store.JarvisDatasetForbidden:
		writeJarvisAgentError(w, store.ErrJarvisDatasetForbidden)
		return true
	case store.JarvisDatasetUnavailable:
		writeJarvisAgentError(w, store.ErrRBACPolicyUnavailable)
		return true
	}
	var display jarvisConsoleDisplay
	if turn.Status != "failed" || json.Unmarshal(turn.Display, &display) != nil || display.ErrorCode != "UNAVAILABLE" {
		return false
	}
	writeError(w, http.StatusServiceUnavailable, "UNAVAILABLE", display.Message)
	return true
}

func jarvisRemoteHistoryTurn(turn store.JarvisConsoleTurn) store.JarvisConsoleTurn {
	if turn.Masked || turn.Kind != "remote_select" && (turn.Query == nil || !turn.Query.RemoteSelection) {
		return turn
	}
	if turn.Status == "failed" {
		turn.Display = json.RawMessage(`{"message":"远程设备选择未完成，请重新发起。"}`)
	} else {
		turn.Display = json.RawMessage(`{"message":"曾发起远程设备选择。请重新查询后选台。"}`)
	}
	turn.Kind, turn.UserInput, turn.DatasetID = "remote_select", "", ""
	turn.Query, turn.Result, turn.ObservedAt = nil, nil, nil
	return turn
}

func jarvisConsolePageQuery(r *http.Request) (int64, int, error) {
	before, limit := int64(0), 20
	if len(r.URL.RawQuery) > 128 {
		return 0, 0, store.ErrJarvisAgentInvalid
	}
	v, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return 0, 0, store.ErrJarvisAgentInvalid
	}
	for key, values := range v {
		if len(values) != 1 {
			return 0, 0, store.ErrJarvisAgentInvalid
		}
		n, err := strconv.ParseInt(values[0], 10, 64)
		if err != nil || n < 1 || n > jarvisAgentMaxSafeInt {
			return 0, 0, store.ErrJarvisAgentInvalid
		}
		switch key {
		case "before":
			before = n
		case "limit":
			if n > 20 {
				return 0, 0, store.ErrJarvisAgentInvalid
			}
			limit = int(n)
		default:
			return 0, 0, store.ErrJarvisAgentInvalid
		}
	}
	return before, limit, nil
}

func (r *jarvisConsoleRequest) valid() bool {
	if !jarvisUUID(r.RequestID) || len(r.Text) > 2048 || !configText([]byte(r.Text)) ||
		r.ParentOrdinal < 0 || r.ParentOrdinal > jarvisAgentMaxSafeInt ||
		!oneOfConsoleTabs(r.Intent, "query", "remote_select") {
		return false
	}
	text := strings.TrimSpace(r.Text)
	actions := 0
	if r.ClearField != "" {
		if !oneOfConsoleTabs(r.ClearField, "platform", "status", "organization", "org_node_id", "project_id", "name", "device_id") {
			return false
		}
		actions++
	}
	if r.Requery {
		actions++
	}
	if r.Organization != nil {
		if !validOrganizationProjectID(r.Organization.ProjectID) || !validOrganizationNodeID(r.Organization.OrgNodeID) {
			return false
		}
		actions++
	}
	if r.OptionID != "" {
		if len(r.OptionID) > 32 || strings.TrimSpace(r.OptionID) != r.OptionID || !configText([]byte(r.OptionID)) {
			return false
		}
		actions++
	}
	if r.RecommendationID != "" {
		if r.Text != "" || !jarvisquery.IsDeviceRecommendationID(r.RecommendationID) {
			return false
		}
		actions++
	}
	if actions == 0 {
		return r.ParentOrdinal == 0 && text != ""
	}
	return actions == 1 && r.ParentOrdinal > 0 && text == "" && r.Intent == "query"
}

func (srv *Server) runJarvisConsole(ctx context.Context, r *http.Request, thread string, req jarvisConsoleRequest,
	access jarvisConsoleAccess, admission store.JarvisConsoleAdmission, previous *store.JarvisConsoleTurn,
) (completion store.JarvisConsoleCompletion) {
	started := time.Now()
	var observation *jarvisquery.ObservationV1
	defer func() { completion.Observation = observation }()
	pg := srv.store.(*store.PGStore)
	sources := admission.Sources
	kind := "query"
	if req.Intent == "remote_select" {
		kind = "remote_select"
	}
	plannerAudit := jarvisquery.PlannerAudit{Source: jarvisquery.PlannerRejected, FallbackReason: jarvisquery.NoFallback}
	var usage json.RawMessage
	fail := func(message string) store.JarvisConsoleCompletion {
		display, _ := json.Marshal(jarvisConsoleDisplay{Message: message})
		return store.JarvisConsoleCompletion{Kind: kind, Status: "failed", Display: display, TokenUsage: usage, Planner: plannerAudit}
	}
	datasetFailure := func(dataset string, err error) store.JarvisConsoleCompletion {
		code := store.JarvisDatasetUnavailable
		if errors.Is(err, store.ErrJarvisDatasetForbidden) || errors.Is(err, store.ErrJarvisAgentForbidden) ||
			errors.Is(err, jarvisquery.ErrForbidden) {
			code = store.JarvisDatasetForbidden
		}
		outcome := fail("")
		outcome.DatasetID, outcome.DatasetFailure = dataset, code
		return outcome
	}
	requestedDataset := jarvisquery.RequestedDataset(req.Text)
	naturalQuery := req.Intent == "query" && req.ParentOrdinal == 0
	needsWindow := naturalQuery && jarvisquery.NeedsThreadContext(req.Text)
	if naturalQuery && requestedDataset != "" {
		if err := access.checkDataset(requestedDataset); err != nil {
			plannerAudit.DatasetID = requestedDataset
			if errors.Is(err, store.ErrJarvisDatasetForbidden) {
				plannerAudit.FallbackReason = jarvisquery.PermissionDenied
			}
			return datasetFailure(requestedDataset, err)
		}
	}
	previousClarificationReply := previous != nil && !previous.Masked && previous.ClarificationReply
	if previous != nil && (previous.Masked || previous.Query == nil || previous.Status != "completed" ||
		previous.DatasetID != jarvisquery.DatasetDevices ||
		req.Organization == nil && previous.Kind != "query" && previous.Kind != "remote_select" ||
		req.Organization != nil && previous.Kind != "clarify") {
		previous = nil
	}
	if req.ParentOrdinal > 0 && req.OptionID == "" && admission.RecommendationQuery == nil && previous == nil {
		return fail("原查询条件已不可用，请重新输入。")
	}

	in := jarvisquery.PlanInput{
		Input: req.Text, Scope: admission.Scope, AllowOrganization: access.organization, AllowRemote: admission.AllowRemote,
		Replay: req.Requery, ClearField: req.ClearField, AllowClarification: req.ParentOrdinal == 0,
		RequireRemote: req.Intent == "remote_select", PreviousClarificationReply: previousClarificationReply,
		AllowRelease: access.release.Allowed, AllowMonitor: access.monitor.Allowed, UseThreadContext: naturalQuery,
	}
	var threadContext store.JarvisConsoleContext
	in.Refresh = func(callCtx context.Context) (jarvisquery.PlanningAuthority, error) {
		var authority jarvisquery.PlanningAuthority
		err := srv.withJarvisConsoleAccess(callCtx, r, thread, true, func(c context.Context, current jarvisConsoleAccess) error {
			dataset := requestedDataset
			if dataset == "" {
				dataset = jarvisquery.DatasetDevices
			}
			if err := current.checkDataset(dataset); err != nil {
				return err
			}
			if !sameJarvisScope(admission.Scope, current.scope) {
				authority.ContextBlock = "scope_changed"
				return store.ErrJarvisDatasetForbidden
			}
			if req.Intent == "remote_select" && current.remoteErr != nil {
				return current.remoteErr
			}
			authority = jarvisquery.PlanningAuthority{
				Scope: current.scope, AllowOrganization: current.organization, AllowRemote: admission.AllowRemote && current.remote,
				AllowRelease: current.release.Allowed, AllowMonitor: current.monitor.Allowed,
			}
			if needsWindow {
				var err error
				threadContext, err = pg.JarvisConsoleContext(c, current.actor, thread, admission.Turn.Ordinal)
				if err != nil {
					return err
				}
				authority.Window, authority.BlockedContextOrdinal = threadContext.Window, threadContext.BlockedContextOrdinal
				authority.DraftAfterOrdinal = threadContext.DraftAfterOrdinal
				authority.BlockedReleaseOrdinal = threadContext.BlockedReleaseOrdinal
				authority.BlockedImplicitOrdinal = threadContext.BlockedImplicitOrdinal
				authority.ContextBlock, authority.ContextSkipped = threadContext.ContextBlock, threadContext.ContextSkipped
			}
			return nil
		})
		// The callback only returns an in-memory projection. The native scope
		// lease and the context-read transaction have ended before model I/O.
		return authority, err
	}
	if in.ClearField == "org_node_id" || in.ClearField == "project_id" {
		in.ClearField = "organization"
	}
	var old jarvisConsoleDisplay
	// UI actions already have a server-validated parent. Free text can only
	// inherit from the S1 projection, never the historical display snapshot.
	if previous != nil && req.ParentOrdinal > 0 {
		in.Previous = previous.Query
		if len(previous.Display) > 0 && json.Unmarshal(previous.Display, &old) == nil {
			in.PreviousOrganization = old.Organization
		}
	}
	var choice *jarvisquery.Organization
	var plan jarvisquery.PlannedQuery
	var refinedRemote bool
	if naturalQuery && requestedDataset == "" && previous != nil && previous.Ordinal+1 == admission.Turn.Ordinal &&
		previous.Kind == "remote_select" && previous.Query.RemoteSelection {
		// The legacy filter-only picker refinement is a fresh local query,
		// not S1 reuse. No picker row, previous object identifier, or
		// normalized picker plan can enter the model loop.
		local := in
		local.Previous = previous.Query
		var err error
		plan, refinedRemote, err = jarvisquery.RefineRemoteSelection(local)
		if refinedRemote {
			sources = admission.PreviousSources
			kind = "remote_select"
			if errors.Is(err, jarvisquery.ErrRemoteForbidden) {
				const message = "当前账号无法发起远控选台。"
				plannerAudit.FallbackReason = jarvisquery.PermissionDenied
				outcome := fail(message)
				outcome.Display, _ = json.Marshal(jarvisConsoleDisplay{Message: message, ErrorCode: "FORBIDDEN"})
				outcome.DatasetID, outcome.Action, outcome.AuditStatus = jarvisquery.DatasetDevices, jarvisquery.List, "FORBIDDEN"
				outcome.Elapsed = time.Since(started)
				return outcome
			}
			if err != nil {
				return fail("无法安全续接上次选台，请明确设备条件。")
			}
			plannerAudit = plan.PlannerAudit
		}
	}
	switch {
	case refinedRemote:
		// Re-run the resulting plan below through native authority, current
		// organization resolution and the read-only reporting executor.
	case req.RecommendationID != "":
		if admission.RecommendationQuery == nil {
			return fail("该推荐查询已不可用，请重新输入。")
		}
		plan.Query = *admission.RecommendationQuery
		plan.Organization = admission.RecommendationOrganization
		for _, filter := range plan.Query.Filters {
			plan.Conditions = append(plan.Conditions, jarvisquery.Condition{Filter: filter, Origin: jarvisquery.OriginInherited})
		}
		plannerAudit.Source = jarvisquery.PlannerReplay
	case req.OptionID != "":
		if admission.ClarificationQuery == nil {
			return fail("该澄清选项已不可用，请重新输入。")
		}
		plan.Query = *admission.ClarificationQuery
		for _, filter := range plan.Query.Filters {
			plan.Conditions = append(plan.Conditions, jarvisquery.Condition{Filter: filter, Origin: jarvisquery.OriginExplicit})
		}
		plannerAudit.Source = jarvisquery.PlannerClarifyChoice
	case req.Organization != nil:
		for i := range old.Options {
			candidate := &old.Options[i]
			if candidate.ProjectID == req.Organization.ProjectID && candidate.OrgNodeID == req.Organization.OrgNodeID {
				choice = candidate
				break
			}
		}
		if choice == nil || choice.Name == "" {
			return fail("所选组织已不可用，请重新查询。")
		}
		plan = jarvisquery.PlannedQuery{Query: *previous.Query, OrganizationName: choice.Name, Conditions: old.Conditions,
			ContinuesClarification: previous.ClarificationReply}
		plannerAudit.Source = jarvisquery.PlannerClarifyChoice
	default:
		planner := srv.currentJarvisConsolePlanner()
		if planner == nil {
			planner = jarvisquery.NewConsolePlanner(nil, srv.JarvisRetriever())
		}
		var err error
		plan, err = planner.Plan(ctx, in)
		plannedObservation := plan.Observation()
		observation = &plannedObservation
		if audit := plan.PlannerAudit; audit.Valid() {
			plannerAudit = audit
			slog.InfoContext(ctx, "JARVIS_CONSOLE_QUERY_PLANNED",
				"planner_source", audit.Source, "fallback_reason", audit.FallbackReason,
				"first_reject_stage", audit.FirstRejectStage, "first_reject_code", audit.FirstRejectCode,
				"reject_stage", audit.RejectStage, "reject_code", audit.RejectCode,
				"dataset_id", audit.DatasetID, "model_calls", audit.ModelCalls, "search_calls", audit.SearchCalls,
				"query_calls", audit.QueryCalls, "repair_attempts", audit.RepairAttempts,
				"normalized", audit.Normalized, "latency_ms", audit.LatencyMS)
		}
		usage, _ = json.Marshal(plan.Usage)
		switch {
		case errors.Is(err, store.ErrJarvisAgentForbidden), errors.Is(err, store.ErrJarvisDatasetForbidden),
			errors.Is(err, jarvisquery.ErrPlanningContextChanged):
			dataset := requestedDataset
			if dataset == "" {
				dataset = jarvisquery.DatasetDevices
			}
			plannerAudit.Source, plannerAudit.FallbackReason = jarvisquery.PlannerRejected, jarvisquery.PermissionDenied
			return datasetFailure(dataset, store.ErrJarvisDatasetForbidden)
		case errors.Is(err, store.ErrRBACPolicyUnavailable):
			dataset := requestedDataset
			if dataset == "" {
				dataset = jarvisquery.DatasetDevices
			}
			return datasetFailure(dataset, err)
		}
		if len(plan.ContextOrdinals) > 0 {
			var sourceErr error
			if plan.UsesCollection {
				sources, sourceErr = threadContext.CollectionDependencies(plan.ContextOrdinals...)
			} else {
				sources, sourceErr = threadContext.Dependencies(plan.ContextOrdinals...)
			}
			if sourceErr != nil {
				return datasetFailure(jarvisquery.DatasetDevices, store.ErrJarvisDatasetForbidden)
			}
		}
		remoteForbidden := errors.Is(err, jarvisquery.ErrRemoteForbidden)
		if remoteForbidden || errors.Is(err, jarvisquery.ErrForbidden) {
			plannerAudit.Source, plannerAudit.FallbackReason = jarvisquery.PlannerRejected, jarvisquery.PermissionDenied
			if !remoteForbidden && req.Intent != "remote_select" {
				dataset := plannerAudit.DatasetID
				if !jarvisquery.KnownDataset(dataset) {
					dataset = jarvisquery.DatasetDevices
				}
				if authorityErr := access.checkDataset(dataset); authorityErr != nil {
					err = authorityErr
				}
				return datasetFailure(dataset, err)
			}
			message := "当前账号没有该设备查询权限。"
			if remoteForbidden || req.Intent == "remote_select" {
				kind = "remote_select"
				message = "当前账号无法发起远控选台。"
			}
			outcome := fail(message)
			outcome.Display, _ = json.Marshal(jarvisConsoleDisplay{Message: message, ErrorCode: "FORBIDDEN"})
			if kind == "remote_select" {
				outcome.DatasetID, outcome.Action, outcome.AuditStatus = jarvisquery.DatasetDevices, jarvisquery.List, "FORBIDDEN"
				outcome.Elapsed = time.Since(started)
			}
			return outcome
		}
		if message := plan.Rejection.Message(); message != "" {
			return fail(message)
		}
		if err != nil {
			message := "暂时无法把这句话转成支持的设备查询，请明确设备条件后重试。"
			switch plan.FallbackReason {
			case jarvisquery.ModelUnconfigured:
				message = "控制台查询模型尚未配置，内置查询无法识别这个问题。请明确设备条件后重试。"
			case jarvisquery.ModelTimeout:
				message = "模型规划超时，内置查询无法识别这个问题。请稍后重试，或补充设备条件。"
			case jarvisquery.ModelInvalid, jarvisquery.ModelUnavailable:
				message = "模型暂未生成可用的设备查询，请明确设备条件后重试。"
			}
			return fail(message)
		}
	}
	if explanation := plan.Explanation; explanation != nil {
		if os.Getenv(jarvisConsoleCollectionV2Env) != "1" || !naturalQuery || plan.Query.DatasetID != "" ||
			plan.Clarification != nil || plan.Rejection != "" ||
			len(plan.ContextOrdinals) != 1 || plan.ContextOrdinals[0] != explanation.SourceOrdinal {
			return fail("当前无法核验上一轮结果，请重新查询。")
		}
		recommendations := make([]jarvisConsoleRecommendation, 0, len(explanation.Recommendations))
		for _, action := range explanation.Recommendations {
			recommendations = append(recommendations, jarvisConsoleRecommendation{ID: action.ID, Label: action.Label})
		}
		display, _ := json.Marshal(jarvisConsoleDisplay{
			Message: explanation.Message,
			Explanation: &jarvisConsoleExplanation{
				SchemaVersion: 1, SourceOrdinal: explanation.SourceOrdinal, Recommendations: recommendations,
			},
		})
		return store.JarvisConsoleCompletion{
			Kind: "query", Status: "completed", DatasetID: jarvisquery.DatasetDevices,
			Display: display, Planner: plannerAudit, TokenUsage: usage, Sources: sources,
		}
	}
	if clarification := plan.Clarification; clarification != nil {
		if !in.AllowClarification || !clarification.Valid() || req.Intent == "remote_select" && !clarification.RemoteSelection {
			return fail("当前查询条件无法继续澄清，请重新输入。")
		}
		message, choices := clarification.Display(admission.AllowRemote)
		clarifyKind := "intent"
		if clarification.NeedsTaskID() {
			if err := access.checkDataset(jarvisquery.DatasetDeliveryOutcomes); err != nil {
				return datasetFailure(jarvisquery.DatasetDeliveryOutcomes, err)
			}
			clarifyKind = "release_task"
		} else if len(choices) == 0 {
			return fail("当前查询条件无法继续澄清，请重新输入。")
		}
		display, _ := json.Marshal(jarvisConsoleDisplay{Message: message, ClarifyKind: clarifyKind, Choices: choices})
		return store.JarvisConsoleCompletion{
			Kind: "clarify", Status: "completed", Display: display, TokenUsage: usage, Planner: plannerAudit,
			Clarification: clarification, RequiresRemote: clarification.RemoteSelection, Sources: sources,
		}
	}
	if plan.Query.RemoteSelection {
		kind = "remote_select"
	}
	if req.Intent == "remote_select" && !plan.Query.RemoteSelection {
		return fail("请选择远控设备或补充选台条件。")
	}
	queryOutcome := func(message, audit string) store.JarvisConsoleCompletion {
		outcome := fail(message)
		outcome.AuditStatus, outcome.Action, outcome.DatasetID = audit, plan.Query.Action, plan.Query.DatasetID
		outcome.Elapsed = time.Since(started)
		return outcome
	}
	if !jarvisquery.KnownDataset(plan.Query.DatasetID) {
		return fail("当前查询条件不受支持，请调整后重试。")
	}
	if srv.jarvisBuddy == nil {
		if plan.Query.DatasetID == jarvisquery.DatasetDevices && req.RecommendationID == "" {
			return queryOutcome("设备查询暂不可用，请稍后重试。", "UNAVAILABLE")
		}
		return datasetFailure(plan.Query.DatasetID, store.ErrRBACPolicyUnavailable)
	}
	var collection store.JarvisConsoleCollectionCapture
	completeQuery := func(executable jarvisquery.AuthzQueryPlan, value jarvisquery.Result, err error) store.JarvisConsoleCompletion {
		if err != nil {
			if req.RecommendationID != "" && (errors.Is(err, store.ErrJarvisDatasetForbidden) || errors.Is(err, store.ErrRBACPolicyUnavailable)) {
				return datasetFailure(plan.Query.DatasetID, err)
			}
			if errors.Is(err, jarvisquery.ErrForbidden) {
				if kind == "remote_select" {
					return queryOutcome("当前账号没有该设备查询权限。", "FORBIDDEN")
				}
				outcome := datasetFailure(plan.Query.DatasetID, err)
				outcome.AuditStatus, outcome.Action, outcome.Elapsed = "FORBIDDEN", plan.Query.Action, time.Since(started)
				return outcome
			}
			if !errors.Is(err, jarvisquery.ErrResultTooLarge) {
				return queryOutcome("查询暂不可用，请稍后重试。", "UNAVAILABLE")
			}
		}
		payload := jarvisConsoleResultJSON(value, plan.Query.Action)
		if err != nil || payload == nil {
			const message = "查询结果过大，请缩小查询范围。"
			outcome := queryOutcome(message, "RESULT_TOO_LARGE")
			outcome.Display, _ = json.Marshal(jarvisConsoleDisplay{Message: message, ErrorCode: "QUERY_RESULT_TOO_LARGE"})
			return outcome
		}
		normalized := executable.Query()
		var display json.RawMessage
		if normalized.DatasetID == jarvisquery.DatasetDevices {
			display, _ = json.Marshal(jarvisConsoleDisplay{Conditions: plan.Conditions, Organization: plan.Organization})
		} else if !jarvisquery.ValidateStep2Result(payload, normalized, admission.Turn.ID) {
			const message = "查询结果无法核验，请重新查询。"
			outcome := queryOutcome(message, "UNAVAILABLE")
			outcome.Display, _ = json.Marshal(jarvisConsoleDisplay{Message: message, ErrorCode: "QUERY_RESULT_INVALID"})
			return outcome
		}
		return store.JarvisConsoleCompletion{
			Kind: kind, Status: "completed", DatasetID: normalized.DatasetID, Action: normalized.Action,
			Query: &normalized, Result: payload, Display: display, TokenUsage: usage, ObservedAt: &value.ObservedAt,
			AuditStatus: value.ResultStatus, Elapsed: time.Since(started), Planner: plannerAudit,
			ClarificationReply: plan.ContinuesClarification, Sources: sources, ContextDeviceIDs: value.ContextDeviceIDs,
			CollectionCapture: collection,
		}
	}
	if plan.Query.DatasetID != jarvisquery.DatasetDevices {
		if plan.OrganizationName != "" || plan.Organization != nil || plan.Query.RemoteSelection {
			return fail("当前数据集不支持这些查询条件。")
		}
		executable, err := jarvisquery.NewPlan(plan.Query, admission.Scope)
		if err != nil {
			return fail("当前查询条件不受支持，请调整后重试。")
		}
		var value jarvisquery.Result
		var queryErr error
		// The reporting pool is independent, so authority stays held until the
		// Step 2 query's repeatable-read snapshot completes.
		err = srv.withJarvisConsoleAccess(ctx, r, thread, true, func(held context.Context, current jarvisConsoleAccess) error {
			if err := current.checkDataset(plan.Query.DatasetID); err != nil {
				return err
			}
			if !sameJarvisScope(admission.Scope, current.scope) {
				return store.ErrJarvisDatasetForbidden
			}
			if err := pg.RecheckJarvisConsoleSources(held, current.actor, thread, sources); err != nil {
				return err
			}
			value, queryErr = srv.executeJarvisReporting(held, current.actor, executable.Query(), current.scope, admission.Turn.ID)
			return nil
		})
		if err != nil {
			return datasetFailure(plan.Query.DatasetID, err)
		}
		return completeQuery(executable, value, queryErr)
	}

	// Refresh native authority before M3. If scope changed during planning the
	// admitted snapshot is no longer a safe basis for executing this request.
	var current jarvisConsoleAccess
	err := srv.withJarvisConsoleAccess(ctx, r, thread, true, func(_ context.Context, a jarvisConsoleAccess) error {
		current = a
		return nil
	})
	if err != nil && !errors.Is(err, store.ErrJarvisAgentForbidden) || current.deviceErr != nil {
		return datasetFailure(plan.Query.DatasetID, store.ErrRBACPolicyUnavailable)
	}
	if err != nil || !current.device || !sameJarvisScope(admission.Scope, current.scope) {
		if kind == "remote_select" {
			return queryOutcome("当前账号权限已变更，请重新查询。", "FORBIDDEN")
		}
		return datasetFailure(plan.Query.DatasetID, store.ErrJarvisDatasetForbidden)
	}
	if plan.Query.RemoteSelection {
		if current.remoteErr != nil {
			return queryOutcome("暂时无法核对远控权限，请稍后重试。", "UNAVAILABLE")
		}
		if !current.remote {
			return queryOutcome("当前账号无法发起远控选台。", "FORBIDDEN")
		}
	}
	if plan.Organization != nil && admission.RecommendationQuery == nil {
		choice = plan.Organization
		plan.OrganizationName = choice.Name
		if plan.OrganizationName == "" {
			return fail("原组织条件已不可用，请重新选择。")
		}
	}
	if plan.OrganizationName != "" {
		if err := current.checkOrganization(); err != nil {
			if errors.Is(err, store.ErrJarvisAgentForbidden) {
				return queryOutcome("当前账号无法查询组织范围。", "FORBIDDEN")
			}
			const message = "当前设备组织授权暂不可验证，请稍后重试。"
			outcome := queryOutcome(message, "UNAVAILABLE")
			outcome.Display, _ = json.Marshal(jarvisConsoleDisplay{Message: message, ErrorCode: "UNAVAILABLE"})
			return outcome
		}
		options, err := srv.resolveJarvisReportingOrganizations(ctx, current.actor.UserID, plan.OrganizationName, choice)
		switch {
		case err != nil:
			return queryOutcome("设备组织暂不可查询，请稍后重试。", "UNAVAILABLE")
		case len(options) == 0:
			return fail("当前可见范围内没有找到该组织。")
		case len(options) > 24:
			return fail("同名组织过多，请具体说明组织路径。")
		case len(options) > 1:
			display, _ := json.Marshal(jarvisConsoleDisplay{
				Message: "请从当前可见的路径中选择组织。", Conditions: plan.Conditions, Options: options, ClarifyKind: "organization",
			})
			return store.JarvisConsoleCompletion{Kind: "clarify", Status: "completed", Query: &plan.Query,
				DatasetID: jarvisquery.DatasetDevices, Display: display, TokenUsage: usage, Planner: plannerAudit,
				ClarificationReply: plan.ContinuesClarification, Sources: sources}
		}
		plan = plan.WithOrganization(options[0])
	}
	executable, err := jarvisquery.NewPlan(plan.Query, current.scope)
	if err != nil {
		return fail("当前查询条件不受支持，请调整后重试。")
	}
	var value jarvisquery.Result
	var queryErr error
	err = srv.withJarvisConsoleAccess(ctx, r, thread, true, func(held context.Context, current jarvisConsoleAccess) error {
		if err := current.checkDataset(plan.Query.DatasetID); err != nil {
			return err
		}
		if !sameJarvisScope(admission.Scope, current.scope) {
			return store.ErrJarvisDatasetForbidden
		}
		if kind == "remote_select" && (!current.remote || current.remoteErr != nil) {
			if current.remoteErr != nil {
				return current.remoteErr
			}
			return store.ErrJarvisAgentForbidden
		}
		if plan.Organization != nil {
			if err := current.checkOrganization(); err != nil {
				return err
			}
		}
		if err := pg.RecheckJarvisConsoleSources(held, current.actor, thread, sources); err != nil {
			return err
		}
		if os.Getenv(jarvisConsoleCollectionV2Env) == "1" {
			held = store.WithJarvisConsoleCollectionCapture(held, &collection)
		}
		value, queryErr = srv.executeJarvisReporting(held, current.actor, executable.Query(), current.scope, admission.Turn.ID)
		return nil
	})
	if err != nil {
		if kind == "remote_select" && (errors.Is(err, store.ErrJarvisDatasetForbidden) || errors.Is(err, store.ErrJarvisAgentForbidden)) {
			return queryOutcome("当前账号权限已变更，请重新查询。", "FORBIDDEN")
		}
		return datasetFailure(plan.Query.DatasetID, err)
	}
	return completeQuery(executable, value, queryErr)
}

func sameJarvisScope(a, b jarvisquery.Scope) bool {
	return a.Global == b.Global && slices.EqualFunc(a.Nodes, b.Nodes, func(x, y jarvisquery.NodeSelector) bool {
		return x.ProjectID == y.ProjectID && x.Descendants == y.Descendants &&
			slices.Equal(x.PathKeys, y.PathKeys) && slices.Equal(x.PathValues, y.PathValues)
	})
}

func jarvisDeviceQueryScope(p store.RBACNodeProjection) jarvisquery.Scope {
	return jarvisquery.Scope{Global: p.Global, Nodes: p.Nodes}
}

func jarvisExtraQueryScope(p store.RBACNodeProjection) jarvisquery.NodeScope {
	return jarvisquery.NodeScope{Global: p.Global, Nodes: p.Nodes}
}

func (srv *Server) executeJarvisReporting(ctx context.Context, actor store.JarvisAgentActor, query jarvisquery.Query, expected jarvisquery.Scope, id string, additionalActions ...string) (jarvisquery.Result, error) {
	pg := srv.store.(*store.PGStore)
	actions := append([]string{"device.read"}, additionalActions...)
	switch query.DatasetID {
	case jarvisquery.DatasetDeliveryOutcomes:
		actions = append(actions, "release.read")
	case jarvisquery.DatasetDeviceHealth, jarvisquery.DatasetFaultEvents:
		actions = append(actions, "device.monitor.read")
	}
	if query.RemoteSelection {
		actions = append(actions, "remote_desktop.session.manage")
	}
	if slices.ContainsFunc(query.Filters, func(f jarvisquery.Filter) bool { return f.Field == "project_id" }) {
		actions = append(actions, "device.organization.read")
	}
	var value jarvisquery.Result
	err := pg.WithJarvisReportingScope(ctx, actor.UserID, actions, func(reporting context.Context, p map[string]store.RBACNodeProjection) error {
		scope := jarvisDeviceQueryScope(p["device.read"])
		if !sameJarvisScope(expected, scope) {
			return store.ErrJarvisDatasetForbidden
		}
		for _, action := range actions[1:] {
			if action == "release.read" {
				release := jarvisExtraQueryScope(p[action])
				scope.Release = &release
			} else {
				scope.Additional = append(scope.Additional, jarvisExtraQueryScope(p[action]))
			}
		}
		plan, err := jarvisquery.NewPlan(query, scope)
		if err != nil {
			return err
		}
		value, err = srv.jarvisBuddy.Execute(store.WithJarvisContextContributors(reporting), plan, id)
		return err
	})
	return value, err
}

func (srv *Server) resolveJarvisReportingOrganizations(ctx context.Context, user, name string, choice *jarvisquery.Organization, additionalActions ...string) ([]jarvisquery.Organization, error) {
	pg := srv.store.(*store.PGStore)
	var matches []jarvisquery.Organization
	actions := append([]string{"device.read", "device.organization.read"}, additionalActions...)
	err := pg.WithJarvisReportingScope(ctx, user, actions,
		func(reporting context.Context, p map[string]store.RBACNodeProjection) error {
			scope := jarvisDeviceQueryScope(p["device.read"])
			for _, action := range actions[1:] {
				scope.Additional = append(scope.Additional, jarvisExtraQueryScope(p[action]))
			}
			var err error
			matches, err = srv.jarvisBuddy.ResolveOrganizations(reporting, scope, name, choice)
			return err
		})
	return matches, err
}

func jarvisConsoleResultJSON(result jarvisquery.Result, action string) json.RawMessage {
	// Leave room for PostgreSQL's jsonb serialization separators. A large
	// listing still reports its original total and exposes native pagination.
	for {
		value, err := json.Marshal(result)
		if err != nil {
			return nil
		}
		if len(value) <= 120<<10 {
			return value
		}
		if action != jarvisquery.List || len(result.Rows) < 2 {
			return nil
		}
		result.Rows = result.Rows[:len(result.Rows)/2]
		result.HasMore = true
	}
}
