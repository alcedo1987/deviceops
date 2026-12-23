//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestJarvisConsolePostgres(t *testing.T) {
	db := pgtest.Open(t)
	app, reader := jarvisBuddyTestPools(t, db)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("41", 32))
	files := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", files)
	const password = "Synthetic-Jarvis-Console-Only"
	pg := store.NewPGStore(app)
	fixture := seedPhase1Browser(t, db, pg, password, files)
	srv := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	srv.EnableJarvisBuddy(reader)

	modelStarted, modelRelease := make(chan struct{}), make(chan struct{})
	releaseModel := sync.OnceFunc(func() { close(modelRelease) })
	signalModel := sync.OnceFunc(func() { close(modelStarted) })
	var slowCalls atomic.Int32
	const slowInput = "东区有多少在线设备"
	const unsupportedHistory = "比较上周在线率"
	const modelRefusalInput = "把设备与其采购单汇总一下"
	const androidShortQuery = "Android有多少台?"
	const forbiddenPlanningInput = "有多少台设备"
	const privateModelValue = "fixture-private-model-value"
	srv.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(ctx context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			last := messages[len(messages)-1]
			if last.Role == "tool" || last.Content == androidShortQuery {
				return consolePGModelReply(`{"action":"aggregate","platform":"android","unexpected":"` + privateModelValue + `"}`), nil
			}
			switch last.Content {
			case slowInput:
				slowCalls.Add(1)
				signalModel()
				select {
				case <-modelRelease:
				case <-ctx.Done():
					return jarvisquery.ToolReply{}, ctx.Err()
				}
				return consolePGModelReply(`{"action":"aggregate","organization_name":"东区","status":"online"}`), nil
			case "全部在线":
				return consolePGModelReply(`{"action":"aggregate","status":" ONLINE "}`), nil
			case "那 Windows 呢":
				return consolePGModelReply(`{"action":"aggregate","inherit_previous":true,"platform":"windows"}`), nil
			case "那 Linux 呢":
				return consolePGModelReply(""), context.DeadlineExceeded
			case "组织 A 有多少在线设备":
				return consolePGModelReply(`{"action":"aggregate","organization_name":"A","status":"online"}`), nil
			case modelRefusalInput:
				reply := consolePGModelReply(`{"reason":"cross_dataset"}`)
				reply.Call.Function.Name = "reject_unsupported_query"
				return reply, nil
			case forbiddenPlanningInput:
				return jarvisquery.ToolReply{}, jarvisquery.ErrForbidden
			default:
				return jarvisquery.ToolReply{}, errors.New("unexpected query fixture input")
			}
		},
	)))
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	operator := w1aPGLogin(t, handler, fixture.Users["operator"], password)
	viewer := w1aPGLogin(t, handler, fixture.Users["viewer"], password)
	hit := func(method, path string, body any, wantStatus int, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		data := ""
		if body != nil {
			data = string(jarvisTestJSON(t, body))
		}
		w := w1aPGExpect(t, handler, w1aPGRequest(method, path, data, cookie), wantStatus)
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("console response must not be cached")
		}
		return w
	}
	readTurn := func(w *httptest.ResponseRecorder) store.JarvisConsoleTurn {
		t.Helper()
		var turn store.JarvisConsoleTurn
		jarvisTestRead(t, w, &turn)
		return turn
	}
	const threads = jarvisAgentRoot + "/threads"
	var thread store.JarvisAgentThread
	jarvisTestRead(t, hit(http.MethodPost, threads, map[string]string{
		"request_id": uuid.NewString(), "title": "Synthetic console ordering",
	}, http.StatusCreated, operator), &thread)
	if !jarvisUUID(thread.ID) || thread.Revision == 0 {
		t.Fatalf("bad thread identity: %+v", thread)
	}
	newQuery := func(text string) jarvisConsoleRequest {
		return jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: text}
	}
	queries := threads + "/" + thread.ID + "/queries"
	history := threads + "/" + thread.ID + "/turns"
	hit(http.MethodPost, queries, newQuery("全部在线"), http.StatusUnauthorized, nil)
	hit(http.MethodPost, queries, newQuery("全部在线"), http.StatusForbidden, viewer)
	var ops struct {
		RunID string `json:"run_id"`
	}
	jarvisTestRead(t, hit(http.MethodPost, history, map[string]any{
		"request_id": uuid.NewString(), "expected_revision": thread.Revision,
		"intent": "read_only", "text": "Synthetic terminal read-only investigation", "device_id": fixture.DeviceID,
	}, http.StatusAccepted, operator), &ops)
	if !jarvisUUID(ops.RunID) {
		t.Fatalf("no real ops run: %+v", ops)
	}

	slow := newQuery(slowInput)
	slowRequest := w1aPGRequest(http.MethodPost, queries, string(jarvisTestJSON(t, slow)), operator)
	slowReply := make(chan *httptest.ResponseRecorder, 1)
	slowDone := make(chan struct{})
	go func() {
		defer close(slowDone)
		slowReply <- w1aPGServe(handler, slowRequest)
	}()
	defer func() {
		releaseModel()
		select {
		case <-slowDone:
		case <-time.After(9 * time.Second):
			t.Error("blocked query did not terminate after releasing the synthetic model")
		}
	}()
	select {
	case <-modelStarted:
	case <-slowDone:
		t.Fatalf("slow request ended before its model hook: %d", (<-slowReply).Code)
	case <-time.After(5 * time.Second):
		t.Fatal("slow request never reached its model")
	}

	pending := readTurn(hit(http.MethodPost, queries, slow, http.StatusAccepted, operator))
	if pending.Ordinal != 2 || pending.Status != "pending" || pending.CompletedAt != nil {
		t.Fatalf("pending replay: %+v", pending)
	}
	conflict := slow
	conflict.Text = "Same identifier, different query."
	hit(http.MethodPost, queries, conflict, http.StatusConflict, operator)
	checkTotal := func(turn store.JarvisConsoleTurn, want int64) jarvisquery.Result {
		t.Helper()
		var out jarvisquery.Result
		if turn.Kind != "query" || turn.Status != "completed" || turn.CompletedAt == nil || turn.ObservedAt == nil ||
			json.Unmarshal(turn.Result, &out) != nil || out.ResultStatus != "READY" || out.QueryID != turn.ID {
			t.Fatalf("bad query result: %+v, %+v", turn, out)
		}
		if total, ok := out.Totals[jarvisquery.DeviceCount]; !ok || total != want {
			t.Fatalf("device count %d (present %t), want %d", total, ok, want)
		}
		return out
	}
	postQuery := func(req jarvisConsoleRequest) store.JarvisConsoleTurn {
		t.Helper()
		return readTurn(hit(http.MethodPost, queries, req, http.StatusOK, operator))
	}
	assertPlannerAudit := func(t *testing.T, turn store.JarvisConsoleTurn, source, reason string, tokens int) {
		t.Helper()
		w1aPGAssert(t, db, "persisted planning source, fallback and token usage", `
			SELECT meta->>'planner_source'=$2 AND meta->>'fallback_reason'=$3
				AND COALESCE((token_usage->>'total_tokens')::integer, 0)=$4
			FROM jarvis.turns WHERE id=$1
		`, turn.ID, source, reason, tokens)
	}
	all := postQuery(newQuery("全部在线"))
	windows := postQuery(newQuery("那 Windows 呢"))
	linux := postQuery(newQuery("那 Linux 呢"))
	checkTotal(all, 1)
	checkTotal(windows, 1)
	checkTotal(linux, 0)
	assertPlannerAudit(t, all, jarvisquery.PlannerModel, jarvisquery.NoFallback, 5)
	assertPlannerAudit(t, linux, jarvisquery.PlannerFastPath, jarvisquery.ModelTimeout, 5)
	w1aPGAssert(t, db, "normalized plan audit survives the handler", `
		SELECT meta->>'normalized'='true' AND meta->>'model_calls'='1'
			AND NOT (meta ? 'first_reject_code') AND NOT (meta ? 'reject_code')
		FROM jarvis.turns WHERE id=$1`, all.ID)
	if all.Ordinal != 3 || windows.Ordinal != 4 || linux.Ordinal != 5 {
		t.Fatalf("fast turns did not complete independently of older pending turns: %+v, %+v, %+v", all, windows, linux)
	}
	var display jarvisConsoleDisplay
	if err := json.Unmarshal(linux.Display, &display); err != nil ||
		!slices.Contains(display.Conditions, jarvisquery.Condition{Filter: jarvisquery.Filter{Field: "status", Op: "eq", Value: "online"}, Origin: jarvisquery.OriginInherited}) ||
		!slices.Contains(display.Conditions, jarvisquery.Condition{Filter: jarvisquery.Filter{Field: "platform", Op: "eq", Value: "linux"}, Origin: jarvisquery.OriginReplaced}) {
		t.Fatalf("Linux fallback did not preserve inherited and replaced conditions: %+v, %v", display, err)
	}

	releaseModel()
	select {
	case response := <-slowReply:
		older := readTurn(w1aPGResponse(t, response, http.StatusOK))
		checkTotal(older, 1)
		if older.ID != pending.ID || older.Ordinal != 2 || !older.CompletedAt.After(*linux.CompletedAt) {
			t.Fatalf("slow request did not preserve its original position: %+v", older)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("slow query did not finish")
	}
	replay := postQuery(slow)
	if replay.ID != pending.ID || replay.Ordinal != pending.Ordinal || slowCalls.Load() != 1 {
		t.Fatalf("same-ID replay called model again: %+v, calls=%d", replay, slowCalls.Load())
	}
	pageBody := hit(http.MethodGet, history, nil, http.StatusOK, operator)
	var page store.JarvisConsoleTurnPage
	jarvisTestRead(t, pageBody, &page)
	if len(page.Items) != 5 || page.Items[0].Kind != "ops_run" || page.Items[0].RunID != ops.RunID ||
		page.Items[0].Status != "pending" || page.Items[1].ID != pending.ID {
		t.Fatalf("persisted timeline: %+v", page.Items)
	}
	for i, turn := range page.Items {
		if turn.Ordinal != int64(i+1) {
			t.Fatalf("turns reordered after refresh: %+v", page.Items)
		}
	}

	clarify := postQuery(newQuery("组织 A 有多少在线设备"))
	display = jarvisConsoleDisplay{}
	if err := json.Unmarshal(clarify.Display, &display); err != nil || clarify.Kind != "clarify" ||
		clarify.Status != "completed" || len(display.Options) != 2 || len(clarify.Result) != 0 {
		t.Fatalf("wrong scoped clarification: %+v, %+v, %v", clarify, display, err)
	}
	for _, option := range display.Options {
		if len(option.OrgPath) != 2 || option.OrgPath[1] != "A" || option.OrgPath[0] == "西区" {
			t.Fatalf("invalid or unauthorized option: %+v", option)
		}
	}
	chosen := display.Options[0]
	confirmation := postQuery(jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query",
		ParentOrdinal: clarify.Ordinal, Organization: &jarvisConsoleOrgChoice{ProjectID: chosen.ProjectID, OrgNodeID: chosen.OrgNodeID}})
	if confirmation.Query == nil || !slices.Contains(confirmation.Query.Filters, jarvisquery.Filter{Field: "org_node_id", Op: "eq", Value: chosen.OrgNodeID}) {
		t.Fatalf("clarification confirmation did not bind the exact visible option: %+v", confirmation)
	}
	assertPlannerAudit(t, clarify, jarvisquery.PlannerModel, jarvisquery.NoFallback, 5)
	assertPlannerAudit(t, confirmation, jarvisquery.PlannerClarifyChoice, jarvisquery.NoFallback, 0)
	clear := postQuery(jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query",
		ParentOrdinal: pending.Ordinal, ClearField: "organization"})
	checkTotal(clear, 1)
	assertPlannerAudit(t, clear, jarvisquery.PlannerReplay, jarvisquery.NoFallback, 0)
	for _, f := range clear.Query.Filters {
		if f.Field == "project_id" || f.Field == "org_node_id" {
			t.Fatalf("cleared organization filter survived replay: %+v", clear.Query)
		}
	}

	reportingActivity := func(t *testing.T) string { return jarvisReportingActivity(t, db) }
	for _, tc := range []struct {
		name, input, message string
		tokens               int
	}{
		{"historical query blocked before model", unsupportedHistory, "当前查询无法回答历史趋势、变化对比或在线率问题。", 0},
		{"explicit model refusal", modelRefusalInput, "无法同时查询这些数据，请将问题拆成单个数据集的查询。", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := reportingActivity(t)
			unsupported := postQuery(newQuery(tc.input))
			if after := reportingActivity(t); after != before {
				t.Fatal("unsupported question reached the dedicated M3 reporting pool")
			}
			var display jarvisConsoleDisplay
			if unsupported.Status != "failed" || unsupported.Query != nil || len(unsupported.Result) != 0 ||
				unsupported.ObservedAt != nil || json.Unmarshal(unsupported.Display, &display) != nil || display.Message != tc.message {
				t.Fatalf("unsupported question has query data or wrong explanation: %+v, display=%+v", unsupported, display)
			}
			assertPlannerAudit(t, unsupported, jarvisquery.PlannerRejected, jarvisquery.UnsupportedQuery, tc.tokens)
			w1aPGAssert(t, db, "rejected turn has no M3 execution receipt or persisted result", `
				SELECT normalized_query IS NULL AND result_payload IS NULL AND observed_at IS NULL
					AND NOT EXISTS (SELECT 1 FROM jarvis.query_audit WHERE query_id=$1)
				FROM jarvis.turns WHERE id=$1
			`, unsupported.ID)
		})
	}
	w1aPGAssert(t, db, "only explicitly requested legacy ops run exists", `SELECT count(*)=1 FROM jarvis.runs WHERE thread_id=$1`, thread.ID)
	w1aPGAssert(t, db, "executed queries produce exactly one console audit per turn; legacy authz versions are positive", `
		SELECT (SELECT count(*)=6 FROM jarvis.query_audit WHERE entry='console' AND result_status='READY')
		   AND (SELECT count(*)=6 FROM jarvis.query_audit WHERE entry='console' AND result_status='READY'
			AND query_id IN (SELECT id FROM jarvis.turns WHERE thread_id=$1 AND actor_authz_version>0))
	`, thread.ID)

	android := postQuery(newQuery(androidShortQuery))
	androidResult := checkTotal(android, 0)
	if got := androidResult.Filters; !slices.Equal(got, []jarvisquery.Filter{{Field: "platform", Op: "eq", Value: "android"}}) {
		t.Fatalf("short Android question changed the count scope: %v", got)
	}
	assertPlannerAudit(t, android, jarvisquery.PlannerFastPath, jarvisquery.ModelInvalid, 10)
	w1aPGAssert(t, db, "failed repair preserves both sanitized codes and the bounded attempt count", `
		SELECT meta->>'first_reject_stage'='schema' AND meta->>'first_reject_code'='unknown_field'
			AND meta->>'reject_stage'='schema' AND meta->>'reject_code'='unknown_field'
			AND meta->>'model_calls'='2' AND meta->>'repair_attempts'='1' AND strpos(meta::text,$2)=0
		FROM jarvis.turns WHERE id=$1`, android.ID, privateModelValue)

	t.Run("planning denial is terminal and idempotent", func(t *testing.T) {
		before := reportingActivity(t)
		denied := newQuery(forbiddenPlanningInput)
		for range 2 {
			response := hit(http.MethodPost, queries, denied, http.StatusForbidden, operator)
			if !bytes.Contains(response.Body.Bytes(), []byte(`"DATASET_FORBIDDEN"`)) {
				t.Fatalf("missing controlled denial code: %s", response.Body.String())
			}
		}
		if after := reportingActivity(t); after != before {
			t.Fatal("planning denial reached the reporting pool")
		}
		w1aPGAssert(t, db, "planning denial persisted without result or retry", `
			SELECT status='failed' AND normalized_query IS NULL AND result_payload IS NULL
				AND meta->>'dataset_failure'='DATASET_FORBIDDEN' AND meta->>'model_calls'='1'
				AND meta->>'fallback_reason'='forbidden' AND meta->>'reject_stage'='plan' AND meta->>'reject_code'='FORBIDDEN'
				AND COALESCE((meta->>'repair_attempts')::int, 0)=0
			FROM jarvis.turns WHERE request_id=$1`, denied.RequestID)
	})

	srv.EnableJarvisBuddy(nil)
	failed := postQuery(newQuery("全部在线"))
	if failed.Status != "failed" || len(failed.Result) != 0 || !bytes.Contains(failed.Display, []byte("暂不可用")) {
		t.Fatalf("missing deviceops_ro pool was reported as a count: %+v", failed)
	}
	w1aPGAssert(t, db, "unavailable reporting is audited and stays a failed turn", `
		SELECT count(*)=1 FROM jarvis.query_audit WHERE query_id=$1 AND entry='console' AND result_status='UNAVAILABLE'
	`, failed.ID)

	// A legacy ops thread also carries the visibility of its target device.
	// Exercise the query-card mask on an owned thread without an ops target.
	srv.EnableJarvisBuddy(reader)
	var scopeThread store.JarvisAgentThread
	jarvisTestRead(t, hit(http.MethodPost, threads, map[string]string{
		"request_id": uuid.NewString(), "title": "Synthetic console scope",
	}, http.StatusCreated, operator), &scopeThread)
	scopeThreadPath := threads + "/" + scopeThread.ID
	privateCard := readTurn(hit(http.MethodPost, scopeThreadPath+"/queries", newQuery(slowInput), http.StatusOK, operator))
	checkTotal(privateCard, 1)
	// An unrelated version change must keep a completely proven card visible.
	w1aPGExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	expanded := hit(http.MethodGet, scopeThreadPath+"/turns", nil, http.StatusOK, operator).Body.Bytes()
	if !bytes.Contains(expanded, []byte("东区")) || !bytes.Contains(expanded, []byte(`"device_count"`)) {
		t.Fatal("unrelated authority change hid prior authorized results")
	}
	if err := pg.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: fixture.DeviceID, Key: fixture.OrganizationKey, Value: "西区"}); err != nil {
		t.Fatal(err)
	}
	w1aPGAssert(t, db, "current authority version increased", `
		SELECT authz_version>(SELECT actor_authz_version FROM jarvis.turns WHERE id=$1) FROM iam.rbac_authority WHERE id=1
	`, privateCard.ID)
	masked := hit(http.MethodGet, scopeThreadPath+"/turns", nil, http.StatusOK, operator)
	for _, forbidden := range []string{"东区", `"device_count"`, `"result_payload"`, `"normalized_query"`, `"project_id"`, `"platform"`, `"user_input"`, `"run_id"`} {
		if bytes.Contains(masked.Body.Bytes(), []byte(forbidden)) {
			t.Fatalf("historical query leaked forbidden bytes: %q", forbidden)
		}
	}
	var maskedPage store.JarvisConsoleTurnPage
	jarvisTestRead(t, masked, &maskedPage)
	if len(maskedPage.Items) != 1 || maskedPage.Items[0].ID != privateCard.ID {
		t.Fatalf("owner's masked history omitted the old round: %+v", maskedPage.Items)
	}
	maskedTurn := maskedPage.Items[0]
	if !maskedTurn.Masked || maskedTurn.UserInput != "" || maskedTurn.Query != nil || len(maskedTurn.Display) != 0 {
		t.Fatalf("old query was not wholly concealed: %+v", maskedTurn)
	}
	empty := readTurn(hit(http.MethodPost, scopeThreadPath+"/queries", newQuery("全部在线"), http.StatusOK, operator))
	checkTotal(empty, 0)
	w1aPGExec(t, db, `DELETE FROM iam.rbac_role_actions a USING iam.rbac_bindings b
		WHERE b.user_id=$1 AND a.role_id=b.role_id AND a.action='device.read'`, fixture.Users["operator"])
	w1aPGExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	hit(http.MethodPost, scopeThreadPath+"/queries", newQuery("全部在线"), http.StatusForbidden, operator)
}

func consolePGModelReply(args string) jarvisquery.ToolReply {
	return jarvisquery.ToolReply{
		Call: jarvisquery.ToolCall{ID: "console-pg-fixture", Type: "function",
			Function: jarvisquery.ToolFunction{Name: "query_devices_current", Arguments: args}},
		Usage: jarvisquery.TokenUsage{PromptTokens: 3, CompletionTokens: 2, TotalTokens: 5},
	}
}
