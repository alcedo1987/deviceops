//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestJarvisRemoteSelectionPostgres(t *testing.T) {
	db := pgtest.Open(t)
	app, reader := jarvisBuddyTestPools(t, db)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("41", 32))
	t.Setenv("FILE_STORAGE_DIR", t.TempDir())
	pg := store.NewPGStore(app)
	const password = "Synthetic-Jarvis-Remote-Only"
	f := seedPhase1Browser(t, db, pg, password, os.Getenv("FILE_STORAGE_DIR"))
	if err := jarvisRemoteChromeFixtures(t.Context(), db, pg, f, true); err != nil {
		t.Fatal(err)
	}
	for _, platform := range []string{"linux", "macos", "unknown"} {
		id := "synthetic-select-" + platform
		w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
			VALUES ($1,$1,'fixture','','online',NOW(),'fixture','{}',NOW(),'{}',$2)`, id, platform)
		for _, label := range []store.LabelValue{{Key: f.LabelKey, Value: "A"}, {Key: f.OrganizationKey, Value: "东区"}} {
			if err := pg.UpsertDeviceLabel(t.Context(), store.DeviceLabel{
				DeviceID: id, Key: label.Key, Value: label.Value, Source: store.LabelSourceManual,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	extra := grantJarvisFixtureRole(t, db, f.Users["operator"], f.ProjectID, store.OrganizationNodeID(f.ProjectID,
		[]store.LabelValue{{Key: f.OrganizationKey, Value: "备用区"}, {Key: f.LabelKey, Value: "A"}}), "remote_desktop.session.manage")
	srv := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	srv.EnableJarvisBuddy(reader)
	srv.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(func(_ context.Context,
		messages []jarvisquery.ToolMessage, tools []jarvisquery.ToolDefinition,
	) (jarvisquery.ToolReply, error) {
		if messages[len(messages)-1].Content != "选一台使用桌面平台的设备" {
			return jarvisquery.ToolReply{}, errors.New("fixture exercises fallback for this phrase")
		}
		for _, tool := range tools {
			if tool.Function.Name == "select_remote_device" {
				return jarvisquery.ToolReply{Call: jarvisquery.ToolCall{
					ID: "synthetic-remote-tool", Type: "function",
					Function: jarvisquery.ToolFunction{Name: "select_remote_device",
						Arguments: `{"platform":"macos"}`},
				}}, nil
			}
		}
		return jarvisquery.ToolReply{}, errors.New("remote capability was not exposed")
	})))
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	operator := w1aPGLogin(t, handler, f.Users["operator"], password)
	viewer := w1aPGLogin(t, handler, f.Users["viewer"], password)

	hit := func(method, path string, body any, status int, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		raw := ""
		if body != nil {
			raw = string(jarvisTestJSON(t, body))
		}
		req := w1aPGRequest(method, path, raw, cookie)
		req.Header.Set("X-DeviceOps-Jarvis-Surface", "1.0")
		return w1aPGExpect(t, handler, req, status)
	}
	var thread store.JarvisAgentThread
	jarvisTestRead(t, hit(http.MethodPost, jarvisAgentRoot+"/threads",
		map[string]string{"request_id": uuid.NewString(), "title": "Synthetic selection"}, 201, operator), &thread)
	path := jarvisAgentRoot + "/threads/" + thread.ID
	submit := func(params map[string]any) (store.JarvisConsoleTurn, *httptest.ResponseRecorder) {
		t.Helper()
		params["request_id"], params["intent"] = uuid.NewString(), "query"
		reply := hit(http.MethodPost, path+"/queries", params, 200, operator)
		var turn store.JarvisConsoleTurn
		jarvisTestRead(t, reply, &turn)
		return turn, reply
	}
	assertRemote := func(turn store.JarvisConsoleTurn, count int64, rows int, more bool) jarvisquery.Result {
		t.Helper()
		var out jarvisquery.Result
		if err := json.Unmarshal(turn.Result, &out); err != nil {
			t.Fatalf("remote result unavailable: %+v: %v", turn, err)
		}
		if turn.Kind != "remote_select" || turn.Status != "completed" || turn.Query == nil ||
			!turn.Query.RemoteSelection || turn.Query.Action != "list" || turn.Query.Limit != 3 ||
			out.Totals["device_count"] != count || len(out.Rows) != rows || out.HasMore != more {
			t.Fatalf("remote result mismatch: %+v; %+v", turn, out)
		}
		for _, item := range out.Rows {
			if item["status"] != "online" || item["platform"] == "unknown" {
				t.Fatal("M3 returned a nonselectable platform/status")
			}
		}
		return out
	}
	preflight := func(t *testing.T, ordinal int64, id string, status int, code string) {
		t.Helper()
		body := jarvisTestJSON(t, map[string]any{"device_id": id, "entry": "dashboard",
			"selection": map[string]any{"thread_id": thread.ID, "ordinal": ordinal}})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, w1aPGRequest(http.MethodPost, dashboardRemoteSessionsPath, string(body), operator))
		var result struct {
			Error  string `json:"error"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatalf("invalid preflight response: %v", err)
		}
		if response.Code != status || result.Error != code || status == 200 && result.Status != store.RemoteDesktopStatusPending {
			t.Fatalf("preflight returned HTTP %d, code %q, session status %q; want HTTP %d and code %q",
				response.Code, result.Error, result.Status, status, code)
		}
	}

	android, reply := submit(map[string]any{"text": "我想远程操作一台安卓设备"})
	assertRemote(android, 4, 3, true)
	if !bytes.Contains(reply.Body.Bytes(), []byte(`"remote_interactive":true`)) ||
		!bytes.Contains(reply.Body.Bytes(), []byte("DeviceCandidatePicker")) {
		t.Fatalf("fresh authorized card missing its projection: %s", reply.Body.String())
	}
	refined, _ := submit(map[string]any{"text": "只看一号线的"})
	out := assertRemote(refined, 1, 1, false)
	if out.Rows[0]["device_id"] != jarvisBatch3AndroidID || !bytes.Contains(refined.Display, []byte("inherited")) {
		t.Fatalf("incorrect inherited single candidate: %+v", refined)
	}
	w1aPGAssert(t, db, "remote filter refinement did not send a model call or persist picker history as S1 context", `SELECT
		meta->>'planner_source'='fast_path' AND coalesce((meta->>'model_calls')::int,0)=0
		AND NOT (meta ? 'context_sources')
		FROM jarvis.turns WHERE id=$1`, refined.ID)
	t.Run("remote_preflight_rechecks_organization_and_platform", func(t *testing.T) {
		preflight(t, refined.Ordinal, jarvisBatch3AndroidID+"-other-1", 409, "SELECTION_STALE")
		preflight(t, refined.Ordinal, f.DeviceID, 409, "SELECTION_STALE")
	})
	cleared, _ := submit(map[string]any{"text": "", "parent_ordinal": refined.Ordinal, "clear_field": "organization"})
	assertRemote(cleared, 4, 3, true)
	if jarvisQueryHasOrganization(cleared.Query) {
		t.Fatal("organization identifiers survived paired clear")
	}
	clarify, _ := submit(map[string]any{"text": "我想远程操作组织“A”的安卓设备"})
	var choices jarvisConsoleDisplay
	if err := json.Unmarshal(clarify.Display, &choices); err != nil || clarify.Kind != "clarify" ||
		clarify.Query == nil || !clarify.Query.RemoteSelection || len(choices.Options) < 2 {
		t.Fatalf("remote clarification: %+v; %v", clarify, err)
	}
	for _, org := range choices.Options {
		if strings.Contains(strings.Join(org.OrgPath, "/"), "一号线") {
			resolved, _ := submit(map[string]any{"text": "", "parent_ordinal": clarify.Ordinal,
				"organization": map[string]string{"project_id": org.ProjectID, "org_node_id": org.OrgNodeID}})
			assertRemote(resolved, 1, 1, false)
			break
		}
	}
	for _, platform := range []string{"Windows", "Linux", "macOS"} {
		turn, _ := submit(map[string]any{"text": "我想远程操作一台" + platform + "设备"})
		assertRemote(turn, 1, 1, false)
	}
	fromModel, _ := submit(map[string]any{"text": "选一台使用桌面平台的设备"})
	assertRemote(fromModel, 1, 1, false)
	all, _ := submit(map[string]any{"text": "我想远程操作一台设备"})
	allResult := assertRemote(all, 7, 3, true)
	t.Run("remote_preflight_consumes_turn_once_across_matching_targets", func(t *testing.T) {
		for _, row := range allResult.Rows {
			if row["device_id"] == f.DeviceID {
				t.Fatal("fixture must exercise a matching target beyond the inline rows")
			}
		}
		preflight(t, all.Ordinal, f.DeviceID, 200, "")
		preflight(t, all.Ordinal, f.DeviceID, 409, "SELECTION_USED")
		preflight(t, all.Ordinal, jarvisBatch3AndroidID, 409, "SELECTION_USED")
		w1aPGAssert(t, db, "one native pending preflight, no active connection", `
			SELECT (SELECT count(*)=1 FROM ops.remote_desktop_sessions WHERE status='pending')
			   AND EXISTS (SELECT FROM ops.remote_desktop_sessions WHERE status='pending' AND device_id=$1)
			   AND NOT EXISTS (SELECT FROM ops.remote_desktop_sessions WHERE status='active')`, f.DeviceID)
	})

	windows, _ := submit(map[string]any{"text": `连上设备名 "Phase 1 合成设备 A"`})
	assertRemote(windows, 1, 1, false)
	preflight(t, windows.Ordinal, jarvisBatch3AndroidID, 409, "SELECTION_STALE")
	ordinary, _ := submit(map[string]any{"text": "有多少台设备在线"})
	if ordinary.Kind != "query" || ordinary.Query == nil || ordinary.Query.RemoteSelection || jarvisQueryHasOrganization(ordinary.Query) {
		t.Fatal("remote query contaminated an ordinary query")
	}
	preflight(t, windows.Ordinal, f.DeviceID, 409, "SELECTION_STALE")
	hit(http.MethodPost, path+"/queries", map[string]string{
		"request_id": uuid.NewString(), "intent": "remote_select", "text": "我想远程操作一台安卓设备"}, 403, viewer)

	history := hit(http.MethodGet, path+"/turns", nil, 200, operator).Body.Bytes()
	for _, forbidden := range []string{jarvisBatch3AndroidID, "remote_interactive", "DeviceCandidatePicker", jarvisBatch3AndroidName} {
		if bytes.Contains(history, []byte(forbidden)) {
			t.Fatalf("remote historic selection leaked %q", forbidden)
		}
	}
	w1aPGExec(t, db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1 AND role_id=$2`, f.Users["operator"], extra)
	w1aPGExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	var page store.JarvisConsoleTurnPage
	jarvisTestRead(t, hit(http.MethodGet, path+"/turns", nil, 200, operator), &page)
	for _, turn := range page.Items {
		if turn.Ordinal == windows.Ordinal && (!turn.Masked || turn.Display != nil || turn.Result != nil) {
			t.Fatalf("remote shrink did not conceal card: %+v", turn)
		}
	}
	w1aPGAssert(t, db, "remote query DTO and audit stored without UI payload", `
		SELECT EXISTS (SELECT FROM jarvis.turns WHERE id=$1 AND turn_kind='remote_select' AND dataset_id='devices.current'
			AND normalized_query->>'remote_selection'='true' AND result_payload ? 'rows'
			AND NOT (result_payload ? 'surface'))
		AND EXISTS (SELECT FROM jarvis.query_audit WHERE query_id=$1 AND entry='console' AND action='list')
		AND (SELECT count(*)=1 FROM ops.remote_desktop_sessions WHERE status='pending')`, windows.ID)
}

func jarvisQueryHasOrganization(query *jarvisquery.Query) bool {
	for _, filter := range query.Filters {
		if filter.Field == "org_node_id" || filter.Field == "project_id" {
			return true
		}
	}
	return false
}
