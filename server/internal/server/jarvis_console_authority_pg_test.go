//go:build integration

package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const (
	jarvisFixtureReleaseRead uint32 = 1 << iota
	jarvisFixtureMonitorRead
)

// The native compatibility roles currently bundle both actions. The explicit
// test policy supplies independent simulated action grants to the same routes.
func jarvisFixtureModulePolicy(grants *atomic.Uint32, unavailable *atomic.Bool) func(*http.Request, store.Store) (*http.Request, int, error) {
	return func(r *http.Request, st store.Store) (*http.Request, int, error) {
		route, _, _ := matchRBACRuntimeRoute(r)
		var required uint32
		switch route.Action {
		case "release.read":
			if unavailable != nil && unavailable.Load() {
				return r, 0, store.ErrRBACPolicyUnavailable
			}
			required = jarvisFixtureReleaseRead
		case "device.monitor.read":
			required = jarvisFixtureMonitorRead
		default:
			return checkRBACRuntimeRequest(r, st)
		}
		if grants.Load()&required == 0 {
			return r, http.StatusForbidden, nil
		}
		return r, 0, nil
	}
}

const jarvisFixtureFaultID = "jarvis-step2-low-fixture"

func seedJarvisFixtureFault(t *testing.T, db *sql.DB, fixture phase1BrowserFixture) {
	t.Helper()
	w1aPGExec(t, db, `INSERT INTO telemetry.fault_logs(id,device_id,timestamp,type,severity,message,resolved)
		VALUES ($1,$2,now()-interval '1 minute','network','low','synthetic raw fault content',false)`,
		jarvisFixtureFaultID, fixture.DeviceID)
}

type jarvisFixtureDatasetQuery struct {
	input, dataset, tool, args, action string
	permission                         uint32
}

func jarvisFixtureDatasetQueries(f phase1BrowserFixture) []jarvisFixtureDatasetQuery {
	return []jarvisFixtureDatasetQuery{
		{"全部在线", jarvisquery.DatasetDevices, "query_devices_current", `{"action":"aggregate","status":"online"}`, jarvisquery.Aggregate, 0},
		{"列出发布任务 task_id=" + f.TaskID + " 的下发结果", jarvisquery.DatasetDeliveryOutcomes, "query_delivery_outcomes",
			fmt.Sprintf(`{"action":"list","task_id":%q}`, f.TaskID), jarvisquery.List, jarvisFixtureReleaseRead},
		{"查看设备 ID：" + f.DeviceID + " 的最新健康快照", jarvisquery.DatasetDeviceHealth, "query_device_health",
			fmt.Sprintf(`{"action":"lookup","device_id":%q}`, f.DeviceID), jarvisquery.Lookup, jarvisFixtureMonitorRead},
		{"最近有哪些未解决的低级告警？", jarvisquery.DatasetFaultEvents, "query_fault_events",
			`{"action":"list","severity":"low","resolved":false}`, jarvisquery.List, jarvisFixtureMonitorRead},
	}
}

func (q jarvisFixtureDatasetQuery) reply() jarvisquery.ToolReply {
	reply := consolePGModelReply(q.args)
	reply.Call.Function.Name = q.tool
	return reply
}

func jarvisReportingActivity(t *testing.T, fixture *sql.DB) string {
	t.Helper()
	// The fixture DB is exclusive to the test. Include backend identity and
	// latest activity to detect execution even without any persisted receipt.
	var activity string
	if err := fixture.QueryRowContext(t.Context(), `
		SELECT COALESCE(jsonb_agg(jsonb_build_array(pid, state_change) ORDER BY pid)::text, '')
		FROM pg_stat_activity WHERE datname=current_database() AND usename='deviceops_ro'
	`).Scan(&activity); err != nil || activity == "" {
		t.Fatalf("reporting backend activity unavailable: %v", err)
	}
	return activity
}

func TestJarvisConsoleDatasetAuthorizationPostgres(t *testing.T) {
	db := pgtest.Open(t)
	app, reader := jarvisBuddyTestPools(t, db)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("41", 32))
	files := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", files)
	const password = "Synthetic-Jarvis-Dataset-Only"
	pg := store.NewPGStore(app)
	fixture := seedPhase1Browser(t, db, pg, password, files)
	seedJarvisFixtureFault(t, db, fixture)
	queries := jarvisFixtureDatasetQueries(fixture)
	const all = jarvisFixtureReleaseRead | jarvisFixtureMonitorRead
	var grants atomic.Uint32
	var unavailable atomic.Bool
	var revokeDuringPlan bool
	var calls int
	var lastTools []string
	srv := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	srv.EnableJarvisBuddy(reader)
	srv.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(_ context.Context, messages []jarvisquery.ToolMessage, tools []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			calls++
			lastTools = nil
			for _, tool := range tools {
				lastTools = append(lastTools, tool.Function.Name)
			}
			for _, q := range queries {
				if messages[len(messages)-1].Content == q.input {
					if revokeDuringPlan && q.permission == jarvisFixtureReleaseRead {
						grants.Store(jarvisFixtureMonitorRead)
					}
					return q.reply(), nil
				}
			}
			return jarvisquery.ToolReply{}, fmt.Errorf("unexpected dataset fixture input")
		}), nil))
	baseHandler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	policy := jarvisFixtureModulePolicy(&grants, &unavailable)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		baseHandler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), jarvisConsoleModulePolicyKey{}, policy)))
	})
	operator := w1aPGLogin(t, handler, fixture.Users["operator"], password)
	const threads = jarvisAgentRoot + "/threads"
	var thread store.JarvisAgentThread
	w := w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, threads, string(jarvisTestJSON(t,
		map[string]string{"request_id": uuid.NewString(), "title": "Synthetic dataset authorization"})), operator), http.StatusCreated)
	jarvisTestRead(t, w, &thread)
	path := threads + "/" + thread.ID
	newQuery := func(text string) jarvisConsoleRequest {
		return jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: text}
	}
	post := func(t *testing.T, req jarvisConsoleRequest, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := w1aPGRequest(http.MethodPost, path+"/queries", string(jarvisTestJSON(t, req)), operator)
		return w1aPGExpect(t, handler, r, status)
	}
	checkDenied := func(t *testing.T, req jarvisConsoleRequest) {
		t.Helper()
		response := post(t, req, http.StatusForbidden)
		var body map[string]json.RawMessage
		jarvisTestRead(t, response, &body)
		if string(body["error"]) != `"DATASET_FORBIDDEN"` || len(body) != 2 || body["message"] == nil {
			t.Fatalf("dataset denial must expose only the common error and message: %s", response.Body.String())
		}
		for _, forbidden := range []string{fixture.TaskID, fixture.DeviceID, jarvisFixtureFaultID, "Phase 1 合成升级"} {
			if bytes.Contains(response.Body.Bytes(), []byte(forbidden)) {
				t.Fatalf("dataset denial exposed object details: %s", response.Body.String())
			}
		}
	}
	checkNoExecution := func(t *testing.T, req jarvisConsoleRequest, plannedCalls int) {
		t.Helper()
		before, callsBefore := jarvisReportingActivity(t, db), calls
		checkDenied(t, req)
		checkDenied(t, req)
		if after := jarvisReportingActivity(t, db); after != before || calls-callsBefore != plannedCalls {
			t.Fatalf("denied/replayed query used reporting or unnecessary planner calls: used reporting=%t calls=%d", after != before, calls-callsBefore)
		}
	}

	allowed := map[string]store.JarvisConsoleTurn{}
	requestByDataset := map[string]jarvisConsoleRequest{}
	var deniedRelease jarvisConsoleRequest
	for _, combination := range []struct {
		name  string
		grant uint32
	}{{"device", 0}, {"device_and_release", jarvisFixtureReleaseRead},
		{"device_and_monitor", jarvisFixtureMonitorRead}, {"all", all}} {
		t.Run(combination.name, func(t *testing.T) {
			grants.Store(combination.grant)
			for _, q := range queries {
				req := newQuery(q.input)
				if q.permission != 0 && combination.grant&q.permission == 0 {
					checkNoExecution(t, req, 0)
					if q.permission == jarvisFixtureReleaseRead && combination.grant == jarvisFixtureMonitorRead {
						deniedRelease = req
					}
					continue
				}
				var turn store.JarvisConsoleTurn
				jarvisTestRead(t, post(t, req, http.StatusOK), &turn)
				if turn.Masked || turn.Status != "completed" || turn.Query == nil || turn.Query.Action != q.action ||
					turn.DatasetID != q.dataset || len(turn.Result) == 0 {
					t.Fatalf("authorized %s failed: %+v", q.dataset, turn)
				}
				if q.permission != 0 {
					var result jarvisquery.Result
					if err := json.Unmarshal(turn.Result, &result); err != nil || len(result.Rows) != 1 || result.Rows[0]["device_id"] != fixture.DeviceID {
						t.Fatalf("%s did not return only the visible fixture device: %s (%v)", q.dataset, turn.Result, err)
					}
				}
				allowed[q.dataset], requestByDataset[q.dataset] = turn, req
				if hasSearch := slices.Contains(lastTools, "dataset_search"); hasSearch != (combination.grant != 0) {
					t.Fatalf("wrong search tool exposure: %v", lastTools)
				}
				for _, tool := range queries {
					want := tool.permission == 0 || combination.grant&tool.permission != 0
					if slices.Contains(lastTools, tool.tool) != want {
						t.Fatalf("unexpected exposure of %s by explicit grants: %v", tool.tool, lastTools)
					}
				}
			}
		})
	}
	checkNoExecution(t, deniedRelease, 0)
	w1aPGAssert(t, db, "release precheck persisted a zero-call terminal denial with no result or audit receipt", `
		SELECT status='failed' AND normalized_query IS NULL AND result_payload IS NULL
			AND meta->>'dataset_failure'='DATASET_FORBIDDEN' AND meta->>'fallback_reason'='forbidden'
			AND meta->>'planner_source'='rejected' AND COALESCE((meta->>'model_calls')::int, 0)=0
			AND NOT EXISTS (SELECT 1 FROM jarvis.query_audit q WHERE q.query_id=t.id)
		FROM jarvis.turns t WHERE thread_id=$1 AND request_id=$2`, thread.ID, deniedRelease.RequestID)

	t.Run("unbound_release_clarifies_without_execution", func(t *testing.T) {
		grants.Store(all)
		before, callsBefore := jarvisReportingActivity(t, db), calls
		// The original thread now has an authorized release anchor from
		// the preceding cases. An unbound request needs a fresh thread.
		var unbound store.JarvisAgentThread
		body := string(jarvisTestJSON(t, map[string]string{"request_id": uuid.NewString(), "title": "Unbound release"}))
		jarvisTestRead(t, w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, threads, body, operator), http.StatusCreated), &unbound)
		request := newQuery("按系统统计本次升级的成功台数")
		query := w1aPGRequest(http.MethodPost, threads+"/"+unbound.ID+"/queries", string(jarvisTestJSON(t, request)), operator)
		var turn store.JarvisConsoleTurn
		jarvisTestRead(t, w1aPGExpect(t, handler, query, http.StatusOK), &turn)
		var display jarvisConsoleDisplay
		if err := json.Unmarshal(turn.Display, &display); err != nil || display.ClarifyKind != "release_task" ||
			turn.Kind != "clarify" || turn.Query != nil || len(turn.Result) != 0 ||
			calls != callsBefore || jarvisReportingActivity(t, db) != before {
			t.Fatalf("unbound release must clarify without guessing or executing: %+v display=%+v err=%v", turn, display, err)
		}
	})

	checkHistory := func(t *testing.T, maskedDatasets ...string) {
		t.Helper()
		w := w1aPGExpect(t, handler, w1aPGRequest(http.MethodGet, path+"/turns?limit=20", "", operator), http.StatusOK)
		var page store.JarvisConsoleTurnPage
		jarvisTestRead(t, w, &page)
		for dataset, original := range allowed {
			index := slices.IndexFunc(page.Items, func(turn store.JarvisConsoleTurn) bool { return turn.ID == original.ID })
			if index == -1 {
				t.Fatalf("history omitted the recorded %s turn", dataset)
			}
			turn := page.Items[index]
			if slices.Contains(maskedDatasets, dataset) {
				if !turn.Masked || turn.UserInput != "" || turn.Query != nil || len(turn.Result) != 0 || len(turn.Display) != 0 || turn.ObservedAt != nil {
					t.Fatalf("revoked %s turn leaked history: %+v", dataset, turn)
				}
			} else if turn.Masked || turn.Query == nil || len(turn.Result) == 0 {
				t.Fatalf("revocation affected unrelated dataset %s: %+v", dataset, turn)
			}
		}
	}
	t.Run("release_revocation_masks_only_release_and_replay", func(t *testing.T) {
		grants.Store(jarvisFixtureMonitorRead)
		checkNoExecution(t, requestByDataset[jarvisquery.DatasetDeliveryOutcomes], 0)
		checkHistory(t, jarvisquery.DatasetDeliveryOutcomes)
	})
	t.Run("monitor_revocation_masks_only_health_and_faults", func(t *testing.T) {
		grants.Store(jarvisFixtureReleaseRead)
		checkNoExecution(t, requestByDataset[jarvisquery.DatasetDeviceHealth], 0)
		checkNoExecution(t, requestByDataset[jarvisquery.DatasetFaultEvents], 0)
		checkHistory(t, jarvisquery.DatasetDeviceHealth, jarvisquery.DatasetFaultEvents)
	})

	t.Run("revocation_during_planning_is_terminal", func(t *testing.T) {
		grants.Store(all)
		revokeDuringPlan = true
		defer func() { revokeDuringPlan = false }()
		req := newQuery(queries[1].input)
		checkNoExecution(t, req, 1)
		grants.Store(all)
		checkNoExecution(t, req, 0)
		w1aPGAssert(t, db, "revoked in-flight query ended without persisted data", `
			SELECT status='failed' AND normalized_query IS NULL AND result_payload IS NULL AND observed_at IS NULL
			FROM jarvis.turns WHERE thread_id=$1 AND request_id=$2`, thread.ID, req.RequestID)
	})

	t.Run("release_policy_unavailable_returns_503", func(t *testing.T) {
		grants.Store(all)
		unavailable.Store(true)
		defer unavailable.Store(false)
		response := post(t, newQuery(queries[1].input), http.StatusServiceUnavailable)
		if !bytes.Contains(response.Body.Bytes(), []byte(`"UNAVAILABLE"`)) {
			t.Fatalf("unavailable release authority did not use common code: %s", response.Body.String())
		}
		post(t, newQuery(queries[2].input), http.StatusOK)
	})

	t.Run("reporting_execution_permission_error_is_terminal", func(t *testing.T) {
		grants.Store(all)
		const restore = `GRANT SELECT ON reporting.delivery_device_outcomes_v TO deviceops_ro`
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if _, err := db.ExecContext(ctx, restore); err != nil {
				t.Errorf("restore disposable reporting fixture grant: %v", err)
			}
		})
		// Both native module gates still allow the query. Trigger a genuine
		// PostgreSQL permission error in the dedicated reporting session.
		w1aPGExec(t, db, `REVOKE SELECT ON reporting.delivery_device_outcomes_v FROM deviceops_ro`)
		before, callsBefore := jarvisReportingActivity(t, db), calls
		req := newQuery(queries[1].input)
		checkDenied(t, req)
		if after := jarvisReportingActivity(t, db); after == before || calls-callsBefore != 1 {
			t.Fatalf("permission fixture did not reach the reporting executor once: used reporting=%t model calls=%d", after != before, calls-callsBefore)
		}
		w1aPGAssert(t, db, "permission failure occurred in the reporting executor and stored no result", `
			SELECT status='failed' AND normalized_query IS NULL AND result_payload IS NULL
				AND meta->>'dataset_failure'='DATASET_FORBIDDEN'
				AND EXISTS (SELECT 1 FROM jarvis.query_audit q WHERE q.query_id=t.id AND q.result_status='FORBIDDEN')
			FROM jarvis.turns t WHERE thread_id=$1 AND request_id=$2`, thread.ID, req.RequestID)
		w1aPGExec(t, db, restore)
		checkNoExecution(t, req, 0)
		post(t, newQuery(queries[2].input), http.StatusOK)
	})
}

func TestJarvisConsoleAuthorizationPostgres(t *testing.T) {
	db := pgtest.Open(t)
	app, reader := jarvisBuddyTestPools(t, db)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("41", 32))
	files := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", files)
	const password = "Synthetic-Jarvis-Authority-Only"
	pg := store.NewPGStore(app)
	fixture := seedPhase1Browser(t, db, pg, password, files)
	if err := store.SeedData(app); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	srv.EnableJarvisBuddy(reader)
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	operator := w1aPGLogin(t, handler, fixture.Users["operator"], password)
	const threads = jarvisAgentRoot + "/threads"
	var thread store.JarvisAgentThread
	w := w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, threads, string(jarvisTestJSON(t,
		map[string]string{"request_id": uuid.NewString(), "title": "Synthetic console authorization"})), operator), http.StatusCreated)
	jarvisTestRead(t, w, &thread)
	queries := threads + "/" + thread.ID + "/queries"

	t.Run("scope_lease_in_single_connection_pool", func(t *testing.T) {
		limit := app.Stats().MaxOpenConnections
		app.SetMaxOpenConns(1)
		defer app.SetMaxOpenConns(limit)
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		req := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: "有多少台设备在线"}
		r := w1aPGRequest(http.MethodPost, queries, string(jarvisTestJSON(t, req)), operator).WithContext(ctx)
		response := make(chan *httptest.ResponseRecorder, 1)
		go func() { response <- w1aPGServe(handler, r) }()
		select {
		case got := <-response:
			var result struct {
				Status string             `json:"status"`
				Result jarvisquery.Result `json:"result_payload"`
			}
			jarvisTestRead(t, w1aPGResponse(t, got, http.StatusOK), &result)
			if result.Status != "completed" || result.Result.Totals[jarvisquery.DeviceCount] != 1 {
				t.Fatalf("query did not use the operator's grants: %+v", result)
			}
		case <-ctx.Done():
			t.Fatal("console identity tried to acquire another connection while holding the only one")
		}
	})

	t.Run("organization_dependency_failure_after_planning", func(t *testing.T) {
		defer w1aPGExec(t, db, `UPDATE iam.rbac_actions SET custom_assignable=true WHERE action='device.organization.read'`)
		calls := 0
		srv.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
			func(ctx context.Context, _ []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
				calls++
				// Break only the fixture's organization registry entry after admission.
				_, err := db.ExecContext(ctx, `UPDATE iam.rbac_actions SET custom_assignable=NOT custom_assignable WHERE action='device.organization.read'`)
				return consolePGModelReply(`{"action":"aggregate","organization_name":"东区","status":"online"}`), err
			},
		)))
		req := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: "东区有多少在线设备"}
		for range 2 {
			w := w1aPGExpect(t, handler, w1aPGRequest(http.MethodPost, queries, string(jarvisTestJSON(t, req)), operator), http.StatusServiceUnavailable)
			var result struct{ Error string }
			jarvisTestRead(t, w, &result)
			if result.Error != "UNAVAILABLE" {
				t.Fatalf("wrong dependency error code: %q", result.Error)
			}
		}
		if calls != 1 {
			t.Fatalf("replay must preserve the original dependency failure, planner calls=%d", calls)
		}
		w1aPGAssert(t, db, "finalized organization dependency error, not a permission denial", `
			SELECT count(*)=1 FROM jarvis.query_audit q JOIN jarvis.turns t ON t.id=q.query_id
			WHERE t.thread_id=$1 AND t.request_id=$2 AND t.status='failed' AND t.result_payload IS NULL
			AND q.result_status='UNAVAILABLE' AND t.meta->'display'->>'error_code'='UNAVAILABLE'`, thread.ID, req.RequestID)
	})
}
