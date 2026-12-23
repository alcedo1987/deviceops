//go:build integration

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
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

type jarvisContextFixture struct {
	db      *sql.DB
	server  *Server
	data    phase1BrowserFixture
	handler http.Handler
	cookie  *http.Cookie
	grants  *atomic.Uint32
}

func newJarvisContextFixture(t *testing.T) jarvisContextFixture {
	t.Helper()
	db := pgtest.Open(t)
	app, reader := jarvisBuddyTestPools(t, db)
	t.Setenv(authBasicCredentialsEnv, "")
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("41", 32))
	files := t.TempDir()
	t.Setenv("FILE_STORAGE_DIR", files)
	const password = "Synthetic-Jarvis-Context-Only"
	pg := store.NewPGStore(app)
	data := seedPhase1Browser(t, db, pg, password, files)
	seedJarvisFixtureFault(t, db, data)
	srv := NewServer(pg, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	srv.EnableJarvisBuddy(reader)
	base := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	grants := new(atomic.Uint32)
	grants.Store(jarvisFixtureReleaseRead | jarvisFixtureMonitorRead)
	policy := jarvisFixtureModulePolicy(grants, nil)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), jarvisConsoleModulePolicyKey{}, policy)))
	})
	return jarvisContextFixture{db: db, server: srv, data: data, handler: handler,
		cookie: w1aPGLogin(t, handler, data.Users["operator"], password), grants: grants}
}

func (f jarvisContextFixture) thread(t *testing.T) (id, path string) {
	t.Helper()
	const threads = jarvisAgentRoot + "/threads"
	var thread store.JarvisAgentThread
	body := string(jarvisTestJSON(t, map[string]string{"request_id": uuid.NewString(), "title": "S1 isolated fixtures"}))
	jarvisTestRead(t, w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodPost, threads, body, f.cookie), http.StatusCreated), &thread)
	return thread.ID, threads + "/" + thread.ID
}

func (f jarvisContextFixture) post(t *testing.T, path string, req jarvisConsoleRequest, status int) *httptest.ResponseRecorder {
	t.Helper()
	r := w1aPGRequest(http.MethodPost, path+"/queries", string(jarvisTestJSON(t, req)), f.cookie)
	return w1aPGExpect(t, f.handler, r, status)
}

func contextFixtureReply(tool, args string) jarvisquery.ToolReply {
	reply := consolePGModelReply(args)
	reply.Call.Function.Name = tool
	return reply
}

func TestJarvisConsoleContextPreModelAuthorityPostgres(t *testing.T) {
	f := newJarvisContextFixture(t)
	for _, tc := range []struct {
		name, tool, args string
		search, query    int
	}{
		{"search_bounce", "dataset_search", `{"query":"发布任务结果"}`, 1, 0},
		{"repair_bounce", "query_delivery_outcomes", `{"action":"list","unexpected":true}`, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.grants.Store(jarvisFixtureReleaseRead | jarvisFixtureMonitorRead)
			thread, path := f.thread(t)
			var calls int
			f.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
				func(ctx context.Context, _ []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
					calls++
					if calls != 1 {
						return jarvisquery.ToolReply{}, fmt.Errorf("a model retry crossed the authorization change")
					}
					var held bool
					if err := f.db.QueryRowContext(ctx, `SELECT EXISTS (
						SELECT 1 FROM pg_stat_activity
						WHERE datname=current_database() AND usename='deviceops_app' AND xact_start IS NOT NULL
					)`).Scan(&held); err != nil || held {
						t.Errorf("application SQL transaction during model I/O: held=%t, err=%v", held, err)
					}
					f.grants.Store(jarvisFixtureMonitorRead)
					return contextFixtureReply(tc.tool, tc.args), nil
				})))
			req := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query",
				Text: "列出发布任务 task_id=" + f.data.TaskID + " 的下发结果"}
			before := jarvisReportingActivity(t, f.db)
			w := f.post(t, path, req, http.StatusForbidden)
			if !strings.Contains(w.Body.String(), `"DATASET_FORBIDDEN"`) || strings.Contains(w.Body.String(), f.data.TaskID) {
				t.Fatalf("unexpected authorization result: %s", w.Body)
			}
			f.grants.Store(jarvisFixtureReleaseRead | jarvisFixtureMonitorRead)
			f.post(t, path, req, http.StatusForbidden)
			if calls != 1 || jarvisReportingActivity(t, f.db) != before {
				t.Fatalf("revocation used reporting or sent another model call: calls=%d", calls)
			}
			w1aPGAssert(t, f.db, "revocation stops the next model call with no M3", `SELECT
				status='failed' AND normalized_query IS NULL AND result_payload IS NULL
				AND meta->>'model_calls'='1' AND coalesce((meta->>'search_calls')::int,0)=$3
				AND coalesce((meta->>'query_calls')::int,0)=$4 AND NOT (meta ? 'repair_attempts')
				AND NOT EXISTS(SELECT 1 FROM jarvis.query_audit q WHERE q.query_id=t.id)
				FROM jarvis.turns t WHERE thread_id=$1 AND request_id=$2`, thread, req.RequestID, tc.search, tc.query)
		})
	}
}

type jarvisContextReader struct {
	jarvisBuddyReader
	execute func(context.Context, jarvisquery.AuthzQueryPlan, string) (jarvisquery.Result, error)
}

func (r jarvisContextReader) Execute(ctx context.Context, plan jarvisquery.AuthzQueryPlan, id string) (jarvisquery.Result, error) {
	return r.execute(ctx, plan, id)
}

func TestJarvisConsoleContextConcurrentClarificationPostgres(t *testing.T) {
	f := newJarvisContextFixture(t)
	thread, path := f.thread(t)
	const ask = "帮我看看 Android 设备概况"
	const followUp = "看看第一台最近的告警"
	var asks, followups, executes atomic.Int32
	f.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			switch messages[len(messages)-1].Content {
			case ask:
				asks.Add(1)
				return contextFixtureReply("ask_clarification", `{"clarify_reason":"missing_intent","missing_field":"action","platform":"android","remote_selection":false}`), nil
			case followUp:
				followups.Add(1)
				return contextFixtureReply("reject_unsupported_query", `{"reason":"ambiguous"}`), nil
			default:
				return jarvisquery.ToolReply{}, fmt.Errorf("the clarification click must not call the model")
			}
		})))
	var parent store.JarvisConsoleTurn
	jarvisTestRead(t, f.post(t, path, jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: ask}, http.StatusOK), &parent)
	if !parent.ClarificationActive || parent.Query != nil {
		t.Fatalf("unexpected unresolved clarification: %+v", parent)
	}

	started, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	reader := f.server.jarvisBuddy
	f.server.jarvisBuddy = jarvisContextReader{jarvisBuddyReader: reader,
		execute: func(ctx context.Context, plan jarvisquery.AuthzQueryPlan, id string) (jarvisquery.Result, error) {
			if executes.Add(1) == 1 {
				close(started)
				select {
				case <-resume:
				case <-ctx.Done():
					return jarvisquery.Result{}, ctx.Err()
				}
			}
			return reader.Execute(ctx, plan, id)
		}}
	click := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query",
		ParentOrdinal: parent.Ordinal, OptionID: "action:list"}
	r := w1aPGRequest(http.MethodPost, path+"/queries", string(jarvisTestJSON(t, click)), f.cookie)
	response := make(chan *httptest.ResponseRecorder, 1)
	go func() { response <- w1aPGServe(f.handler, r) }()
	select {
	case <-started:
	case result := <-response:
		t.Fatalf("click exited before execution: %d %s", result.Code, result.Body)
	case <-time.After(5 * time.Second):
		t.Fatal("click failed to enter M3")
	}
	// The pending child and unresolved parent cannot supply a positional
	// anchor. The concurrent request must not consume or duplicate the click.
	var rejected store.JarvisConsoleTurn
	jarvisTestRead(t, f.post(t, path, jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: followUp}, http.StatusOK), &rejected)
	if rejected.Query != nil || len(rejected.Result) != 0 || rejected.ParentOrdinal != 0 || executes.Load() != 1 {
		t.Fatalf("pending clarification became a query anchor: %+v, M3 calls=%d", rejected, executes.Load())
	}
	click.RequestID = uuid.NewString()
	f.post(t, path, click, http.StatusConflict)
	release()
	select {
	case result := <-response:
		var child store.JarvisConsoleTurn
		jarvisTestRead(t, w1aPGResponse(t, result, http.StatusOK), &child)
		if child.Status != "completed" || child.ParentOrdinal != parent.Ordinal || child.Query == nil || child.Query.Action != jarvisquery.List ||
			asks.Load() != 1 || followups.Load() > 1 || executes.Load() != 1 {
			t.Fatalf("natural follow-up changed the zero-model click: %+v (asks=%d, follow-ups=%d, M3=%d)", child, asks.Load(), followups.Load(), executes.Load())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("clarification failed to finish")
	}
	w1aPGAssert(t, f.db, "parent was only consumed by the click", `SELECT
		count(*)=1 FROM jarvis.turns WHERE thread_id=$1 AND parent_ordinal=$2`, thread, parent.Ordinal)
}

func TestJarvisConsoleContextGroundingPostgres(t *testing.T) {
	f := newJarvisContextFixture(t)
	const source = "刚才升级失败的 Android 设备有哪些"
	const alerts = "看看第一台最近的告警"
	const current = "看看这台设备现在的状态"
	const successes = "按设备系统统计本次升级的成功台数"
	const installed = "按设备系统统计本次升级已安装完成的台数"
	const all = jarvisFixtureReleaseRead | jarvisFixtureMonitorRead
	w1aPGExec(t, f.db, `UPDATE fleet.devices SET platform='android' WHERE id=$1`, f.data.DeviceID)
	w1aPGExec(t, f.db, `UPDATE delivery.release_batch_devices SET status='install_failed',failed_at=now()
		WHERE batch_id=$1 AND device_id=$2`, f.data.BatchID, f.data.DeviceID)
	// The newer unreadable task coexists with two visible tasks.
	const hiddenTask = "88888888-8888-4888-8888-888888888888"
	w1aPGExec(t, f.db, `INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,status,created_by,upgrade_kind)
		VALUES ($1,'Hidden S1 task',$2,'windows_app','draft',$3,'business_app')`, hiddenTask, f.data.OtherFileID, f.data.Users["admin"])

	script := map[string]jarvisquery.ToolReply{
		source:  contextFixtureReply("query_delivery_outcomes", `{"action":"list","platform":"android","outcome":"failed"}`),
		alerts:  contextFixtureReply("query_fault_events", fmt.Sprintf(`{"action":"list","device_id":%q}`, f.data.DeviceID)),
		current: contextFixtureReply("query_devices_current", fmt.Sprintf(`{"action":"lookup","device_id":%q}`, f.data.DeviceID)),
		successes: contextFixtureReply("query_delivery_outcomes", fmt.Sprintf(
			`{"action":"aggregate","task_id":%q,"outcome":"success","group_by":["platform"],"metrics":["device_count"]}`, f.data.TaskID)),
		installed: contextFixtureReply("query_delivery_outcomes", fmt.Sprintf(
			`{"action":"aggregate","task_id":%q,"outcome_status":"installed","group_by":["platform"],"metrics":["device_count"]}`, f.data.TaskID)),
	}
	var modelCalls, executeCalls int
	var onModel, onExecute func()
	f.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			modelCalls++
			var input string
			for _, msg := range messages {
				if msg.Role == "user" {
					input = msg.Content
					continue
				}
				for _, banned := range []string{f.data.OtherDeviceID, hiddenTask, "synthetic raw fault content", "Phase 1 合成升级", "Phase 1 合成设备 A"} {
					if strings.Contains(msg.Content, banned) {
						t.Errorf("uncontrolled or inaccessible history entered a model message: %q", banned)
					}
				}
			}
			if onModel != nil {
				onModel()
			}
			reply, ok := script[input]
			if !ok {
				return reply, fmt.Errorf("unexpected fixture input")
			}
			return reply, nil
		})))
	reader := f.server.jarvisBuddy
	f.server.jarvisBuddy = jarvisContextReader{jarvisBuddyReader: reader,
		execute: func(ctx context.Context, plan jarvisquery.AuthzQueryPlan, id string) (jarvisquery.Result, error) {
			executeCalls++
			result, err := reader.Execute(ctx, plan, id)
			if onExecute != nil {
				onExecute()
			}
			return result, err
		}}
	req := func(input string) jarvisConsoleRequest {
		return jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: input}
	}
	read := func(t *testing.T, path string, request jarvisConsoleRequest) store.JarvisConsoleTurn {
		t.Helper()
		var turn store.JarvisConsoleTurn
		jarvisTestRead(t, f.post(t, path, request, http.StatusOK), &turn)
		return turn
	}
	assertQuery := func(t *testing.T, turn store.JarvisConsoleTurn, dataset, action string, wanted ...jarvisquery.Filter) {
		t.Helper()
		if turn.Masked || turn.Status != "completed" || turn.Query == nil || turn.DatasetID != dataset ||
			turn.Query.Action != action || len(turn.Result) == 0 {
			t.Fatalf("expected an unmasked %s %s query, got %+v", dataset, action, turn)
		}
		for _, filter := range wanted {
			if !slices.Contains(turn.Query.Filters, filter) {
				t.Fatalf("missing exact filter %+v in %+v", filter, turn.Query)
			}
		}
	}
	assertNoM3 := func(t *testing.T, thread, path string, request jarvisConsoleRequest, status, modelDelta int) {
		t.Helper()
		beforeM3, beforeModel, reporting := executeCalls, modelCalls, jarvisReportingActivity(t, f.db)
		w := f.post(t, path, request, status)
		if status == http.StatusOK {
			var turn store.JarvisConsoleTurn
			jarvisTestRead(t, w, &turn)
			if turn.Query != nil || len(turn.Result) != 0 || (turn.Status != "failed" && turn.Kind != "clarify") {
				t.Fatalf("ungrounded input acquired a query or result: %+v", turn)
			}
		} else if !strings.Contains(w.Body.String(), `"DATASET_FORBIDDEN"`) ||
			strings.Contains(w.Body.String(), f.data.TaskID) || strings.Contains(w.Body.String(), f.data.DeviceID) {
			t.Fatalf("unsafe permission response: %s", w.Body)
		}
		if executeCalls != beforeM3 || jarvisReportingActivity(t, f.db) != reporting || modelCalls-beforeModel != modelDelta {
			t.Fatalf("unsafe attempt reached M3 or wrong model call count: M3=%d, model=%d", executeCalls-beforeM3, modelCalls-beforeModel)
		}
		w1aPGAssert(t, f.db, "no reporting execution on denied or ungrounded turn", `SELECT
			normalized_query IS NULL AND result_payload IS NULL AND NOT EXISTS (
				SELECT 1 FROM jarvis.query_audit q WHERE q.query_id=t.id)
			FROM jarvis.turns t WHERE thread_id=$1 AND request_id=$2`, thread, request.RequestID)
	}

	t.Run("cross-dataset and transitive history", func(t *testing.T) {
		thread, path := f.thread(t)
		release := read(t, path, req(source))
		assertQuery(t, release, jarvisquery.DatasetDeliveryOutcomes, jarvisquery.List)
		fault := read(t, path, req(alerts))
		deviceFilter := jarvisquery.Filter{Field: "device_id", Op: "eq", Value: f.data.DeviceID}
		assertQuery(t, fault, jarvisquery.DatasetFaultEvents, jarvisquery.List, deviceFilter)
		deviceReq := req(current)
		device := read(t, path, deviceReq)
		assertQuery(t, device, jarvisquery.DatasetDevices, jarvisquery.Lookup, deviceFilter)
		w1aPGAssert(t, f.db, "two-hop provenance reaches current inventory", `SELECT
			meta->'context_sources'->>'requires_release'='true' AND meta->'context_sources'->>'requires_monitor'='true'
			AND meta->'context_sources'->'source_release_task_ids'=jsonb_build_array($2::text)
			AND meta->'context_sources'->'source_device_ids'=jsonb_build_array($3::text)
			FROM jarvis.turns WHERE id=$1`, device.ID, f.data.TaskID, f.data.DeviceID)
		for _, tc := range []struct {
			name         string
			change, undo func()
			maskOriginal bool
		}{
			{"release revoked", func() { f.grants.Store(jarvisFixtureMonitorRead) }, func() { f.grants.Store(all) }, true},
			{"monitor revoked", func() { f.grants.Store(jarvisFixtureReleaseRead) }, func() { f.grants.Store(all) }, false},
			{"device moved", func() {
				w1aPGExec(t, f.db, `UPDATE fleet.device_labels SET value='B' WHERE device_id=$1 AND key=$2`, f.data.DeviceID, f.data.LabelKey)
			}, func() {
				w1aPGExec(t, f.db, `UPDATE fleet.device_labels SET value='A' WHERE device_id=$1 AND key=$2`, f.data.DeviceID, f.data.LabelKey)
			}, false},
			{"hidden seed member added", func() {
				w1aPGExec(t, f.db, `INSERT INTO delivery.release_batches (task_id,batch_id,batch_number,is_seed_batch)
					VALUES ($1,'99999999-9999-4999-8999-999999999987',2,true)`, f.data.TaskID)
				w1aPGExec(t, f.db, `INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status)
					VALUES ('99999999-9999-4999-8999-999999999987',$1,$2,'pending')`, f.data.OtherDeviceID, f.data.FileID)
			}, func() {
				w1aPGExec(t, f.db, `DELETE FROM delivery.release_batch_devices WHERE batch_id='99999999-9999-4999-8999-999999999987'`)
				w1aPGExec(t, f.db, `DELETE FROM delivery.release_batches WHERE batch_id='99999999-9999-4999-8999-999999999987'`)
			}, false},
			{"file ACL changed", func() {
				w1aPGExec(t, f.db, `UPDATE delivery.files SET scope_mode='restricted',scope_key=$2,scope_value='B' WHERE file_id=$1`, f.data.FileID, f.data.LabelKey)
			}, func() {
				w1aPGExec(t, f.db, `UPDATE delivery.files SET scope_mode='global_shared',scope_key='',scope_value='' WHERE file_id=$1`, f.data.FileID)
			}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tc.change()
				defer tc.undo()
				var page store.JarvisConsoleTurnPage
				jarvisTestRead(t, w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodGet, path+"/turns", "", f.cookie), http.StatusOK), &page)
				for _, masked := range []store.JarvisConsoleTurn{fault, device} {
					i := slices.IndexFunc(page.Items, func(turn store.JarvisConsoleTurn) bool { return turn.ID == masked.ID })
					if i < 0 || !page.Items[i].Masked || page.Items[i].UserInput != "" || page.Items[i].Query != nil ||
						len(page.Items[i].Result) != 0 || len(page.Items[i].Display) != 0 || page.Items[i].ObservedAt != nil {
						t.Fatalf("history disclosed invalidated derived turn %q", masked.ID)
					}
				}
				if page.Items[0].ID != release.ID || page.Items[0].Masked != tc.maskOriginal {
					t.Fatalf("source history displayed incorrectly: %+v", page.Items[0])
				}
				f.post(t, path, deviceReq, http.StatusForbidden)
				assertNoM3(t, thread, path, req(current), http.StatusOK, 0)
			})
		}
	})

	t.Run("release reference with and without anchor", func(t *testing.T) {
		thread, path := f.thread(t)
		missing := req(successes)
		assertNoM3(t, thread, path, missing, http.StatusOK, 0)
		if turn := read(t, path, missing); turn.Kind != "clarify" || !strings.Contains(string(turn.Display), `"release_task"`) {
			t.Fatalf("missing task did not enter controlled clarification: %+v", turn)
		}
		read(t, path, req(source))
		for _, tc := range []struct{ input, field, value string }{
			{successes, "outcome", "success"},
			{installed, "outcome_status", "installed"},
		} {
			got := read(t, path, req(tc.input))
			assertQuery(t, got, jarvisquery.DatasetDeliveryOutcomes, jarvisquery.Aggregate,
				jarvisquery.Filter{Field: "task_id", Op: "eq", Value: f.data.TaskID},
				jarvisquery.Filter{Field: tc.field, Op: "eq", Value: tc.value})
			if !slices.Equal(got.Query.GroupBy, []string{"platform"}) || !slices.Equal(got.Query.Metrics, []string{jarvisquery.DeviceCount}) {
				t.Fatalf("wrong release aggregation: %+v", got.Query)
			}
		}
	})

	t.Run("forged model provenance or target", func(t *testing.T) {
		defer func(reply jarvisquery.ToolReply) { script[alerts] = reply }(script[alerts])
		for _, args := range []string{
			fmt.Sprintf(`{"action":"list","device_id":%q,"context_ordinal":999}`, f.data.DeviceID),
			fmt.Sprintf(`{"action":"list","device_id":%q,"source_turn":null}`, f.data.DeviceID),
			fmt.Sprintf(`{"action":"list","device_id":%q}`, f.data.OtherDeviceID),
			`{"action":"list"}`,
		} {
			// Each forged response must reach the envelope guard. Reusing the
			// prior failed follow-up would stop the next request at the S1 barrier.
			thread, path := f.thread(t)
			read(t, path, req(source))
			script[alerts] = contextFixtureReply("query_fault_events", args)
			request := req(alerts)
			assertNoM3(t, thread, path, request, http.StatusOK, 1)
			w1aPGAssert(t, f.db, "grounding failures are not repairable", `SELECT
				meta->>'reject_code'='context_not_grounded' AND coalesce((meta->>'repair_attempts')::int,0)=0
				FROM jarvis.turns WHERE thread_id=$1 AND request_id=$2`, thread, request.RequestID)
		}
	})

	t.Run("live_fault_constraints", func(t *testing.T) {
		const criticalFaultID = "jarvis-console-critical-fixture"
		w1aPGExec(t, f.db, `INSERT INTO telemetry.fault_logs(id,device_id,timestamp,type,severity,message,resolved)
			VALUES ($1,$2,now()-interval '1 minute','network','critical','synthetic critical event',false)`,
			criticalFaultID, f.data.DeviceID)
		defer w1aPGExec(t, f.db, `DELETE FROM telemetry.fault_logs WHERE id=$1`, criticalFaultID)
		bound := fmt.Sprintf(`"device_id":%q`, f.data.DeviceID)
		for _, tc := range []struct {
			name, input, first, repaired string
			needsAnchor                  bool
			limit                        int
			critical                     bool
		}{
			{"severity_repaired", "查找最近两条严重故障事件", `{"action":"list","limit":2,"severity":null}`,
				`{"action":"list","limit":2,"severity":"critical"}`, false, 2, true},
			{"severity_conflict_terminal", "查找最近两条严重故障事件", `{"action":"list","limit":2,"severity":"high"}`,
				`{"action":"list","limit":2,"severity":"high"}`, false, 0, true},
			{"position_is_not_event_limit", alerts, `{"action":"list","limit":1,` + bound + `}`,
				`{"action":"list",` + bound + `}`, true, jarvisquery.DefaultLimit, false},
			{"explicit_event_count_preserved", "查看第一台最近两条告警", `{"action":"list","limit":2,` + bound + `}`,
				"", true, 2, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				thread, path := f.thread(t)
				if tc.needsAnchor {
					assertQuery(t, read(t, path, req(source)), jarvisquery.DatasetDeliveryOutcomes, jarvisquery.List)
				}
				old, present := script[tc.input]
				defer func() {
					onModel = nil
					if present {
						script[tc.input] = old
					} else {
						delete(script, tc.input)
					}
				}()
				beforeModel, beforeM3 := modelCalls, executeCalls
				script[tc.input] = contextFixtureReply("query_fault_events", tc.first)
				if tc.repaired != "" {
					onModel = func() {
						if modelCalls-beforeModel == 2 {
							script[tc.input] = contextFixtureReply("query_fault_events", tc.repaired)
						}
					}
				}
				request := req(tc.input)
				if tc.limit == 0 {
					assertNoM3(t, thread, path, request, http.StatusOK, 2)
					w1aPGAssert(t, f.db, "repeated severity conflict ends after one repair", `SELECT
						meta->>'first_reject_code'='constraint_mismatch' AND meta->>'reject_code'='constraint_mismatch'
						AND meta->>'repair_attempts'='1'
						FROM jarvis.turns WHERE thread_id=$1 AND request_id=$2`, thread, request.RequestID)
					return
				}
				turn := read(t, path, request)
				assertQuery(t, turn, jarvisquery.DatasetFaultEvents, jarvisquery.List)
				if turn.Query.Limit != tc.limit || executeCalls-beforeM3 != 1 {
					t.Fatalf("wrong fault query limit or execution count: %+v, M3=%d", turn.Query, executeCalls-beforeM3)
				}
				if tc.critical {
					var result jarvisquery.Result
					if err := json.Unmarshal(turn.Result, &result); err != nil || len(result.Rows) != 1 ||
						result.Rows[0]["severity"] != "critical" {
						t.Fatalf("severity constraint did not narrow the database result: %+v, %v", result, err)
					}
				}
				repairs, calls := 0, 1
				if tc.repaired != "" {
					repairs, calls = 1, 2
				}
				if modelCalls-beforeModel != calls {
					t.Fatalf("unexpected model calls: got %d, want %d", modelCalls-beforeModel, calls)
				}
				w1aPGAssert(t, f.db, "only the validated query reaches reporting", `SELECT
					COALESCE((t.meta->>'repair_attempts')::int,0)=$2 AND
					(SELECT count(*) FROM jarvis.query_audit WHERE query_id=t.id)=1
					FROM jarvis.turns t WHERE id=$1`, turn.ID, repairs)
			})
		}
	})

	t.Run("source changes before M3 and before completion", func(t *testing.T) {
		thread, path := f.thread(t)
		read(t, path, req(source))
		defer func() { onModel = nil; onExecute = nil; f.grants.Store(all) }()
		onModel = func() { f.grants.Store(jarvisFixtureMonitorRead) }
		request := req(alerts)
		assertNoM3(t, thread, path, request, http.StatusForbidden, 1)
		f.grants.Store(all)
		f.post(t, path, request, http.StatusForbidden)

		onModel = nil
		thread, path = f.thread(t)
		read(t, path, req(source))
		onExecute = func() { f.grants.Store(jarvisFixtureMonitorRead) }
		request = req(alerts)
		before := executeCalls
		f.post(t, path, request, http.StatusForbidden)
		if executeCalls != before+1 {
			t.Fatalf("post-execution fixture never reached the authorized executor: %d calls", executeCalls-before)
		}
		w1aPGAssert(t, f.db, "completion did not release rows after revocation inside M3", `SELECT
			status='failed' AND normalized_query IS NULL AND result_payload IS NULL
			AND meta->>'dataset_failure'='DATASET_FORBIDDEN'
			FROM jarvis.turns WHERE thread_id=$1 AND request_id=$2`, thread, request.RequestID)
	})

	t.Run("object rechecked before second model call", func(t *testing.T) {
		thread, path := f.thread(t)
		read(t, path, req(source))
		defer func(reply jarvisquery.ToolReply) {
			script[alerts] = reply
			onModel = nil
			w1aPGExec(t, f.db, `UPDATE fleet.device_labels SET value='A' WHERE device_id=$1 AND key=$2`, f.data.DeviceID, f.data.LabelKey)
		}(script[alerts])
		script[alerts] = contextFixtureReply("dataset_search", `{"query":"设备告警"}`)
		onModel = func() {
			w1aPGExec(t, f.db, `UPDATE fleet.device_labels SET value='B' WHERE device_id=$1 AND key=$2`, f.data.DeviceID, f.data.LabelKey)
		}
		assertNoM3(t, thread, path, req(alerts), http.StatusForbidden, 1)
	})
}

func TestJarvisConsoleContextBarriersPostgres(t *testing.T) {
	f := newJarvisContextFixture(t)
	pg := f.server.store.(*store.PGStore)
	if err := jarvisRemoteChromeFixtures(t.Context(), f.db, pg, f.data, true); err != nil {
		t.Fatal(err)
	}
	const inventory = "列出在线 Android 设备"
	const remoteOrg = "我想远程操作组织“A”的安卓设备"
	const releaseFollowUp = "本次安装成功多少台"
	t1 := "列出发布任务 task_id=" + f.data.TaskID + " 的下发结果"
	t2 := "列出发布任务 task_id=" + f.data.AttendTaskID + " 的下发结果"
	modelCalls := 0
	f.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			modelCalls++
			switch messages[len(messages)-1].Content {
			case inventory:
				return contextFixtureReply("query_devices_current", `{"action":"list","platform":"android","status":"online"}`), nil
			case remoteOrg:
				return contextFixtureReply("select_remote_device", `{"platform":"android","organization_name":"A"}`), nil
			case t1:
				return contextFixtureReply("query_delivery_outcomes", fmt.Sprintf(`{"action":"list","task_id":%q}`, f.data.TaskID)), nil
			case t2:
				return jarvisquery.ToolReply{}, fmt.Errorf("fixture terminates the second release query")
			case releaseFollowUp:
				return contextFixtureReply("query_delivery_outcomes", fmt.Sprintf(
					`{"action":"aggregate","task_id":%q,"outcome_status":"installed","metrics":["device_count"]}`, f.data.TaskID)), nil
			case "只看离线设备", "只看在线":
				return contextFixtureReply("query_devices_current", `{"action":"list","inherit_previous":true}`), nil
			default:
				return jarvisquery.ToolReply{}, fmt.Errorf("unexpected fixture input")
			}
		})))
	read := func(t *testing.T, path, input string) store.JarvisConsoleTurn {
		t.Helper()
		request := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: input}
		var turn store.JarvisConsoleTurn
		jarvisTestRead(t, f.post(t, path, request, http.StatusOK), &turn)
		return turn
	}
	assertAnchor := func(t *testing.T, turn store.JarvisConsoleTurn, dataset string) {
		t.Helper()
		if turn.Status != "completed" || turn.Masked || turn.DatasetID != dataset || turn.Query == nil ||
			turn.Query.Action != jarvisquery.List || len(turn.Result) == 0 {
			t.Fatalf("prior query was not an authorized list: %+v", turn)
		}
	}
	assertBlocked := func(t *testing.T, path, input, kind string) {
		t.Helper()
		before, calls := jarvisReportingActivity(t, f.db), modelCalls
		turn := read(t, path, input)
		if turn.Query != nil || len(turn.Result) != 0 || modelCalls != calls || jarvisReportingActivity(t, f.db) != before {
			t.Fatalf("follow-up crossed the middle turn and reached planning or reporting: %+v", turn)
		}
		if kind == "" && turn.Status != "failed" ||
			kind != "" && (turn.Kind != "clarify" || !strings.Contains(string(turn.Display), kind)) {
			t.Fatalf("unexpected controlled outcome for blocked reference: %+v", turn)
		}
		w1aPGAssert(t, f.db, "blocked reference has no M3 audit receipt", `SELECT NOT EXISTS (
			SELECT 1 FROM jarvis.query_audit WHERE query_id=$1)`, turn.ID)
	}

	t.Run("completed_ops_run_blocks_device_inheritance", func(t *testing.T) {
		thread, path := f.thread(t)
		assertAnchor(t, read(t, path, inventory), jarvisquery.DatasetDevices)
		var revision int64
		if err := f.db.QueryRowContext(t.Context(), `SELECT revision FROM jarvis.threads WHERE id=$1`, thread).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		body := string(jarvisTestJSON(t, map[string]any{
			"request_id": uuid.NewString(), "expected_revision": revision, "intent": "read_only",
			"text": "Synthetic completed investigation", "device_id": f.data.DeviceID,
		}))
		var run struct {
			ID string `json:"run_id"`
		}
		jarvisTestRead(t, w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodPost, path+"/turns", body, f.cookie), http.StatusAccepted), &run)
		w1aPGExec(t, f.db, `UPDATE jarvis.turns SET status='completed',completed_at=clock_timestamp()
			WHERE thread_id=$1 AND run_id=$2 AND turn_kind='ops_run'`, thread, run.ID)
		w1aPGAssert(t, f.db, "completed ops turn is the immediate predecessor", `SELECT EXISTS (
			SELECT 1 FROM jarvis.turns WHERE thread_id=$1 AND run_id=$2 AND ordinal=2
			AND turn_kind='ops_run' AND status='completed')`, thread, run.ID)
		assertBlocked(t, path, "只看离线设备", "")
	})

	t.Run("remote_organization_clarification_blocks_device_inheritance", func(t *testing.T) {
		_, path := f.thread(t)
		assertAnchor(t, read(t, path, inventory), jarvisquery.DatasetDevices)
		clarify := read(t, path, remoteOrg)
		if clarify.Status != "completed" || clarify.Kind != "clarify" ||
			clarify.Query == nil || !clarify.Query.RemoteSelection || !strings.Contains(string(clarify.Display), `"organization"`) {
			t.Fatalf("middle turn was not a completed remote organization clarification: %+v", clarify)
		}
		assertBlocked(t, path, "只看在线", "")
	})

	t.Run("failed_explicit_release_blocks_older_task", func(t *testing.T) {
		_, path := f.thread(t)
		assertAnchor(t, read(t, path, t1), jarvisquery.DatasetDeliveryOutcomes)
		failed := read(t, path, t2)
		if failed.Status != "failed" || failed.Query != nil || len(failed.Result) != 0 {
			t.Fatalf("second release query did not terminate without a result: %+v", failed)
		}
		w1aPGAssert(t, f.db, "failed planning retained its requested delivery dataset in the audit", `SELECT
			meta->>'dataset_id'='delivery.device_outcomes' AND status='failed'
			FROM jarvis.turns WHERE id=$1`, failed.ID)
		assertBlocked(t, path, releaseFollowUp, `"release_task"`)
	})
}

func TestJarvisConsoleImplicitDeviceFollowUpPostgres(t *testing.T) {
	f := newJarvisContextFixture(t)
	const inventory = "列出有故障的设备"
	const faultDetail = "故障问题是什么？"
	const reason = "故障原因是什么？"
	const health = "CPU 和内存多少？"
	const recent = "最近有什么故障问题？"
	const clarify = "帮我看看 Android 设备概况"
	const failed = "对比上周设备在线率"
	const explicitAggregate = "第一台设备最近有多少条告警"
	const all = jarvisFixtureReleaseRead | jarvisFixtureMonitorRead
	releaseText := "列出发布任务 task_id=" + f.data.TaskID + " 的下发结果"
	w1aPGExec(t, f.db, `UPDATE fleet.devices SET status='error' WHERE id IN ($1,$2)`, f.data.DeviceID, f.data.OtherDeviceID)

	boundFault := contextFixtureReply("query_fault_events", fmt.Sprintf(`{"action":"list","device_id":%q}`, f.data.DeviceID))
	script := map[string]jarvisquery.ToolReply{
		inventory:         contextFixtureReply("query_devices_current", `{"action":"list","status":"error"}`),
		releaseText:       contextFixtureReply("query_delivery_outcomes", fmt.Sprintf(`{"action":"list","task_id":%q}`, f.data.TaskID)),
		faultDetail:       boundFault,
		reason:            boundFault,
		health:            contextFixtureReply("query_device_health", fmt.Sprintf(`{"action":"lookup","device_id":%q}`, f.data.DeviceID)),
		recent:            contextFixtureReply("query_fault_events", `{"action":"list"}`),
		clarify:           contextFixtureReply("ask_clarification", `{"clarify_reason":"missing_intent","missing_field":"action","platform":"android","remote_selection":false}`),
		explicitAggregate: contextFixtureReply("query_fault_events", fmt.Sprintf(`{"action":"aggregate","device_id":%q}`, f.data.DeviceID)),
	}
	type modelCall struct {
		input  string
		window jarvisquery.ContextWindow
	}
	var calls []modelCall
	f.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			var call modelCall
			for _, msg := range messages {
				switch msg.Role {
				case "user":
					call.input = msg.Content
				case "assistant":
					if err := json.Unmarshal([]byte(msg.Content), &call.window); err != nil {
						t.Errorf("expected structured context, got invalid model window: %v", err)
						return jarvisquery.ToolReply{}, err
					}
				}
			}
			calls = append(calls, call)
			reply, ok := script[call.input]
			if !ok {
				t.Errorf("unexpected fixture input: %q", call.input)
				return reply, fmt.Errorf("unexpected fixture input")
			}
			return reply, nil
		})))
	reader := f.server.jarvisBuddy
	executions := 0
	f.server.jarvisBuddy = jarvisContextReader{jarvisBuddyReader: reader,
		execute: func(ctx context.Context, plan jarvisquery.AuthzQueryPlan, id string) (jarvisquery.Result, error) {
			executions++
			return reader.Execute(ctx, plan, id)
		}}
	question := func(input string) jarvisConsoleRequest {
		return jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: input}
	}
	read := func(t *testing.T, path, input string) store.JarvisConsoleTurn {
		t.Helper()
		var turn store.JarvisConsoleTurn
		jarvisTestRead(t, f.post(t, path, question(input), http.StatusOK), &turn)
		return turn
	}
	assertQuery := func(t *testing.T, turn store.JarvisConsoleTurn, dataset, action string) {
		t.Helper()
		if turn.Status != "completed" || turn.Masked || turn.Query == nil || turn.DatasetID != dataset ||
			turn.Query.Action != action || len(turn.Result) == 0 {
			t.Fatalf("expected completed %s %s: %+v", dataset, action, turn)
		}
	}
	assertBound := func(t *testing.T, turn, parent store.JarvisConsoleTurn, input, dataset, action string) {
		t.Helper()
		assertQuery(t, turn, dataset, action)
		if !slices.Equal(turn.Query.Filters, []jarvisquery.Filter{{Field: "device_id", Op: "eq", Value: f.data.DeviceID}}) {
			t.Fatalf("query did not retain the sole device selector: %+v", turn.Query)
		}
		call := calls[len(calls)-1]
		if call.input != input || len(call.window) != 1 || call.window[0].Ordinal != parent.Ordinal ||
			call.window[0].DatasetID != parent.DatasetID || !slices.Equal(call.window[0].DeviceIDs, []string{f.data.DeviceID}) {
			t.Fatalf("wrong model projection for %q: %+v", input, call)
		}
	}
	assertBlocked := func(t *testing.T, thread, path, input string, status, modelDelta int, wantDisplay ...string) {
		t.Helper()
		activity, modelBefore, m3Before := jarvisReportingActivity(t, f.db), len(calls), executions
		request := question(input)
		w := f.post(t, path, request, status)
		for _, id := range []string{f.data.DeviceID, f.data.OtherDeviceID, f.data.TaskID} {
			if strings.Contains(w.Body.String(), id) {
				t.Fatalf("blocked response exposed a previous object: %s", w.Body)
			}
		}
		if status == http.StatusOK {
			var turn store.JarvisConsoleTurn
			jarvisTestRead(t, w, &turn)
			if turn.Status != "failed" || turn.Query != nil || len(turn.Result) != 0 {
				t.Fatalf("blocked turn returned data: %+v", turn)
			}
			for _, fragment := range wantDisplay {
				if !strings.Contains(string(turn.Display), fragment) {
					t.Fatalf("blocked turn did not contain %q: %s", fragment, turn.Display)
				}
			}
		} else if !strings.Contains(w.Body.String(), `"DATASET_FORBIDDEN"`) {
			t.Fatalf("permission denial did not use the dataset code: %s", w.Body)
		}
		if executions != m3Before || jarvisReportingActivity(t, f.db) != activity || len(calls)-modelBefore != modelDelta {
			t.Fatalf("blocked turn reached M3 or made an unexpected model call: M3=%d, model=%d", executions-m3Before, len(calls)-modelBefore)
		}
		w1aPGAssert(t, f.db, "blocked turn did not execute reporting", `SELECT normalized_query IS NULL AND result_payload IS NULL
			AND COALESCE((meta->>'model_calls')::int,0)=$3
			AND NOT EXISTS (SELECT 1 FROM jarvis.query_audit WHERE query_id=t.id)
			FROM jarvis.turns t WHERE thread_id=$1 AND request_id=$2`, thread, request.RequestID, modelDelta)
	}
	secondVisible := func(t *testing.T) func() {
		t.Helper()
		change := func(site, region string) {
			t.Helper()
			pg := f.server.store.(*store.PGStore)
			for _, label := range []store.LabelValue{{Key: f.data.LabelKey, Value: site}, {Key: f.data.OrganizationKey, Value: region}} {
				if err := pg.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: f.data.OtherDeviceID, Key: label.Key, Value: label.Value}); err != nil {
					t.Fatal(err)
				}
			}
		}
		change("A", "东区")
		return func() { change("B", "西区") }
	}

	t.Run("single_inventory_projects_only_latest_anchor", func(t *testing.T) {
		_, path := f.thread(t)
		assertQuery(t, read(t, path, releaseText), jarvisquery.DatasetDeliveryOutcomes, jarvisquery.List)
		anchor := read(t, path, inventory)
		assertQuery(t, anchor, jarvisquery.DatasetDevices, jarvisquery.List)
		if !slices.Equal(anchor.Query.Filters, []jarvisquery.Filter{{Field: "status", Op: "eq", Value: "error"}}) {
			t.Fatalf("inventory fault predicate changed: %+v", anchor.Query)
		}
		result := read(t, path, faultDetail)
		assertBound(t, result, anchor, faultDetail, jarvisquery.DatasetFaultEvents, jarvisquery.List)
		w1aPGAssert(t, f.db, "undisclosed older release scope is not recorded as a dependency", `SELECT
			meta->'context_sources'->'source_device_ids'=jsonb_build_array($2::text)
			AND NOT (meta->'context_sources' ? 'source_release_task_ids')
			FROM jarvis.turns WHERE id=$1`, result.ID, f.data.DeviceID)
	})

	t.Run("release_fault_and_health_anchors_preserve_transitive_sources", func(t *testing.T) {
		thread, path := f.thread(t)
		release := read(t, path, releaseText)
		fault := read(t, path, reason)
		assertBound(t, fault, release, reason, jarvisquery.DatasetFaultEvents, jarvisquery.List)
		snapshot := read(t, path, health)
		assertBound(t, snapshot, fault, health, jarvisquery.DatasetDeviceHealth, jarvisquery.Lookup)
		followUp := read(t, path, faultDetail)
		assertBound(t, followUp, snapshot, faultDetail, jarvisquery.DatasetFaultEvents, jarvisquery.List)
		w1aPGAssert(t, f.db, "derived fault retains the release and monitor dependencies", `SELECT
			meta->'context_sources'->'source_release_task_ids'=jsonb_build_array($2::text)
			AND meta->'context_sources'->>'requires_release'='true'
			AND meta->'context_sources'->>'requires_monitor'='true'
			FROM jarvis.turns WHERE id=$1`, followUp.ID, f.data.TaskID)
		f.grants.Store(jarvisFixtureMonitorRead)
		defer f.grants.Store(all)
		var page store.JarvisConsoleTurnPage
		jarvisTestRead(t, w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodGet, path+"/turns", "", f.cookie), http.StatusOK), &page)
		i := slices.IndexFunc(page.Items, func(turn store.JarvisConsoleTurn) bool { return turn.ID == followUp.ID })
		if i < 0 || !page.Items[i].Masked || page.Items[i].Query != nil || len(page.Items[i].Result) != 0 {
			t.Fatalf("derived turn survived source module revocation: %+v", page.Items)
		}
		assertBlocked(t, thread, path, faultDetail, http.StatusOK, 0, "名称", "ID")
	})

	t.Run("standalone_recent_fault_query_has_no_history_or_dependency", func(t *testing.T) {
		_, path := f.thread(t)
		assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
		defer secondVisible(t)()
		turn := read(t, path, recent)
		assertQuery(t, turn, jarvisquery.DatasetFaultEvents, jarvisquery.List)
		call := calls[len(calls)-1]
		if call.input != recent || len(call.window) != 0 || len(turn.Query.Filters) != 0 ||
			!strings.Contains(string(turn.Result), f.data.OtherDeviceID) {
			t.Fatalf("independent query did not cover authorized scope without history: call=%+v turn=%+v", call, turn)
		}
		w1aPGAssert(t, f.db, "independent query has no context dependency", `SELECT NOT (meta ? 'context_sources')
			FROM jarvis.turns WHERE id=$1`, turn.ID)
	})

	t.Run("first_turn_fault_and_health_require_explicit_device", func(t *testing.T) {
		for _, input := range []string{faultDetail, health} {
			thread, path := f.thread(t)
			assertBlocked(t, thread, path, input, http.StatusOK, 0, "名称", "ID")
		}
	})

	for _, tc := range []struct {
		name, input, arguments string
		rows                   int
		more                   bool
	}{
		{"multiple_devices", inventory, `{"action":"list","status":"error"}`, 2, false},
		{"truncated_single_row", inventory, `{"action":"list","status":"error","limit":1}`, 1, true},
		{"zero_devices", "列出维护中的设备", `{"action":"list","status":"maintenance"}`, 0, false},
		{"aggregate_count_one", "有多少台故障设备", `{"action":"aggregate","status":"error"}`, -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			thread, path := f.thread(t)
			// A newer ineligible result must not fall back to the older single device.
			assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
			if tc.more || tc.rows > 1 {
				defer secondVisible(t)()
			}
			old, existed := script[tc.input]
			defer func() {
				if existed {
					script[tc.input] = old
				} else {
					delete(script, tc.input)
				}
			}()
			script[tc.input] = contextFixtureReply("query_devices_current", tc.arguments)
			turn := read(t, path, tc.input)
			var result jarvisquery.Result
			if err := json.Unmarshal(turn.Result, &result); err != nil || tc.rows >= 0 && len(result.Rows) != tc.rows || result.HasMore != tc.more ||
				tc.name == "aggregate_count_one" && (turn.Query == nil || turn.Query.Action != jarvisquery.Aggregate ||
					result.Totals[jarvisquery.DeviceCount] != 1) {
				t.Fatalf("unexpected precondition for %s: %+v, err=%v", tc.name, result, err)
			}
			assertBlocked(t, thread, path, faultDetail, http.StatusOK, 0, "名称", "ID")
		})
	}

	for _, tc := range []struct {
		name, input, wantStatus, wantKind string
	}{
		{"unresolved_ordinary_clarification_blocks_implicit_only", clarify, "completed", "clarify"},
		{"failed_turn_blocks_implicit", failed, "failed", "query"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			thread, path := f.thread(t)
			assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
			barrier := read(t, path, tc.input)
			if barrier.Status != tc.wantStatus || barrier.Kind != tc.wantKind || barrier.Query != nil {
				t.Fatalf("unexpected barrier: %+v", barrier)
			}
			if tc.input == clarify {
				// A separate thread is used to prove the implicit rejection rather
				// than letting the successful explicit turn become its new anchor.
				assertQuery(t, read(t, path, explicitAggregate), jarvisquery.DatasetFaultEvents, jarvisquery.Aggregate)
				thread, path = f.thread(t)
				assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
				read(t, path, clarify)
			}
			assertBlocked(t, thread, path, faultDetail, http.StatusOK, 0, "名称", "ID")
		})
	}

	t.Run("device_migration_and_monitor_revocation", func(t *testing.T) {
		thread, path := f.thread(t)
		assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
		w1aPGExec(t, f.db, `UPDATE fleet.device_labels SET value='B' WHERE device_id=$1 AND key=$2`, f.data.DeviceID, f.data.LabelKey)
		defer w1aPGExec(t, f.db, `UPDATE fleet.device_labels SET value='A' WHERE device_id=$1 AND key=$2`, f.data.DeviceID, f.data.LabelKey)
		assertBlocked(t, thread, path, faultDetail, http.StatusOK, 0, "名称", "ID")
		f.grants.Store(jarvisFixtureReleaseRead)
		defer f.grants.Store(all)
		assertBlocked(t, thread, path, faultDetail, http.StatusForbidden, 0)
	})

	t.Run("forged_missing_or_wrong_action_device_query", func(t *testing.T) {
		defer func() { script[faultDetail] = boundFault }()
		for _, args := range []string{
			fmt.Sprintf(`{"action":"list","device_id":%q}`, f.data.OtherDeviceID),
			`{"action":"list"}`,
			fmt.Sprintf(`{"action":"aggregate","device_id":%q}`, f.data.DeviceID),
		} {
			thread, path := f.thread(t)
			assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
			script[faultDetail] = contextFixtureReply("query_fault_events", args)
			assertBlocked(t, thread, path, faultDetail, http.StatusOK, 1)
		}
	})

	t.Run("p3_1_explicit_fault_detail", func(t *testing.T) {
		const (
			firstFault         = "第一台设备的故障问题是什么？"
			secondFault        = "第2台设备的故障原因是什么？"
			pronounFault       = "刚才那台设备的故障明细"
			datedFault         = "第一台设备昨天的故障明细"
			recoveredFault     = "这台设备什么故障？"
			truncatedInventory = "列出一台故障设备"
			ambiguousDisplay   = "无法确定所需的设备查询"
		)
		otherLookup := "查看设备 ID：" + f.data.OtherDeviceID
		otherFaultReply := contextFixtureReply("query_fault_events", fmt.Sprintf(`{"action":"list","device_id":%q}`, f.data.OtherDeviceID))
		script[secondFault] = otherFaultReply
		script[pronounFault] = boundFault
		script[recoveredFault] = otherFaultReply
		script[truncatedInventory] = contextFixtureReply("query_devices_current", `{"action":"list","status":"error","limit":1}`)
		script[otherLookup] = contextFixtureReply("query_devices_current", fmt.Sprintf(`{"action":"lookup","device_id":%q}`, f.data.OtherDeviceID))

		assertExplicitFault := func(t *testing.T, path, input, deviceID string, anchor store.JarvisConsoleTurn, anchorDeviceIDs []string) {
			t.Helper()
			modelBefore, m3Before := len(calls), executions
			turn := read(t, path, input)
			assertQuery(t, turn, jarvisquery.DatasetFaultEvents, jarvisquery.List)
			wantFilters := []jarvisquery.Filter{{Field: "device_id", Op: "eq", Value: deviceID}}
			if !slices.Equal(turn.Query.Filters, wantFilters) || len(calls) != modelBefore+1 || executions != m3Before+1 {
				t.Fatalf("explicit fault detail did not execute once for the bound device: %+v, model=%d M3=%d", turn.Query, len(calls)-modelBefore, executions-m3Before)
			}
			call := calls[modelBefore]
			if call.input != input || len(call.window) == 0 {
				t.Fatalf("model did not receive the verified context for %q: %+v", input, call)
			}
			projected := call.window[len(call.window)-1]
			if projected.Ordinal != anchor.Ordinal || projected.DatasetID != anchor.DatasetID || !slices.Equal(projected.DeviceIDs, anchorDeviceIDs) {
				t.Fatalf("unexpected model anchor for %q: %+v", input, projected)
			}
			var result jarvisquery.Result
			if err := json.Unmarshal(turn.Result, &result); err != nil || len(result.Rows) == 0 ||
				slices.ContainsFunc(result.Rows, func(row map[string]any) bool { return row["device_id"] != deviceID }) {
				t.Fatalf("fault detail returned the wrong device rows: %+v, error=%v", result, err)
			}
			w1aPGAssert(t, f.db, "bound fault detail executed exactly once", `SELECT count(*)=1
				FROM jarvis.query_audit WHERE query_id=$1 AND result_status='READY'`, turn.ID)
		}

		t.Run("second_position_binds_ordered_inventory", func(t *testing.T) {
			defer secondVisible(t)()
			_, path := f.thread(t)
			anchor := read(t, path, inventory)
			assertQuery(t, anchor, jarvisquery.DatasetDevices, jarvisquery.List)
			assertExplicitFault(t, path, secondFault, f.data.OtherDeviceID, anchor, []string{f.data.DeviceID, f.data.OtherDeviceID})
		})

		t.Run("single_pronoun_binds_device", func(t *testing.T) {
			_, path := f.thread(t)
			anchor := read(t, path, inventory)
			assertQuery(t, anchor, jarvisquery.DatasetDevices, jarvisquery.List)
			assertExplicitFault(t, path, pronounFault, f.data.DeviceID, anchor, []string{f.data.DeviceID})
		})

		t.Run("truncated_inventory_rejects_first_position", func(t *testing.T) {
			thread, path := f.thread(t)
			assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
			defer secondVisible(t)()
			truncated := read(t, path, truncatedInventory)
			assertQuery(t, truncated, jarvisquery.DatasetDevices, jarvisquery.List)
			var result jarvisquery.Result
			if err := json.Unmarshal(truncated.Result, &result); err != nil || !result.HasMore || len(result.Rows) != 1 {
				t.Fatalf("fixture did not produce an incomplete device list: %+v, error=%v", result, err)
			}
			assertBlocked(t, thread, path, firstFault, http.StatusOK, 0, ambiguousDisplay)
		})

		t.Run("revoked_release_source_cannot_fall_back", func(t *testing.T) {
			thread, path := f.thread(t)
			assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
			assertQuery(t, read(t, path, releaseText), jarvisquery.DatasetDeliveryOutcomes, jarvisquery.List)
			f.grants.Store(jarvisFixtureMonitorRead)
			defer f.grants.Store(all)
			assertBlocked(t, thread, path, pronounFault, http.StatusOK, 0, ambiguousDisplay)
		})

		t.Run("failed_turn_blocks_explicit_position", func(t *testing.T) {
			thread, path := f.thread(t)
			assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
			if barrier := read(t, path, failed); barrier.Status != "failed" || barrier.Query != nil {
				t.Fatalf("fixture did not establish a terminal barrier: %+v", barrier)
			}
			assertBlocked(t, thread, path, firstFault, http.StatusOK, 0, ambiguousDisplay)
		})

		for _, tc := range []struct{ name, input string }{
			{"unresolved_clarification_blocks_fault_detail", firstFault},
			{"unresolved_clarification_blocks_dated_fault_detail", datedFault},
		} {
			t.Run(tc.name, func(t *testing.T) {
				thread, path := f.thread(t)
				assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
				if barrier := read(t, path, clarify); !barrier.ClarificationActive || barrier.Query != nil {
					t.Fatalf("fixture did not establish an unresolved clarification: %+v", barrier)
				}
				assertBlocked(t, thread, path, tc.input, http.StatusOK, 0, ambiguousDisplay)
			})
		}

		t.Run("new_authorized_anchor_supersedes_barriers", func(t *testing.T) {
			thread, path := f.thread(t)
			assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
			if barrier := read(t, path, clarify); !barrier.ClarificationActive || barrier.Query != nil {
				t.Fatalf("fixture did not establish an unresolved clarification: %+v", barrier)
			}
			assertBlocked(t, thread, path, firstFault, http.StatusOK, 0, ambiguousDisplay)
			defer secondVisible(t)()
			anchor := read(t, path, otherLookup)
			assertQuery(t, anchor, jarvisquery.DatasetDevices, jarvisquery.Lookup)
			assertExplicitFault(t, path, recoveredFault, f.data.OtherDeviceID, anchor, []string{f.data.OtherDeviceID})
		})
	})

	t.Run("p3_2_monitoring_phrases", func(t *testing.T) {
		const (
			politeFault      = "帮我查一下故障问题是什么？"
			politeHealth     = "请问，健康状况怎么样？"
			scopedFaults     = "当前全部故障详情"
			windowsInventory = "列出 Windows 设备"
			faultRefinement  = "只看故障设备"
		)
		script[politeFault] = boundFault
		script[politeHealth] = script[health]
		script[scopedFaults] = contextFixtureReply("query_fault_events", `{"action":"list"}`)
		script[windowsInventory] = contextFixtureReply("query_devices_current", `{"action":"list","platform":"windows"}`)
		script[faultRefinement] = contextFixtureReply("query_devices_current", `{"action":"list","status":"error","inherit_previous":true}`)

		for _, tc := range []struct{ name, input, dataset, action string }{
			{"polite_fault_binds_singleton", politeFault, jarvisquery.DatasetFaultEvents, jarvisquery.List},
			{"polite_health_binds_singleton", politeHealth, jarvisquery.DatasetDeviceHealth, jarvisquery.Lookup},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, path := f.thread(t)
				assertQuery(t, read(t, path, releaseText), jarvisquery.DatasetDeliveryOutcomes, jarvisquery.List)
				anchor := read(t, path, inventory)
				assertQuery(t, anchor, jarvisquery.DatasetDevices, jarvisquery.List)
				modelBefore, m3Before := len(calls), executions
				turn := read(t, path, tc.input)
				assertBound(t, turn, anchor, tc.input, tc.dataset, tc.action)
				if len(calls)-modelBefore != 1 || executions-m3Before != 1 {
					t.Fatalf("polite query did not plan and execute once: model=%d, M3=%d", len(calls)-modelBefore, executions-m3Before)
				}
				w1aPGAssert(t, f.db, "polite follow-up kept only the projected anchor dependency", `SELECT
					meta->'context_sources'->'source_device_ids'=jsonb_build_array($2::text)
					AND NOT (meta->'context_sources' ? 'source_release_task_ids')
					FROM jarvis.turns WHERE id=$1`, turn.ID, f.data.DeviceID)
			})
		}

		t.Run("range_is_independent_and_returns_only_visible_devices", func(t *testing.T) {
			_, path := f.thread(t)
			anchor := read(t, path, inventory)
			assertQuery(t, anchor, jarvisquery.DatasetDevices, jarvisquery.List)
			var old jarvisquery.Result
			if err := json.Unmarshal(anchor.Result, &old); err != nil || old.HasMore || len(old.Rows) != 1 || old.Rows[0]["device_id"] != f.data.DeviceID {
				t.Fatalf("fixture did not provide a complete singleton: %+v, error=%v", old, err)
			}
			defer secondVisible(t)()
			const hiddenDevice = "phase1-p32-hidden-fault-device"
			w1aPGExec(t, f.db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
				VALUES($1,'P3-2 hidden fixture','fixture','','error',NOW(),'fixture','{}',NOW(),'{}','windows')`, hiddenDevice)
			w1aPGExec(t, f.db, `INSERT INTO fleet.device_labels(device_id,key,value,source) VALUES($1,$2,'B','manual')`, hiddenDevice, f.data.LabelKey)
			w1aPGExec(t, f.db, `INSERT INTO telemetry.fault_logs(id,device_id,timestamp,type,severity,message,resolved)
				VALUES('phase1-p32-hidden-fault',$1,NOW()-interval '1 minute','network','low','synthetic hidden fault',false)`, hiddenDevice)

			modelBefore, m3Before := len(calls), executions
			turn := read(t, path, scopedFaults)
			assertQuery(t, turn, jarvisquery.DatasetFaultEvents, jarvisquery.List)
			if len(calls)-modelBefore != 1 || executions-m3Before != 1 || len(turn.Query.Filters) != 0 || turn.Query.Limit != jarvisquery.DefaultLimit {
				t.Fatalf("standalone range did not plan and execute once without selectors: %+v, model=%d M3=%d", turn.Query, len(calls)-modelBefore, executions-m3Before)
			}
			if call := calls[modelBefore]; call.input != scopedFaults || call.window != nil {
				t.Fatalf("standalone range received history: %+v", call)
			}
			var result jarvisquery.Result
			if err := json.Unmarshal(turn.Result, &result); err != nil || result.HasMore {
				t.Fatalf("could not verify complete result: %+v, error=%v", result, err)
			}
			visible := make(map[string]bool)
			for _, row := range result.Rows {
				id, ok := row["device_id"].(string)
				if !ok || id != f.data.DeviceID && id != f.data.OtherDeviceID {
					t.Fatalf("range returned a device outside the fixture scope: %+v", row)
				}
				visible[id] = true
			}
			if len(visible) != 2 {
				t.Fatalf("standalone range did not include both visible devices: %v", visible)
			}
			w1aPGAssert(t, f.db, "standalone range has no context dependency", `SELECT NOT (meta ? 'context_sources')
				FROM jarvis.turns WHERE id=$1`, turn.ID)
		})

		t.Run("unresolved_clarification_blocks_polite_followup", func(t *testing.T) {
			thread, path := f.thread(t)
			assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
			if barrier := read(t, path, clarify); !barrier.ClarificationActive || barrier.Query != nil {
				t.Fatalf("fixture did not establish an unresolved clarification: %+v", barrier)
			}
			assertBlocked(t, thread, path, politeFault, http.StatusOK, 0, "名称", "ID")
		})

		t.Run("terminal_turn_blocks_polite_followup", func(t *testing.T) {
			thread, path := f.thread(t)
			assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
			if barrier := read(t, path, failed); barrier.Status != "failed" || barrier.Query != nil {
				t.Fatalf("fixture did not establish a terminal barrier: %+v", barrier)
			}
			assertBlocked(t, thread, path, politeHealth, http.StatusOK, 0, "名称", "ID")
		})

		t.Run("monitor_revocation_blocks_polite_and_range", func(t *testing.T) {
			defer f.grants.Store(all)
			for _, input := range []string{politeFault, scopedFaults} {
				thread, path := f.thread(t)
				assertQuery(t, read(t, path, inventory), jarvisquery.DatasetDevices, jarvisquery.List)
				f.grants.Store(jarvisFixtureReleaseRead)
				assertBlocked(t, thread, path, input, http.StatusForbidden, 0)
				f.grants.Store(all)
			}
		})

		t.Run("only_fault_devices_refines_authorized_inventory", func(t *testing.T) {
			_, path := f.thread(t)
			anchor := read(t, path, windowsInventory)
			assertQuery(t, anchor, jarvisquery.DatasetDevices, jarvisquery.List)
			platform := jarvisquery.Filter{Field: "platform", Op: "eq", Value: "windows"}
			if !slices.Equal(anchor.Query.Filters, []jarvisquery.Filter{platform}) {
				t.Fatalf("fixture did not establish the platform filter: %+v", anchor.Query)
			}
			modelBefore, m3Before := len(calls), executions
			turn := read(t, path, faultRefinement)
			assertQuery(t, turn, jarvisquery.DatasetDevices, anchor.Query.Action)
			status := jarvisquery.Filter{Field: "status", Op: "eq", Value: "error"}
			if turn.Query.RemoteSelection || len(turn.Query.Filters) != 2 || !slices.Contains(turn.Query.Filters, platform) || !slices.Contains(turn.Query.Filters, status) ||
				len(calls)-modelBefore != 1 || executions-m3Before != 1 {
				t.Fatalf("refinement did not keep the prior platform and add the error filter: %+v, model=%d M3=%d", turn.Query, len(calls)-modelBefore, executions-m3Before)
			}
			call := calls[modelBefore]
			if call.input != faultRefinement || len(call.window) != 1 || call.window[0].Ordinal != anchor.Ordinal || call.window[0].DatasetID != jarvisquery.DatasetDevices {
				t.Fatalf("refinement did not use the authorized inventory anchor: %+v", call)
			}
		})
	})
}
