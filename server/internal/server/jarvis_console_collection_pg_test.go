//go:build integration

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const (
	collectionOnline = "在线有多少台设备？"
	collectionTotal  = "一共有多少台设备？"
	collectionWhy    = "这些设备没有系统平台类型吗？"
	collectionShare  = "未上报设备占比怎么算？"
)

func addCollectionFixtureDevices(t *testing.T, f jarvisContextFixture, first, last int) {
	t.Helper()
	w1aPGExec(t, f.db, `INSERT INTO fleet.devices(id,name,type,address,status,platform,last_heartbeat,firmware,config,installed_at,stats)
		SELECT 'slice-b-device-'||n,'合成设备 '||n,'fixture','','offline',NULL,now(),'fixture','{}',now(),'{}'
		FROM generate_series($1::int,$2::int) n`, first, last)
	w1aPGExec(t, f.db, `INSERT INTO fleet.device_labels(device_id,key,value)
		SELECT 'slice-b-device-'||n,labels.key,labels.value FROM generate_series($1::int,$2::int) n
		CROSS JOIN (VALUES ($3::text,'A'),($4::text,'东区')) AS labels(key,value)`, first, last, f.data.LabelKey, f.data.OrganizationKey)
}

func collectionBrowserFixture(t *testing.T) jarvisContextFixture {
	t.Helper()
	t.Setenv(jarvisConsoleCollectionV2Env, "1")
	f := newJarvisContextFixture(t)
	w1aPGExec(t, f.db, `UPDATE fleet.devices SET status='offline', platform=NULL WHERE id=$1`, f.data.DeviceID)
	addCollectionFixtureDevices(t, f, 1, 38)
	return f
}

func collectionToolReply(input, grounded string) jarvisquery.ToolReply {
	switch input {
	case collectionOnline:
		return contextFixtureReply("query_devices_current", `{"action":"aggregate","status":"online"}`)
	case collectionTotal:
		return contextFixtureReply("query_devices_current", `{"action":"aggregate","group_by":["platform"]}`)
	case collectionWhy:
		return contextFixtureReply("explain_devices_template", `{"template_id":"platform_unknown","focus":"unknown_platform"}`)
	default:
		args, _ := json.Marshal(map[string]string{"text": grounded})
		return contextFixtureReply("explain_devices_grounded", string(args))
	}
}

type collectionReportingFailure struct {
	jarvisBuddyReader
	err        error
	executions int
}

func (s *collectionReportingFailure) Execute(context.Context, jarvisquery.AuthzQueryPlan, string) (jarvisquery.Result, error) {
	s.executions++
	return jarvisquery.Result{}, s.err
}

func TestJarvisConsoleCollectionFollowupPostgres(t *testing.T) {
	f := collectionBrowserFixture(t)
	var calls []string
	var grounded string
	f.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			user := messages[len(messages)-1]
			if user.Role != "user" {
				t.Fatalf("unexpected model user message: %+v", user)
			}
			calls = append(calls, user.Content)
			window, _ := json.Marshal(messages[:len(messages)-1])
			if user.Content == collectionWhy || user.Content == collectionShare {
				for _, value := range []string{f.data.DeviceID, f.data.OtherDeviceID, "slice-b-device-", f.data.ProjectName, "东区"} {
					if bytes.Contains(window, []byte(value)) {
						t.Fatalf("private fixture value appeared in S1: %q", value)
					}
				}
			}
			return collectionToolReply(user.Content, grounded), nil
		})))
	read := func(t *testing.T, w *httptest.ResponseRecorder) store.JarvisConsoleTurn {
		t.Helper()
		var turn store.JarvisConsoleTurn
		jarvisTestRead(t, w, &turn)
		return turn
	}
	ask := func(t *testing.T, path, input string) store.JarvisConsoleTurn {
		t.Helper()
		return read(t, f.post(t, path, jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: input}, http.StatusOK))
	}
	get := func(t *testing.T, path string, ordinal int64) store.JarvisConsoleTurn {
		t.Helper()
		return read(t, w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodGet,
			fmt.Sprintf("%s/turns/%d", path, ordinal), "", f.cookie), http.StatusOK))
	}
	assertCount := func(t *testing.T, turn store.JarvisConsoleTurn, action string, count int64) {
		t.Helper()
		var result jarvisquery.Result
		if turn.Status != "completed" || turn.Query == nil || turn.Query.Action != action ||
			json.Unmarshal(turn.Result, &result) != nil || result.Totals["device_count"] != count {
			t.Fatalf("wanted %s with %d devices, got %+v %s / %s", action, count, turn, turn.Result, turn.Display)
		}
	}
	assertActive := func(t *testing.T, turn store.JarvisConsoleTurn, want bool) {
		t.Helper()
		if turn.RecommendationActive == nil || *turn.RecommendationActive != want {
			t.Fatalf("turn %d active projection differs from %t: %+v / %s", turn.Ordinal, want, turn, turn.Display)
		}
	}
	assertExplanation := func(t *testing.T, turn store.JarvisConsoleTurn, source int64, message string) jarvisConsoleDisplay {
		t.Helper()
		var display jarvisConsoleDisplay
		if turn.Status != "completed" || turn.Query != nil || len(turn.Result) != 0 || json.Unmarshal(turn.Display, &display) != nil ||
			display.Explanation == nil || display.Explanation.SourceOrdinal != source || !strings.Contains(display.Message, message) || len(display.Explanation.Recommendations) > 2 {
			t.Fatalf("unexpected explanation at %d: %+v / %s", turn.Ordinal, turn, turn.Display)
		}
		return display
	}

	_, path := f.thread(t)
	if turn := ask(t, path, "为什么都是未上报？"); turn.Status != "failed" || len(calls) != 0 {
		t.Fatalf("missing anchor should stop before the model: %+v, calls=%v", turn, calls)
	}
	thread, path := f.thread(t)
	assertCount(t, ask(t, path, collectionOnline), jarvisquery.Aggregate, 0)
	anchor := ask(t, path, collectionTotal)
	assertCount(t, anchor, jarvisquery.Aggregate, 39)
	assertActive(t, anchor, true)
	w1aPGAssert(t, f.db, "large aggregate stores a private proof without enumerating devices", `SELECT
		jsonb_typeof(meta->'collection_claim_v2')='object' AND NOT (meta ? 'context_device_ids')
		FROM jarvis.turns WHERE id=$1`, anchor.ID)
	addCollectionFixtureDevices(t, f, 39, 39)
	explanationRequest := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", Text: collectionWhy}
	explanation := read(t, f.post(t, path, explanationRequest, http.StatusOK))
	assertExplanation(t, explanation, anchor.Ordinal, "39")
	assertActive(t, explanation, true)
	assertActive(t, get(t, path, explanation.Ordinal), true)
	assertActive(t, read(t, f.post(t, path, explanationRequest, http.StatusOK)), true)
	if !slices.Equal(calls, []string{collectionOnline, collectionTotal, collectionWhy}) {
		t.Fatalf("unexpected calls: %v", calls)
	}

	request := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", ParentOrdinal: explanation.Ordinal,
		RecommendationID: jarvisquery.RecommendationUnknownPlatformList}
	invalid := request
	invalid.OptionID = "choose-one"
	f.post(t, path, invalid, http.StatusBadRequest)
	requestBytes := jarvisTestJSON(t, request)
	w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodPost, path+"/queries",
		string(requestBytes[:len(requestBytes)-1])+`,"requery":false}`, f.cookie), http.StatusBadRequest)
	unpublished := request
	unpublished.RecommendationID = jarvisquery.RecommendationDeviceStatusSummary
	f.post(t, path, unpublished, http.StatusBadRequest)
	details := read(t, f.post(t, path, request, http.StatusOK))
	assertCount(t, details, jarvisquery.List, 40)
	if details.ParentOrdinal != explanation.Ordinal || !slices.Contains(details.Query.Filters, jarvisquery.Filter{Field: "platform", Op: "eq", Value: "unknown"}) || len(calls) != 3 {
		t.Fatalf("recommendation did not execute an inherited query: %+v, calls=%v", details, calls)
	}
	w1aPGAssert(t, f.db, "recommendation records a V2 derived source", `SELECT
		(meta->'context_sources'->>'version')::int=2 FROM jarvis.turns WHERE id=$1`, details.ID)
	if replay := read(t, f.post(t, path, request, http.StatusOK)); replay.ID != details.ID || replay.Ordinal != details.Ordinal {
		t.Fatalf("replay created a different turn: %+v", replay)
	}
	conflicting := request
	conflicting.RecommendationID = jarvisquery.RecommendationDeviceList
	f.post(t, path, conflicting, http.StatusConflict)
	stale := request
	stale.RequestID = uuid.NewString()
	f.post(t, path, stale, http.StatusConflict)
	assertActive(t, get(t, path, explanation.Ordinal), false)
	assertActive(t, read(t, f.post(t, path, explanationRequest, http.StatusOK)), false)
	var page store.JarvisConsoleTurnPage
	jarvisTestRead(t, w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodGet,
		fmt.Sprintf("%s/turns?before=%d&limit=1", path, details.Ordinal), "", f.cookie), http.StatusOK), &page)
	if len(page.Items) != 1 || page.Items[0].ID != explanation.ID {
		t.Fatalf("unexpected historical page: %+v", page)
	}
	assertActive(t, page.Items[0], false)

	_, archivePath := f.thread(t)
	archiveAnchor := ask(t, archivePath, collectionTotal)
	var archiveThread store.JarvisAgentThread
	jarvisTestRead(t, w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodGet, archivePath, "", f.cookie), http.StatusOK), &archiveThread)
	w1aPGExpect(t, f.handler, w1aPGRequest(http.MethodPost, archivePath+"/archive",
		fmt.Sprintf(`{"expected_revision":%d}`, archiveThread.Revision), f.cookie), http.StatusOK)
	assertActive(t, get(t, archivePath, archiveAnchor.Ordinal), false)
	f.post(t, archivePath, jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", ParentOrdinal: archiveAnchor.Ordinal,
		RecommendationID: jarvisquery.RecommendationDeviceList}, http.StatusConflict)

	for _, tc := range []struct {
		name   string
		err    error
		status int
	}{
		{"revoked", store.ErrJarvisDatasetForbidden, http.StatusForbidden},
		{"unavailable", store.ErrRBACPolicyUnavailable, http.StatusServiceUnavailable},
	} {
		t.Run("recommendation_reporting_"+tc.name, func(t *testing.T) {
			_, path := f.thread(t)
			anchor := ask(t, path, collectionTotal)
			reader := f.server.jarvisBuddy
			fault := &collectionReportingFailure{jarvisBuddyReader: reader, err: tc.err}
			f.server.jarvisBuddy = fault
			defer func() { f.server.jarvisBuddy = reader }()
			request := jarvisConsoleRequest{RequestID: uuid.NewString(), Intent: "query", ParentOrdinal: anchor.Ordinal,
				RecommendationID: jarvisquery.RecommendationDeviceList}
			before := len(calls)
			for range 2 {
				f.post(t, path, request, tc.status)
			}
			if len(calls) != before || fault.executions != 1 {
				t.Fatal("recommendation replay called the model or retried reporting")
			}
		})
	}

	t.Run("grounded_and_guard_fallbacks_use_one_call", func(t *testing.T) {
		for _, tc := range []struct{ name, answer, visible string }{
			{"model_b", "上一轮的未上报或其他占比是100%。", "占比是100%"},
			{"number_mismatch", "上一轮的未上报或其他占比是88%。", "上一轮共统计 40 台。该数字对应上一轮查询范围。"},
			{"entity_not_allowed", "未上报设备包括 DEV-9999。", "上一轮共统计 40 台。该数字对应上一轮查询范围。"},
			{"intent_out_of_bounds", "故障根因是驱动异常，请重启设备。", "上一轮共统计 40 台。该数字对应上一轮查询范围。"},
			{"format_invalid", "上轮结果如下。\n请查看设备列表。", "上一轮共统计 40 台。该数字对应上一轮查询范围。"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, path := f.thread(t)
				anchor := ask(t, path, collectionTotal)
				grounded = tc.answer
				before := len(calls)
				result := ask(t, path, collectionShare)
				assertExplanation(t, result, anchor.Ordinal, tc.visible)
				if len(calls)-before != 1 || calls[before] != collectionShare || tc.name != "model_b" && bytes.Contains(result.Display, []byte(tc.answer)) {
					t.Fatalf("grounded explanation did not preserve the original ask or block unsafe text: %+v", result)
				}
			})
		}
	})

	t.Run("authorization_shrink_masks_source_and_replay", func(t *testing.T) {
		pg := f.server.store.(*store.PGStore)
		if err := pg.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: f.data.DeviceID,
			Key: f.data.OrganizationKey, Value: "西区"}); err != nil {
			t.Fatal(err)
		}
		for _, ordinal := range []int64{explanation.Ordinal, details.Ordinal} {
			turn := get(t, path, ordinal)
			if !turn.Masked || len(turn.Display) != 0 || turn.RecommendationActive != nil || turn.Query != nil {
				t.Fatalf("revoked source remained visible: %+v", turn)
			}
		}
		for _, request := range []jarvisConsoleRequest{request, stale} {
			w := f.post(t, path, request, http.StatusForbidden)
			if !strings.Contains(w.Body.String(), `"DATASET_FORBIDDEN"`) {
				t.Fatalf("masked action returned the wrong error: %s", w.Body)
			}
		}
		w1aPGAssert(t, f.db, "only the admitted recommendation reserved a turn", `SELECT count(*)=4 FROM jarvis.turns WHERE thread_id=$1`, thread)
	})
}

func TestJarvisConsoleCollectionListFiltersPostgres(t *testing.T) {
	f := collectionBrowserFixture(t)
	const name = "SYNTHETIC_COLLECTION_NAME"
	const why = "为什么只显示 20 条？"
	w1aPGExec(t, f.db, `UPDATE fleet.devices SET name=$1 WHERE id=$2 OR id LIKE 'slice-b-device-%'`, name, f.data.DeviceID)
	namedInput := fmt.Sprintf("列出设备名称：%q", name)
	idInput := fmt.Sprintf("列出设备 ID：%q", f.data.DeviceID)
	var calls []string
	f.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(_ context.Context, messages []jarvisquery.ToolMessage, tools []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			input := messages[len(messages)-1].Content
			calls = append(calls, input)
			switch input {
			case namedInput:
				return contextFixtureReply("query_devices_current", fmt.Sprintf(`{"action":"list","name_eq":%q}`, name)), nil
			case idInput:
				return contextFixtureReply("query_devices_current", fmt.Sprintf(`{"action":"list","device_id":%q}`, f.data.DeviceID)), nil
			case why:
				raw, err := json.Marshal([]any{messages, tools})
				if err != nil || bytes.Contains(raw, []byte(name)) || bytes.Contains(raw, []byte(f.data.DeviceID)) ||
					!slices.ContainsFunc(tools, func(tool jarvisquery.ToolDefinition) bool { return tool.Function.Name == "explain_devices_template" }) {
					t.Fatalf("collection identity exposed or missing eligible explanation tool, err=%v", err)
				}
				return contextFixtureReply("explain_devices_template", `{"template_id":"list_truncated","focus":"truncated_list"}`), nil
			default:
				return jarvisquery.ToolReply{}, fmt.Errorf("unexpected model call: %q", input)
			}
		})))
	post := func(path string, request jarvisConsoleRequest) store.JarvisConsoleTurn {
		t.Helper()
		request.RequestID, request.Intent = uuid.NewString(), "query"
		var turn store.JarvisConsoleTurn
		jarvisTestRead(t, f.post(t, path, request, http.StatusOK), &turn)
		return turn
	}
	_, path := f.thread(t)
	named := post(path, jarvisConsoleRequest{Text: namedInput})
	nameFilter := jarvisquery.Filter{Field: "name", Op: "eq", Value: name}
	if named.Query == nil || named.Query.Action != jarvisquery.List || !slices.Contains(named.Query.Filters, nameFilter) {
		t.Fatalf("name-filtered List failed: %s", named.Display)
	}
	w1aPGAssert(t, f.db, "name List stores a claim without the name", `SELECT
		jsonb_typeof(meta->'collection_claim_v2')='object' AND strpos((meta->'collection_claim_v2')::text,$2)=0
		FROM jarvis.turns WHERE id=$1`, named.ID, name)
	explanation := post(path, jarvisConsoleRequest{Text: why})
	var display jarvisConsoleDisplay
	if json.Unmarshal(explanation.Display, &display) != nil || display.Explanation == nil || display.Explanation.SourceOrdinal != named.Ordinal ||
		len(display.Explanation.Recommendations) != 1 || display.Explanation.Recommendations[0].ID != jarvisquery.RecommendationDeviceListMore ||
		!strings.Contains(display.Message, "39") || !strings.Contains(display.Message, "20") {
		t.Fatalf("unexpected named-list explanation: %s", explanation.Display)
	}
	more := post(path, jarvisConsoleRequest{ParentOrdinal: explanation.Ordinal, RecommendationID: jarvisquery.RecommendationDeviceListMore})
	if more.Query == nil || more.Query.Action != jarvisquery.List || more.Query.Limit != jarvisquery.MaxLimit || !slices.Contains(more.Query.Filters, nameFilter) {
		t.Fatalf("show-more lost its original scope: %+v", more.Query)
	}

	_, path = f.thread(t)
	idList := post(path, jarvisConsoleRequest{Text: idInput})
	if idList.Query == nil || idList.Query.Action != jarvisquery.List || !slices.Contains(idList.Query.Filters,
		jarvisquery.Filter{Field: "device_id", Op: "eq", Value: f.data.DeviceID}) {
		t.Fatalf("ID-filtered List failed: %s", idList.Display)
	}
	w1aPGAssert(t, f.db, "ID List does not store a V2 claim", `SELECT NOT(meta ? 'collection_claim_v2') FROM jarvis.turns WHERE id=$1`, idList.ID)
	blocked := post(path, jarvisConsoleRequest{Text: why})
	if blocked.Status != "failed" || !bytes.Contains(blocked.Display, []byte("请先查询设备汇总或明细")) || !slices.Equal(calls, []string{namedInput, why, idInput}) {
		t.Fatalf("ID-filtered List reached the model or did not return guidance: %s, calls=%d", blocked.Display, len(calls))
	}
}

func TestJarvisConsoleCollectionFollowupBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_JARVIS_COLLECTION_BROWSER") != "1" {
		t.Skip("requires isolated Chrome and PostgreSQL")
	}
	for _, tc := range []struct{ name, feedback string }{{"default_off", ""}, {"feedback_enabled", "1"}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("JARVIS_CONSOLE_FEEDBACK", tc.feedback)
			runJarvisConsoleCollectionFollowupBrowser(t, tc.feedback)
		})
	}
}

func runJarvisConsoleCollectionFollowupBrowser(t *testing.T, feedback string) {
	t.Helper()
	f := collectionBrowserFixture(t)
	var calls atomic.Int32
	f.server.EnableJarvisConsolePlanner(jarvisquery.NewConsolePlanner(jarvisquery.ToolCallerFunc(
		func(_ context.Context, messages []jarvisquery.ToolMessage, _ []jarvisquery.ToolDefinition) (jarvisquery.ToolReply, error) {
			calls.Add(1)
			return collectionToolReply(messages[len(messages)-1].Content, ""), nil
		})))
	thread, _ := f.thread(t)
	web := httptest.NewServer(f.handler)
	defer web.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../../web/e2e/jarvis-collection.spec.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Env = append(cmd.Env, "JARVIS_COLLECTION_ORIGIN="+web.URL, "JARVIS_COLLECTION_THREAD="+thread,
		"JARVIS_COLLECTION_USER="+f.data.Users["operator"], "JARVIS_COLLECTION_PASSWORD=Synthetic-Jarvis-Context-Only",
		"JARVIS_COLLECTION_FEEDBACK="+feedback)
	output, err := cmd.CombinedOutput()
	t.Logf("%s", bytes.ReplaceAll(output, []byte("Synthetic-Jarvis-Context-Only"), []byte("[redacted]")))
	if err != nil || calls.Load() != 3 {
		t.Fatalf("Chrome failed or expected exactly three model calls, got %d: %v", calls.Load(), err)
	}
}
