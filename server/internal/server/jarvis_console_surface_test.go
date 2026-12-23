package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestJarvisConsoleRemoteRefinementForbiddenDisplay(t *testing.T) {
	srv := &Server{store: &store.PGStore{}}
	req := jarvisConsoleRequest{Intent: "query", Text: "换成 Android"}
	previous := &store.JarvisConsoleTurn{
		Ordinal: 1, Kind: "remote_select", Status: "completed", DatasetID: jarvisquery.DatasetDevices,
		Query: &jarvisquery.Query{DatasetID: jarvisquery.DatasetDevices, DatasetVersion: jarvisquery.DatasetVersion,
			Action: jarvisquery.List, RemoteSelection: true, Limit: jarvisquery.RemoteLimit},
	}
	admission := store.JarvisConsoleAdmission{
		Turn: store.JarvisConsoleTurn{Ordinal: 2}, Scope: jarvisquery.Scope{Global: true},
	}
	out := srv.runJarvisConsole(t.Context(), httptest.NewRequest(http.MethodPost, "/", nil), "", req,
		jarvisConsoleAccess{}, admission, previous)
	var display jarvisConsoleDisplay
	if err := json.Unmarshal(out.Display, &display); err != nil ||
		display.Message != "当前账号无法发起远控选台。" || display.ErrorCode != "FORBIDDEN" ||
		out.Status != "failed" || out.Kind != "remote_select" || out.AuditStatus != "FORBIDDEN" ||
		out.Planner.FallbackReason != jarvisquery.PermissionDenied || out.Planner.ModelCalls != 0 ||
		out.Query != nil || len(out.Result) != 0 {
		t.Fatalf("unexpected remote refinement denial: %+v, display=%+v, err=%v", out, display, err)
	}
}

func TestJarvisConsoleSurface(t *testing.T) {
	const turnID = "12345678-0000-4000-8000-123456789abc"
	const sentinel = "synthetic-projection-credential-sentinel"
	const catalog = "deviceops:jarvis.console.v1"
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set("X-DeviceOps-Jarvis-Surface", "1.0")

	for _, tc := range []struct {
		name, kind, action, component                              string
		live, masked, optIn, remoteQuery, allowRemote, interactive bool
	}{
		{name: "remote candidate", remoteQuery: true, kind: "remote_select", action: "list", component: "DeviceCandidatePicker", live: true, optIn: true, allowRemote: true, interactive: true},
		{name: "remote candidate passed by newer turn", remoteQuery: true, kind: "remote_select", action: "list", component: "DeviceCandidatePicker", live: true, optIn: true},
		{name: "remote clarification", remoteQuery: true, kind: "clarify", action: "list", component: "OrganizationClarification", live: true, optIn: true, allowRemote: true, interactive: true},
		{name: "query clarification", kind: "clarify", action: "list", component: "OrganizationClarification", live: true, optIn: true, allowRemote: true},
		{name: "summary does not get remote action", kind: "query", action: "aggregate", component: "DeviceSummaryCard", live: true, optIn: true, allowRemote: true},
		{name: "result table", kind: "query", action: "lookup", component: "DeviceResultTable", live: true, optIn: true},
		{name: "history or replay omits projection", remoteQuery: true, kind: "remote_select", action: "list", optIn: true, allowRemote: true},
		{name: "masked omits projection and original values", remoteQuery: true, kind: "remote_select", action: "list", live: true, masked: true, optIn: true, allowRemote: true},
		{name: "without opt in uses DTO", remoteQuery: true, kind: "remote_select", action: "list", live: true, allowRemote: true, interactive: true},
		{name: "inconsistent remote DTO", kind: "remote_select", action: "list", optIn: true, live: true, allowRemote: true},
		{name: "unsupported", kind: "ops_run", action: "list", live: true, optIn: true, allowRemote: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			turn := store.JarvisConsoleTurn{
				ID: turnID, Ordinal: 7, Kind: tc.kind, Status: "completed", Masked: tc.masked,
				UserInput: sentinel, DatasetID: jarvisquery.DatasetDevices,
				Query:   &jarvisquery.Query{DatasetID: jarvisquery.DatasetDevices, DatasetVersion: 1, Action: tc.action, RemoteSelection: tc.remoteQuery},
				Result:  json.RawMessage(`{"rows":[{"device_id":"synthetic-device","credential":"` + sentinel + `"}]}`),
				Display: json.RawMessage(`{"options":[{"project_name":"` + sentinel + `"}]}`),
			}
			req := r.Clone(t.Context())
			if !tc.optIn {
				req.Header.Del("X-DeviceOps-Jarvis-Surface")
			}
			got := jarvisConsoleTurnResponse(req, turn, tc.live, tc.allowRemote)
			if got.RemoteInteractive != tc.interactive {
				t.Fatalf("remote_interactive = %v, want %v", got.RemoteInteractive, tc.interactive)
			}
			if tc.masked {
				raw, err := json.Marshal(got)
				if err != nil || bytes.Contains(raw, []byte(sentinel)) || bytes.Contains(raw, []byte("normalized_query")) {
					t.Fatalf("masked response retained old conditions: %s, %v", raw, err)
				}
			}
			if tc.component == "" {
				if got.Surface != nil {
					t.Fatalf("unexpected surface: %#v", got.Surface)
				}
				return
			}
			raw, err := json.Marshal(got.Surface)
			want := `{"version":"1.0","createSurface":{"surfaceId":"jarvis-turn-` + turnID +
				`","catalogId":"` + catalog + `","sendDataModel":false,"components":[{"id":"root","component":"` +
				tc.component + `","turn":{"@path":"/turn"}}],"dataModel":{"turn":{"ordinal":7}}}}`
			if err != nil || string(raw) != want {
				t.Fatalf("unexpected projection: %s, %v", raw, err)
			}
			if !bytes.Equal(got.Result, turn.Result) {
				t.Fatal("surface mutated the canonical result DTO")
			}
		})
	}
}

func TestJarvisConsoleReportingSurfaceDTO(t *testing.T) {
	const id = "12345678-0000-4000-8000-123456789abc"
	query := jarvisquery.Query{
		DatasetID: jarvisquery.DatasetFaultEvents, DatasetVersion: 1, Action: jarvisquery.Aggregate,
		Metrics: []string{jarvisquery.EventCount}, Filters: []jarvisquery.Filter{}, Limit: 20,
	}
	result := json.RawMessage(`{
		"query_id":"12345678-0000-4000-8000-123456789abc","dataset_id":"telemetry.fault_events",
		"dataset_version":1,"metric_version":1,"result_status":"READY","observed_at":"2026-12-05T20:00:00Z",
		"filters":[],"totals":{"event_count":0},
		"columns":[{"field":"event_count","label":"故障事件数","unit":"条"}],"rows":[],"has_more":false
	}`)
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set(jarvisConsoleA2UIHeader, jarvisConsoleA2UIVersion)
	turn := store.JarvisConsoleTurn{ID: id, Ordinal: 1, DatasetID: query.DatasetID, Kind: "query",
		Status: "completed", Query: &query, Result: result}
	got := jarvisConsoleTurnResponse(r, turn, true, true)
	if got.Surface == nil || got.Surface.CreateSurface.Components[0].Component != "FaultEventsCard" || got.RemoteInteractive {
		t.Fatalf("wrong reporting surface: %+v", got)
	}
	turn.Result = json.RawMessage(strings.Replace(string(result), `"event_count":0`, `"event_count":0,"unsafe":"sentinel"`, 1))
	got = jarvisConsoleTurnResponse(r, turn, true, false)
	if got.Result != nil || got.Surface != nil || got.Query != nil || got.Status != "failed" {
		t.Fatalf("invalid result reached projection: %+v", got)
	}
	turn.Masked = true
	got = jarvisConsoleTurnResponse(r, turn, true, false)
	if !got.Masked || got.Status != "completed" || got.Result != nil || got.Display != nil || got.Surface != nil {
		t.Fatalf("masked turn was processed as a result: %+v", got)
	}
}

func TestJarvisConsoleExplanationDTO(t *testing.T) {
	const valid = `{"message":"上一轮共统计 39 台。","explanation":{"schema_version":1,"source_ordinal":2,"recommendations":[{"id":"unknown_platform_list","label":"查看未上报或其他设备"},{"id":"device_list","label":"查看设备明细"}]}}`
	const fallback = `{"message":"上一轮共统计 39 台。"}`
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set(jarvisConsoleA2UIHeader, jarvisConsoleA2UIVersion)
	turn := store.JarvisConsoleTurn{
		ID: "12345678-0000-4000-8000-123456789abc", Ordinal: 3, Kind: "query", Status: "completed",
		DatasetID: jarvisquery.DatasetDevices, Display: json.RawMessage(valid),
	}
	for _, tc := range []struct {
		name, display, want string
	}{
		{"current explanation", valid, valid},
		{"future schema becomes text", `{"message":"上一轮共统计 39 台。","explanation":{"schema_version":2,"future":{"internal":"sentinel"}}}`, fallback},
		{"source must precede explanation", strings.Replace(valid, `"source_ordinal":2`, `"source_ordinal":3`, 1), ""},
		{"source required for current version", strings.Replace(valid, `"source_ordinal":2,`, "", 1), ""},
		{"whitespace-only message", strings.Replace(valid, "上一轮共统计 39 台。", " ", 1), ""},
		{"message must fit character budget", strings.Replace(valid, "上一轮共统计 39 台。", strings.Repeat("字", 201), 1), ""},
		{"message must fit byte budget", strings.Replace(valid, "上一轮共统计 39 台。", strings.Repeat("🟣", 161), 1), ""},
		{"message stays on one line", strings.Replace(valid, "上一轮共统计 39 台。", `上一轮\n共统计 39 台。`, 1), ""},
		{"duplicate recommendation", strings.Replace(valid, `"id":"device_list"`, `"id":"unknown_platform_list"`, 1), ""},
		{"unknown recommendation", strings.Replace(valid, `"id":"device_list"`, `"id":"unsupported_action"`, 1), ""},
		{"unknown explanation field", strings.Replace(valid, `"source_ordinal":2,`, `"source_ordinal":2,"internal":"sentinel",`, 1), ""},
		{"unknown display field", strings.Replace(valid, `,"explanation"`, `,"internal":"sentinel","explanation"`, 1), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := turn
			candidate.Display = json.RawMessage(tc.display)
			live := jarvisConsoleTurnResponse(r, candidate, true, true)
			history := validateJarvisConsoleTurnDTO(candidate)
			if string(live.Display) != tc.want || string(history.Display) != tc.want || live.Surface != nil || live.RemoteInteractive {
				t.Fatalf("live and history DTOs diverged or retained unsafe data: live=%+v history=%+v", live, history)
			}
		})
	}
	turn.Status = "pending"
	if got := validateJarvisConsoleTurnDTO(turn); got.Display != nil {
		t.Fatalf("pending turn retained explanation: %s", got.Display)
	}
	turn.Status, turn.Masked, turn.UserInput = "completed", true, "sentinel"
	if got := jarvisConsoleTurnResponse(r, turn, true, true); !got.Masked || got.Display != nil || got.UserInput != "" || got.Surface != nil {
		t.Fatalf("masked turn retained explanation: %+v", got)
	}
}

func TestJarvisConsoleStructuredRecommendationsDTO(t *testing.T) {
	const conditions = `"conditions":[{"field":"platform","op":"eq","value":"unknown","origin":"explicit"}]`
	const recommendations = `"recommendations":[{"id":"device_list","label":"查看设备明细"}]`
	turn := store.JarvisConsoleTurn{
		Kind: "query", Status: "completed", DatasetID: jarvisquery.DatasetDevices,
		Query:  &jarvisquery.Query{DatasetID: jarvisquery.DatasetDevices, DatasetVersion: jarvisquery.DatasetVersion, Action: jarvisquery.Aggregate},
		Result: json.RawMessage(`{"rows":[{"platform":"unknown","device_count":1}]}`),
	}
	for _, tc := range []struct {
		name, display, want string
		remote              bool
	}{
		{"existing display", `{ ` + conditions + ` }`, `{ ` + conditions + ` }`, false},
		{"known action retains conditions", `{` + conditions + `,` + recommendations + `}`, `{` + conditions + `,` + recommendations + `}`, false},
		{"unknown action drops only recommendations", `{` + conditions + `,` + strings.Replace(recommendations, `"device_list"`, `"unsupported_action"`, 1) + `}`, `{` + conditions + `}`, false},
		{"remote query cannot recommend a device query", `{` + conditions + `,` + recommendations + `}`, `{` + conditions + `}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := turn
			query := *candidate.Query
			query.RemoteSelection = tc.remote
			candidate.Query, candidate.Display = &query, json.RawMessage(tc.display)
			got := validateJarvisConsoleTurnDTO(candidate)
			if string(got.Display) != tc.want || got.Query != candidate.Query || !bytes.Equal(got.Result, turn.Result) {
				t.Fatalf("unexpected structured DTO: display=%s query=%+v result=%s", got.Display, got.Query, got.Result)
			}
		})
	}
}

func TestJarvisConsoleResultSizeOnlyTruncatesLists(t *testing.T) {
	results := jarvisquery.Result{Rows: []map[string]any{
		{"name": strings.Repeat("a", 65<<10)}, {"name": strings.Repeat("b", 65<<10)},
	}}
	for _, action := range []string{jarvisquery.Aggregate, jarvisquery.Lookup} {
		if got := jarvisConsoleResultJSON(results, action); got != nil {
			t.Fatalf("oversized %s was partially serialized", action)
		}
	}
	var page jarvisquery.Result
	if err := json.Unmarshal(jarvisConsoleResultJSON(results, jarvisquery.List), &page); err != nil || len(page.Rows) != 1 || !page.HasMore {
		t.Fatalf("oversized list did not preserve pagination: %v, rows=%d, more=%v", err, len(page.Rows), page.HasMore)
	}
}
