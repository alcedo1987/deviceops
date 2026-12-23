package jarvisquery

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

type reportingTestRetriever func(context.Context, string, []CatalogEntry) ([]Match, error)

func (r reportingTestRetriever) Search(ctx context.Context, q string, entries []CatalogEntry) ([]Match, error) {
	return r(ctx, q, entries)
}

func TestConsoleReportingCatalogPermissionTiers(t *testing.T) {
	scope := Scope{Global: true}
	for _, tc := range []struct {
		name             string
		release, monitor bool
		want             []string
	}{
		{"device_only", false, false, []string{queryDevicesTool, rejectQueryTool}},
		{"release_only", true, false, []string{searchDatasetTool, queryDevicesTool, rejectQueryTool, queryDeliveryTool}},
		{"monitor_only", false, true, []string{searchDatasetTool, queryDevicesTool, rejectQueryTool, queryHealthTool, queryFaultsTool}},
		{"all", true, true, []string{searchDatasetTool, queryDevicesTool, rejectQueryTool, queryDeliveryTool, queryHealthTool, queryFaultsTool}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			p := NewConsolePlanner(ToolCallerFunc(func(ctx context.Context, _ []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
				calls++
				var names []string
				for _, tool := range tools {
					names = append(names, tool.Function.Name)
				}
				if !slices.Equal(names, tc.want) {
					t.Fatalf("tools = %v, want %v", names, tc.want)
				}
				budget := maxPlannerTime
				if tc.release || tc.monitor {
					budget = maxMultiDatasetPlannerTime
				}
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > budget || time.Until(deadline) < budget-time.Second {
					t.Fatalf("unexpected planner budget = %v", time.Until(deadline))
				}
				return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","status":"online"}`), nil
			}))
			result, err := p.Plan(t.Context(), PlanInput{Input: "有多少台在线设备？", Scope: scope, AllowRelease: tc.release, AllowMonitor: tc.monitor})
			if err != nil || calls != 1 || result.DatasetID != DatasetDevices || result.ModelCalls != 1 || result.QueryCalls != 1 ||
				result.SearchCalls != 0 || result.RepairAttempts != 0 || !result.PlannerAudit.Valid() {
				t.Fatalf("unexpected current-device result = %+v, calls %d, err %v", result, calls, err)
			}
		})
	}
}

func TestConsoleReportingSearchRechecksCatalogAndBudget(t *testing.T) {
	always := Scope{Global: true}
	t.Run("authorized canonical results only", func(t *testing.T) {
		retriever := reportingTestRetriever(func(_ context.Context, _ string, catalog []CatalogEntry) ([]Match, error) {
			entry := catalog[1]
			entry.Fields[0] = "forged_catalog_field"
			return []Match{
				{Entry: CatalogEntry{ID: DatasetDeviceHealth, Version: DatasetVersion}},
				{Entry: CatalogEntry{ID: DatasetDeliveryOutcomes, Version: 2}},
				{Entry: entry}, {Entry: entry},
			}, nil
		})
		calls := 0
		p := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
			calls++
			if calls == 1 {
				return syntheticToolReply(searchDatasetTool, `{"query":"发布任务"}`), nil
			}
			hit := messages[len(messages)-1].Content
			if strings.Contains(hit, "forged_catalog_field") || strings.Contains(hit, DatasetDeviceHealth) ||
				strings.Count(hit, DatasetDeliveryOutcomes) != 1 || !strings.Contains(hit, "task_id") || strings.Contains(hit, `"dataset_version":2`) ||
				slices.ContainsFunc(tools, func(tool ToolDefinition) bool { return tool.Function.Name == searchDatasetTool }) {
				t.Fatalf("unexpected search feedback or tools: %s %+v", hit, tools)
			}
			return syntheticToolReply(queryDeliveryTool, `{"action":"list","outcome":"failed"}`), nil
		}), retriever)
		out, err := p.Plan(t.Context(), PlanInput{Input: "列出升级失败设备", Scope: always, AllowRelease: true})
		if err != nil || calls != 2 || out.DatasetID != DatasetDeliveryOutcomes || out.SearchCalls != 1 ||
			out.QueryCalls != 1 || out.ModelCalls != 2 || !out.PlannerAudit.Valid() {
			t.Fatalf("search result = %+v, calls %d, err %v", out, calls, err)
		}
	})
	t.Run("success without remaining budget", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		calls := 0
		p := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, _ []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
			calls++
			return syntheticToolReply(searchDatasetTool, `{"query":"在线"}`), nil
		}))
		out, err := p.Plan(ctx, PlanInput{Input: "有多少台在线设备？", Scope: always, AllowMonitor: true})
		if err != nil || calls != 1 || out.SearchCalls != 1 || out.QueryCalls != 0 || out.ModelCalls != 1 ||
			out.RepairAttempts != 0 || out.FallbackReason != ModelTimeout || !out.PlannerAudit.Valid() {
			t.Fatalf("budget result = %+v, calls %d, err %v", out, calls, err)
		}
	})
	t.Run("cancellation after search", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		retriever := reportingTestRetriever(func(_ context.Context, _ string, _ []CatalogEntry) ([]Match, error) {
			cancel()
			return nil, nil
		})
		p := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, _ []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
			return syntheticToolReply(searchDatasetTool, `{"query":"在线"}`), nil
		}), retriever)
		out, err := p.Plan(ctx, PlanInput{Input: "有多少台在线设备？", Scope: always, AllowMonitor: true})
		if !errors.Is(err, context.Canceled) || out.SearchCalls != 1 || out.QueryCalls != 0 || out.ModelCalls != 1 ||
			out.RepairAttempts != 0 || out.Query.Action != "" || !out.PlannerAudit.Valid() {
			t.Fatalf("cancel result = %+v, err %v", out, err)
		}
	})
}

func TestConsoleReportingExplicitPermissionAndTaskBinding(t *testing.T) {
	scope := Scope{Global: true}
	const task = "00000110-0000-4000-8000-000000000001"
	const guessed = "00000110-0000-4000-8000-000000000099"
	input := "按平台统计本次升级的成功台数"
	for _, monitor := range []bool{false, true} {
		p := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, _ []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
			t.Fatal("explicit permission or missing anchor should be settled before the model")
			return ToolReply{}, nil
		}))
		in := PlanInput{Input: input, Scope: scope, AllowMonitor: monitor, AllowClarification: true}
		out, err := p.Plan(t.Context(), in)
		if !errors.Is(err, ErrForbidden) || out.DatasetID != DatasetDeliveryOutcomes || out.Source != PlannerRejected ||
			out.FallbackReason != PermissionDenied || out.ModelCalls != 0 || out.Query.Action != "" {
			t.Fatalf("unauthorized release result = %+v, err %v", out, err)
		}
		in.AllowRelease = true
		out, err = p.Plan(t.Context(), in)
		if err != nil || out.Clarification == nil || !out.Clarification.NeedsTaskID() ||
			out.DatasetID != DatasetDeliveryOutcomes || out.ModelCalls != 0 || out.Query.Action != "" {
			t.Fatalf("unanchored release result = %+v, err %v", out, err)
		}
		if message, choices := out.Clarification.Display(false); message == "" || len(choices) != 0 {
			t.Fatalf("unexpected task clarification message %q, choices %v", message, choices)
		}
		if _, err := out.Clarification.Resolve("task:"+guessed, false); !errors.Is(err, ErrInvalidPlan) {
			t.Fatalf("unverified task choice passed: %v", err)
		}
	}
	calls := 0
	p := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, _ []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
		calls++
		id := guessed
		if calls == 2 {
			id = task
		}
		return syntheticToolReply(queryDeliveryTool, `{"action":"aggregate","task_id":"`+id+`","outcome_status":"installed","group_by":["platform"],"metrics":["device_count"]}`), nil
	}))
	out, err := p.Plan(t.Context(), PlanInput{Input: input + "，任务 ID：" + task, Scope: scope, AllowRelease: true, AllowMonitor: true})
	if err != nil || out.DatasetID != DatasetDeliveryOutcomes || out.FirstRejectCode != "constraint_mismatch" || out.ModelCalls != 2 ||
		out.RepairAttempts != 1 || !slices.Contains(out.Query.Filters, Filter{"task_id", "eq", task}) ||
		!slices.Equal(out.Query.GroupBy, []string{"platform"}) || !slices.Equal(out.Query.Metrics, []string{DeviceCount}) {
		t.Fatalf("explicit task result = %+v, calls %d, err %v", out, calls, err)
	}
}

func TestReportingPlanFieldActionAndTimeContract(t *testing.T) {
	fault := Query{DatasetID: DatasetFaultEvents, DatasetVersion: DatasetVersion, Action: Aggregate,
		Filters: []Filter{{"occurred_at", "gte", "2026-11-01T00:00:00Z"}, {"occurred_at", "lt", "2026-11-30T00:00:00Z"}, {"resolved", "eq", "false"}},
		GroupBy: []string{"severity", "fault_type"}, Metrics: []string{EventCount}}
	scope := Scope{Global: true}
	if _, err := NewPlan(fault, scope); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Query){
		"unsupported action": func(q *Query) { q.Action = Lookup },
		"private grouping":   func(q *Query) { q.GroupBy = []string{"message_preview"} },
		"foreign metric":     func(q *Query) { q.Metrics = []string{DeviceCount} },
		"unbounded period":   func(q *Query) { q.Filters = q.Filters[:1] },
		"overlong period":    func(q *Query) { q.Filters[1].Value = "2026-12-02T00:00:00Z" },
		"duplicate bound":    func(q *Query) { q.Filters[1].Op = "gte" },
		"foreign filter":     func(q *Query) { q.Filters[2].Field = "message_preview" },
		"invalid boolean":    func(q *Query) { q.Filters[2].Value = "no" },
		"remote selection":   func(q *Query) { q.RemoteSelection = true },
	} {
		t.Run(name, func(t *testing.T) {
			q := cloneQuery(fault)
			mutate(&q)
			if _, err := NewPlan(q, scope); !errors.Is(err, ErrInvalidPlan) {
				t.Fatalf("invalid query = %+v, err %v", q, err)
			}
		})
	}
	for _, tc := range []struct {
		id, action string
		filters    []Filter
	}{
		{DatasetDeliveryOutcomes, Aggregate, []Filter{{"outcome", "eq", "success"}, {"outcome_status", "eq", "downloaded"}}},
		{DatasetDeliveryOutcomes, List, []Filter{{"file_name", "eq", "not-a-public-filter"}}},
		{DatasetDeviceHealth, Lookup, []Filter{{"name", "contains", "x"}}},
		{DatasetDeviceHealth, Lookup, []Filter{{"device_id", "eq", "A"}, {"name", "eq", "B"}}},
		{DatasetDeviceHealth, List, []Filter{{"device_id", "eq", "A"}}},
	} {
		if _, err := NewPlan(Query{DatasetID: tc.id, DatasetVersion: DatasetVersion, Action: tc.action, Filters: tc.filters}, scope); !errors.Is(err, ErrInvalidPlan) {
			t.Fatalf("accepted illegal reporting plan %+v: %v", tc, err)
		}
	}
}

func TestDeliveryToolPublicOutcomesAndLegacyAlias(t *testing.T) {
	tool, ok := reportingToolDefinition(CatalogEntry{ID: DatasetDeliveryOutcomes, Version: DatasetVersion})
	if !ok {
		t.Fatal("missing delivery tool")
	}
	wire, err := json.Marshal(tool)
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Function struct {
			Parameters struct {
				Properties map[string]struct{ Enum []string }
			}
		}
	}
	if err := json.Unmarshal(wire, &schema); err != nil {
		t.Fatal(err)
	}
	if got := schema.Function.Parameters.Properties["outcome"].Enum; !slices.Equal(got, []string{"success", "failed"}) {
		t.Fatalf("public outcome enum = %v", got)
	}
	if got := schema.Function.Parameters.Properties["outcome_status"].Enum; !slices.Contains(got, "needs_attended") {
		t.Fatalf("public outcome_status enum = %v", got)
	}

	for _, tc := range []struct {
		name, firstReply, rejectCode string
	}{
		{"legacy alias", `{"action":"list","outcome":"needs_attended"}`, ""},
		{"noncanonical third value", `{"action":"list","outcome":"unknown"}`, "invalid_enum"},
		{"conflicting fields", `{"action":"list","outcome":"needs_attended","outcome_status":"needs_attended"}`, "conflicting_fields"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, _ []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				calls++
				if calls == 1 {
					return syntheticToolReply(queryDeliveryTool, tc.firstReply), nil
				}
				return syntheticToolReply(queryDeliveryTool, `{"action":"list","outcome_status":"needs_attended"}`), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: "列出发布结果中需要人工处理的记录", Scope: Scope{Global: true}, AllowRelease: true,
			})
			wantCalls := 1
			if tc.rejectCode != "" {
				wantCalls++
			}
			wantFilter := Filter{"outcome_status", "eq", "needs_attended"}
			if err != nil || calls != wantCalls || out.ModelCalls != wantCalls || out.RepairAttempts != wantCalls-1 ||
				out.FirstRejectCode != tc.rejectCode || !slices.Equal(out.Query.Filters, []Filter{wantFilter}) ||
				!slices.Equal(out.Conditions, []Condition{{Filter: wantFilter, Origin: OriginExplicit}}) {
				t.Fatalf("delivery alias: calls=%d, plan=%+v, err=%v", calls, out, err)
			}
		})
	}
}

func TestReportingToolsNormalizeUTCIntervals(t *testing.T) {
	const from = "2026-12-03T08:00:00.123000+08:00"
	const before = "2026-12-05T00:00:00+00:00"
	for _, tc := range []struct {
		prefix, tool, input, extra string
	}{
		{"updated", queryDeliveryTool, "按更新时间列出发布结果", ""},
		{"failed", queryDeliveryTool, "列出从 " + from + " 到 " + before + " 的升级失败设备", `,"outcome":"failed"`},
		{"occurred", queryFaultsTool, "列出从 " + from + " 到 " + before + " 的故障事件", ""},
	} {
		t.Run(tc.prefix, func(t *testing.T) {
			reply := `{"action":"list","` + tc.prefix + `_from":"` + from + `","` + tc.prefix + `_before":"` + before + `"` + tc.extra + `}`
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, _ []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				return syntheticToolReply(tc.tool, reply), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: tc.input, Scope: Scope{Global: true}, AllowRelease: true, AllowMonitor: true,
			})
			first := Filter{tc.prefix + "_at", "gte", "2026-12-03T00:00:00.123Z"}
			last := Filter{tc.prefix + "_at", "lt", "2026-12-05T00:00:00Z"}
			if err != nil || out.ModelCalls != 1 || !slices.Contains(out.Query.Filters, first) || !slices.Contains(out.Query.Filters, last) ||
				!slices.Contains(out.Conditions, Condition{Filter: first, Origin: OriginExplicit}) ||
				!slices.Contains(out.Conditions, Condition{Filter: last, Origin: OriginExplicit}) {
				t.Fatalf("UTC bounds: %+v, err=%v", out, err)
			}
		})
	}
}

func TestDeliveryToolRepairsLostOrNarrowedFailureScope(t *testing.T) {
	const failedBounds = `,"failed_from":"2026-12-03T00:00:00Z","failed_before":"2026-12-05T00:00:00Z"`
	const revised = `{"action":"list","outcome":"failed"` + failedBounds + `}`
	generic := Filter{"outcome", "eq", "failed"}
	install := Filter{"outcome_status", "eq", "install_failed"}
	for _, tc := range []struct {
		name, input, firstReply, correctedReply, repairField, wantField string
		wantOutcome                                                     Filter
	}{
		{"absolute period omitted", "列出从 2026-12-03T00:00:00Z 到 2026-12-05T00:00:00Z 的升级失败设备",
			`{"action":"list","outcome":"failed"}`, revised, "failed_from", "failed_at", generic},
		{"relative period wrong clock", "列出最近两天的升级失败设备",
			`{"action":"list","outcome":"failed","updated_from":"2026-12-03T00:00:00Z","updated_before":"2026-12-05T00:00:00Z"}`,
			revised, "failed_from", "failed_at", generic},
		{"generic narrowed to install stage", "列出从 2026-12-03T00:00:00Z 到 2026-12-05T00:00:00Z 的升级失败设备",
			`{"action":"list","outcome_status":"install_failed"` + failedBounds + `}`, revised, "outcome", "failed_at", generic},
		{"generic narrowed to download stage", "列出最近两天的发布失败设备",
			`{"action":"list","outcome_status":"download_failed"` + failedBounds + `}`, revised, "outcome", "failed_at", generic},
		{"specific stage preserved", "列出发布任务的安装失败设备",
			`{"action":"list","outcome_status":"install_failed"}`, "", "", "outcome_status", install},
		{"specific stage wrong clock", "列出发布任务最近两天的安装失败设备",
			`{"action":"list","outcome_status":"install_failed","updated_from":"2026-12-03T00:00:00Z","updated_before":"2026-12-05T00:00:00Z"}`,
			`{"action":"list","outcome_status":"install_failed"` + failedBounds + `}`, "failed_from", "failed_at", install},
		{"explicit update clock", "列出最近两天更新的发布失败设备",
			`{"action":"list","outcome":"failed","updated_from":"2026-12-03T00:00:00Z","updated_before":"2026-12-05T00:00:00Z"}`,
			"", "", "updated_at", generic},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				calls++
				if calls == 1 {
					return syntheticToolReply(queryDeliveryTool, tc.firstReply), nil
				}
				var feedback struct {
					Code  string `json:"error_code"`
					Field string `json:"field"`
				}
				last := messages[len(messages)-1]
				if calls != 2 || json.Unmarshal([]byte(last.Content), &feedback) != nil ||
					feedback.Code != "constraint_mismatch" || feedback.Field != tc.repairField {
					t.Fatalf("unexpected repair feedback: %v", last)
				}
				return syntheticToolReply(queryDeliveryTool, tc.correctedReply), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{Input: tc.input, Scope: Scope{Global: true}, AllowRelease: true})
			wantCalls := 1
			if tc.repairField != "" {
				wantCalls++
			}
			if err != nil || calls != wantCalls || out.RepairAttempts != wantCalls-1 || !slices.ContainsFunc(out.Query.Filters,
				func(filter Filter) bool { return filter.Field == tc.wantField }) {
				t.Fatalf("failure constraints: calls=%d, plan=%+v, err=%v", calls, out, err)
			}
			if !slices.Contains(out.Query.Filters, tc.wantOutcome) {
				t.Fatalf("expected failure outcome %v in %v", tc.wantOutcome, out.Query.Filters)
			}
		})
	}
}

func TestFaultToolValidatesExplicitSeverity(t *testing.T) {
	const severe = `{"action":"list","severity":"critical","limit":2}`
	const aggregate = `{"action":"aggregate","group_by":["severity","fault_type"]}`
	for _, tc := range []struct {
		name, input, firstReply, repairReply, wantSeverity string
	}{
		{"missing severity", "查找最近两条严重故障事件", `{"action":"list","limit":2}`, severe, "critical"},
		{"null severity", "查找最近两条严重故障事件", `{"action":"list","severity":null,"limit":2}`, severe, "critical"},
		{"conflicting severity", "查找最近两条严重故障事件", `{"action":"list","severity":"high","limit":2}`, severe, "critical"},
		{"repeated conflict", "查找最近两条严重故障事件", `{"action":"list","severity":"high","limit":2}`,
			`{"action":"list","severity":"low","limit":2}`, "critical"},
		{"low alias", "查看低危告警", `{"action":"list"}`, `{"action":"list","severity":"low"}`, "low"},
		{"medium alias", "查看中级告警", `{"action":"list"}`, `{"action":"list","severity":"medium"}`, "medium"},
		{"high alias", "查看高级告警", `{"action":"list"}`, `{"action":"list","severity":"high"}`, "high"},
		{"group by severity", "按严重度和故障类型统计告警事件", aggregate, "", ""},
		{"group by severity in English", "Group alert events by severity", aggregate, "", ""},
		{"severity as dimension", "按严重程度查看告警事件", `{"action":"list"}`, "", ""},
		{"negated severe", "查看不严重的告警", `{"action":"list"}`, "", ""},
		{"no severity", "列出最近的故障事件", `{"action":"list"}`, "", ""},
		{"level-like characters", "查看库存中低频高温告警", `{"action":"list"}`, "", ""},
		{"multiple severities", "查看低危和严重告警", `{"action":"list"}`, "", ""},
		{"abbreviated first severity in a list", "查看低和高级告警", `{"action":"list"}`, "", ""},
		{"abbreviated last severity in a list", "查看低级和高故障事件", `{"action":"list"}`, "", ""},
		{"abbreviated middle severity in a list", "查看高危、中、严重告警", `{"action":"list"}`, "", ""},
		{"extracted name", "查看设备名称「严重故障终端」的告警", `{"action":"list","name_eq":"严重故障终端"}`, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				calls++
				if calls == 1 {
					return syntheticToolReply(queryFaultsTool, tc.firstReply), nil
				}
				requireFaultRepairFeedback(t, messages, "severity")
				return syntheticToolReply(queryFaultsTool, tc.repairReply), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: tc.input, Scope: Scope{Global: true}, AllowMonitor: true, UseThreadContext: true,
			})
			wantCalls := 1
			if tc.repairReply != "" {
				wantCalls++
			}
			if calls != wantCalls || out.ModelCalls != wantCalls || out.RepairAttempts != wantCalls-1 ||
				wantCalls == 2 && out.FirstRejectCode != "constraint_mismatch" {
				t.Fatalf("unexpected repair budget: calls=%d, plan=%+v, err=%v", calls, out, err)
			}
			if tc.name == "repeated conflict" {
				if !errors.Is(err, ErrUnplannable) || out.Query.Action != "" || out.RejectCode != "constraint_mismatch" {
					t.Fatalf("conflicting severity survived repair: %+v, %v", out, err)
				}
				return
			}
			if err != nil || out.Query.DatasetID != DatasetFaultEvents ||
				slices.ContainsFunc(out.Query.Filters, func(f Filter) bool { return f.Field == "severity" }) != (tc.wantSeverity != "") ||
				tc.wantSeverity != "" && !slices.Contains(out.Query.Filters, Filter{"severity", "eq", tc.wantSeverity}) {
				t.Fatalf("severity intent changed: %+v, %v", out, err)
			}
		})
	}
}

func TestFaultToolSeparatesBoundDevicePositionFromLimit(t *testing.T) {
	const selector = `{"action":"list","device_id":"synthetic-first"`
	const noLimit = selector + "}"
	const wrongLimit = selector + `,"limit":1}`
	const bounds = `,"occurred_from":"2026-12-06T00:00:00Z","occurred_before":"2026-12-06T02:00:00Z"`
	const noLimitWithBounds = selector + bounds + "}"
	const wrongLimitWithBounds = selector + bounds + `,"limit":1}`
	for _, tc := range []struct {
		name, input, firstReply, repairReply string
		wantLimit                            int
	}{
		{"position only", "看看第一台最近的告警", wrongLimit, noLimit, DefaultLimit},
		{"position and relative time", "查看第一台最近两个小时的告警", wrongLimitWithBounds, noLimitWithBounds, DefaultLimit},
		{"position and past time", "查看第一台过去 2 天前的告警", wrongLimitWithBounds, noLimitWithBounds, DefaultLimit},
		{"position and weekday", "查看第一台上周五的告警", wrongLimitWithBounds, noLimitWithBounds, DefaultLimit},
		{"position and explicit instants", "查看第一台从 2026-12-06T00:00:00Z 到 2026-12-06T02:00:00Z 的告警",
			wrongLimitWithBounds, noLimitWithBounds, DefaultLimit},
		{"position and Chinese event count", "查看第一台最近两条告警", `{"action":"list","device_id":"synthetic-first","limit":2}`, "", 2},
		{"position and Arabic event count", "查看第一台前 5 条告警", `{"action":"list","device_id":"synthetic-first","limit":5}`, "", 5},
		{"position and English event count", "List the latest two alerts for the first device", `{"action":"list","device_id":"synthetic-first","limit":2}`, "", 2},
		{"position, time and event count", "查看第一台过去 2 小时内最近两条告警", selector + bounds + `,"limit":2}`, "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				calls++
				if calls == 1 {
					return syntheticToolReply(queryFaultsTool, tc.firstReply), nil
				}
				requireFaultRepairFeedback(t, messages, "limit")
				return syntheticToolReply(queryFaultsTool, tc.repairReply), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: tc.input, UseThreadContext: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{
						Scope: Scope{Global: true}, AllowMonitor: true,
						Window: ContextWindow{{Ordinal: 2, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List,
							DeviceIDs: []string{"synthetic-first", "synthetic-second"}}},
					}, nil
				},
			})
			wantCalls := 1
			if tc.repairReply != "" {
				wantCalls++
			}
			if err != nil || calls != wantCalls || out.ModelCalls != wantCalls || out.RepairAttempts != wantCalls-1 ||
				wantCalls == 2 && out.FirstRejectCode != "constraint_mismatch" ||
				out.Query.Limit != tc.wantLimit || !slices.Equal(out.ContextOrdinals, []int64{2}) ||
				!slices.Contains(out.Query.Filters, Filter{"device_id", "eq", "synthetic-first"}) {
				t.Fatalf("position/limit mismatch: calls=%d, plan=%+v, err=%v", calls, out, err)
			}
		})
	}
}

func requireFaultRepairFeedback(t *testing.T, messages []ToolMessage, wantField string) {
	t.Helper()
	var feedback struct {
		Code  string `json:"error_code"`
		Field string `json:"field"`
	}
	last := messages[len(messages)-1]
	if json.Unmarshal([]byte(last.Content), &feedback) != nil ||
		feedback.Code != "constraint_mismatch" || feedback.Field != wantField {
		t.Fatalf("unexpected repair feedback: %v", last)
	}
}
