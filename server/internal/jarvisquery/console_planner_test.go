package jarvisquery

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestConsolePlannerFastInheritance(t *testing.T) {
	planner := NewConsolePlanner(nil)
	in := PlanInput{Input: "全部在线", Scope: Scope{Global: true}, AllowOrganization: true}
	plan, err := planner.Plan(t.Context(), in)
	if err != nil || plan.Source != "fast_path" || plan.FallbackReason != ModelUnconfigured ||
		plan.Query.Action != Aggregate || !slices.Equal(plan.Query.GroupBy, []string{"platform"}) {
		t.Fatalf("initial query: %+v, %v", plan, err)
	}
	assertCondition(t, plan, Filter{"status", "eq", "online"}, OriginExplicit)

	in.Input = "有多少东区在线设备呢"
	plan, err = planner.Plan(t.Context(), in)
	if err != nil || plan.OrganizationName != "东区" {
		t.Fatalf("organization query: %+v, %v", plan, err)
	}
	org := Organization{ProjectID: "project", OrgNodeID: strings.Repeat("a", 64), OrgPath: []string{"总部", "东区"}, Name: "东区"}
	plan = plan.WithOrganization(org)
	if _, err := NewPlan(plan.Query, in.Scope); err != nil {
		t.Fatalf("resolved query: %v", err)
	}
	assertCondition(t, plan, Filter{"project_id", "eq", "project"}, OriginExplicit)

	in.Input = "那 Windows 呢？"
	in.Previous = &plan.Query
	in.PreviousOrganization = plan.Organization
	windows, err := planner.Plan(t.Context(), in)
	if err != nil || len(windows.Query.GroupBy) != 0 || windows.Organization == nil {
		t.Fatalf("first follow-up: %+v, %v", windows, err)
	}
	assertCondition(t, windows, Filter{"platform", "eq", "windows"}, OriginExplicit)
	assertCondition(t, windows, Filter{"status", "eq", "online"}, OriginInherited)
	assertCondition(t, windows, Filter{"org_node_id", "eq", org.OrgNodeID}, OriginInherited)

	in.Input = "那 Linux 呢"
	in.Previous = &windows.Query
	linux, err := planner.Plan(t.Context(), in)
	if err != nil || len(linux.Query.GroupBy) != 0 {
		t.Fatalf("second follow-up: %+v, %v", linux, err)
	}
	assertCondition(t, linux, Filter{"platform", "eq", "linux"}, OriginReplaced)
	assertCondition(t, linux, Filter{"status", "eq", "online"}, OriginInherited)
	assertCondition(t, linux, Filter{"org_node_id", "eq", org.OrgNodeID}, OriginInherited)
	if !slices.Contains(windows.Query.Filters, Filter{"platform", "eq", "windows"}) {
		t.Fatal("planning mutated the previous query")
	}

	in.Previous, in.PreviousOrganization = nil, nil
	if _, err := planner.Plan(t.Context(), in); !errors.Is(err, ErrUnplannable) {
		t.Fatalf("standalone follow-up was accepted without a former round: %v", err)
	}
}

func assertCondition(t *testing.T, plan PlannedQuery, f Filter, origin string) {
	t.Helper()
	if !slices.Contains(plan.Conditions, Condition{Filter: f, Origin: origin}) {
		t.Fatalf("expected %v (%s), got %v", f, origin, plan.Conditions)
	}
}

func TestConsolePlannerReplayClearsPairedOrganizationAndAvoidsModel(t *testing.T) {
	planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		t.Fatal("card replay called the model")
		return ToolReply{}, nil
	}))
	org := Organization{ProjectID: "project", OrgNodeID: strings.Repeat("b", 64), OrgPath: []string{"总部"}}
	previous := Query{
		DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate,
		Filters: []Filter{{"status", "eq", "online"}, {"project_id", "eq", org.ProjectID}, {"org_node_id", "eq", org.OrgNodeID}, {"platform", "eq", "windows"}},
	}
	in := PlanInput{Scope: Scope{Global: true}, AllowOrganization: true, Previous: &previous, PreviousOrganization: &org, Replay: true}
	out, err := planner.Plan(t.Context(), in)
	if err != nil || !slices.Equal(out.Query.Filters, previous.Filters) || out.Source != "replay" {
		t.Fatalf("replay: %+v, %v", out, err)
	}
	for _, field := range []string{"organization", "project_id", "org_node_id"} {
		in.ClearField = field
		out, err = planner.Plan(t.Context(), in)
		if err != nil || hasOrganization(out.Query.Filters) || out.Organization != nil || len(out.Query.Filters) != 2 {
			t.Fatalf("clear the whole organization by %s: %+v, %v", field, out, err)
		}
	}
	in.ClearField = "platform"
	out, err = planner.Plan(t.Context(), in)
	if err != nil || !slices.Equal(out.Query.GroupBy, []string{"platform"}) ||
		out.Organization == nil || len(out.Query.Filters) != 3 {
		t.Fatalf("clear fixed platform and restore grouping: %+v, %v", out, err)
	}
	in.ClearField = "not-a-field"
	if _, err := planner.Plan(t.Context(), in); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("accepted unavailable filter: %v", err)
	}
	in.ClearField, in.AllowOrganization = "", false
	if _, err := planner.Plan(t.Context(), in); !errors.Is(err, ErrForbidden) {
		t.Fatalf("replayed a now-unauthorized organization: %v", err)
	}
}

func TestConsolePlannerToolSearchAndScopedStructuredQuery(t *testing.T) {
	const secretGrant = "synthetic-grant-not-model-input"
	var calls int
	caller := ToolCallerFunc(func(_ context.Context, messages []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
		calls++
		raw, _ := json.Marshal(messages)
		if strings.Contains(string(raw), secretGrant) {
			t.Fatal("model received scope grants")
		}
		switch calls {
		case 1:
			if tools[0].Function.Name != searchDatasetTool || tools[1].Function.Name != queryDevicesTool {
				t.Fatalf("unexpected authorized tools: %v", tools)
			}
			if !strings.Contains(string(raw), "要当前在线设备列表") {
				t.Fatal("missing query")
			}
			return syntheticToolReply(searchDatasetTool, `{"query":"在线设备"}`), nil
		case 2:
			if len(tools) != 3 || tools[0].Function.Name != queryDevicesTool || tools[1].Function.Name != rejectQueryTool ||
				tools[2].Function.Name != queryDeliveryTool {
				t.Fatalf("search loop was not bounded: %v", tools)
			}
			hit := messages[len(messages)-1]
			if hit.Role != "tool" || !strings.Contains(hit.Content, DatasetDevices) || strings.Contains(hit.Content, "project_id") {
				t.Fatalf("dataset search escaped the authorized tool catalog: %+v", hit)
			}
			return syntheticToolReply(queryDevicesTool, `{"action":"list","status":"online","limit":4}`), nil
		default:
			t.Fatalf("unexpected model call %d", calls)
			return ToolReply{}, nil
		}
	})
	scope := Scope{Grants: []LabelGrant{{Key: "region", Value: secretGrant}}}
	catalog := ConsoleCatalog(scope, false, true, false)
	catalog[0].Fields = []string{"status"}
	planner := NewConsolePlanner(caller).(*consolePlanner)
	got, err := planner.planWithTools(t.Context(), PlanInput{Input: "要当前在线设备列表", Scope: scope, AllowRelease: true}, catalog)
	if err != nil || calls != 2 || got.ModelCalls != 2 || got.SearchCalls != 1 || got.QueryCalls != 1 || got.RepairAttempts != 0 ||
		got.Source != "model" || got.Query.Action != List || got.Query.Limit != 4 ||
		got.Usage.TotalTokens != 30 || got.FallbackReason != NoFallback {
		t.Fatalf("query: %+v, %v", got, err)
	}
	sealed, err := NewPlan(got.Query, scope)
	if err != nil || !reflect.DeepEqual(sealed.Scope(), scope) {
		t.Fatalf("expected native scope, got %+v, %v", sealed.Scope(), err)
	}
}

func TestConsolePlannerModelOrganizationAndReplacement(t *testing.T) {
	const city = "东区"
	caller := ToolCallerFunc(func(_ context.Context, _ []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
		return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","organization_name":"东区","inherit_previous":true,"platform":"linux"}`), nil
	})
	prior := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate,
		Filters: []Filter{{"platform", "eq", "windows"}, {"status", "eq", "online"}}}
	scope := Scope{Global: true}
	got, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{
		Input: "换成东区的 Linux 呢？", Scope: scope, AllowOrganization: true, Previous: &prior,
	})
	if err != nil || got.Source != "model" || got.OrganizationName != city || hasOrganization(got.Query.Filters) {
		t.Fatalf("expected unresolved organization: %+v, %v", got, err)
	}
	assertCondition(t, got, Filter{"platform", "eq", "linux"}, OriginReplaced)
	assertCondition(t, got, Filter{"status", "eq", "online"}, OriginInherited)
	org := Organization{ProjectID: "project", OrgNodeID: strings.Repeat("c", 64), OrgPath: []string{"总部", city}, Name: city}
	resolved := got.WithOrganization(org)
	assertCondition(t, resolved, Filter{"project_id", "eq", "project"}, OriginExplicit)
	assertCondition(t, resolved, Filter{"org_node_id", "eq", org.OrgNodeID}, OriginExplicit)
	if _, err := NewPlan(resolved.Query, scope); err != nil {
		t.Fatal(err)
	}
	if got.Organization != nil || hasOrganization(got.Query.Filters) {
		t.Fatal("binding the selected organization mutated the planned clarification")
	}
}

func TestConsolePlannerRejectsUnsupportedRequestsWithoutExecutablePlan(t *testing.T) {
	for _, tc := range []struct {
		name, input, tool, args string
		reason                  QueryRejection
		modelCalls              int
	}{
		{
			name: "model refuses cross-dataset question", input: "把设备与其采购单汇总一下",
			tool: rejectQueryTool, args: `{"reason":"cross_dataset"}`, reason: rejectCrossDataset, modelCalls: 1,
		},
		{
			name: "known history with legal current aggregate", input: "对比上周掉线趋势",
			tool: queryDevicesTool, args: `{"action":"aggregate","group_by":["status"]}`,
			reason: rejectHistoricalTrend,
		},
		{
			name: "known history with legal remote shortlist", input: "远程操作一台上周在线的安卓设备",
			tool: remoteDevicesTool, args: `{"platform":"android"}`,
			reason: rejectHistoricalTrend,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, _ []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
				calls++
				if !slices.ContainsFunc(tools, func(tool ToolDefinition) bool { return tool.Function.Name == rejectQueryTool }) {
					t.Fatal("model was not offered a refusal tool")
				}
				return syntheticToolReply(tc.tool, tc.args), nil
			}))
			scope := Scope{Global: true}
			got, err := planner.Plan(t.Context(), PlanInput{Input: tc.input, Scope: scope, AllowRemote: true})
			if !errors.Is(err, ErrUnplannable) || got.Rejection != tc.reason || got.Rejection.Message() == "" ||
				got.Source != PlannerRejected || got.FallbackReason != UnsupportedQuery ||
				got.Usage.TotalTokens != 15*tc.modelCalls || calls != tc.modelCalls {
				t.Fatalf("rejection=%+v, calls=%d, err=%v", got, calls, err)
			}
			if _, err := NewPlan(got.Query, scope); err == nil {
				t.Fatal("unsupported input produced an executable current-device plan")
			}
		})
	}
}

func TestConsolePlannerGuardKeepsExplicitEntitySlots(t *testing.T) {
	planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		return syntheticToolReply(queryDevicesTool, `{"action":"lookup","name_eq":"上周趋势测试台"}`), nil
	}))
	out, err := planner.Plan(t.Context(), PlanInput{Input: "查看设备名称「上周趋势测试台」当前状态", Scope: Scope{Global: true}})
	if err != nil || out.Source != PlannerModel || out.Rejection != "" {
		t.Fatalf("name was mistaken for an unsupported question: %+v, %v", out, err)
	}
	assertCondition(t, out, Filter{"name", "eq", "上周趋势测试台"}, OriginExplicit)
}

func TestConsolePlannerRejectsToolOutputAndExplainsFallback(t *testing.T) {
	tests := []struct {
		name, nameOfTool, args, reason, stage, code string
		err                                         error
		calls                                       int
	}{
		{name: "timeout", err: context.DeadlineExceeded, reason: ModelTimeout, stage: "transport", code: "timeout", calls: 1},
		{name: "unavailable", err: errors.New("provider returned a sensitive raw error"), reason: ModelUnavailable, stage: "transport", code: "network_error", calls: 1},
		{name: "sql", nameOfTool: queryDevicesTool, args: `{"action":"aggregate","sql":"SELECT token FROM iam.sessions"}`, stage: "schema", code: "unknown_field", calls: 2},
		{name: "scope override", nameOfTool: queryDevicesTool, args: `{"action":"aggregate","scope":{"global":true}}`, stage: "schema", code: "unknown_field", calls: 2},
		{name: "flat only", nameOfTool: queryDevicesTool, args: `{"action":"aggregate","filters":[]}`, stage: "schema", code: "unknown_field", calls: 2},
		{name: "group not whitelisted", nameOfTool: queryDevicesTool, args: `{"action":"aggregate","group_by":["token"]}`, stage: "schema", code: "invalid_group_by", calls: 2},
		{name: "duplicate key", nameOfTool: queryDevicesTool, args: `{"action":"aggregate","Action":"list"}`, stage: "decode", code: "invalid_json", calls: 1},
		{name: "case variant without duplicate", nameOfTool: queryDevicesTool, args: `{"action":"aggregate","PLATFORM":"android"}`, stage: "schema", code: "unknown_field", calls: 2},
		{name: "unicode fold variant", nameOfTool: queryDevicesTool, args: `{"action":"aggregate","ſtatus":"online"}`, stage: "schema", code: "unknown_field", calls: 2},
		{name: "unicode fold duplicate", nameOfTool: queryDevicesTool, args: `{"action":"aggregate","status":"online","ſtatus":"offline"}`, stage: "decode", code: "invalid_json", calls: 1},
		{name: "escaped duplicate", nameOfTool: queryDevicesTool, args: `{"action":"aggregate","\u0061ction":"list"}`, stage: "decode", code: "invalid_json", calls: 1},
		{name: "refusal free text", nameOfTool: rejectQueryTool, args: `{"reason":"cross_dataset","message":"uncontrolled text"}`, stage: "schema", code: "unknown_field", calls: 2},
		{name: "refusal unknown reason", nameOfTool: rejectQueryTool, args: `{"reason":"custom"}`, stage: "schema", code: "invalid_enum", calls: 2},
		{name: "trailing JSON", nameOfTool: queryDevicesTool, args: `{"action":"aggregate"} {"action":"list"}`, stage: "decode", code: "invalid_json", calls: 1},
		{name: "missing required action", nameOfTool: queryDevicesTool, args: `{"platform":"android"}`, stage: "schema", code: "null_required_field", calls: 2},
		{name: "null required action", nameOfTool: queryDevicesTool, args: `{"action":null}`, stage: "schema", code: "null_required_field", calls: 2},
		{name: "name predicates conflict", nameOfTool: queryDevicesTool, args: `{"action":"list","name_eq":"name","name_contains":"name"}`, stage: "plan", code: "conflicting_fields", calls: 2},
		{name: "lookup without exact key", nameOfTool: queryDevicesTool, args: `{"action":"lookup","name_contains":"name"}`, stage: "plan", code: "missing_lookup_key", calls: 2},
		{name: "aggregate with explicit limit", nameOfTool: queryDevicesTool, args: `{"action":"aggregate","limit":20}`, stage: "plan", code: "invalid_limit", calls: 2},
		{name: "list with grouping", nameOfTool: queryDevicesTool, args: `{"action":"list","group_by":["status"]}`, stage: "plan", code: "invalid_group_by", calls: 2},
		{name: "wrong scalar type", nameOfTool: queryDevicesTool, args: `{"action":"list","device_id":7}`, stage: "schema", code: "invalid_type", calls: 2},
		{name: "unsupported Windows version", nameOfTool: queryDevicesTool, args: `{"action":"list","platform":"win11"}`, stage: "schema", code: "invalid_enum", calls: 2},
		{name: "unknown tool", nameOfTool: "execute_sql", args: `{}`, stage: "decode", code: "unknown_tool", calls: 1},
		{name: "unoffered dataset search", nameOfTool: searchDatasetTool, args: `{"query":"在线"}`, stage: "decode", code: "unknown_tool", calls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				return syntheticToolReply(tt.nameOfTool, tt.args), tt.err
			})
			p := NewConsolePlanner(caller)
			in := PlanInput{Input: "有多少在线设备？", Scope: Scope{Global: true}}
			out, err := p.Plan(t.Context(), in)
			reason := tt.reason
			if reason == "" {
				reason = ModelInvalid
			}
			if err != nil || out.Source != PlannerFastPath || out.FallbackReason != reason ||
				out.ModelCalls != tt.calls || out.RepairAttempts != tt.calls-1 || out.Usage.TotalTokens != 15*tt.calls ||
				out.FirstRejectStage != tt.stage || out.FirstRejectCode != tt.code || out.RejectStage != tt.stage || out.RejectCode != tt.code ||
				!slices.Contains(out.Query.Filters, Filter{"status", "eq", "online"}) {
				t.Fatalf("fallback: %+v, %v", out, err)
			}
		})
	}
}

func TestConsolePlannerDeniedToolDoesNotUseFallback(t *testing.T) {
	for _, tt := range []struct {
		tool, params string
		want         error
	}{
		{queryDevicesTool, `{"action":"aggregate","organization_name":"forbidden"}`, ErrForbidden},
		{remoteDevicesTool, `{}`, ErrRemoteForbidden},
	} {
		t.Run(tt.tool, func(t *testing.T) {
			p := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				return syntheticToolReply(tt.tool, tt.params), nil
			}))

			out, err := p.Plan(t.Context(), PlanInput{Input: "有多少在线设备", Scope: Scope{Global: true}})
			if !errors.Is(err, tt.want) || out.Query.DatasetID != "" || out.RepairAttempts != 0 || out.ModelCalls != 1 ||
				out.FirstRejectCode != "FORBIDDEN" || out.RejectCode != "FORBIDDEN" {
				t.Fatalf("denied tool produced a fallback: %+v, %v", out, err)
			}
		})
	}
}

func TestConsolePlannerUsesFlatSchemaAndRepairsOnce(t *testing.T) {
	calls := 0
	p := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
		calls++
		if len(tools) != 3 || tools[0].Function.Name != queryDevicesTool || tools[2].Function.Name != remoteDevicesTool {
			t.Fatalf("unexpected tools: %v", tools)
		}
		properties := tools[0].Function.Parameters["properties"].(map[string]any)
		for _, key := range []string{"dataset_id", "dataset_version", "filters", "organization_name", "inherit_previous"} {
			if _, found := properties[key]; found {
				t.Fatalf("unexpected field %s", key)
			}
		}
		if calls == 1 {
			return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","platform":"synthetic-invalid-value"}`), nil
		}
		feedback := messages[len(messages)-1]
		if feedback.Role != "tool" || feedback.ToolCallID != "synthetic" ||
			!strings.Contains(feedback.Content, `"error_code":"invalid_enum"`) ||
			!strings.Contains(feedback.Content, `"field":"platform"`) ||
			strings.Contains(feedback.Content, "synthetic-invalid-value") {
			t.Fatalf("unexpected feedback: %+v", feedback)
		}
		return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","platform":" 安卓 ","status":null,"group_by":[]}`), nil
	}))
	out, err := p.Plan(t.Context(), PlanInput{Input: "Android有多少台?", Scope: Scope{Global: true}, AllowRemote: true})
	if err != nil || out.Source != PlannerModel || !out.Normalized || out.ModelCalls != 2 || out.RepairAttempts != 1 ||
		out.Usage.TotalTokens != 30 || out.FirstRejectStage != "schema" || out.FirstRejectCode != "invalid_enum" || out.RejectCode != "" ||
		out.Query.Action != Aggregate || !slices.Equal(out.Query.Filters, []Filter{{"platform", "eq", "android"}}) || len(out.Query.GroupBy) != 0 {
		t.Fatalf("repair: %+v, %v", out, err)
	}
}

func TestConsolePlannerSkipsRepairWithoutTime(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	p := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","status":"invalid"}`), nil
	}))
	out, err := p.Plan(ctx, PlanInput{Input: "有多少在线设备", Scope: Scope{Global: true}})
	if err != nil || out.Source != PlannerFastPath || out.ModelCalls != 1 || out.RepairAttempts != 0 ||
		out.RejectStage != "schema" || out.RejectCode != "invalid_enum" {
		t.Fatalf("short budget: %+v, %v", out, err)
	}
}

func TestConsolePlannerCanceledRepairPreservesFirstRejection(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		cancel()
		return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","status":"invalid"}`), nil
	})).(*consolePlanner)
	scope := Scope{Global: true}
	out, err := p.planWithTools(ctx, PlanInput{Input: "有多少在线设备", Scope: scope}, AuthorizedCatalog(scope, false, false))
	if !errors.Is(err, context.Canceled) || out.ModelCalls != 1 || out.RepairAttempts != 0 ||
		out.FirstRejectStage != "schema" || out.FirstRejectCode != "invalid_enum" {
		t.Fatalf("canceled before repair: %+v, %v", out, err)
	}
}

func TestConsolePlannerSearchLeavesOneRepairSlot(t *testing.T) {
	calls := 0
	p := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		calls++
		switch calls {
		case 1:
			return syntheticToolReply(searchDatasetTool, `{"query":"在线"}`), nil
		case 2:
			return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","status":"invalid"}`), nil
		default:
			return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","status":"online"}`), nil
		}
	})).(*consolePlanner)
	out, err := p.Plan(t.Context(), PlanInput{Input: "有多少在线设备", Scope: Scope{Global: true}, AllowRelease: true})
	if err != nil || calls != 3 || out.ModelCalls != 3 || out.SearchCalls != 1 || out.QueryCalls != 1 || out.RepairAttempts != 1 ||
		out.FirstRejectStage != "schema" || out.FirstRejectCode != "invalid_enum" || out.RejectCode != "" || !out.PlannerAudit.Valid() {
		t.Fatalf("search then repair: calls=%d, %+v, %v", calls, out, err)
	}
}

func syntheticToolReply(name, args string) ToolReply {
	return ToolReply{
		Call:  ToolCall{ID: "synthetic", Type: "function", Function: ToolFunction{Name: name, Arguments: args}},
		Usage: TokenUsage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15},
	}
}
