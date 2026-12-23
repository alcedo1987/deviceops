package jarvisquery

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestLocalClarificationParsesBarePlatform(t *testing.T) {
	planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		t.Fatal("known local clarification called the model")
		return ToolReply{}, nil
	}))
	in := PlanInput{Input: "Android", Scope: Scope{Global: true}, AllowClarification: true, AllowRemote: true}
	out, err := planner.Plan(t.Context(), in)
	if err != nil || out.Source != PlannerFastPath || out.ModelCalls != 0 || out.Query.Action != "" ||
		out.Clarification == nil || out.Clarification.Platform != "android" {
		t.Fatalf("local clarification: %+v, %v", out, err)
	}
	message, choices := out.Clarification.Display(true)
	if !strings.Contains(message, "Android") || len(choices) != 3 || choices[0].OptionID != "action:aggregate" ||
		choices[1].OptionID != "action:list" || choices[2].OptionID != "action:remote" {
		t.Fatalf("controlled choices: %q, %+v", message, choices)
	}
	for _, tc := range []struct {
		id, action, status string
		remote             bool
		limit              int
	}{
		{"action:aggregate", Aggregate, "", false, DefaultLimit},
		{"action:list", List, "", false, DefaultLimit},
		{"action:remote", List, "online", true, RemoteLimit},
	} {
		q, err := out.Clarification.Resolve(tc.id, true)
		if err != nil || q.Action != tc.action || q.RemoteSelection != tc.remote || q.Limit != tc.limit ||
			!slices.Contains(q.Filters, Filter{"platform", "eq", "android"}) ||
			slices.Contains(q.Filters, Filter{"status", "eq", "online"}) != (tc.status == "online") {
			t.Fatalf("resolved choice %q: %+v, %v", tc.id, q, err)
		}
		if _, err := NewPlan(q, in.Scope); err != nil {
			t.Fatalf("choice %q produced an invalid query: %v", tc.id, err)
		}
	}
	if _, err := out.Clarification.Resolve("action:remote", false); !errors.Is(err, ErrRemoteForbidden) {
		t.Fatalf("remote grant loss not enforced: %v", err)
	}
	if _, err := out.Clarification.Resolve("platform:linux", true); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("unoffered choice accepted: %v", err)
	}
}

func TestConsolePlannerAcceptsOnlyControlledModelClarification(t *testing.T) {
	planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, _ []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
		if !slices.ContainsFunc(tools, func(tool ToolDefinition) bool { return tool.Function.Name == clarifyTool }) {
			t.Fatal("first eligible query did not offer clarification")
		}
		return syntheticToolReply(clarifyTool, `{"clarify_reason":"missing_intent","missing_field":"action","platform":" ANDROID ","remote_selection":false}`), nil
	}))
	out, err := planner.Plan(t.Context(), PlanInput{Input: "我想看 Android 的可用情况", Scope: Scope{Global: true}, AllowClarification: true})
	if err != nil || out.Source != PlannerModel || !out.Normalized || out.Clarification == nil ||
		*out.Clarification != (Clarification{Reason: missingIntent, MissingField: "action", Platform: "android"}) || out.Query.Action != "" {
		t.Fatalf("model clarification: %+v, %v", out, err)
	}
}

func TestConsoleClarificationRejectsFreeTextAndUnauthorizedRemoteMarker(t *testing.T) {
	for _, tc := range []struct {
		name, args, code string
		want             error
	}{
		{"free text", `{"clarify_reason":"missing_intent","missing_field":"action","remote_selection":false,"message":"synthetic untrusted output"}`, "unknown_field", errInvalidToolReply},
		{"unauthorized remote marker", `{"clarify_reason":"ambiguous_target","missing_field":"target","remote_selection":true,"label":"invalid too"}`, "FORBIDDEN", ErrRemoteForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := Scope{Global: true}
			planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				return syntheticToolReply(clarifyTool, tc.args), nil
			})).(*consolePlanner)
			out, err := planner.planWithTools(t.Context(), PlanInput{Input: "我想看些设备", Scope: scope, AllowClarification: true}, AuthorizedCatalog(scope, false, false))
			if !errors.Is(err, tc.want) || out.RejectCode != tc.code || out.Clarification != nil || out.Query.Action != "" ||
				strings.Contains(err.Error(), "synthetic untrusted output") {
				t.Fatalf("unexpected validation result: %+v, %v", out, err)
			}
		})
	}
}

func TestClarificationCannotReplaceAnExplicitCount(t *testing.T) {
	planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		return syntheticToolReply(clarifyTool, `{"clarify_reason":"missing_scope","missing_field":"status","platform":"android","remote_selection":false}`), nil
	}))
	out, err := planner.Plan(t.Context(), PlanInput{Input: "Android有多少台?", Scope: Scope{Global: true}, AllowClarification: true})
	if err != nil || out.Source != PlannerFastPath || out.RejectCode != "constraint_mismatch" || out.Clarification != nil ||
		out.Query.Action != Aggregate || !slices.Equal(out.Query.Filters, []Filter{{"platform", "eq", "android"}}) {
		t.Fatalf("explicit count was replaced: %+v, %v", out, err)
	}
}

func TestClarificationScopeChoiceKeepsRecognizedCount(t *testing.T) {
	planner := NewConsolePlanner(nil)
	scope := Scope{Grants: []LabelGrant{{"region", "test"}}}
	out, err := planner.Plan(t.Context(), PlanInput{Input: "统计 Android 异常设备", Scope: scope, AllowClarification: true})
	if err != nil || out.Clarification == nil || out.Clarification.Reason != missingScope ||
		out.Clarification.MissingField != "status" || out.Clarification.Action != Aggregate || out.Query.Action != "" {
		t.Fatalf("ambiguous count: %+v, %v", out, err)
	}
	message, _ := out.Clarification.Display(false)
	if !strings.Contains(message, "统计") || !strings.Contains(message, "数量") {
		t.Fatalf("count was not communicated: %q", message)
	}
	q, err := out.Clarification.Resolve("status:error", false)
	if err != nil || q.Action != Aggregate ||
		!slices.Equal(q.Filters, []Filter{{"platform", "eq", "android"}, {"status", "eq", "error"}}) {
		t.Fatalf("typed selection lost count or scope: %+v, %v", q, err)
	}
	if _, err := NewPlan(q, scope); err != nil {
		t.Fatalf("not executable after authorization: %v", err)
	}
}

func TestClarificationReplyFollowUpCannotAskAgain(t *testing.T) {
	for _, input := range []string{"离线的", "那查看异常呢？", "那统计异常设备呢？", "查看 Android 异常设备呢？", "查看异常情况呢？", "异常的"} {
		t.Run(input, func(t *testing.T) {
			calls := 0
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, _ []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
				calls++
				if slices.ContainsFunc(tools, func(tool ToolDefinition) bool { return tool.Function.Name == clarifyTool }) {
					t.Fatal("continuation offered a second clarification")
				}
				return syntheticToolReply(clarifyTool, `{"clarify_reason":"missing_intent","missing_field":"action","status":"offline","remote_selection":false}`), nil
			}))
			previous := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate}
			out, err := planner.Plan(t.Context(), PlanInput{Input: input, Scope: Scope{Global: true}, Previous: &previous,
				AllowClarification: true, PreviousClarificationReply: true})
			if err == nil || out.Clarification != nil || out.Query.Action != "" ||
				out.FirstRejectCode != "unknown_tool" || calls != 1 {
				t.Fatalf("second clarification: %+v, calls=%d, %v", out, calls, err)
			}
		})
	}
}

func TestClarificationReplySuppressesLocalAnomalyPrompt(t *testing.T) {
	out, err := NewConsolePlanner(nil).Plan(t.Context(), PlanInput{Input: "统计异常设备呢？", Scope: Scope{Global: true},
		AllowClarification: true, PreviousClarificationReply: true})
	if !errors.Is(err, ErrUnplannable) || out.Clarification != nil || out.ModelCalls != 0 {
		t.Fatalf("same chain unexpectedly received local clarification: %+v, %v", out, err)
	}
}

func TestClarificationReplyAllowsNewStandaloneQuestion(t *testing.T) {
	planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, _ []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
		if !slices.ContainsFunc(tools, func(tool ToolDefinition) bool { return tool.Function.Name == clarifyTool }) {
			t.Fatal("new complete count did not retain its standalone toolset")
		}
		return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","platform":"android"}`), nil
	}))
	in := PlanInput{Input: "Android", Scope: Scope{Global: true}, AllowClarification: true, PreviousClarificationReply: true}
	out, err := planner.Plan(t.Context(), in)
	if err != nil || out.Clarification == nil || out.Clarification.Platform != "android" || out.ModelCalls != 0 {
		t.Fatalf("new standalone input was suppressed: %+v, %v", out, err)
	}
	in.Input = "Android 有多少台呢？"
	out, err = planner.Plan(t.Context(), in)
	if err != nil || out.Source != PlannerModel || out.Clarification != nil || out.Query.Action != Aggregate ||
		!slices.Equal(out.Query.Filters, []Filter{{"platform", "eq", "android"}}) {
		t.Fatalf("new complete count was changed: %+v, %v", out, err)
	}
}

func TestClarificationChainPersistsOnlyForInheritedQueryAndReplay(t *testing.T) {
	previous, err := (Clarification{Reason: missingIntent, MissingField: "action", Platform: "android"}).Resolve("action:aggregate", false)
	if err != nil {
		t.Fatal(err)
	}
	in := PlanInput{Input: "那 Linux 呢？", Scope: Scope{Global: true}, Previous: &previous,
		AllowClarification: true, PreviousClarificationReply: true}
	p := NewConsolePlanner(nil)
	out, err := p.Plan(t.Context(), in)
	if err != nil || !out.ContinuesClarification || out.Clarification != nil ||
		!slices.Equal(out.Query.Filters, []Filter{{"platform", "eq", "linux"}}) {
		t.Fatalf("inherited query lost chain marker: %+v, %v", out, err)
	}
	in.Input = "Windows 有多少台？"
	out, err = p.Plan(t.Context(), in)
	if err != nil || out.ContinuesClarification {
		t.Fatalf("independent query inherited chain marker: %+v, %v", out, err)
	}
	in.Input, in.Replay = "", true
	out, err = p.Plan(t.Context(), in)
	if err != nil || !out.ContinuesClarification || out.Source != PlannerReplay {
		t.Fatalf("replay lost chain marker: %+v, %v", out, err)
	}
}

func TestRequiredRemoteClarificationKeepsRemoteScope(t *testing.T) {
	planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		return syntheticToolReply(clarifyTool, `{"clarify_reason":"ambiguous_target","missing_field":"target","platform":"android","remote_selection":true}`), nil
	}))
	in := PlanInput{Input: "连上那台 Android 机器", Scope: Scope{Global: true}, AllowClarification: true, AllowRemote: true, RequireRemote: true}
	out, err := planner.Plan(t.Context(), in)
	if err != nil || out.Source != PlannerModel || out.Clarification == nil || !out.Clarification.RemoteSelection {
		t.Fatalf("remote clarification: %+v, %v", out, err)
	}
	q, err := out.Clarification.Resolve("target:any", true)
	if err != nil || !q.RemoteSelection || q.Limit != RemoteLimit ||
		!slices.Equal(q.Filters, []Filter{{"platform", "eq", "android"}, {"status", "eq", "online"}}) {
		t.Fatalf("remote shortlist: %+v, %v", q, err)
	}
	if message, choices := out.Clarification.Display(false); message != "" || len(choices) != 0 {
		t.Fatalf("remote clarification after permission loss: %q, %v", message, choices)
	}
	if _, err := out.Clarification.Resolve("target:any", false); !errors.Is(err, ErrRemoteForbidden) {
		t.Fatalf("remote shortlist after permission loss: %v", err)
	}
}

func TestRequiredRemoteRejectsWrongModelActionOrPlatform(t *testing.T) {
	for _, tc := range []struct{ name, tool, args string }{
		{"ordinary query", queryDevicesTool, `{"action":"list","platform":"android"}`},
		{"wrong platform", remoteDevicesTool, `{"platform":"linux"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				return syntheticToolReply(tc.tool, tc.args), nil
			}))
			out, err := p.Plan(t.Context(), PlanInput{Input: "远控 Android 设备", Scope: Scope{Global: true},
				AllowRemote: true, RequireRemote: true, AllowClarification: true})
			if err != nil || out.Source != PlannerFastPath || out.RejectCode != "constraint_mismatch" ||
				!out.Query.RemoteSelection || out.Query.Limit != RemoteLimit || out.Clarification != nil ||
				!slices.Equal(out.Query.Filters, []Filter{{"platform", "eq", "android"}, {"status", "eq", "online"}}) {
				t.Fatalf("remote scope changed: %+v, %v", out, err)
			}
		})
	}
}
