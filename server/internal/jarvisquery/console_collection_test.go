package jarvisquery

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func collectionTestWindow(filters ...Filter) ContextWindow {
	return ContextWindow{{
		Ordinal: 2, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate,
		Query:   &Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate, Filters: filters},
		Summary: &CollectionSummary{Version: 1, Total: 39, Platform: map[string]int64{"unknown": 39}},
	}}
}

func TestConsoleCollectionExplanationRoutes(t *testing.T) {
	for _, tc := range []struct {
		name, question, tool, arguments string
		route, guardCode                string
		wantsModel                      bool
	}{
		{"configured template", "这些设备没有系统平台类型吗？", deviceExplanationTemplateTool, `{"template_id":"platform_unknown","focus":"unknown_platform"}`, "template_a", "", true},
		{"grounded phrasing", "归类口径是什么意思？", deviceExplanationGroundedTool, `{"text":"这个分类包含没有填写平台的设备。"}`, "model_b", "", true},
		{"wrong count", "归类口径是什么意思？", deviceExplanationGroundedTool, `{"text":"共计 45 台设备。"}`, "safe_fallback", "number_mismatch", true},
		{"provider invented tool", "归类口径是什么意思？", remoteDevicesTool, `{}`, "safe_fallback", "", true},
		{"without a provider", "为什么都是未上报？", "", "", "safe_fallback", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := collectionTestWindow()
			w = append(ContextWindow{{
				Ordinal: 1, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List,
				DeviceIDs: []string{"secret-other-device"},
			}}, w...)
			refreshes, calls := 0, 0
			var caller ToolCaller
			if tc.wantsModel {
				caller = ToolCallerFunc(func(_ context.Context, messages []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
					calls++
					if len(messages) != 3 || messages[2].Role != "user" || messages[2].Content != tc.question ||
						!strings.Contains(messages[1].Content, `"unknown":39`) ||
						strings.Contains(messages[1].Content, "secret-other-device") || refreshes != 2 {
						t.Fatalf("unexpected model projection or refresh count: %v (%d)", messages, refreshes)
					}
					names := make([]string, len(tools))
					for i, tool := range tools {
						names[i] = tool.Function.Name
					}
					if !slices.Contains(names, queryDevicesTool) || !slices.Contains(names, rejectQueryTool) ||
						!slices.Contains(names, deviceExplanationTemplateTool) || !slices.Contains(names, deviceExplanationGroundedTool) || slices.Contains(names, searchDatasetTool) ||
						slices.Contains(names, clarifyTool) || slices.Contains(names, remoteDevicesTool) {
						t.Fatalf("unexpected explanation tool set %v", names)
					}
					return ToolReply{Call: ToolCall{ID: "test-explain", Type: "function",
						Function: ToolFunction{Name: tc.tool, Arguments: tc.arguments}}}, nil
				})
			}
			out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{
				Input: tc.question, UseThreadContext: true, Refresh: func(context.Context) (PlanningAuthority, error) {
					refreshes++
					return PlanningAuthority{Scope: Scope{Global: true}, AllowRelease: true, AllowRemote: true, Window: w}, nil
				},
			})
			if err != nil || out.Explanation == nil || out.Explanation.Message == "" || !out.PlannerAudit.Valid() || !out.UsesCollection ||
				!slices.Equal(out.ContextOrdinals, []int64{2}) || out.Explanation.SourceOrdinal != 2 ||
				out.Query.DatasetID != "" || out.DatasetID != DatasetDevices || out.Clarification != nil || calls != out.ModelCalls ||
				(calls == 1) != tc.wantsModel || out.Explanation.Route != tc.route || out.Explanation.GuardCode != tc.guardCode ||
				refreshes != 1+2*calls || strings.Contains(out.Explanation.Message, "45") {
				t.Fatalf("unexpected explanation: %+v err=%v calls=%d", out, err, calls)
			}
		})
	}
}

func TestConsoleCollectionListIdentityFilters(t *testing.T) {
	const identity = "SYNTHETIC_FILTER_CANARY"
	const question = "为什么只显示 20 条？"
	for _, tc := range []struct {
		filter     Filter
		summary    CollectionSummary
		wantsModel bool
	}{
		{Filter{"name", "contains", identity}, CollectionSummary{Version: 1, Total: 39,
			Limit: DefaultLimit, Shown: new(int64(DefaultLimit)), HasMore: new(true), Truncation: TruncationQueryLimit}, true},
		{Filter{"device_id", "eq", identity}, CollectionSummary{Version: 1, Total: 1,
			Limit: DefaultLimit, Shown: new(int64(1)), HasMore: new(false)}, false},
	} {
		t.Run(tc.filter.Field, func(t *testing.T) {
			window := ContextWindow{{Ordinal: 2, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List,
				Query: &Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List,
					Limit: DefaultLimit, Filters: []Filter{tc.filter}}, Summary: &tc.summary}}
			calls := 0
			caller := ToolCallerFunc(func(_ context.Context, messages []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
				calls++
				if !tc.wantsModel {
					t.Fatal("ineligible collection reached the provider")
				}
				for _, name := range []string{deviceExplanationTemplateTool, deviceExplanationGroundedTool} {
					if !slices.ContainsFunc(tools, func(tool ToolDefinition) bool { return tool.Function.Name == name }) {
						t.Fatalf("provider called without eligible explanation tool %s", name)
					}
				}
				raw, err := json.Marshal([]any{messages, tools})
				if err != nil || strings.Contains(string(raw), identity) || messages[len(messages)-1].Content != question {
					t.Fatalf("identity escaped the original query or the question changed, err=%v", err)
				}
				return syntheticToolReply(deviceExplanationTemplateTool, `{"template_id":"list_truncated","focus":"truncated_list"}`), nil
			})
			out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{Input: question, UseThreadContext: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, Window: window}, nil
				}})
			if !tc.wantsModel {
				if !errors.Is(err, ErrUnplannable) || out.Rejection != rejectMissingCollection || out.Explanation != nil || calls != 0 {
					t.Fatalf("unsafe ID-list binding: %+v, calls=%d, err=%v", out, calls, err)
				}
				return
			}
			if err != nil || out.Explanation == nil || calls != 1 || out.ModelCalls != 1 || out.DatasetID != DatasetDevices ||
				out.Explanation.Route != "template_a" || !strings.Contains(out.Explanation.Message, "39") ||
				!slices.Equal(out.Explanation.Recommendations, []DeviceRecommendation{{ID: RecommendationDeviceListMore, Label: DeviceRecommendationLabel(RecommendationDeviceListMore)}}) {
				t.Fatalf("wrong named-list explanation: %+v, calls=%d, err=%v", out, calls, err)
			}
		})
	}
}

func TestConsoleCollectionUnavailableExplanationToolsSkipProvider(t *testing.T) {
	previous := deviceExplanationConfigErr
	deviceExplanationConfigErr = errors.New("synthetic configuration error")
	t.Cleanup(func() { deviceExplanationConfigErr = previous })
	caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		t.Fatal("model called without explanation tools")
		return ToolReply{}, nil
	})
	out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{Input: "为什么都是未上报？", UseThreadContext: true,
		Refresh: func(context.Context) (PlanningAuthority, error) {
			return PlanningAuthority{Scope: Scope{Global: true}, Window: collectionTestWindow()}, nil
		}})
	if err != nil || out.Explanation == nil || out.Explanation.Route != "safe_fallback" || out.DatasetID != DatasetDevices ||
		out.FallbackReason != ModelUnconfigured || out.ModelCalls != 0 || !out.UsesCollection || !slices.Equal(out.ContextOrdinals, []int64{2}) {
		t.Fatalf("unexpected zero-call fallback: %+v, err=%v", out, err)
	}
}

func TestConsoleCollectionScopedRefinement(t *testing.T) {
	for _, tc := range []struct {
		input        string
		sourceFilter Filter
		addedFilter  Filter
		action       string
	}{
		{"这些设备只看 Android", Filter{"status", "eq", "online"}, Filter{"platform", "eq", "android"}, Aggregate},
		{"其中在线的有多少", Filter{"platform", "eq", "android"}, Filter{"status", "eq", "online"}, Aggregate},
		{"把这些列成明细", Filter{"platform", "eq", "android"}, Filter{}, List},
		{"这些设备只看 Android", Filter{"platform", "eq", "linux"}, Filter{}, ""},
		{"这些设备只看 Android", Filter{"name", "contains", "private"}, Filter{}, ""},
		{"第一台设备", Filter{}, Filter{}, ""},
		{"它们", Filter{}, Filter{}, ""},
		{"这些设备的健康怎么样？", Filter{}, Filter{}, ""},
	} {
		t.Run(tc.input+"/"+tc.sourceFilter.Value, func(t *testing.T) {
			caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				t.Fatal("deterministic or unsupported collection request must not call the model")
				return ToolReply{}, nil
			})
			var filters []Filter
			if tc.sourceFilter.Field != "" {
				filters = append(filters, tc.sourceFilter)
			}
			out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{
				Input: tc.input, UseThreadContext: true, Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, AllowMonitor: true, Window: collectionTestWindow(filters...)}, nil
				},
			})
			if tc.action == "" {
				if !errors.Is(err, ErrUnplannable) {
					t.Fatalf("expected safe refusal: %+v %v", out, err)
				}
				return
			}
			if tc.addedFilter.Field != "" {
				filters = append(filters, tc.addedFilter)
			}
			if err != nil || out.Query.Action != tc.action || !slices.Equal(out.Query.Filters, filters) || !out.UsesCollection ||
				!slices.Equal(out.ContextOrdinals, []int64{2}) {
				t.Fatalf("scope changed: %+v, err=%v", out, err)
			}
		})
	}
}

func TestConsoleCollectionExplanationNeedsVerifiedWindow(t *testing.T) {
	for _, input := range []string{"为什么都是未上报？", "为什么在线是 0？", "为什么只显示 20 条？", "这些设备没有系统平台类型吗？", "那为什么在线为 0 呢？", "未上报设备占比怎么算？"} {
		t.Run(input, func(t *testing.T) {
			if !NeedsThreadContext(input) {
				t.Fatalf("explanation failed to request S1 history")
			}
			caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				t.Fatal("explanation accessed planner without an eligible anchor")
				return ToolReply{}, nil
			})
			for _, w := range []ContextWindow{nil, collectionTestWindow()} {
				out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{
					Input: input, UseThreadContext: true, Refresh: func(context.Context) (PlanningAuthority, error) {
						return PlanningAuthority{Scope: Scope{Global: true}, Window: w, BlockedContextOrdinal: 3}, nil
					},
				})
				if !errors.Is(err, ErrUnplannable) || out.Rejection != rejectMissingCollection || out.Explanation != nil {
					t.Fatalf("expected guidance only: %+v %v", out, err)
				}
			}
		})
	}
	for _, input := range []string{"在线有多少台设备", "一共有多少台设备", "列出 20 台 Android 设备", "是否有在线设备", "设备列表怎么看"} {
		if NeedsThreadContext(input) {
			t.Errorf("ordinary structured request used history: %s", input)
		}
	}
	caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		t.Fatal("pronoun-free explanation read across an unanswered clarification")
		return ToolReply{}, nil
	})
	out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{
		Input: "为什么在线为 0？", UseThreadContext: true,
		Refresh: func(context.Context) (PlanningAuthority, error) {
			return PlanningAuthority{Scope: Scope{Global: true}, Window: collectionTestWindow(), BlockedImplicitOrdinal: 3}, nil
		},
	})
	if !errors.Is(err, ErrUnplannable) || out.Rejection != rejectMissingCollection {
		t.Fatalf("expected clarification to block implicit reuse: %+v %v", out, err)
	}
}

func TestConsoleCollectionSummaryDriftBeforeProviderCall(t *testing.T) {
	w := collectionTestWindow()
	checks := 0
	caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		t.Fatal("stale summary reached model")
		return ToolReply{}, nil
	})
	out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{
		Input: "为什么都是未上报", UseThreadContext: true,
		Refresh: func(context.Context) (PlanningAuthority, error) {
			checks++
			if checks == 2 {
				w[0].Summary.Total++
				w[0].Summary.Platform["unknown"]++
			}
			return PlanningAuthority{Scope: Scope{Global: true}, Window: w}, nil
		},
	})
	if !errors.Is(err, ErrPlanningContextChanged) || out.Explanation != nil || checks != 2 {
		t.Fatalf("stale explanation: %+v %v", out, err)
	}
}

func TestConsoleCollectionAuthorizationChangesAfterProviderCall(t *testing.T) {
	checks, calls := 0, 0
	caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		calls++
		return syntheticToolReply(deviceExplanationTemplateTool, `{"template_id":"platform_unknown","focus":"unknown_platform"}`), nil
	})
	out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{
		Input: "为什么都是未上报", UseThreadContext: true,
		Refresh: func(context.Context) (PlanningAuthority, error) {
			checks++
			if checks == 3 {
				return PlanningAuthority{}, ErrForbidden
			}
			return PlanningAuthority{Scope: Scope{Global: true}, Window: collectionTestWindow()}, nil
		},
	})
	if !errors.Is(err, ErrForbidden) || out.Explanation != nil || checks != 3 || calls != 1 {
		t.Fatalf("provider reply was accepted after permission revocation: %+v %v", out, err)
	}
}

func TestConsoleExplanationQueryStaysInScope(t *testing.T) {
	for _, tc := range []struct {
		name, question, args string
		queries              bool
	}{
		{"asks to requery", "为什么都是未上报？请重新查询。", `{"action":"list","inherit_previous":true}`, true},
		{"no query intent", "为什么都是未上报？", `{"action":"list","inherit_previous":true}`, false},
		{"negated repeat", "为什么都是未上报？无需重新查询。", `{"action":"list","inherit_previous":true}`, false},
		{"replaces filter", "为什么都是未上报？请重新查询。", `{"action":"list","inherit_previous":true,"status":"offline"}`, false},
		{"drops scope", "为什么都是未上报？请重新查询。", `{"action":"list","inherit_previous":false}`, false},
		{"invents a selector", "为什么都是未上报？请重新查询。", `{"action":"list","inherit_previous":true,"device_id":"synthetic-device"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filter := Filter{"status", "eq", "online"}
			calls := 0
			caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				calls++
				return syntheticToolReply(queryDevicesTool, tc.args), nil
			})
			out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{
				Input: tc.question, UseThreadContext: true, Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, Window: collectionTestWindow(filter)}, nil
				},
			})
			if err != nil || calls != 1 || !slices.Equal(out.ContextOrdinals, []int64{2}) || !out.UsesCollection {
				t.Fatalf("unexpected explanation planning: %+v, %v", out, err)
			}
			if tc.queries {
				if out.Query.Action != List || !slices.Equal(out.Query.Filters, []Filter{filter}) || out.Explanation != nil {
					t.Fatalf("repeat query did not preserve its scope: %+v", out)
				}
			} else if out.Query.DatasetID != "" || out.Explanation == nil || out.Explanation.Route != "safe_fallback" {
				t.Fatalf("unbound query reached execution: %+v", out)
			}
		})
	}
}

func TestCollectionWireProjectionOmitsPrivateSelectors(t *testing.T) {
	shown, hasMore := int64(2), false
	w := ContextWindow{{
		Ordinal: 1, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List,
		DeviceIDs:    []string{"PRIVATE_DEVICE_A", "PRIVATE_DEVICE_B"},
		Query:        &Query{Filters: []Filter{{"name", "contains", "PRIVATE_INPUT"}}},
		Organization: &Organization{ProjectID: "PRIVATE_ORGANIZATION"},
		Summary:      &CollectionSummary{Version: 1, Total: 2, Shown: &shown, Limit: 20, HasMore: &hasMore},
	}}
	raw, err := w.ModelJSON()
	if err != nil || strings.Contains(string(raw), "PRIVATE") || !strings.Contains(string(raw), `"shown":2`) ||
		len(raw) > MaxCollectionContextBytes+2 {
		t.Fatalf("unsafe wire output: %s %v", raw, err)
	}
	w[0].Filters = []Filter{{"platform", "eq", "linux"}, {"platform", "eq", "android"}}
	if _, err := w.ModelJSON(); !errors.Is(err, ErrPlanningContextChanged) {
		t.Fatalf("ambiguous context filters permitted: %v", err)
	}
}
