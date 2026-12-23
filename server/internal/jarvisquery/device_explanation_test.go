package jarvisquery

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func explanationTestAnchor(summary *CollectionSummary, action string, filters ...Filter) ContextTurn {
	return ContextTurn{Ordinal: 2, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: action, Summary: summary,
		Query: &Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: action, Filters: filters}}
}

func TestDeviceCollectionSummary(t *testing.T) {
	shown, more := int64(20), true
	list := CollectionSummary{Version: 1, Total: 39, Shown: &shown, Limit: 20, HasMore: &more, Truncation: TruncationQueryLimit}
	if !list.Valid(List) || list.Valid(Aggregate) || !reflect.DeepEqual(&list, list.Clone()) {
		t.Fatalf("valid final list was rejected: %+v", list)
	}
	for _, tc := range []struct {
		name        string
		mutate      func(*CollectionSummary)
		wantValid   bool
		recommendID string
	}{
		{"more after query limit", func(s *CollectionSummary) {}, true, RecommendationDeviceListMore},
		{"byte limit only", func(s *CollectionSummary) { s.Limit = 50; s.Truncation = TruncationPayloadBudget }, true, ""},
		{"both limits", func(s *CollectionSummary) { *s.Shown = 19; s.Truncation = TruncationBoth }, true, ""},
		{"old list with no recorded cause", func(s *CollectionSummary) { s.Truncation = "" }, true, ""},
		{"wrong cause", func(s *CollectionSummary) { s.Truncation = TruncationPayloadBudget }, false, ""},
		{"wrong total", func(s *CollectionSummary) { s.Total = 19 }, false, ""},
		{"wrong shown", func(s *CollectionSummary) { *s.Shown = 21 }, false, ""},
		{"wrong has more", func(s *CollectionSummary) { *s.HasMore = false }, false, ""},
		{"group from partial list", func(s *CollectionSummary) { s.Platform = map[string]int64{"unknown": 39} }, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := list.Clone()
			tc.mutate(value)
			if value.Valid(List) != tc.wantValid {
				t.Fatalf("summary validity = %v, want %v", value.Valid(List), tc.wantValid)
			}
			got := ProjectDeviceRecommendations(explanationTestAnchor(value, List))
			if slices.ContainsFunc(got, func(action DeviceRecommendation) bool { return action.ID == RecommendationDeviceListMore }) != (tc.recommendID != "") {
				t.Fatalf("list more recommendation: %+v", got)
			}
		})
	}
	aggregate := &CollectionSummary{Version: 1, Total: 39, Platform: map[string]int64{"unknown": 39}}
	if !aggregate.Valid(Aggregate) {
		t.Fatalf("Aggregate larger than device ID evidence cap was rejected: %+v", aggregate)
	}
	clone := aggregate.Clone()
	clone.Platform["unknown"] = 38
	if clone.Valid(Aggregate) || !aggregate.Valid(Aggregate) {
		t.Fatal("aggregate buckets must be independently cloned and sum to total")
	}
	clone.Platform = map[string]int64{"synthetic_private_label": 39}
	if clone.Valid(Aggregate) {
		t.Fatal("unrecognized group entered summary")
	}
	for _, field := range []string{"device_id", "name"} {
		if got := ProjectDeviceRecommendations(explanationTestAnchor(aggregate, Aggregate, Filter{field, "eq", "synthetic"})); len(got) != 0 {
			t.Fatalf("%s filter should forbid recommendations: %+v", field, got)
		}
	}
}

func TestEligibleDeviceCollectionQuery(t *testing.T) {
	for _, tc := range []struct {
		name, action string
		filters      []Filter
		want         bool
	}{
		{"unfiltered list", List, nil, true},
		{"unfiltered aggregate", Aggregate, nil, true},
		{"non-collection action", Lookup, nil, false},
		{"platform aggregate", Aggregate, []Filter{{"platform", "eq", "linux"}}, true},
		{"exact name list", List, []Filter{{"name", "eq", "synthetic"}}, true},
		{"partial name list", List, []Filter{{"name", "contains", "synthetic"}}, true},
		{"name aggregate", Aggregate, []Filter{{"name", "eq", "synthetic"}}, false},
		{"direct device list", List, []Filter{{"device_id", "eq", "DEV-0"}}, false},
		{"direct device aggregate", Aggregate, []Filter{{"device_id", "eq", "DEV-0"}}, false},
		{"mixed filters with direct device", List, []Filter{{"name", "contains", "synthetic"}, {"device_id", "eq", "DEV-0"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := EligibleDeviceCollectionQuery(tc.action, tc.filters); got != tc.want {
				t.Fatalf("eligible = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDeviceExplanationNamedListRecommendations(t *testing.T) {
	const privateName = "SYNTHETIC_PRIVATE_NAME"
	shown, more := int64(DefaultLimit), true
	list := &CollectionSummary{Version: 1, Total: 67, Shown: &shown, Limit: DefaultLimit, HasMore: &more, Truncation: TruncationQueryLimit}
	for _, operator := range []string{"eq", "contains"} {
		t.Run(operator, func(t *testing.T) {
			turn := explanationTestAnchor(list, List, Filter{"name", operator, privateName})
			if !explanationAnchorValid(turn) {
				t.Fatal("name-filtered list should supply a summary")
			}
			window, err := (ContextWindow{turn}).ModelJSON()
			if err != nil || strings.Contains(string(window), privateName) {
				t.Fatal("name must remain outside the model context")
			}
			tools, err := json.Marshal(deviceExplanationTools(turn))
			if err != nil || !strings.Contains(string(tools), deviceExplanationTemplateTool) || strings.Contains(string(tools), privateName) ||
				strings.Contains(deviceExplanationInstructions(turn), privateName) {
				t.Fatal("only the list summary may inform the explanation tools")
			}
			want := []DeviceRecommendation{{ID: RecommendationDeviceListMore, Label: DeviceRecommendationLabel(RecommendationDeviceListMore)}}
			if got := ProjectDeviceRecommendations(turn); !slices.Equal(got, want) {
				t.Fatalf("recommendations = %+v, want %+v", got, want)
			}
			got := resolveDeviceExplanation(turn, "为什么只显示 20 条？", deviceExplanationTemplateTool, `{"template_id":"list_truncated","focus":"truncated_list"}`)
			if got == nil || got.Route != "template_a" || !slices.Equal(got.Recommendations, want) || strings.Contains(got.Message, privateName) {
				t.Fatalf("name-filtered list explanation = %+v", got)
			}
		})
	}
	for _, tc := range []struct {
		name    string
		summary *CollectionSummary
	}{
		{"complete list", &CollectionSummary{Version: 1, Total: 20, Shown: new(int64(20)), Limit: 20, HasMore: new(false)}},
		{"already at max", &CollectionSummary{Version: 1, Total: 67, Shown: new(int64(MaxLimit)), Limit: MaxLimit, HasMore: &more, Truncation: TruncationQueryLimit}},
		{"payload budget", &CollectionSummary{Version: 1, Total: 25, Shown: &shown, Limit: MaxLimit, HasMore: &more, Truncation: TruncationPayloadBudget}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			turn := explanationTestAnchor(tc.summary, List, Filter{"name", "contains", privateName})
			if !explanationAnchorValid(turn) || len(ProjectDeviceRecommendations(turn)) != 0 {
				t.Fatalf("list should provide a summary and no recommendations: %+v", tc.summary)
			}
		})
	}
}

func TestDeviceExplanationEmbeddedContracts(t *testing.T) {
	if deviceExplanationConfigErr != nil {
		t.Fatal(deviceExplanationConfigErr)
	}
	for _, tc := range []struct{ name, templates, rules string }{
		{"unknown field", strings.Replace(deviceTemplateJSON, `"priority":`, `"unexpected":`, 1), deviceRuleJSON},
		{"duplicate field", strings.Replace(deviceTemplateJSON, `"priority": 30`, `"priority": 30, "priority": 20`, 1), deviceRuleJSON},
		{"bad reference", strings.Replace(deviceTemplateJSON, "{unknown}", "{private_name}", 1), deviceRuleJSON},
		{"bad action", strings.Replace(deviceTemplateJSON, RecommendationDeviceList, "unsafe_action", 1), deviceRuleJSON},
		{"bad constant", deviceTemplateJSON, strings.Replace(deviceRuleJSON, `"heartbeat_seconds": 90`, `"heartbeat_seconds": 91`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadDeviceExplanationConfig(tc.templates, tc.rules); err == nil {
				t.Fatal("invalid configuration was accepted")
			}
		})
	}
	anchor := explanationTestAnchor(&CollectionSummary{Version: 1, Total: 39, Platform: map[string]int64{"unknown": 39}}, Aggregate)
	if tools := deviceExplanationTools(anchor); len(tools) != 2 || tools[0].Function.Name != deviceExplanationTemplateTool ||
		tools[1].Function.Name != deviceExplanationGroundedTool {
		t.Fatalf("applicable tools = %+v", tools)
	}
	if prompt := deviceExplanationInstructions(anchor); len(prompt) > explanationInstructionBytes ||
		!strings.Contains(prompt, "90 秒") || strings.Contains(prompt, "50 条") {
		t.Fatalf("applicable rule projection = %q", prompt)
	}
}

func TestDeviceExplanationHardChecks(t *testing.T) {
	aggregate := explanationTestAnchor(&CollectionSummary{Version: 1, Total: 39, Platform: map[string]int64{"unknown": 13, "windows": 26}}, Aggregate)
	zeroOnline := explanationTestAnchor(&CollectionSummary{Version: 1, Total: 0}, Aggregate, Filter{"status", "eq", "online"})
	positiveOnline := explanationTestAnchor(&CollectionSummary{Version: 1, Total: 39, Status: map[string]int64{"online": 9, "offline": 30}}, Aggregate)
	shown, more := int64(20), true
	limitedList := explanationTestAnchor(&CollectionSummary{Version: 1, Total: 39, Shown: &shown, Limit: 20,
		HasMore: &more, Truncation: TruncationQueryLimit}, List)

	for _, tc := range []struct {
		name, body, want string
		anchor           ContextTurn
	}{
		{"natural prose", "这张汇总把空平台字段和无法归类的值放进同一组。只看这张卡还分不出具体是哪一种。", "", aggregate},
		{"Chinese and fullwidth", "上一轮共统计三十九台，未上报或其他有 １３ 台。这组占本次结果的百分之三十三点三。", "", aggregate},
		{"mixed enums", "Windows 有 26 台，占比请看分组。未上报或其他占本轮总数的 33.3%。", "", aggregate},
		{"quoted enum", "这些是“Windows”平台值。", "", aggregate},
		{"definition", "已标记在线且心跳早于 90 秒阈值的设备按离线计。", "", aggregate},
		{"snapshot online share", "上一轮在线率为 23.1%。", "", positiveOnline},
		{"verified zero", "没有一台在线设备。", "", zeroOnline},
		{"verified limit", "由于默认最多 20 条，本轮已显示 20 条。", "", limitedList},
		{"capability limit", "该快照不能用于预测未来趋势。", "", aggregate},
		{"wrong count", "未上报或其他有14台。", ExplanationNumberMismatch, aggregate},
		{"wrong percentage", "未上报或其他占 50%。", ExplanationNumberMismatch, aggregate},
		{"negated equal percentage", "未上报或其他不占 33.3%。", ExplanationNumberMismatch, aggregate},
		{"wrong denominator", "未上报或其他占 Windows 设备的 33.3%。", ExplanationNumberMismatch, aggregate},
		{"unsupported Arabic-Indic digits", "上一轮共统计 ٣٩ 台。", ExplanationNumberMismatch, aggregate},
		{"unsupported fraction", "Windows 占 ⅔。", ExplanationNumberMismatch, aggregate},
		{"approximate count", "上一轮共统计 39 余台。", ExplanationNumberMismatch, aggregate},
		{"wrong unit", "上一轮共统计 39 秒。", ExplanationNumberMismatch, aggregate},
		{"wrong heartbeat threshold", "心跳阈值为 60 秒。", ExplanationNumberMismatch, aggregate},
		{"unobserved group", "上一轮在线设备为39台。", ExplanationNumberMismatch, aggregate},
		{"unobserved zero", "本次范围在线设备为0台。", ExplanationNumberMismatch, aggregate},
		{"wrong observed status", "上一轮在线设备有39台。", ExplanationNumberMismatch, positiveOnline},
		{"wrong zero idiom", "一台都不在线。", ExplanationNumberMismatch, positiveOnline},
		{"negated equal count", "在线设备并非9台。", ExplanationNumberMismatch, positiveOnline},
		{"false universal", "这些设备都是未上报。", ExplanationNumberMismatch, aggregate},
		{"foreign limit cause", "因为单次上限是 50 条，所以本次只显示 20 条。", ExplanationNumberMismatch, limitedList},
		{"unobserved payload cause", "因为返回大小限制，才只显示了 20 条。", ExplanationNumberMismatch, limitedList},
		{"ID in prose", "该分组含 DEV-39。", ExplanationEntityDenied, aggregate},
		{"UUID", "来源是 b27f29bd-0769-4d44-8224-ae4782e3efe5。", ExplanationEntityDenied, aggregate},
		{"long ID", "上一轮包含 A7SF34J5JSS76。", ExplanationEntityDenied, aggregate},
		{"explicit device", "上一轮的设备名称为示例机。", ExplanationEntityDenied, aggregate},
		{"unknown quoted entity", "该分组是“示例专名”。", ExplanationEntityDenied, aggregate},
		{"unknown unquoted org", "示例药房的设备被归入该类。", ExplanationEntityDenied, aggregate},
		{"unknown prefixed org", "组织示例内的设备归入该类。", ExplanationEntityDenied, aggregate},
		{"diagnosis", "离线原因是网络中断。", ExplanationIntentDenied, aggregate},
		{"operation", "请立即重启设备。", ExplanationIntentDenied, aggregate},
		{"instruction after disclaimer", "无法判断故障但建议重启设备。", ExplanationIntentDenied, aggregate},
		{"forecast", "预计下周设备数将上涨。", ExplanationIntentDenied, aggregate},
		{"history", "设备数相比昨天有所减少。", ExplanationIntentDenied, aggregate},
		{"four sentences", "甲。乙。丙。丁。", ExplanationFormatInvalid, aggregate},
		{"line break", "汇总。\n没有其他证据。", ExplanationFormatInvalid, aggregate},
		{"invisible", "汇总\u200b分类。", ExplanationFormatInvalid, aggregate},
		{"invalid UTF8", "汇总\xff分类。", ExplanationFormatInvalid, aggregate},
		{"rune cap", strings.Repeat("设", 201), ExplanationFormatInvalid, aggregate},
		{"byte cap", strings.Repeat("𠮷", 161), ExplanationFormatInvalid, aggregate},
		{"exact byte cap", strings.Repeat("𠮷", 160), "", aggregate},
		{"SQL", "SELECT 1", ExplanationFormatInvalid, aggregate},
		{"HTML", "<b>汇总</b>", ExplanationFormatInvalid, aggregate},
		{"URL", "详见 https://example.test。", ExplanationFormatInvalid, aggregate},
		{"markdown", "|平台|数量|", ExplanationFormatInvalid, aggregate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := checkDeviceExplanation(tc.anchor, tc.body, nil); got != tc.want {
				t.Fatalf("guard code = %q, want %q for %q", got, tc.want, tc.body)
			}
		})
	}
}

func TestDeviceExplanationTemplatesAndFallback(t *testing.T) {
	anchor := explanationTestAnchor(&CollectionSummary{Version: 1, Total: 39, Platform: map[string]int64{"unknown": 39}}, Aggregate)
	template := resolveDeviceExplanation(anchor, "这些设备没有系统平台类型吗？", deviceExplanationTemplateTool, `{"template_id":"platform_unknown","focus":"unknown_platform"}`)
	if template == nil || template.Route != "template_a" || template.SourceOrdinal != anchor.Ordinal ||
		template.GuardCode != "" || !strings.Contains(template.Message, "统计 39 台") || len(template.Recommendations) != 2 {
		t.Fatalf("fixed template = %+v", template)
	}
	grounded := "这张汇总把空平台字段和无法归类的值放进同一组。"
	body, err := json.Marshal(map[string]any{"text": grounded})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, question, tool, args, route, code string
	}{
		{"model natural answer", "unknown 分组和缺失字段如何理解？", deviceExplanationGroundedTool, string(body), "model_b", ""},
		{"strong template priority", "这些设备没有系统平台类型吗？", deviceExplanationGroundedTool, string(body), "template_a", ""},
		{"guard before template", "为什么都是未上报？", deviceExplanationGroundedTool, `{"text":"私有内容 DEV-39"}`, "safe_fallback", ExplanationEntityDenied},
		{"unknown template", "请说明", deviceExplanationTemplateTool, `{"template_id":"online_zero","focus":"zero_online"}`, "safe_fallback", ExplanationFormatInvalid},
		{"null focus", "请说明", deviceExplanationTemplateTool, `{"template_id":"platform_unknown","focus":null}`, "safe_fallback", ExplanationFormatInvalid},
		{"extra member", "请说明", deviceExplanationGroundedTool, `{"text":"私有内容","source_ordinal":1}`, "safe_fallback", ExplanationFormatInvalid},
		{"duplicate member", "请说明", deviceExplanationGroundedTool, `{"text":"私有内容","text":"汇总"}`, "safe_fallback", ExplanationFormatInvalid},
		{"foreign evidence", "请说明", deviceExplanationGroundedTool, `{"text":"私有内容","evidence_refs":["status.online"]}`, "safe_fallback", ExplanationFormatInvalid},
		{"null evidence", "请说明", deviceExplanationGroundedTool, `{"text":"私有内容","evidence_refs":null}`, "safe_fallback", ExplanationFormatInvalid},
		{"provider unavailable", "请说明", "", "", "safe_fallback", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveDeviceExplanation(anchor, tc.question, tc.tool, tc.args)
			if got == nil || got.Route != tc.route || got.GuardCode != tc.code ||
				strings.Contains(got.Message, "私有内容") || got.SourceOrdinal != anchor.Ordinal {
				t.Fatalf("explanation = %+v, want route %q code %q", got, tc.route, tc.code)
			}
			if tc.route == "model_b" && got.Message != grounded {
				t.Fatalf("grounded natural prose changed: %q", got.Message)
			}
		})
	}
}
