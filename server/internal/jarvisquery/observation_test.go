package jarvisquery

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
)

func TestObservationV1PhraseProjection(t *testing.T) {
	const canary = "canary_private_device_761"
	for _, tc := range []struct{ input, phrase, key string }{
		{"设备名称「" + canary + "」 组织「从未公开的组织」 为什么未上报？", "<ORG> 范围内的 <DEVICE> 为什么没有系统平台", "platform_unknown:device:org"},
		{"为什么在线为 ０？ " + canary + " private@example.test", "为什么在线为 <NUMBER>", "online_zero"},
		{"什么设备不算在统计范围内？", "哪些设备不计入统计范围", "scope_exclusion"},
		{"完全未知的请求 " + canary + " https://private.example.test/secret", "", "unclassified"},
	} {
		o := (ObservationV1{Version: 1, DecisionRoute: "model_b", DeliveryRoute: "model_b"}).WithQuestion(tc.input)
		phrase, ok := ObservationPhrase(o.PhraseKey, o.PhraseVersion)
		if !o.Valid() || !ok || o.PhraseKey != tc.key || phrase != tc.phrase {
			t.Fatalf("unexpected phrase projection: %+v %q", o, phrase)
		}
		raw, err := json.Marshal(o)
		if err != nil || strings.Contains(string(raw), canary) || strings.Contains(string(raw), "公开的组织") ||
			strings.Contains(phrase, "private") || strings.Contains(string(raw), "private.example.test") {
			t.Fatalf("telemetry contains discarded input: %s %q", raw, phrase)
		}
	}
	for _, key := range []string{canary, "online_zero:unknown", "online_zero:", "online_zero:<script>"} {
		if _, ok := ObservationPhrase(key, 1); ok {
			t.Errorf("unexpectedly accepted a phrase bypass: %q", key)
		}
	}
	o := (ObservationV1{Version: 1, DecisionRoute: "template_a", DeliveryRoute: "template_a"}).WithQuestion("为什么未上报？")
	if o.PhraseKey != "" || !o.Valid() || (PlannerAudit{}) != (PlannerAudit{}) {
		t.Fatalf("structured route collected a phrase or audit lost comparability: %+v", o)
	}
}

func TestPlannerObservationExplanationRoutes(t *testing.T) {
	for _, tc := range []struct {
		name, question, tool, argument             string
		decision, delivery, guard, template, first string
	}{
		{"A", "为什么都是未上报？", deviceExplanationTemplateTool, `{"template_id":"platform_unknown","focus":"unknown_platform"}`, "template_a", "template_a", "", "platform_unknown", "ok"},
		{"B", "设备归类口径是什么意思？", deviceExplanationGroundedTool, `{"text":"这个分类包含没有填写平台的设备。"}`, "model_b", "model_b", "", "", "ok"},
		{"B selected A delivered", "为什么都是未上报？", deviceExplanationGroundedTool, `{"text":"这个分类包含没有填写平台的设备。"}`, "model_b", "template_a", "", "platform_unknown", "ok"},
		{"guarded B", "设备归类口径是什么意思？", deviceExplanationGroundedTool, `{"text":"有 45 台。"}`, "model_b", "safe_fallback", "number_mismatch", "", "rejected"},
		{"malformed B", "设备归类口径是什么意思？", deviceExplanationGroundedTool, `{"text":"分类由平台字段决定。","source":"canary_private_751"}`, "model_b", "safe_fallback", "invalid_envelope", "", "rejected"},
		{"inapplicable template", "为什么都是未上报？", deviceExplanationTemplateTool, `{"template_id":"online_zero","focus":"zero_online"}`, "template_a", "safe_fallback", "template_inapplicable", "", "rejected"},
		{"rules fallback", "为什么都是未上报？", "", "", "rule_fallback", "safe_fallback", "", "", "not_called"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var caller ToolCaller
			if tc.tool != "" {
				caller = ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
					reply := syntheticToolReply(tc.tool, tc.argument)
					reply.UsageReported = true // Explicit provider zero is distinct from no call.
					return reply, nil
				})
			}
			out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{Input: tc.question, UseThreadContext: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, Window: collectionTestWindow(), ContextSkipped: 2}, nil
				},
			})
			o := out.Observation()
			if err != nil || !out.PlannerAudit.Valid() || !o.Valid() || o.DecisionRoute != tc.decision ||
				o.DeliveryRoute != tc.delivery || o.GuardCode != tc.guard || o.TemplateID != tc.template || o.FirstAnswer != tc.first ||
				o.ContextBinding != "collection_explain" || o.ContextTurns != 1 || o.ContextBytes == 0 || o.RetrievalCode != "not_requested" ||
				o.ContextSkipped != 2 || o.AuthorityChecks != 1+2*out.ModelCalls || o.UsageReported != (out.ModelCalls != 0) || o.RulesVersion != 1 {
				t.Fatalf("unexpected routes or diagnostics: %+v %v", o, err)
			}
			if (o.PhraseKey != "") != (tc.decision != "template_a" || tc.delivery == "safe_fallback") {
				t.Fatalf("unexpected phrase eligibility: %+v", o)
			}
			data, err := json.Marshal(o)
			if err != nil || strings.Contains(string(data), "canary_private") {
				t.Fatalf("observer leaked rejected material: %s %v", data, err)
			}
		})
	}
}

func TestPlannerObservationPreflightAndContextBlock(t *testing.T) {
	for _, tc := range []struct {
		question, storeReason, preflight, contextBlock string
		window                                         ContextWindow
	}{
		{"为什么都是未上报？", "", "pass", "no_anchor", nil},
		{"为什么都是未上报？", "authz_version_changed", "pass", "authz_version_changed", nil},
		{"第一台设备", "", "ambiguous_target", "aggregate_position", collectionTestWindow()},
		{"昨天在线设备和今天的对比", "", "historical_trend", "none", nil},
		{"它们", "", "ambiguous_target", "ambiguous_ref", collectionTestWindow()},
	} {
		caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
			t.Fatalf("preflight unexpectedly called model for %q", tc.question)
			return ToolReply{}, nil
		})
		out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{Input: tc.question, UseThreadContext: true,
			Refresh: func(context.Context) (PlanningAuthority, error) {
				return PlanningAuthority{Scope: Scope{Global: true}, Window: tc.window, ContextBlock: tc.storeReason}, nil
			},
		})
		o := out.Observation()
		if !errors.Is(err, ErrUnplannable) || !o.Valid() || o.PreflightCode != tc.preflight || o.ContextBlock != tc.contextBlock ||
			o.FirstAnswer != "not_called" || o.AuthorityChecks != 1 || o.DeliveryRoute != "reject" {
			t.Fatalf("unexpected preflight for %q: %+v %v", tc.question, o, err)
		}
	}
}

func TestPlannerObservationSearchAndRepair(t *testing.T) {
	calls := 0
	planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		calls++
		switch calls {
		case 1:
			return syntheticToolReply(searchDatasetTool, `{"query":"在线设备"}`), nil
		case 2:
			return syntheticToolReply(queryDevicesTool, `{"action":"list","invalid_field":"canary_private_argument"}`), nil
		default:
			return syntheticToolReply(queryDevicesTool, `{"action":"list","status":"online"}`), nil
		}
	}), NewBM25FallbackRetriever("configuration_failed"))
	out, err := planner.Plan(t.Context(), PlanInput{Input: "列出在线设备", Scope: Scope{Global: true}, AllowRelease: true})
	o := out.Observation()
	if err != nil || !out.PlannerAudit.Valid() || !o.Valid() || o.DecisionRoute != "query" || o.DeliveryRoute != "query" ||
		o.FirstAnswer != "ok" || o.RepairResult != "recovered" || o.RetrievalCode != "bm25_only" ||
		o.RetrievalDetail != "configuration_failed" || calls != 3 || out.SearchCalls != 1 || out.RepairAttempts != 1 || o.PhraseKey != "" {
		t.Fatalf("unexpected search or repair telemetry: %+v %+v %v", o, out.PlannerAudit, err)
	}
}

func TestPlannerAuditValidatesObservationAndExplanationBudget(t *testing.T) {
	legacy := PlannerAudit{Source: PlannerModel, FallbackReason: NoFallback, ModelCalls: 2, RepairAttempts: 1}
	if !legacy.Valid() {
		t.Fatal("legacy audit was rejected")
	}
	var roundTrip PlannerAudit
	data, err := json.Marshal(legacy)
	if err != nil || json.Unmarshal(data, &roundTrip) != nil || roundTrip != legacy || !roundTrip.Valid() {
		t.Fatalf("legacy audit changed on round trip: %s", data)
	}

	explained := PlannerAudit{Source: PlannerModel, FallbackReason: NoFallback, DatasetID: DatasetDevices,
		ModelCalls: 1, QueryCalls: 1, observation: ObservationV1{Version: 1, DecisionRoute: "model_b", DeliveryRoute: "safe_fallback"}}
	if !explained.Valid() {
		t.Fatal("valid one-call explanation was rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*PlannerAudit)
	}{
		{"unknown observer payload", func(a *PlannerAudit) { a.observation.RetrievalCode = "malformed" }},
		{"nonzero unversioned payload", func(a *PlannerAudit) { a.observation.Version = 0 }},
		{"second call", func(a *PlannerAudit) { a.ModelCalls++; a.RepairAttempts++ }},
		{"search counted as sole call", func(a *PlannerAudit) { a.QueryCalls--; a.SearchCalls++ }},
		{"repeat issued during explanation mode", func(a *PlannerAudit) {
			a.observation.DecisionRoute, a.observation.DeliveryRoute = "query", "query"
			a.observation.ContextBinding = "collection_explain"
			a.ModelCalls++
			a.SearchCalls++
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := explained
			tc.mutate(&a)
			if a.Valid() {
				t.Fatalf("accepted invalid planner audit: %+v", a)
			}
		})
	}
}

func TestPlannerObservationDistinguishesStructuredFallback(t *testing.T) {
	in := PlanInput{Input: "在线有多少台设备？", Scope: Scope{Global: true}}
	noProvider, err := NewConsolePlanner(nil).Plan(t.Context(), in)
	o := noProvider.Observation()
	if err != nil || !noProvider.PlannerAudit.Valid() || o.DecisionRoute != "query" || o.DeliveryRoute != "query" || o.PhraseKey != "" {
		t.Fatalf("ordinary local query counted as fallback: %+v %v", o, err)
	}
	provider := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		return ToolReply{}, errors.New("canary_private_provider_error")
	})
	fallback, err := NewConsolePlanner(provider).Plan(t.Context(), in)
	o = fallback.Observation()
	if err != nil || fallback.Query.Action != Aggregate || fallback.ModelCalls != 1 || !fallback.PlannerAudit.Valid() ||
		o.DecisionRoute != "rule_fallback" || o.DeliveryRoute != "query" || o.FirstAnswer != "transport_error" || o.PhraseKey == "" {
		t.Fatalf("genuine structured fallback was misclassified: %+v %v", o, err)
	}
}

func TestPlannerObservationSourceLostAfterProvider(t *testing.T) {
	checks := 0
	planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		return syntheticToolReply(deviceExplanationTemplateTool, `{"template_id":"platform_unknown","focus":"unknown_platform"}`), nil
	}))
	out, err := planner.Plan(t.Context(), PlanInput{Input: "为什么都是未上报？", UseThreadContext: true,
		Refresh: func(context.Context) (PlanningAuthority, error) {
			checks++
			if checks == 3 {
				return PlanningAuthority{Scope: Scope{Global: true}, ContextBlock: "authz_version_changed"}, nil
			}
			return PlanningAuthority{Scope: Scope{Global: true}, Window: collectionTestWindow()}, nil
		},
	})
	o := out.Observation()
	if !errors.Is(err, ErrPlanningContextChanged) || out.Explanation != nil || !o.Valid() || o.DecisionRoute != "template_a" ||
		o.DeliveryRoute != "reject" || o.TemplateID != "" || o.GuardCode != "source_lost" || o.ContextBlock != "authz_version_changed" ||
		o.AuthorityChecks != 3 || out.ModelCalls != 1 {
		t.Fatalf("lost source reached delivery or erased its decision: %+v %v", o, err)
	}
}

func TestProviderUsageDistinguishesExplicitZeroFromMissing(t *testing.T) {
	const response = `{"choices":[{"finish_reason":"tool_calls","message":{"role":"assistant","tool_calls":[{"id":"call","type":"function","function":{"name":"query_devices_current","arguments":"{}"}}]}}]`
	for _, tc := range []struct {
		suffix   string
		hasUsage bool
	}{
		{`}`, false},
		{`,"usage":{"prompt_tokens":0,"completion_tokens":0,"total_tokens":0}}`, true},
	} {
		reply, err := decodeToolReply([]byte(response + tc.suffix))
		if err != nil || reply.UsageReported != tc.hasUsage || reply.Usage != (TokenUsage{}) {
			t.Fatalf("incorrect usage presence: %+v %v", reply, err)
		}
	}
}

func TestHybridRetrieverDiagnostics(t *testing.T) {
	catalog := []CatalogEntry{{ID: DatasetDevices, Version: DatasetVersion, Description: "设备"}}
	for _, tc := range []struct {
		code  string
		embed EmbedderFunc
	}{
		{"hybrid_hit", func(context.Context, []string) ([][]float64, error) { return [][]float64{{1, 0}}, nil }},
		{"below_floor", func(context.Context, []string) ([][]float64, error) { return [][]float64{{0, 1}}, nil }},
		{"embed_invalid", func(context.Context, []string) ([][]float64, error) { return [][]float64{{math.NaN(), 0}}, nil }},
		{"embed_invalid", func(context.Context, []string) ([][]float64, error) { return nil, errInvalidEmbedding }},
		{"embed_error", func(context.Context, []string) ([][]float64, error) {
			return nil, errors.New("canary_private_embed_error")
		}},
		{"embed_timeout", func(ctx context.Context, _ []string) ([][]float64, error) { <-ctx.Done(); return nil, ctx.Err() }},
	} {
		t.Run(tc.code, func(t *testing.T) {
			r := HybridRetriever{embedder: tc.embed, dimension: 2, vectors: map[catalogVectorKey][]float64{embeddingCatalogKey(catalog[0]): {1, 0}}}
			_, d, err := r.SearchWithDiagnostics(t.Context(), "设备", catalog)
			if err != nil || d.Code != tc.code || !d.EmbeddingCalled || d.Detail != "" || d.LatencyMS < d.EmbeddingMS ||
				tc.code == "embed_timeout" && d.EmbeddingMS < 150 {
				t.Fatalf("unexpected diagnostic: %+v %v", d, err)
			}
		})
	}
	r := HybridRetriever{}
	if _, d, err := r.SearchWithDiagnostics(t.Context(), "设备", catalog); err != nil || d.Code != "bm25_only" || d.Detail != "embedding_disabled" {
		t.Fatalf("expected diagnosed lexical-only route: %+v %v", d, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, d, err := r.SearchWithDiagnostics(ctx, "设备", catalog); !errors.Is(err, context.Canceled) || d.Code != "canceled" || d.EmbeddingCalled {
		t.Fatalf("parent cancellation was swallowed: %+v %v", d, err)
	}
}

type malformedDiagnosticRetriever struct{ BM25 }

func (r malformedDiagnosticRetriever) SearchWithDiagnostics(ctx context.Context, query string, catalog []CatalogEntry) ([]Match, RetrievalDiagnostics, error) {
	matches, err := r.Search(ctx, query, catalog)
	return matches, RetrievalDiagnostics{Code: "canary_private_code", Detail: "canary_private_detail"}, err
}

func TestMalformedRetrievalDiagnosticDoesNotChangeQueryOrLeak(t *testing.T) {
	out, err := NewConsolePlanner(nil, malformedDiagnosticRetriever{}).Plan(t.Context(), PlanInput{
		Input: "在线有多少台设备？", Scope: Scope{Global: true},
	})
	o := out.Observation()
	data, marshalErr := json.Marshal(o)
	if err != nil || out.Query.Action != Aggregate || o.Valid() || out.PlannerAudit.Valid() || marshalErr != nil || strings.Contains(string(data), "canary_private") {
		t.Fatalf("malformed observation affected a query or was exposed: %+v %s %v", out.Query, data, err)
	}
}

func TestObservationPhraseV2Compatibility(t *testing.T) {
	if observationPhrasesErr != nil {
		t.Fatal(observationPhrasesErr)
	}
	v1, v2 := ObservationPhraseKeys(1), ObservationPhraseKeys(2)
	if len(v1) != 36 || len(v2) != 56 || len(ObservationPhraseKeys(3)) != 0 {
		t.Fatalf("unexpected vocabulary counts: %d %d", len(v1), len(v2))
	}
	for _, key := range v1 {
		old, oldOK := ObservationPhrase(key, 1)
		current, currentOK := ObservationPhrase(key, 2)
		if !oldOK || !currentOK || current != old {
			t.Fatalf("legacy label changed for %s: %q %q", key, old, current)
		}
	}
	for _, tc := range []struct{ question, key string }{
		{"为什么设备心跳超时？", "heartbeat_policy"},
		{"怎么解释设备状态分布？", "status_distribution"},
		{"这批设备的平台占比是什么口径？", "platform_distribution"},
		{"设备结果是什么时候的快照？", "result_freshness"},
		{"设备列表分页是什么口径？", "list_pagination"},
		{"请重启设备处理心跳超时", "monitoring_operation"},
		{"昨天的状态分布有何变化", "historical_trend"},
	} {
		observation := (ObservationV1{Version: 1, DecisionRoute: "model_b", DeliveryRoute: "model_b"}).WithQuestion(tc.question)
		if observation.PhraseVersion != 2 || observation.PhraseKey != tc.key || !observation.Valid() {
			t.Fatalf("wrong V2 bucket %s: %+v", tc.key, observation)
		}
	}
	if _, ok := ObservationPhrase("list_pagination", 1); ok {
		t.Fatal("an added theme was accepted as a historical V1 key")
	}
	legacy := ObservationV1{Version: 1, PhraseKey: "platform_unknown:org", PhraseVersion: 1, DecisionRoute: "model_b", DeliveryRoute: "model_b"}
	if updated := legacy.WithQuestion("解释设备状态分布"); !updated.Valid() || updated != legacy {
		t.Fatal("resolving historical data rewrote the legacy key")
	}
	for _, value := range []string{"", "summary", "list", "none"} {
		legacy.PreviousCardContext = value
		if !legacy.Valid() {
			t.Fatalf("valid fixed context rejected: %q", value)
		}
	}
	legacy.PreviousCardContext = "synthetic-private-context-0123"
	if legacy.Valid() {
		t.Fatal("private or unknown previous-card context accepted")
	}
}
