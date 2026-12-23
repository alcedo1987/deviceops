package jarvisquery

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const MaxObservationBytes = 1024

// ObservationV1 is private turn telemetry. Every string is a closed enum or
// a versioned phrase key. It is deliberately comparable and carries no text,
// actor, source ordinal, tool payload, model identity, or provider error.
type ObservationV1 struct {
	Version             int    `json:"v"`
	PreflightCode       string `json:"preflight_code,omitempty"`
	ContextBinding      string `json:"context_binding,omitempty"`
	ContextBlock        string `json:"context_block,omitempty"`
	ContextTurns        int    `json:"context_turns,omitempty"`
	ContextBytes        int    `json:"context_bytes,omitempty"`
	ContextSkipped      int    `json:"context_skipped,omitempty"`
	AuthorityChecks     int    `json:"authority_checks,omitempty"`
	AuthorityMS         int    `json:"authority_ms,omitempty"`
	RetrievalCode       string `json:"retrieval_code,omitempty"`
	RetrievalDetail     string `json:"retrieval_detail,omitempty"`
	RetrievalMS         int    `json:"retrieval_ms,omitempty"`
	EmbeddingMS         int    `json:"embedding_ms,omitempty"`
	EmbeddingCalled     bool   `json:"embedding_called,omitempty"`
	FirstAnswer         string `json:"first_answer,omitempty"`
	RepairResult        string `json:"repair_result,omitempty"`
	PlanningMS          int    `json:"planning_ms,omitempty"`
	ProviderMS          int    `json:"provider_ms,omitempty"`
	UsageReported       bool   `json:"usage_reported,omitempty"`
	PromptTokens        int    `json:"prompt_tokens,omitempty"`
	CompletionTokens    int    `json:"completion_tokens,omitempty"`
	TotalTokens         int    `json:"total_tokens,omitempty"`
	DecisionRoute       string `json:"decision_route,omitempty"`
	DeliveryRoute       string `json:"delivery_route,omitempty"`
	TemplateID          string `json:"template_id,omitempty"`
	RulesVersion        int    `json:"rules_version,omitempty"`
	GuardCode           string `json:"guard_code,omitempty"`
	PhraseVersion       int    `json:"phrase_version,omitempty"`
	PreviousCardContext string `json:"previous_card_context,omitempty"`
	PhraseKey           string `json:"phrase_key,omitempty"`
	FeedbackEligible    bool   `json:"feedback_eligible,omitempty"`
}

func (o ObservationV1) Valid() bool {
	if o.Version != 1 || o.RulesVersion < 0 || o.RulesVersion > 1 ||
		!optionalEnum(o.PreflightCode, "pass", "invalid_input", "invalid_entity_slot", "historical_trend", "cross_dataset", "unsupported_filter", "monitoring_operation", "permission_denied", "remote_forbidden", "ambiguous_target", "missing_device", "collection_conflict", "clarification_required") ||
		!optionalEnum(o.ContextBinding, "none", "collection_refine", "collection_list", "collection_explain", "single_device", "release_task", "blocked") ||
		!validObservationContextBlock(o.ContextBlock) ||
		!optionalEnum(o.PreviousCardContext, "summary", "list", "none") ||
		!validObservationRetrieval(o.RetrievalCode, o.RetrievalDetail) ||
		!optionalEnum(o.FirstAnswer, "not_called", "ok", "rejected", "transport_error") ||
		!optionalEnum(o.RepairResult, "not_attempted", "recovered", "failed") ||
		!optionalEnum(o.DecisionRoute, "query", "template_a", "model_b", "reject", "rule_fallback") ||
		!optionalEnum(o.DeliveryRoute, "query", "template_a", "model_b", "safe_fallback", "reject", "interrupted") ||
		(o.TemplateID != "" && !IsPublishedDeviceTemplateID(o.TemplateID)) ||
		!optionalEnum(o.GuardCode, ExplanationNumberMismatch, ExplanationEntityDenied, ExplanationIntentDenied, ExplanationFormatInvalid, "invalid_envelope", "template_inapplicable", "source_lost") ||
		o.ContextTurns < 0 || o.ContextTurns > MaxContextTurns || o.ContextBytes < 0 || o.ContextBytes > MaxContextBytes ||
		o.ContextSkipped < 0 || o.ContextSkipped > 128 || o.AuthorityChecks < 0 || o.AuthorityChecks > 8 ||
		!o.UsageReported && (o.PromptTokens != 0 || o.CompletionTokens != 0 || o.TotalTokens != 0) {
		return false
	}
	for _, ms := range []int{o.AuthorityMS, o.RetrievalMS, o.EmbeddingMS, o.PlanningMS, o.ProviderMS} {
		if ms < 0 || ms > 60_000 {
			return false
		}
	}
	for _, tokens := range []int{o.PromptTokens, o.CompletionTokens, o.TotalTokens} {
		if tokens < 0 || tokens > 3_000_000 {
			return false
		}
	}
	if o.PhraseKey != "" || o.PhraseVersion != 0 {
		if !o.capturesQuestion() {
			return false
		}
		if _, ok := ObservationPhrase(o.PhraseKey, o.PhraseVersion); !ok {
			return false
		}
	}
	data, err := json.Marshal(o)
	return err == nil && len(data) <= MaxObservationBytes
}

func optionalEnum(value string, allowed ...string) bool {
	return value == "" || slices.Contains(allowed, value)
}

func validObservationContextBlock(value string) bool {
	return optionalEnum(value, "none", "no_anchor", "ambiguous_ref", "no_legacy_proof", "aggregate_position", "truncated_position", "draft_barrier", "failed_turn_barrier", "clarification_barrier", "lineage_budget", "context_bytes", "scope_changed", "organization_denied", "authz_version_changed", "authority_unavailable")
}

func validObservationRetrieval(code, detail string) bool {
	return optionalEnum(code, "hybrid_hit", "embed_timeout", "embed_error", "embed_invalid", "below_floor", "bm25_only", "canceled", "not_requested") &&
		(detail == "" || code == "bm25_only" && optionalEnum(detail, "embedding_disabled", "configuration_failed", "no_authorized_index", "input_out_of_bounds", "legacy_retriever"))
}

func (o ObservationV1) capturesQuestion() bool {
	return o.DecisionRoute == "model_b" || o.DecisionRoute == "rule_fallback" || o.DeliveryRoute == "reject" ||
		o.DeliveryRoute == "safe_fallback" || o.GuardCode != ""
}

func (o ObservationV1) explanationMode() bool {
	return o.ContextBinding == "collection_explain" || o.RulesVersion != 0 ||
		slices.Contains([]string{"template_a", "model_b"}, o.DecisionRoute) ||
		slices.Contains([]string{"template_a", "model_b", "safe_fallback"}, o.DeliveryRoute)
}

func (o *ObservationV1) finishPlan(in PlanInput, out PlannedQuery, err error) {
	if out.ModelCalls == 0 && o.PreflightCode == "pass" {
		switch {
		case errors.Is(err, ErrRemoteForbidden):
			o.PreflightCode = "remote_forbidden"
		case errors.Is(err, ErrForbidden):
			o.PreflightCode = "permission_denied"
		case out.Clarification != nil:
			o.PreflightCode = "clarification_required"
		default:
			switch out.Rejection {
			case rejectHistoricalTrend:
				o.PreflightCode = "historical_trend"
			case rejectCrossDataset:
				o.PreflightCode = "cross_dataset"
			case rejectUnsupportedFilter:
				o.PreflightCode = "unsupported_filter"
			case rejectMonitoringOperation:
				o.PreflightCode = "monitoring_operation"
			case rejectMissingDevice:
				o.PreflightCode = "missing_device"
			case rejectAmbiguous:
				o.PreflightCode = "ambiguous_target"
			}
		}
	}
	if o.UsageReported {
		o.PromptTokens, o.CompletionTokens, o.TotalTokens = out.Usage.PromptTokens, out.Usage.CompletionTokens, out.Usage.TotalTokens
	}
	switch {
	case err == nil && out.Explanation != nil:
		e := out.Explanation
		o.DecisionRoute, o.DeliveryRoute, o.TemplateID, o.RulesVersion = e.decisionRoute, e.Route, e.templateID, 1
		o.GuardCode = e.observationGuard
	case err == nil && out.Query.DatasetID != "":
		o.DecisionRoute, o.DeliveryRoute = "query", "query"
		if out.Source == PlannerFastPath && out.ModelCalls > 0 &&
			slices.Contains([]string{ModelUnavailable, ModelTimeout, ModelInvalid}, out.FallbackReason) {
			o.DecisionRoute = "rule_fallback"
		}
	case err != nil || out.Rejection != "":
		if o.DecisionRoute == "" {
			o.DecisionRoute = "reject"
		}
		o.DeliveryRoute = "reject"
		o.TemplateID = ""
		if in.question.explain && o.ContextBinding == "blocked" && out.ModelCalls > 0 {
			o.GuardCode = "source_lost"
		}
	}
	if out.RepairAttempts > 0 && (err != nil || out.Rejection != "") {
		o.RepairResult = "failed"
	}
	if o.capturesQuestion() {
		var private []observationEntity
		if binding := in.contextBinding; binding.deviceID != "" {
			private = append(private, observationEntity{value: binding.deviceID, replacement: "device"})
		}
		if in.PreviousOrganization != nil {
			private = append(private, observationEntity{value: in.PreviousOrganization.Name, replacement: "org"})
		}
		if in.Previous != nil {
			for _, f := range in.Previous.Filters {
				if lookupField(f) {
					private = append(private, observationEntity{value: f.Value, replacement: "device"})
				}
			}
		}
		*o = o.withQuestion(in.Input, private)
	}
}

// WithQuestion stores a versioned phrase key. The only recoverable text is
// generated by ObservationPhrase from product-owned phrases and placeholders.
func (o ObservationV1) WithQuestion(text string) ObservationV1 {
	return o.withQuestion(text, nil)
}

type observationEntity struct{ value, replacement string }

var (
	observationQuoted       = regexp.MustCompile(`"[^"\n]*"|'[^'\n]*'|“[^”\n]*”|‘[^’\n]*’|「[^」\n]*」|『[^』\n]*』`)
	observationPrivateToken = regexp.MustCompile(`(?i)https?://\S+|www\.\S+|[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}|\b(?:dev[-_]?\d+|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|\d{1,3}(?:\.\d{1,3}){3}|[0-9]{7,}|[a-z0-9_-]{14,})\b`)
)

func normalizeObservationInput(text string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return -1
		}
		return r
	}, norm.NFKC.String(text))), " "))
}

func (o ObservationV1) withQuestion(text string, private []observationEntity) ObservationV1 {
	if !o.capturesQuestion() || strings.TrimSpace(text) == "" || o.PhraseVersion != 0 {
		return o
	}
	o.PhraseVersion, o.PhraseKey = ObservationPhraseVersion, "unclassified"
	if !utf8.ValidString(text) || len(text) > maxPlanInput {
		return o
	}
	text = normalizeObservationInput(text)
	var intent Intent
	var filters []Filter
	remaining, ok := extractEntities(text, &intent, &filters)
	if !ok {
		return o
	}
	device, org := len(filters) != 0, intent.Organization != ""
	slices.SortStableFunc(private, func(a, b observationEntity) int { return len(b.value) - len(a.value) })
	for _, entity := range private {
		value := normalizeObservationInput(entity.value)
		if value == "" || !strings.Contains(remaining, value) {
			continue
		}
		remaining = strings.ReplaceAll(remaining, value, " ")
		device = device || entity.replacement == "device"
		org = org || entity.replacement == "org"
	}
	remaining = observationQuoted.ReplaceAllString(remaining, " ")
	remaining = observationPrivateToken.ReplaceAllString(remaining, " ")
	remaining = strings.Join(strings.Fields(remaining), "")
	var base string
	switch {
	case mentionsAny(remaining, "不计入", "不算在", "不在范围", "排除", "不包含", "不包括"):
		base = "scope_exclusion"
	case mentionsAny(remaining, "未上报", "未归类", "未知平台", "没有系统平台", "没有平台类型", "没平台"):
		base = "platform_unknown"
	case mentionsAny(remaining, "在线为0", "在线是0", "在线为零", "在线是零", "没有在线设备", "一台都不在线"):
		base = "online_zero"
	case mentionsAny(remaining, "只显示", "只列出", "只返回", "列表截断", "显示全部"):
		base = "list_truncated"
	case mentionsAny(remaining, "昨天", "上周", "历史趋势", "预测", "环比", "同比"):
		base = "historical_trend"
	case mentionsAny(remaining, "故障根因", "整改", "处置", "修复", "重启"):
		base = "monitoring_operation"
	case mentionsAny(remaining, "心跳超时", "心跳阈值", "心跳间隔", "多久算离线"):
		base = "heartbeat_policy"
	case mentionsAny(remaining, "状态分布", "在线占比", "离线占比", "状态分类"):
		base = "status_distribution"
	case mentionsAny(remaining, "平台分布", "平台占比", "系统分布", "系统占比"):
		base = "platform_distribution"
	case mentionsAny(remaining, "什么时间的快照", "什么时候的快照", "快照时间", "数据更新时间", "数据时点", "结果新鲜度"):
		base = "result_freshness"
	case mentionsAny(remaining, "设备明细分页", "列表分页", "列表翻页", "明细翻页", "每页条数"):
		base = "list_pagination"
	case mentionsAny(remaining, "平台口径", "平台字段", "平台类型", "系统平台"):
		base = "platform_meaning"
	case mentionsAny(remaining, "心跳", "在线", "离线"):
		base = "status_meaning"
	case mentionsAny(remaining, "统计口径", "范围", "计入", "算在"):
		base = "collection_scope"
	default:
		return o
	}
	if device {
		base += ":device"
	}
	if org {
		base += ":org"
	}
	if _, valid := ObservationPhrase(base, o.PhraseVersion); valid {
		o.PhraseKey = base
	}
	return o
}
