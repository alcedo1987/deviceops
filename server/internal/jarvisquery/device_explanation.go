package jarvisquery

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	RecommendationDeviceList          = "device_list"
	RecommendationUnknownPlatformList = "unknown_platform_list"
	RecommendationDeviceListMore      = "device_list_more"
	RecommendationDeviceStatusSummary = "device_status_summary"

	deviceExplanationTemplateTool = "explain_devices_template"
	deviceExplanationGroundedTool = "explain_devices_grounded"
	explanationInstructionBytes   = 2048
	heartbeatOfflineSeconds       = 90

	ExplanationNumberMismatch = "number_mismatch"
	ExplanationEntityDenied   = "entity_not_allowed"
	ExplanationIntentDenied   = "intent_out_of_bounds"
	ExplanationFormatInvalid  = "format_invalid"
)

type DeviceRecommendation struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

type DeviceExplanation struct {
	SourceOrdinal    int64
	Message          string
	Recommendations  []DeviceRecommendation
	Route            string
	GuardCode        string
	decisionRoute    string
	templateID       string
	observationGuard string
}

func IsDeviceRecommendationID(id string) bool { return DeviceRecommendationLabel(id) != "" }

func DeviceRecommendationLabel(id string) string {
	switch id {
	case RecommendationDeviceList:
		return "查看设备明细"
	case RecommendationUnknownPlatformList:
		return "查看未上报或其他设备"
	case RecommendationDeviceListMore:
		return "查看更多设备"
	case RecommendationDeviceStatusSummary:
		return "按设备状态汇总"
	default:
		return ""
	}
}

// ProjectDeviceRecommendations publishes at most two actions from an authorized
// anchor. Execution still reconstructs the query and checks its current authority.
func ProjectDeviceRecommendations(turn ContextTurn) []DeviceRecommendation {
	return selectDeviceRecommendations(turn, []string{
		RecommendationUnknownPlatformList, RecommendationDeviceList,
		RecommendationDeviceListMore, RecommendationDeviceStatusSummary,
	})
}

func selectDeviceRecommendations(turn ContextTurn, orderedIDs []string) []DeviceRecommendation {
	if !explanationAnchorValid(turn) {
		return nil
	}
	query, summary := turn.Query, turn.Summary
	var platform, status string
	nameFiltered := false
	for _, filter := range query.Filters {
		switch filter.Field {
		case "platform":
			platform = filter.Value
		case "status":
			status = filter.Value
		case "name":
			nameFiltered = true
		}
	}
	var recommendations []DeviceRecommendation
	for _, id := range orderedIDs {
		if nameFiltered && id != RecommendationDeviceListMore {
			continue
		}
		var applicable bool
		switch id {
		case RecommendationDeviceList:
			applicable = turn.Action == Aggregate && summary.Total > 0
		case RecommendationUnknownPlatformList:
			applicable = summary.Platform["unknown"] > 0 && (platform == "" || platform == "unknown" && turn.Action != List)
		case RecommendationDeviceListMore:
			applicable = turn.Action == List && summary.Truncation == TruncationQueryLimit && summary.Limit < MaxLimit
		case RecommendationDeviceStatusSummary:
			applicable = summary.Total > 0 && status == "" && !slices.Contains(query.GroupBy, "status")
		}
		if applicable {
			recommendations = append(recommendations, DeviceRecommendation{ID: id, Label: DeviceRecommendationLabel(id)})
			if len(recommendations) == 2 {
				break
			}
		}
	}
	return recommendations
}

func explanationAnchorValid(turn ContextTurn) bool {
	query := turn.Query
	return turn.Ordinal > 0 && turn.DatasetVersion == DatasetVersion && turn.validCollectionSummary() &&
		query != nil && query.DatasetID == turn.DatasetID && query.DatasetVersion == turn.DatasetVersion &&
		query.Action == turn.Action && !query.RemoteSelection && EligibleDeviceCollectionQuery(query.Action, query.Filters)
}

// EligibleDeviceCollectionQuery applies the action and filter part of collection
// eligibility. The caller still checks dataset, query validity, and authority.
func EligibleDeviceCollectionQuery(action string, filters []Filter) bool {
	if action != List && action != Aggregate {
		return false
	}
	return !slices.ContainsFunc(filters, func(filter Filter) bool {
		return filter.Field == "device_id" || filter.Field == "name" && action != List
	})
}

type deviceExplanationTemplate struct {
	ID            string   `json:"id"`
	Version       int      `json:"version"`
	Dataset       string   `json:"dataset"`
	Actions       []string `json:"actions"`
	IntentKey     string   `json:"intent_key"`
	Priority      int      `json:"priority"`
	Matches       []string `json:"matches"`
	Preconditions []string `json:"preconditions"`
	FactSlots     []string `json:"fact_slots"`
	Copy          string   `json:"copy"`
	NextActions   []string `json:"next_action_ids"`
}

type deviceExplanationRule struct {
	FactID      string   `json:"fact_id"`
	Dataset     string   `json:"dataset"`
	Version     int      `json:"version"`
	Actions     []string `json:"actions"`
	Applies     string   `json:"applies"`
	Refs        []string `json:"refs"`
	Units       []string `json:"units"`
	Description string   `json:"description"`
	Forbidden   string   `json:"forbidden"`
	NextActions []string `json:"next_action_ids"`
}

type deviceTemplateConfig struct {
	Version         int                         `json:"version"`
	CatalogRevision int                         `json:"catalog_revision"`
	Templates       []deviceExplanationTemplate `json:"templates"`
}

type deviceRuleConfig struct {
	Version   int                     `json:"version"`
	Rules     []deviceExplanationRule `json:"rules"`
	Constants map[string]int64        `json:"constants"`
}

type deviceExplanationConfig struct {
	revision  int
	templates []deviceExplanationTemplate
	rules     []deviceExplanationRule
	constants map[string]int64
	coverage  map[phraseCoverageKey]JarvisPhraseCoverageEntry
}

//go:embed templates.v1.json
var deviceTemplateJSON string

//go:embed rules.v1.json
var deviceRuleJSON string

var (
	deviceExplanationSettings, deviceExplanationConfigErr = loadJarvisTemplateCatalog(deviceTemplateJSON, deviceRuleJSON, jarvisPhraseCoverageJSON)
	explanationSlot                                       = regexp.MustCompile(`\{([a-z_]+)\}`)
	errExplanationConfig                                  = errors.New("invalid embedded device explanation configuration")
)

func strictExplanationDecode(raw string, target any) bool {
	if len(raw) == 0 || len(raw) > maxToolArgumentSize || !utf8.ValidString(raw) ||
		!json.Valid([]byte(raw)) || !validJSONKeys(json.NewDecoder(strings.NewReader(raw)), 0) {
		return false
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	return decoder.Decode(target) == nil
}

func loadDeviceExplanationConfig(templatesJSON, rulesJSON string) (deviceExplanationConfig, error) {
	var templates deviceTemplateConfig
	var rules deviceRuleConfig
	if !strictExplanationDecode(templatesJSON, &templates) || !strictExplanationDecode(rulesJSON, &rules) ||
		templates.Version != 1 || templates.CatalogRevision < 1 || rules.Version != 1 ||
		len(templates.Templates) > 32 || len(rules.Rules) != 5 ||
		len(rules.Constants) != 3 || rules.Constants["heartbeat_seconds"] != heartbeatOfflineSeconds ||
		rules.Constants["default_limit"] != DefaultLimit || rules.Constants["max_limit"] != MaxLimit {
		return deviceExplanationConfig{}, errExplanationConfig
	}

	seen := make(map[string]bool)
	aliases := make(map[string]bool)
	for _, template := range templates.Templates {
		kind, known := publishedDeviceTemplates[template.ID]
		if !known || seen[template.ID] || template.Dataset != DatasetDevices ||
			template.Version < 1 || template.Version > templates.CatalogRevision ||
			!validExplanationEnumList(template.Actions, kind.actions, 1, len(kind.actions)) ||
			!slices.Equal(template.Preconditions, []string{kind.condition}) || template.IntentKey != kind.intent ||
			template.Priority <= 0 || template.Priority > 100 || len(template.Matches) == 0 || len(template.Matches) > 15 ||
			!validExplanationSlots(template, kind.slots) || !validExplanationNextActions(template.NextActions) ||
			!validDeviceTemplateCopy(template, rules.Constants) {
			return deviceExplanationConfig{}, errExplanationConfig
		}
		for _, phrase := range template.Matches {
			key := strongExplanationKey(phrase)
			if aliases[key] || !validStrongExplanationAlias(phrase) {
				return deviceExplanationConfig{}, errExplanationConfig
			}
			aliases[key] = true
		}
		seen[template.ID] = true
	}
	ruleKinds := map[string]string{"snapshot": "always", "platform_classification": "platform",
		"online_status": "status", "list_limits": "list", "group_percentage": "groups"}
	for _, rule := range rules.Rules {
		if ruleKinds[rule.FactID] == "" || ruleKinds[rule.FactID] != rule.Applies || seen[rule.FactID] ||
			rule.Dataset != DatasetDevices || rule.Version != 1 ||
			!validExplanationEnumList(rule.Actions, []string{Aggregate, List}, 1, 2) ||
			!validExplanationEnumList(rule.Refs, []string{"total", "shown", "limit", "default_limit", "max_limit", "heartbeat_seconds"}, 0, 4) ||
			!validExplanationEnumList(rule.Units, []string{"台", "条", "秒", "%"}, 1, 2) ||
			!explanationTextFormat(rule.Description) || !explanationTextFormat(rule.Forbidden) ||
			!validExplanationNextActions(rule.NextActions) {
			return deviceExplanationConfig{}, errExplanationConfig
		}
		seen[rule.FactID] = true
	}
	slices.SortStableFunc(templates.Templates, func(a, b deviceExplanationTemplate) int {
		if a.Priority != b.Priority {
			return b.Priority - a.Priority
		}
		return strings.Compare(a.ID, b.ID)
	})
	return deviceExplanationConfig{revision: templates.CatalogRevision, templates: templates.Templates, rules: rules.Rules, constants: rules.Constants}, nil
}

func validExplanationSlots(template deviceExplanationTemplate, expected []string) bool {
	declared := template.FactSlots
	if !explanationTextFormat(explanationSlot.ReplaceAllString(template.Copy, "0")) ||
		!validExplanationEnumList(declared, []string{"total", "unknown", "heartbeat_seconds", "shown"}, 1, 2) {
		return false
	}
	if !slices.Equal(declared, expected) {
		return false
	}
	matches := explanationSlot.FindAllStringSubmatch(template.Copy, -1)
	var used []string
	for _, match := range matches {
		used = append(used, match[1])
	}
	return slices.Equal(used, declared) &&
		!strings.ContainsAny(explanationSlot.ReplaceAllString(template.Copy, ""), "{}")
}

func validExplanationNextActions(ids []string) bool {
	return validExplanationEnumList(ids, []string{RecommendationDeviceList, RecommendationUnknownPlatformList,
		RecommendationDeviceListMore, RecommendationDeviceStatusSummary}, 0, 2)
}

func validExplanationEnumList(values, allowed []string, minLength, maxLength int) bool {
	if len(values) < minLength || len(values) > maxLength {
		return false
	}
	for i, value := range values {
		if !slices.Contains(allowed, value) || slices.Contains(values[:i], value) {
			return false
		}
	}
	return true
}

func applicableDeviceTemplates(turn ContextTurn) []deviceExplanationTemplate {
	if deviceExplanationConfigErr != nil || !explanationAnchorValid(turn) {
		return nil
	}
	var templates []deviceExplanationTemplate
	for _, template := range deviceExplanationSettings.templates {
		if _, ok := deviceTemplateFacts(turn, template, deviceExplanationSettings.constants); ok {
			templates = append(templates, template)
		}
	}
	return templates
}

// deviceTemplateFacts is the common eligibility gate for both model and strong
// selections. No unobserved slot may reach the renderer as a map zero value.
func deviceTemplateFacts(turn ContextTurn, template deviceExplanationTemplate, constants map[string]int64) (map[string]int64, bool) {
	if !explanationAnchorValid(turn) || !slices.Contains(template.Actions, turn.Action) || len(template.Preconditions) != 1 {
		return nil, false
	}
	summary := turn.Summary
	var applicable bool
	switch template.Preconditions[0] {
	case "unknown_positive":
		applicable = summary.Platform["unknown"] > 0
	case "online_zero":
		online, known := summary.Status["online"]
		applicable = known && online == 0 || !known && summary.Total == 0 &&
			slices.Contains(turn.Query.Filters, Filter{Field: "status", Op: "eq", Value: "online"})
	case "truncated":
		applicable = summary.HasMore != nil && *summary.HasMore
	}
	if !applicable {
		return nil, false
	}
	facts := map[string]int64{"total": summary.Total}
	if unknown, exists := summary.Platform["unknown"]; exists {
		facts["unknown"] = unknown
	}
	if heartbeat, exists := constants["heartbeat_seconds"]; exists {
		facts["heartbeat_seconds"] = heartbeat
	}
	if summary.Shown != nil {
		facts["shown"] = *summary.Shown
	}
	for _, slot := range template.FactSlots {
		if _, exists := facts[slot]; !exists {
			return nil, false
		}
	}
	return facts, true
}

func deviceExplanationTools(turn ContextTurn) []ToolDefinition {
	if deviceExplanationConfigErr != nil || !explanationAnchorValid(turn) {
		return nil
	}
	var tools []ToolDefinition
	if templates := applicableDeviceTemplates(turn); len(templates) > 0 {
		ids, focus := make([]string, 0, len(templates)), make([]string, 0, len(templates))
		for _, template := range templates {
			ids, focus = append(ids, template.ID), append(focus, template.IntentKey)
		}
		tools = append(tools, ToolDefinition{Type: "function", Function: ToolSchema{
			Name: deviceExplanationTemplateTool, Description: "Use an applicable fixed template to explain the verified snapshot. Match focus to the chosen template ID.",
			Parameters: objectSchema([]string{"template_id", "focus"}, map[string]any{"template_id": enumSchema(ids...), "focus": enumSchema(focus...)}),
		}})
	}
	return append(tools, ToolDefinition{Type: "function", Function: ToolSchema{
		Name: deviceExplanationGroundedTool, Description: "Explain the verified snapshot in at most three Chinese sentences without diagnosing, issuing commands, or guessing facts.",
		Parameters: objectSchema([]string{"text"}, map[string]any{
			"text":          stringSchema(200),
			"evidence_refs": map[string]any{"type": "array", "maxItems": 8, "uniqueItems": true, "items": enumSchema(explanationEvidenceRefs(turn)...)},
		}),
	}})
}

func deviceExplanationInstructions(turn ContextTurn) string {
	if deviceExplanationConfigErr != nil || !explanationAnchorValid(turn) {
		return ""
	}
	var instructions strings.Builder
	instructions.WriteString("解释仅依据上一轮已授权快照。自然中文纯文本单段，最多三句。所有数字须有对应指标。")
	for _, rule := range deviceExplanationSettings.rules {
		if !deviceExplanationRuleApplies(turn, rule) {
			continue
		}
		line := "\n" + rule.Description + rule.Forbidden
		for _, ref := range rule.Refs {
			switch ref {
			case "heartbeat_seconds":
				line += fmt.Sprintf("心跳阈值为 %d 秒。", deviceExplanationSettings.constants[ref])
			case "default_limit":
				line += fmt.Sprintf("默认上限为 %d 条。", deviceExplanationSettings.constants[ref])
			case "max_limit":
				line += fmt.Sprintf("单次上限为 %d 条。", deviceExplanationSettings.constants[ref])
			}
		}
		if instructions.Len()+len(line) > explanationInstructionBytes {
			break
		}
		instructions.WriteString(line)
	}
	refs := "\n可用证据键：" + strings.Join(explanationEvidenceRefs(turn), "，")
	if instructions.Len()+len(refs) <= explanationInstructionBytes {
		instructions.WriteString(refs)
	}
	return instructions.String()
}

func deviceExplanationRuleApplies(turn ContextTurn, rule deviceExplanationRule) bool {
	if !slices.Contains(rule.Actions, turn.Action) {
		return false
	}
	switch rule.Applies {
	case "always", "platform", "status":
		// The categorical definitions are fixed even when the snapshot did not group them.
		return true
	case "list":
		return turn.Summary.Shown != nil
	case "groups":
		return turn.Summary.Total > 0 && (len(turn.Summary.Platform) > 0 || len(turn.Summary.Status) > 0)
	default:
		return false
	}
}

func resolveDeviceExplanation(turn ContextTurn, question, tool, arguments string) (out *DeviceExplanation) {
	if turn.Ordinal < 1 || turn.Ordinal > MaxCollectionCount {
		return nil
	}
	decision, guard := "rule_fallback", ""
	switch tool {
	case deviceExplanationTemplateTool:
		decision = "template_a"
	case deviceExplanationGroundedTool:
		decision = "model_b"
	}
	defer func() {
		out.decisionRoute = decision
		out.observationGuard = guard
		if out.observationGuard == "" {
			out.observationGuard = out.GuardCode
		}
	}()
	if deviceExplanationConfigErr != nil || !explanationAnchorValid(turn) {
		return fallbackDeviceExplanation(turn, "")
	}
	templates := applicableDeviceTemplates(turn)
	strongTemplate := stronglyMatchedDeviceTemplate(templates, question)
	switch tool {
	case deviceExplanationTemplateTool:
		var args struct {
			TemplateID string `json:"template_id"`
			Focus      string `json:"focus"`
		}
		if !strictExplanationDecode(arguments, &args) || args.TemplateID == "" || args.Focus == "" {
			guard = "invalid_envelope"
			return fallbackDeviceExplanation(turn, ExplanationFormatInvalid)
		}
		for _, template := range templates {
			if args.TemplateID == template.ID && args.Focus == template.IntentKey {
				// Check the proposed choice before considering a separate strong
				// override of the same validated snapshot.
				selected := renderDeviceTemplate(turn, template)
				if selected.Route == "safe_fallback" || strongTemplate == nil || strongTemplate.ID == template.ID {
					return selected
				}
				return renderDeviceTemplate(turn, *strongTemplate)
			}
		}
		guard = "template_inapplicable"
		return fallbackDeviceExplanation(turn, ExplanationFormatInvalid)
	case deviceExplanationGroundedTool:
		var args struct {
			Text string          `json:"text"`
			Refs json.RawMessage `json:"evidence_refs,omitempty"`
		}
		var refs []string
		if !strictExplanationDecode(arguments, &args) ||
			args.Refs != nil && (json.Unmarshal(args.Refs, &refs) != nil || refs == nil ||
				!validExplanationEnumList(refs, explanationEvidenceRefs(turn), 0, 8)) {
			guard = "invalid_envelope"
			return fallbackDeviceExplanation(turn, ExplanationFormatInvalid)
		}
		if code := checkDeviceExplanation(turn, args.Text, refs); code != "" {
			return fallbackDeviceExplanation(turn, code)
		}
		if strongTemplate != nil {
			return renderDeviceTemplate(turn, *strongTemplate)
		}
		return &DeviceExplanation{SourceOrdinal: turn.Ordinal, Message: strings.TrimSpace(args.Text),
			Recommendations: ProjectDeviceRecommendations(turn), Route: "model_b"}
	default:
		return fallbackDeviceExplanation(turn, "")
	}
}

func stronglyMatchedDeviceTemplate(templates []deviceExplanationTemplate, question string) *deviceExplanationTemplate {
	if !validStrongExplanationAlias(question) {
		return nil
	}
	key := strongExplanationKey(question)
	for _, template := range templates {
		if slices.ContainsFunc(template.Matches, func(alias string) bool { return strongExplanationKey(alias) == key }) {
			return &template
		}
	}
	return nil
}

func strongExplanationKey(text string) string {
	key := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, normalizeExplanationText(text))
	return strings.TrimRight(key, "。.!?…")
}

func validStrongExplanationAlias(phrase string) bool {
	if !validValue(phrase, 90) || !explanationTextFormat(phrase) {
		return false
	}
	key := strongExplanationKey(phrase)
	if strings.ContainsAny(key, "%") ||
		hasAnyExplanationTerm(key, "占比", "百分之", "几台", "分别", "区别", "几种") ||
		explanationIntentDenied(normalizeExplanationText(phrase)) || hasForbiddenExplanationEntity(normalizeExplanationText(phrase)) {
		return false
	}
	analysis := analyzeConsoleQuestion(phrase)
	return analysis.valid && analysis.explain && analysis.unsupported == "" && !analysis.mixed
}

func renderDeviceTemplate(turn ContextTurn, template deviceExplanationTemplate) *DeviceExplanation {
	facts, ok := deviceTemplateFacts(turn, template, deviceExplanationSettings.constants)
	if !ok {
		return fallbackDeviceExplanation(turn, ExplanationNumberMismatch)
	}
	message := deviceTemplateMessage(turn, template, facts)
	if code := checkDeviceExplanation(turn, message, nil); code != "" {
		return fallbackDeviceExplanation(turn, code)
	}
	return &DeviceExplanation{SourceOrdinal: turn.Ordinal, Message: message,
		Recommendations: selectDeviceRecommendations(turn, template.NextActions), Route: "template_a", templateID: template.ID}
}

func deviceTemplateMessage(turn ContextTurn, template deviceExplanationTemplate, facts map[string]int64) string {
	message := explanationSlot.ReplaceAllStringFunc(template.Copy, func(slot string) string {
		return formatDeviceTemplateFact(facts[slot[1:len(slot)-1]])
	})
	if template.ID == "list_truncated" {
		switch turn.Summary.Truncation {
		case TruncationPayloadBudget, TruncationBoth:
			message += "返回大小限制也会减少显示条数。"
		case TruncationQueryLimit:
			switch turn.Summary.Limit {
			case DefaultLimit:
				message += fmt.Sprintf("默认最多显示 %d 条。", DefaultLimit)
			case MaxLimit:
				message += fmt.Sprintf("单次最多显示 %d 条。", MaxLimit)
			}
		}
	}
	if template.ID == "online_zero" && turn.Query != nil &&
		slices.Contains(turn.Query.Filters, Filter{Field: "status", Op: "eq", Value: "online"}) {
		message += "可清除在线条件后查看其他设备状态。"
	}
	return message
}

func formatDeviceTemplateFact(count int64) string {
	decimal := strconv.FormatInt(count, 10)
	if len(decimal) < 12 {
		return decimal
	}
	// The shared guard treats long ASCII digit strings as possible identifiers.
	// A verified count can use its equivalent Chinese digit sequence.
	const digits = "零一二三四五六七八九"
	han := []rune(digits)
	var result strings.Builder
	for _, digit := range decimal {
		if digit < '0' || digit > '9' {
			return decimal
		}
		result.WriteRune(han[digit-'0'])
	}
	return result.String()
}

func fallbackDeviceExplanation(turn ContextTurn, code string) *DeviceExplanation {
	out := &DeviceExplanation{SourceOrdinal: turn.Ordinal, Message: "当前无法核验上一轮结果，请重新查询。",
		Route: "safe_fallback", GuardCode: code}
	if explanationAnchorValid(turn) {
		out.Message = fmt.Sprintf("上一轮共统计 %d 台。该数字对应上一轮查询范围。", turn.Summary.Total)
		out.Recommendations = ProjectDeviceRecommendations(turn)
	}
	return out
}

func hasAnyExplanationTerm(text string, terms ...string) bool {
	return slices.ContainsFunc(terms, func(term string) bool { return strings.Contains(text, term) })
}
