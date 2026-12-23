package jarvisquery

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

func reportingToolDefinition(entry CatalogEntry) (ToolDefinition, bool) {
	contract, ok := reportingContracts[entry.ID]
	if !ok || entry.Version != DatasetVersion {
		return ToolDefinition{}, false
	}
	fields := map[string]any{
		"action":    enumSchema(contract.actions...),
		"device_id": describe(stringSchema(100), "Exact device ID supplied by the user."),
		"name_eq":   describe(stringSchema(256), "Exact device display name supplied by the user."),
	}
	var name, description string
	switch entry.ID {
	case DatasetDeviceHealth:
		name = queryHealthTool
		description = "Look up the latest device health snapshot by exactly one device_id or name_eq."
	case DatasetDeliveryOutcomes:
		name = queryDeliveryTool
		description = "List or aggregate authorized release outcomes by batch and device. Seed batches are excluded."
		fields["task_id"] = describe(stringSchema(36), "Explicitly supplied release task UUID. Never invent or infer one.")
		fields["batch_id"] = describe(stringSchema(36), "Explicitly supplied release batch UUID.")
		// Publish only canonical semantic outcomes. The delivery decoder checks
		// this enum and accepts the legacy attended alias before sealing the plan.
		outcomeSchema := stringSchema(32)
		outcomeSchema["enum"] = []any{"success", "failed"}
		fields["outcome"] = describe(outcomeSchema, "For generic release or upgrade success (发布成功/升级成功), use success, including installed and downloaded for download-only tasks. For generic release or upgrade failure (发布失败/升级失败), use failed, including download_failed and install_failed. A task ID does not change these definitions. Mutually exclusive with outcome_status.")
		fields["outcome_status"] = describe(enumSchema(deliveryStatuses...), "Explicit exact stage or status only: 安装成功/已安装 → installed, 下载成功/已下载 → downloaded, 下载失败 → download_failed, 安装失败 → install_failed, and 需要人工处理/介入 → needs_attended. For generic success/failure use outcome, even if a task ID was supplied. Mutually exclusive with outcome.")
		fields["error_code"] = enumSchema(deliveryErrorCodes...)
		addReportingTimeFields(fields, "updated", "record update time for ordinary delivery results or an expressly requested update period")
		addReportingTimeFields(fields, "failed", "failure occurrence time, using these fields for a failure period unless the user specifies updates")
	case DatasetFaultEvents:
		name = queryFaultsTool
		description = "List or aggregate bounded fault events within the authorized scope. A standalone fault list without a requested device can use the authorized scope directly. Preserve any bound device and explicit severity and event counts."
		fields["severity"] = describe(enumSchema(faultSeverities...), "Optional exact severity filter. 低/低级/低危 → low; 中/中级/中危 → medium; 高/高级/高危 → high; 严重 → critical. Preserve an explicitly requested single level. When the user only asks to group by severity, use group_by instead of a severity filter.")
		fields["fault_type"] = describe(enumSchema(faultTypes...), "Optional exact fault type filter. 硬件故障 → hardware; 软件故障 → software; 网络故障 → network; 药品库存/库存告警 → medicine_stock; 未知故障类型 → unknown.")
		fields["resolved"] = map[string]any{"type": "boolean"}
		addReportingTimeFields(fields, "occurred", "fault occurrence time")
	}
	fields["limit"] = describe(map[string]any{"type": "integer", "minimum": 1, "maximum": MaxLimit}, "Set only when the user explicitly requests a number of records or events, such as 最近两条 or 前 5 条. A referenced device position such as 第一台 is not a record limit. Otherwise omit and use the default of 20.")
	if slices.Contains(contract.actions, Aggregate) {
		fields["name_contains"] = describe(stringSchema(256), "Literal substring of a device name. Mutually exclusive with name_eq.")
		fields["platform"] = enumSchema("windows", "linux", "macos", "android", "unknown")
		fields["device_status"] = enumSchema(reportingDeviceStatuses...)
		fields["group_by"] = describe(arraySchema(enumSchema(contract.groups...), 2), "Up to two distinct grouping dimensions for aggregate.")
		fields["metrics"] = describe(arraySchema(enumSchema(contract.metrics...), len(contract.metrics)), "Metrics to return for aggregate.")
	}
	return ToolDefinition{Type: "function", Function: ToolSchema{
		Name: name, Description: description, Parameters: objectSchema([]string{"action"}, fields),
	}}, true
}

func addReportingTimeFields(fields map[string]any, prefix, clock string) {
	fields[prefix+"_from"] = describe(stringSchema(40), "Inclusive RFC 3339 lower bound on "+clock+". Provide both endpoints and preserve expressly supplied timestamps.")
	fields[prefix+"_before"] = describe(stringSchema(40), "Exclusive RFC 3339 upper bound on "+clock+". Provide both endpoints and preserve expressly supplied timestamps.")
}

type reportingToolArguments struct {
	Action         string   `json:"action"`
	DeviceID       string   `json:"device_id"`
	NameEq         string   `json:"name_eq"`
	NameContains   string   `json:"name_contains"`
	Platform       string   `json:"platform"`
	DeviceStatus   string   `json:"device_status"`
	TaskID         string   `json:"task_id"`
	BatchID        string   `json:"batch_id"`
	Outcome        string   `json:"outcome"`
	OutcomeStatus  string   `json:"outcome_status"`
	ErrorCode      string   `json:"error_code"`
	FaultType      string   `json:"fault_type"`
	Severity       string   `json:"severity"`
	Resolved       *bool    `json:"resolved"`
	UpdatedFrom    string   `json:"updated_from"`
	UpdatedBefore  string   `json:"updated_before"`
	FailedFrom     string   `json:"failed_from"`
	FailedBefore   string   `json:"failed_before"`
	OccurredFrom   string   `json:"occurred_from"`
	OccurredBefore string   `json:"occurred_before"`
	GroupBy        []string `json:"group_by"`
	Metrics        []string `json:"metrics"`
	Limit          int      `json:"limit"`
}

var (
	explicitReportingPeriod = regexp.MustCompile(`(?:[0-9０-９一二两三四五六七八九十]+\s*(?:小时|天|周|个月)|昨天|上周|上月)`)
	explicitDeliveryInstant = regexp.MustCompile(`(?i)\b[0-9]{4}-[0-9]{2}-[0-9]{2}t[0-9]{2}:[0-9]{2}:[0-9]{2}(?:[.,][0-9]+)?(?:z|[+-][0-9]{2}:[0-9]{2})\b`)
	faultSeverityQualifier  = regexp.MustCompile(`(?i)严重程度|严重度|(?:不(?:太|算|是)?|非)(?:低级|低危|中级|中危|高级|高危|严重)|\b(?:by\s+severity|not\s+(?:low|medium|high|critical))\b`)
	faultSeverityTerm       = regexp.MustCompile(`(?i)低级|低危|中级|中危|高级|高危|严重|\b(?:low|medium|high|critical)\b`)
	// A coordinated list may abbreviate one level (e.g. 低和高级).
	// Bare Chinese level words alone never establish a severity filter.
	faultSeverityList  = regexp.MustCompile(`(?i)(低(?:级|危)?|中(?:级|危)?|高(?:级|危)?|严重|\b(?:low|medium|high|critical)\b)\s*(?:、|,|，|/|和|与|或|及|至|到|\band\b|\bor\b)\s*(低(?:级|危)?|中(?:级|危)?|高(?:级|危)?|严重|\b(?:low|medium|high|critical)\b)`)
	reportingLimitTime = regexp.MustCompile(`(?i)\b[0-9]{4}[-/][0-9]{1,2}[-/][0-9]{1,2}\b|\b[0-9]{1,2}:[0-9]{2}(?::[0-9]{2})?\b|(?:[\p{Nd}零〇一二两三四五六七八九十百千半]+\s*(?:个\s*)?(?:小时|分钟|秒钟|秒|天|日|星期|周|月|年)|(?:上|本|这|下)?(?:周|星期)[一二三四五六日天]|(?:上|本|这|下)个(?:星期|礼拜|月|季度)|前天)(?:\s*(?:以前|以内|以来|之前|前|内))?|\b(?:[0-9]+|one|two|three|four|five|six|seven|eight|nine|ten)\s+(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?)\b`)
	recordLimitCue     = regexp.MustCompile(`(?i)[\p{Nd}零〇一二两三四五六七八九十百千万亿壹贰叁肆伍陆柒捌玖拾佰仟条个笔前]|最多|\b(?:top|limit|one|two|three|four|five|six|seven|eight|nine|ten|dozen|hundred|thousand)\b`)
)

func hasExplicitFaultPeriod(input string) bool {
	return explicitReportingPeriod.MatchString(input) || explicitDeliveryInstant.MatchString(input) ||
		mentionsAny(input, "今天", "今日", "昨日", "本周", "本月")
}

func explicitFaultSeverity(input string) string {
	input = faultSeverityQualifier.ReplaceAllString(strings.ToLower(input), " ")
	for _, pair := range faultSeverityList.FindAllStringSubmatch(input, -1) {
		if strings.Contains("低中高", pair[1]) || strings.Contains("低中高", pair[2]) {
			return ""
		}
	}
	var expected string
	for _, term := range faultSeverityTerm.FindAllString(input, -1) {
		switch term {
		case "低级", "低危":
			term = "low"
		case "中级", "中危":
			term = "medium"
		case "高级", "高危":
			term = "high"
		case "严重":
			term = "critical"
		}
		if expected != "" && term != expected {
			return ""
		}
		expected = term
	}
	return expected
}

func hasReportingRecordLimitCue(input string) bool {
	input = positionalDevice.ReplaceAllString(input, " ")
	input = explicitDeliveryInstant.ReplaceAllString(input, " ")
	return recordLimitCue.MatchString(reportingLimitTime.ReplaceAllString(input, " "))
}

func decodeReportingTool(in PlanInput, dataset string, fields map[string]json.RawMessage) (PlannedQuery, *plannerToolError) {
	var args reportingToolArguments
	raw, err := json.Marshal(fields)
	if err != nil || json.Unmarshal(raw, &args) != nil {
		return PlannedQuery{}, decodeFailure("invalid_json")
	}
	if args.NameEq != "" && args.NameContains != "" {
		return PlannedQuery{}, parameterFailure("plan", "conflicting_fields", "name_eq", "Use only one device-name filter.")
	}
	if args.Action == Aggregate && args.Limit != 0 {
		return PlannedQuery{}, parameterFailure("plan", "invalid_limit", "limit", "Use a limit only for list or lookup.")
	}
	if in.contextBinding.position > 0 && args.Action == List && args.Limit != 0 && !hasReportingRecordLimitCue(in.intentText) {
		return PlannedQuery{}, parameterFailure("plan", "constraint_mismatch", "limit", "The device position does not specify a record count. Omit limit to use the default of 20.")
	}
	if args.Action != Aggregate && (len(args.GroupBy) != 0 || len(args.Metrics) != 0) {
		return PlannedQuery{}, parameterFailure("plan", "invalid_group_by", "group_by", "Use group_by and metrics only for aggregate.")
	}
	switch dataset {
	case DatasetDeviceHealth:
		if (args.DeviceID == "") == (args.NameEq == "") {
			return PlannedQuery{}, parameterFailure("plan", "missing_lookup_key", "action", "Supply exactly one exact device ID or name.")
		}
		if args.DeviceID != "" && args.DeviceID != in.contextBinding.deviceID && !strings.Contains(in.Input, args.DeviceID) ||
			args.NameEq != "" && !strings.Contains(in.Input, args.NameEq) {
			return PlannedQuery{}, parameterFailure("plan", "constraint_mismatch", "action", "Use an exact device ID or name supplied by the user.")
		}
	case DatasetDeliveryOutcomes:
		if args.TaskID != in.deliveryTaskID {
			return PlannedQuery{}, parameterFailure("plan", "constraint_mismatch", "task_id", "Use only the explicit release task UUID supplied by the user.")
		}
		if args.BatchID != "" && !strings.Contains(strings.ToLower(in.Input), args.BatchID) {
			return PlannedQuery{}, parameterFailure("plan", "constraint_mismatch", "batch_id", "Use a batch UUID only if the user supplied it.")
		}
		if args.Outcome != "" && args.OutcomeStatus != "" {
			return PlannedQuery{}, parameterFailure("plan", "conflicting_fields", "outcome", "Use either a semantic outcome or an exact outcome status.")
		}
		switch args.Outcome {
		case "", "success", "failed":
		case "needs_attended":
			args.Outcome, args.OutcomeStatus = "", "needs_attended"
		default:
			return PlannedQuery{}, parameterFailure("schema", "invalid_enum", "outcome", "Use success or failed for semantic outcomes, or outcome_status for an exact state.")
		}
		if failure := validateDeliveryIntent(in.intentText, args); failure != nil {
			return PlannedQuery{}, failure
		}
		if in.contextBinding.taskID != "" {
			if failure := validateBoundDeliveryIntent(in.intentText, args); failure != nil {
				return PlannedQuery{}, failure
			}
		}
	case DatasetFaultEvents:
		if hasExplicitFaultPeriod(in.intentText) && (args.OccurredFrom == "" || args.OccurredBefore == "") {
			return PlannedQuery{}, parameterFailure("plan", "constraint_mismatch", "occurred_from", "Provide both boundaries for the requested period.")
		}
		if severity := explicitFaultSeverity(in.intentText); severity != "" && args.Severity != severity {
			return PlannedQuery{}, parameterFailure("plan", "constraint_mismatch", "severity", "Use severity="+severity+" to preserve the explicitly requested level.")
		}
	}
	if failure := normalizeReportingBounds(&args); failure != nil {
		return PlannedQuery{}, failure
	}

	q := Query{DatasetID: dataset, DatasetVersion: DatasetVersion, Action: args.Action,
		Metrics: args.Metrics, GroupBy: args.GroupBy, Limit: args.Limit}
	for _, filter := range []Filter{
		{"device_id", "eq", args.DeviceID}, {"name", "eq", args.NameEq}, {"name", "contains", args.NameContains},
		{"platform", "eq", args.Platform}, {"device_status", "eq", args.DeviceStatus},
		{"task_id", "eq", args.TaskID}, {"batch_id", "eq", args.BatchID},
		{"outcome", "eq", args.Outcome}, {"outcome_status", "eq", args.OutcomeStatus}, {"error_code", "eq", args.ErrorCode},
		{"fault_type", "eq", args.FaultType}, {"severity", "eq", args.Severity},
		{"updated_at", "gte", args.UpdatedFrom}, {"updated_at", "lt", args.UpdatedBefore},
		{"failed_at", "gte", args.FailedFrom}, {"failed_at", "lt", args.FailedBefore},
		{"occurred_at", "gte", args.OccurredFrom}, {"occurred_at", "lt", args.OccurredBefore},
	} {
		if filter.Value != "" {
			q.Filters = append(q.Filters, filter)
		}
	}
	if args.Resolved != nil {
		q.Filters = append(q.Filters, Filter{"resolved", "eq", strconv.FormatBool(*args.Resolved)})
	}
	plan, err := NewPlan(q, in.Scope)
	if err != nil {
		return PlannedQuery{}, toolFailure(err)
	}
	out := PlannedQuery{Query: plan.Query(), PlannerAudit: PlannerAudit{Source: PlannerModel, FallbackReason: NoFallback}}
	for _, filter := range q.Filters {
		out.Conditions = append(out.Conditions, Condition{Filter: filter, Origin: OriginExplicit})
	}
	return out, nil
}

func validateDeliveryIntent(input string, args reportingToolArguments) *plannerToolError {
	input = strings.ToLower(input)
	failureRequested := mentionsAny(input, "失败", "failure", "failed") && !mentionsAny(input, "成功", "success")
	explicitStage := mentionsAny(input, "下载失败", "安装失败", "下载时失败", "安装时失败", "下载阶段失败", "安装阶段失败",
		"download failed", "download failure", "download_failed", "install failed", "install failure", "installation failed", "installation failure", "install_failed")
	genericFailure := failureRequested && !explicitStage
	periodRequested := mentionsAny(input, "最近", "recent") || explicitReportingPeriod.MatchString(input) || explicitDeliveryInstant.MatchString(input)
	updatePeriod := mentionsAny(input, "更新", "update")
	hasFailurePeriod := args.FailedFrom != "" && args.FailedBefore != ""
	hasUpdatePeriod := args.UpdatedFrom != "" && args.UpdatedBefore != ""
	switch {
	case periodRequested && failureRequested && !updatePeriod && !hasFailurePeriod:
		return parameterFailure("plan", "constraint_mismatch", "failed_from", "Provide failed_from and failed_before for the requested period of failure occurrence.")
	case periodRequested && !hasFailurePeriod && !hasUpdatePeriod:
		return parameterFailure("plan", "constraint_mismatch", "updated_from", "Provide both endpoints for the requested period; do not assume a time range.")
	case genericFailure && args.Outcome != "failed":
		return parameterFailure("plan", "constraint_mismatch", "outcome", "Use outcome=failed for generic failure, including both download and install failures.")
	case failureRequested && args.Outcome != "failed" && !slices.Contains([]string{"download_failed", "install_failed"}, args.OutcomeStatus):
		return parameterFailure("plan", "constraint_mismatch", "outcome", "Preserve the requested failure filter.")
	}
	return nil
}

func validateBoundDeliveryIntent(input string, args reportingToolArguments) *plannerToolError {
	input = strings.ToLower(input)
	switch {
	case mentionsAny(input, "已安装", "安装完成", "安装成功", "installed") && args.OutcomeStatus != "installed":
		return parameterFailure("plan", "constraint_mismatch", "outcome_status", "Installed explicitly means outcome_status=installed.")
	case mentionsAny(input, "下载成功", "已下载", "downloaded") && args.OutcomeStatus != "downloaded":
		return parameterFailure("plan", "constraint_mismatch", "outcome_status", "Downloaded explicitly means outcome_status=downloaded.")
	case !mentionsAny(input, "已安装", "安装完成", "安装成功", "installed", "下载成功", "已下载", "downloaded", "失败", "failure", "failed") &&
		mentionsAny(input, "成功", "success") && args.Outcome != "success":
		return parameterFailure("plan", "constraint_mismatch", "outcome", "Generic release success means outcome=success.")
	}
	if mentionsAny(input, "按设备系统", "按操作系统", "按设备平台", "by operating system", "by device platform") &&
		(args.Action != Aggregate || !slices.Equal(args.GroupBy, []string{"platform"})) {
		return parameterFailure("plan", "constraint_mismatch", "group_by", "Group the release aggregate by platform.")
	}
	if mentionsAny(input, "台数", "设备数", "device count") &&
		(args.Action != Aggregate || !slices.Equal(args.Metrics, []string{DeviceCount})) {
		return parameterFailure("plan", "constraint_mismatch", "metrics", "Use device_count for the number of devices.")
	}
	return nil
}

func normalizeReportingBounds(args *reportingToolArguments) *plannerToolError {
	for _, bound := range []struct {
		field string
		value *string
	}{
		{"updated_from", &args.UpdatedFrom}, {"updated_before", &args.UpdatedBefore},
		{"failed_from", &args.FailedFrom}, {"failed_before", &args.FailedBefore},
		{"occurred_from", &args.OccurredFrom}, {"occurred_before", &args.OccurredBefore},
	} {
		if *bound.value == "" {
			continue
		}
		instant, err := time.Parse(time.RFC3339Nano, *bound.value)
		if err != nil {
			return parameterFailure("schema", "invalid_type", bound.field, "Use an RFC 3339 timestamp with an explicit time zone.")
		}
		*bound.value = instant.UTC().Format(time.RFC3339Nano)
	}
	return nil
}
