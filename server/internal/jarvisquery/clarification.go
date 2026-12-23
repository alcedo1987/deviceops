package jarvisquery

import (
	"slices"
	"strings"
)

const (
	missingIntent   = "missing_intent"
	missingScope    = "missing_scope"
	ambiguousTarget = "ambiguous_target"
	missingTask     = "missing_task"
)

type Clarification struct {
	Reason          string `json:"clarify_reason"`
	MissingField    string `json:"missing_field"`
	Platform        string `json:"platform,omitempty"`
	Status          string `json:"status,omitempty"`
	RemoteSelection bool   `json:"remote_selection,omitempty"`
	// Action is derived by the planner after reading the original question.
	// It is stored in private context and is absent from the model contract.
	Action string `json:"action,omitempty"`
}

type ClarificationChoice struct {
	OptionID string `json:"option_id"`
	Label    string `json:"label"`
}

func (c Clarification) Valid() bool {
	if c.Platform != "" && !validFilter(Filter{"platform", "eq", c.Platform}) ||
		c.Status != "" && !validFilter(Filter{"status", "eq", c.Status}) ||
		c.RemoteSelection && (c.Platform == "unknown" || c.Status != "" && c.Status != "online") ||
		c.Action != "" && (c.Action != Aggregate || c.Reason != missingScope || c.RemoteSelection) {
		return false
	}
	switch c.Reason {
	case missingTask:
		return c.NeedsTaskID() && c.Platform == "" && c.Status == "" && !c.RemoteSelection
	case missingIntent:
		return c.MissingField == "action" && !c.RemoteSelection
	case missingScope:
		return c.MissingField == "platform" && c.Platform == "" ||
			c.MissingField == "status" && c.Status == "" && !c.RemoteSelection
	case ambiguousTarget:
		return c.MissingField == "target"
	default:
		return false
	}
}

// NeedsTaskID has no choices to execute. A subsequent independent question
// must explicitly identify a release task.
func (c Clarification) NeedsTaskID() bool {
	return c.Reason == missingTask && c.MissingField == "task_id"
}

func (c Clarification) Display(allowRemote bool) (string, []ClarificationChoice) {
	if !c.Valid() || c.RemoteSelection && !allowRemote {
		return "", nil
	}
	switch c.MissingField {
	case "task_id":
		return "请提供要查询的发布任务 ID，然后重新提交查询。", nil
	case "action":
		choices := []ClarificationChoice{
			{"action:aggregate", "查看统计总数"},
			{"action:list", "查看设备明细"},
		}
		scope := clarificationSubject(c.Platform, c.Status)
		if allowRemote && c.Platform != "unknown" && (c.Status == "" || c.Status == "online") {
			choices = append(choices, ClarificationChoice{"action:remote", "发起远程桌面选台"})
			return "你希望查看" + scope + "的统计总数、设备明细，还是发起远程桌面选台？", choices
		}
		return "你希望查看" + scope + "的统计总数，还是设备明细？", choices
	case "platform":
		message := "你希望查看哪个平台的" + clarificationSubject("", c.Status) + "明细？"
		if c.RemoteSelection {
			message = "你希望从哪个平台选择远程桌面设备？"
		} else if c.Action == Aggregate {
			message = "你希望统计哪个平台的" + clarificationSubject("", c.Status) + "数量？"
		}
		return message, []ClarificationChoice{
			{"platform:windows", "Windows"},
			{"platform:linux", "Linux"},
			{"platform:macos", "macOS"},
			{"platform:android", "Android"},
		}
	case "status":
		message := "你希望查看哪种状态的" + clarificationSubject(c.Platform, "") + "明细？"
		if c.Action == Aggregate {
			message = "你希望统计哪种状态的" + clarificationSubject(c.Platform, "") + "数量？"
		}
		return message, []ClarificationChoice{
			{"status:online", "在线"},
			{"status:offline", "离线"},
			{"status:error", "故障"},
			{"status:maintenance", "维护中"},
		}
	case "target":
		if c.RemoteSelection {
			return "还无法定位目标。要在当前可见范围内查看符合条件的在线候选设备吗？",
				[]ClarificationChoice{{"target:any", "查看在线候选设备"}}
		}
		return "还无法定位目标。要在当前可见范围内查看符合条件的设备明细吗？",
			[]ClarificationChoice{{"target:any", "查看匹配设备明细"}}
	default:
		return "", nil
	}
}

func clarificationSubject(platform, status string) string {
	platformLabel := map[string]string{
		"windows": "Windows", "linux": "Linux", "macos": "macOS", "android": "Android", "unknown": "未知平台",
	}[platform]
	statusLabel := map[string]string{"online": "在线", "offline": "离线", "error": "故障", "maintenance": "维护中"}[status]
	if platformLabel != "" {
		platformLabel += " "
	}
	return statusLabel + platformLabel + "设备"
}

// Resolve returns a canonical query for a current choice. The caller must
// still validate the persisted parent and seal the query with its live scope.
func (c Clarification) Resolve(optionID string, allowRemote bool) (Query, error) {
	if !c.Valid() {
		return Query{}, ErrInvalidPlan
	}
	if (c.RemoteSelection || optionID == "action:remote") && !allowRemote {
		return Query{}, ErrRemoteForbidden
	}
	_, choices := c.Display(allowRemote)
	if !slices.ContainsFunc(choices, func(choice ClarificationChoice) bool { return choice.OptionID == optionID }) {
		return Query{}, ErrInvalidPlan
	}

	query := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, Limit: DefaultLimit,
		Metrics: []string{DeviceCount}, RemoteSelection: c.RemoteSelection}
	if c.Action == Aggregate {
		query.Action = Aggregate
	}
	_, selected, _ := strings.Cut(optionID, ":")
	switch c.MissingField {
	case "action":
		if selected == "remote" {
			query.RemoteSelection = true
		} else {
			query.Action = selected
		}
	case "platform":
		c.Platform = selected
	case "status":
		c.Status = selected
	}
	if c.Platform != "" {
		query.Filters = append(query.Filters, Filter{"platform", "eq", c.Platform})
	}
	if query.RemoteSelection {
		c.Status = "online"
		query.Limit = RemoteLimit
	}
	if c.Status != "" {
		query.Filters = append(query.Filters, Filter{"status", "eq", c.Status})
	}
	if query.Action == Aggregate && c.Platform == "" {
		query.GroupBy = []string{"platform"}
	}
	return query, nil
}

func isClarificationFollowUp(input string, parsed *parsedPhrase) bool {
	phrase, explicit, marked := followUpPhrase(input)
	if explicit || marked && strings.HasPrefix(phrase, "那") {
		return true
	}
	if parsed == nil {
		return marked
	}
	// A verb such as 查看 or 统计 does not make an unresolved 异常 filter complete.
	filtersOnly := parsed.action == "" && !parsed.remote
	unresolvedStatus := strings.Contains(parsed.unrecognized, "异常")
	if marked {
		return filtersOnly || unresolvedStatus
	}
	trimmed := strings.TrimRight(input, " \t\r\n？！。?!")
	return strings.HasSuffix(trimmed, "的") && (unresolvedStatus ||
		filtersOnly && parsed.unrecognized == "" && len(parsed.filters) > 0)
}

func localClarification(in PlanInput, parsed *parsedPhrase, organization string, noGoal bool) *Clarification {
	if !in.AllowClarification || parsed == nil || parsed.lookup || organization != "" || len(parsed.groups) != 0 {
		return nil
	}
	if in.Previous != nil && isClarificationFollowUp(in.Input, parsed) {
		return nil
	}
	platform, status := clarificationFilters(parsed.filters)
	c := Clarification{Platform: platform, Status: status}
	switch {
	case in.RequireRemote && parsed.action != Aggregate:
		c.Reason, c.MissingField, c.RemoteSelection = ambiguousTarget, "target", true
	case noGoal && parsed.unrecognized == "异常" && status == "":
		c.Reason, c.MissingField = missingScope, "status"
		if parsed.action == Aggregate {
			c.Action = Aggregate
		}
	case noGoal || parsed.action == "" && parsed.unrecognized == "" && (platform != "" || status != ""):
		c.Reason, c.MissingField = missingIntent, "action"
	default:
		return nil
	}
	if !c.Valid() {
		return nil
	}
	return &c
}

func bindClarification(in PlanInput, parsed *parsedPhrase, organization string, c *Clarification) bool {
	if !in.AllowClarification || parsed == nil || parsed.lookup || organization != "" || len(parsed.groups) != 0 ||
		c.RemoteSelection != in.RequireRemote || in.Previous != nil && isClarificationFollowUp(in.Input, parsed) {
		return false
	}
	platform, status := clarificationFilters(parsed.filters)
	if c.Platform != platform || c.Status != status && !(c.RemoteSelection &&
		(c.Status == "" || c.Status == "online") && (status == "" || status == "online")) {
		return false
	}
	// Complete counts already have a clear scope, including an omitted status
	// meaning all states. Only a genuine scope ambiguity can qualify a count.
	if parsed.action == Aggregate {
		if c.Reason != missingScope || parsed.unrecognized == "" {
			return false
		}
		c.Action = Aggregate
		return c.Valid()
	}
	return parsed.action != Lookup && (c.MissingField != "action" || parsed.action == "")
}

func clarificationFilters(filters []Filter) (platform, status string) {
	for _, filter := range filters {
		switch filter.Field {
		case "platform":
			platform = filter.Value
		case "status":
			status = filter.Value
		}
	}
	return platform, status
}
