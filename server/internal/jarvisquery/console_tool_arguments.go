package jarvisquery

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

type queryToolArguments struct {
	Action          string   `json:"action"`
	Platform        string   `json:"platform"`
	Status          string   `json:"status"`
	DeviceID        string   `json:"device_id"`
	NameEq          string   `json:"name_eq"`
	NameContains    string   `json:"name_contains"`
	Organization    string   `json:"organization_name"`
	GroupBy         []string `json:"group_by"`
	Limit           int      `json:"limit"`
	InheritPrevious bool     `json:"inherit_previous"`
}

func decodePlanningTool(in PlanInput, name, raw string, schema map[string]any) (PlannedQuery, bool, *plannerToolError) {
	fields, normalized, failure := readFlatToolFields(raw, schema, in.AllowOrganization, in.AllowRemote)
	if failure != nil {
		return PlannedQuery{}, normalized, failure
	}

	if name == rejectQueryTool {
		var reason QueryRejection
		if err := json.Unmarshal(fields["reason"], &reason); err != nil {
			return PlannedQuery{}, normalized, decodeFailure("invalid_json")
		}
		return rejectedConsoleQuery(reason, TokenUsage{}), normalized, nil
	}

	if name == clarifyTool {
		var clarification Clarification
		encoded, err := json.Marshal(fields)
		if err != nil || json.Unmarshal(encoded, &clarification) != nil {
			return PlannedQuery{}, normalized, decodeFailure("invalid_json")
		}
		if !clarification.Valid() {
			return PlannedQuery{}, normalized, parameterFailure("plan", "conflicting_fields", "missing_field",
				"Use a missing field supported by this clarification reason and the retained conditions.")
		}
		return PlannedQuery{PlannerAudit: PlannerAudit{Source: PlannerModel, FallbackReason: NoFallback}, Clarification: &clarification}, normalized, nil
	}

	if dataset := queryToolDataset(name); dataset != "" && dataset != DatasetDevices {
		out, failure := decodeReportingTool(in, dataset, fields)
		return out, normalized, failure
	}

	var args queryToolArguments
	encoded, err := json.Marshal(fields)
	if err != nil || json.Unmarshal(encoded, &args) != nil {
		return PlannedQuery{}, normalized, decodeFailure("invalid_json")
	}
	if args.NameEq != "" && args.NameContains != "" {
		return PlannedQuery{}, normalized, parameterFailure("plan", "conflicting_fields", "name_eq", "Use only one of name_eq and name_contains.")
	}
	remote := name == remoteDevicesTool
	if args.InheritPrevious && (in.Previous == nil || in.Previous.RemoteSelection != remote ||
		in.Previous.DatasetID != DatasetDevices || in.Previous.DatasetVersion != DatasetVersion) {
		return PlannedQuery{}, normalized, parameterFailure("plan", "conflicting_fields", "inherit_previous", "Inherit only a previous query of the same kind.")
	}
	if args.Action != Aggregate && len(args.GroupBy) != 0 {
		return PlannedQuery{}, normalized, parameterFailure("plan", "invalid_group_by", "group_by", "group_by is only valid for aggregate.")
	}
	if args.Action == Aggregate && args.Limit != 0 {
		return PlannedQuery{}, normalized, parameterFailure("plan", "invalid_limit", "limit", "limit is only valid for list or lookup.")
	}
	if args.Action == Lookup && !hasExactLookup(args, in.Previous) {
		return PlannedQuery{}, normalized, parameterFailure("plan", "missing_lookup_key", "action", "Lookup requires an exact device ID or name; use list for a substring.")
	}

	query := Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: args.Action,
		GroupBy: args.GroupBy, Limit: args.Limit, RemoteSelection: remote}
	if remote {
		query.Action, query.Limit = List, RemoteLimit
	}
	for _, filter := range []Filter{
		{Field: "platform", Op: "eq", Value: args.Platform},
		{Field: "status", Op: "eq", Value: args.Status},
		{Field: "device_id", Op: "eq", Value: args.DeviceID},
		{Field: "name", Op: "eq", Value: args.NameEq},
		{Field: "name", Op: "contains", Value: args.NameContains},
	} {
		if filter.Value != "" {
			query.Filters = append(query.Filters, filter)
		}
	}

	out, err := makeConsoleQuery(query, args.Organization, args.InheritPrevious, in, PlannerModel)
	if errors.Is(err, ErrForbidden) {
		return PlannedQuery{}, normalized, toolFailure(err)
	}
	if err != nil {
		return PlannedQuery{}, normalized, &plannerToolError{stage: "plan", code: "invalid_plan", cause: ErrInvalidPlan}
	}
	return out, normalized, nil
}

func hasExactLookup(args queryToolArguments, previous *Query) bool {
	if args.NameEq != "" || args.DeviceID != "" {
		return true
	}
	if !args.InheritPrevious || previous == nil {
		return false
	}
	return slices.ContainsFunc(previous.Filters, func(filter Filter) bool {
		return filter.Op == "eq" && (filter.Field == "device_id" || filter.Field == "name" && args.NameContains == "")
	})
}

func readFlatToolFields(raw string, schema map[string]any, allowOrganization, allowRemote bool) (map[string]json.RawMessage, bool, *plannerToolError) {
	if len(raw) > maxToolArgumentSize || !utf8.ValidString(raw) || !json.Valid([]byte(raw)) ||
		!validJSONKeys(json.NewDecoder(strings.NewReader(raw)), 0) {
		return nil, false, decodeFailure("invalid_json")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil || fields == nil {
		return nil, false, parameterFailure("schema", "invalid_type", "", "Use an object for tool arguments.")
	}
	if _, present := fields["organization_name"]; present && !allowOrganization {
		return nil, false, permissionFailure(ErrForbidden)
	}
	if !allowRemote && string(fields["remote_selection"]) == "true" {
		return nil, false, permissionFailure(ErrRemoteForbidden)
	}

	var normalized bool
	required, _ := schema["required"].([]string)
	properties, _ := schema["properties"].(map[string]any)
	for _, key := range required {
		value, present := fields[key]
		if !present || string(value) == "null" {
			return nil, normalized, parameterFailure("schema", "null_required_field", key, "Provide this required field.")
		}
	}
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		spec, found := properties[key].(map[string]any)
		if !found {
			return nil, normalized, parameterFailure("schema", "unknown_field", "", "Keep only fields documented on this tool.")
		}
		value := fields[key]
		if string(value) == "null" {
			delete(fields, key)
			normalized = true
			continue
		}
		replacement, changed, failure := validateFlatToolField(key, value, spec)
		if failure != nil {
			return nil, normalized, failure
		}
		if changed && replacement == nil {
			delete(fields, key)
		} else if changed {
			fields[key] = replacement
		}
		normalized = normalized || changed
	}
	return fields, normalized, nil
}

func validateFlatToolField(key string, raw json.RawMessage, spec map[string]any) (json.RawMessage, bool, *plannerToolError) {
	invalidType := func() (json.RawMessage, bool, *plannerToolError) {
		return nil, false, parameterFailure("schema", "invalid_type", key, "Use the documented field type and bounds.")
	}
	switch spec["type"] {
	case "string":
		var value string
		if json.Unmarshal(raw, &value) != nil {
			return invalidType()
		}
		maxLength, limited := spec["maxLength"].(int)
		if limited && !validValue(value, maxLength) {
			return invalidType()
		}
		normalized := normalizeToolEnum(key, value)
		if allowed, enum := spec["enum"].([]string); enum && !slices.Contains(allowed, normalized) {
			return nil, false, parameterFailure("schema", "invalid_enum", key, "Choose a documented value for this field.")
		}
		if normalized != value {
			canonical, _ := json.Marshal(normalized)
			return canonical, true, nil
		}
	case "boolean":
		var value bool
		if json.Unmarshal(raw, &value) != nil {
			return invalidType()
		}
	case "integer":
		var value int
		if json.Unmarshal(raw, &value) != nil {
			return invalidType()
		}
		if value < 1 || value > MaxLimit {
			return nil, false, parameterFailure("schema", "invalid_limit", key, "Choose a limit from 1 through 50.")
		}
	case "array":
		var groups []json.RawMessage
		if json.Unmarshal(raw, &groups) != nil {
			return invalidType()
		}
		if len(groups) == 0 {
			return nil, true, nil
		}
		itemSpec, _ := spec["items"].(map[string]any)
		allowed, _ := itemSpec["enum"].([]string)
		maxItems, _ := spec["maxItems"].(int)
		var seen []string
		for _, raw := range groups {
			var item string
			if json.Unmarshal(raw, &item) != nil {
				return invalidType()
			}
			if len(groups) > maxItems || !slices.Contains(allowed, item) || slices.Contains(seen, item) {
				code := "invalid_enum"
				if key == "group_by" {
					code = "invalid_group_by"
				}
				return nil, false, parameterFailure("schema", code, key, "Use distinct values from the tool's documented list.")
			}
			seen = append(seen, item)
		}
	default:
		return invalidType()
	}
	return raw, false, nil
}

func normalizeToolEnum(field, value string) string {
	if field == "task_id" || field == "batch_id" {
		return strings.ToLower(value)
	}
	if field != "platform" && field != "status" {
		return value
	}
	value = strings.ToLower(strings.TrimSpace(value))
	if field == "platform" {
		switch value {
		case "win":
			return "windows"
		case "mac", "darwin", "osx", "苹果电脑":
			return "macos"
		case "安卓":
			return "android"
		case "未知平台":
			return "unknown"
		}
		return value
	}
	switch value {
	case "在线":
		return "online"
	case "离线":
		return "offline"
	case "故障":
		return "error"
	case "维护中":
		return "maintenance"
	default:
		return value
	}
}
