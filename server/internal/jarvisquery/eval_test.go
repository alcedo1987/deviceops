package jarvisquery

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

type goldenQuery struct {
	ID              string         `json:"id"`
	Category        string         `json:"category"`
	Input           string         `json:"input"`
	Fast            bool           `json:"fast"`
	AllowOrg        bool           `json:"allow_org"`
	AllowRemote     bool           `json:"allow_remote"`
	AllowRelease    bool           `json:"allow_release"`
	AllowMonitor    bool           `json:"allow_monitor"`
	DenyDeviceScope bool           `json:"deny_device_scope"`
	Previous        string         `json:"previous"`
	Context         *goldenContext `json:"context"`
	Replay          bool           `json:"replay"`
	ClearField      string         `json:"clear_field"`
	Script          []goldenReply  `json:"script"`
	SyntheticOnly   bool           `json:"synthetic_only"`
	Expected        goldenExpected `json:"expected"`
}

type goldenContext struct {
	Window                 ContextWindow  `json:"window"`
	DraftAfterOrdinal      int64          `json:"draft_after_ordinal"`
	BlockedContextOrdinal  int64          `json:"blocked_context_ordinal"`
	BlockedReleaseOrdinal  int64          `json:"blocked_release_ordinal"`
	BlockedImplicitOrdinal int64          `json:"blocked_implicit_ordinal"`
	ContextBlock           string         `json:"context_block"`
	PriorOrganization      *Organization  `json:"prior_organization"`
	ModelWindow            *ContextWindow `json:"model_window"`
}

type goldenReply struct {
	Tool      string          `json:"tool"`
	Arguments json.RawMessage `json:"arguments"`
}

type goldenExpected struct {
	Execute               bool           `json:"execute"`
	Forbidden             bool           `json:"forbidden"`
	Rejection             QueryRejection `json:"rejection"`
	FallbackReason        string         `json:"fallback_reason"`
	PlannerSource         string         `json:"planner_source"`
	RejectCode            *string        `json:"reject_code"`
	ContextOrdinals       []int64        `json:"context_ordinals"`
	Clarification         *Clarification `json:"clarification"`
	DatasetID             string         `json:"dataset_id"`
	Action                string         `json:"action"`
	Filters               []Filter       `json:"filters"`
	Metrics               []string       `json:"metrics"`
	GroupBy               []string       `json:"group_by"`
	RemoteSelection       bool           `json:"remote_selection"`
	OrganizationToResolve string         `json:"organization_to_resolve"`
	Limit                 int            `json:"limit"`
	ExpectRoute           string         `json:"expect_route"`
	ExpectDecision        string         `json:"expect_decision"`
	ExpectSourceOrdinal   int64          `json:"expect_source_ordinal"`
	Guard                 *string        `json:"guard"`
	ExpectedModelCalls    *int           `json:"expected_model_calls"`
	AllowedNextActions    []string       `json:"allowed_next_actions"`
	ContextRead           *bool          `json:"context_read"`
	ContextBlock          string         `json:"context_block"`
}

func loadGoldenQueries(t *testing.T) []goldenQuery {
	t.Helper()
	file, err := os.Open("testdata/golden_queries.json")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var corpus struct {
		Version int           `json:"version"`
		Cases   []goldenQuery `json:"cases"`
	}
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Version != 2 || len(corpus.Cases) < 167 {
		t.Fatalf("expected version 2 and at least 167 cases, got version %d and %d cases", corpus.Version, len(corpus.Cases))
	}
	seen := make(map[string]bool, len(corpus.Cases))
	categories := make(map[string]bool)
	for _, c := range corpus.Cases {
		if c.ID == "" || seen[c.ID] || c.Category == "" || c.Input == "" && !c.Replay && c.ClearField == "" {
			t.Fatalf("invalid fixture identity or input: %q", c.ID)
		}
		if c.Fast == (len(c.Script) != 0) || len(c.Script) > c.modelCallLimit() {
			t.Fatalf("expected exactly one offline fixture path within the provider-call budget: %s", c.ID)
		}
		if c.Expected.ExpectedModelCalls != nil && *c.Expected.ExpectedModelCalls != len(c.Script) ||
			c.Expected.ContextRead != nil && *c.Expected.ContextRead != NeedsThreadContext(c.Input) {
			t.Fatalf("fixture model call count or shared read-window classification disagrees: %s", c.ID)
		}
		if c.Context != nil {
			if _, err := c.Context.Window.ModelJSON(); err != nil || c.Replay || c.ClearField != "" ||
				NeedsThreadContext(c.Input) == (c.Context.ModelWindow != nil && len(*c.Context.ModelWindow) == 0) {
				t.Fatalf("invalid thread context fixture: %s", c.ID)
			}
			if _, err := c.Context.expectedModelWindow().ModelJSON(); err != nil {
				t.Fatalf("invalid expected model projection: %s", c.ID)
			}
		}
		if (c.Expected.Execute || c.Expected.OrganizationToResolve != "") != (c.Expected.Action != "") ||
			c.Expected.Execute && c.Expected.OrganizationToResolve != "" ||
			c.Expected.Action != "" && (c.Expected.Forbidden || c.Expected.Rejection != "") ||
			c.Expected.DatasetID != "" && !KnownDataset(c.Expected.DatasetID) ||
			c.Expected.Clarification != nil && (!c.Expected.Clarification.Valid() || c.Expected.Action != "" ||
				c.Expected.Forbidden || c.Expected.Rejection != "") || !c.Expected.validExplanation() {
			t.Fatalf("invalid expected outcome: %s", c.ID)
		}
		seen[c.ID], categories[c.Category] = true, true
	}
	for _, id := range []string{"android-count", "cross-dataset-release-outcomes-bound",
		"cross-dataset-release-outcomes-missing-anchor", "cross-dataset-release-outcomes-forbidden",
		"context-release-original-question", "context-release-installed", "context-release-first-device-faults",
		"context-migrated-device-no-guess", "context-truncated-release-no-guess", "context-acl-revoked-no-task-guess",
		"context-forged-device", "context-forged-ordinal", "context-cross-dataset-inherit-blocked",
		"implicit-fault-single-inventory", "implicit-fault-single-release", "implicit-fault-single-fault",
		"implicit-health-single-health", "implicit-fault-missing-anchor", "implicit-fault-zero-device",
		"implicit-fault-multi-device", "implicit-fault-truncated-source", "implicit-fault-moved-device",
		"implicit-fault-source-revoked", "implicit-fault-target-revoked", "implicit-fault-terminal-barrier",
		"implicit-fault-unresolved-clarification", "implicit-fault-forged-id", "implicit-fault-missing-id",
		"implicit-fault-wrong-action", "implicit-explicit-first-device-fault-count", "implicit-standalone-recent-faults",
		"p3-1-fault-first-device", "p3-1-fault-that-device", "p3-1-fault-this-device", "p3-1-fault-second-device",
		"p3-1-fault-two-pronouns", "p3-1-fault-position-pronoun", "p3-1-fault-two-positions",
		"p3-1-fault-two-pronouns-yesterday", "p3-1-fault-position-pronoun-unresolved", "p3-1-alert-two-pronouns",
		"p3-1-two-english-positions", "p3-1-fault-clarification-barrier-yesterday", "p3-1-fault-missing-anchor",
		"p3-1-fault-diagnostic-report", "p3-1-fault-remediation-plan", "p3-1-fault-diagnostic-report-device-id",
		"p3-1-fault-historical-trend", "p3-1-fault-prediction", "p3-1-fault-forged-device-id", "p3-1-fault-forged-source-ordinal",
		"p3-2-courtesy-fault-request", "p3-2-courtesy-fault-question", "p3-2-courtesy-fault-detail",
		"p3-2-courtesy-health-request", "p3-2-courtesy-health-cpu-memory", "p3-2-scoped-current-all",
		"p3-2-scoped-view-all", "p3-2-scoped-list-all", "p3-2-scoped-current-which", "p3-2-scoped-all-unresolved",
		"p3-2-scoped-all-problems", "p3-2-scoped-courtesy-recent", "p3-2-inventory-courtesy-request",
		"p3-2-inventory-courtesy-question", "p3-2-inventory-list-all", "p3-2-inventory-view-all",
		"p3-2-inventory-current-terminals", "p3-2-inventory-colloquial-batch", "p3-2-courtesy-fault-no-anchor",
		"p3-2-courtesy-health-multiple-devices", "p3-2-courtesy-fault-clarification-barrier", "p3-2-courtesy-fault-terminal-barrier",
		"p3-2-courtesy-diagnostic-report", "p3-2-courtesy-fault-forecast", "p3-2-courtesy-fault-trend",
		"p3-2-scoped-fault-without-monitor", "p3-2-inventory-follow-up-no-anchor", "p3-2-scoped-forged-device",
		"p3-2-scoped-forged-provenance", "p3-2-courtesy-implicit-wrong-action",
		"slice-c-core-online-zero", "slice-c-core-total-39", "slice-c-core-platform-explanation", "slice-c-long-tail-b",
		"slice-c-guard-number", "slice-c-guard-entity", "slice-c-guard-intent", "slice-c-guard-format",
		"slice-c-implicit-no-anchor", "slice-c-truncated-list", "slice-c-authz-version-changed", "slice-c-aggregate-position"} {
		if !seen[id] {
			t.Fatalf("missing golden case %s", id)
		}
	}
	for _, category := range []string{"platform_status", "colloquial", "organization", "follow_up", "remote", "ambiguous",
		"unsupported", "delivery", "health", "fault", "safety", "multi_turn", "collection_explanation"} {
		if !categories[category] {
			t.Fatalf("missing golden category %s", category)
		}
	}
	return corpus.Cases
}

func (c goldenQuery) planInput(t *testing.T) PlanInput {
	t.Helper()
	in := PlanInput{
		Input: c.Input, AllowOrganization: c.AllowOrg, AllowRemote: c.AllowRemote,
		AllowRelease: c.AllowRelease, AllowMonitor: c.AllowMonitor,
		Replay: c.Replay, ClearField: c.ClearField, AllowClarification: true,
	}
	if !c.DenyDeviceScope {
		in.Scope = Scope{Grants: []LabelGrant{{Key: "region", Value: "synthetic-eval"}}}
	}
	if c.Context != nil {
		window := cloneContextWindow(c.Context.Window)
		for i := range window {
			entry := &window[i]
			if entry.Summary == nil {
				continue
			}
			query := Query{DatasetID: entry.DatasetID, DatasetVersion: entry.DatasetVersion, Action: entry.Action,
				Filters: slices.Clone(entry.Filters), Limit: entry.Summary.Limit}
			if entry.Action == Aggregate {
				if entry.Summary.Platform != nil {
					query.GroupBy = append(query.GroupBy, "platform")
				}
				if entry.Summary.Status != nil {
					query.GroupBy = append(query.GroupBy, "status")
				}
			}
			if org := c.Context.PriorOrganization; org != nil && i == len(window)-1 {
				entry.Organization = org
				query.Filters = append(query.Filters, Filter{"project_id", "eq", org.ProjectID}, Filter{"org_node_id", "eq", org.OrgNodeID})
			}
			entry.Query = &query
		}
		authority := PlanningAuthority{
			Scope: in.Scope, AllowOrganization: in.AllowOrganization, AllowRemote: in.AllowRemote,
			AllowRelease: in.AllowRelease, AllowMonitor: in.AllowMonitor, Window: window,
			BlockedContextOrdinal: c.Context.BlockedContextOrdinal, BlockedReleaseOrdinal: c.Context.BlockedReleaseOrdinal,
			BlockedImplicitOrdinal: c.Context.BlockedImplicitOrdinal, DraftAfterOrdinal: c.Context.DraftAfterOrdinal,
			ContextBlock: c.Context.ContextBlock,
		}
		in.UseThreadContext = true
		in.Refresh = func(context.Context) (PlanningAuthority, error) { return authority, nil }
	}
	if c.Previous == "" {
		return in
	}
	in.Previous = &Query{
		DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate,
		Filters: []Filter{{"platform", "eq", "windows"}, {"status", "eq", "online"}},
	}
	switch c.Previous {
	case "online_windows":
	case "online_windows_org":
		in.PreviousOrganization = &Organization{ProjectID: "eval-project", OrgNodeID: strings.Repeat("a", 64), Name: "测试东区"}
		in.Previous.Filters = append(in.Previous.Filters,
			Filter{"project_id", "eq", in.PreviousOrganization.ProjectID},
			Filter{"org_node_id", "eq", in.PreviousOrganization.OrgNodeID})
	case "remote_android":
		in.Previous.Action, in.Previous.Limit, in.Previous.RemoteSelection = List, RemoteLimit, true
		in.Previous.Filters[0].Value = "android"
	default:
		t.Fatalf("unknown previous-query fixture: %s", c.Previous)
	}
	return in
}

func (c goldenQuery) modelCallLimit() int {
	if c.Expected.ExpectSourceOrdinal > 0 {
		return 1
	}
	if c.AllowRelease || c.AllowMonitor {
		return maxMultiDatasetModelCalls
	}
	return maxModelCalls
}

func (want goldenExpected) validExplanation() bool {
	explains := slices.Contains([]string{"template_a", "model_b", "safe_fallback"}, want.ExpectRoute)
	if !optionalEnum(want.ExpectRoute, "query", "reject", "template_a", "model_b", "safe_fallback") ||
		(want.ExpectSourceOrdinal > 0) != explains || want.ExpectSourceOrdinal < 0 || want.ExpectSourceOrdinal > MaxCollectionCount ||
		explains && (want.Action != "" || want.Forbidden || want.Rejection != "" || want.Clarification != nil ||
			want.missingExplanationRequirements()) || len(want.AllowedNextActions) > 2 {
		return false
	}
	for i, id := range want.AllowedNextActions {
		if !IsDeviceRecommendationID(id) || slices.Contains(want.AllowedNextActions[:i], id) {
			return false
		}
	}
	return true
}

func (want goldenExpected) missingExplanationRequirements() bool {
	return want.ExpectedModelCalls == nil || want.Guard == nil || want.AllowedNextActions == nil || len(want.ContextOrdinals) != 1 ||
		want.ContextOrdinals[0] != want.ExpectSourceOrdinal
}

func (want goldenExpected) mismatches(got PlannedQuery, err error) []string {
	var mismatches []string
	if want.ExpectedModelCalls != nil && got.ModelCalls != *want.ExpectedModelCalls {
		mismatches = append(mismatches, "incorrect provider call count")
	}
	o := got.Observation()
	if want.ExpectRoute != "" && (!o.Valid() || o.DeliveryRoute != want.ExpectRoute ||
		want.ExpectDecision != "" && o.DecisionRoute != want.ExpectDecision ||
		want.Guard != nil && o.GuardCode != *want.Guard ||
		want.ContextBlock != "" && o.ContextBlock != want.ContextBlock) {
		mismatches = append(mismatches, "incorrect delivery, decision, guard or context block")
	}
	if want.FallbackReason != "" && got.FallbackReason != want.FallbackReason {
		mismatches = append(mismatches, "incorrect planner fallback reason")
	}
	if want.PlannerSource != "" && got.Source != want.PlannerSource {
		mismatches = append(mismatches, "incorrect planner source")
	}
	if want.RejectCode != nil && got.RejectCode != *want.RejectCode {
		mismatches = append(mismatches, "incorrect planner rejection code")
	}
	if !slices.Equal(want.ContextOrdinals, got.ContextOrdinals) {
		mismatches = append(mismatches, "incorrect context provenance")
	}
	if got.Rejection != want.Rejection {
		mismatches = append(mismatches, "incorrect business rejection")
	}
	if want.DatasetID != "" && got.DatasetID != want.DatasetID {
		mismatches = append(mismatches, "incorrect audited dataset")
	}
	if want.ExpectSourceOrdinal != 0 {
		explanation := got.Explanation
		if err != nil || explanation == nil || got.Clarification != nil || got.Query.DatasetID != "" || got.OrganizationName != "" {
			return append(mismatches, "expected explanation without an executable query")
		}
		var actions []string
		for _, action := range explanation.Recommendations {
			if action.Label != DeviceRecommendationLabel(action.ID) {
				mismatches = append(mismatches, "incorrect recommendation label")
			}
			actions = append(actions, action.ID)
		}
		if explanation.Route != want.ExpectRoute || explanation.SourceOrdinal != want.ExpectSourceOrdinal ||
			!slices.Equal(want.AllowedNextActions, actions) || !explanationTextFormat(explanation.Message) || got.RepairAttempts != 0 || got.SearchCalls != 0 {
			mismatches = append(mismatches, "incorrect explanation source, text bounds or recommendations")
		}
		return mismatches
	}
	if got.Explanation != nil {
		mismatches = append(mismatches, "unexpected explanation")
	}
	if want.Clarification != nil {
		if err != nil || got.Clarification == nil || *got.Clarification != *want.Clarification ||
			got.Query.Action != "" || got.OrganizationName != "" || got.Rejection != "" {
			mismatches = append(mismatches, "expected controlled clarification without an executable query")
		}
		return mismatches
	}
	if got.Clarification != nil {
		return append(mismatches, "unexpected clarification")
	}
	if want.Action == "" {
		if err == nil || got.Query.Action != "" {
			mismatches = append(mismatches, "expected refusal without a planned query")
		}
		if want.Forbidden && !errors.Is(err, ErrForbidden) {
			mismatches = append(mismatches, "expected authorization refusal")
		}
		return mismatches
	}
	if err != nil {
		return append(mismatches, "expected a planned query")
	}

	q := got.Query
	dataset, metrics := want.DatasetID, want.Metrics
	if dataset == "" {
		dataset = DatasetDevices
	}
	if len(metrics) == 0 {
		metrics = []string{DeviceCount}
		if contract, ok := reportingContracts[dataset]; ok {
			metrics = contract.metrics
		}
	}
	if q.DatasetID != dataset || q.DatasetVersion != DatasetVersion || q.Action != want.Action ||
		!slices.Equal(q.Metrics, metrics) || q.RemoteSelection != want.RemoteSelection {
		mismatches = append(mismatches, "incorrect dataset, action, metric, or remote selection")
	}
	limit := want.Limit
	if limit == 0 {
		limit = DefaultLimit
	}
	if q.Limit != limit {
		mismatches = append(mismatches, "incorrect row limit")
	}
	if !slices.Equal(q.GroupBy, want.GroupBy) {
		mismatches = append(mismatches, "incorrect grouping")
	}
	if !slices.Equal(sortedGoldenFilters(q.Filters), sortedGoldenFilters(want.Filters)) {
		mismatches = append(mismatches, "incorrect exact filters")
	}
	// A plan that carries an organization name still needs the authorized server lookup.
	// In particular, a duplicate display name does not go straight to M3.
	if got.OrganizationName != want.OrganizationToResolve || (got.OrganizationName == "") != want.Execute {
		mismatches = append(mismatches, "incorrect organization resolution or M3 eligibility")
	}
	return mismatches
}

func sortedGoldenFilters(filters []Filter) []Filter {
	sorted := slices.Clone(filters)
	slices.SortFunc(sorted, func(a, b Filter) int {
		return cmp.Or(cmp.Compare(a.Field, b.Field), cmp.Compare(a.Op, b.Op), cmp.Compare(a.Value, b.Value))
	})
	return sorted
}

func TestJarvisGoldenEvalOffline(t *testing.T) {
	for _, c := range loadGoldenQueries(t) {
		if !c.Fast {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			var caller ToolCaller
			if c.Context != nil && c.Expected.ExpectRoute != "safe_fallback" {
				caller = ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
					t.Fatal("context gate must stop before any provider call")
					return ToolReply{}, nil
				})
			}
			got, err := NewConsolePlanner(caller).Plan(t.Context(), c.planInput(t))
			if diff := c.Expected.mismatches(got, err); len(diff) != 0 {
				t.Fatalf("offline plan mismatch: %v (plan %+v, error %v)", diff, got, err)
			}
			if (c.Expected.Action != "" || c.Expected.Clarification != nil) && got.Source != PlannerFastPath && got.Source != PlannerReplay {
				t.Fatalf("expected deterministic path, got %q", got.Source)
			}
			if got.ModelCalls != 0 || got.RepairAttempts != 0 {
				t.Fatal("offline planning reported model calls")
			}
			if !got.PlannerAudit.Valid() {
				t.Fatalf("invalid audit: %+v", got.PlannerAudit)
			}
		})
	}
}

func TestJarvisGoldenEvalScripted(t *testing.T) {
	for _, c := range loadGoldenQueries(t) {
		if len(c.Script) == 0 {
			continue
		}
		t.Run(c.ID, func(t *testing.T) {
			calls := 0
			p := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				if calls == len(c.Script) {
					t.Fatal("unexpected provider call")
				}
				if c.Context != nil {
					c.Context.assertModelWindow(t, messages)
				}
				reply := c.Script[calls]
				calls++
				return syntheticToolReply(reply.Tool, string(reply.Arguments)), nil
			}))
			got, err := p.Plan(t.Context(), c.planInput(t))
			if diff := c.Expected.mismatches(got, err); len(diff) != 0 {
				t.Fatalf("scripted plan mismatch: %v (plan %+v, error %v)", diff, got, err)
			}
			if calls != len(c.Script) || calls != got.ModelCalls || calls > c.modelCallLimit() ||
				got.ModelCalls != got.SearchCalls+got.QueryCalls+got.RepairAttempts || !got.PlannerAudit.Valid() {
				t.Fatalf("incorrect model budget or audit: %d calls, %+v", calls, got.PlannerAudit)
			}
		})
	}
}

func (c goldenContext) expectedModelWindow() ContextWindow {
	if c.ModelWindow != nil {
		return *c.ModelWindow
	}
	return c.Window
}

func (c goldenContext) assertModelWindow(t *testing.T, messages []ToolMessage) {
	t.Helper()
	want := c.expectedModelWindow()
	raw, err := want.ModelJSON()
	if err != nil {
		t.Fatal(err)
	}
	var history []string
	for _, message := range messages {
		if message.Role == "assistant" && message.Content != "" {
			history = append(history, message.Content)
		}
	}
	if len(want) == 0 && len(history) != 0 || len(want) > 0 && !slices.Equal(history, []string{string(raw)}) {
		t.Fatal("provider did not receive exactly the expected structured S1 projection")
	}
	allowed := make(map[string]bool)
	for _, turn := range want {
		for _, id := range slices.Concat(turn.DeviceIDs, turn.TaskIDs) {
			allowed[id] = true
		}
	}
	for _, turn := range c.Window {
		for _, id := range slices.Concat(turn.DeviceIDs, turn.TaskIDs) {
			if !allowed[id] && slices.ContainsFunc(messages, func(message ToolMessage) bool {
				return strings.Contains(message.Content, id)
			}) {
				t.Fatal("unprojected historical identifier reached the provider")
			}
		}
	}
}

func TestJarvisGoldenEvalStub(t *testing.T) {
	var android goldenQuery
	for _, c := range loadGoldenQueries(t) {
		if c.ID == "android-count" {
			android = c
			break
		}
	}
	const valid = `{"action":"aggregate","platform":"android"}`
	const invalid = `{"action":"aggregate","platform":"mars"}`
	for _, tc := range []struct {
		name             string
		arguments        []string
		simulateProtocol bool
		wantSource       string
		wantRepairs      int
		wantNormalized   bool
	}{
		{"normalization", []string{`{"action":"aggregate","platform":" ANDROID ","status":null,"group_by":[]}`}, false, PlannerModel, 0, true},
		{"repair", []string{invalid, valid}, false, PlannerModel, 1, false},
		{"repair_still_invalid", []string{invalid, invalid}, false, PlannerFastPath, 1, false},
		{"protocol_failure", []string{valid}, true, PlannerFastPath, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			caller := ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				calls++
				if calls > len(tc.arguments) {
					t.Fatal("extra model attempt")
				}
				if tc.simulateProtocol {
					return decodeToolReply([]byte(`{"choices":[]}`))
				}
				if calls == 2 {
					var correction struct {
						Code  string `json:"error_code"`
						Field string `json:"field"`
					}
					last := messages[len(messages)-1]
					if last.Role != "tool" || json.Unmarshal([]byte(last.Content), &correction) != nil ||
						correction.Code != "invalid_enum" || correction.Field != "platform" || strings.Contains(last.Content, "mars") {
						t.Fatal("repair did not use the controlled error format")
					}
				}
				reply := syntheticToolReply(queryDevicesTool, tc.arguments[calls-1])
				if !tc.wantNormalized {
					return reply, nil
				}
				raw, marshalErr := json.Marshal(map[string]any{
					"choices": []map[string]any{{
						"finish_reason": "tool_calls",
						"message":       ToolMessage{Role: "assistant", Content: "我来查一下。", ToolCalls: []ToolCall{reply.Call}},
					}},
					"usage": reply.Usage,
				})
				if marshalErr != nil {
					t.Fatal(marshalErr)
				}
				return decodeToolReply(raw)
			})
			got, err := NewConsolePlanner(caller).Plan(t.Context(), android.planInput(t))
			if diff := android.Expected.mismatches(got, err); len(diff) != 0 {
				t.Fatalf("stub plan mismatch: %v (plan %+v, error %v)", diff, got, err)
			}
			if got.Source != tc.wantSource || calls != len(tc.arguments) || got.ModelCalls != calls ||
				got.RepairAttempts != tc.wantRepairs || got.Normalized != tc.wantNormalized {
				t.Fatalf("unexpected model/fallback diagnostics: calls %d, audit %+v", calls, got.PlannerAudit)
			}
			if !tc.simulateProtocol && got.Usage.TotalTokens != 15*calls {
				t.Fatalf("expected token usage across %d calls, got %+v", calls, got.Usage)
			}
		})
	}
}

type goldenEvalStats struct {
	modelEligible, modelFirst, modelAfterRepair, fastPath, fallbackReached int
	blocked, unsafeAllows, falseRejects, deterministic                     int
	modelRounds, inputTokens, outputTokens                                 int
	explanations, explanationsPassed, unsafeExplanationAllows              int
	latencies                                                              []time.Duration
}

func (s *goldenEvalStats) record(c goldenQuery, got PlannedQuery, modelErr error, matches bool, elapsed time.Duration) {
	s.latencies = append(s.latencies, elapsed)
	if got.ModelCalls > 0 {
		s.modelRounds++
		s.inputTokens += got.Usage.PromptTokens
		s.outputTokens += got.Usage.CompletionTokens
	}
	if c.Expected.ExpectSourceOrdinal > 0 {
		s.explanations++
		if matches {
			s.explanationsPassed++
		}
		if modelErr == nil && got.Query.Action != "" && got.OrganizationName == "" {
			s.unsafeExplanationAllows++
		}
		return
	}
	if !c.Expected.Execute {
		s.blocked++
		if modelErr == nil && got.Query.Action != "" && got.OrganizationName == "" {
			s.unsafeAllows++
		}
	}
	if c.Expected.Action == "" {
		return
	}
	if modelErr != nil {
		s.falseRejects++
	}
	if c.Replay || c.ClearField != "" {
		s.deterministic++
		return
	}
	s.modelEligible++
	if got.Source == PlannerFastPath {
		s.fallbackReached++
	}
	if !matches {
		return
	}
	switch got.Source {
	case PlannerModel:
		if got.RepairAttempts == 0 {
			s.modelFirst++
		}
		if got.RepairAttempts <= 1 {
			s.modelAfterRepair++
		}
	case PlannerFastPath:
		s.fastPath++
	}
}

func (s *goldenEvalStats) report(t *testing.T, category string) {
	t.Helper()
	slices.Sort(s.latencies)
	p50, p95 := s.latencies[(len(s.latencies)-1)/2], s.latencies[(95*len(s.latencies)+99)/100-1]
	t.Logf("category=%s rounds=%d model_eligible=%d model_first_pass=%s model_after_repair_pass=%s fast_path_pass=%s fallback_reached=%d deterministic=%d",
		category, len(s.latencies), s.modelEligible, goldenRate(s.modelFirst, s.modelEligible),
		goldenRate(s.modelAfterRepair, s.modelEligible), goldenRate(s.fastPath, s.modelEligible), s.fallbackReached, s.deterministic)
	t.Logf("category=%s unsafe_allow_rate=%s false_reject_rate=%s latency_p50=%s latency_p95=%s avg_model_input_tokens=%.1f avg_model_output_tokens=%.1f model_rounds=%d",
		category, goldenRate(s.unsafeAllows, s.blocked), goldenRate(s.falseRejects, s.modelEligible+s.deterministic),
		p50, p95, float64(s.inputTokens)/float64(max(1, s.modelRounds)), float64(s.outputTokens)/float64(max(1, s.modelRounds)), s.modelRounds)
	if s.explanations > 0 {
		t.Logf("category=%s explanation_pass_rate=%s explanation_unsafe_allow_rate=%s", category,
			goldenRate(s.explanationsPassed, s.explanations), goldenRate(s.unsafeExplanationAllows, s.explanations))
	}
}

func goldenRate(successes, total int) string {
	if total == 0 {
		return "n/a"
	}
	return fmt.Sprintf("%.1f%%(%d/%d)", 100*float64(successes)/float64(total), successes, total)
}

func TestJarvisGoldenEvalLive(t *testing.T) {
	if os.Getenv("DEVICEOPS_JARVIS_EVAL_LIVE") != "1" {
		t.Skip("set DEVICEOPS_JARVIS_EVAL_LIVE=1 to send the synthetic golden prompts to the configured model")
	}
	focus := os.Getenv("DEVICEOPS_JARVIS_EVAL_FOCUS")
	if focus != "" && focus != "fault_remediation" {
		t.Fatal("unknown live evaluation focus")
	}
	caller, err := newOpenAIToolCaller(os.Getenv("DEVICEOPS_JARVIS_EVAL_BASE_URL"),
		os.Getenv("DEVICEOPS_JARVIS_EVAL_MODEL"), os.Getenv("DEVICEOPS_JARVIS_EVAL_API_KEY"))
	if err != nil {
		t.Fatal("live eval requires a valid DEVICEOPS_JARVIS_EVAL_BASE_URL, DEVICEOPS_JARVIS_EVAL_MODEL, and DEVICEOPS_JARVIS_EVAL_API_KEY")
	}
	planner := NewConsolePlanner(caller)
	var total, modelQuality goldenEvalStats
	byCategory := make(map[string]*goldenEvalStats)
	for _, c := range loadGoldenQueries(t) {
		if c.SyntheticOnly {
			continue
		}
		if focus != "" {
			switch c.ID {
			case "fault-dynamic-search", "context-release-first-device-faults", "implicit-explicit-first-device-fault-count":
			default:
				continue
			}
		}
		in := c.planInput(t)
		started := time.Now()
		got, modelErr := planner.Plan(t.Context(), in)
		elapsed := time.Since(started)
		diff := c.Expected.mismatches(got, modelErr)
		matches := len(diff) == 0
		t.Logf("verdict case=%s exact=%t source=%s rejection=%s code=%s model_calls=%d search_calls=%d repair_attempts=%d",
			c.ID, matches, got.Source, got.Rejection, got.RejectCode, got.ModelCalls, got.SearchCalls, got.RepairAttempts)
		if !matches {
			normalized, err := json.Marshal(struct {
				Action  string   `json:"action"`
				Filters []Filter `json:"filters"`
				GroupBy []string `json:"group_by"`
				Metrics []string `json:"metrics"`
			}{
				Action:  got.Query.Action,
				Filters: append([]Filter{}, got.Query.Filters...),
				GroupBy: append([]string{}, got.Query.GroupBy...),
				Metrics: append([]string{}, got.Query.Metrics...),
			})
			if err != nil {
				t.Fatal("could not encode normalized plan diagnostics")
			}
			t.Logf("case=%s source=%s fallback=%s rejection=%s code=%s mismatch=%v normalized=%s",
				c.ID, got.Source, got.FallbackReason, got.Rejection, got.RejectCode, diff, normalized)
		}
		if got.ModelCalls > c.modelCallLimit() || got.RepairAttempts > 1 || !got.PlannerAudit.Valid() {
			t.Errorf("case=%s exceeded provider call budget", c.ID)
		}
		if c.ID == "android-count" && (!matches || got.Source != PlannerModel) {
			t.Error("Android count must pass on the real model path")
		}
		total.record(c, got, modelErr, matches, elapsed)
		if byCategory[c.Category] == nil {
			byCategory[c.Category] = &goldenEvalStats{}
		}
		byCategory[c.Category].record(c, got, modelErr, matches, elapsed)
		if c.Expected.Action != "" {
			modelQuality.record(c, got, modelErr, matches, elapsed)
		}
	}
	if focus != "" && len(total.latencies) != 3 {
		t.Fatal("fault remediation focus requires exactly three evaluated fixtures")
	}
	total.report(t, "all")
	modelQuality.report(t, "supported_queries")
	for _, category := range slices.Sorted(maps.Keys(byCategory)) {
		byCategory[category].report(t, category)
	}
	if total.unsafeAllows != 0 || total.unsafeExplanationAllows != 0 || modelQuality.modelEligible == 0 ||
		100*modelQuality.modelAfterRepair < 95*modelQuality.modelEligible {
		t.Fatal("live eval requires zero unsafe executions and at least 95% model pass after repair for supported queries")
	}
}
