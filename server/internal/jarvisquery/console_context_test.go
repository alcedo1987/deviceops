package jarvisquery

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestConsoleRefreshBeforeEveryModelCall(t *testing.T) {
	for _, tc := range []struct {
		name       string
		replies    []ToolReply
		revokeAt   int
		wantCalls  int
		wantSearch int
		wantRepair int
	}{
		{
			name: "all three calls",
			replies: []ToolReply{
				syntheticToolReply(searchDatasetTool, `{"query":"设备列表"}`),
				syntheticToolReply(queryDevicesTool, `{"action":"list","invalid_field":"x"}`),
				syntheticToolReply(queryDevicesTool, `{"action":"list","status":"online"}`),
			},
			wantCalls: 3, wantSearch: 1, wantRepair: 1,
		},
		{
			name: "revoked before search continuation",
			replies: []ToolReply{
				syntheticToolReply(searchDatasetTool, `{"query":"设备列表"}`),
			},
			revokeAt: 2, wantCalls: 1, wantSearch: 1,
		},
		{
			name: "revoked before repair",
			replies: []ToolReply{
				syntheticToolReply(searchDatasetTool, `{"query":"设备列表"}`),
				syntheticToolReply(queryDevicesTool, `{"action":"list","invalid_field":"x"}`),
			},
			revokeAt: 3, wantCalls: 2, wantSearch: 1,
		},
		{
			name:     "revoked before initial call",
			revokeAt: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refreshes, calls := 0, 0
			planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				if calls >= len(tc.replies) {
					t.Fatal("unexpected model invocation")
				}
				calls++
				if refreshes != calls {
					t.Fatalf("model call %d preceded by %d authority checks", calls, refreshes)
				}
				return tc.replies[calls-1], nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: "列出在线设备",
				Refresh: func(context.Context) (PlanningAuthority, error) {
					refreshes++
					if refreshes == tc.revokeAt {
						if tc.revokeAt == 1 {
							return PlanningAuthority{}, ErrForbidden
						}
						return PlanningAuthority{Scope: Scope{Global: true}}, nil
					}
					return PlanningAuthority{Scope: Scope{Global: true}, AllowRelease: true}, nil
				},
			})
			wantErr := error(nil)
			if tc.revokeAt == 1 {
				wantErr = ErrForbidden
			} else if tc.revokeAt > 1 {
				wantErr = ErrPlanningContextChanged
			}
			if !errors.Is(err, wantErr) || calls != tc.wantCalls || out.ModelCalls != tc.wantCalls ||
				out.RepairAttempts != tc.wantRepair || out.SearchCalls != tc.wantSearch || !out.PlannerAudit.Valid() {
				t.Fatalf("calls=%d refresh=%d plan=%+v err=%v", calls, refreshes, out, err)
			}
			if wantErr != nil && (out.Query.DatasetID != "" || out.Source == PlannerFastPath) {
				t.Fatalf("authority change returned an executable query or fallback: %+v", out)
			}
		})
	}
}

func TestConsoleContextWindowUTF8AndPrivateQuery(t *testing.T) {
	turn := ContextTurn{
		Ordinal: 1, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List,
		Query: &Query{Filters: []Filter{{"name", "contains", "private raw text"}}},
	}
	w := ContextWindow{turn}
	for i := range 50 {
		w[0].DeviceIDs = append(w[0].DeviceIDs, fmt.Sprint(i)+strings.Repeat("机", 30))
		before := w[0].DeviceIDs
		raw, err := w.ModelJSON()
		if err != nil {
			if !errors.Is(err, ErrPlanningContextChanged) {
				t.Fatal(err)
			}
			w[0].DeviceIDs = before[:len(before)-1]
			raw, err = w.ModelJSON()
			if err != nil || len(raw) < MaxContextBytes-100 || len(raw) > MaxContextBytes ||
				!utf8.Valid(raw) || strings.Contains(string(raw), "private raw text") {
				t.Fatalf("last successful window: bytes=%d err=%v", len(raw), err)
			}
			remaining := MaxContextBytes - len(raw)
			if remaining >= 4 {
				w[0].DeviceIDs = append(w[0].DeviceIDs, strings.Repeat("a", remaining-3))
			} else {
				w[0].DeviceIDs[len(w[0].DeviceIDs)-1] += strings.Repeat("a", remaining)
			}
			exact, err := w.ModelJSON()
			if err != nil || len(exact) != MaxContextBytes || !utf8.Valid(exact) {
				t.Fatalf("exact UTF-8 budget: bytes=%d err=%v", len(exact), err)
			}
			w[0].DeviceIDs[len(w[0].DeviceIDs)-1] += "a"
			if _, err := w.ModelJSON(); !errors.Is(err, ErrPlanningContextChanged) {
				t.Fatalf("accepted a 4097-byte context: %v", err)
			}
			return
		}
	}
	t.Fatal("oversized UTF-8 context was accepted")
}

func TestConsoleContextInheritsAuthorizedOrganizationPrivately(t *testing.T) {
	org := Organization{ProjectID: "synthetic-project", OrgNodeID: strings.Repeat("a", 64), Name: "synthetic private display", OrgPath: []string{"synthetic path"}}
	scope := Scope{Global: true}
	w := ContextWindow{{
		Ordinal: 3, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate,
		Query: &Query{
			DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate,
			Filters: []Filter{{"project_id", "eq", org.ProjectID}, {"org_node_id", "eq", org.OrgNodeID}, {"status", "eq", "online"}},
		},
		Filters: []Filter{{"status", "eq", "online"}}, Organization: &org,
	}}
	p := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
		for _, m := range messages {
			for _, private := range []string{org.Name, org.ProjectID, org.OrgNodeID, org.OrgPath[0]} {
				if strings.Contains(m.Content, private) {
					t.Fatal("model received a private organization value")
				}
			}
		}
		return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","platform":"linux","inherit_previous":true}`), nil
	}))
	got, err := p.Plan(t.Context(), PlanInput{
		Input: "那 Linux 呢", UseThreadContext: true,
		Refresh: func(context.Context) (PlanningAuthority, error) {
			return PlanningAuthority{Scope: scope, AllowOrganization: true, Window: w}, nil
		},
	})
	if err != nil || got.Organization == nil || got.Organization.OrgNodeID != org.OrgNodeID ||
		!slices.Equal(got.ContextOrdinals, []int64{3}) ||
		!slices.Contains(got.Conditions, Condition{Filter: Filter{"status", "eq", "online"}, Origin: OriginInherited}) {
		t.Fatalf("organization refinement lost the authorized source: %+v %v", got, err)
	}
}

func TestRefineRemoteSelectionUsesOnlyAuthorizedFilters(t *testing.T) {
	previous := Query{
		DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, Limit: RemoteLimit, RemoteSelection: true,
		Filters: []Filter{{"platform", "eq", "windows"}, {"status", "eq", "online"}},
	}
	for _, tc := range []struct {
		name, input         string
		priorExtra          []Filter
		denyRemote, denyOrg bool
		wantOrganization    string
		wantFilter          Filter
		wantMatch           bool
		wantErr             error
	}{
		{name: "Chrome bare organization", input: "只看一号线的", wantMatch: true, wantOrganization: "一号线",
			wantFilter: Filter{"platform", "eq", "windows"}},
		{name: "replace platform", input: "换成 Android", wantMatch: true, wantFilter: Filter{"platform", "eq", "android"}},
		{name: "cannot select history row", input: "只看第一台"},
		{name: "cannot drop old ID", input: "换成 Android", priorExtra: []Filter{{"device_id", "eq", "old-synthetic"}},
			wantMatch: true, wantErr: ErrUnplannable},
		{name: "explicit fresh ID", input: "只看设备 ID: new-synthetic", priorExtra: []Filter{{"device_id", "eq", "old-synthetic"}},
			wantMatch: true, wantFilter: Filter{"device_id", "eq", "new-synthetic"}},
		{name: "cannot drop prior org", input: "换成 Android",
			priorExtra: []Filter{{"project_id", "eq", "previous-project"}, {"org_node_id", "eq", strings.Repeat("a", 64)}},
			wantMatch:  true, wantErr: ErrUnplannable},
		{name: "permission revoked", input: "换成 Android", denyRemote: true, wantMatch: true, wantErr: ErrRemoteForbidden},
		{name: "organization permission revoked", input: "只看一号线的", denyOrg: true, wantMatch: true, wantErr: ErrForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := previous
			prior.Filters = append(slices.Clone(previous.Filters), tc.priorExtra...)
			got, matched, err := RefineRemoteSelection(PlanInput{
				Input: tc.input, Previous: &prior, Scope: Scope{Global: true}, AllowRemote: !tc.denyRemote, AllowOrganization: !tc.denyOrg,
			})
			if matched != tc.wantMatch || !errors.Is(err, tc.wantErr) {
				t.Fatalf("matched=%t plan=%+v err=%v", matched, got, err)
			}
			if err != nil || !matched {
				if got.Query.DatasetID != "" {
					t.Fatalf("failure returned an executable query: %+v", got)
				}
				return
			}
			if !got.Query.RemoteSelection || got.Query.Limit != RemoteLimit || got.Query.Action != List ||
				got.OrganizationName != tc.wantOrganization || !slices.Contains(got.Query.Filters, tc.wantFilter) ||
				slices.ContainsFunc(got.Query.Filters, func(f Filter) bool { return f.Value == "old-synthetic" }) ||
				got.Source != PlannerFastPath || got.FallbackReason != NoFallback || got.ModelCalls != 0 || len(got.ContextOrdinals) != 0 {
				t.Fatalf("unexpected remote refinement: %+v", got)
			}
		})
	}
}

func TestConsoleIndependentQueryRejectsForgedProvenanceWithoutFallback(t *testing.T) {
	for _, field := range []string{`"parent_ordinal":9`, `"dependencies":[]`, `"inherit_previous":true,"inherit_previous":false`,
		`"draft_id":null`, `"after_ordinal":2`, `"confirmed":false`, `"preview_proof":null`, `"proposal_sha256":null`} {
		t.Run(field, func(t *testing.T) {
			calls := 0
			p := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				calls++
				return syntheticToolReply(queryDevicesTool, `{"action":"aggregate","platform":"android",`+field+`}`), nil
			}))
			out, err := p.Plan(t.Context(), PlanInput{Input: "Android有多少台?", Scope: Scope{Global: true}, UseThreadContext: true})
			if !errors.Is(err, ErrUnplannable) || out.Query.DatasetID != "" || out.Source != PlannerRejected ||
				out.RejectCode != contextNotGrounded || out.RepairAttempts != 0 || calls != 1 {
				t.Fatalf("forged provenance reached repair, execution, or fast fallback: %+v calls=%d err=%v", out, calls, err)
			}
		})
	}
}

func TestConsoleDraftWaterlineCutsAllReferences(t *testing.T) {
	const oldDevice = "pre-draft-device"
	const newDevice = "post-draft-device"
	const oldTask = "00000110-0000-4000-8000-000000000001"
	const newTask = "00000110-0000-4000-8000-000000000002"
	for _, tc := range []struct {
		name, input, dataset, tool, args string
		wantRejection                    QueryRejection
	}{
		{"device", "第一台设备的故障明细", DatasetDevices, queryFaultsTool,
			`{"action":"list","device_id":"post-draft-device"}`, rejectAmbiguous},
		{"release", "列出本次升级的失败设备", DatasetDeliveryOutcomes, queryDeliveryTool,
			`{"action":"list","outcome":"failed","task_id":"00000110-0000-4000-8000-000000000002"}`, rejectAmbiguous},
		{"implicit", "CPU 和内存多少？", DatasetDevices, queryHealthTool,
			`{"action":"lookup","device_id":"post-draft-device"}`, rejectMissingDevice},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := ContextTurn{Ordinal: 2, DatasetID: tc.dataset, DatasetVersion: DatasetVersion, Action: List,
				DeviceIDs: []string{oldDevice}}
			fresh := ContextTurn{Ordinal: 4, DatasetID: tc.dataset, DatasetVersion: DatasetVersion, Action: List,
				DeviceIDs: []string{newDevice}}
			if tc.dataset == DatasetDeliveryOutcomes {
				old.TaskIDs, fresh.TaskIDs = []string{oldTask}, []string{newTask}
			}
			window := ContextWindow{old}
			calls := 0
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				calls++
				if len(messages) != 3 || !strings.Contains(messages[1].Content, newDevice) ||
					mentionsAny(messages[1].Content, oldDevice, oldTask, "draft_after_ordinal", "preview_proof") {
					t.Fatalf("unexpected model window: %+v", messages)
				}
				return syntheticToolReply(tc.tool, tc.args), nil
			}))
			input := PlanInput{
				Input: tc.input, UseThreadContext: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, AllowMonitor: true, AllowRelease: true,
						Window: window, DraftAfterOrdinal: 2}, nil
				},
			}
			out, err := planner.Plan(t.Context(), input)
			if !errors.Is(err, ErrUnplannable) || out.Rejection != tc.wantRejection || calls != 0 || len(out.ContextOrdinals) != 0 {
				t.Fatalf("old reference crossed the waterline: %+v, %v, calls=%d", out, err, calls)
			}
			window = append(window, fresh)
			out, err = planner.Plan(t.Context(), input)
			if err != nil || calls != 1 || !slices.Equal(out.ContextOrdinals, []int64{4}) || window[0].Ordinal != 2 {
				t.Fatalf("new reference did not bind to the new anchor: %+v, %v, calls=%d", out, err, calls)
			}
		})
	}
}

func TestConsoleContextEnvelopeNullableOptionalFields(t *testing.T) {
	const deviceID = "synthetic-device"
	independent := PlanInput{UseThreadContext: true}
	bound := independent
	bound.contextBinding = threadBinding{ordinal: 2, dataset: DatasetDevices, deviceID: deviceID}
	chooser := independent
	chooser.Input = "帮我连一下那台平板屏幕"
	inherited := independent
	inherited.contextBinding = threadBinding{ordinal: 2, dataset: DatasetDevices, inherit: true}

	for _, tc := range []struct {
		name      string
		input     PlanInput
		tool      string
		arguments string
		reject    bool
	}{
		{"bound device with nullable alternative selectors", bound, queryDevicesTool,
			`{"device_id":"synthetic-device","name_eq": null, "name_contains":null,"organization_name": null}`, false},
		{"bound device with nonnull alternative name", bound, queryDevicesTool,
			`{"device_id":"synthetic-device","name_eq":"other-device"}`, true},
		{"bound device with nonnull name substring", bound, queryDevicesTool,
			`{"device_id":"synthetic-device","name_contains":"other-device"}`, true},
		{"bound device with nonnull organization even if null follows", bound, queryDevicesTool,
			`{"device_id":"synthetic-device","organization_name":"other-org","organization_name":null}`, true},
		{"bound device still requires its authorized ID", bound, queryDevicesTool, `{"device_id":null}`, true},
		{"manual chooser with nullable device and platform", chooser, remoteDevicesTool, `{"device_id":null, "platform": null}`, false},
		{"manual chooser with nonnull device", chooser, remoteDevicesTool, `{"device_id":"other-device"}`, true},
		{"manual chooser with nonnull platform even if null follows", chooser, remoteDevicesTool,
			`{"platform":"android","platform":null}`, true},
		{"noninherit false", independent, queryDevicesTool, `{"inherit_previous":false}`, false},
		{"noninherit null", independent, queryDevicesTool, `{"inherit_previous": null}`, false},
		{"noninherit true", independent, queryDevicesTool, `{"inherit_previous":true}`, true},
		{"noninherit invalid non-boolean", independent, queryDevicesTool, `{"inherit_previous":"false"}`, true},
		{"noninherit other tool false", independent, queryFaultsTool, `{"inherit_previous":false}`, false},
		{"inherit true", inherited, queryDevicesTool, `{"inherit_previous":true}`, false},
		{"inherit false", inherited, queryDevicesTool, `{"inherit_previous":false}`, true},
		{"inherit null", inherited, queryDevicesTool, `{"inherit_previous":null}`, true},
		{"inherit equivalent duplicate canonical keys", inherited, queryDevicesTool,
			`{"INHERIT_PREVIOUS":false,"inherit_previous":true}`, true},
		{"source metadata remains forbidden when null", independent, queryDevicesTool, `{"source_turn":null}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.input.checkContextEnvelope(tc.tool, tc.arguments)
			if (got != nil) != tc.reject || got != nil && (got.code != contextNotGrounded || got.canRepair()) {
				t.Fatalf("unexpected envelope result: %v", got)
			}
		})
	}
}

func TestConsoleContextDocumentedNullSelectorsReachPlanner(t *testing.T) {
	scope := Scope{Global: true}
	for _, tc := range []struct {
		name, input, tool, arguments string
		window                       ContextWindow
		filters                      []Filter
		remote                       bool
	}{
		{"bound query", "查看第一台设备", queryDevicesTool,
			`{"action":"lookup","device_id":"synthetic-device","name_eq":null,"name_contains":null,"organization_name":null}`,
			ContextWindow{{Ordinal: 2, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, DeviceIDs: []string{"synthetic-device"}}},
			[]Filter{{"device_id", "eq", "synthetic-device"}}, false},
		{"manual chooser", "帮我连一下那台平板屏幕", remoteDevicesTool,
			`{"device_id":null,"platform":null}`, nil, []Filter{{"status", "eq", "online"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				return syntheticToolReply(tc.tool, tc.arguments), nil
			}))
			out, err := p.Plan(t.Context(), PlanInput{
				Input: tc.input, UseThreadContext: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: scope, AllowRemote: tc.remote, AllowOrganization: true, Window: tc.window}, nil
				},
			})
			if err != nil || out.Source != PlannerModel || out.ModelCalls != 1 || out.RepairAttempts != 0 ||
				!out.Normalized || out.Query.RemoteSelection != tc.remote || !slices.Equal(out.Query.Filters, tc.filters) {
				t.Fatalf("the documented nullable options prevented an executable plan: %+v, %v", out, err)
			}
		})
	}
}

func TestConsoleBoundDeviceToolSchemasPreserveContext(t *testing.T) {
	const firstID, secondID = "synthetic-z", "synthetic-a"
	window := ContextWindow{
		{Ordinal: 1, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, DeviceIDs: []string{"synthetic-earlier"}},
		{Ordinal: 2, DatasetID: DatasetDeliveryOutcomes, DatasetVersion: DatasetVersion, Action: List, DeviceIDs: []string{firstID, secondID}},
	}
	windowJSON, err := window.ModelJSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, input, tool, action, deviceID string
		search                              bool
	}{
		{"first device fault list", "看看第一台最近的告警", queryFaultsTool, List, firstID, true},
		{"second device inventory lookup", "看看第二台设备的当前状态", queryDevicesTool, Lookup, secondID, false},
		{"first device fault aggregate", "第一台设备最近有多少条告警", queryFaultsTool, Aggregate, firstID, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
				calls++
				if len(messages) < 3 || messages[1].Role != "assistant" || messages[1].Content != string(windowJSON) {
					t.Fatalf("explicit binding lost the full context window: %+v", messages)
				}
				if prompt := messages[0].Content; !strings.Contains(prompt, "the single allowed device_id value from the query tool schema") ||
					strings.Contains(prompt, "starting at 1") {
					t.Fatalf("binding prompt did not use the server's schema value: %s", prompt)
				}
				queryTools := 0
				for _, tool := range tools {
					if queryToolDataset(tool.Function.Name) == "" {
						continue
					}
					queryTools++
					parameters := tool.Function.Parameters
					device := parameters["properties"].(map[string]any)["device_id"].(map[string]any)
					if enum, ok := device["enum"].([]string); !ok || !slices.Equal(enum, []string{tc.deviceID}) ||
						!slices.Equal(parameters["required"].([]string), []string{"action", "device_id"}) {
						t.Fatalf("%s did not require the single bound device: %+v", tool.Function.Name, parameters)
					}
				}
				if queryTools != 4 {
					t.Fatalf("expected four authorized query tools, got %d", queryTools)
				}
				if tc.search && calls == 1 {
					return syntheticToolReply(searchDatasetTool, `{"query":"最近的告警"}`), nil
				}
				return syntheticToolReply(tc.tool, fmt.Sprintf(`{"action":%q,"device_id":%q}`, tc.action, tc.deviceID)), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: tc.input, UseThreadContext: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, AllowMonitor: true, AllowRelease: true, Window: window}, nil
				},
			})
			wantCalls := 1
			if tc.search {
				wantCalls = 2
			}
			if err != nil || out.Source != PlannerModel || calls != wantCalls || out.RepairAttempts != 0 ||
				out.Query.Action != tc.action || !slices.Equal(out.Query.Filters, []Filter{{"device_id", "eq", tc.deviceID}}) ||
				!slices.Equal(out.ContextOrdinals, []int64{1, 2}) {
				t.Fatalf("explicit query lost its action, selector, or provenance: %+v %v (%d model calls)", out, err, calls)
			}
		})
	}
}

func TestConsoleBoundDeviceToolSchemasIsolateBindings(t *testing.T) {
	base := consoleToolDefinitions(false, false, false, false, false)
	first := boundDeviceToolDefinitions(base, "synthetic-first")
	second := boundDeviceToolDefinitions(first, "synthetic-second")
	for _, tc := range []struct {
		tools    []ToolDefinition
		enum     []string
		required []string
	}{
		{base, nil, []string{"action"}},
		{first, []string{"synthetic-first"}, []string{"action", "device_id"}},
		{second, []string{"synthetic-second"}, []string{"action", "device_id"}},
	} {
		parameters := tc.tools[0].Function.Parameters
		device := parameters["properties"].(map[string]any)["device_id"].(map[string]any)
		enum, _ := device["enum"].([]string)
		if !slices.Equal(enum, tc.enum) || !slices.Equal(parameters["required"].([]string), tc.required) {
			t.Fatalf("binding mutated another schema or duplicated a required field: %+v", parameters)
		}
	}
}

func TestConsoleImplicitMonitoringRouting(t *testing.T) {
	for _, tc := range []struct {
		input, dataset string
		window         bool
	}{
		{"列出有故障的设备", "", false},
		{"只看故障设备", "", true},
		{"再看这批里的故障设备", "", false},
		{"故障问题是什么？", DatasetFaultEvents, true},
		{"什么故障？", DatasetFaultEvents, true},
		{"故障原因是什么？", DatasetFaultEvents, true},
		{"什么故障原因？", DatasetFaultEvents, true},
		{"故障明细", DatasetFaultEvents, true},
		{"故障详情", DatasetFaultEvents, true},
		{"具体告警有哪些？", DatasetFaultEvents, true},
		{"健康状况怎么样？", DatasetDeviceHealth, true},
		{"CPU 和内存多少？", DatasetDeviceHealth, true},
		{"最近有什么故障问题？", DatasetFaultEvents, false},
		{"列出最近的故障事件", DatasetFaultEvents, false},
		{"最近有哪些未解决的低级告警？", DatasetFaultEvents, false},
		{"查看昨天的故障明细", DatasetFaultEvents, false},
		{"列出当前可见设备的故障详情", DatasetFaultEvents, false},
		{"查设备 ID：DEV-X 的故障明细", DatasetFaultEvents, false},
		{"查看设备名称「昨日故障详情」的健康状态", DatasetDeviceHealth, false},
		{"第一台设备最近有多少条告警", DatasetFaultEvents, true},
		{"对比上周告警趋势", "", false},
		{"预测明天的故障", "", false},
		{"如何修复设备故障", "", false},
	} {
		t.Run(tc.input, func(t *testing.T) {
			if got := RequestedDataset(tc.input); got != tc.dataset {
				t.Fatalf("dataset %q, want %q", got, tc.dataset)
			}
			if got := NeedsThreadContext(tc.input); got != tc.window {
				t.Fatalf("context needed %t, want %t", got, tc.window)
			}
		})
	}
}

func TestConsoleP32MonitoringPhraseKey(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"请帮我 ， 查一下： 故障问题是什么？", "故障问题是什么"},
		{"给我, 看一下 , CPU 和内存多少？", "cpu和内存多少"},
		{"麻烦看看故障明细", "故障明细"},
		{"请问，，查一下故障明细", "，查一下故障明细"},
		{"请问：故障明细", "：故障明细"},
		{"请问麻烦看看故障明细", "麻烦看看故障明细"},
		{"看看查一下故障明细", "查一下故障明细"},
		{"查一下，请问故障明细", "请问故障明细"},
		{"请问故障明细呢？", "故障明细呢"},
		{"请问故障明细吗？", "故障明细吗"},
		{"请问列出故障明细", "列出故障明细"},
		{"请问第一台设备的故障明细", "第一台设备的故障明细"},
		{"请问上周的故障趋势", "上周的故障趋势"},
		{"请问不要看这台设备", "不要看这台设备"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			if got := monitoringPhraseKey(tc.input); got != tc.want {
				t.Fatalf("key = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestConsoleP32RoutingAcrossEntrypoints(t *testing.T) {
	for _, tc := range []struct {
		inputs      []string
		dataset     string
		ref         threadReferenceKind
		implicit    bool
		rangeQuery  bool
		resolved    string
		inventory   bool
		unsupported QueryRejection
	}{
		{inputs: []string{"帮我查一下故障问题是什么？", "请问什么故障？", "麻烦看看故障明细", "请帮我，查一下：故障详情？"},
			dataset: DatasetFaultEvents, ref: threadImplicitDevice, implicit: true},
		{inputs: []string{"看一下健康状况怎么样？", "帮我看看 CPU 和内存多少？"},
			dataset: DatasetDeviceHealth, ref: threadImplicitDevice, implicit: true},
		{inputs: []string{"当前全部故障详情", "查看全部故障明细", "列出所有故障问题", "当前有哪些故障明细", "所有故障问题",
			"请问最近有什么故障问题？", "所有设备的故障问题", "全部终端的故障明细", "目前所有故障详情", "现在全部故障明细",
			"查看当前范围内的故障详情", "列出权限范围内终端的故障明细"}, dataset: DatasetFaultEvents, rangeQuery: true},
		{inputs: []string{"查看全部未解决的故障详情"}, dataset: DatasetFaultEvents, rangeQuery: true, resolved: "false"},
		{inputs: []string{"查看所有已解决的故障详情"}, dataset: DatasetFaultEvents, rangeQuery: true, resolved: "true"},
		{inputs: []string{"查看昨天的故障明细", "最近有哪些未解决的低级告警？", "查看设备名称「限定探针」的故障详情",
			"查看所有设备名称「限定探针」的故障详情", "查看设备名称「明天会有什么故障」的故障详情"}, dataset: DatasetFaultEvents},
		{inputs: []string{"帮我查一下有故障的设备", "请问有哪些故障设备", "列出全部故障设备", "查看所有故障设备",
			"当前全部故障终端", "再看这批里的故障设备"}, inventory: true},
		{inputs: []string{"只看故障设备"}, ref: threadSameDataset, inventory: true},
		{inputs: []string{"请问只看故障设备", "列出组织「东区」全部故障设备", "列出全部 Android 故障设备",
			"列出全部在线故障设备", "列出故障明细", "当前有哪些设备的故障明细", "请问故障明细吗？"}},
		{inputs: []string{"请问故障明细呢？"}, ref: threadSameDataset},
		{inputs: []string{"请问第一台设备的故障明细"}, dataset: DatasetFaultEvents, ref: threadDevicePosition},
		{inputs: []string{"帮我分析一下故障原因并写诊断报告", "请问明天会有什么故障", "请问那台设备明天会有什么故障"},
			unsupported: rejectMonitoringOperation},
		{inputs: []string{"请问明天会有哪些故障趋势"}, unsupported: rejectHistoricalTrend},
	} {
		for _, input := range tc.inputs {
			t.Run(input, func(t *testing.T) {
				q := analyzeConsoleQuestion(input)
				if got := RequestedDataset(input); got != tc.dataset {
					t.Fatalf("RequestedDataset = %q, want %q", got, tc.dataset)
				}
				if got := NeedsThreadContext(input); got != (tc.ref != noThreadReference) {
					t.Fatalf("NeedsThreadContext = %t, want reference %v", got, tc.ref)
				}
				if q.monitoring.implicit != tc.implicit || q.monitoring.scopedRange != tc.rangeQuery ||
					q.monitoring.resolved != tc.resolved || q.faultInventory != tc.inventory || q.unsupported != tc.unsupported {
					t.Fatalf("unexpected classification: %+v", q)
				}
				if tc.unsupported == "" && q.ref.kind != tc.ref {
					t.Fatalf("reference = %v, want %v", q.ref.kind, tc.ref)
				}
			})
		}
	}
}

func TestConsoleP32PoliteMonitoringKeepsAnchorRules(t *testing.T) {
	complete := ContextWindow{
		{Ordinal: 1, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, DeviceIDs: []string{"synthetic-older"}},
		{Ordinal: 2, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, DeviceIDs: []string{"synthetic-anchor"}},
	}
	multiple := cloneContextWindow(complete)
	multiple[1].DeviceIDs = append(multiple[1].DeviceIDs, "synthetic-other")
	for _, tc := range []struct {
		name, input, tool, action string
		window                    ContextWindow
		blocked, clarified        int64
		thread                    bool
		refusal                   QueryRejection
		code                      string
	}{
		{name: "fault list", input: "帮我查一下故障问题是什么？", tool: queryFaultsTool, action: List, window: complete, thread: true},
		{name: "health lookup", input: "帮我看看 CPU 和内存多少？", tool: queryHealthTool, action: Lookup, window: complete, thread: true},
		{name: "implicit action cannot change", input: "麻烦看看故障明细", tool: queryFaultsTool, action: Aggregate, window: complete, thread: true, code: contextNotGrounded},
		{name: "disabled thread", input: "帮我查一下故障问题是什么？", window: complete, refusal: rejectMissingDevice},
		{name: "missing anchor", input: "请问什么故障？", thread: true, refusal: rejectMissingDevice},
		{name: "multiple devices", input: "看一下健康状况怎么样？", window: multiple, thread: true, refusal: rejectMissingDevice},
		{name: "terminal barrier", input: "麻烦看看故障明细", window: complete, blocked: 2, thread: true, refusal: rejectMissingDevice},
		{name: "ordinary clarification barrier", input: "请问健康状况怎么样？", window: complete, clarified: 2, thread: true, refusal: rejectMissingDevice},
		{name: "future phrase with explicit target", input: "请问那台设备明天会有什么故障", window: complete, thread: true, refusal: rejectMonitoringOperation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modelCalls := 0
			caller := ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				modelCalls++
				if tc.refusal != "" {
					t.Fatalf("planner called the model for %q", tc.refusal)
				}
				want := `[{"ordinal":2,"dataset_id":"devices.current","dataset_version":1,"action":"list","device_ids":["synthetic-anchor"]}]`
				if len(messages) != 3 || messages[1].Role != "assistant" || messages[1].Content != want || messages[2].Content != tc.input {
					t.Fatalf("model saw something other than one anchor and the original input: %+v", messages)
				}
				return syntheticToolReply(tc.tool, fmt.Sprintf(`{"action":%q,"device_id":"synthetic-anchor"}`, tc.action)), nil
			})
			out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{
				Input: tc.input, UseThreadContext: tc.thread,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, AllowMonitor: true, Window: tc.window,
						BlockedContextOrdinal: tc.blocked, BlockedImplicitOrdinal: tc.clarified}, nil
				},
			})
			if tc.refusal != "" || tc.code != "" {
				if !errors.Is(err, ErrUnplannable) || out.Rejection != tc.refusal || out.RejectCode != tc.code ||
					out.Source != PlannerRejected || out.Query.DatasetID != "" || out.Clarification != nil || out.RepairAttempts != 0 {
					t.Fatalf("unsafe plan or wrong refusal: %+v, err=%v", out, err)
				}
				return
			}
			if err != nil || modelCalls != 1 || out.Source != PlannerModel || out.Query.Action != tc.action ||
				!slices.Equal(out.Query.Filters, []Filter{{"device_id", "eq", "synthetic-anchor"}}) || !slices.Equal(out.ContextOrdinals, []int64{2}) {
				t.Fatalf("normalized implicit plan did not honor its anchor or action: %+v, err=%v", out, err)
			}
		})
	}
}

func TestConsoleP32IndependentQueriesIgnorePrevious(t *testing.T) {
	const old = "device-from-earlier-turn"
	prior := &Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Lookup,
		Filters: []Filter{{"device_id", "eq", old}}}
	for _, tc := range []struct {
		input, tool, dataset, args string
		thread                     bool
		filters                    []Filter
	}{
		{"当前全部故障详情", queryFaultsTool, DatasetFaultEvents, `{"action":"list"}`, true, nil},
		{"查看全部未解决的故障详情", queryFaultsTool, DatasetFaultEvents, `{"action":"list","resolved":false}`, false,
			[]Filter{{"resolved", "eq", "false"}}},
		{"列出全部故障设备", queryDevicesTool, DatasetDevices, `{"action":"list","status":"error"}`, false,
			[]Filter{{"status", "eq", "error"}}},
	} {
		t.Run(tc.input, func(t *testing.T) {
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
				if len(messages) != 2 || messages[0].Role != "system" || messages[1].Role != "user" || messages[1].Content != tc.input {
					t.Fatalf("unexpected independent messages: %+v", messages)
				}
				for _, tool := range tools {
					if properties, ok := tool.Function.Parameters["properties"].(map[string]any); ok {
						if _, inherits := properties["inherit_previous"]; inherits {
							t.Fatalf("independent tool %q still advertises inheritance", tool.Function.Name)
						}
					}
				}
				return syntheticToolReply(tc.tool, tc.args), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: tc.input, Previous: prior, UseThreadContext: tc.thread,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, AllowMonitor: true, Window: ContextWindow{
						{Ordinal: 2, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Lookup, DeviceIDs: []string{old}, Query: prior},
					}}, nil
				},
			})
			if err != nil || out.Source != PlannerModel || out.ModelCalls != 1 || out.Query.DatasetID != tc.dataset ||
				out.Query.Action != List || out.Query.Limit != DefaultLimit || !slices.Equal(out.Query.Filters, tc.filters) || len(out.ContextOrdinals) != 0 {
				t.Fatalf("independent plan unexpectedly inherited history: %+v, err=%v", out, err)
			}
		})
	}
}

func TestConsoleP32ScopedFaultRejectsForgedEnvelopeWithoutThread(t *testing.T) {
	for _, field := range []string{`"device_id":"forged"`, `"name_eq":"forged"`, `"name_contains":"forged"`,
		`"organization_name":"forged"`, `"context_ordinal":3`, `"inherit_previous":true`} {
		t.Run(field, func(t *testing.T) {
			planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				return syntheticToolReply(queryFaultsTool, `{"action":"list",`+field+`}`), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{Input: "当前全部故障详情", Scope: Scope{Global: true}, AllowMonitor: true})
			if !errors.Is(err, ErrUnplannable) || out.RejectCode != contextNotGrounded || out.ModelCalls != 1 ||
				out.RepairAttempts != 0 || out.Source != PlannerRejected || out.Query.DatasetID != "" || out.Clarification != nil {
				t.Fatalf("forged context reached repair, fallback, or execution: %+v, err=%v", out, err)
			}
		})
	}
}

func TestConsoleP32ConstraintsRepairUnexpectedPlans(t *testing.T) {
	const rangeInput = "查看全部未解决的故障详情"
	const inventoryInput = "列出全部故障设备"
	const clarification = `{"clarify_reason":"missing_intent","missing_field":"action","remote_selection":false}`
	for _, tc := range []struct{ name, input, tool, initial string }{
		{"scoped clarification", rangeInput, clarifyTool, clarification},
		{"scoped rejection", rangeInput, rejectQueryTool, `{"reason":"ambiguous"}`},
		{"scoped resolution dropped", rangeInput, queryFaultsTool, `{"action":"list"}`},
		{"scoped resolution flipped", rangeInput, queryFaultsTool, `{"action":"list","resolved":true}`},
		{"scoped arbitrary severity", rangeInput, queryFaultsTool, `{"action":"list","resolved":false,"severity":"low"}`},
		{"scoped arbitrary limit", rangeInput, queryFaultsTool, `{"action":"list","resolved":false,"limit":2}`},
		{"scoped arbitrary window", rangeInput, queryFaultsTool, `{"action":"list","resolved":false,"occurred_from":"2026-12-05T00:00:00Z","occurred_before":"2026-12-06T00:00:00Z"}`},
		{"inventory clarification", inventoryInput, clarifyTool, clarification},
		{"inventory rejection", inventoryInput, rejectQueryTool, `{"reason":"ambiguous"}`},
		{"inventory wrong dataset", inventoryInput, queryFaultsTool, `{"action":"list"}`},
		{"inventory wrong status", inventoryInput, queryDevicesTool, `{"action":"list","status":"online"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tool, dataset, corrected, filter := queryFaultsTool, DatasetFaultEvents, `{"action":"list","resolved":false}`, Filter{"resolved", "eq", "false"}
			if tc.input == inventoryInput {
				tool, dataset, corrected, filter = queryDevicesTool, DatasetDevices, `{"action":"list","status":"error"}`, Filter{"status", "eq", "error"}
			}
			calls := 0
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				calls++
				if calls == 1 {
					return syntheticToolReply(tc.tool, tc.initial), nil
				}
				if calls != 2 || !strings.Contains(messages[len(messages)-1].Content, `"error_code":"constraint_mismatch"`) {
					t.Fatalf("expected one controlled repair: %+v", messages)
				}
				return syntheticToolReply(tool, corrected), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: tc.input, Scope: Scope{Global: true}, AllowMonitor: true, AllowClarification: true,
			})
			if err != nil || calls != 2 || out.Source != PlannerModel || out.RepairAttempts != 1 || out.FirstRejectCode != "constraint_mismatch" ||
				out.Clarification != nil || out.Rejection != "" || out.Query.DatasetID != dataset || out.Query.Action != List ||
				out.Query.Limit != DefaultLimit || !slices.Equal(out.Query.Filters, []Filter{filter}) {
				t.Fatalf("plan did not recover the exact request: %+v, calls=%d, err=%v", out, calls, err)
			}
		})
	}
}

func TestConsoleP32InventoryDeterministicFallback(t *testing.T) {
	prior := &Query{DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate,
		Filters: []Filter{{"platform", "eq", "windows"}, {"status", "eq", "online"}}}
	for _, tc := range []struct {
		input, action string
		window        ContextWindow
		filters       []Filter
	}{
		{"列出全部故障设备", List, nil, []Filter{{"status", "eq", "error"}}},
		{"查看所有故障设备", List, nil, []Filter{{"status", "eq", "error"}}},
		{"当前全部故障终端", List, nil, []Filter{{"status", "eq", "error"}}},
		{"只看故障设备", Aggregate, ContextWindow{
			{Ordinal: 2, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Aggregate, Query: prior},
		}, []Filter{{"platform", "eq", "windows"}, {"status", "eq", "error"}}},
		{"只看故障设备", "", nil, nil},
	} {
		t.Run(tc.input+"/"+tc.action, func(t *testing.T) {
			out, err := NewConsolePlanner(nil).Plan(t.Context(), PlanInput{
				Input: tc.input, UseThreadContext: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, Window: tc.window}, nil
				},
			})
			if tc.action == "" {
				if !errors.Is(err, ErrUnplannable) || out.Rejection != rejectAmbiguous || out.Query.DatasetID != "" {
					t.Fatalf("missing previous context became a standalone query: %+v, err=%v", out, err)
				}
				return
			}
			if err != nil || out.Source != PlannerFastPath || out.ModelCalls != 0 || out.Query.DatasetID != DatasetDevices ||
				out.Query.RemoteSelection || out.Query.Action != tc.action || !slices.Equal(out.Query.Filters, tc.filters) {
				t.Fatalf("wrong deterministic inventory plan: %+v, err=%v", out, err)
			}
		})
	}
}

func TestConsoleP31RoutingAcrossEntrypoints(t *testing.T) {
	const firstID, secondID = "synthetic-z", "synthetic-a"
	scope := Scope{Global: true}
	picker := Query{
		DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, Limit: RemoteLimit, RemoteSelection: true,
		Filters: []Filter{{"platform", "eq", "windows"}, {"status", "eq", "online"}},
	}
	for _, tc := range []struct {
		name, input, dataset string
		ref                  threadReferenceKind
		deviceIDs            []string
		filter               Filter
		rejection            QueryRejection
	}{
		{name: "first position", input: "第一台设备的故障问题是什么？", dataset: DatasetFaultEvents,
			ref: threadDevicePosition, deviceIDs: []string{firstID, secondID}, filter: Filter{"device_id", "eq", firstID}},
		{name: "second position", input: "第2台设备的故障原因是什么？", dataset: DatasetFaultEvents,
			ref: threadDevicePosition, deviceIDs: []string{firstID, secondID}, filter: Filter{"device_id", "eq", secondID}},
		{name: "fullwidth position", input: "第２部设备的故障明细", dataset: DatasetFaultEvents,
			ref: threadDevicePosition, deviceIDs: []string{firstID, secondID}, filter: Filter{"device_id", "eq", secondID}},
		{name: "that device", input: "那台设备的故障明细", dataset: DatasetFaultEvents,
			ref: threadSingleDevice, deviceIDs: []string{firstID}, filter: Filter{"device_id", "eq", firstID}},
		{name: "this device", input: "这台设备什么故障？", dataset: DatasetFaultEvents,
			ref: threadSingleDevice, deviceIDs: []string{firstID}, filter: Filter{"device_id", "eq", firstID}},
		{name: "previous device", input: "刚才那台设备的故障明细", dataset: DatasetFaultEvents,
			ref: threadSingleDevice, deviceIDs: []string{firstID}, filter: Filter{"device_id", "eq", firstID}},
		{name: "reporting is not a picker filter", input: "只看第一台设备的故障明细", dataset: DatasetFaultEvents,
			ref: threadDevicePosition, deviceIDs: []string{firstID}, filter: Filter{"device_id", "eq", firstID}},
		{name: "multiple targets are not a picker filter", input: "只看这台和那台的故障明细",
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "two pronouns", input: "这台和那台的故障明细",
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "position and pronoun", input: "第一台和那台设备的故障明细",
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "two positions", input: "第一台和第二台的故障问题",
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "two English positions", input: "first device and second device",
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "first unit and English position", input: "首部和 second device 的故障明细",
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "repeated same alias", input: "那台和那台的故障明细",
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "ambiguous marker and position", input: "其中第一台设备的故障明细",
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "two pronouns with period", input: "这台和那台昨天的故障明细", dataset: DatasetFaultEvents,
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "position and pronoun with state", input: "第一台和那台设备未解决的故障明细", dataset: DatasetFaultEvents,
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "two pronouns in alerts", input: "这台和那台的告警", dataset: DatasetFaultEvents,
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "position and pronoun in alerts", input: "第一台和那台设备的告警", dataset: DatasetFaultEvents,
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "release and device references", input: "本次升级中第一台设备安装失败了吗", dataset: DatasetDeliveryOutcomes,
			ref: threadAmbiguousDevices, rejection: rejectAmbiguous},
		{name: "cross dataset rejection", input: "统计发布结果和故障事件", rejection: rejectCrossDataset},
		{name: "free diagnosis", input: "分析那台设备的故障原因并写诊断报告", rejection: rejectMonitoringOperation},
		{name: "free remediation", input: "帮我评估第一台设备的故障根因并给出整改方案", rejection: rejectMonitoringOperation},
		{name: "diagnosis with explicit ID", input: "分析设备 ID：DEV-1 的故障原因并写诊断报告", rejection: rejectMonitoringOperation},
		{name: "diagnosis with no selector", input: "写一份健康诊断报告", rejection: rejectMonitoringOperation},
		{name: "root cause analysis", input: "分析这台设备的故障根因", rejection: rejectMonitoringOperation},
		{name: "historical trend precedence", input: "分析那台设备的故障趋势并写诊断报告", rejection: rejectHistoricalTrend},
		{name: "prediction", input: "预测这台设备明天会发生什么故障？", rejection: rejectMonitoringOperation},
		{name: "referents only in slot", input: "查看设备名称「第一台和那台」的故障明细", dataset: DatasetFaultEvents,
			filter: Filter{"name", "eq", "第一台和那台"}},
		{name: "diagnostic wording only in slot", input: "查看设备名称「诊断报告」的故障明细", dataset: DatasetFaultEvents,
			filter: Filter{"name", "eq", "诊断报告"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := analyzeConsoleQuestion(tc.input).ref.kind; got != tc.ref && (tc.rejection == "" || tc.ref != noThreadReference) {
				t.Fatalf("reference kind = %v, want %v", got, tc.ref)
			}
			if got := RequestedDataset(tc.input); got != tc.dataset {
				t.Fatalf("RequestedDataset = %q, want %q", got, tc.dataset)
			}
			wantsWindow := tc.ref != noThreadReference
			if got := NeedsThreadContext(tc.input); got != wantsWindow {
				t.Fatalf("NeedsThreadContext = %t, want %t", got, wantsWindow)
			}
			in := PlanInput{Input: tc.input, Scope: scope, AllowRemote: true, AllowMonitor: true, AllowRelease: true,
				AllowClarification: true, UseThreadContext: true}
			local := in
			local.Previous = &picker
			if got, matched, err := RefineRemoteSelection(local); err != nil || matched || got.Query.DatasetID != "" {
				t.Fatalf("reference or reporting question became a picker refinement: %+v, matched=%t, err=%v", got, matched, err)
			}
			ids := tc.deviceIDs
			if len(ids) == 0 {
				ids = []string{firstID}
			}
			window := ContextWindow{{Ordinal: 2, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, DeviceIDs: ids}}
			in.Refresh = func(context.Context) (PlanningAuthority, error) {
				return PlanningAuthority{Scope: scope, AllowRemote: true, AllowMonitor: true, AllowRelease: true, Window: window}, nil
			}
			caller := ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				if tc.rejection != "" {
					t.Fatalf("rejection %q must precede the provider", tc.rejection)
				}
				if got := slices.ContainsFunc(messages, func(m ToolMessage) bool { return m.Role == "assistant" }); got != wantsWindow {
					t.Fatalf("provider received unexpected context presence: %t", got)
				}
				field := "device_id"
				if tc.filter.Field == "name" {
					field = "name_eq"
				}
				return syntheticToolReply(queryFaultsTool, fmt.Sprintf(`{"action":"list",%q:%q}`, field, tc.filter.Value)), nil
			})
			out, err := NewConsolePlanner(caller).Plan(t.Context(), in)
			if tc.rejection != "" {
				if !errors.Is(err, ErrUnplannable) || out.Source != PlannerRejected || out.Rejection != tc.rejection ||
					out.FallbackReason != UnsupportedQuery || out.RejectCode != "" || out.Clarification != nil ||
					out.Query.DatasetID != "" || out.ModelCalls != 0 {
					t.Fatalf("unexpected rejection: %+v, err=%v", out, err)
				}
				return
			}
			var wantOrdinals []int64
			if wantsWindow {
				wantOrdinals = []int64{2}
			}
			if err != nil || out.Source != PlannerModel || out.ModelCalls != 1 || out.RepairAttempts != 0 ||
				out.Query.DatasetID != DatasetFaultEvents || out.Query.Action != List ||
				!slices.Equal(out.ContextOrdinals, wantOrdinals) || !slices.Equal(out.Query.Filters, []Filter{tc.filter}) {
				t.Fatalf("unexpected fault plan: %+v, err=%v", out, err)
			}
		})
	}
}

func TestConsoleP31RejectsDisabledThreadContext(t *testing.T) {
	scope := Scope{Global: true}
	for _, tc := range []struct {
		name, input, dataset string
		rejection            QueryRejection
		withPrior            bool
	}{
		{"position", "第一台设备的故障问题是什么？", DatasetFaultEvents, rejectAmbiguous, false},
		{"second position", "第2台设备的故障原因是什么？", DatasetFaultEvents, rejectAmbiguous, false},
		{"that device", "那台设备的故障明细", DatasetFaultEvents, rejectAmbiguous, false},
		{"this device", "这台设备什么故障？", DatasetFaultEvents, rejectAmbiguous, false},
		{"bare monitoring", "故障问题是什么？", DatasetFaultEvents, rejectMissingDevice, false},
		{"bare health", "健康状况怎么样？", DatasetDeviceHealth, rejectMissingDevice, false},
		{"invalid ordinal", "第0台设备的故障明细", "", rejectAmbiguous, false},
		{"two pronouns", "这台和那台的故障明细", "", rejectAmbiguous, false},
		{"position and pronoun", "第一台和那台设备的故障明细", "", rejectAmbiguous, false},
		{"two positions", "第一台和第二台的故障问题", "", rejectAmbiguous, false},
		{"explicit alert", "第一台设备最近有多少条告警", DatasetFaultEvents, rejectAmbiguous, false},
		{"parallel inventory", "查看这台和那台的当前状态", "", rejectAmbiguous, false},
		{"previous and returned window", "刚才那台设备的故障明细", DatasetFaultEvents, rejectAmbiguous, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := PlanInput{Input: tc.input, Scope: scope, AllowMonitor: true, AllowClarification: true, UseThreadContext: false}
			refreshes := 0
			if tc.withPrior {
				in.Previous = &Query{
					DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: Lookup,
					Filters: []Filter{{"device_id", "eq", "synthetic-previous"}},
				}
				in.Refresh = func(context.Context) (PlanningAuthority, error) {
					refreshes++
					return PlanningAuthority{Scope: scope, AllowMonitor: true, Window: ContextWindow{
						{Ordinal: 1, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List,
							DeviceIDs: []string{"synthetic-window"}},
					}}, nil
				}
			}
			caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				t.Fatal("disabled thread context passed a dangling reference to the provider")
				return ToolReply{}, nil
			})
			out, err := NewConsolePlanner(caller).Plan(t.Context(), in)
			if !errors.Is(err, ErrUnplannable) || out.Source != PlannerRejected || out.Rejection != tc.rejection ||
				out.FallbackReason != UnsupportedQuery || out.DatasetID != tc.dataset || out.RejectCode != "" ||
				out.Clarification != nil || out.Query.DatasetID != "" || len(out.ContextOrdinals) != 0 || out.ModelCalls != 0 {
				t.Fatalf("disabled thread context produced unexpected plan: %+v, err=%v", out, err)
			}
			if tc.withPrior && refreshes != 1 {
				t.Fatalf("Refresh did not exercise the fake window, calls=%d", refreshes)
			}
		})
	}
}

func TestConsoleP31ExplicitFaultContextBarriers(t *testing.T) {
	const detail, datedDetail = "第一台设备的故障明细", "第一台设备昨天的故障明细"
	scope := Scope{Global: true}
	w := ContextWindow{{Ordinal: 2, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List,
		DeviceIDs: []string{"synthetic-anchor"}}}
	many := cloneContextWindow(w)
	many[0].DeviceIDs = append(many[0].DeviceIDs, "synthetic-other")
	malformed := cloneContextWindow(w)
	malformed[0].Ordinal = 0
	unauthorized := cloneContextWindow(w)
	unauthorized[0].DatasetID = DatasetDeliveryOutcomes
	for _, tc := range []struct {
		name, input              string
		window                   ContextWindow
		blocked, blockedImplicit int64
		wantErr                  error
		wantAction               string
	}{
		{name: "empty window", input: detail, wantErr: ErrUnplannable},
		{name: "pronoun with multiple candidates", input: "那台设备的故障明细", window: many, wantErr: ErrUnplannable},
		{name: "position out of bounds", input: "第2台设备的故障明细", window: w, wantErr: ErrUnplannable},
		{name: "general barrier", input: detail, window: w, blocked: 3, wantErr: ErrUnplannable},
		{name: "unresolved clarification", input: detail, window: w, blockedImplicit: 3, wantErr: ErrUnplannable},
		{name: "unresolved clarification with existing fault route", input: datedDetail, window: w, blockedImplicit: 3, wantErr: ErrUnplannable},
		{name: "malformed context", input: detail, window: malformed, wantErr: ErrPlanningContextChanged},
		{name: "unauthorized context dataset", input: detail, window: unauthorized, wantErr: ErrPlanningContextChanged},
		{name: "new anchor after barrier", input: detail, window: w, blocked: 1, blockedImplicit: 1},
		{name: "explicit aggregate after an unresolved clarification", input: "第一台设备最近有多少条告警",
			window: w, blockedImplicit: 3, wantAction: Aggregate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			action := tc.wantAction
			if action == "" {
				action = List
			}
			caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				if tc.wantErr != nil {
					t.Fatalf("context error %v must precede the provider", tc.wantErr)
				}
				return syntheticToolReply(queryFaultsTool, fmt.Sprintf(`{"action":%q,"device_id":"synthetic-anchor"}`, action)), nil
			})
			out, err := NewConsolePlanner(caller).Plan(t.Context(), PlanInput{
				Input: tc.input, UseThreadContext: true, AllowClarification: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: scope, AllowMonitor: true, Window: tc.window,
						BlockedContextOrdinal: tc.blocked, BlockedImplicitOrdinal: tc.blockedImplicit}, nil
				},
			})
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("plan=%+v, err=%v, want %v", out, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				if out.Query.DatasetID != "" || out.Clarification != nil || out.ModelCalls != 0 || len(out.ContextOrdinals) != 0 {
					t.Fatalf("unavailable context produced a plan or model request: %+v", out)
				}
				if tc.wantErr == ErrUnplannable && (out.Source != PlannerRejected || out.Rejection != rejectAmbiguous) {
					t.Fatalf("unavailable reference produced the wrong refusal: %+v", out)
				}
				return
			}
			if out.Source != PlannerModel || out.ModelCalls != 1 || out.RepairAttempts != 0 || out.Query.DatasetID != DatasetFaultEvents ||
				out.Query.Action != action || !slices.Equal(out.ContextOrdinals, []int64{2}) ||
				!slices.Equal(out.Query.Filters, []Filter{{"device_id", "eq", "synthetic-anchor"}}) {
				t.Fatalf("explicit reference lost its action or target: %+v", out)
			}
		})
	}
}

func TestConsoleImplicitMonitoringProjectsOnlyBoundAnchor(t *testing.T) {
	const deviceID, earlierID, taskID = "synthetic-bound", "synthetic-older", "4acd24a8-98c0-4b51-9cae-28f3b931a251"
	w := ContextWindow{
		{Ordinal: 5, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, DeviceIDs: []string{earlierID}},
		{Ordinal: 6, DatasetID: DatasetDeliveryOutcomes, DatasetVersion: DatasetVersion, Action: List,
			DeviceIDs: []string{deviceID}, TaskIDs: []string{taskID}, Filters: []Filter{{"outcome", "eq", "failed"}}},
	}
	for _, tc := range []struct {
		name, input, tool, args string
		drift                   bool
	}{
		{"fault", "故障问题是什么？", queryFaultsTool, `{"action":"list","device_id":"synthetic-bound"}`, false},
		{"health", "CPU 和内存多少？", queryHealthTool, `{"action":"lookup","device_id":"synthetic-bound"}`, false},
		{"withhold hidden snapshot drift", "故障明细", searchDatasetTool, `{"query":"故障事件"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls, refreshes int
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				calls++
				want := `[{"ordinal":6,"dataset_id":"delivery.device_outcomes","dataset_version":1,"action":"list","device_ids":["synthetic-bound"]}]`
				if len(messages) != 3 || messages[1].Role != "assistant" || messages[1].Content != want {
					t.Fatalf("model saw a projection other than the single minimal anchor: %+v", messages)
				}
				return syntheticToolReply(tc.tool, tc.args), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: tc.input, UseThreadContext: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					refreshes++
					window := w
					if tc.drift && refreshes == 2 {
						window = slices.Clone(w)
						window[0].DeviceIDs = []string{"synthetic-drift"}
					}
					return PlanningAuthority{Scope: Scope{Global: true}, AllowMonitor: true, AllowRelease: true, Window: window}, nil
				},
			})
			if tc.drift {
				if !errors.Is(err, ErrPlanningContextChanged) || calls != 1 || refreshes != 2 || out.Query.DatasetID != "" {
					t.Fatalf("drift outside the projected window escaped revalidation: %+v %v, calls=%d refreshes=%d", out, err, calls, refreshes)
				}
				return
			}
			if err != nil || calls != 1 || !slices.Equal(out.ContextOrdinals, []int64{6}) ||
				!slices.Equal(out.Query.Filters, []Filter{{"device_id", "eq", deviceID}}) {
				t.Fatalf("bound query lost its exact selector or provenance: %+v %v (%d model calls)", out, err, calls)
			}
		})
	}
}

func TestConsoleImplicitMonitoringRejectsBeforeExecution(t *testing.T) {
	complete := ContextWindow{{Ordinal: 6, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion,
		Action: List, DeviceIDs: []string{"synthetic-bound"}}}
	multiple := cloneContextWindow(complete)
	multiple[0].DeviceIDs = append(multiple[0].DeviceIDs, "synthetic-other")
	for _, tc := range []struct {
		name, input, args string
		window            ContextWindow
		blockedGeneral    int64
		blockedImplicit   int64
		wantReject        QueryRejection
		wantCode          string
	}{
		{name: "empty", input: "什么故障？", wantReject: rejectMissingDevice},
		{name: "multiple", input: "故障详情", window: multiple, wantReject: rejectMissingDevice},
		{name: "hidden target", input: "具体告警有哪些？", window: complete, blockedGeneral: 7, wantReject: rejectMissingDevice},
		{name: "unfinished ordinary clarification", input: "健康状况怎么样？", window: complete, blockedImplicit: 7, wantReject: rejectMissingDevice},
		{name: "generic health without explicit selector", input: "查看健康快照", wantReject: rejectMissingDevice},
		{name: "forecast", input: "预测明天的故障", wantReject: rejectMonitoringOperation},
		{name: "free repair", input: "如何修复设备故障", wantReject: rejectMonitoringOperation},
		{name: "wrong implicit action", input: "故障详情", window: complete, wantCode: contextNotGrounded,
			args: `{"action":"aggregate","device_id":"synthetic-bound"}`},
		{name: "duplicate implicit action hides invalid action", input: "故障详情", window: complete, wantCode: contextNotGrounded,
			args: `{"ACTION":"aggregate","action":"list","device_id":"synthetic-bound"}`},
		{name: "duplicate implicit device hides forged ID", input: "故障详情", window: complete, wantCode: contextNotGrounded,
			args: `{"action":"list","device_id":"synthetic-other","device_id":"synthetic-bound"}`},
		{name: "wrong position rejected before enum validation", input: "看看第一台最近的告警", window: multiple, wantCode: contextNotGrounded,
			args: `{"action":"list","device_id":"synthetic-other"}`},
		{name: "missing device rejected before required validation", input: "故障详情", window: complete, wantCode: contextNotGrounded,
			args: `{"action":"list"}`},
		{name: "null device rejected before required validation", input: "故障详情", window: complete, wantCode: contextNotGrounded,
			args: `{"action":"list","device_id":null}`},
		{name: "forged source rejected before schema validation", input: "故障详情", window: complete, wantCode: contextNotGrounded,
			args: `{"action":"list","device_id":"synthetic-bound","source_device":"synthetic-other"}`},
		{name: "invented standalone device", input: "最近有什么故障问题？", window: complete, wantCode: contextNotGrounded,
			args: `{"action":"list","device_id":"synthetic-bound"}`},
		{name: "dropped explicit selector", input: "查设备 ID：synthetic-bound 的故障明细", wantCode: contextNotGrounded,
			args: `{"action":"list"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				calls++
				return syntheticToolReply(queryFaultsTool, tc.args), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: tc.input, UseThreadContext: true, AllowClarification: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, AllowMonitor: true, Window: tc.window,
						BlockedContextOrdinal: tc.blockedGeneral, BlockedImplicitOrdinal: tc.blockedImplicit}, nil
				},
			})
			wantCalls := 0
			if tc.wantCode != "" {
				wantCalls = 1
			}
			if !errors.Is(err, ErrUnplannable) || calls != wantCalls || out.ModelCalls != wantCalls || out.RepairAttempts != 0 ||
				out.Source != PlannerRejected || out.Query.DatasetID != "" || out.Clarification != nil ||
				out.Rejection != tc.wantReject || out.RejectCode != tc.wantCode {
				t.Fatalf("input produced an executable/repairable plan or wrong guidance: %+v %v (%d calls)", out, err, calls)
			}
		})
	}
}

func TestConsoleStandaloneFaultExplicitPeriodAndScope(t *testing.T) {
	const yesterday = "查看昨天的故障明细"
	w := ContextWindow{{Ordinal: 6, DatasetID: DatasetDevices, DatasetVersion: DatasetVersion, Action: List, DeviceIDs: []string{"hidden-prior"}}}
	for _, tc := range []struct {
		name, input, args string
		filters           []Filter
		wantError         bool
	}{
		{"honor period", yesterday, `{"action":"list","occurred_from":"2026-12-05T00:00:00Z","occurred_before":"2026-12-06T00:00:00Z"}`,
			[]Filter{{"occurred_at", "gte", "2026-12-05T00:00:00Z"}, {"occurred_at", "lt", "2026-12-06T00:00:00Z"}}, false},
		{"reject dropped period", yesterday, `{"action":"list"}`, nil, true},
		{"honor named device", "查看设备名称「限定探针」的故障详情", `{"action":"list","name_eq":"限定探针"}`,
			[]Filter{{"name", "eq", "限定探针"}}, false},
		{"honor severity and resolution", "最近有哪些未解决的低级告警？", `{"action":"list","severity":"low","resolved":false}`,
			[]Filter{{"severity", "eq", "low"}, {"resolved", "eq", "false"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			planner := NewConsolePlanner(ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				for _, m := range messages {
					if strings.Contains(m.Content, "hidden-prior") || m.Role == "assistant" && len(m.ToolCalls) == 0 {
						t.Fatalf("standalone fault request projected thread history: %+v", m)
					}
				}
				return syntheticToolReply(queryFaultsTool, tc.args), nil
			}))
			out, err := planner.Plan(t.Context(), PlanInput{
				Input: tc.input, UseThreadContext: true,
				Refresh: func(context.Context) (PlanningAuthority, error) {
					return PlanningAuthority{Scope: Scope{Global: true}, AllowMonitor: true, Window: w}, nil
				},
			})
			if tc.wantError {
				if !errors.Is(err, ErrUnplannable) || out.Query.DatasetID != "" || out.RepairAttempts != 1 || out.RejectCode != "constraint_mismatch" {
					t.Fatalf("explicit period silently fell back to the default: %+v %v", out, err)
				}
				return
			}
			if err != nil || out.Query.DatasetID != DatasetFaultEvents || out.Query.Action != List ||
				len(out.ContextOrdinals) != 0 || !slices.Equal(out.Query.Filters, tc.filters) {
				t.Fatalf("independent fault plan changed the user's scope or filters: %+v %v", out, err)
			}
		})
	}
}

func TestConsoleRefreshRejectsWindowDriftBeforeContinuing(t *testing.T) {
	var calls, checks int
	w := ContextWindow{{
		Ordinal: 1, DatasetID: DatasetDeliveryOutcomes, DatasetVersion: DatasetVersion, Action: List,
		TaskIDs: []string{"4acd24a8-98c0-4b51-9cae-28f3b931a251"}, DeviceIDs: []string{"synthetic-android"},
	}}
	planner := NewConsolePlanner(ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		calls++
		return syntheticToolReply(searchDatasetTool, `{"query":"告警"}`), nil
	}))
	out, err := planner.Plan(t.Context(), PlanInput{
		Input: "看看第一台最近的告警", UseThreadContext: true,
		Refresh: func(context.Context) (PlanningAuthority, error) {
			checks++
			// Simulate the current authority rejecting a source after the model
			// has already returned its dataset search call.
			current := PlanningAuthority{Scope: Scope{Global: true}, AllowRelease: true, AllowMonitor: true}
			if checks == 1 {
				current.Window = w
			} else {
				current.BlockedContextOrdinal = 1
			}
			return current, nil
		},
	})
	if !errors.Is(err, ErrPlanningContextChanged) || calls != 1 || checks != 2 || out.ModelCalls != 1 ||
		out.SearchCalls != 1 || out.RepairAttempts != 0 || out.Query.DatasetID != "" || out.Source == PlannerFastPath {
		t.Fatalf("stale context reached another model call or executable fallback: calls=%d checks=%d %+v %v", calls, checks, out, err)
	}
}
