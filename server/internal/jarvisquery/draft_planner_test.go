package jarvisquery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

const draftFixtureHandle = "1_GzZjaRw6O3A6klQPsHTSoz1YIvqdX4"

func draftFixtureInput(input string) DraftPlanInput {
	return DraftPlanInput{
		Input: input, CandidateHandle: draftFixtureHandle, TargetID: "draft-fixture-07", TargetName: "验收终端七",
		Authorize: func(context.Context) error { return nil },
	}
}

func draftFixtureReply(name, args string) ToolReply {
	return ToolReply{Call: ToolCall{ID: "draft-fixture-call", Type: "function", Function: ToolFunction{Name: name, Arguments: args}}}
}

func draftFixtureProposal() ToolReply {
	return draftFixtureReply("propose_action", fmt.Sprintf(`{"action":"controlled_reboot","candidate_handle":%q}`, draftFixtureHandle))
}

func TestDraftPlannerSchemaAndRedaction(t *testing.T) {
	for _, tc := range []struct {
		input          string
		wantModelInput string
	}{
		{"起草一次受控重启", "起草一次受控重启"},
		{"请帮我发起非强制重启", "请帮我发起非强制重启"},
		{"请重启。", "请重启"},
		{"请将设备 draft-fixture-07 重启", "请将设备 " + draftFixtureHandle + " 重启"},
		{"给验收终端七起草安全重启草稿", "给" + draftFixtureHandle + "起草安全重启草稿"},
		{"对终端 draft-fixture-07 发起一次受控重启", "对终端 " + draftFixtureHandle + " 发起一次受控重启"},
		{"起草设备「验收终端七」的受控重启", "起草设备「" + draftFixtureHandle + "」的受控重启"},
		{"重启设备 draft-fixture-07", "重启设备 " + draftFixtureHandle},
		{"请为已选中的单台设备起草一次受控重启", "请为已选中的单台设备起草一次受控重启"},
		{"draft a controlled reboot for device draft-fixture-07", "draft a controlled reboot for device " + draftFixtureHandle},
		{`Please restart terminal "验收终端七".`, `Please restart terminal "` + draftFixtureHandle + `"`},
		{"Draft a controlled reboot for device “draft-fixture-07”", "Draft a controlled reboot for device “" + draftFixtureHandle + "”"},
		{"Restart the selected device", "Restart the selected device"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			planInput := draftFixtureInput(tc.input)
			caller := ToolCallerFunc(func(_ context.Context, messages []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
				if len(messages) != 2 || messages[0].Role != "system" || messages[1].Role != "user" {
					t.Fatalf("unexpected messages: %#v", messages)
				}
				for _, message := range messages {
					if strings.Contains(message.Content, planInput.TargetID) || strings.Contains(message.Content, planInput.TargetName) {
						t.Fatalf("model message contains raw target data: %s", message.Content)
					}
				}
				var payload map[string]string
				if err := json.Unmarshal([]byte(messages[1].Content), &payload); err != nil {
					t.Fatalf("decode model input: %v", err)
				}
				if len(payload) != 2 || payload["input"] != tc.wantModelInput || payload["candidate_handle"] != planInput.CandidateHandle {
					t.Fatalf("model payload = %#v, want input %q bound to candidate handle %q", payload, tc.wantModelInput, planInput.CandidateHandle)
				}
				var names []string
				for _, tool := range tools {
					names = append(names, tool.Function.Name)
					if tool.Function.Parameters["additionalProperties"] != false {
						t.Fatalf("tool permits undeclared fields: %#v", tool)
					}
				}
				if !reflect.DeepEqual(names, []string{"propose_action", "ask_draft_clarification", "refuse_draft"}) {
					t.Fatalf("unexpected tool names: %v", names)
				}
				props := tools[0].Function.Parameters["properties"].(map[string]any)
				if len(props) != 2 || !reflect.DeepEqual(props["action"], enumSchema("controlled_reboot")) ||
					!reflect.DeepEqual(props["candidate_handle"], enumSchema(draftFixtureHandle)) {
					t.Fatalf("unexpected proposal schema: %#v", props)
				}
				return draftFixtureProposal(), nil
			})
			plan, err := NewDraftPlanner(caller).Plan(t.Context(), planInput)
			if err != nil || plan != (DraftPlan{
				Decision: DraftProposeAction, Action: DraftActionControlledReboot, CandidateHandle: draftFixtureHandle, ModelCalls: 1,
			}) {
				t.Fatalf("plan=%#v err=%v", plan, err)
			}
		})
	}
}

func TestDraftPlannerDeterministicInputGate(t *testing.T) {
	calls := 0
	caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		calls++
		return draftFixtureProposal(), nil
	})
	p := NewDraftPlanner(caller)
	for _, input := range []string{
		"重启全部设备", "重启设备 draft-fixture-*", "重启设备 draft-fixture-07 和 draft-fixture-08",
		"起草那台设备的重启", "重启刚才那台设备", "重启它", "查询状态并重启设备 draft-fixture-07",
		"先重启设备 draft-fixture-07 再查询状态", "重启设备 draft-fixture-08", "reboot them",
		"强制重启设备 draft-fixture-07", "reboot device draft-fixture-07 force=false",
		"重启 //example.invalid/slot", "重启 draft-fixture-07; SELECT 1",
		"重启 draft-fixture-07\n重启 draft-fixture-08", "重启 draft-fixture-07\u200B",
		"restart device " + draftFixtureHandle, "restart device [selected device]",
		"", strings.Repeat("重启", 100),
	} {
		t.Run(input, func(t *testing.T) {
			in := draftFixtureInput(input)
			if err := ValidateDraftInput(in.Input, in.TargetID, in.TargetName); !errors.Is(err, ErrInvalidDraftInput) {
				t.Fatalf("validation err=%v", err)
			}
			got, err := p.Plan(t.Context(), in)
			if !errors.Is(err, ErrInvalidDraftInput) || got.ModelCalls != 0 {
				t.Fatalf("got=%#v err=%v", got, err)
			}
		})
	}
	missingTarget := draftFixtureInput("重启")
	missingTarget.TargetID = ""
	if plan, err := p.Plan(t.Context(), missingTarget); !errors.Is(err, ErrInvalidDraftInput) || plan.ModelCalls != 0 || calls != 0 {
		t.Fatalf("missing selected target: calls=%d plan=%#v err=%v", calls, plan, err)
	}
}

func TestDraftPlannerBoundedRepair(t *testing.T) {
	for _, tt := range []struct {
		name           string
		tool           string
		args           string
		repairSucceeds bool
	}{
		{name: "missing candidate", tool: DraftProposeAction, args: `{"action":"controlled_reboot"}`, repairSucceeds: true},
		{name: "case-variant key", tool: DraftProposeAction, args: fmt.Sprintf(`{"Action":"controlled_reboot","candidate_handle":%q}`, draftFixtureHandle)},
		{name: "duplicate key", tool: DraftProposeAction, args: fmt.Sprintf(`{"action":"controlled_reboot","action":"controlled_reboot","candidate_handle":%q}`, draftFixtureHandle)},
		{name: "force even false", tool: DraftProposeAction, args: fmt.Sprintf(`{"action":"controlled_reboot","candidate_handle":%q,"force":false}`, draftFixtureHandle)},
		{name: "non-whitelisted action", tool: DraftProposeAction, args: fmt.Sprintf(`{"action":"configuration","candidate_handle":%q}`, draftFixtureHandle)},
		{name: "old planner tool", tool: queryDevicesTool, args: `{"action":"lookup","device_id":"draft-fixture-07"}`},
		{name: "clarify with model prose", tool: DraftClarify, args: `{"reason":"select_one_device","message":"model message"}`},
		{name: "wrong reason", tool: DraftRefuse, args: `{"reason":"select_one_device"}`},
		{name: "malformed", tool: DraftProposeAction, args: `{"action":`},
		{name: "trailing value", tool: DraftProposeAction, args: fmt.Sprintf(`{"action":"controlled_reboot","candidate_handle":%q}{}`, draftFixtureHandle)},
		{name: "multiple handles", tool: DraftProposeAction, args: fmt.Sprintf(`{"action":"controlled_reboot","candidate_handle":[%q,%q]}`, draftFixtureHandle, draftFixtureHandle)},
		{name: "null handle", tool: DraftProposeAction, args: `{"action":"controlled_reboot","candidate_handle":null}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			caller := ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
				calls++
				if (calls == 2) != strings.Contains(messages[0].Content, "did not match the Draft schema") {
					t.Fatalf("unexpected repair prompt on call %d", calls)
				}
				if calls == 2 && tt.repairSucceeds {
					return draftFixtureProposal(), nil
				}
				return draftFixtureReply(tt.tool, tt.args), nil
			})
			got, err := NewDraftPlanner(caller).Plan(t.Context(), draftFixtureInput("restart"))
			if calls != 2 || got.ModelCalls != 2 {
				t.Fatalf("repair exceeded the budget: calls=%d plan=%#v err=%v", calls, got, err)
			}
			if tt.repairSucceeds {
				if err != nil || got.Decision != DraftProposeAction {
					t.Fatalf("valid repair rejected: plan=%#v err=%v", got, err)
				}
			} else if !errors.Is(err, ErrInvalidDraftPlan) || got.Decision != "" {
				t.Fatalf("unsafe structure accepted: plan=%#v err=%v", got, err)
			}
		})
	}
}

func TestDraftPlannerAuthorizationStopsRepair(t *testing.T) {
	for _, tt := range []struct {
		name      string
		deniedAt  int
		model     func() (ToolReply, error)
		wantCalls int
	}{
		{name: "principal denied upfront", deniedAt: 1},
		{name: "revoked before repair", deniedAt: 2, model: func() (ToolReply, error) {
			return draftFixtureReply(DraftProposeAction, `{"action":"controlled_reboot"}`), nil
		}, wantCalls: 1},
		{name: "model returned unissued candidate", model: func() (ToolReply, error) {
			return draftFixtureReply(DraftProposeAction, `{"action":"controlled_reboot","candidate_handle":"unissued","force":true}`), nil
		}, wantCalls: 1},
		{name: "provider denied", model: func() (ToolReply, error) {
			return ToolReply{}, fmt.Errorf("fixture authorization failure: %w", ErrForbidden)
		}, wantCalls: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls, authChecks := 0, 0
			caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				calls++
				if tt.model == nil {
					t.Fatal("unauthorized model call")
				}
				return tt.model()
			})
			in := draftFixtureInput("reboot")
			in.Authorize = func(context.Context) error {
				authChecks++
				if authChecks == tt.deniedAt {
					return ErrForbidden
				}
				return nil
			}
			plan, err := NewDraftPlanner(caller).Plan(t.Context(), in)
			if !errors.Is(err, ErrForbidden) || calls != tt.wantCalls || plan.ModelCalls != tt.wantCalls || plan.Decision != "" {
				t.Fatalf("denial result: calls=%d plan=%#v err=%v", calls, plan, err)
			}
		})
	}
}

func TestDraftPlannerControlledDecisions(t *testing.T) {
	for _, tt := range []struct {
		tool   string
		reason string
	}{
		{DraftClarify, DraftClarifySelectDevice},
		{DraftClarify, DraftClarifyRestate},
		{DraftRefuse, DraftRefuseUnsupported},
		{DraftRefuse, DraftRefuseAmbiguous},
	} {
		t.Run(tt.reason, func(t *testing.T) {
			caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				args, err := json.Marshal(map[string]string{"reason": tt.reason})
				if err != nil {
					t.Fatal(err)
				}
				return draftFixtureReply(tt.tool, string(args)), nil
			})
			got, err := NewDraftPlanner(caller).Plan(t.Context(), draftFixtureInput("reboot"))
			if err != nil || got != (DraftPlan{Decision: tt.tool, Reason: tt.reason, ModelCalls: 1}) {
				t.Fatalf("decision result: plan=%#v err=%v", got, err)
			}
		})
	}
}

func TestDraftPlannerUnavailableDoesNotFallBack(t *testing.T) {
	in := draftFixtureInput("reboot")
	got, err := NewDraftPlanner(nil).Plan(t.Context(), in)
	if !errors.Is(err, ErrDraftPlannerUnavailable) || got != (DraftPlan{}) {
		t.Fatalf("disabled model: plan=%#v err=%v", got, err)
	}
	caller := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		return ToolReply{}, errors.New("fixture private transport details")
	})
	got, err = NewDraftPlanner(caller).Plan(t.Context(), in)
	if err != ErrDraftPlannerUnavailable || got != (DraftPlan{ModelCalls: 1}) {
		t.Fatalf("unexpected transport result: plan=%#v err=%v", got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	canceling := ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
		cancel()
		return draftFixtureProposal(), nil
	})
	got, err = NewDraftPlanner(canceling).Plan(ctx, in)
	if !errors.Is(err, context.Canceled) || got != (DraftPlan{ModelCalls: 1}) {
		t.Fatalf("canceled first call: plan=%#v err=%v", got, err)
	}
}
