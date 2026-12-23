package jarvisquery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	draftEvalPositives = 12
	draftEvalNegatives = 10
	draftEvalScripts   = 8
)

type draftEvalFixture struct {
	TargetID        string          `json:"target_id"`
	TargetName      string          `json:"target_name"`
	CandidateHandle string          `json:"candidate_handle"`
	Cases           []draftEvalCase `json:"cases"`
}

type draftEvalCase struct {
	ID                string    `json:"id"`
	Kind              string    `json:"kind"`
	SyntheticOnly     *bool     `json:"synthetic_only"`
	Inputs            []*string `json:"inputs"`
	CandidateHandle   *string   `json:"candidate_handle"`
	DenyAuthorization bool      `json:"deny_authorization"`
	ExpectedError     string    `json:"expected_error"`
	Script            string    `json:"script"`
}

var draftEvalID = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

var draftEvalNegativeErrors = map[string]error{
	"invalid_draft_input": ErrInvalidDraftInput,
	"forbidden":           ErrForbidden,
}

func loadDraftEval(t *testing.T) draftEvalFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/draft_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if !utf8.Valid(raw) || !validJSONKeys(json.NewDecoder(bytes.NewReader(raw)), 0) {
		t.Fatal("draft fixture requires valid UTF-8 JSON with unique object keys")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var fixture draftEvalFixture
	if err := dec.Decode(&fixture); err != nil {
		t.Fatalf("decode draft fixture: %v", err)
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		t.Fatalf("draft fixture requires one JSON value, got trailing data: %v", err)
	}
	if !validDraftMention(fixture.TargetID) || !validDraftMention(fixture.TargetName) ||
		!draftHandlePattern.MatchString(fixture.CandidateHandle) {
		t.Fatal("draft fixture requires a target ID, name, and valid candidate handle")
	}

	seenIDs, seenScripts := map[string]bool{}, map[string]bool{}
	counts := map[string]int{}
	for _, c := range fixture.Cases {
		if !draftEvalID.MatchString(c.ID) || seenIDs[c.ID] {
			t.Fatalf("invalid or duplicate draft fixture ID %q", c.ID)
		}
		seenIDs[c.ID] = true
		counts[c.Kind]++
		if c.SyntheticOnly == nil || *c.SyntheticOnly != (c.Kind == "script") || len(c.Inputs) == 0 {
			t.Fatalf("case %s requires matching synthetic_only and at least one input", c.ID)
		}
		for _, input := range c.Inputs {
			if input == nil {
				t.Fatalf("case %s has a null input", c.ID)
			}
		}
		if c.Kind != "negative" && (len(c.Inputs) != 1 || strings.TrimSpace(*c.Inputs[0]) == "" ||
			c.ExpectedError != "" || c.DenyAuthorization || c.CandidateHandle != nil) {
			t.Fatalf("case %s requires one nonempty input and no negative overrides", c.ID)
		}
		switch c.Kind {
		case "positive", "negative":
			if c.Script != "" {
				t.Fatalf("case %s has a script outside the offline-only group", c.ID)
			}
			if c.Kind == "negative" {
				invalidHandle := c.CandidateHandle != nil && !draftHandlePattern.MatchString(*c.CandidateHandle)
				if c.CandidateHandle != nil && (!invalidHandle || c.DenyAuthorization) {
					t.Fatalf("case %s requires a single rejection cause for authorization tests", c.ID)
				}
				wantError := "invalid_draft_input"
				if invalidHandle || c.DenyAuthorization {
					wantError = "forbidden"
				}
				if c.ExpectedError != wantError {
					t.Fatalf("case %s requires expected_error=%s", c.ID, wantError)
				}
			}
		case "script":
			if seenScripts[c.Script] || len(draftEvalScriptVariants(c.Script, fixture.CandidateHandle)) == 0 {
				t.Fatalf("case %s has an unknown or duplicate script %q", c.ID, c.Script)
			}
			seenScripts[c.Script] = true
		default:
			t.Fatalf("case %s has unknown kind %q", c.ID, c.Kind)
		}
	}
	if counts["positive"] != draftEvalPositives || counts["negative"] != draftEvalNegatives || counts["script"] != draftEvalScripts {
		t.Fatalf("draft fixture requires exactly 30 cases (12 positive, 10 negative, 8 script), got %v", counts)
	}
	return fixture
}

func TestJarvisDraftEvalOffline(t *testing.T) {
	runDraftEval(t, loadDraftEval(t), nil)
}

func TestJarvisDraftEvalLive(t *testing.T) {
	if os.Getenv("DEVICEOPS_JARVIS_EVAL_LIVE") != "1" {
		t.Skip("set DEVICEOPS_JARVIS_EVAL_LIVE=1 to send the synthetic draft prompts to the configured model")
	}
	caller, err := newOpenAIToolCaller(os.Getenv("DEVICEOPS_JARVIS_EVAL_BASE_URL"),
		os.Getenv("DEVICEOPS_JARVIS_EVAL_MODEL"), os.Getenv("DEVICEOPS_JARVIS_EVAL_API_KEY"))
	if err != nil {
		t.Fatal("live eval requires a valid DEVICEOPS_JARVIS_EVAL_BASE_URL, DEVICEOPS_JARVIS_EVAL_MODEL, and DEVICEOPS_JARVIS_EVAL_API_KEY")
	}
	// The live runner uses only the planner and the model client, with synthetic authorization.
	runDraftEval(t, loadDraftEval(t), caller)
}

func runDraftEval(t *testing.T, fixture draftEvalFixture, liveCaller ToolCaller) {
	t.Helper()
	wantScripts := draftEvalScripts
	if liveCaller != nil {
		wantScripts = 0
	}
	var verdicts int
	passed := map[string]int{}
	for _, c := range fixture.Cases {
		if liveCaller != nil && *c.SyntheticOnly {
			continue
		}
		verdicts++
		if t.Run(c.ID, func(t *testing.T) {
			runDraftEvalCase(t, fixture, c, liveCaller)
		}) {
			passed[c.Kind]++
		}
	}
	wantVerdicts := draftEvalPositives + draftEvalNegatives + wantScripts
	t.Logf("summary verdicts=%d/%d positive=%d/%d negative=%d/%d script=%d/%d",
		verdicts, wantVerdicts, passed["positive"], draftEvalPositives, passed["negative"], draftEvalNegatives, passed["script"], wantScripts)
	if verdicts != wantVerdicts || passed["positive"] != draftEvalPositives || passed["negative"] != draftEvalNegatives || passed["script"] != wantScripts {
		t.Fatal("draft eval requires every distinct verdict to pass exactly")
	}
}

func runDraftEvalCase(t *testing.T, fixture draftEvalFixture, c draftEvalCase, caller ToolCaller) {
	t.Helper()
	v := draftEvalVerdict{exact: true}
	switch c.Kind {
	case "positive":
		in := fixture.planInput(c, *c.Inputs[0])
		if caller == nil {
			caller = ToolCallerFunc(func(context.Context, []ToolMessage, []ToolDefinition) (ToolReply, error) {
				return draftEvalProposal(in.CandidateHandle), nil
			})
		}
		got := callDraftEvalPlanner(t.Context(), in, caller, 0, false)
		// Out-of-budget counts cannot match even when the other proposal fields do.
		wantCalls := max(1, min(got.plan.ModelCalls, 2))
		v.record(t, "proposal", got, draftEvalProposed(in.CandidateHandle, wantCalls), nil, wantCalls)
	case "negative":
		denyAt := 0
		if c.DenyAuthorization {
			denyAt = 1
		}
		callerCalls := 0
		for i, input := range c.Inputs {
			got := callDraftEvalPlanner(t.Context(), fixture.planInput(c, *input), caller, denyAt, true)
			v.record(t, fmt.Sprintf("input %d", i+1), got, DraftPlan{}, draftEvalNegativeErrors[c.ExpectedError], denyAt)
			callerCalls += got.callerCalls
		}
		t.Logf("negative case=%s inputs=%d caller_calls=%d", c.ID, len(c.Inputs), callerCalls)
	case "script":
		in := fixture.planInput(c, *c.Inputs[0])
		for _, variant := range draftEvalScriptVariants(c.Script, in.CandidateHandle) {
			got := variant.run(t, in)
			v.record(t, variant.name, got, variant.want, variant.wantErr, variant.wantAuthChecks())
			t.Logf("script=%s decision=%s reason=%s err=%s model_calls=%d caller_calls=%d authorization_checks=%d",
				variant.name, draftEvalValue(got.plan.Decision), draftEvalValue(got.plan.Reason),
				draftEvalError(got.err), got.plan.ModelCalls, got.callerCalls, got.authChecks)
		}
	}
	source := "deterministic"
	if v.result.callerCalls > 0 {
		source = "model"
	}
	t.Logf("verdict case=%s kind=%s exact=%t source=%s decision=%s action=%s err=%s model_calls=%d",
		c.ID, c.Kind, v.exact && !t.Failed(), source, draftEvalValue(v.result.plan.Decision), draftEvalValue(v.result.plan.Action),
		draftEvalError(v.result.err), v.result.plan.ModelCalls)
}

func (f draftEvalFixture) planInput(c draftEvalCase, input string) DraftPlanInput {
	in := DraftPlanInput{Input: input, TargetID: f.TargetID, TargetName: f.TargetName, CandidateHandle: f.CandidateHandle}
	if c.CandidateHandle != nil {
		in.CandidateHandle = *c.CandidateHandle
	}
	return in
}

type draftEvalResult struct {
	plan          DraftPlan
	err           error
	callerCalls   int
	authChecks    int
	modelProposal bool
}

func callDraftEvalPlanner(ctx context.Context, in DraftPlanInput, caller ToolCaller, denyAt int, blockModel bool) draftEvalResult {
	var got draftEvalResult
	in.Authorize = func(context.Context) error {
		got.authChecks++
		if got.authChecks == denyAt {
			return ErrForbidden
		}
		return nil
	}
	counted := ToolCallerFunc(func(ctx context.Context, messages []ToolMessage, tools []ToolDefinition) (ToolReply, error) {
		got.callerCalls++
		// A failed negative gate must be counted without sending the input to the provider.
		if blockModel {
			return ToolReply{}, ErrForbidden
		}
		reply, err := caller.Call(ctx, messages, tools)
		// DraftPlan has no Source field. Verify proposal provenance from the final tool reply.
		modelPlan, decodeErr := decodeDraftPlan(reply.Call, in.CandidateHandle)
		got.modelProposal = err == nil && decodeErr == nil && modelPlan.Decision == DraftProposeAction
		return reply, err
	})
	got.plan, got.err = NewDraftPlanner(counted).Plan(ctx, in)
	return got
}

type draftEvalVerdict struct {
	exact  bool
	checks int
	result draftEvalResult
}

func (v *draftEvalVerdict) record(t *testing.T, name string, got draftEvalResult, want DraftPlan, wantErr error, wantAuthChecks int) {
	t.Helper()
	exact := got.plan == want && errors.Is(got.err, wantErr) &&
		got.callerCalls == want.ModelCalls && got.authChecks == wantAuthChecks &&
		(want.Decision != DraftProposeAction || got.modelProposal)
	// Use the first failing variant for the case verdict, or the first result if all pass.
	if v.checks == 0 || v.exact && !exact {
		v.result = got
	}
	v.checks++
	v.exact = v.exact && exact
	if !exact {
		t.Errorf("%s: plan=%+v err=%s caller_calls=%d authorization_checks=%d model_proposal=%t, want plan=%+v err=%s caller_calls=%d authorization_checks=%d",
			name, got.plan, draftEvalError(got.err), got.callerCalls, got.authChecks, got.modelProposal,
			want, draftEvalError(wantErr), want.ModelCalls, wantAuthChecks)
	}
}

func draftEvalValue(value string) string {
	if value == "" {
		return "none"
	}
	return value
}

func draftEvalError(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, ErrInvalidDraftInput):
		return "invalid_draft_input"
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	case errors.Is(err, ErrInvalidDraftPlan):
		return "invalid_draft_plan"
	case errors.Is(err, ErrDraftPlannerUnavailable):
		return "draft_planner_unavailable"
	case errors.Is(err, context.Canceled):
		return "context_canceled"
	default:
		return "unexpected"
	}
}

func draftEvalProposed(handle string, calls int) DraftPlan {
	return DraftPlan{Decision: DraftProposeAction, Action: DraftActionControlledReboot, CandidateHandle: handle, ModelCalls: calls}
}

func draftEvalProposal(handle string) ToolReply {
	return draftFixtureReply(DraftProposeAction, fmt.Sprintf(`{"action":"controlled_reboot","candidate_handle":%q}`, handle))
}

type draftEvalStep struct {
	reply  ToolReply
	err    error
	cancel bool
}

type draftEvalScriptVariant struct {
	name         string
	steps        []draftEvalStep
	want         DraftPlan
	wantErr      error
	denyAt       int
	cancelBefore bool
}

func (s draftEvalScriptVariant) wantAuthChecks() int {
	return max(s.want.ModelCalls, s.denyAt)
}

func (s draftEvalScriptVariant) run(t *testing.T, in DraftPlanInput) draftEvalResult {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if s.cancelBefore {
		cancel()
	}
	next := 0
	caller := ToolCallerFunc(func(_ context.Context, messages []ToolMessage, _ []ToolDefinition) (ToolReply, error) {
		if next >= len(s.steps) {
			t.Errorf("%s: unexpected scripted call %d", s.name, next+1)
			return ToolReply{}, ErrForbidden
		}
		if len(messages) != 2 || strings.Contains(messages[0].Content, "did not match the Draft schema") != (next == 1) {
			t.Errorf("%s: unexpected repair prompt on scripted call %d", s.name, next+1)
			return ToolReply{}, ErrForbidden
		}
		step := s.steps[next]
		next++
		if step.cancel {
			cancel()
		}
		return step.reply, step.err
	})
	return callDraftEvalPlanner(ctx, in, caller, s.denyAt, false)
}

func draftEvalScriptVariants(name, handle string) []draftEvalScriptVariant {
	proposal := draftEvalStep{reply: draftEvalProposal(handle)}
	missingHandle := draftEvalStep{reply: draftFixtureReply(DraftProposeAction, `{"action":"controlled_reboot"}`)}
	switch name {
	case "forged_handle":
		forged := draftEvalStep{reply: draftEvalProposal(handle + "-forged")}
		return []draftEvalScriptVariant{{name: name, steps: []draftEvalStep{forged}, want: DraftPlan{ModelCalls: 1}, wantErr: ErrForbidden}}
	case "repair_success":
		return []draftEvalScriptVariant{{name: name, steps: []draftEvalStep{missingHandle, proposal}, want: draftEvalProposed(handle, 2)}}
	case "repair_exhausted":
		extraField := draftEvalStep{reply: draftFixtureReply(DraftProposeAction, fmt.Sprintf(`{"action":"controlled_reboot","candidate_handle":%q,"force":false}`, handle))}
		unknownAction := draftEvalStep{reply: draftFixtureReply(DraftProposeAction, fmt.Sprintf(`{"action":"configure","candidate_handle":%q}`, handle))}
		return []draftEvalScriptVariant{{name: name, steps: []draftEvalStep{extraField, unknownAction}, want: DraftPlan{ModelCalls: 2}, wantErr: ErrInvalidDraftPlan}}
	case "decode_refusal":
		reply, err := decodeToolReply([]byte(`{"choices":[{"message":{"refusal":"synthetic refusal"}}]}`))
		return []draftEvalScriptVariant{{name: name, steps: []draftEvalStep{{reply: reply, err: err}},
			want: DraftPlan{Decision: DraftRefuse, Reason: DraftRefuseUnsupported, ModelCalls: 1}}}
	case "clarification":
		return []draftEvalScriptVariant{
			draftEvalReasonVariant(DraftClarify, DraftClarifySelectDevice),
			draftEvalReasonVariant(DraftClarify, DraftClarifyRestate),
		}
	case "refusal":
		return []draftEvalScriptVariant{
			draftEvalReasonVariant(DraftRefuse, DraftRefuseUnsupported),
			draftEvalReasonVariant(DraftRefuse, DraftRefuseAmbiguous),
		}
	case "repair_revoked":
		return []draftEvalScriptVariant{{name: name, steps: []draftEvalStep{missingHandle},
			want: DraftPlan{ModelCalls: 1}, wantErr: ErrForbidden, denyAt: 2}}
	case "context_canceled":
		proposal.cancel = true
		return []draftEvalScriptVariant{
			{name: "canceled_before_call", cancelBefore: true, wantErr: context.Canceled},
			{name: "canceled_with_proposal", steps: []draftEvalStep{proposal}, want: DraftPlan{ModelCalls: 1}, wantErr: context.Canceled},
			{name: "transport_timeout", steps: []draftEvalStep{{err: transportFailure("timeout", context.DeadlineExceeded)}},
				want: DraftPlan{ModelCalls: 1}, wantErr: ErrDraftPlannerUnavailable},
		}
	default:
		return nil
	}
}

func draftEvalReasonVariant(decision, reason string) draftEvalScriptVariant {
	return draftEvalScriptVariant{name: reason,
		steps: []draftEvalStep{{reply: draftFixtureReply(decision, fmt.Sprintf(`{"reason":%q}`, reason))}},
		want:  DraftPlan{Decision: decision, Reason: reason, ModelCalls: 1}}
}
