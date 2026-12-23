package jarvisquery

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	DraftProposeAction = "propose_action"
	DraftClarify       = "ask_draft_clarification"
	DraftRefuse        = "refuse_draft"

	DraftActionControlledReboot = "controlled_reboot"

	DraftClarifySelectDevice = "select_one_device"
	DraftClarifyRestate      = "restate_reboot_request"
	DraftRefuseUnsupported   = "unsupported_request"
	DraftRefuseAmbiguous     = "ambiguous_request"

	maxDraftInputBytes    = 512
	maxDraftArgumentBytes = 1024
	draftTargetMarker     = "\x1f"
)

var (
	ErrInvalidDraftInput       = errors.New("invalid single-device draft request")
	ErrInvalidDraftPlan        = errors.New("invalid draft planner response")
	ErrDraftPlannerUnavailable = errors.New("draft planner unavailable")

	draftHandlePattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)
	draftQualifiedTarget = `(?:\x1f|"\x1f"|“\x1f”|「\x1f」)`
	draftEnglishStart    = `(?:please )?(?:(?:draft|prepare|propose) (?:an? )?)?`
	draftEnglishReboot   = `(?:controlled |graceful |non-forced )?(?:reboot|restart)`
	draftChinesePlease   = `(?:请|请帮我|帮我)? *`
	draftChineseDraft    = `(?:起草|拟定|发起|创建|执行|生成)? *`
	draftChineseReboot   = `(?:一次 *)?(?:受控|非强制|安全)?(?:重启|重新启动)(?:操作|草稿|请求)?`

	draftInputForms = []*regexp.Regexp{
		regexp.MustCompile(`(?i)^` + draftEnglishStart + draftEnglishReboot +
			`(?: (?:for |of )?(?:the )?(?:device |terminal )?` + draftQualifiedTarget + `)?$`),
		regexp.MustCompile(`(?i)^` + draftEnglishStart + draftEnglishReboot +
			` (?:for |of )?(?:the )?(?:selected|chosen) (?:device|terminal)$`),
		regexp.MustCompile(`^` + draftChinesePlease + `(?:为|给|对)? *(?:设备|终端)? *` + draftQualifiedTarget +
			` *(?:上)? *` + draftChineseDraft + draftChineseReboot + `$`),
		regexp.MustCompile(`^` + draftChinesePlease + draftChineseDraft + `(?:(?:将|对|给|为)? *(?:设备|终端)? *` +
			draftQualifiedTarget + ` *(?:的)? *)?` + draftChineseReboot + `$`),
		regexp.MustCompile(`^` + draftChinesePlease + draftChineseDraft + draftChineseReboot +
			` *(?:设备|终端)? *` + draftQualifiedTarget + `$`),
		regexp.MustCompile(`^` + draftChinesePlease + `(?:为|给|对)? *(?:已?选中的?|所选的?)(?:单台)?(?:设备|终端) *` +
			draftChineseDraft + draftChineseReboot + `$`),
	}

	draftAmbiguousMention = regexp.MustCompile(`(?i)^(?:all|any|it|them|that(?: device)?|those(?: devices)?|this(?: device)?|selected(?: device)?|devices?)$|所有|全部|每台|每个|多台|多个|批量|任意|那台|这台|刚才|上一台`)
)

type DraftPlanInput struct {
	Input           string
	CandidateHandle string
	TargetID        string
	TargetName      string
	// Authorize checks the live principal and the one candidate before each model call.
	Authorize func(context.Context) error
}

type DraftPlan struct {
	Decision        string
	Action          string
	CandidateHandle string
	Reason          string
	ModelCalls      int
}

type DraftPlanner struct {
	caller ToolCaller
}

func NewDraftPlanner(caller ToolCaller) *DraftPlanner {
	return &DraftPlanner{caller: caller}
}

// ValidateDraftInput accepts a single reboot intent bound to the current explicit
// target. Unrecognized phrasing requires a fresh, explicit request.
func ValidateDraftInput(input, targetID, targetName string) error {
	_, err := normalizeDraftInput(input, targetID, targetName)
	return err
}

// normalizeDraftInput replaces an explicit target mention with the internal marker.
func normalizeDraftInput(input, targetID, targetName string) (string, error) {
	if len(input) > maxDraftInputBytes || !utf8.ValidString(input) ||
		strings.IndexFunc(input, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }) >= 0 ||
		!validValue(targetID, 256) {
		return "", ErrInvalidDraftInput
	}
	input = strings.TrimSpace(input)
	input = strings.TrimSpace(strings.TrimRight(input, "。！!?？."))
	if input == "" {
		return "", ErrInvalidDraftInput
	}
	for _, target := range []string{targetID, targetName} {
		if !validDraftMention(target) || !strings.Contains(input, target) {
			continue
		}
		redacted := strings.ReplaceAll(input, target, draftTargetMarker)
		if matchesDraftInput(redacted) {
			return redacted, nil
		}
	}
	if matchesDraftInput(input) {
		return input, nil
	}
	return "", ErrInvalidDraftInput
}

func validDraftMention(target string) bool {
	if !validValue(target, 256) || draftAmbiguousMention.MatchString(target) {
		return false
	}
	return strings.IndexFunc(target, func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r) || strings.ContainsRune(" -_.", r))
	}) < 0
}

func matchesDraftInput(input string) bool {
	for _, form := range draftInputForms {
		if form.MatchString(input) {
			return true
		}
	}
	return false
}

// Plan only interprets the current request. It cannot resolve a device, execute
// an action, or access the thread context used by the read-only planner.
func (p *DraftPlanner) Plan(ctx context.Context, in DraftPlanInput) (DraftPlan, error) {
	var out DraftPlan
	input, err := normalizeDraftInput(in.Input, in.TargetID, in.TargetName)
	if err != nil {
		return out, err
	}
	if !draftHandlePattern.MatchString(in.CandidateHandle) || in.Authorize == nil {
		return out, ErrForbidden
	}
	if p == nil || p.caller == nil {
		return out, ErrDraftPlannerUnavailable
	}

	input = strings.ReplaceAll(input, draftTargetMarker, in.CandidateHandle)
	userInput, err := json.Marshal(struct {
		Input           string `json:"input"`
		CandidateHandle string `json:"candidate_handle"`
	}{input, in.CandidateHandle})
	if err != nil {
		return out, ErrInvalidDraftInput
	}

	const instruction = "Interpret the operator's current Draft request using exactly one supplied tool. " +
		"The server has already validated the request and bound candidate_handle to the one selected, authorized device. " +
		"A controlled, non-forced reboot request refers to that device when it mentions the handle (including in quotes), " +
		"refers to the selected device, or does not name another target. " +
		"For such a request, you must call propose_action with action=\"controlled_reboot\" and copy candidate_handle exactly from the user message. " +
		"Do not ask select_one_device because an original device identifier is redacted or omitted. " +
		"If the request is outside this supported action, use a supplied clarification or refusal tool."
	const repair = "Your answer did not match the Draft schema. Return exactly one supplied function call with only its required fields."

	for attempt := 0; attempt < 2; attempt++ {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		if err := in.Authorize(ctx); err != nil {
			return out, err
		}

		system := instruction
		if attempt == 1 {
			system += " " + repair
		}
		messages := []ToolMessage{{Role: "system", Content: system}, {Role: "user", Content: string(userInput)}}
		out.ModelCalls++
		reply, err := p.caller.Call(ctx, messages, draftTools(in.CandidateHandle))
		if ctxErr := ctx.Err(); ctxErr != nil {
			return out, ctxErr
		}
		if err == nil {
			plan, planErr := decodeDraftPlan(reply.Call, in.CandidateHandle)
			if planErr == nil {
				plan.ModelCalls = out.ModelCalls
				return plan, nil
			}
			if errors.Is(planErr, ErrForbidden) {
				return out, ErrForbidden
			}
			continue
		}
		if errors.Is(err, ErrForbidden) {
			return out, ErrForbidden
		}
		var failure *plannerToolError
		if errors.As(err, &failure) && failure.stage == "decode" {
			if failure.code == "refusal" {
				out.Decision = DraftRefuse
				out.Reason = DraftRefuseUnsupported
				return out, nil
			}
			continue
		}
		return out, ErrDraftPlannerUnavailable
	}
	return out, ErrInvalidDraftPlan
}

func draftTools(handle string) []ToolDefinition {
	return []ToolDefinition{
		{Type: "function", Function: ToolSchema{
			Name:        DraftProposeAction,
			Description: "Propose the fixed non-forced reboot for the current candidate.",
			Parameters: objectSchema([]string{"action", "candidate_handle"}, map[string]any{
				"action": enumSchema(DraftActionControlledReboot), "candidate_handle": enumSchema(handle),
			}),
		}},
		{Type: "function", Function: ToolSchema{
			Name:        DraftClarify,
			Description: "Ask the operator to select a single device or restate the reboot request.",
			Parameters: objectSchema([]string{"reason"}, map[string]any{
				"reason": enumSchema(DraftClarifySelectDevice, DraftClarifyRestate),
			}),
		}},
		{Type: "function", Function: ToolSchema{
			Name:        DraftRefuse,
			Description: "Decline an unsupported or ambiguous draft request.",
			Parameters: objectSchema([]string{"reason"}, map[string]any{
				"reason": enumSchema(DraftRefuseUnsupported, DraftRefuseAmbiguous),
			}),
		}},
	}
}

func decodeDraftPlan(call ToolCall, handle string) (DraftPlan, error) {
	raw := call.Function.Arguments
	if !validToolCall(call) || len(raw) > maxDraftArgumentBytes || !utf8.ValidString(raw) ||
		!json.Valid([]byte(raw)) || !validJSONKeys(json.NewDecoder(strings.NewReader(raw)), 0) {
		return DraftPlan{}, ErrInvalidDraftPlan
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		return DraftPlan{}, ErrInvalidDraftPlan
	}
	switch call.Function.Name {
	case DraftProposeAction:
		candidate := draftStringField(fields["candidate_handle"])
		if candidate != "" && candidate != handle {
			return DraftPlan{}, ErrForbidden
		}
		if len(fields) == 2 && draftStringField(fields["action"]) == DraftActionControlledReboot && candidate == handle {
			return DraftPlan{Decision: DraftProposeAction, Action: DraftActionControlledReboot, CandidateHandle: handle}, nil
		}
	case DraftClarify:
		if reason := draftStringField(fields["reason"]); len(fields) == 1 && (reason == DraftClarifySelectDevice || reason == DraftClarifyRestate) {
			return DraftPlan{Decision: DraftClarify, Reason: reason}, nil
		}
	case DraftRefuse:
		if reason := draftStringField(fields["reason"]); len(fields) == 1 && (reason == DraftRefuseUnsupported || reason == DraftRefuseAmbiguous) {
			return DraftPlan{Decision: DraftRefuse, Reason: reason}, nil
		}
	}
	return DraftPlan{}, ErrInvalidDraftPlan
}

func draftStringField(raw json.RawMessage) string {
	var value string
	_ = json.Unmarshal(raw, &value)
	return value
}
