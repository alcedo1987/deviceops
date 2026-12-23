package capability

import (
	"fmt"
	"strings"
	"time"
)

type CommandClass string

const (
	CommandClassOrdinary    CommandClass = "ordinary"
	CommandClassFirmware    CommandClass = "firmware"
	CommandClassSpecialized CommandClass = "specialized"
)

// ClassifyCommand keeps ordinary commands separate from lifecycle-specific
// release/install operations. Firmware remains a dedicated fail-closed path.
func ClassifyCommand(commandType string) (CommandClass, Action) {
	switch strings.ToLower(strings.TrimSpace(commandType)) {
	case "reboot":
		return CommandClassOrdinary, ActionCommandReboot
	case "update_config":
		return CommandClassOrdinary, ActionConfigApply
	case "upgrade_app":
		return CommandClassOrdinary, ActionCommandAppUpgrade
	case "check_local_apk":
		return CommandClassOrdinary, ActionCheckLocalAPK
	case "upgrade_firmware":
		return CommandClassFirmware, ActionFirmware
	case "download_ready", "install_attended":
		return CommandClassSpecialized, ""
	default:
		return CommandClassOrdinary, Action("unknown")
	}
}

type CommandGate struct {
	config    Config
	evaluator Evaluator
	observer  *Observer
}

func NewCommandGate(config Config, observer *Observer) (*CommandGate, error) {
	evaluator, err := NewEvaluator(config.MaxAge)
	if err != nil {
		return nil, err
	}
	if config.Enforcement != EnforcementAudit && config.Enforcement != EnforcementEnforce {
		return nil, fmt.Errorf("invalid capability enforcement mode: %s", config.Enforcement)
	}
	return &CommandGate{config: config, evaluator: evaluator, observer: observer}, nil
}

// EvaluateOrdinary evaluates only the ordinary command class. Callers must use
// the existing firmware evaluator or the S3 lifecycle evaluators for other classes.
func (g *CommandGate) EvaluateOrdinary(commandType string, facts Facts, now time.Time) (Decision, bool) {
	class, action := ClassifyCommand(commandType)
	if class != CommandClassOrdinary {
		return Decision{}, false
	}
	decision := g.evaluator.Evaluate(action, facts, now)
	if g.observer != nil {
		g.observer.Observe(decision)
	}
	return decision, true
}

func (g *CommandGate) AllowsOrdinary(commandType string, facts Facts, now time.Time) (Decision, bool, bool) {
	decision, applies := g.EvaluateOrdinary(commandType, facts, now)
	if !applies {
		return decision, false, false
	}
	return decision, true, g.config.Enforcement.Allows(decision)
}

type CommandDeniedError struct {
	Decision Decision
}

func (e *CommandDeniedError) Error() string {
	return fmt.Sprintf("ordinary command denied: action=%s reason=%s", e.Decision.Action, e.Decision.Reason)
}
