package capability

import (
	"fmt"
	"time"
)

// LifecycleGate evaluates specialized release, P2P and remote-desktop actions.
// It intentionally stays separate from CommandGate because these lifecycles do
// not all have a commands-table record and need domain-specific terminal state.
type LifecycleGate struct {
	config    Config
	evaluator Evaluator
	observer  *Observer
}

func NewLifecycleGate(config Config, observer *Observer) (*LifecycleGate, error) {
	evaluator, err := NewEvaluator(config.MaxAge)
	if err != nil {
		return nil, err
	}
	if config.Enforcement != EnforcementAudit && config.Enforcement != EnforcementEnforce {
		return nil, fmt.Errorf("invalid capability enforcement mode: %s", config.Enforcement)
	}
	return &LifecycleGate{config: config, evaluator: evaluator, observer: observer}, nil
}

func (g *LifecycleGate) Allows(action Action, facts Facts, now time.Time) (Decision, bool) {
	decision := g.evaluator.Evaluate(action, facts, now)
	if g.observer != nil {
		g.observer.Observe(decision)
	}
	return decision, g.config.Enforcement.Allows(decision)
}
