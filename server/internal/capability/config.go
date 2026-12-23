package capability

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	EnvEnforcement   = "CAPABILITY_ENFORCEMENT"
	EnvMaxAgeSeconds = "CAPABILITY_MAX_AGE_SECONDS"
)

type EnforcementMode string

const (
	EnforcementAudit   EnforcementMode = "audit"
	EnforcementEnforce EnforcementMode = "enforce"
)

type Config struct {
	Enforcement EnforcementMode
	MaxAge      time.Duration
}

func ConfigFromEnv(getenv func(string) string) (Config, error) {
	cfg := Config{Enforcement: EnforcementEnforce, MaxAge: DefaultMaxAge}
	if raw := strings.TrimSpace(getenv(EnvEnforcement)); raw != "" {
		cfg.Enforcement = EnforcementMode(strings.ToLower(raw))
	}
	if cfg.Enforcement != EnforcementAudit && cfg.Enforcement != EnforcementEnforce {
		return Config{}, fmt.Errorf("%s must be audit or enforce", EnvEnforcement)
	}
	if raw := strings.TrimSpace(getenv(EnvMaxAgeSeconds)); raw != "" {
		seconds, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || seconds <= 0 {
			return Config{}, fmt.Errorf("%s must be a positive integer", EnvMaxAgeSeconds)
		}
		cfg.MaxAge = time.Duration(seconds) * time.Second
	}
	return cfg, nil
}

// Allows converts an eligibility fact into the effective ordinary-action result.
// Generic firmware decisions are always denied; firmware keeps its specialized
// four-condition fail-closed evaluator and cannot be relaxed by audit mode.
func (m EnforcementMode) Allows(decision Decision) bool {
	if decision.Action == ActionFirmware {
		return false
	}
	return decision.Eligible || m == EnforcementAudit
}
