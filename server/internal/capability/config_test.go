package capability

import (
	"testing"
	"time"
)

func TestConfigFromEnvDefaultsAndOverrides(t *testing.T) {
	cfg, err := ConfigFromEnv(func(string) string { return "" })
	if err != nil || cfg.Enforcement != EnforcementEnforce || cfg.MaxAge != DefaultMaxAge {
		t.Fatalf("default config=%+v err=%v", cfg, err)
	}
	values := map[string]string{EnvEnforcement: " AUDIT ", EnvMaxAgeSeconds: "600"}
	cfg, err = ConfigFromEnv(func(key string) string { return values[key] })
	if err != nil || cfg.Enforcement != EnforcementAudit || cfg.MaxAge != 10*time.Minute {
		t.Fatalf("override config=%+v err=%v", cfg, err)
	}
}

func TestConfigFromEnvRejectsInvalidValues(t *testing.T) {
	for _, values := range []map[string]string{
		{EnvEnforcement: "off"},
		{EnvMaxAgeSeconds: "0"},
		{EnvMaxAgeSeconds: "not-a-number"},
	} {
		_, err := ConfigFromEnv(func(key string) string { return values[key] })
		if err == nil {
			t.Fatalf("values=%v unexpectedly accepted", values)
		}
	}
}

func TestAuditModeOnlyChangesEffectiveOrdinaryAction(t *testing.T) {
	now := time.Now()
	evaluator := MustNewEvaluator(DefaultMaxAge)
	facts := Facts{
		Platform:               "linux",
		SupportedFeatures:      []string{string(FeatureManifestV1), string(FeatureCommandFirmware)},
		CapabilitiesReceivedAt: &now,
	}
	ordinaryDenied := evaluator.Evaluate(ActionConfigApply, facts, now)
	firmwareDenied := evaluator.Evaluate(ActionFirmware, facts, now)
	tests := []struct {
		name     string
		mode     EnforcementMode
		decision Decision
		want     bool
	}{
		{name: "enforce ordinary denied", mode: EnforcementEnforce, decision: ordinaryDenied, want: false},
		{name: "audit ordinary denied", mode: EnforcementAudit, decision: ordinaryDenied, want: true},
		{name: "enforce firmware denied", mode: EnforcementEnforce, decision: firmwareDenied, want: false},
		{name: "audit firmware denied", mode: EnforcementAudit, decision: firmwareDenied, want: false},
		{name: "audit cannot trust generic firmware eligible", mode: EnforcementAudit, decision: Decision{Action: ActionFirmware, Eligible: true}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.mode.Allows(tc.decision); got != tc.want {
				t.Fatalf("Allows(%+v)=%v, want %v", tc.decision, got, tc.want)
			}
		})
	}
}
