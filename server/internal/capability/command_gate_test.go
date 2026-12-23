package capability

import (
	"testing"
	"time"
)

func TestClassifyCommand(t *testing.T) {
	cases := []struct {
		commandType string
		class       CommandClass
		action      Action
	}{
		{"reboot", CommandClassOrdinary, ActionCommandReboot},
		{"UPDATE_CONFIG", CommandClassOrdinary, ActionConfigApply},
		{"upgrade_app", CommandClassOrdinary, ActionCommandAppUpgrade},
		{"check_local_apk", CommandClassOrdinary, ActionCheckLocalAPK},
		{"upgrade_firmware", CommandClassFirmware, ActionFirmware},
		{"download_ready", CommandClassSpecialized, ""},
		{"install_attended", CommandClassSpecialized, ""},
		{"custom", CommandClassOrdinary, Action("unknown")},
	}
	for _, tt := range cases {
		class, action := ClassifyCommand(tt.commandType)
		if class != tt.class || action != tt.action {
			t.Fatalf("ClassifyCommand(%q)=(%s,%s), want (%s,%s)", tt.commandType, class, action, tt.class, tt.action)
		}
	}
}

func TestCommandGateEnforceAndAudit(t *testing.T) {
	now := time.Now()
	fresh := now
	facts := Facts{
		Platform:               "android",
		SupportedFeatures:      []string{string(FeatureManifestV1), string(FeatureCommandAppUpgrade)},
		CapabilitiesReceivedAt: &fresh,
	}

	enforce, err := NewCommandGate(Config{Enforcement: EnforcementEnforce, MaxAge: DefaultMaxAge}, nil)
	if err != nil {
		t.Fatal(err)
	}
	decision, applies, allowed := enforce.AllowsOrdinary("upgrade_app", facts, now)
	if !applies || !allowed || decision.Reason != ReasonSupported {
		t.Fatalf("fresh Android app upgrade should pass: %+v applies=%t allowed=%t", decision, applies, allowed)
	}
	decision, applies, allowed = enforce.AllowsOrdinary("update_config", facts, now)
	if !applies || allowed || decision.Reason != ReasonFeatureMissing {
		t.Fatalf("config apply should fail closed: %+v applies=%t allowed=%t", decision, applies, allowed)
	}
	decision, applies, allowed = enforce.AllowsOrdinary("check_local_apk", facts, now)
	if !applies || allowed || decision.Reason != ReasonCommandUnimplemented {
		t.Fatalf("check_local_apk should fail closed: %+v applies=%t allowed=%t", decision, applies, allowed)
	}
	if _, applies, _ = enforce.AllowsOrdinary("download_ready", facts, now); applies {
		t.Fatal("release lifecycle command must remain outside S2 ordinary gate")
	}

	audit, err := NewCommandGate(Config{Enforcement: EnforcementAudit, MaxAge: DefaultMaxAge}, nil)
	if err != nil {
		t.Fatal(err)
	}
	decision, applies, allowed = audit.AllowsOrdinary("update_config", facts, now)
	if !applies || !allowed || decision.Eligible {
		t.Fatalf("audit should observe but allow ordinary deny: %+v applies=%t allowed=%t", decision, applies, allowed)
	}
}
