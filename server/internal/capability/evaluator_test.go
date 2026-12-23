package capability

import (
	"testing"
	"time"
)

func TestNormalizePlatformAliases(t *testing.T) {
	tests := map[string]Platform{
		"win": PlatformWindows, "WINDOWS": PlatformWindows,
		"and": PlatformAndroid, "android": PlatformAndroid,
		"linux": PlatformLinux,
		"mac":   PlatformMacOS, "macOS": PlatformMacOS, "darwin": PlatformMacOS,
		"": PlatformUnknown, "ios": PlatformUnknown,
	}
	for raw, want := range tests {
		if got := NormalizePlatform(raw); got != want {
			t.Errorf("NormalizePlatform(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestRegistryIsUniqueAndActionsResolve(t *testing.T) {
	seen := map[Feature]bool{}
	for _, feature := range RegisteredFeatures() {
		if feature == "" || seen[feature] {
			t.Fatalf("invalid or duplicate feature %q", feature)
		}
		seen[feature] = true
	}
	for _, action := range []Action{
		ActionCommandReboot, ActionConfigApply, ActionCommandAppUpgrade,
		ActionReleaseDownload, ActionReleaseInstallSilent, ActionReleaseInstallAttended,
		ActionP2PConfig, ActionRemoteDesktopVNC,
	} {
		feature, ok := RequiredFeature(action)
		if !ok || !seen[feature] {
			t.Errorf("action %q resolves to unregistered feature %q (ok=%v)", action, feature, ok)
		}
	}
	for _, action := range []Action{ActionFirmware, ActionCheckLocalAPK, "future_action"} {
		if _, ok := RequiredFeature(action); ok {
			t.Errorf("special/unknown action %q must not use the ordinary requirement map", action)
		}
	}
}

func TestAuthoritativeManifestFreshnessAndFeature(t *testing.T) {
	now := time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)
	evaluator := MustNewEvaluator(DefaultMaxAge)
	tests := []struct {
		name     string
		facts    Facts
		want     State
		reason   string
		eligible bool
	}{
		{
			name:  "supported",
			facts: Facts{Platform: "win", SupportedFeatures: []string{string(FeatureManifestV1), string(FeatureCommandReboot)}, CapabilitiesReceivedAt: timePtr(now.Add(-time.Minute))},
			want:  StateSupported, reason: ReasonSupported, eligible: true,
		},
		{
			name:  "missing feature",
			facts: Facts{Platform: "windows", SupportedFeatures: []string{string(FeatureManifestV1)}, CapabilitiesReceivedAt: timePtr(now)},
			want:  StateUnsupported, reason: ReasonFeatureMissing,
		},
		{
			name:  "missing timestamp",
			facts: Facts{Platform: "windows", SupportedFeatures: []string{string(FeatureManifestV1), string(FeatureCommandReboot)}},
			want:  StateStale, reason: ReasonManifestTimestampMissing,
		},
		{
			name:  "stale",
			facts: Facts{Platform: "windows", SupportedFeatures: []string{string(FeatureManifestV1), string(FeatureCommandReboot)}, CapabilitiesReceivedAt: timePtr(now.Add(-DefaultMaxAge - time.Second))},
			want:  StateStale, reason: ReasonManifestStale,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluator.Evaluate(ActionCommandReboot, tc.facts, now)
			if got.State != tc.want || got.Reason != tc.reason || got.Eligible != tc.eligible || got.ManifestMode != ManifestAuthoritative {
				t.Fatalf("decision=%+v, want state=%s reason=%s eligible=%v authoritative", got, tc.want, tc.reason, tc.eligible)
			}
		})
	}
}

func TestLegacyMatrix(t *testing.T) {
	evaluator := MustNewEvaluator(DefaultMaxAge)
	now := time.Now()
	tests := []struct {
		platform string
		action   Action
		allow    bool
	}{
		{"windows", ActionCommandReboot, true},
		{"android", ActionReleaseDownload, true},
		{"linux", ActionReleaseDownload, true},
		{"darwin", ActionCommandReboot, true},
		{"android", ActionP2PConfig, true},
		{"android", ActionCommandAppUpgrade, true},
		{"windows", ActionReleaseInstallSilent, true},
		{"windows", ActionReleaseInstallAttended, true},
		{"windows", ActionRemoteDesktopVNC, true},
		{"windows", ActionP2PConfig, false},
		{"linux", ActionCommandAppUpgrade, false},
		{"macos", ActionReleaseInstallSilent, false},
		{"android", ActionConfigApply, false},
		{"unknown-value", ActionCommandReboot, false},
	}
	for _, tc := range tests {
		got := evaluator.Evaluate(tc.action, Facts{Platform: tc.platform}, now)
		if got.Eligible != tc.allow {
			t.Errorf("platform=%s action=%s decision=%+v, want allow=%v", tc.platform, tc.action, got, tc.allow)
		}
		if tc.allow && (got.State != StateLegacyUnreported || got.Reason != ReasonLegacyPlatformAllow) {
			t.Errorf("allowed legacy decision=%+v", got)
		}
	}
}

func TestGenericEvaluatorNeverAllowsFirmwareOrUnimplementedCommand(t *testing.T) {
	now := time.Now()
	evaluator := MustNewEvaluator(DefaultMaxAge)
	facts := Facts{
		Platform:               "linux",
		SupportedFeatures:      []string{string(FeatureManifestV1), string(FeatureCommandFirmware)},
		CapabilitiesReceivedAt: &now,
	}
	if got := evaluator.Evaluate(ActionFirmware, facts, now); got.Eligible || got.Reason != ReasonFirmwareSpecializedEvaluator {
		t.Fatalf("firmware decision=%+v", got)
	}
	if got := evaluator.Evaluate(ActionCheckLocalAPK, facts, now); got.Eligible || got.Reason != ReasonCommandUnimplemented {
		t.Fatalf("check_local_apk decision=%+v", got)
	}
}

func TestEligibilityDoesNotDependOnTransportReadiness(t *testing.T) {
	now := time.Now()
	evaluator := MustNewEvaluator(DefaultMaxAge)
	decision := evaluator.Evaluate(ActionCommandReboot, Facts{Platform: "windows"}, now)
	if !decision.Eligible {
		t.Fatalf("offline/transport state is deliberately absent from facts: %+v", decision)
	}
}

func timePtr(v time.Time) *time.Time { return &v }
