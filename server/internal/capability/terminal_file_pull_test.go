package capability

import (
	"slices"
	"testing"
	"time"
)

func TestTerminalFilePullCapabilityRequiresFreshSupportedManifest(t *testing.T) {
	now := time.Now()
	old := now.Add(-DefaultMaxAge - time.Second)
	evaluator := MustNewEvaluator(DefaultMaxAge)
	if !slices.Contains(RegisteredFeatures(), FeatureTerminalFilePull) {
		t.Fatal("feature missing from the registry")
	}
	for _, action := range []Action{ActionTerminalFileList, ActionTerminalFilePull} {
		if feature, ok := RequiredFeature(action); !ok || feature != FeatureTerminalFilePull {
			t.Fatalf("action %s has no terminal file requirement", action)
		}
		for _, tc := range []struct {
			platform  string
			features  []string
			timestamp *time.Time
			allow     bool
		}{
			{"Win", []string{string(FeatureManifestV1), string(FeatureTerminalFilePull)}, &now, true},
			{"linux", []string{string(FeatureManifestV1), string(FeatureTerminalFilePull)}, &now, true},
			{"Android", []string{string(FeatureManifestV1), string(FeatureTerminalFilePull)}, &now, true},
			{"macos", []string{string(FeatureManifestV1), string(FeatureTerminalFilePull)}, &now, false},
			{"unknown", []string{string(FeatureManifestV1), string(FeatureTerminalFilePull)}, &now, false},
			{"windows", nil, nil, false},
			{"linux", []string{string(FeatureManifestV1)}, &now, false},
			{"linux", []string{string(FeatureTerminalFilePull)}, &now, false},
			{"android", []string{string(FeatureManifestV1), string(FeatureTerminalFilePull)}, &old, false},
		} {
			result := evaluator.Evaluate(action, Facts{Platform: tc.platform, SupportedFeatures: tc.features, CapabilitiesReceivedAt: tc.timestamp}, now)
			if result.Eligible != tc.allow {
				t.Errorf("%s / %s got %+v, allow %t", action, tc.platform, result, tc.allow)
			}
		}
	}
}
