package capability

import (
	"testing"
	"time"
)

func TestTerminalConfigCapabilityRequiresFreshAuthoritativeManifest(t *testing.T) {
	now := time.Now()
	stale := now.Add(-DefaultMaxAge - time.Second)
	declared := []string{string(FeatureManifestV1), string(FeatureConfigRuntimeV1), string(FeatureConfigBusinessFileV1)}
	for _, tc := range []struct {
		name   string
		action Action
		facts  Facts
		want   bool
	}{
		{"linux-business", ActionConfigBusinessFile, Facts{"linux", declared, &now}, true},
		{"windows-business", ActionConfigBusinessFile, Facts{"windows", declared, &now}, true},
		{"android-business", ActionConfigBusinessFile, Facts{"android", declared, &now}, true},
		{"macos-business-denied", ActionConfigBusinessFile, Facts{"macos", declared, &now}, false},
		{"macos-runtime", ActionConfigRuntime, Facts{"macos", declared, &now}, true},
		{"macos-alias-business-denied", ActionConfigBusinessFile, Facts{"darwin", declared, &now}, false},
		{"unknown-platform", ActionConfigRuntime, Facts{"other", declared, &now}, false},
		{"stale-manifest", ActionConfigRuntime, Facts{"linux", declared, &stale}, false},
		{"missing-timestamp", ActionConfigRuntime, Facts{"linux", declared, nil}, false},
		{"legacy-claim", ActionConfigRuntime, Facts{"linux", declared[1:], &now}, false},
		{"old-update-config-capability", ActionConfigRuntime, Facts{"linux", []string{string(FeatureManifestV1), string(FeatureConfigApply)}, &now}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			decision := MustNewEvaluator(DefaultMaxAge).Evaluate(tc.action, tc.facts, now)
			if decision.Eligible != tc.want {
				t.Fatalf("capability = %+v, want eligible=%t", decision, tc.want)
			}
		})
	}
}
