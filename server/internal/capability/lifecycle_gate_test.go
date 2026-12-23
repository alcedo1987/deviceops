package capability

import (
	"testing"
	"time"
)

func TestLifecycleGateUsesSharedMatrixAndEnforcement(t *testing.T) {
	now := time.Now()
	fresh := now
	stale := now.Add(-DefaultMaxAge - time.Second)
	tests := []struct {
		name        string
		mode        EnforcementMode
		action      Action
		facts       Facts
		wantAllowed bool
		wantReason  string
	}{
		{
			name: "authoritative release supported", mode: EnforcementEnforce, action: ActionReleaseDownload,
			facts:       Facts{Platform: "windows", SupportedFeatures: []string{string(FeatureManifestV1), string(FeatureReleaseDownload)}, CapabilitiesReceivedAt: &fresh},
			wantAllowed: true, wantReason: ReasonSupported,
		},
		{
			name: "authoritative feature missing", mode: EnforcementEnforce, action: ActionReleaseInstallSilent,
			facts:       Facts{Platform: "windows", SupportedFeatures: []string{string(FeatureManifestV1)}, CapabilitiesReceivedAt: &fresh},
			wantAllowed: false, wantReason: ReasonFeatureMissing,
		},
		{
			name: "authoritative stale", mode: EnforcementEnforce, action: ActionRemoteDesktopVNC,
			facts:       Facts{Platform: "windows", SupportedFeatures: []string{string(FeatureManifestV1), string(FeatureRemoteDesktopVNC)}, CapabilitiesReceivedAt: &stale},
			wantAllowed: false, wantReason: ReasonManifestStale,
		},
		{
			name: "legacy android p2p", mode: EnforcementEnforce, action: ActionP2PConfig,
			facts: Facts{Platform: "android"}, wantAllowed: true, wantReason: ReasonLegacyPlatformAllow,
		},
		{
			name: "legacy linux p2p denied", mode: EnforcementEnforce, action: ActionP2PConfig,
			facts: Facts{Platform: "linux"}, wantAllowed: false, wantReason: ReasonLegacyUnsupported,
		},
		{
			name: "audit observes but allows", mode: EnforcementAudit, action: ActionReleaseInstallAttended,
			facts: Facts{Platform: "android"}, wantAllowed: true, wantReason: ReasonLegacyUnsupported,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gate, err := NewLifecycleGate(Config{Enforcement: tc.mode, MaxAge: DefaultMaxAge}, nil)
			if err != nil {
				t.Fatal(err)
			}
			decision, allowed := gate.Allows(tc.action, tc.facts, now)
			if allowed != tc.wantAllowed || decision.Reason != tc.wantReason {
				t.Fatalf("allowed=%v reason=%s, want %v/%s", allowed, decision.Reason, tc.wantAllowed, tc.wantReason)
			}
		})
	}
}
