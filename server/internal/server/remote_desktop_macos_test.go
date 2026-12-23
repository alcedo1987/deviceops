package server

import (
	"os"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
)

func TestMacOSRemoteAssistanceRequiresFreshRuntimeCapability(t *testing.T) {
	testAttendedRemoteAssistance(t, "macos", "RD_MACOS_ASSISTANCE_ENABLED", false)
}

func TestLinuxRemoteAssistanceDefaultsEnabledAndRequiresFreshRuntimeCapability(t *testing.T) {
	testAttendedRemoteAssistance(t, "linux", "RD_LINUX_X11_ASSISTANCE_ENABLED", true)
}

func TestAndroidRemoteAssistanceRequiresFreshRuntimeCapability(t *testing.T) {
	testAttendedRemoteAssistance(t, "android", "RD_ANDROID_ASSISTANCE_ENABLED", false)
}

func testAttendedRemoteAssistance(t *testing.T, platform, pilotFlag string, defaultEnabled bool) {
	t.Helper()
	t.Setenv(capability.EnvEnforcement, "audit")
	t.Setenv(capability.EnvMaxAgeSeconds, "30")
	dev := &device.Device{Platform: platform}
	base := []string{"capability_manifest_v1"}
	if platform == "android" {
		base = append(base, string(capability.FeatureAndroidRemoteAssistance))
		dev.Capabilities.SupportedFeatures = base
	}
	now := time.Now()
	dev.CapabilitiesReceivedAt = &now
	dev.Capabilities.SupportedFeatures = append(base, "remote_desktop_vnc")
	check := func(wantAllowed bool, wantReason string) {
		t.Helper()
		decision, allowed, err := evaluateLifecycleAction(dev, capability.ActionRemoteDesktopVNC)
		if err != nil || allowed != wantAllowed || decision.Reason != wantReason {
			t.Fatalf("got (%t, %s, %v), want (%t, %s, nil)", allowed, decision.Reason, err, wantAllowed, wantReason)
		}
	}
	for _, value := range []string{"", "0", "invalid"} {
		t.Setenv(pilotFlag, value)
		check(false, "REMOTE_ASSISTANCE_DISABLED")
	}
	if err := os.Unsetenv(pilotFlag); err != nil {
		t.Fatal(err)
	}
	if defaultEnabled {
		check(true, capability.ReasonSupported)
	} else {
		check(false, "REMOTE_ASSISTANCE_DISABLED")
	}
	t.Setenv(pilotFlag, "1")
	check(true, capability.ReasonSupported)
	if defaultEnabled {
		if err := os.Unsetenv(pilotFlag); err != nil {
			t.Fatal(err)
		}
	}
	old := now.Add(-time.Minute)
	dev.CapabilitiesReceivedAt = &old
	check(false, capability.ReasonManifestStale)
	dev.CapabilitiesReceivedAt = &now
	dev.Capabilities.SupportedFeatures = base
	check(false, capability.ReasonFeatureMissing)
	dev.Capabilities.SupportedFeatures = base[1:]
	check(false, capability.ReasonLegacyUnsupported)
}
