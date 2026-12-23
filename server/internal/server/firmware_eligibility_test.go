package server

import (
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

func TestEvaluateFirmwareEligibility(t *testing.T) {
	complete := device.Device{
		Platform: "windows",
		Firmware: "1.0.0",
		Capabilities: device.DeviceCapability{
			SupportedFeatures: []string{firmwareCapabilityCommand},
		},
	}
	adapterOnly := firmwareSupport{
		adapters: map[string]struct{}{"windows": {}},
		targets:  map[string]string{},
	}
	fullyConfigured := firmwareSupport{
		adapters: map[string]struct{}{"windows": {}},
		targets:  map[string]string{"windows": "2.0.0"},
	}

	tests := []struct {
		name       string
		dev        device.Device
		support    firmwareSupport
		platform   string
		eligible   bool
		upgradable bool
		reason     string
	}{
		{name: "win alias closed by empty registry", dev: device.Device{Platform: "win"}, support: configuredFirmwareSupport, platform: "windows", reason: firmwareReasonAdapterMissing},
		{name: "windows alias closed by empty registry", dev: device.Device{Platform: "Windows"}, support: configuredFirmwareSupport, platform: "windows", reason: firmwareReasonAdapterMissing},
		{name: "linux simulated executor is unsupported", dev: device.Device{Platform: "linux"}, support: configuredFirmwareSupport, platform: "linux", reason: firmwareReasonAdapterMissing},
		{name: "android simulated executor is unsupported", dev: device.Device{Platform: "android"}, support: configuredFirmwareSupport, platform: "android", reason: firmwareReasonAdapterMissing},
		{name: "unknown platform is unsupported", dev: device.Device{Platform: "plan9"}, support: configuredFirmwareSupport, platform: "plan9", reason: firmwareReasonAdapterMissing},
		{name: "missing capability", dev: device.Device{Platform: "windows", Firmware: "1.0.0"}, support: adapterOnly, platform: "windows", reason: firmwareReasonCapabilityMissing},
		{name: "missing current version", dev: device.Device{Platform: "windows", Capabilities: complete.Capabilities}, support: adapterOnly, platform: "windows", reason: firmwareReasonCurrentUnavailable},
		{name: "legacy agent marker is not firmware", dev: device.Device{Platform: "windows", Firmware: "device-agent", Capabilities: complete.Capabilities}, support: adapterOnly, platform: "windows", reason: firmwareReasonCurrentUnavailable},
		{name: "missing target", dev: complete, support: adapterOnly, platform: "windows", reason: firmwareReasonTargetUnconfigured},
		{name: "future complete fixture", dev: complete, support: fullyConfigured, platform: "windows", eligible: true, upgradable: true},
		{name: "future up to date fixture", dev: func() device.Device { d := complete; d.Firmware = "2.0.0"; return d }(), support: fullyConfigured, platform: "windows", eligible: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evaluateFirmwareEligibility(tt.dev, tt.support)
			if got.Platform != tt.platform || got.Eligible != tt.eligible || got.Upgradable != tt.upgradable || got.Reason != tt.reason {
				t.Fatalf("eligibility=%+v", got)
			}
		})
	}
}
