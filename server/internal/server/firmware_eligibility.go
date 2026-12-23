package server

import (
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

const (
	firmwareCapabilityCommand = "command_firmware"

	firmwareReasonAdapterMissing     = "platform_adapter_missing"
	firmwareReasonCapabilityMissing  = "capability_missing"
	firmwareReasonCurrentUnavailable = "current_version_unavailable"
	firmwareReasonTargetUnconfigured = "target_unconfigured"
)

type firmwareSupport struct {
	adapters map[string]struct{}
	targets  map[string]string
}

type FirmwareEligibility struct {
	Platform       string
	CurrentVersion string
	TargetVersion  string
	Eligible       bool
	Upgradable     bool
	Reason         string
}

// configuredFirmwareSupport 默认留空。任一平台只有在真实 OTA adapter、
// command_firmware capability、当前 firmware 与平台 target 全部就绪后才可放行。
var configuredFirmwareSupport = firmwareSupport{
	adapters: map[string]struct{}{},
	targets:  map[string]string{},
}

func EvaluateConfiguredFirmwareEligibility(dev device.Device) FirmwareEligibility {
	return evaluateFirmwareEligibility(dev, configuredFirmwareSupport)
}

func evaluateFirmwareEligibility(dev device.Device, support firmwareSupport) FirmwareEligibility {
	platform := normalizeFirmwarePlatform(dev.Platform)
	if platform == "" {
		platform = normalizeFirmwarePlatform(dev.Type)
	}
	result := FirmwareEligibility{
		Platform:       platform,
		CurrentVersion: normalizeFirmwareVersion(dev.Firmware),
	}

	if _, ok := support.adapters[platform]; !ok {
		result.Reason = firmwareReasonAdapterMissing
		return result
	}
	if !hasFirmwareCapability(dev.Capabilities.SupportedFeatures) {
		result.Reason = firmwareReasonCapabilityMissing
		return result
	}
	if result.CurrentVersion == "" {
		result.Reason = firmwareReasonCurrentUnavailable
		return result
	}
	result.TargetVersion = strings.TrimSpace(support.targets[platform])
	if result.TargetVersion == "" {
		result.Reason = firmwareReasonTargetUnconfigured
		return result
	}

	result.Eligible = true
	result.Upgradable = result.CurrentVersion != result.TargetVersion
	return result
}

func normalizeFirmwarePlatform(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "win", "windows":
		return "windows"
	case "linux":
		return "linux"
	case "android":
		return "android"
	case "mac", "macos", "darwin":
		return "macos"
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func normalizeFirmwareVersion(raw string) string {
	value := strings.TrimSpace(raw)
	// 历史注册曾把 agent 标识写入 firmware；它不是设备 firmware 事实。
	if strings.EqualFold(value, "device-agent") {
		return ""
	}
	return value
}

func hasFirmwareCapability(features []string) bool {
	for _, feature := range features {
		if strings.EqualFold(strings.TrimSpace(feature), firmwareCapabilityCommand) {
			return true
		}
	}
	return false
}
