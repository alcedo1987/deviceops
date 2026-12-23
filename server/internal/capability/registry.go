// Package capability owns the backend capability registry and eligibility policy.
// Device clients declare facts; management and dispatch paths consume this package.
package capability

import "strings"

type Platform string

const (
	PlatformWindows Platform = "windows"
	PlatformAndroid Platform = "android"
	PlatformLinux   Platform = "linux"
	PlatformMacOS   Platform = "macos"
	PlatformUnknown Platform = "unknown"
)

func NormalizePlatform(raw string) Platform {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "win", "windows":
		return PlatformWindows
	case "and", "android":
		return PlatformAndroid
	case "linux":
		return PlatformLinux
	case "mac", "macos", "darwin":
		return PlatformMacOS
	default:
		return PlatformUnknown
	}
}

type Feature string

const (
	FeatureManifestV1              Feature = "capability_manifest_v1"
	FeatureHeartbeatBasic          Feature = "heartbeat_basic"
	FeatureHeartbeatMetrics        Feature = "heartbeat_metrics"
	FeatureStatusReport            Feature = "status_report"
	FeatureInventoryBasic          Feature = "inventory_basic"
	FeatureNetworkInfo             Feature = "network_info"
	FeatureCommandReboot           Feature = "command_reboot"
	FeatureConfigApply             Feature = "config_apply"
	FeatureCommandAppUpgrade       Feature = "command_app_upgrade"
	FeatureReleaseDownload         Feature = "release_download"
	FeatureReleaseInstallSilent    Feature = "release_install_silent"
	FeatureReleaseInstallAttended  Feature = "release_install_attended"
	FeatureP2PConfig               Feature = "p2p_config"
	FeatureRemoteDesktopVNC        Feature = "remote_desktop_vnc"
	FeatureAndroidRemoteAssistance Feature = "android_remote_assistance"
	FeatureCommandFirmware         Feature = "command_firmware"
	FeatureTerminalFilePull        Feature = "terminal_file_pull"
	FeatureConfigRuntimeV1         Feature = "config_runtime_v1"
	FeatureConfigBusinessFileV1    Feature = "config_business_file_v1"
	FeatureMoleTelemetryV1         Feature = "mole_telemetry_v1"
	FeatureOTAV1                   Feature = "ota_v1"
)

var registeredFeatures = []Feature{
	FeatureManifestV1,
	FeatureHeartbeatBasic,
	FeatureHeartbeatMetrics,
	FeatureStatusReport,
	FeatureInventoryBasic,
	FeatureNetworkInfo,
	FeatureCommandReboot,
	FeatureConfigApply,
	FeatureCommandAppUpgrade,
	FeatureReleaseDownload,
	FeatureReleaseInstallSilent,
	FeatureReleaseInstallAttended,
	FeatureP2PConfig,
	FeatureRemoteDesktopVNC,
	FeatureAndroidRemoteAssistance,
	FeatureCommandFirmware,
	FeatureTerminalFilePull,
	FeatureConfigRuntimeV1,
	FeatureConfigBusinessFileV1,
	FeatureMoleTelemetryV1,
	FeatureOTAV1,
}

func RegisteredFeatures() []Feature {
	return append([]Feature(nil), registeredFeatures...)
}

type Action string

const (
	ActionCommandReboot          Action = "command_reboot"
	ActionConfigApply            Action = "config_apply"
	ActionCommandAppUpgrade      Action = "command_app_upgrade"
	ActionReleaseDownload        Action = "release_download"
	ActionReleaseInstallSilent   Action = "release_install_silent"
	ActionReleaseInstallAttended Action = "release_install_attended"
	ActionP2PConfig              Action = "p2p_config"
	ActionRemoteDesktopVNC       Action = "remote_desktop_vnc"
	ActionFirmware               Action = "firmware"
	ActionCheckLocalAPK          Action = "check_local_apk"
	ActionTerminalFileList       Action = "terminal_file_list"
	ActionTerminalFilePull       Action = "terminal_file_pull"
	ActionConfigRuntime          Action = "config_runtime_v1"
	ActionConfigBusinessFile     Action = "config_business_file_v1"
)

var actionRequirements = map[Action]Feature{
	ActionCommandReboot:          FeatureCommandReboot,
	ActionConfigApply:            FeatureConfigApply,
	ActionCommandAppUpgrade:      FeatureCommandAppUpgrade,
	ActionReleaseDownload:        FeatureReleaseDownload,
	ActionReleaseInstallSilent:   FeatureReleaseInstallSilent,
	ActionReleaseInstallAttended: FeatureReleaseInstallAttended,
	ActionP2PConfig:              FeatureP2PConfig,
	ActionRemoteDesktopVNC:       FeatureRemoteDesktopVNC,
	ActionTerminalFileList:       FeatureTerminalFilePull,
	ActionTerminalFilePull:       FeatureTerminalFilePull,
	ActionConfigRuntime:          FeatureConfigRuntimeV1,
	ActionConfigBusinessFile:     FeatureConfigBusinessFileV1,
}

func TerminalFilePullPlatform(raw string) bool {
	switch NormalizePlatform(raw) {
	case PlatformWindows, PlatformLinux, PlatformAndroid:
		return true
	default:
		return false
	}
}

func TerminalConfigBusinessPlatform(raw string) bool {
	switch NormalizePlatform(raw) {
	case PlatformWindows, PlatformLinux, PlatformAndroid:
		return true
	default:
		return false
	}
}

func RequiredFeature(action Action) (Feature, bool) {
	feature, ok := actionRequirements[action]
	return feature, ok
}
