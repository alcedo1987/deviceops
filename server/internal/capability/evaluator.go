package capability

import (
	"fmt"
	"strings"
	"time"
)

const DefaultMaxAge = 300 * time.Second

type State string

const (
	StateSupported        State = "supported"
	StateUnsupported      State = "unsupported"
	StateLegacyUnreported State = "legacy_unreported"
	StateStale            State = "stale"
)

type ManifestMode string

const (
	ManifestAuthoritative ManifestMode = "authoritative"
	ManifestLegacy        ManifestMode = "legacy"
)

const (
	ReasonSupported                    = "CAPABILITY_SUPPORTED"
	ReasonPlatformUnknown              = "CAPABILITY_PLATFORM_UNKNOWN"
	ReasonManifestTimestampMissing     = "CAPABILITY_TIMESTAMP_MISSING"
	ReasonManifestStale                = "CAPABILITY_MANIFEST_STALE"
	ReasonFeatureMissing               = "CAPABILITY_FEATURE_MISSING"
	ReasonLegacyPlatformAllow          = "CAPABILITY_LEGACY_PLATFORM_ALLOW"
	ReasonLegacyUnsupported            = "CAPABILITY_LEGACY_UNSUPPORTED"
	ReasonActionUnknown                = "CAPABILITY_ACTION_UNKNOWN"
	ReasonFirmwareSpecializedEvaluator = "CAPABILITY_FIRMWARE_SPECIALIZED_EVALUATOR_REQUIRED"
	ReasonCommandUnimplemented         = "COMMAND_UNIMPLEMENTED"
	ReasonTerminalFilePlatform         = "TERMINAL_FILE_PLATFORM_UNSUPPORTED"
	ReasonTerminalConfigPlatform       = "TERMINAL_CONFIG_PLATFORM_UNSUPPORTED"
)

type Facts struct {
	Platform               string
	SupportedFeatures      []string
	CapabilitiesReceivedAt *time.Time
}

type Decision struct {
	Action       Action
	Platform     Platform
	State        State
	ManifestMode ManifestMode
	Reason       string
	Eligible     bool
}

type Evaluator struct {
	maxAge time.Duration
}

func NewEvaluator(maxAge time.Duration) (Evaluator, error) {
	if maxAge <= 0 {
		return Evaluator{}, fmt.Errorf("capability max age must be positive: %s", maxAge)
	}
	return Evaluator{maxAge: maxAge}, nil
}

func MustNewEvaluator(maxAge time.Duration) Evaluator {
	evaluator, err := NewEvaluator(maxAge)
	if err != nil {
		panic(err)
	}
	return evaluator
}

func (e Evaluator) Evaluate(action Action, facts Facts, now time.Time) Decision {
	platform := NormalizePlatform(facts.Platform)
	features := featureSet(facts.SupportedFeatures)
	mode := ManifestLegacy
	if _, ok := features[FeatureManifestV1]; ok {
		mode = ManifestAuthoritative
	}
	decision := Decision{Action: action, Platform: platform, ManifestMode: mode}

	if platform == PlatformUnknown {
		return decision.deny(StateUnsupported, ReasonPlatformUnknown)
	}
	if (action == ActionTerminalFileList || action == ActionTerminalFilePull) && !TerminalFilePullPlatform(facts.Platform) {
		return decision.deny(StateUnsupported, ReasonTerminalFilePlatform)
	}
	if action == ActionConfigBusinessFile && !TerminalConfigBusinessPlatform(facts.Platform) {
		return decision.deny(StateUnsupported, ReasonTerminalConfigPlatform)
	}
	if action == ActionFirmware {
		return decision.deny(StateUnsupported, ReasonFirmwareSpecializedEvaluator)
	}
	if action == ActionCheckLocalAPK {
		return decision.deny(StateUnsupported, ReasonCommandUnimplemented)
	}
	required, known := RequiredFeature(action)
	if !known {
		return decision.deny(StateUnsupported, ReasonActionUnknown)
	}

	if mode == ManifestAuthoritative {
		if facts.CapabilitiesReceivedAt == nil {
			return decision.deny(StateStale, ReasonManifestTimestampMissing)
		}
		if now.Sub(*facts.CapabilitiesReceivedAt) > e.maxAge {
			return decision.deny(StateStale, ReasonManifestStale)
		}
		if _, ok := features[required]; !ok {
			return decision.deny(StateUnsupported, ReasonFeatureMissing)
		}
		decision.State = StateSupported
		decision.Reason = ReasonSupported
		decision.Eligible = true
		return decision
	}

	if legacyAllows(action, platform) {
		decision.State = StateLegacyUnreported
		decision.Reason = ReasonLegacyPlatformAllow
		decision.Eligible = true
		return decision
	}
	return decision.deny(StateUnsupported, ReasonLegacyUnsupported)
}

func (d Decision) deny(state State, reason string) Decision {
	d.State = state
	d.Reason = reason
	d.Eligible = false
	return d
}

func featureSet(features []string) map[Feature]struct{} {
	set := make(map[Feature]struct{}, len(features))
	for _, raw := range features {
		feature := Feature(strings.TrimSpace(raw))
		if feature != "" {
			set[feature] = struct{}{}
		}
	}
	return set
}

func legacyAllows(action Action, platform Platform) bool {
	switch action {
	case ActionCommandReboot, ActionReleaseDownload:
		return platform == PlatformWindows || platform == PlatformAndroid || platform == PlatformLinux || platform == PlatformMacOS
	case ActionP2PConfig, ActionCommandAppUpgrade:
		return platform == PlatformAndroid
	case ActionReleaseInstallSilent, ActionReleaseInstallAttended, ActionRemoteDesktopVNC:
		return platform == PlatformWindows
	default:
		return false
	}
}
