package capability

import (
	"errors"
	"fmt"

	"github.com/prometheus/client_golang/prometheus"
)

type Logf func(format string, args ...interface{})

type Observer struct {
	mode    EnforcementMode
	logf    Logf
	counter *prometheus.CounterVec
}

func NewObserver(registerer prometheus.Registerer, logf Logf, mode EnforcementMode) (*Observer, error) {
	if registerer == nil {
		registerer = prometheus.DefaultRegisterer
	}
	counter := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "deviceops_capability_decisions_total",
		Help: "Capability eligibility decisions grouped by bounded policy labels.",
	}, []string{"action", "platform", "manifest_mode", "state", "reason", "enforcement"})
	if err := registerer.Register(counter); err != nil {
		var alreadyRegistered prometheus.AlreadyRegisteredError
		if !errors.As(err, &alreadyRegistered) {
			return nil, fmt.Errorf("register capability decision metric: %w", err)
		}
		existing, ok := alreadyRegistered.ExistingCollector.(*prometheus.CounterVec)
		if !ok {
			return nil, fmt.Errorf("reuse capability decision metric: %w", err)
		}
		counter = existing
	}
	return &Observer{mode: mode, logf: logf, counter: counter}, nil
}

func (o *Observer) Observe(decision Decision) {
	effectiveAllow := o.mode.Allows(decision)
	metricAction := boundedActionLabel(decision.Action)
	metricPlatform := boundedPlatformLabel(decision.Platform)
	metricManifestMode := boundedManifestModeLabel(decision.ManifestMode)
	metricState := boundedStateLabel(decision.State)
	metricReason := boundedReasonLabel(decision.Reason)
	metricEnforcement := boundedEnforcementLabel(o.mode)
	o.counter.WithLabelValues(
		metricAction, metricPlatform, metricManifestMode,
		metricState, metricReason, metricEnforcement,
	).Inc()
	if o.logf != nil {
		o.logf("capability_decision action=%s platform=%s manifest_mode=%s state=%s reason=%s enforcement=%s effective_allow=%t",
			metricAction, metricPlatform, metricManifestMode, metricState, metricReason, metricEnforcement, effectiveAllow)
	}
}

func boundedActionLabel(action Action) string {
	if _, ok := RequiredFeature(action); ok {
		return string(action)
	}
	switch action {
	case ActionFirmware, ActionCheckLocalAPK:
		return string(action)
	default:
		return "unknown"
	}
}

func boundedPlatformLabel(platform Platform) string {
	switch platform {
	case PlatformWindows, PlatformAndroid, PlatformLinux, PlatformMacOS, PlatformUnknown:
		return string(platform)
	default:
		return string(PlatformUnknown)
	}
}

func boundedManifestModeLabel(mode ManifestMode) string {
	if mode == ManifestAuthoritative || mode == ManifestLegacy {
		return string(mode)
	}
	return "unknown"
}

func boundedStateLabel(state State) string {
	switch state {
	case StateSupported, StateUnsupported, StateLegacyUnreported, StateStale:
		return string(state)
	default:
		return "unknown"
	}
}

func boundedReasonLabel(reason string) string {
	switch reason {
	case ReasonSupported, ReasonPlatformUnknown, ReasonManifestTimestampMissing,
		ReasonManifestStale, ReasonFeatureMissing, ReasonLegacyPlatformAllow,
		ReasonLegacyUnsupported, ReasonActionUnknown, ReasonFirmwareSpecializedEvaluator,
		ReasonCommandUnimplemented:
		return reason
	default:
		return "CAPABILITY_REASON_UNKNOWN"
	}
}

func boundedEnforcementLabel(mode EnforcementMode) string {
	if mode == EnforcementAudit || mode == EnforcementEnforce {
		return string(mode)
	}
	return "unknown"
}
