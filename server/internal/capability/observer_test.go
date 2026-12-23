package capability

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestObserverRecordsBoundedMetricAndRedactedLog(t *testing.T) {
	registry := prometheus.NewRegistry()
	var logLine string
	observer, err := NewObserver(registry, func(format string, args ...interface{}) {
		logLine = fmt.Sprintf(format, args...)
	}, EnforcementAudit)
	if err != nil {
		t.Fatal(err)
	}
	decision := Decision{
		Action: ActionCommandReboot, Platform: PlatformWindows,
		ManifestMode: ManifestAuthoritative, State: StateUnsupported,
		Reason: ReasonFeatureMissing,
	}
	observer.Observe(decision)
	families, err := registry.Gather()
	if err != nil || len(families) != 1 || families[0].GetName() != "deviceops_capability_decisions_total" ||
		len(families[0].Metric) != 1 || families[0].Metric[0].Counter.GetValue() != 1 {
		t.Fatalf("gathered metrics=%v err=%v", families, err)
	}
	for _, want := range []string{
		"action=command_reboot", "platform=windows", "manifest_mode=authoritative",
		"reason=CAPABILITY_FEATURE_MISSING", "enforcement=audit", "effective_allow=true",
	} {
		if !strings.Contains(logLine, want) {
			t.Fatalf("log %q missing %q", logLine, want)
		}
	}
	if strings.Contains(logLine, "device_id") || strings.Contains(logLine, "token") {
		t.Fatalf("audit log must not include device identity or credentials: %q", logLine)
	}
}

func TestObserverBoundsUnknownActionMetricLabel(t *testing.T) {
	registry := prometheus.NewRegistry()
	observer, err := NewObserver(registry, nil, EnforcementEnforce)
	if err != nil {
		t.Fatal(err)
	}
	observer.Observe(Decision{
		Action: "attacker-controlled-action", Platform: "attacker-platform",
		ManifestMode: "attacker-mode", State: "attacker-state", Reason: "attacker-reason",
	})
	families, err := registry.Gather()
	if err != nil || len(families) != 1 || len(families[0].Metric) != 1 {
		t.Fatalf("gathered metrics=%v err=%v", families, err)
	}
	wantLabels := map[string]string{
		"action": "unknown", "platform": "unknown", "manifest_mode": "unknown",
		"state": "unknown", "reason": "CAPABILITY_REASON_UNKNOWN", "enforcement": "enforce",
	}
	for _, label := range families[0].Metric[0].Label {
		if want, ok := wantLabels[label.GetName()]; ok {
			if label.GetValue() != want {
				t.Errorf("label %s=%q, want %q", label.GetName(), label.GetValue(), want)
			}
			delete(wantLabels, label.GetName())
		}
	}
	if len(wantLabels) != 0 {
		t.Fatalf("missing bounded labels %v in %v", wantLabels, families[0].Metric[0].Label)
	}
}

func TestObserverReportsFirmwareDeniedInAuditMode(t *testing.T) {
	registry := prometheus.NewRegistry()
	var logLine string
	observer, err := NewObserver(registry, func(format string, args ...interface{}) {
		logLine = fmt.Sprintf(format, args...)
	}, EnforcementAudit)
	if err != nil {
		t.Fatal(err)
	}
	observer.Observe(Decision{
		Action: ActionFirmware, Platform: PlatformLinux, ManifestMode: ManifestAuthoritative,
		State: StateUnsupported, Reason: ReasonFirmwareSpecializedEvaluator, Eligible: false,
	})
	if !strings.Contains(logLine, "action=firmware") || !strings.Contains(logLine, "effective_allow=false") {
		t.Fatalf("firmware audit log must remain fail closed: %q", logLine)
	}
}
