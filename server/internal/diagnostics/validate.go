package diagnostics

import (
	"errors"
	"github.com/QF1987/terminal-agent-go/internal/diagnostics/diagmodel"
	"regexp"

	d "github.com/QF1987/terminal-agent-go/gen/terminal_agent/diagnostics/v1"
)

const MaxFrame = 32 * 1024
const TTLMillis = diagmodel.TTLMillis

type Profile struct {
	Revision             uint32
	Targets, Classes     map[string]bool
	Active               bool
	Readiness, Occupancy bool
	Synthetic            bool
}

var (
	opaque      = regexp.MustCompile(`^[A-Za-z0-9._-]{1,96}$`)
	evidence    = regexp.MustCompile(`^ev-[a-f0-9]{8,64}$`)
	errContract = errors.New("diagnostic report outside contract")
)

func permittedItem(p *d.PeripheralItem, cfg Profile) bool {
	if p == nil || !opaque.MatchString(p.InstanceKey) || !cfg.Classes[p.DeviceClassId] || !evidence.MatchString(p.EvidenceRef) {
		return false
	}
	return p.State >= 1 && p.State <= 6 && (p.State != d.PeripheralState_PERIPHERAL_STATE_READY || cfg.Readiness) &&
		(p.State != d.PeripheralState_PERIPHERAL_STATE_BUSY || cfg.Occupancy)
}

func checkReason(o d.Outcome, r d.Reason) bool {
	if r < 0 || r > 17 {
		return false
	}
	switch o {
	case d.Outcome_OUTCOME_OK:
		return r == 0
	case d.Outcome_OUTCOME_PERMISSION_DENIED:
		return r == d.Reason_REASON_ACCESS_DENIED
	case d.Outcome_OUTCOME_UNSUPPORTED:
		return r == d.Reason_REASON_NOT_SUPPORTED
	case d.Outcome_OUTCOME_TIMEOUT:
		return r == d.Reason_REASON_DEADLINE
	case d.Outcome_OUTCOME_FAILED, d.Outcome_OUTCOME_INCONCLUSIVE, d.Outcome_OUTCOME_NOT_RUN:
		return r != 0
	default:
		return false
	}
}

func validate(m *d.DiagnosticReport, cfg Profile) error {
	if m.SchemaMajor != 1 || m.SampleMonoMs == nil || m.GetSampleMonoMs() > 1<<63-1 || m.Seq == 0 || m.Seq > 1<<63-1 ||
		m.ProfileRevision == 0 || m.ProfileRevision != cfg.Revision || len(cfg.Targets) > 4 ||
		!opaque.MatchString(m.BootId) || !opaque.MatchString(m.AgentSession) || !opaque.MatchString(m.Provider) ||
		!opaque.MatchString(m.ProfileId) || !opaque.MatchString(m.OperationId) {
		return errContract
	}
	switch x := m.Report.(type) {
	case *d.DiagnosticReport_Capability:
		v := x.Capability
		if v.Platform < 1 || v.Platform > 3 || v.Revision == 0 || (v.Architecture != "arm64" && v.Architecture != "amd64") ||
			len(v.Providers) != 1 || v.Providers[0].Provider != m.Provider {
			return errContract
		}
		p := v.Providers[0]
		if p.Access != d.Outcome_OUTCOME_OK && p.Access != d.Outcome_OUTCOME_PERMISSION_DENIED && p.Access != d.Outcome_OUTCOME_UNSUPPORTED {
			return errContract
		}
		if p.PeripheralReadiness && !cfg.Readiness || p.PeripheralOccupancy && !cfg.Occupancy {
			return errContract
		}
		seen := map[d.Layer]bool{}
		for _, l := range p.SupportedLayers {
			if l < 1 || l > 10 || seen[l] {
				return errContract
			}
			seen[l] = true
		}
	case *d.DiagnosticReport_PeripheralSnapshot:
		s := x.PeripheralSnapshot
		if !checkReason(s.Outcome, s.Reason) || (s.Outcome == d.Outcome_OUTCOME_OK) != (s.Observed != nil) {
			return errContract
		}
		seen := map[string]bool{}
		if len(s.GetObserved().GetItems()) > 128 {
			return errContract
		}
		for _, p := range s.GetObserved().GetItems() {
			if !permittedItem(p, cfg) || seen[p.InstanceKey] {
				return errContract
			}
			seen[p.InstanceKey] = true
		}
	case *d.DiagnosticReport_PeripheralDelta:
		if !permittedItem(x.PeripheralDelta.Item, cfg) {
			return errContract
		}
	case *d.DiagnosticReport_Network:
		n := x.Network
		if !cfg.Targets[n.TargetId] || !opaque.MatchString(n.PathGeneration) || !checkReason(n.Outcome, n.Reason) ||
			len(n.Observations) == 0 || len(n.Observations) > 10 {
			return errContract
		}
		last := d.Layer(0)
		blocked := false
		var firstOutcome d.Outcome
		var firstReason d.Reason
		for _, o := range n.Observations {
			if o.Layer <= last || o.Layer > 10 || !checkReason(o.Outcome, o.Reason) ||
				o.Source < 1 || o.Source > 3 || o.Source == d.Source_SOURCE_SYNTHETIC && !cfg.Synthetic ||
				o.GetElapsedMs() > 5000 || (o.EvidenceRef != "" && !evidence.MatchString(o.EvidenceRef)) {
				return errContract
			}
			passive := o.Layer == d.Layer_LAYER_VPN || o.Layer == d.Layer_LAYER_PORTAL
			if !cfg.Active && o.Layer >= d.Layer_LAYER_DNS && !passive && o.Outcome != d.Outcome_OUTCOME_NOT_RUN {
				return errContract
			}
			if blocked && !passive && (o.Outcome != d.Outcome_OUTCOME_NOT_RUN || o.Reason != d.Reason_REASON_UPSTREAM_UNAVAILABLE) {
				return errContract
			}
			if !passive && (o.Outcome == d.Outcome_OUTCOME_FAILED || o.Outcome == d.Outcome_OUTCOME_TIMEOUT) {
				if !blocked {
					firstOutcome, firstReason = o.Outcome, o.Reason
				}
				blocked = true
			}
			last = o.Layer
		}
		if blocked && (n.Outcome != firstOutcome || n.Reason != firstReason) {
			return errContract
		}
	default:
		return errContract
	}
	return nil
}
