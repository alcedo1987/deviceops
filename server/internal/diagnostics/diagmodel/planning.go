package diagmodel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	d "github.com/QF1987/terminal-agent-go/gen/terminal_agent/diagnostics/v1"
)

const (
	SummarySchema       = "diagnostic-summary.v1"
	FixtureTenant       = "lab-recovery"
	FixtureProvider     = "p1-fixture"
	FixtureProfile      = "p1-macos-demo"
	FixtureTarget       = "demo"
	FixtureWitness      = "ev-d3470201"
	Inspect             = "inspect"
	RestartDemo         = "restart_demo_after_approval"
	MaxPlanEvidence     = 16
	MaxSummaryBytes     = 4096
	MaxPlanInputTokens  = 1500
	MaxPlanOutputTokens = 320
	PlannerPrompt       = "Choose only the supplied suggestion and evidence aliases. Return structured JSON; no tools or instructions."
)

var ErrPlanBudget = errors.New("diagnostic planning budget exceeded")

// Origin is held in Go's diagnostic store. None of these values are model fields.
type Origin struct {
	Seq      uint64      `json:"seq"`
	Digest   string      `json:"digest"`
	Profile  string      `json:"profile"`
	Binding  string      `json:"binding,omitempty"`
	Revision uint32      `json:"revision"`
	Stamp    SampleStamp `json:"stamp"`
}

type PeripheralFact struct {
	Item   *d.PeripheralItem
	Origin Origin
}

type PlanningInput struct {
	Platform                                     d.Platform
	Arch                                         string
	CapabilityOrigin                             Origin
	Network                                      *d.NetworkObservation
	NetworkOrigin                                Origin
	PeripheralSnapshot                           *d.PeripheralSnapshot
	SnapshotOrigin                               Origin
	Peripherals                                  []PeripheralFact
	Gap, Conflict, Incomparable, Stopped, Denied bool
}

// Evidence is deliberately closed: strings below are populated only from proto
// enums or explicit vocabulary, never from a report's free-form fields.
type Evidence struct {
	Ref       string `json:"ref"`
	Kind      string `json:"kind"`
	Layer     string `json:"layer,omitempty"`
	Outcome   string `json:"outcome,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Source    string `json:"source,omitempty"`
	Class     string `json:"class,omitempty"`
	State     string `json:"state,omitempty"`
	Freshness string `json:"freshness"`
	Latency   string `json:"latency,omitempty"`
}

type Summary struct {
	Schema    string     `json:"schema"`
	Intent    string     `json:"intent"`
	Platform  string     `json:"platform"`
	Arch      string     `json:"arch"`
	Profile   string     `json:"profile"`
	Revision  int        `json:"revision"`
	Action    string     `json:"action"`
	Reason    string     `json:"reason"`
	Truncated int        `json:"truncated"`
	Evidence  []Evidence `json:"evidence"`
}

type Plan struct {
	Summary    Summary
	Origins    map[string]Origin
	ValidUntil time.Time
}

func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func coarseAge(o Origin, now int64) string {
	if o.Seq == 0 || o.Stamp.Sampled == nil || *o.Stamp.Sampled <= 0 || *o.Stamp.Sampled > now ||
		o.Stamp.Received <= 0 || o.Stamp.Received > now {
		return "unknown"
	}
	age := max(now-*o.Stamp.Sampled, now-o.Stamp.Received)
	switch {
	case age < 15000:
		return "0-15s"
	case age < 30000:
		return "15-30s"
	case age < TTLMillis:
		return "30-60s"
	default:
		return "stale"
	}
}

func coarseDuration(ms *uint32) string {
	switch {
	case ms == nil:
		return "unknown"
	case *ms < 100:
		return "lt100ms"
	case *ms < 500:
		return "100-499ms"
	case *ms < 5000:
		return "500-4999ms"
	default:
		return "gte5000ms"
	}
}

func enumName(value fmt.Stringer, prefix string) string {
	name := value.String()
	if !strings.HasPrefix(name, prefix) {
		return "unknown"
	}
	name = strings.ToLower(strings.TrimPrefix(name, prefix))
	if name == "unspecified" {
		return "none"
	}
	return name
}

func BuildPlan(in PlanningInput, now time.Time) Plan {
	result := Plan{
		Summary: Summary{Schema: SummarySchema, Intent: "inspect_device_status", Platform: "unknown", Arch: "unknown",
			Profile: "macos_demo", Revision: 1, Action: Inspect, Reason: "no_evidence", Evidence: []Evidence{}},
		Origins: map[string]Origin{},
	}
	summary := &result.Summary
	if in.Denied {
		summary.Reason = "permission_denied"
		return result
	}
	switch in.Platform {
	case d.Platform_PLATFORM_MACOS:
		summary.Platform = "macos"
	case d.Platform_PLATFORM_WINDOWS:
		summary.Platform = "windows"
	case d.Platform_PLATFORM_ANDROID:
		summary.Platform = "android"
	}
	if in.Arch == "arm64" || in.Arch == "amd64" {
		summary.Arch = in.Arch
	}
	var missing, stale, witness, targetFailure, contradictory bool
	var networkReason, peripheralReason string
	add := func(row Evidence, origin Origin) {
		row.Freshness = coarseAge(origin, now.UnixMilli())
		switch row.Freshness {
		case "unknown":
			missing = true
		case "stale":
			stale = true
		default:
			until := time.UnixMilli(min(*origin.Stamp.Sampled, origin.Stamp.Received) + TTLMillis)
			if result.ValidUntil.IsZero() || until.Before(result.ValidUntil) {
				result.ValidUntil = until
			}
		}
		if len(summary.Evidence) == MaxPlanEvidence {
			summary.Truncated++
			return
		}
		row.Ref = fmt.Sprintf("E%02d", len(summary.Evidence)+1)
		summary.Evidence = append(summary.Evidence, row)
		if origin.Seq > 0 {
			result.Origins[row.Ref] = origin
		}
	}
	for _, o := range in.Network.GetObservations() {
		reason := enumName(o.Reason, "REASON_")
		add(Evidence{Kind: "network", Layer: enumName(o.Layer, "LAYER_"), Outcome: enumName(o.Outcome, "OUTCOME_"),
			Reason: reason, Source: enumName(o.Source, "SOURCE_"), Latency: coarseDuration(o.ElapsedMs)}, in.NetworkOrigin)
		if o.Outcome != d.Outcome_OUTCOME_OK && !(o.Layer == d.Layer_LAYER_TARGET_APPLICATION && o.Outcome == d.Outcome_OUTCOME_FAILED && o.Reason == d.Reason_REASON_CONNECTION_REFUSED) {
			contradictory = true
		}
		if networkReason == "" && o.Outcome != d.Outcome_OUTCOME_OK && o.Outcome != d.Outcome_OUTCOME_NOT_RUN {
			networkReason = reason
		}
		if o.Source != d.Source_SOURCE_SYNTHETIC {
			continue
		}
		if o.Layer == d.Layer_LAYER_CONTROL && o.Outcome == d.Outcome_OUTCOME_OK && o.EvidenceRef == FixtureWitness {
			witness = true
		}
		if o.Layer == d.Layer_LAYER_TARGET_APPLICATION && o.Outcome == d.Outcome_OUTCOME_FAILED && o.Reason == d.Reason_REASON_CONNECTION_REFUSED {
			targetFailure = true
		}
	}
	if snapshot := in.PeripheralSnapshot; snapshot != nil {
		if snapshot.Outcome != d.Outcome_OUTCOME_OK {
			peripheralReason = enumName(snapshot.Outcome, "OUTCOME_")
			add(Evidence{Kind: "peripheral_snapshot", Outcome: peripheralReason, Reason: enumName(snapshot.Reason, "REASON_")}, in.SnapshotOrigin)
		} else if len(in.Peripherals) == 0 {
			peripheralReason = "peripheral_empty"
			add(Evidence{Kind: "peripheral_snapshot", Outcome: "ok"}, in.SnapshotOrigin)
		}
	}
	for _, fact := range in.Peripherals {
		if fact.Item == nil {
			missing = true
			continue
		}
		class := "unknown"
		if fact.Item.DeviceClassId == "software-pnp" {
			class = "software_pnp"
		}
		state := enumName(fact.Item.State, "PERIPHERAL_STATE_")
		add(Evidence{Kind: "peripheral", Class: class, State: state}, fact.Origin)
		if peripheralReason == "" || peripheralReason == "peripheral_detached" {
			peripheralReason = "peripheral_" + state
		}
	}
	switch {
	case in.Stopped:
		summary.Reason = "hold"
	case in.Conflict:
		summary.Reason = "conflicting_evidence"
	case in.Gap:
		summary.Reason = "sequence_gap"
	case in.Incomparable || (targetFailure && (!witness || contradictory)):
		summary.Reason = "incomparable_evidence"
	case stale:
		summary.Reason = "stale_evidence"
	case missing:
		summary.Reason = "no_evidence"
	case summary.Truncated > 0:
		summary.Reason = "budget_exhausted"
	case witness && targetFailure && in.CapabilityOrigin.Binding != "" && in.CapabilityOrigin.Binding == in.NetworkOrigin.Binding && in.CapabilityOrigin.Stamp.Fresh(now.UnixMilli()) && networkReason == "connection_refused" && summary.Platform == "macos" && summary.Arch == "arm64" &&
		in.Network.GetTargetId() == FixtureTarget && in.NetworkOrigin.Profile == FixtureProfile && in.NetworkOrigin.Revision == 1:
		summary.Action, summary.Reason = RestartDemo, "demo_stopped"
		capability := in.CapabilityOrigin.Stamp
		if until := time.UnixMilli(min(*capability.Sampled, capability.Received) + TTLMillis); until.Before(result.ValidUntil) {
			result.ValidUntil = until
		}
		result.Origins["capability"] = in.CapabilityOrigin
	case networkReason != "":
		summary.Reason = networkReason
	case peripheralReason != "":
		summary.Reason = peripheralReason
	}
	return result
}

// The offline fixture's tokenizer uses one token per UTF-8 byte. This strict
// budget also covers the fixed prompt. No external tokenizer/provider is used.
func EncodeSummary(s Summary) ([]byte, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxSummaryBytes || len(raw)+len(PlannerPrompt) > MaxPlanInputTokens || len(s.Evidence) > MaxPlanEvidence {
		return nil, ErrPlanBudget
	}
	return raw, nil
}

type Decision struct {
	Action string   `json:"action"`
	Reason string   `json:"reason"`
	Refs   []string `json:"refs"`
}

// ValidateDecision permits a model to repeat the Go decision or downgrade it
// to inspect. Only the exact evidence aliases supplied by Go are meaningful.
func ValidateDecision(raw []byte, s Summary) (Decision, error) {
	var decision Decision
	err := errors.New("diagnostic planner output rejected")
	if len(raw) == 0 || len(raw) > MaxPlanOutputTokens {
		return decision, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&decision) != nil || !json.Valid(raw) {
		return decision, err
	}
	// The TS fixture and Go handoff use the same small canonical shape.
	encoded, e := json.Marshal(decision)
	if e != nil || !bytes.Equal(encoded, raw) || decision.Reason != s.Reason ||
		(decision.Action != Inspect && decision.Action != s.Action) {
		return Decision{}, err
	}
	if decision.Refs == nil || len(decision.Refs) != len(s.Evidence) {
		return Decision{}, err
	}
	for i, ref := range decision.Refs {
		if ref != s.Evidence[i].Ref {
			return Decision{}, err
		}
	}
	return decision, nil
}
