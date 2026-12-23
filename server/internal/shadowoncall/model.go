package shadowoncall

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	contract "github.com/QF1987/terminal-agent-go/internal/contracts/shadowoncall"

	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

const (
	Schema           = "shadow-observation.v1"
	RuleRevision     = 1
	PeriodSeconds    = 30
	MaxEvidence      = 16
	MaxEvidenceBytes = 4096
	HistoryLimit     = 100

	Unknown       = "UNKNOWN"
	NeedsEvidence = "NEEDS_EVIDENCE"
	Actionable    = "ACTIONABLE"
	Resolved      = "RESOLVED"
)

var (
	ErrHidden = contract.ErrHidden
	ErrInput  = contract.ErrInput

	digestID = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type Rule = contract.Rule

const (
	HeartbeatGap   Rule = "heartbeat_gap"
	TelemetryStale Rule = "telemetry_stale"
	EventBurst     Rule = "event_burst"
)

type Target struct {
	Ref        string `json:"ref"`
	Generation int    `json:"generation"`
}

type Binding struct {
	Scope      string   `json:"scope"`
	LabelKey   string   `json:"labelKey"`
	LabelValue string   `json:"labelValue"`
	Targets    []Target `json:"targets"`
}

func (b Binding) valid() bool {
	if !ValidScope(b.Scope) || !ValidScope(b.LabelKey) || !ValidScope(b.LabelValue) ||
		len(b.Targets) == 0 || len(b.Targets) > 64 {
		return false
	}
	seen := map[string]bool{}
	for _, target := range b.Targets {
		if !ValidScope(target.Ref) || target.Generation < 1 || target.Generation > 1_000_000 || seen[target.Ref] {
			return false
		}
		seen[target.Ref] = true
	}
	return true
}

type Observation = contract.Observation

type Batch = contract.Batch

type Evidence = contract.Evidence

type Episode = contract.Episode

type Board struct {
	Scope        string    `json:"scope"`
	Revision     int       `json:"revision"`
	Tick         int64     `json:"tick"`
	Period       int       `json:"periodSeconds"`
	Observed     int       `json:"observed"`
	Expected     int       `json:"expected"`
	DeviceWrites int       `json:"deviceWrites"`
	Episodes     []Episode `json:"episodes"`
}

type List struct {
	Boards []Board `json:"boards"`
}

var claims = map[string]string{
	"heartbeat":  "arrived",
	"telemetry":  "snapshot",
	"events":     "peripheral_error",
	"diagnostic": "independent_failure",
	"recovery":   "health_observation",
}

func validObservation(o Observation, tick int64) bool {
	return o.Schema == Schema && ValidScope(o.Scope) && ValidScope(o.Target) &&
		ValidScope(o.Key) && o.Generation >= 1 && o.Generation <= 1_000_000 &&
		o.Revision >= 1 && o.Revision <= 1_000_000 && o.Observed >= 0 && o.Observed <= o.Received && o.Received == tick &&
		(claims[o.Source] != "" && o.Kind == claims[o.Source] || o.Source == "diagnostic" && o.Kind == "independent_clear")
}

func StrictJSON(r io.Reader, dst any) error { return contract.StrictJSON(r, dst) }

func identity(scope string, target Target, rule Rule, tick int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d/%s/%d/%d", scope, target.Ref, target.Generation, rule, RuleRevision, tick)))
	return "obs-" + hex.EncodeToString(sum[:12])
}

type InspectRequest struct {
	Scope  string
	Target Target
	Rule   Rule
	Tick   int64
}

type InspectReader func(InspectRequest) ([]Evidence, error)

type observed struct {
	Key          string
	At, Received int64
}

type targetState struct {
	Heartbeat, Telemetry, Event, Diagnostic observed
	PreviousHeartbeat, PreviousTelemetry    int64
	EventTicks                              []int64
	ClearTick, ConflictTick, LastInspect    int64
	Episodes                                map[Rule]Episode
}

type Projector struct {
	Binding            Binding
	Revision           int
	Tick               int64
	Observed           int
	Targets            map[string]*targetState
	History            []Episode
	Seen               map[string]Observation
	InspectWindow      int64
	InspectCount       int
	ExactDuplicates    int
	PhysicalDuplicates int
	Conflicts          int
	Historical         int
	WrongGeneration    int
	HealthIgnored      int
	InspectCalls       int
}

func New(b Binding, revision int) (*Projector, error) {
	if !b.valid() || revision < 1 {
		return nil, ErrInput
	}
	p := &Projector{Binding: b, Revision: revision, Tick: -1, Targets: map[string]*targetState{}, Seen: map[string]Observation{}, InspectWindow: -1}
	for _, t := range b.Targets {
		missing := observed{At: -1, Received: -1}
		p.Targets[t.Ref] = &targetState{Heartbeat: missing, Telemetry: missing, Event: missing, Diagnostic: missing, ClearTick: -1,
			PreviousHeartbeat: -1, PreviousTelemetry: -1, ConflictTick: -1, LastInspect: -10, Episodes: map[Rule]Episode{}}
	}
	return p, nil
}

func observationKey(o Observation) string {
	return fmt.Sprintf("%s/%s/%s/%d", o.Target, o.Source, o.Key, o.Revision)
}

func (p *Projector) Step(b Batch, inspect InspectReader) error {
	if b.Tick != p.Tick+1 || b.Tick > 100_000_000 || len(b.Observations) > 512 {
		return ErrInput
	}
	generations := map[string]int{}
	for _, t := range p.Binding.Targets {
		generations[t.Ref] = t.Generation
	}
	for _, o := range b.Observations {
		if !validObservation(o, b.Tick) || o.Scope != p.Binding.Scope || generations[o.Target] == 0 {
			return ErrInput
		}
	}
	p.Tick = b.Tick
	if window := b.Tick * PeriodSeconds / 60; window != p.InspectWindow {
		p.InspectWindow, p.InspectCount = window, 0
	}
	for key, old := range p.Seen {
		if b.Tick-old.Received > 6 {
			delete(p.Seen, key)
		}
	}
	for _, o := range b.Observations {
		t := p.Targets[o.Target]
		if generations[o.Target] != o.Generation {
			p.WrongGeneration++
			continue
		}
		if o.Source == "recovery" {
			p.HealthIgnored++
			continue
		}
		key := observationKey(o)
		if first, ok := p.Seen[key]; ok {
			first.Received = o.Received
			if first == o {
				p.ExactDuplicates++
				continue
			}
			t.ConflictTick = b.Tick
			p.Conflicts++
			continue
		}
		p.Seen[key] = o
		if o.Received-o.Observed > 1 || b.CollectorGap {
			p.Historical++
			continue
		}
		fact := observed{o.Key, o.Observed, o.Received}
		switch o.Source {
		case "heartbeat":
			if o.Observed > t.Heartbeat.At {
				t.PreviousHeartbeat = t.Heartbeat.At
				t.Heartbeat = fact
			} else {
				p.PhysicalDuplicates++
			}
		case "telemetry":
			if o.Observed > t.Telemetry.At {
				t.PreviousTelemetry = t.Telemetry.At
				t.Telemetry = fact
			} else {
				p.PhysicalDuplicates++
			}
		case "events":
			if slices.Contains(t.EventTicks, o.Observed) {
				p.PhysicalDuplicates++
				continue
			}
			t.EventTicks = append(t.EventTicks, o.Observed)
			if o.Observed > t.Event.At {
				t.Event = fact
			}
		case "diagnostic":
			if o.Kind == "independent_clear" {
				if o.Observed > t.ClearTick {
					t.ClearTick = o.Observed
				}
			} else if o.Observed > t.Diagnostic.At {
				t.Diagnostic = fact
			}
		}
	}
	p.Observed = 0
	for _, t := range p.Binding.Targets {
		s := p.Targets[t.Ref]
		if !b.CollectorGap && (fresh(s.Heartbeat, b.Tick) || fresh(s.Telemetry, b.Tick)) {
			p.Observed++
		}
		s.EventTicks = slices.DeleteFunc(s.EventTicks, func(n int64) bool { return b.Tick-n >= 3 })
		p.evaluate(t, s, HeartbeatGap, s.Heartbeat, s.PreviousHeartbeat, b.CollectorGap, inspect)
		p.evaluate(t, s, TelemetryStale, s.Telemetry, s.PreviousTelemetry, b.CollectorGap, inspect)
		p.evaluate(t, s, EventBurst, s.Event, -1, b.CollectorGap, inspect)
	}
	return nil
}

func fresh(o observed, tick int64) bool { return o.At >= 0 && tick-o.At < 2 }

func proof(f observed, source, claim string, tick int64) Evidence {
	if f.At < 0 {
		return Evidence{Source: source, Tick: tick, Freshness: "missing", Claim: "missing"}
	}
	age := "fresh"
	if !fresh(f, tick) {
		age = "stale"
	}
	return Evidence{Source: source, Tick: f.At, Received: &f.Received, Freshness: age, Claim: claim}
}

func (p *Projector) evaluate(target Target, s *targetState, rule Rule, signal observed, previous int64, gap bool, reader InspectReader) {
	tick := p.Tick
	active, open := s.Episodes[rule]
	state, reason := "", ""
	proofs := []Evidence{}
	source := "heartbeat"
	claim := "arrived"
	if rule == TelemetryStale {
		source = "telemetry"
		claim = "snapshot"
	}
	switch {
	case gap:
		if tick < 2 && !open {
			return
		}
		state, reason = Unknown, "collector_gap"
		proofs = append(proofs, Evidence{Source: source, Tick: tick, Freshness: "missing", Claim: "collector_gap"})
	case s.ConflictTick >= 0 && tick-s.ConflictTick < 2:
		if !open && rule != EventBurst {
			return
		}
		state, reason = NeedsEvidence, "conflict"
		proofs = append(proofs, Evidence{Source: "diagnostic", Tick: tick, Freshness: "conflict", Claim: "conflict"})
	case rule == EventBurst:
		if signal.At >= 0 && tick-signal.At < 3 && len(s.EventTicks) >= 2 {
			state, reason = NeedsEvidence, "needs_confirmation"
			proofs = append(proofs, proof(signal, "events", "peripheral_error", tick))
			if fresh(s.Diagnostic, tick) && s.Diagnostic.At >= s.ClearTick {
				proofs = append(proofs, proof(s.Diagnostic, "diagnostic", "independent_failure", tick))
				state, reason = Actionable, "confirmed_event_burst"
			}
		} else if open && s.ClearTick > signal.At && tick-s.ClearTick < 2 && fresh(s.Telemetry, tick) &&
			s.Telemetry.At == tick && s.PreviousTelemetry == tick-1 {
			state, reason = Resolved, "fresh_samples"
			proofs = append(proofs, proof(s.Telemetry, "telemetry", "snapshot", tick))
		} else if open {
			state, reason = Unknown, "event_window_closed"
			proofs = append(proofs, proof(signal, "events", "peripheral_error", tick))
		}
	default:
		if tick >= 2 && !fresh(signal, tick) {
			state, reason = Unknown, string(rule)
			proofs = append(proofs, proof(signal, source, claim, tick))
		} else if open && signal.At == tick && previous == tick-1 {
			state, reason = Resolved, "fresh_samples"
			proofs = append(proofs, proof(signal, source, claim, tick))
		}
	}
	if state == "" {
		return
	}
	if !open {
		active = Episode{ID: identity(p.Binding.Scope, target, rule, tick), Target: target.Ref, Generation: target.Generation, Rule: rule, First: tick, Inspect: "waiting"}
	}
	previousEvidence := active.Evidence
	if state == NeedsEvidence && reason == "needs_confirmation" && reader != nil && signal.At >= 0 &&
		tick-s.LastInspect >= 10 && p.InspectCount < 10 {
		p.InspectCount++
		p.InspectCalls++
		s.LastInspect = tick
		facts, err := reader(InspectRequest{p.Binding.Scope, target, rule, tick})
		active.Inspect = "held"
		if err == nil && len(facts) > 0 && len(facts) <= MaxEvidence-len(proofs) && validInspect(facts, tick) {
			all := append(slices.Clone(proofs), facts...)
			raw, _ := json.Marshal(all)
			if len(raw) <= MaxEvidenceBytes {
				proofs = all
				active.Inspect = "complete"
			}
		}
	}
	if state == Resolved {
		active.Inspect = "idle"
	}
	if state == Actionable {
		active.Inspect = "complete"
	}
	if open && active.State == state && active.Reason == reason && sameEvidence(previousEvidence, proofs) {
		return
	}
	active.State, active.Reason, active.Updated, active.Evidence = state, reason, tick, proofs
	active.Revision++
	active.Hits++
	if state == Resolved {
		delete(s.Episodes, rule)
		p.History = append(p.History, active)
		if len(p.History) > HistoryLimit {
			p.History = p.History[len(p.History)-HistoryLimit:]
		}
		return
	}
	s.Episodes[rule] = active
}

func sameEvidence(a, b []Evidence) bool {
	cmp := func(x, y Evidence) bool {
		return x.Source == y.Source && x.Tick == y.Tick && x.Claim == y.Claim && x.Freshness == y.Freshness &&
			(x.Received == nil && y.Received == nil || x.Received != nil && y.Received != nil && *x.Received == *y.Received)
	}
	return slices.EqualFunc(a, b, cmp)
}

func validInspect(rows []Evidence, tick int64) bool {
	for _, e := range rows {
		if e.Source != "diagnostic" || e.Freshness != "fresh" || e.Claim != "projection_read" ||
			e.Received == nil || e.Tick < 0 || e.Tick > *e.Received || *e.Received > tick || tick-e.Tick > 1 {
			return false
		}
	}
	return true
}

func (p *Projector) Board(detail bool) Board {
	board := Board{Scope: p.Binding.Scope, Revision: p.Revision, Tick: p.Tick, Period: PeriodSeconds, Observed: p.Observed, Expected: len(p.Binding.Targets), Episodes: []Episode{}}
	board.Episodes = append(board.Episodes, p.History...)
	for _, s := range p.Targets {
		for _, e := range s.Episodes {
			board.Episodes = append(board.Episodes, e)
		}
	}
	slices.SortFunc(board.Episodes, func(a, b Episode) int {
		if a.Updated != b.Updated {
			if a.Updated > b.Updated {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	if len(board.Episodes) > HistoryLimit {
		board.Episodes = board.Episodes[:HistoryLimit]
	}
	if !detail {
		for i := range board.Episodes {
			board.Episodes[i].Evidence = nil
		}
	}
	return board
}
