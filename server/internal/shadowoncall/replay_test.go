package shadowoncall

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type replaySite struct {
	Scope  string
	Split  string
	Offset int64
}
type replayPattern struct {
	Target string
	Kind   string
	Starts []int64
}
type replayWorkload struct {
	Schema          string
	Provenance      string
	TimestepSeconds int
	TicksPerSite    int64
	RuleRevision    int
	Sites           []replaySite
	Patterns        []replayPattern
}
type replayOracle struct {
	Schema               string
	MatchingWindowCycles int64
	HighPriority         struct {
		Target                string
		Family                Rule
		Annotation            string
		TicksBeforeSiteOffset []int64
	}
	NonActionable []string
}
type finding struct {
	id, target string
	rule       Rule
	tick       int64
}

func loadReplay(t *testing.T) (replayWorkload, replayOracle) {
	t.Helper()
	dir := "testdata/p201"
	lock, err := os.ReadFile(filepath.Join(dir, "cases.lock.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	w, d := replayWorkload{}, replayOracle{}
	targets := map[string]any{"workload.json": &w, "gold.json": &d}
	for _, line := range strings.Split(strings.TrimSpace(string(lock)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || targets[fields[1]] == nil {
			t.Fatalf("invalid freeze: %s", line)
		}
		raw, err := os.ReadFile(filepath.Join(dir, fields[1]))
		if err != nil {
			t.Fatal(err)
		}
		if digest := sha256.Sum256(raw); hex.EncodeToString(digest[:]) != fields[0] {
			t.Fatalf("changed frozen input: %s", fields[1])
		}
		if err = StrictJSON(strings.NewReader(string(raw)), targets[fields[1]]); err != nil {
			t.Fatal(err)
		}
		delete(targets, fields[1])
	}
	if len(targets) != 0 || w.TimestepSeconds != PeriodSeconds || w.RuleRevision != RuleRevision || w.TicksPerSite < 7*86400/PeriodSeconds || len(w.Sites) != 4 || len(d.HighPriority.TicksBeforeSiteOffset) < 20 {
		t.Fatal("freeze incomplete")
	}
	return w, d
}

type stimulus struct {
	target, kind string
	elapsed      int64
	index        int
}

func replayTimeline(site replaySite, patterns []replayPattern) map[int64][]stimulus {
	result := map[int64][]stimulus{}
	for _, pattern := range patterns {
		for i, start := range pattern.Starts {
			for step := int64(0); step < 6; step++ {
				tick := start + site.Offset + step
				result[tick] = append(result[tick], stimulus{pattern.Target, pattern.Kind, step, i})
			}
		}
	}
	return result
}

func replayFrame(scope string, tick int64, stimuli []stimulus) Batch {
	b := Batch{Tick: tick, Observations: []Observation{}}
	makeObservation := func(target, source, key, claim string, seen int64, gen int) Observation {
		return Observation{Schema: Schema, Scope: scope, Target: target, Generation: gen, Source: source,
			Key: fmt.Sprintf("%s-%d", key, tick), Revision: 1, Observed: seen, Received: tick, Kind: claim}
	}
	for _, target := range []string{"fixture-a", "fixture-b"} {
		skipHeartbeat, skipTelemetry := false, false
		for _, s := range stimuli {
			if s.target != target {
				continue
			}
			event := func(at int64, gen int) {
				b.Observations = append(b.Observations, makeObservation(target, "events", "event", "peripheral_error", at, gen))
			}
			diagnostic := func(key, claim string) {
				b.Observations = append(b.Observations, makeObservation(target, "diagnostic", key, claim, tick, 1))
			}
			switch s.kind {
			case "confirmed":
				if s.elapsed <= 1 {
					event(tick, 1)
				}
				if s.elapsed == int64(1+s.index%2) {
					diagnostic("probe", "independent_failure")
				}
				if s.elapsed == 4 {
					diagnostic("clear", "independent_clear")
				}
			case "missing-heartbeat":
				skipHeartbeat = s.elapsed < 4
			case "stale-telemetry":
				skipTelemetry = s.elapsed < 4
			case "duplicates-only":
				if s.elapsed == 0 {
					event(tick, 1)
					b.Observations = append(b.Observations, b.Observations[len(b.Observations)-1])
					b.Observations = append(b.Observations, makeObservation(target, "events", "another-key", "peripheral_error", tick, 1))
				}
			case "recovery-only":
				if s.elapsed <= 1 {
					event(tick, 1)
					b.Observations = append(b.Observations, makeObservation(target, "recovery", "health", "health_observation", tick, 1))
				}
			case "old-telemetry":
				if s.elapsed < 4 {
					skipTelemetry = true
					b.Observations = append(b.Observations, makeObservation(target, "telemetry", "delayed", "snapshot", tick-3, 1))
				}
			case "conflict":
				if s.elapsed <= 1 {
					event(tick, 1)
				}
				if s.elapsed == 1 {
					diagnostic("collision", "independent_failure")
					diagnostic("collision", "independent_clear")
				}
			case "wrong-generation":
				if s.elapsed <= 1 {
					event(tick, 2)
				}
				if s.elapsed == 1 {
					diagnostic("probe", "independent_failure")
				}
			case "collector-gap":
				b.CollectorGap = s.elapsed < 2
			default:
				panic(s.kind)
			}
		}
		if !skipHeartbeat {
			b.Observations = append(b.Observations, makeObservation(target, "heartbeat", "hb", "arrived", tick, 1))
		}
		if !skipTelemetry {
			b.Observations = append(b.Observations, makeObservation(target, "telemetry", "tel", "snapshot", tick, 1))
		}
	}
	return b
}

func TestP201FrozenReplay(t *testing.T) {
	work, oracle := loadReplay(t)
	outPath := os.Getenv("P201_REPLAY_REPORT")
	results := []map[string]any{}
	for _, site := range work.Sites {
		p, err := New(Binding{site.Scope, "zone", site.Scope, []Target{{"fixture-a", 1}, {"fixture-b", 1}}}, 1)
		if err != nil {
			t.Fatal(err)
		}
		timeline := replayTimeline(site, work.Patterns)
		hash := sha256.New()
		encoder := json.NewEncoder(hash)
		var predictions []finding
		predicted := map[string]bool{}
		var frames, observations, unknown int
		for tick := int64(0); tick < work.TicksPerSite; tick++ {
			b := replayFrame(site.Scope, tick, timeline[tick])
			frames++
			observations += len(b.Observations)
			if err = encoder.Encode(b); err != nil {
				t.Fatal(err)
			}
			if err = p.Step(b, func(InspectRequest) ([]Evidence, error) { return nil, nil }); err != nil {
				t.Fatalf("tick %d: %v", tick, err)
			}
			for target, s := range p.Targets {
				for rule, ep := range s.Episodes {
					if ep.State == Unknown {
						unknown++
					}
					if ep.State == Actionable && !predicted[ep.ID] {
						predicted[ep.ID] = true
						predictions = append(predictions, finding{ep.ID, target, rule, tick})
					}
				}
			}
		}
		var latencies []int64
		matches := 0
		used := map[string]bool{}
		for _, stamp := range oracle.HighPriority.TicksBeforeSiteOffset {
			stamp += site.Offset
			for _, prediction := range predictions {
				delta := prediction.tick - stamp
				if prediction.target == oracle.HighPriority.Target && prediction.rule == oracle.HighPriority.Family &&
					delta >= 0 && delta <= oracle.MatchingWindowCycles && !used[prediction.id] {
					used[prediction.id] = true
					latencies = append(latencies, delta)
					matches++
					break
				}
			}
		}
		slices.Sort(latencies)
		if matches == 0 || len(predictions) == 0 {
			t.Fatal("metric denominator zero")
		}
		p95 := latencies[(95*len(latencies)+99)/100-1]
		expected := len(oracle.HighPriority.TicksBeforeSiteOffset)
		row := map[string]any{"scope": site.Scope, "split": site.Split, "days": float64(work.TicksPerSite*PeriodSeconds) / 86400,
			"frames": frames, "observations": observations, "stream_sha256": hex.EncodeToString(hash.Sum(nil)),
			"high_priority_gold": expected, "matched": matches, "actionable_predictions": len(predictions),
			"high_priority_recall": float64(matches) / float64(expected), "actionable_precision": float64(matches) / float64(len(predictions)),
			"p95_cycles": p95, "p95_seconds": p95 * PeriodSeconds, "unknown_episode_ticks": unknown,
			"exact_duplicates_suppressed": p.ExactDuplicates, "physical_duplicates_suppressed": p.PhysicalDuplicates,
			"historical_observations": p.Historical, "conflicts": p.Conflicts, "wrong_generation": p.WrongGeneration,
			"recovery_health_ignored": p.HealthIgnored, "inspect_reads": p.InspectCalls, "device_writes": p.Board(false).DeviceWrites,
			"unmatched_actionable": len(predictions) - matches}
		results = append(results, row)
		raw, _ := json.Marshal(row)
		t.Logf("P201_REPLAY %s", raw)
		if matches*100 < expected*90 || matches*100 < len(predictions)*80 || p95 > 2 || len(predictions) != matches ||
			p.ExactDuplicates == 0 || p.PhysicalDuplicates == 0 || p.Historical == 0 || p.Conflicts == 0 || p.WrongGeneration == 0 || p.HealthIgnored == 0 || unknown == 0 {
			t.Fatalf("replay thresholds or negative controls failed for %s", site.Scope)
		}
	}
	if outPath != "" {
		f, err := os.Create(outPath)
		if err != nil {
			t.Fatal(err)
		}
		w := bufio.NewWriter(f)
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		if err = e.Encode(results); err != nil {
			t.Fatal(err)
		}
		if err = w.Flush(); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestP201StrictDecoder(t *testing.T) {
	var b Batch
	for _, raw := range []string{`{"tick":0,"collectorGap":false,"observations":[],"token":"no"}`,
		`{"tick":0,"collectorGap":false,"observations":[{"rawLog":"no"}]}`, `{"tick":0} {}`,
		`{"tick":0,"tick":1,"collectorGap":false,"observations":[]}`, `{"tick":0,"observations":[]}`,
		`{"tick":null,"collectorGap":false,"observations":[]}`} {
		if err := StrictJSON(strings.NewReader(raw), &b); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
