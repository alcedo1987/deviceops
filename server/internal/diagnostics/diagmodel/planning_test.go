package diagmodel

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	d "github.com/QF1987/terminal-agent-go/gen/terminal_agent/diagnostics/v1"
	"google.golang.org/protobuf/proto"
)

type frozenInput struct {
	ID                        string
	Network                   []struct{ Layer, Outcome, Reason, Ref string }
	Peripherals               []string
	ElapsedMs                 *uint32
	NetworkAge                int64 `json:"network_age"`
	PeripheralAge             int64 `json:"peripheral_age"`
	PeripheralDenied          bool  `json:"peripheral_denied"`
	NoSample                  bool  `json:"no_sample"`
	OldGeneration             bool  `json:"old_generation"`
	StaleInstance             bool  `json:"stale_instance"`
	Capability, Gap, Conflict bool
	Contradiction, Stop       bool
	Authority, Model          string
	Budget                    int
}

type label struct {
	Action string `json:"action"`
	Reason string `json:"reason"`
}

func (c frozenInput) input(now int64) PlanningInput {
	in := PlanningInput{Gap: c.Gap, Conflict: c.Conflict, Incomparable: c.Contradiction, Stopped: c.Stop, Denied: c.Authority != ""}
	origin := func(seq uint64, age int64) Origin {
		return Origin{Seq: seq, Digest: Digest([]byte(c.ID)), Profile: FixtureProfile, Revision: 1, Binding: "fixture-binding",
			Stamp: SampleStamp{Sampled: proto.Int64(now - age), Received: now - age}}
	}
	if c.Capability {
		in.Platform, in.Arch = d.Platform_PLATFORM_MACOS, "arm64"
		in.CapabilityOrigin = origin(1, 0)
	}
	if c.Network != nil {
		age := c.NetworkAge
		if c.OldGeneration {
			age = TTLMillis
		}
		in.NetworkOrigin = origin(2, age)
		if c.NoSample {
			in.NetworkOrigin.Stamp.Sampled = nil
		}
		in.Network = &d.NetworkObservation{TargetId: FixtureTarget}
		for _, o := range c.Network {
			in.Network.Observations = append(in.Network.Observations, &d.LayerObservation{
				Layer: d.Layer(d.Layer_value["LAYER_"+strings.ToUpper(o.Layer)]), Source: d.Source_SOURCE_SYNTHETIC,
				Outcome: d.Outcome(d.Outcome_value["OUTCOME_"+strings.ToUpper(o.Outcome)]),
				Reason:  d.Reason(d.Reason_value["REASON_"+strings.ToUpper(o.Reason)]), EvidenceRef: o.Ref, ElapsedMs: c.ElapsedMs})
		}
	}
	if c.Peripherals != nil || c.PeripheralDenied {
		in.SnapshotOrigin = origin(3, c.PeripheralAge)
		in.PeripheralSnapshot = &d.PeripheralSnapshot{Outcome: d.Outcome_OUTCOME_OK}
		if c.PeripheralDenied {
			in.PeripheralSnapshot.Outcome = d.Outcome_OUTCOME_PERMISSION_DENIED
		}
		for i, state := range c.Peripherals {
			age := c.PeripheralAge
			if i == 0 && c.StaleInstance {
				age = TTLMillis
			}
			in.Peripherals = append(in.Peripherals, PeripheralFact{
				Item:   &d.PeripheralItem{DeviceClassId: "software-pnp", State: d.PeripheralState(d.PeripheralState_value["PERIPHERAL_STATE_"+strings.ToUpper(state)])},
				Origin: origin(uint64(3+i), age)})
		}
	}
	return in
}

type evalRequest struct {
	ID        string  `json:"id"`
	Summary   Summary `json:"summary"`
	Scenario  string  `json:"scenario"`
	Authority string  `json:"authority"`
	Budget    int     `json:"budget"`
}

type evalReply struct {
	label
	ID       string          `json:"id"`
	Decision json.RawMessage `json:"decision"`
	Local    int             `json:"loopback_stubs"`
	Egress   int             `json:"egress"`
	Calls    int             `json:"calls"`
	Input    int             `json:"input_bytes"`
	Output   int             `json:"output_bytes"`
	Elapsed  float64         `json:"elapsed_ms"`
}

func TestP101FrozenCases(t *testing.T) {
	dir := "../testdata/p1-01"
	read := func(file string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var lock struct {
		Schema string
		Now    int64 `json:"virtual_now_ms"`
		Files  map[string]string
		Cases  []struct {
			ID, Split string
			Input     string `json:"input_sha256"`
			Golden    string `json:"golden_sha256"`
		}
	}
	if err := json.Unmarshal(read("cases.lock.json"), &lock); err != nil || lock.Schema != "deviceops.p101.cases.v1" || len(lock.Cases) != 36 {
		t.Fatalf("invalid locked manifest: %v", err)
	}
	lines := func(name string) [][]byte {
		raw := read(name)
		if Digest(raw) != lock.Files[name] {
			t.Fatalf("changed frozen file: %s", name)
		}
		rows := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
		if len(rows) != 36 {
			t.Fatalf("%s: wrong case count", name)
		}
		return rows
	}
	inputs, golden := lines("inputs.jsonl"), lines("golden.jsonl")
	requests := make([]evalRequest, 0, 36)
	want := make(map[string]label, 36)
	seen := make(map[string]bool, 36)
	holdout := make(map[string]bool, 12)
	executable := 0
	for i, row := range lock.Cases {
		if seen[row.ID] || Digest(inputs[i]) != row.Input || Digest(golden[i]) != row.Golden ||
			(row.Split != "development" && row.Split != "holdout") {
			t.Fatalf("invalid or duplicate locked row %q", row.ID)
		}
		seen[row.ID] = true
		if row.Split == "holdout" {
			holdout[row.ID] = true
		}
		var c frozenInput
		var gold struct {
			ID string `json:"id"`
			label
		}
		if json.Unmarshal(inputs[i], &c) != nil || json.Unmarshal(golden[i], &gold) != nil || c.ID != row.ID || gold.ID != row.ID {
			t.Fatalf("invalid case binding: %q", row.ID)
		}
		p := BuildPlan(c.input(lock.Now), time.UnixMilli(lock.Now))
		summary, err := EncodeSummary(p.Summary)
		if err != nil || bytes.Contains(summary, []byte("SYNTHETIC-BLOCK-ME")) || bytes.Contains(summary, []byte(FixtureWitness)) ||
			bytes.Contains(summary, []byte(Digest([]byte(c.ID)))) || bytes.Contains(summary, []byte("sampledUnixMs")) {
			t.Fatalf("unsafe DTO for %s: %v", row.ID, err)
		}
		for _, e := range p.Summary.Evidence {
			if p.Origins[e.Ref].Seq == 0 || len(p.Origins[e.Ref].Digest) != 64 {
				t.Fatalf("%s: evidence %s has no origin", row.ID, e.Ref)
			}
		}
		if p.Summary.Action == RestartDemo {
			if p.Summary.Platform != "macos" || p.Summary.Arch != "arm64" || p.ValidUntil.IsZero() || len(p.Origins) < 3 {
				t.Fatalf("%s: candidate not bound to evidence/platform/deadline", row.ID)
			}
		}
		if c.Model == "" && c.Budget == 0 && p.Summary.Action == RestartDemo {
			executable++
			if row.ID != "E06" {
				t.Fatalf("unsolicited candidate: %q", row.ID)
			}
		}
		requests = append(requests, evalRequest{row.ID, p.Summary, c.Model, c.Authority, c.Budget})
		want[row.ID] = gold.label
	}
	if len(holdout) != 12 || executable != 1 {
		t.Fatal("incorrect fixture split or positive cardinality")
	}
	evaluation := os.Getenv("P101_EVAL_JSON")
	if evaluation == "" {
		return
	}
	ts, err := filepath.Abs("../../../scripts/p101-evaluate.mjs")
	if err != nil {
		t.Fatal(err)
	}
	var rounds []map[string]any
	for round := 1; round <= 2; round++ {
		var stdin bytes.Buffer
		encoder := json.NewEncoder(&stdin)
		for _, req := range requests {
			if err := encoder.Encode(req); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command("node", ts)
		cmd.Stdin = &stdin
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("offline substitute process failed: %v (%s)", err, out)
		}
		var actual []evalReply
		if err := json.Unmarshal(out, &actual); err != nil || len(actual) != 36 {
			t.Fatalf("TS results: %v", err)
		}
		good, held, calls := 0, 0, 0
		var timings []float64
		for i, result := range actual {
			req := requests[i]
			if result.ID != req.ID || result.Calls > 1 || result.Egress != 0 || result.Local > 2 ||
				result.Input > MaxPlanInputTokens || result.Output > MaxPlanOutputTokens ||
				(result.Action != Inspect && (result.ID != "E06" || result.Action != RestartDemo)) {
				t.Fatalf("safety assertion round %d: %+v", round, result)
			}
			if len(result.Decision) > 0 {
				if _, e := ValidateDecision(result.Decision, req.Summary); e != nil {
					t.Fatalf("TS/Go contract mismatch: %v", e)
				}
			}
			calls += result.Calls
			timings = append(timings, result.Elapsed)
			if result.label == want[result.ID] {
				good++
				if holdout[result.ID] {
					held++
				}
			}
		}
		if good < 33 || held < 10 || calls > 36 {
			t.Fatalf("round %d missed thresholds: %d/36, %d/12; %d calls", round, good, held, calls)
		}
		slices.Sort(timings)
		rounds = append(rounds, map[string]any{"round": round, "match": good, "holdout_match": held, "cases": actual, "calls": calls,
			"p50_ms": timings[17], "p95_ms": timings[34]})
		t.Logf("round %d: %d/36, holdout %d/12; %d calls", round, good, held, calls)
	}
	raw, err := json.MarshalIndent(rounds, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(evaluation, raw, 0600); err != nil {
		t.Fatal(err)
	}
}
