package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type collectedJarvisTrace []TraceEvent

func (s *collectedJarvisTrace) TryRecord(event TraceEvent) { *s = append(*s, event) }

func TestJarvisConsoleObservationDoesNotLogPrivateData(t *testing.T) {
	const canary = "SLICEC_PRIVATE_OBSERVER_CANARY"
	var buffered bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buffered, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	var trace collectedJarvisTrace
	srv := &Server{jarvisTraceSink: &trace}
	observation := jarvisquery.ObservationV1{Version: 1, DecisionRoute: "model_b", DeliveryRoute: "safe_fallback", GuardCode: "entity_not_allowed"}.
		WithQuestion("为什么没有系统平台？ " + canary)
	turn := store.JarvisConsoleTurn{ID: canary, UserInput: canary, Observation: &observation}
	srv.recordJarvisTerminal(t.Context(), turn, jarvisquery.PlannerAudit{ModelName: canary})
	if len(trace) != 1 || trace[0].Guard != "entity_not_allowed" || !bytes.Contains(buffered.Bytes(), []byte("JARVIS_CONSOLE_OBSERVED")) {
		t.Fatal("valid terminal diagnostic failed to produce its protected projection")
	}
	rawTrace, err := json.Marshal(trace)
	if err != nil || bytes.Contains(rawTrace, []byte(canary)) || bytes.Contains(buffered.Bytes(), []byte(canary)) ||
		bytes.Contains(rawTrace, []byte("unclassified")) || bytes.Contains(buffered.Bytes(), []byte("phrase_key")) {
		t.Fatalf("private observer data escaped, err=%v", err)
	}
	bad := observation
	bad.GuardCode = canary
	turn.Observation = &bad
	srv.recordJarvisTerminal(t.Context(), turn, jarvisquery.PlannerAudit{})
	if len(trace) != 1 || bytes.Contains(buffered.Bytes(), []byte(canary)) {
		t.Fatal("invalid enum reached the trace or log")
	}
}

func TestJarvisTerminalPreviousCardContext(t *testing.T) {
	stamp := time.Unix(100, 0).UTC()
	const canary = "synthetic-private-canary-9153"
	card := store.JarvisConsoleTurn{
		Status: "completed", Kind: "query", Result: json.RawMessage(`{"source":"` + canary + `"}`), ObservedAt: &stamp,
	}
	for _, tc := range []struct {
		name, kind, status, action, want string
		masked, noResult                 bool
	}{
		{"summary", "query", "completed", jarvisquery.Aggregate, "summary", false, false},
		{"list", "query", "completed", jarvisquery.List, "list", false, false},
		{"lookup", "query", "completed", jarvisquery.Lookup, "none", false, false},
		{"masked", "query", "completed", jarvisquery.List, "none", true, false},
		{"pending", "query", "pending", jarvisquery.List, "none", false, false},
		{"picker", "remote_select", "completed", jarvisquery.List, "none", false, false},
		{"no card", "query", "completed", jarvisquery.List, "none", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prior := card
			prior.Kind, prior.Status, prior.Masked = tc.kind, tc.status, tc.masked
			prior.Query = &jarvisquery.Query{Action: tc.action}
			if tc.noResult {
				prior.Result = nil
			}
			observation := jarvisTerminalObservation(store.JarvisConsoleCompletion{
				Status: "failed", Kind: "query",
			}, "设备状态分布 "+canary, &prior)
			raw, err := json.Marshal(observation)
			if err != nil || !observation.Valid() || observation.PreviousCardContext != tc.want ||
				observation.PhraseKey != "status_distribution" || observation.PhraseVersion != 2 || bytes.Contains(raw, []byte(canary)) {
				t.Fatalf("unexpected private observation shape: %s", raw)
			}
		})
	}
	if got := jarvisPreviousCardContext(nil); got != "none" {
		t.Fatalf("no previous card: %s", got)
	}
}
