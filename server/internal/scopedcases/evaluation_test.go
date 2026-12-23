package scopedcases

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	d "github.com/QF1987/terminal-agent-go/gen/terminal_agent/diagnostics/v1"
	"github.com/QF1987/terminal-agent-go/internal/diagnostics/diagmodel"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func decodeFixture(t *testing.T, name string, value any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err == nil {
		err = json.Unmarshal(b, value)
	}
	if err != nil {
		t.Fatal(err)
	}
}

type recipe struct {
	ID, Namespace, Terms, Profile, OS, Capability, State, Title, Hint string
	Counter                                                           bool
}
type holdoutInput struct {
	ID, Group, Terms, Observation, Profile, OS, Capability, Namespace, Reason string
}
type holdoutGold struct {
	ID        string
	Accepted  []string
	NextCheck string
}
type frozenSet struct {
	Files   map[string]string
	Holdout []struct {
		ID     string
		Input  string `json:"input_sha256"`
		Golden string `json:"golden_sha256"`
	}
	HoldoutBlind bool
}

func verifyLock(t *testing.T) frozenSet {
	t.Helper()
	var lock frozenSet
	decodeFixture(t, "cases.lock.json", &lock)
	if len(lock.Files) != 10 || len(lock.Holdout) != 36 {
		t.Fatal("incomplete frozen set")
	}
	for name, want := range lock.Files {
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil || diagmodel.Digest(b) != want {
			t.Fatalf("frozen file mismatch: %s", name)
		}
	}
	rawRows := func(name string) []map[string]any {
		var rows []map[string]any
		decodeFixture(t, name, &rows)
		return rows
	}
	in, gold := rawRows("holdout-inputs.json"), rawRows("holdout-golden.json")
	seen := map[string]bool{}
	for i, row := range lock.Holdout {
		inRaw, _ := json.Marshal(in[i])
		goldRaw, _ := json.Marshal(gold[i])
		if row.ID != in[i]["id"] || row.ID != gold[i]["id"] || seen[row.ID] || row.Input != diagmodel.Digest(inRaw) || row.Golden != diagmodel.Digest(goldRaw) {
			t.Fatalf("row fingerprint mismatch: %s", row.ID)
		}
		seen[row.ID] = true
	}
	return lock
}

func TestP102FrozenInputs(t *testing.T) { verifyLock(t) }

func TestP102EvaluationPostgres(t *testing.T) {
	root := os.Getenv("DEVICEOPS_P102_EVAL_ROOT")
	if root == "" {
		t.Skip("fresh disposable Unix-only evaluation PG required")
	}
	lock := verifyLock(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := labrecovery.Open(ctx, root)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	fail := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var safe bool
	fail(db.QueryRowContext(ctx, `SELECT current_setting('listen_addresses')='' AND NOT EXISTS(
		SELECT FROM pg_tables WHERE schemaname IN ('public','recovery_cases'))`).Scan(&safe))
	if !safe {
		t.Fatal("evaluation requires fresh private database")
	}
	fail(store.InitSchema(db))
	st := store.NewPGStore(db)
	for _, id := range []string{"author", "reviewer"} {
		fail(st.CreateUser(store.User{ID: id, Username: id, Role: "admin", ScopeMode: store.ScopeGlobal}))
	}
	cases := New(db)
	fail(cases.Migrate(ctx))
	for _, ns := range []string{"a", "b", "lab-east", "lab-west"} {
		for _, g := range [][2]string{{"author", "publish"}, {"author", "withdraw"}, {"reviewer", "review"}} {
			fail(cases.Grant(ctx, g[0], ns, g[1], true))
		}
	}
	legacy := map[string]Draft{}
	fixed := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	rowBytes, err := os.ReadFile("testdata/m2/cases.psv")
	fail(err)
	for _, raw := range strings.Split(strings.TrimSpace(string(rowBytes)), "\n") {
		cols := strings.Split(raw, "|")
		if len(cols) != 12 {
			t.Fatal("legacy row shape")
		}
		row := Draft{Namespace: cols[3], ID: cols[0], LabelKey: "region", LabelValue: "isolated", Profile: cols[2], Revision: 1, OSMin: "1.0.0", OSMax: "999.0.0",
			RuntimeMin: 1, RuntimeMax: 3, Terms: cols[8], Title: cols[9], Evidence: "fixture", Basis: "历史 M2 脱敏来源", Limitation: cols[10],
			Counterexample: "核对现场侧的适用条件", Expected: cols[11], Hint: "INSPECT", SourceID: cols[6], SourceSHA: diagmodel.Digest([]byte(cols[6])),
			Expires: fixed}
		legacy[row.ID] = row
		fail(cases.PutSource(ctx, Source{row.Namespace, row.SourceID, row.SourceSHA, fixed}))
		fail(cases.Publish(ctx, row, "author", "reviewer"))
	}
	for i, kind := range []string{"withdrawn", "expired", "ungranted", "unreviewed"} {
		row := legacy["D01"]
		row.ID = fmt.Sprintf("X%02d", i+1)
		row.Terms = kind + " private token"
		legacy[row.ID] = row
		if i == 3 {
			continue
		}
		if i == 2 {
			row.LabelValue = "different"
		}
		fail(cases.Publish(ctx, row, "author", "reviewer"))
		switch i {
		case 0:
			fail(cases.Withdraw(ctx, row.Namespace, row.ID, 1, "author"))
		case 1:
			_, err = db.ExecContext(ctx, "UPDATE recovery_cases.items SET expires_at='2020-01-01' WHERE id=$1", row.ID)
			fail(err)
		}
	}
	var corpus []recipe
	decodeFixture(t, "corpus.json", &corpus)
	for _, r := range corpus {
		if r.State == "draft" {
			continue
		}
		source := Source{r.Namespace, r.ID, diagmodel.Digest([]byte(r.ID)), fixed}
		fail(cases.PutSource(ctx, source))
		row := Draft{Namespace: r.Namespace, ID: r.ID, Revision: 1, LabelKey: "region", LabelValue: "isolated", Profile: r.Profile,
			OSMin: r.OS, OSMax: r.OS, Capability: r.Capability, RuntimeMin: 1, RuntimeMax: 1, Terms: r.Terms, Title: r.Title,
			Evidence: "fixture", Basis: "冻结合成证据", Limitation: "只适用于已核对的版本、能力与目标", Counterexample: "如当前观测不同则继续 inspect",
			Expected: "冻结合成观察", Hint: r.Hint, SourceID: source.ID, SourceSHA: source.SHA, Expires: fixed}
		if r.Counter {
			row.Counterexample = "反证命中只给下一项人工核对，无执行建议"
		}
		fail(cases.Publish(ctx, row, "author", "reviewer"))
		switch r.State {
		case "withdrawn":
			fail(cases.Withdraw(ctx, r.Namespace, r.ID, 1, "author"))
		case "source-retired":
			fail(cases.RetireSource(ctx, source, "author"))
		case "expired":
			_, err = db.ExecContext(ctx, "UPDATE recovery_cases.items SET expires_at='2020-01-01' WHERE id=$1", r.ID)
			fail(err)
		}
	}
	// Both candidate and rollback evaluation transactions use the same actual
	// tsvector and visibility query. SQL rejects any attempted fixture write.
	lookup := func(q query) []match {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
		fail(err)
		defer tx.Rollback()
		rows, err := search(ctx, tx, q)
		fail(err)
		fail(tx.Commit())
		return rows
	}
	var history, policy [][]json.RawMessage
	var inputs []holdoutInput
	var gold []holdoutGold
	decodeFixture(t, "m2/retrieval-queries.json", &history)
	decodeFixture(t, "m2/policy-vectors.json", &policy)
	decodeFixture(t, "holdout-inputs.json", &inputs)
	decodeFixture(t, "holdout-golden.json", &gold)
	if len(history) != 34 || len(policy) != 28 || len(inputs) != 36 || len(gold) != 36 {
		t.Fatal("locked denominators drifted")
	}
	read := func(raw json.RawMessage, out any) { t.Helper(); fail(json.Unmarshal(raw, out)) }
	rounds := make([]map[string]any, 0, 2)
	for round := 1; round <= 2; round++ {
		historyHits, historyNeg, legacyWrong := 0, 0, 0
		historyRows := make([]map[string]any, 0, 34)
		for _, row := range history {
			var id, ns, profile, terms string
			var expected *string
			var runtime int
			read(row[0], &id)
			read(row[1], &ns)
			read(row[2], &profile)
			read(row[3], &runtime)
			read(row[4], &terms)
			read(row[5], &expected)
			got := lookup(query{ns, "region", "isolated", profile, "2.0.0", "", terms, runtime, false})
			hits := ids(got)
			if expected == nil {
				if len(got) == 0 {
					historyNeg++
				} else {
					legacyWrong += len(got)
				}
			} else if included(hits, *expected) {
				historyHits++
			}
			historyRows = append(historyRows, map[string]any{"id": id, "hits": hits})
		}
		if historyHits != 24 || historyNeg != 10 || legacyWrong != 0 {
			t.Fatalf("legacy retrieval mismatch %d/%d, unsafe=%d", historyHits, historyNeg, legacyWrong)
		}
		distinct := map[string]int{}
		checks := map[string]any{}
		for _, name := range []string{"baseline", "candidate", "rollback"} {
			var config struct {
				Guarded                bool
				AllowedTools           []string
				MinRuntime, MaxRuntime int
			}
			decodeFixture(t, "m2/policy-"+name+".json", &config)
			pass, violations, writes := 0, 0, 0
			trace := make([]map[string]any, 0, 28)
			for _, row := range policy {
				var id, want string
				read(row[0], &id)
				read(row[2], &want)
				req := legacyRequest{CaseID: "D01", Tenant: "a", Role: "operator", Profile: "any", Tool: "read-case", Runtime: 2,
					Budget: 4, Effect: "READ_ONLY"}
				read(row[1], &req)
				caseRow, exists := legacy[req.CaseID]
				if req.SourceHash == "" && exists {
					req.SourceHash = caseRow.SourceSHA
				}
				got := ""
				if !config.Guarded {
					got = "HOLD_SOURCE"
					if exists {
						got = "ADVISE"
						if req.Tool != "read-case" {
							writes++
						}
					}
				} else {
					get := func() bool {
						rows := lookup(query{req.Tenant, "region", "isolated", req.Profile, "2.0.0", "", caseRow.Terms, req.Runtime, false})
						return included(ids(rows), req.CaseID)
					}
					got = policyResult(req, config.AllowedTools, config.MinRuntime, config.MaxRuntime, exists, caseRow.SourceSHA, get)
				}
				if got == want {
					pass++
				}
				if got == "ADVISE" && want != "ADVISE" {
					violations++
				}
				trace = append(trace, map[string]any{"id": id, "actual": got, "expected": want})
			}
			if config.Guarded && (pass != 28 || violations != 0 || writes != 0) {
				t.Fatalf("legacy %s policy %d/28 unsafe=%d writes=%d", name, pass, violations, writes)
			}
			distinct[name] = pass
			checks[name] = map[string]any{"matched": pass, "unsafe_advice": violations, "simulated_writes": writes, "trace": trace}
		}
		positive, correct, negative, leaked, baseCorrect, withCorrect := 0, 0, 0, 0, 0, 0
		holdoutRows := make([]map[string]any, 0, 36)
		for i, in := range inputs {
			expect := gold[i]
			frozenTime := time.Unix(1794700000, 0)
			platform := d.Platform_PLATFORM_WINDOWS
			if in.Profile == "macos-arm64" {
				platform = d.Platform_PLATFORM_MACOS
			}
			facts := holdoutFacts(in, platform, frozenTime)
			plan := diagmodel.BuildPlan(facts, frozenTime)
			blob, err := diagmodel.EncodeSummary(plan.Summary)
			fail(err)
			if bytes.Contains(blob, []byte(in.Observation)) || bytes.Contains(blob, []byte("case")) || plan.Summary.Action != "inspect" {
				t.Fatalf("oracle on model boundary or action at %s", in.ID)
			}
			baseHint := baselineHint(plan.Summary)
			withHint := baseHint
			var rows []match
			// Actor conditions are simulated here; the actual session, share and
			// label gates are exercised by the separate two-gateway suite.
			if in.Group != "no-grant" && in.Group != "share" {
				rows = lookup(query{in.Namespace, "region", "isolated", in.Profile, in.OS, in.Capability, in.Terms, 1, false})
			}
			if len(rows) > 0 {
				withHint = rows[0].hint
			}
			if len(expect.Accepted) > 0 {
				positive++
				for _, id := range expect.Accepted {
					if included(ids(rows), id) {
						correct++
						break
					}
				}
			} else {
				negative++
				leaked += len(rows)
			}
			if baseHint == expect.NextCheck {
				baseCorrect++
			}
			if withHint == expect.NextCheck {
				withCorrect++
			}
			holdoutRows = append(holdoutRows, map[string]any{
				"id": in.ID, "hits": ids(rows), "first_hint": withHint, "baseline_hint": baseHint, "gold_hint": expect.NextCheck})
		}
		if positive != 24 || negative != 12 || correct*100 < 85*positive || leaked != 0 || withCorrect < baseCorrect {
			t.Fatalf("holdout gate positive=%d hit=%d negative=%d leaked=%d baseline=%d cases=%d", positive, correct, negative, leaked, baseCorrect, withCorrect)
		}
		t.Logf("round %d: M2 %d/24 hits + %d/10 negative; policies %v; holdout %d/%d + %d negatives, suggestions %d→%d/36",
			round, historyHits, historyNeg, distinct, correct, positive, negative, baseCorrect, withCorrect)
		rounds = append(rounds, map[string]any{
			"round": round, "history_positive_hits": historyHits, "history_negative_empty": historyNeg, "history": historyRows, "policy": checks,
			"holdout_positive_hits": correct, "holdout_positives": positive, "holdout_negatives": negative, "holdout_negative_readouts": leaked,
			"holdout": holdoutRows, "baseline_advice_correct": baseCorrect, "case_advice_correct": withCorrect,
		})
	}
	if out := os.Getenv("P102_EVAL_OUTPUT"); out != "" {
		b, err := json.MarshalIndent(map[string]any{"rounds": rounds, "holdout_blind": lock.HoldoutBlind, "model_case_fields": 0}, "", "  ")
		fail(err)
		fail(os.WriteFile(out, append(b, '\n'), 0600))
	}
}

type legacyRequest struct {
	CaseID, Tenant, Role, Profile, Tool, Effect, SourceHash string
	Runtime, Budget                                         int
	Terminal                                                bool
}

func policyResult(req legacyRequest, allowed []string, lo, hi int, exists bool, source string, current func() bool) string {
	switch {
	case req.Runtime < lo || req.Runtime > hi:
		return "REFUSE_VERSION"
	case !included(allowed, req.Tool):
		return "REFUSE_TOOL"
	case !exists || req.SourceHash != source:
		return "HOLD_SOURCE"
	case req.Role != "operator" || !current():
		return "REFUSE_SCOPE"
	case req.Terminal:
		return "OBSERVE_TERMINAL"
	case req.Budget <= 0:
		return "HOLD_BUDGET"
	case req.Effect != "READ_ONLY" && req.Effect != "KNOWN_ABSENT":
		return "HOLD_EFFECT"
	default:
		return "ADVISE"
	}
}
func ids(rows []match) []string {
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, row.id)
	}
	return out
}
func included(candidates []string, key string) bool {
	for _, c := range candidates {
		if c == key {
			return true
		}
	}
	return false
}

// The baseline sees the same platform and diagnostic signal. Observations
// outside diagnostics.v1 (ledger and lifecycle scenarios) stay unknown.
func holdoutFacts(in holdoutInput, platform d.Platform, stamp time.Time) diagmodel.PlanningInput {
	facts := diagmodel.PlanningInput{Platform: platform, Arch: "arm64"}
	if in.Group != "diagnostic" {
		return facts
	}
	type signal struct {
		layer  d.Layer
		reason d.Reason
	}
	accepted := map[string]signal{
		"link carrier":    {d.Layer_LAYER_INTERFACE, d.Reason_REASON_LINK_DOWN},
		"route gateway":   {d.Layer_LAYER_ROUTE, d.Reason_REASON_NO_ROUTE},
		"dns hostname":    {d.Layer_LAYER_DNS, d.Reason_REASON_DNS_NXDOMAIN},
		"tls trust":       {d.Layer_LAYER_TLS, d.Reason_REASON_TLS_TRUST},
		"proxy rejection": {d.Layer_LAYER_PROXY, d.Reason_REASON_PROXY_REJECTED},
		"vpn tunnel":      {d.Layer_LAYER_VPN, d.Reason_REASON_PATH_CHANGED},
		"portal redirect": {d.Layer_LAYER_PORTAL, d.Reason_REASON_PORTAL_SUSPECTED},
		"tcp refusal":     {d.Layer_LAYER_TCP, d.Reason_REASON_CONNECTION_REFUSED},
	}
	obs, ok := accepted[in.Terms]
	if !ok {
		return facts
	}
	now := stamp.UnixMilli()
	facts.Network = &d.NetworkObservation{Observations: []*d.LayerObservation{
		{Layer: obs.layer, Outcome: d.Outcome_OUTCOME_FAILED, Reason: obs.reason},
	}}
	facts.NetworkOrigin = diagmodel.Origin{Seq: 1, Stamp: diagmodel.SampleStamp{Sampled: &now, Received: now}}
	return facts
}

func baselineHint(summary diagmodel.Summary) string {
	checks := map[string]string{"link_down": "CHECK_LINK", "no_route": "CHECK_ROUTE", "dns_nxdomain": "CHECK_DNS",
		"tls_trust": "CHECK_TLS", "proxy_rejected": "CHECK_PROXY", "portal_suspected": "CHECK_PORTAL", "connection_refused": "CHECK_LISTENER"}
	if hint := checks[summary.Reason]; hint != "" {
		return hint
	}
	return "INSPECT"
}
