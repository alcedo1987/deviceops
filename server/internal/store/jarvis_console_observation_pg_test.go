//go:build integration

package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"github.com/google/uuid"
)

func TestJarvisConsoleObservationAndFeedbackPostgres(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	st := NewPGStore(db)
	ctx := WithJarvisConsoleFeedback(WithJarvisConsoleCollections(t.Context(), true), true)
	owner := jarvisAgentPGActor(t, db, "observation-fixture-owner", "admin", ScopeGlobal)
	viewer := jarvisAgentPGActor(t, db, "observation-fixture-viewer", "viewer", ScopeGlobal)
	thread, err := st.CreateJarvisAgentThread(ctx, owner, uuid.NewString(), "Synthetic observation fixture")
	if err != nil {
		t.Fatal(err)
	}
	add := func() (JarvisConsoleTurnInput, JarvisConsoleTurn) {
		t.Helper()
		input := JarvisConsoleTurnInput{RequestID: uuid.NewString(), Text: "fixture-private-current-question", Kind: "query"}
		admission, err := st.AdmitJarvisConsoleTurn(ctx, owner, thread.ID, input)
		if err != nil {
			t.Fatal(err)
		}
		return input, admission.Turn
	}
	_, first := add()
	var result jarvisquery.Result
	var claim JarvisConsoleCollectionCapture
	reader := &JarvisQueryReader{db: db}
	query := jarvisquery.Query{DatasetID: jarvisquery.DatasetDevices, DatasetVersion: jarvisquery.DatasetVersion,
		Action: jarvisquery.Aggregate, GroupBy: []string{"platform"}}
	err = st.WithJarvisReportingScope(WithJarvisConsoleCollectionCapture(ctx, &claim), owner.UserID, []string{"device.read"},
		func(readCtx context.Context, scopes map[string]RBACNodeProjection) error {
			plan, err := jarvisquery.NewPlan(query, jarvisquery.Scope{Global: scopes["device.read"].Global})
			if err != nil {
				return err
			}
			query = plan.Query()
			result, err = reader.Execute(readCtx, plan, first.ID)
			return err
		})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	turn, err := st.CompleteJarvisConsoleTurn(ctx, owner, thread.ID, first.ID, JarvisConsoleCompletion{
		Kind: "query", Status: "completed", DatasetID: query.DatasetID, Action: query.Action, Query: &query,
		ObservedAt: &result.ObservedAt, Result: payload, CollectionCapture: claim,
		Observation: &jarvisquery.ObservationV1{Version: 1, DecisionRoute: "query", DeliveryRoute: "query"},
	})
	if err != nil || turn.Observation == nil || turn.FeedbackAllowed != nil {
		t.Fatalf("normal query observation/feedback: %+v %v", turn, err)
	}

	input, second := add()
	window, err := st.JarvisConsoleContext(ctx, owner, thread.ID, second.Ordinal)
	if err != nil {
		t.Fatal(err)
	}
	sources, err := window.CollectionDependencies(first.Ordinal)
	if err != nil {
		t.Fatal(err)
	}
	explanationInput := JarvisConsoleCompletion{
		Kind: "query", Status: "completed", DatasetID: query.DatasetID, Sources: sources,
		Display:     json.RawMessage(`{"message":"说明文本","explanation":{"schema_version":1,"source_ordinal":1}}`),
		Observation: &jarvisquery.ObservationV1{Version: 1, DecisionRoute: "model_b", DeliveryRoute: "model_b"},
	}
	turn, err = st.CompleteJarvisConsoleTurn(ctx, owner, thread.ID, second.ID, explanationInput)
	if err != nil || turn.Observation == nil || !turn.Observation.FeedbackEligible || turn.FeedbackAllowed == nil || !*turn.FeedbackAllowed {
		t.Fatalf("expected an eligible completed explanation: %+v %v", turn, err)
	}
	raw, err := json.Marshal(turn)
	if err != nil || strings.Contains(string(raw), "observation_v1") || strings.Contains(string(raw), "decision_route") {
		t.Fatalf("private telemetry in browser DTO: %s (%v)", raw, err)
	}

	replayed, err := st.AdmitJarvisConsoleTurn(ctx, owner, thread.ID, input)
	if err != nil || !replayed.Replay || replayed.Turn.Observation != nil || replayed.Turn.ObservationDiscarded {
		t.Fatalf("replayed completion emitted an observation: %+v %v", replayed, err)
	}
	if _, err := st.PutJarvisConsoleFeedback(t.Context(), owner, thread.ID, second.Ordinal, "helpful"); !errors.Is(err, ErrJarvisAgentNotFound) {
		t.Fatalf("disabled feedback: %v", err)
	}
	if _, err := st.PutJarvisConsoleFeedback(ctx, viewer, thread.ID, second.Ordinal, "helpful"); !errors.Is(err, ErrJarvisAgentForbidden) && !errors.Is(err, ErrJarvisAgentNotFound) {
		t.Fatalf("viewer wrote on another owner's thread: %v", err)
	}

	values := []string{"helpful", "not_helpful"}
	var concurrent sync.WaitGroup
	var receipts [2]JarvisConsoleFeedbackReceipt
	var errs [2]error
	for i, value := range values {
		concurrent.Go(func() {
			receipts[i], errs[i] = st.PutJarvisConsoleFeedback(ctx, owner, thread.ID, second.Ordinal, value)
		})
	}
	concurrent.Wait()
	if receipts[0].Value == "" || receipts[0] != receipts[1] ||
		!((errs[0] == nil && errors.Is(errs[1], ErrJarvisAgentConflict)) || (errs[1] == nil && errors.Is(errs[0], ErrJarvisAgentConflict))) {
		t.Fatalf("expected exactly one vote and one conflict with the same receipt: %+v %v", receipts, errs)
	}
	vote := receipts[0].Value
	var originalVote string
	err = db.QueryRowContext(ctx, `SELECT (meta->'feedback_v1')::text FROM jarvis.turns WHERE id=$1`, second.ID).Scan(&originalVote)
	if err != nil {
		t.Fatal(err)
	}
	if receipt, err := st.PutJarvisConsoleFeedback(ctx, owner, thread.ID, second.Ordinal, vote); err != nil || receipt.Value != vote {
		t.Fatalf("same-value feedback retry: %+v %v", receipt, err)
	}
	migrationAssert(t, db, "feedback retry preserved the original timestamp",
		`SELECT meta->'feedback_v1'=$2::jsonb FROM jarvis.turns WHERE id=$1`, second.ID, originalVote)
	turn, err = st.GetJarvisConsoleTurn(ctx, owner, thread.ID, second.Ordinal)
	if err != nil || turn.FeedbackAllowed == nil || !*turn.FeedbackAllowed || turn.FeedbackValue != vote || turn.Observation != nil {
		t.Fatalf("owner did not get the vote projection: %+v %v", turn, err)
	}
	turn, err = st.GetJarvisConsoleTurn(t.Context(), owner, thread.ID, second.Ordinal)
	if err != nil || turn.FeedbackAllowed != nil || turn.FeedbackValue != "" || turn.Observation != nil {
		t.Fatalf("disabled gate exposed feedback fields: %+v %v", turn, err)
	}
	var writeRole string
	err = db.QueryRowContext(ctx, `DELETE FROM iam.rbac_role_actions a USING iam.rbac_bindings b
		WHERE a.role_id=b.role_id AND b.user_id=$1 AND a.action='agent.thread.write' RETURNING a.role_id::text`, owner.UserID).Scan(&writeRole)
	if err != nil {
		t.Fatal(err)
	}
	turn, err = st.GetJarvisConsoleTurn(ctx, owner, thread.ID, second.Ordinal)
	if err != nil || turn.Masked || turn.FeedbackAllowed == nil || *turn.FeedbackAllowed || turn.FeedbackValue != "" {
		t.Fatalf("read-only owner got feedback authority or lost explanation: %+v %v", turn, err)
	}
	if _, err := st.PutJarvisConsoleFeedback(ctx, owner, thread.ID, second.Ordinal, vote); !errors.Is(err, ErrJarvisAgentForbidden) {
		t.Fatalf("read-only owner could write feedback: %v", err)
	}
	migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'agent.thread.write')`, writeRole)
	migrationExec(t, db, `UPDATE jarvis.threads SET archived_at=clock_timestamp() WHERE id=$1`, thread.ID)
	if _, err := st.PutJarvisConsoleFeedback(ctx, owner, thread.ID, second.Ordinal, vote); !errors.Is(err, ErrJarvisAgentForbidden) {
		t.Fatalf("archived thread accepted a vote: %v", err)
	}
	migrationExec(t, db, `UPDATE jarvis.threads SET archived_at=NULL WHERE id=$1`, thread.ID)
	migrationExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	if _, err := st.PutJarvisConsoleFeedback(ctx, owner, thread.ID, second.Ordinal, vote); !errors.Is(err, ErrJarvisDatasetForbidden) {
		t.Fatalf("invalidated source forwarded the owner's vote: %v", err)
	}
	turn, err = st.GetJarvisConsoleTurn(ctx, owner, thread.ID, second.Ordinal)
	if err != nil || !turn.Masked || turn.FeedbackAllowed != nil || turn.FeedbackValue != "" {
		t.Fatalf("masked explanation exposed feedback: %+v %v", turn, err)
	}

	_, third := add()
	turn, err = st.CompleteJarvisConsoleTurn(ctx, owner, thread.ID, third.ID, JarvisConsoleCompletion{
		Kind: "query", Status: "failed", Observation: &jarvisquery.ObservationV1{Version: 1, TemplateID: "private-unknown-template"},
	})
	if err != nil || !turn.ObservationDiscarded || turn.Observation != nil || turn.Status != "failed" {
		t.Fatalf("invalid observation changed terminal business outcome: %+v %v", turn, err)
	}

	_, fourth := add()
	migrationExec(t, db, `UPDATE jarvis.turns SET created_at=clock_timestamp()-interval '10 minutes' WHERE id=$1`, fourth.ID)
	if err := st.ExpireJarvisConsoleTurns(ctx, time.Minute, 1); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "pending sweep records one interruption",
		`SELECT status='failed' AND meta->'observation_v1'='{"v":1,"delivery_route":"interrupted"}'::jsonb FROM jarvis.turns WHERE id=$1`, fourth.ID)
}

func TestJarvisConsoleStatsPostgres(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	st := NewPGStore(db)
	ctx := t.Context()
	administrator := jarvisAgentPGActor(t, db, "stats-fixture-privileged", "admin", ScopeGlobal)
	grantJarvisPGRole(t, db, administrator.UserID, "", "", false, RBACActionJarvisStatsRead)
	unprivileged := jarvisAgentPGActor(t, db, "stats-fixture-ordinary-admin", "admin", ScopeGlobal)
	current := time.Now().UTC()
	day, _ := jarvisConsoleStatsBounds(current, JarvisConsoleStatsDay, 0)
	timestamp := day.Add(6 * time.Hour)
	const privateCanary = "synthetic-identity-canary"
	visible := jarvisquery.ObservationV1{Version: 1, PreflightCode: "pass", DecisionRoute: "model_b", DeliveryRoute: "model_b",
		PhraseVersion: 1, PhraseKey: "platform_unknown"}
	secret := jarvisquery.ObservationV1{Version: 1, PreflightCode: "pass", DecisionRoute: "model_b", DeliveryRoute: "model_b",
		PhraseVersion: 1, PhraseKey: "online_zero"}
	retain := func(threadID string, ordinal int, done time.Time, observation any) {
		t.Helper()
		raw, err := json.Marshal(observation)
		if err != nil {
			t.Fatal(err)
		}
		migrationExec(t, db, `INSERT INTO jarvis.turns (id,thread_id,ordinal,turn_kind,status,request_id,request_sha256,
			user_input,actor_authz_version,completed_at,meta) VALUES($1,$2,$3,'query','completed',$4,
			decode(repeat('a',64),'hex'),$5,1,$6,jsonb_build_object('observation_v1',$7::jsonb))`,
			uuid.NewString(), threadID, ordinal, uuid.NewString(), privateCanary, done, string(raw))
	}
	for i := range 5 {
		actor := jarvisAgentPGActor(t, db, fmt.Sprintf("stats-fixture-owner-%d", i), "operator", ScopeGlobal)
		for j := range 2 {
			thread, err := st.CreateJarvisAgentThread(ctx, actor, uuid.NewString(), privateCanary)
			if err != nil {
				t.Fatal(err)
			}
			retain(thread.ID, 1, timestamp, visible)
			if i < 4 {
				observation := secret
				if i == 0 && j == 0 {
					observation.PreflightCode = "invalid_input"
				}
				retain(thread.ID, 2, timestamp, observation)
			}
			if i == 0 && j == 0 {
				retain(thread.ID, 3, timestamp, map[string]any{"v": 1, "delivery_route": "query", "unknown": privateCanary})
				retain(thread.ID, 4, timestamp.AddDate(0, 0, -31), visible)
				ordinal := 5
				for index, count := range []int{0, 1, 4, 5} {
					for range count {
						retain(thread.ID, ordinal, timestamp.AddDate(0, 0, -index-1), visible)
						ordinal++
					}
				}
			}
		}
	}
	t.Setenv(jarvisStatsStrictPrivacyEnv, "1")
	report, err := st.ReadJarvisConsoleStats(ctx, administrator, JarvisConsoleStatsDay, 0)
	if err != nil || report.PrivacyMode != JarvisConsoleStatsStrict || report.Total == nil || *report.Total != 18 ||
		len(report.Preflight) != 0 || len(report.PhraseBuckets) != 1 || report.PhraseBuckets[0].Count != 10 {
		t.Fatalf("strict report did not suppress the low-count complement and phrase: %+v %v", report, err)
	}
	raw, err := json.Marshal(report)
	if err != nil || strings.Contains(string(raw), privateCanary) || strings.Contains(string(raw), "stats-fixture") {
		t.Fatalf("private identity leak in JSON report: %s %v", raw, err)
	}
	t.Setenv(jarvisStatsStrictPrivacyEnv, "0")
	standard, err := st.ReadJarvisConsoleStats(ctx, administrator, JarvisConsoleStatsDay, 0)
	if err != nil || standard.PrivacyMode != JarvisConsoleStatsStandard || standard.Total == nil || *standard.Total != 18 ||
		standard.Preflight["pass"] != 17 || standard.Preflight["invalid_input"] != 1 ||
		len(standard.PhraseBuckets) != 2 || standard.PhraseBuckets[0].Count != 10 || standard.PhraseBuckets[1].Count != 8 {
		t.Fatalf("standard did not expose low counts while preserving the stats window: %+v %v", standard, err)
	}
	for _, threshold := range []struct {
		env  string
		mode JarvisConsoleStatsPrivacyMode
	}{{"0", JarvisConsoleStatsStandard}, {"1", JarvisConsoleStatsStrict}} {
		t.Setenv(jarvisStatsStrictPrivacyEnv, threshold.env)
		for index, count := range []int{0, 1, 4, 5} {
			r, err := st.ReadJarvisConsoleStats(ctx, administrator, JarvisConsoleStatsDay, index+1)
			if err != nil || r.PrivacyMode != threshold.mode {
				t.Fatalf("expected %s on offset %d: %+v %v", threshold.mode, index+1, r, err)
			}
			if threshold.mode == JarvisConsoleStatsStandard {
				if r.Total == nil || *r.Total != count ||
					count == 0 && (r.BShare != nil || len(r.PhraseBuckets) != 0) ||
					count > 0 && (r.BShare == nil || r.BShare.Denominator != count ||
						len(r.PhraseBuckets) != 1 || r.PhraseBuckets[0].Count != min(count, 3)) {
					t.Fatalf("standard boundary count %d incorrectly projected: %+v", count, r)
				}
			} else if len(r.PhraseBuckets) != 0 ||
				count < 5 && (r.Total != nil || r.BShare != nil) ||
				count >= 5 && (r.Total == nil || *r.Total != count || r.BShare == nil || r.BShare.Denominator != count) {
				t.Fatalf("strict boundary count %d incorrectly projected: %+v", count, r)
			}
		}
	}
	if _, err := st.ReadJarvisConsoleStats(ctx, unprivileged, JarvisConsoleStatsDay, 0); !errors.Is(err, ErrJarvisAgentForbidden) {
		t.Fatalf("ordinary administrator could read a cached report: %v", err)
	}
	if _, err := st.ReadJarvisConsoleStats(ctx, administrator, "rolling30", 0); !errors.Is(err, ErrJarvisAgentInvalid) {
		t.Fatalf("arbitrary time window accepted: %v", err)
	}
	if _, err := st.ReadJarvisConsoleStats(ctx, administrator, JarvisConsoleStatsWeek, 29); !errors.Is(err, ErrJarvisAgentInvalid) {
		t.Fatalf("week beyond 30 days was accepted: %v", err)
	}
}
