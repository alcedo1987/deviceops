//go:build integration

package server

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestJarvisAgentBrowserPGStreamTransitions(t *testing.T) {
	db := pgtest.Open(t)
	st := store.NewPGStore(db)
	const password, worker = "Synthetic-W2d-Replay-Only", "w2d-replay-worker"
	t.Setenv("ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY", strings.Repeat("53", 32))
	fixture := seedPhase1Browser(t, db, st, password, t.TempDir())
	srv := NewServer(st, NewConnectionManager(), w1aPGOrigin)
	srv.EnableUnifiedDashboard()
	srv.EnableJarvisAgentChat()
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
	web := httptest.NewServer(handler)
	defer web.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	owner := fixture.Users["operator"]
	reader := w1aPGLogin(t, handler, owner, password)
	actor := store.JarvisAgentActor{UserID: owner, SessionSHA: hashDashboardAuthToken(reader.Value)}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	create := func(t *testing.T, runActor store.JarvisAgentActor, intent string) (store.JarvisAgentRun, store.JarvisAgentWorkerItem) {
		t.Helper()
		thread, err := st.CreateJarvisAgentThread(ctx, runActor, uuid.NewString(), "Synthetic SSE replay")
		must(t, err)
		run, err := st.CreateJarvisAgentTurn(ctx, runActor, thread.ID, store.JarvisAgentTurnInput{
			RequestID: uuid.NewString(), ExpectedRevision: thread.Revision, Text: "synthetic-private-prompt",
			DeviceID: fixture.DeviceID, Intent: intent,
		})
		must(t, err)
		work, err := st.PullJarvisAgentWork(ctx, worker, 1, time.Minute)
		if err != nil || len(work) != 1 || work[0].Lease.Operation != run.ID {
			t.Fatalf("investigation work count %d: %v", len(work), err)
		}
		return run, work[0]
	}
	open := func(t *testing.T, run store.JarvisAgentRun, after string) (io.ReadCloser, *bufio.Scanner) {
		t.Helper()
		path := jarvisAgentRoot + "/threads/" + run.ThreadID + "/runs/" + run.ID + "/stream"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, web.URL+path, nil)
		must(t, err)
		req.AddCookie(reader)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Last-Event-ID", after)
		resp, err := web.Client().Do(req)
		must(t, err)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream; charset=utf-8" {
			resp.Body.Close()
			t.Fatalf("unexpected stream response %d", resp.StatusCode)
		}
		return resp.Body, bufio.NewScanner(resp.Body)
	}

	t.Run("tool step live replay and cap", func(t *testing.T) {
		run, work := create(t, actor, "read_only")
		live, scanner := open(t, run, run.LastEventID)
		defer live.Close()
		args := json.RawMessage(`{"device_id":"` + fixture.DeviceID + `"}`)
		if _, err := st.ReadJarvisAgentTool(ctx, worker, work.Lease, "device_status", json.RawMessage(`{"device_id":"missing"}`)); !errors.Is(err, store.ErrJarvisAgentForbidden) {
			t.Fatalf("wrong target was not rejected: %v", err)
		}
		readTool := func() {
			t.Helper()
			result, err := st.ReadJarvisAgentTool(ctx, worker, work.Lease, "device_status", args)
			if err != nil || result.Summary != "DEVICE_ONLINE" || len(result.EvidenceRefs) != 1 {
				t.Fatalf("authorized tool result: %v", err)
			}
		}
		readTool()
		liveStep := nextJarvisAgentPGFrame(t, scanner, "step")
		if liveStep["tool"] != "device_status" || liveStep["status"] != "OK" || liveStep["summary"] != "DEVICE_ONLINE" ||
			liveStep["stage"] != float64(1) || liveStep["run_id"] != run.ID || liveStep["seq"] != float64(2) || len(liveStep) != 7 {
			t.Fatal("step shape or sequence did not match the redacted SSE contract")
		}
		_ = live.Close()
		for range 70 {
			readTool()
		}
		w1aPGAssert(t, db, "tool retry watermark is durable and denied calls emit no steps", `SELECT
			(SELECT last_seq=64 FROM jarvis.runs WHERE id=$1)
			AND (SELECT count(*)=63 FROM jarvis.stream_events WHERE run_id=$1 AND event_type='step')`, run.ID)
		replay, scanner := open(t, run, run.LastEventID)
		defer replay.Close()
		if step := nextJarvisAgentPGFrame(t, scanner, "step"); step["seq"] != float64(2) || step["summary"] != liveStep["summary"] {
			t.Fatal("reconnected stream did not replay the same committed step")
		}
		_, err := st.CheckpointJarvisAgentWork(ctx, worker, store.JarvisAgentCheckpointInput{
			Lease: work.Lease, ExpectedRevision: work.CheckpointRevision, Kind: "complete",
			NodeState: json.RawMessage(`{"version":1,"node":"completed","summary_code":"NO_RECOMMENDATION"}`),
		}, nil)
		must(t, err)
		if terminal := nextJarvisAgentPGFrame(t, scanner, "terminal"); terminal["state"] != "COMPLETED" || terminal["seq"] != float64(67) {
			t.Fatal("tool retry limit blocked later committed checkpoint, message or terminal")
		}
		if scanner.Scan() || scanner.Err() != nil {
			t.Fatal("completed replay failed to close cleanly")
		}
	})

	t.Run("authority lost HOLD live and replay then completion", func(t *testing.T) {
		// Worker authority is tied to the initiating cookie. The same owner
		// reads the run through a different live browser session.
		origin := w1aPGLogin(t, handler, owner, password)
		originActor := store.JarvisAgentActor{UserID: owner, SessionSHA: hashDashboardAuthToken(origin.Value)}
		run, work := create(t, originActor, "draft_recovery")
		progress, err := st.CheckpointJarvisAgentWork(ctx, worker, store.JarvisAgentCheckpointInput{
			Lease: work.Lease, ExpectedRevision: work.CheckpointRevision, Kind: "checkpoint",
			NodeState: json.RawMessage(`{"version":1,"node":"investigating"}`),
		}, nil)
		must(t, err)
		graph := map[string]any{
			"checkpoint_id": uuid.NewString(), "checkpoint_ts": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			"task_id": uuid.NewString(), "interrupt_id": strings.Repeat("a", 32),
			"alerts": 0, "logs": 0, "governance": 0, "recommendation": "NO_RECOMMENDATION",
		}
		progress, err = st.CheckpointJarvisAgentWork(ctx, worker, store.JarvisAgentCheckpointInput{
			Lease: work.Lease, ExpectedRevision: progress.Revision, Kind: "interrupt",
			NodeState: jarvisTestJSON(t, map[string]any{"version": 1, "node": "awaiting_review", "graph": graph}),
			Draft:     &store.JarvisAgentDraft{Kind: "reboot", Reason: jarvisAgentDraftReason, EvidenceRefs: []string{"device:" + fixture.DeviceID}},
		}, nil)
		must(t, err)
		job, err := st.GetJarvisRecovery(ctx, progress.ProposalID)
		must(t, err)
		_, err = st.ApproveJarvisRecovery(ctx, job.ID, job.SHA256, owner)
		must(t, err)
		dispatcher := fixture.Users["admin"]
		dispatcherSession := w1aPGLogin(t, handler, dispatcher, password)
		w1aPGExec(t, db, `UPDATE fleet.devices SET capabilities='{"supportedFeatures":["capability_manifest_v1","command_reboot"]}'
			WHERE id=$1`, fixture.DeviceID)
		_, err = st.QueueJarvisReboot(ctx, job.ID, job.SHA256, dispatcher, hashDashboardAuthToken(dispatcherSession.Value))
		must(t, err)
		attempt, err := st.ReserveJarvisReboot(ctx, job.ID, fixture.DeviceID, phase1BrowserDeviceToken)
		must(t, err)
		must(t, st.RecordJarvisRebootReceipt(ctx, fixture.DeviceID, phase1BrowserDeviceToken, attempt.CommandID, "scheduled"))
		public, key, err := ed25519.GenerateKey(nil)
		must(t, err)
		must(t, st.PutJarvisSigner(ctx, store.JarvisSigner{
			Track: store.JarvisRecoveryObserverTrack, KeyID: "fixture-health", Purpose: "observer", PublicKey: public,
			ValidFrom: time.Now().Add(-time.Minute), ValidUntil: time.Now().Add(time.Hour),
		}, fixture.Users["admin"]))
		proof := jarvisTestJSON(t, jarvisFixtureHealth(attempt))
		attempt, err = st.VerifyJarvisRebootHealth(ctx, job.ID, proof,
			ed25519.Sign(key, append([]byte(store.JarvisRecoveryHealthDomain), proof...)), owner)
		if err != nil || attempt.State != "VERIFIED" {
			t.Fatalf("fixture health did not verify: %v", err)
		}
		if done, err := st.ConsumeJarvisAgentResume(ctx, job.ID); !done || err != nil {
			t.Fatalf("fixture resume was not materialized: %v", err)
		}
		ready, err := st.GetJarvisAgentRun(ctx, actor, run.ThreadID, run.ID)
		must(t, err)
		live, liveScanner := open(t, run, ready.LastEventID)
		defer live.Close()
		must(t, st.DeleteToken(originActor.SessionSHA))
		if work, err := st.PullJarvisAgentWork(ctx, worker, 1, time.Minute); err != nil || len(work) != 0 {
			t.Fatalf("revoked initiating session got a worker lease: %v", err)
		}
		hold := nextJarvisAgentPGFrame(t, liveScanner, "run")
		if hold["state"] != "HOLD" || hold["stage"] != float64(ready.Stage) || hold["revision"] != float64(ready.Revision+1) {
			t.Fatal("resume lost authority without a legal nonterminal HOLD frame")
		}
		w1aPGAssert(t, db, "HOLD fenced work and wrote no terminal", `SELECT
			(SELECT updated_at>$2 FROM jarvis.runs WHERE id=$1)
			AND EXISTS (SELECT 1 FROM jarvis.work WHERE run_id=$1 AND generation=2 AND fence=1 AND completed_at IS NOT NULL)
			AND NOT EXISTS (SELECT 1 FROM jarvis.stream_events WHERE run_id=$1 AND event_type='terminal')`, run.ID, ready.UpdatedAt)
		replay, replayScanner := open(t, run, ready.LastEventID)
		defer replay.Close()
		if frame := nextJarvisAgentPGFrame(t, replayScanner, "run"); frame["state"] != "HOLD" || frame["seq"] != hold["seq"] {
			t.Fatal("disconnect lost the committed HOLD frame")
		}

		// Rearm only the isolated fixture to exercise continued playback from
		// HOLD. This correction adds no product path to bypass a human fence.
		w1aPGExec(t, db, `UPDATE jarvis.runs SET state='RESUME_READY',initiating_session_sha=decode($2,'hex')
			WHERE id=$1`, run.ID, actor.SessionSHA)
		w1aPGExec(t, db, `UPDATE jarvis.work SET completed_at=NULL,worker_id='expired-fixture-worker',epoch=$2,
			available_at=now()-interval '1 second',lease_until=now()-interval '1 second' WHERE run_id=$1 AND generation=2`, run.ID, uuid.NewString())
		resume, err := st.PullJarvisAgentWork(ctx, worker, 1, time.Minute)
		if err != nil || len(resume) != 1 || resume[0].WorkKind != "resume" || resume[0].Lease.Fence != 2 {
			t.Fatalf("authorized fixture did not reclaim the fenced resume generation: %v", err)
		}
		for _, step := range []struct{ kind, state, node string }{
			{"checkpoint", "REVIEWING", `{"version":1,"node":"reviewing"}`},
			{"complete", "COMPLETED", `{"version":1,"node":"completed","summary_code":"VERIFIED_REVIEW_COMPLETE"}`},
		} {
			if progress, err = st.CheckpointJarvisAgentWork(ctx, worker, store.JarvisAgentCheckpointInput{
				Lease: resume[0].Lease, ExpectedRevision: resume[0].CheckpointRevision, Kind: step.kind, NodeState: json.RawMessage(step.node),
			}, nil); err != nil || progress.State != step.state {
				t.Fatalf("authorized continuation did not reach %s: %v", step.state, err)
			}
			resume[0].CheckpointRevision = progress.Revision
			for _, scanner := range []*bufio.Scanner{liveScanner, replayScanner} {
				if frame := nextJarvisAgentPGFrame(t, scanner, "checkpoint"); frame["state"] != step.state {
					t.Fatalf("SSE lost the %s checkpoint after HOLD", step.state)
				}
			}
		}
		for _, scanner := range []*bufio.Scanner{liveScanner, replayScanner} {
			if terminal := nextJarvisAgentPGFrame(t, scanner, "terminal"); terminal["state"] != "COMPLETED" || terminal["code"] != "VERIFIED_REVIEW_COMPLETE" {
				t.Fatal("SSE lost the true terminal after HOLD")
			}
			if scanner.Scan() || scanner.Err() != nil {
				t.Fatal("HOLD replay only closes after true completion")
			}
		}
	})
}

func nextJarvisAgentPGFrame(t *testing.T, scanner *bufio.Scanner, want string) map[string]any {
	t.Helper()
	var kind string
	for scanner.Scan() {
		line := scanner.Text()
		if event, ok := strings.CutPrefix(line, "event: "); ok {
			kind = event
		}
		if raw, ok := strings.CutPrefix(line, "data: "); ok && kind == want {
			var payload map[string]any
			if err := json.Unmarshal([]byte(raw), &payload); err != nil {
				t.Fatalf("invalid %s event JSON: %v", want, err)
			}
			if !scanner.Scan() || scanner.Text() != "" {
				t.Fatalf("missing %s event separator: %v", want, scanner.Err())
			}
			return payload
		}
	}
	t.Fatalf("SSE closed before %s frame: %v", want, scanner.Err())
	return nil
}
