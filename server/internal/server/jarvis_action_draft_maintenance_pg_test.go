//go:build integration

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestJarvisActionDraftReconcilePostgres(t *testing.T) {
	db, app, pg, srv := carrierDraftFixturePG(t)
	setClock := draftMaintenanceClock(t, db, app)
	const deviceID = "draft-reconcile-fixture"
	carrierDraftFixtureDevice(t, db, deviceID)
	carrierDraftFixtureGate(t, db)
	stream := uuid.NewString()
	ctx := t.Context()
	if ok, err := pg.OpenJarvisRebootStream(ctx, deviceID, carrierFixtureToken, stream); err != nil || !ok {
		t.Fatalf("open fixture lease: %v %v", ok, err)
	}
	actor, thread, draft := carrierDraftFixtureFreeze(t, db, pg, srv, deviceID)
	receipt, err := carrierConfirmFrozen(t, pg, srv, actor, thread, draft)
	if err != nil {
		t.Fatal(err)
	}
	reconcile := func(want int) {
		t.Helper()
		work, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if got, err := pg.ReconcileJarvisActionDrafts(work, 1); err != nil || got != want {
			t.Fatalf("reconciled %d, want %d: %v", got, want, err)
		}
	}
	assertArchiveBlocked := func() {
		t.Helper()
		item, err := pg.GetJarvisAgentThread(ctx, actor, thread, store.JarvisAgentMessageQuery{})
		if err != nil || item.Manageable {
			t.Fatalf("unresolved thread is manageable: %+v %v", item, err)
		}
		if _, err := pg.SetJarvisAgentThreadState(ctx, actor, thread, "archive", item.Revision); !errors.Is(err, store.ErrJarvisAgentConflict) {
			t.Fatalf("unresolved archive = %v", err)
		}
	}
	reconcile(0)
	setClock(receipt.DispatchExpiresAt.Add(time.Second))
	reconcile(0)
	assertArchiveBlocked()
	setClock(time.Time{})
	carrier := &jarvisRecoveryCarrier{srv: srv, pg: pg}
	claimed, err := carrier.reserve(ctx, deviceID, carrierFixtureToken, stream)
	if err != nil || claimed == nil || claimed.State != "EFFECT_UNKNOWN" {
		t.Fatalf("reserve fixture: %+v %v", claimed, err)
	}

	for _, lock := range []struct{ query, id string }{
		{`SELECT 1 FROM jarvis.threads WHERE id=$1 FOR UPDATE`, thread},
		{`SELECT 1 FROM jarvis.action_drafts WHERE id=$1 FOR UPDATE`, draft.ID},
	} {
		blocker, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer blocker.Rollback()
		var one int
		if err := blocker.QueryRowContext(ctx, lock.query, lock.id).Scan(&one); err != nil {
			t.Fatal(err)
		}
		reconcile(0)
		if err := blocker.Rollback(); err != nil {
			t.Fatal(err)
		}
	}
	reconcile(1)
	assertArchiveBlocked()
	w1aPGAssert(t, db, "unknown transition persisted", `SELECT state='UNKNOWN_NEEDS_RECONCILE' AND revision=$2+1
		AND after_ordinal=$3 FROM jarvis.action_drafts WHERE id=$1`, draft.ID, receipt.Revision, draft.AfterOrdinal)

	setClock(draft.ProposalExpiresAt.Add(time.Second))
	if n, err := pg.ExpireJarvisActionDrafts(ctx, 10); err != nil || n != 0 {
		t.Fatalf("expiry changed a consumed draft: %d %v", n, err)
	}
	reconcile(0)
	assertArchiveBlocked()
	setClock(time.Time{})

	if err := pg.RecordJarvisRebootReceipt(ctx, deviceID, carrierFixtureToken, receipt.CommandID, "scheduled"); err != nil {
		t.Fatal(err)
	}
	reconcile(0)
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	err = pg.PutJarvisSigner(ctx, store.JarvisSigner{Track: store.JarvisRecoveryObserverTrack, KeyID: "fixture-health",
		PublicKey: public, Purpose: "observer", ValidFrom: time.Now().Add(-time.Hour), ValidUntil: time.Now().Add(time.Hour)}, actor.UserID)
	if err != nil {
		t.Fatal(err)
	}
	original := jarvisTestJSON(t, jarvisFixtureHealth(*claimed))
	signature := ed25519.Sign(private, append([]byte(store.JarvisRecoveryHealthDomain), original...))
	if result, err := pg.VerifyJarvisRebootHealth(ctx, receipt.RecoveryJobID, original, signature, actor.UserID); err != nil || result.State != "VERIFIED" {
		t.Fatalf("fixture health did not verify: %s %v", result.State, err)
	}
	reconcile(1)
	reconcile(0)
	w1aPGAssert(t, db, "settled state preserves original draft watermark and digests", `SELECT state='SETTLED'
		AND revision=$2+2 AND after_ordinal=$3 AND snapshot_sha256=decode($4,'hex') AND proposal_sha256=decode($5,'hex')
		FROM jarvis.action_drafts WHERE id=$1`, draft.ID, receipt.Revision, draft.AfterOrdinal, draft.SnapshotSHA256, draft.ProposalSHA256)
	w1aPGAssert(t, db, "exactly two appended reconciliation observations retain authority and use the receipt IDs", `SELECT count(*)=2 AND
		bool_and(recovery_job_id=$2 AND command_id=$3 AND reconciled_at<=created_at AND actor_id IS NULL
		 AND snapshot_sha256=decode($4,'hex')) AND
		count(*) FILTER (WHERE from_state='DISPATCHED' AND to_state='UNKNOWN_NEEDS_RECONCILE' AND reason_code='DISPATCH_EFFECT_UNKNOWN')=1 AND
		count(*) FILTER (WHERE from_state='UNKNOWN_NEEDS_RECONCILE' AND to_state='SETTLED' AND reason_code='DISPATCH_VERIFIED')=1
		FROM jarvis.action_draft_events WHERE draft_id=$1 AND reconciled_at IS NOT NULL`,
		draft.ID, receipt.RecoveryJobID, receipt.CommandID, draft.SnapshotSHA256)
	item, err := pg.GetJarvisAgentThread(ctx, actor, thread, store.JarvisAgentMessageQuery{})
	if err != nil || !item.Manageable {
		t.Fatalf("reconciled thread is not manageable: %+v %v", item, err)
	}
	if archived, err := pg.SetJarvisAgentThreadState(ctx, actor, thread, "archive", item.Revision); err != nil || !archived.Archived {
		t.Fatalf("archive reconciled thread: %+v %v", archived, err)
	}
}

func TestJarvisActionDraftExpirePostgres(t *testing.T) {
	db, app, pg, srv := carrierDraftFixturePG(t)
	carrierDraftFixtureGate(t, db)
	setClock := draftMaintenanceClock(t, db, app)
	const deviceID = "draft-expire-fixture"
	carrierDraftFixtureDevice(t, db, deviceID)
	ctx := t.Context()
	if ok, err := pg.OpenJarvisRebootStream(ctx, deviceID, carrierFixtureToken, uuid.NewString()); err != nil || !ok {
		t.Fatalf("open fixture lease: %v %v", ok, err)
	}
	actor, thread, _ := draftMaintenanceThread(t, db, pg)
	run, err := pg.CreateJarvisAgentTurn(ctx, actor, thread.ID, store.JarvisAgentTurnInput{
		RequestID: uuid.NewString(), Text: "synthetic preceding turn", ExpectedRevision: thread.Revision,
	})
	if err != nil {
		t.Fatal(err)
	}
	incident := uuid.NewString()
	w1aPGExec(t, db, `UPDATE jarvis.runs SET state='COMPLETED' WHERE id=$1`, run.ID)
	w1aPGExec(t, db, `UPDATE jarvis.turns SET status='completed',completed_at=clock_timestamp() WHERE run_id=$1`, run.ID)
	w1aPGExec(t, db, `INSERT INTO jarvis.incidents(id,device_id,title,summary,created_by,updated_by)
		VALUES($1,$2,'fixture','fixture',$3,$3)`, incident, deviceID, actor.UserID)
	w1aPGExec(t, db, `INSERT INTO jarvis.governance_links(run_id,incident_id) VALUES($1,$2)`, run.ID, incident)
	access := srv.jarvisActionDraft.access(actor, store.RBACActionDraftCreate)
	source := int64(1)
	reserve := func() store.JarvisActionDraft {
		t.Helper()
		req := store.JarvisActionDraftRequest{RequestID: uuid.NewString(), TargetID: deviceID, SourceOrdinal: &source,
			RequestSHA256: sha256.Sum256([]byte("synthetic maintenance fixture"))}
		draft, ok, err := pg.ReserveJarvisActionDraft(ctx, access, thread.ID, req)
		if err != nil || !ok || draft.AfterOrdinal != source {
			t.Fatalf("reserve with nonzero watermark: %+v %v %v", draft, ok, err)
		}
		return draft
	}
	planning, draft := reserve(), reserve()
	frozen, err := pg.FreezeJarvisActionDraft(ctx, access, thread.ID, draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	setClock(frozen.ExpiresAt)
	for _, want := range []int{1, 1, 0} {
		if n, err := pg.ExpireJarvisActionDrafts(ctx, 1); err != nil || n != want {
			t.Fatalf("expire = %d, want %d: %v", n, want, err)
		}
	}
	w1aPGAssert(t, db, "sweep preserves the source turn, watermark and linkage", `SELECT
		(SELECT count(*)=2 AND bool_and(state='EXPIRED' AND after_ordinal=1 AND source_ordinal=1)
		 FROM jarvis.action_drafts WHERE thread_id=$1 AND id IN ($2,$3)) AND
		(SELECT count(*)=2 AND bool_and(reconciled_at IS NULL AND source_ordinal=1 AND reason_code='DRAFT_EXPIRED')
		 FROM jarvis.action_draft_events WHERE thread_id=$1 AND to_state='EXPIRED') AND
		(SELECT count(*)=5 FROM jarvis.action_draft_events WHERE thread_id=$1) AND
		(SELECT next_ordinal=2 FROM jarvis.threads WHERE id=$1) AND
		EXISTS(SELECT FROM jarvis.governance_links WHERE run_id=$4 AND incident_id=$5) AND
		NOT EXISTS(SELECT FROM jarvis.action_draft_receipts WHERE draft_id IN ($2,$3))`,
		thread.ID, planning.ID, frozen.ID, run.ID, incident)
}

func TestJarvisActionDraftServerTimePostgres(t *testing.T) {
	db, app, pg, srv := carrierDraftFixturePG(t)
	carrierDraftFixtureGate(t, db)
	const deviceID = "draft-clock-fixture"
	carrierDraftFixtureDevice(t, db, deviceID)
	ctx := t.Context()
	if ok, err := pg.OpenJarvisRebootStream(ctx, deviceID, carrierFixtureToken, uuid.NewString()); err != nil || !ok {
		t.Fatalf("open fixture lease: %v %v", ok, err)
	}
	actor, thread, cookie := draftMaintenanceThread(t, db, pg)
	access := srv.jarvisActionDraft.access(actor, store.RBACActionDraftCreate)
	req := store.JarvisActionDraftRequest{RequestID: uuid.NewString(), TargetID: deviceID,
		RequestSHA256: sha256.Sum256([]byte("synthetic server clock fixture"))}
	item, created, err := pg.ReserveJarvisActionDraft(ctx, access, thread.ID, req)
	if err != nil || !created {
		t.Fatalf("reserve clock fixture: %v %v", created, err)
	}
	draft, err := pg.FreezeJarvisActionDraft(ctx, access, thread.ID, item.ID)
	if err != nil {
		t.Fatal(err)
	}
	serverTime := draft.FrozenAt.Add(time.Minute)
	draftMaintenanceClock(t, db, app)(serverTime)
	srv.EnableJarvisAgentChat()
	root := jarvisAgentRoot + "/threads/" + thread.ID + "/action-drafts"
	get := func(suffix string, want int) *http.Response {
		t.Helper()
		request := w1aPGRequest(http.MethodGet, root+suffix, "", cookie).WithContext(ctx)
		response := w1aPGServe(http.HandlerFunc(srv.handleJarvisAgent), request)
		if response.Code != want || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s = %d %s", suffix, response.Code, response.Body.String())
		}
		return response.Result()
	}
	assertViews := func(preview bool) {
		t.Helper()
		var list jarvisActionDraftCollection
		listResponse := get("", http.StatusOK)
		defer listResponse.Body.Close()
		var detail jarvisActionDraftDetail
		detailResponse := get("/"+draft.ID, http.StatusOK)
		defer detailResponse.Body.Close()
		if err := json.NewDecoder(listResponse.Body).Decode(&list); err != nil {
			t.Fatal(err)
		}
		if err := json.NewDecoder(detailResponse.Body).Decode(&detail); err != nil {
			t.Fatal(err)
		}
		if len(list.Drafts) != 1 || list.Capabilities["preview"] != preview || detail.DraftID != draft.ID ||
			!list.ServerTime.Equal(serverTime) || !detail.ServerTime.Equal(serverTime) ||
			list.ServerTime.Location() != time.UTC || detail.ServerTime.Location() != time.UTC {
			t.Fatalf("database UTC clock or preview capability differ: %+v %+v", list, detail)
		}
		for _, view := range []jarvisActionDraftView{list.Drafts[0], detail.jarvisActionDraftView} {
			if view.State != "DRAFTED" || view.ProposalExpiresAt == nil || !view.ProposalExpiresAt.Equal(draft.ProposalExpiresAt) ||
				slices.Contains(view.AllowedActions, "preview") != preview || slices.Contains(view.AllowedActions, "confirm") != preview {
				t.Fatalf("projected buttons or lifetime differ: %+v", view)
			}
		}
	}
	assertViews(true)
	w1aPGExec(t, db, `SELECT jarvis.set_action_draft_gate(false,false)`)
	assertViews(false)
	closed := get("/"+draft.ID+"/preview", http.StatusServiceUnavailable)
	closed.Body.Close()
	if closed.Header.Get("X-Jarvis-Preview-Proof") != "" {
		t.Fatal("closed gate released preview proof")
	}
}

func draftMaintenanceThread(t *testing.T, db *sql.DB, pg *store.PGStore) (store.JarvisAgentActor, store.JarvisAgentThread, *http.Cookie) {
	t.Helper()
	raw := fmt.Sprintf("%x", sha256.Sum256([]byte(uuid.NewString())))
	actor := store.JarvisAgentActor{UserID: carrierDraftActorID, SessionSHA: hashDashboardAuthToken(raw)}
	w1aPGExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES($1,$2,clock_timestamp()+interval '1 hour',1,$3,'browser')`, actor.SessionSHA, actor.UserID, uuid.NewString())
	thread, err := pg.CreateJarvisAgentThread(t.Context(), actor, uuid.NewString(), "synthetic maintenance thread")
	if err != nil {
		t.Fatal(err)
	}
	return actor, thread, &http.Cookie{Name: dashboardAuthCookieName, Value: raw}
}

func draftMaintenanceClock(t *testing.T, db, app *sql.DB) func(time.Time) {
	t.Helper()
	w1aPGExec(t, db, `CREATE SCHEMA draft_fixture_clock`)
	w1aPGExec(t, db, `CREATE FUNCTION draft_fixture_clock.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE
		AS $$ SELECT COALESCE(NULLIF(current_setting('devlab.draft_clock',true),'')::timestamptz,pg_catalog.clock_timestamp()) $$`)
	w1aPGExec(t, db, `GRANT USAGE ON SCHEMA draft_fixture_clock TO deviceops_app`)
	w1aPGExec(t, app, `SET search_path=draft_fixture_clock,pg_catalog,public`)
	return func(at time.Time) {
		value := ""
		if !at.IsZero() {
			value = at.UTC().Format(time.RFC3339Nano)
		}
		w1aPGExec(t, app, `SELECT set_config('devlab.draft_clock',$1,false)`, value)
	}
}
