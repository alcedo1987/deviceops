//go:build integration

package server

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestOperationReviewClaimsPG(t *testing.T) {
	db, _, pg, srv := carrierDraftFixturePG(t)
	const id = "step5b-r2-recovery"
	carrierDraftFixtureDevice(t, db, id)
	carrierDraftFixtureGate(t, db)
	credential := func(user string) store.RBACManagementActor {
		a := store.RBACManagementActor{ActorUserID: user}
		h := hashDashboardAuthToken(uuid.NewString())
		d, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		copy(a.SessionDigest[:], d)
		w1aPGExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
			VALUES($1,$2,clock_timestamp()+interval '1 hour',1,$3,'browser')`, h, user, uuid.NewString())
		return a
	}
	manager := credential(store.RBACProtectedUserID)
	policy, err := pg.ReadOperationPolicy(t.Context(), manager, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := range policy.Policy.Defaults {
		if policy.Policy.Defaults[i].Kind == store.OperationReboot {
			policy.Policy.Defaults[i].Mode = store.OperationDualReview
		}
	}
	_, err = pg.PublishOperationPolicy(t.Context(), manager, store.OperationPolicyUpdate{
		ExpectedVersion: policy.Policy.Version, IdempotencyKey: uuid.NewString(), Reason: "synthetic R2 carrier",
		Defaults: policy.Policy.Defaults, Rules: policy.Policy.Rules, Sets: policy.Policy.Sets,
	})
	if err != nil {
		t.Fatal(err)
	}
	const checkerID = "step5b-r2-checker"
	if err := pg.CreateUser(store.User{ID: checkerID, Username: checkerID, Role: "viewer", ScopeMode: store.ScopeGlobal}); err != nil {
		t.Fatal(err)
	}
	grantJarvisFixtureRole(t, db, checkerID, "", "", "device.read", "operation.reboot.review.decide", store.RBACActionDraftApprove)
	reviewer := credential(checkerID)

	conn := carrierFixtureMTLSClient(t, srv, id)
	stream, stop := carrierOpenFixtureStream(t, conn, id)
	defer stop()
	actor, thread, draft := carrierDraftFixtureFreeze(t, db, pg, srv, id)
	submit, err := carrierConfirmFrozen(t, pg, srv, actor, thread, draft)
	if err != nil || submit.RequestID == "" || submit.State != "AWAITING_APPROVAL" || submit.CommandID != "" {
		t.Fatalf("R2 submit: %+v, %v", submit, err)
	}
	w1aPGAssert(t, db, "R2 and submit receipt freeze in the work order transaction without effect",
		`SELECT d.risk='R2' AND d.state='AWAITING_APPROVAL' AND d.expires_at=q.review_expires_at
		AND d.expires_at = d.frozen_at+interval '30 minutes'
		AND d.proposal_expires_at <= d.expires_at+interval '2 minutes'
		AND r.operation='submit_review' AND r.command_id IS NULL
		AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=q.id)
		AND NOT EXISTS(SELECT FROM jarvis.recovery_dispatches WHERE device_id=d.requested_target_id)
		FROM ops.operation_requests q JOIN jarvis.action_drafts d ON d.operation_request_id=q.id
		JOIN jarvis.action_draft_receipts r ON r.draft_id=d.id WHERE q.id=$1`, submit.RequestID)
	details, err := pg.ReadOperation(t.Context(), reviewer, submit.RequestID, "agent_draft")
	if err != nil || details.AgentDraft == nil || details.AgentDraft.Risk != "R2" ||
		details.AgentDraft.SnapshotSHA256 == draft.SnapshotSHA256 {
		t.Fatalf("request-scoped R2 preview did not return the new frozen original: %+v %v", details.AgentDraft, err)
	}
	maker := store.RBACManagementActor{ActorUserID: actor.UserID}
	makerDigest, err := hex.DecodeString(actor.SessionSHA)
	if err != nil {
		t.Fatal(err)
	}
	copy(maker.SessionDigest[:], makerDigest)
	mutation := store.OperationMutation{ExpectedRevision: details.Receipt.Revision, SnapshotSHA256: details.Receipt.SnapshotSHA256,
		IdempotencyKey: uuid.NewString(), Reason: "checked frozen R2", Source: "agent_draft"}
	stale := mutation
	stale.ExpectedRevision++
	if _, err := pg.MutateOperation(t.Context(), maker, submit.RequestID, "approve", stale); !errors.Is(err, store.ErrOperationSelfApproval) {
		t.Fatalf("R2 self approval checked after revision: %v", err)
	}
	approved, err := pg.MutateOperation(t.Context(), reviewer, submit.RequestID, "approve", mutation)
	if err != nil || approved.State != "queued" {
		t.Fatalf("R2 approve: %+v, %v", approved, err)
	}
	replay, err := pg.MutateOperation(t.Context(), reviewer, submit.RequestID, "approve", mutation)
	if err != nil || replay.ID != approved.ID || replay.State != approved.State || replay.Revision != approved.Revision ||
		replay.SnapshotSHA256 != approved.SnapshotSHA256 || !replay.ReviewExpiresAt.Equal(approved.ReviewExpiresAt) ||
		!replay.DispatchExpiresAt.Equal(approved.DispatchExpiresAt) {
		t.Fatalf("R2 approval replay: %+v, %v", replay, err)
	}
	command, err := stream.Recv()
	if err != nil || command.GetDeviceId() != id || command.GetPayloadJson() != store.JarvisRebootPayload {
		t.Fatalf("R2 mTLS carrier admitted:%+v, %v", command, err)
	}
	w1aPGAssert(t, db, "R2 approval binds the original initiator, distinct reviewer, actual dispatch and one claimed permit",
		`SELECT count(*)=1 AND bool_and(a.decider_user_id=$3 AND j.created_by=$4 AND j.approved_by=$3
		  AND h.dispatcher_id=$4 AND h.state='EFFECT_UNKNOWN' AND p.state='claimed'
		  AND f.operation_request_id=a.request_id AND f.command_id=$2)
		FROM ops.operation_decisions a JOIN jarvis.action_draft_receipts f ON f.operation_request_id=a.request_id
		JOIN jarvis.recovery_dispatches h ON h.command_id=f.command_id JOIN jarvis.recovery_jobs j ON j.id=h.job_id
		JOIN ops.operation_domain_bindings b ON b.request_id=a.request_id AND b.recovery_command_id=h.command_id
		JOIN ops.operation_permits p ON p.request_id=b.request_id AND p.device_id=h.device_id
		WHERE a.request_id=$1 AND f.operation='approve'`, submit.RequestID, command.GetCommandId(), reviewer.ActorUserID, actor.UserID)
	t.Log("STEP5B_REBOOT_R2_REAL_MTLS")
	stop()
	verifyR2OperationDeadline(t, db, srv, reviewer)
}

// Scope the fake wall clock to this disposable test database. R2's
// security-definer routines use pg_catalog by design; public schema aliases
// would only exercise the application-side branch and miss the CAS.
func verifyR2OperationDeadline(t *testing.T, db *sql.DB, srv *Server, reviewer store.RBACManagementActor) {
	t.Helper()
	w1aPGExec(t, db, `ALTER FUNCTION pg_catalog.clock_timestamp() RENAME TO devlab_step5b_clock_original;
		CREATE FUNCTION pg_catalog.clock_timestamp() RETURNS timestamptz
		LANGUAGE sql VOLATILE SET search_path=pg_catalog AS $$ SELECT COALESCE(
		  NULLIF(current_setting('devlab.step5b_review_clock',true),'')::timestamptz,
		  pg_catalog.devlab_step5b_clock_original()) $$`)
	// A fresh backend must compile the migration trigger expressions after
	// the rename. The preceding mTLS run already compiled old function OIDs.
	app, err := sql.Open("postgres", pgtest.RoleDSN(t, db, "deviceops_app"))
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	app.SetMaxOpenConns(1)
	pg := store.NewPGStore(app)
	setClock := func(t *testing.T, id string, instant time.Time) {
		t.Helper()
		value := ""
		if !instant.IsZero() {
			value = instant.UTC().Format(time.RFC3339Nano)
			w1aPGExec(t, db, `UPDATE fleet.devices SET last_heartbeat=$2,capabilities_received_at=$2 WHERE id=$1`, id, instant)
			w1aPGExec(t, db, `UPDATE jarvis.action_draft_online_leases SET expires_at=$2::timestamptz+interval '20 seconds'
				WHERE device_id=$1`, id, instant)
		}
		w1aPGExec(t, app, `SELECT set_config('devlab.step5b_review_clock',$1,false)`, value)
		if !instant.IsZero() {
			w1aPGAssert(t, app, "R2 transaction clock reached the requested instant",
				`SELECT pg_catalog.clock_timestamp()=$1`, instant)
		}
	}
	for _, tc := range []struct {
		name   string
		offset time.Duration
		state  string
	}{
		{"after_R1_cutoff_before_R2_boundary", -time.Second, "queued"},
		{"exact_R2_boundary", 0, "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := "step5b-r2-clock-" + uuid.NewString()
			setClock(t, id, time.Time{})
			defer setClock(t, id, time.Time{})
			carrierDraftFixtureDevice(t, db, id)
			if leased, err := pg.OpenJarvisRebootStream(t.Context(), id, carrierFixtureToken, uuid.NewString()); err != nil || !leased {
				t.Fatalf("R2 fixture lease: %v %v", leased, err)
			}
			maker, thread, source := carrierDraftFixtureFreeze(t, db, pg, srv, id)
			pending, err := carrierConfirmFrozen(t, pg, srv, maker, thread, source)
			if err != nil || pending.State != "AWAITING_APPROVAL" {
				t.Fatalf("R2 fixture submit: %+v %v", pending, err)
			}
			view, err := pg.ReadOperation(t.Context(), reviewer, pending.RequestID, "agent_draft")
			if err != nil {
				t.Fatal(err)
			}
			q := view.Receipt.ReviewExpiresAt.Add(tc.offset)
			if !q.After(source.ExpiresAt) {
				t.Fatal("fixture failed to advance past the original R1 deadline")
			}
			setClock(t, id, q)
			result, err := pg.MutateOperation(t.Context(), reviewer, pending.RequestID, "approve", store.OperationMutation{
				ExpectedRevision: view.Receipt.Revision, SnapshotSHA256: view.Receipt.SnapshotSHA256,
				IdempotencyKey: uuid.NewString(), Reason: "synthetic clock boundary", Source: "agent_draft",
			})
			if err != nil || result.State != tc.state {
				t.Fatalf("R2 at deadline %s: %+v %v", tc.offset, result, err)
			}
			if tc.state == "expired" {
				w1aPGAssert(t, db, "R2 expiry closes the Draft and creates no device work",
					`SELECT state='EXPIRED' AND used_at IS NULL
					 AND NOT EXISTS(SELECT FROM ops.operation_decisions WHERE request_id=$1)
					 AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1)
					 AND NOT EXISTS(SELECT FROM jarvis.recovery_dispatches WHERE device_id=$2)
					 FROM jarvis.action_drafts WHERE operation_request_id=$1`, pending.RequestID, id)
			}
		})
	}
}

func TestOperationReviewControlledRebootSelfConfirmPG(t *testing.T) {
	db, _, pg, srv := carrierDraftFixturePG(t)
	const id = "step5b-r1-self-confirm"
	carrierDraftFixtureDevice(t, db, id)
	carrierDraftFixtureGate(t, db)
	manager := store.RBACManagementActor{ActorUserID: store.RBACProtectedUserID}
	digest := hashDashboardAuthToken(uuid.NewString())
	key, err := hex.DecodeString(digest)
	if err != nil {
		t.Fatal(err)
	}
	copy(manager.SessionDigest[:], key)
	w1aPGExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES($1,$2,clock_timestamp()+interval '1 hour',1,$3,'browser')`, digest, manager.ActorUserID, uuid.NewString())
	policy, err := pg.ReadOperationPolicy(t.Context(), manager, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i := range policy.Policy.Defaults {
		if policy.Policy.Defaults[i].Kind == store.OperationReboot {
			policy.Policy.Defaults[i].Mode = store.OperationSelfConfirm
		}
	}
	_, err = pg.PublishOperationPolicy(t.Context(), manager, store.OperationPolicyUpdate{
		ExpectedVersion: policy.Policy.Version, IdempotencyKey: uuid.NewString(), Reason: "synthetic R1 single-person mode",
		Defaults: policy.Policy.Defaults, Rules: policy.Policy.Rules, Sets: policy.Policy.Sets,
	})
	if err != nil {
		t.Fatal(err)
	}
	conn := carrierFixtureMTLSClient(t, srv, id)
	stream, stop := carrierOpenFixtureStream(t, conn, id)
	defer stop()
	actor, thread, draft := carrierDraftFixtureFreeze(t, db, pg, srv, id)
	out, err := carrierConfirmFrozen(t, pg, srv, actor, thread, draft)
	if err != nil || out.RequestID == "" || out.State != "AWAITING_CONFIRMATION" || out.CommandID != "" {
		t.Fatalf("R1 submission: %+v, %v", out, err)
	}
	w1aPGAssert(t, db, "pending R1 has no reservation or dispatch", `SELECT
	  NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1)
	  AND NOT EXISTS(SELECT FROM jarvis.recovery_dispatches WHERE device_id=$2)`, out.RequestID, id)
	maker := store.RBACManagementActor{ActorUserID: actor.UserID}
	session, err := hex.DecodeString(actor.SessionSHA)
	if err != nil {
		t.Fatal(err)
	}
	copy(maker.SessionDigest[:], session)
	view, err := pg.ReadOperation(t.Context(), maker, out.RequestID, "agent_draft")
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := pg.MutateOperation(t.Context(), maker, out.RequestID, "confirm", store.OperationMutation{
		ExpectedRevision: view.Receipt.Revision, SnapshotSHA256: view.Receipt.SnapshotSHA256,
		IdempotencyKey: uuid.NewString(), Reason: "synthetic re-confirmed R1", Source: "agent_draft",
	})
	if err != nil || confirmed.State != "queued" {
		t.Fatalf("R1 explicit confirmation: %+v %v", confirmed, err)
	}
	cmd, err := stream.Recv()
	if err != nil || cmd.GetDeviceId() != id || cmd.GetPayloadJson() != store.JarvisRebootPayload {
		t.Fatalf("R1 approved effect on intended stream: %+v, %v", cmd, err)
	}
	w1aPGAssert(t, db, "R1 self confirmation uses same original actor / session, one claimed permit and no R2 approval",
		`SELECT count(*)=1 AND bool_and(r.source='agent_draft' AND r.verb='reboot.controlled'
			AND r.effective_mode='self_confirm' AND a.decider_user_id=r.initiator_user_id
			AND a.decider_session_id=r.initiator_session_id AND a.decision='approve'
			AND p.state='claimed' AND b.recovery_command_id=$2)
		FROM ops.operation_requests r JOIN ops.operation_decisions a ON a.request_id=r.id
		JOIN ops.operation_permits p ON p.request_id=r.id
		JOIN ops.operation_domain_bindings b ON b.request_id=r.id AND b.recovery_command_id IS NOT NULL
		WHERE r.id=$1`, out.RequestID, cmd.GetCommandId())
}
