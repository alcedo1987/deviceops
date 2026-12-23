//go:build integration

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

const carrierDraftActorID = "carrier-draft-admin"
const carrierGateStatement = `SELECT jarvis.set_action_draft_gate(true,$1)`

func TestJarvisActionDraftCarrierClaimPostgres(t *testing.T) {
	db, app, pg, srv := carrierDraftFixturePG(t)
	carrier := &jarvisRecoveryCarrier{srv: srv, pg: pg}
	var pid int
	if err := app.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	t.Run("mTLS claim disconnect and signed health", func(t *testing.T) {
		const id = "carrier-draft-mtls"
		carrierDraftFixtureDevice(t, db, id)
		conn := carrierFixtureMTLSClient(t, srv, id)
		stream, stop := carrierOpenFixtureStream(t, conn, id)
		carrierDraftFixtureGate(t, db)
		receipt, _ := carrierDraftFixtureConfirm(t, db, pg, srv, id)
		if _, err := pg.ReserveJarvisReboot(t.Context(), receipt.RecoveryJobID, id, carrierFixtureToken); !errors.Is(err, store.ErrJarvisConflict) {
			t.Fatalf("native reservation path admitted Draft: %v", err)
		}
		command, err := stream.Recv()
		if err != nil || command.GetCommandId() != receipt.CommandID || command.GetDeviceId() != id ||
			command.GetCommandType() != "reboot" || command.GetPayloadJson() != store.JarvisRebootPayload {
			t.Fatalf("Draft recovery carrier envelope: %v %v", command, err)
		}
		stop()
		w1aPGExec(t, db, carrierGateStatement, false)
		stored, err := pg.GetJarvisReboot(t.Context(), receipt.RecoveryJobID)
		if err != nil || stored.State != "EFFECT_UNKNOWN" || stored.ReservedAt == nil || stored.CommandID != receipt.CommandID {
			t.Fatalf("disconnect and gate closure changed committed reservation: %+v %v", stored, err)
		}
		ctx, cancel := carrierFixtureCredential(t, id)
		defer cancel()
		result := &v1.CommandResult{DeviceId: id, CommandId: receipt.CommandID, Status: "scheduled"}
		for range 2 {
			ack, err := v1.NewDeviceServiceClient(conn).ReportCommandResult(ctx, result)
			if err != nil || !ack.GetAccepted() {
				t.Fatalf("duplicate receipt for reserved command: %v %v", ack, err)
			}
		}
		public, private, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		err = pg.PutJarvisSigner(ctx, store.JarvisSigner{Track: store.JarvisRecoveryObserverTrack, KeyID: "fixture-health",
			PublicKey: public, Purpose: "observer", ValidFrom: time.Now().Add(-time.Hour), ValidUntil: time.Now().Add(time.Hour)}, carrierDraftActorID)
		if err != nil {
			t.Fatal(err)
		}
		original := jarvisTestJSON(t, jarvisFixtureHealth(stored))
		signature := ed25519.Sign(private, append([]byte(store.JarvisRecoveryHealthDomain), original...))
		verifyDigest := strings.Repeat("a", 64)
		if err := pg.CreateToken(store.AuthToken{TokenHash: verifyDigest, UserID: store.RBACProtectedUserID,
			ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		w1aPGExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1, emergency_read_only=true WHERE id=1`)
		defer w1aPGExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1, emergency_read_only=false WHERE id=1`)
		verified, err := pg.VerifyHumanJarvisRebootHealth(ctx, receipt.RecoveryJobID, original, signature,
			store.RBACProtectedUserID, verifyDigest)
		if err != nil || verified.State != "VERIFIED" || verified.CommandID != receipt.CommandID {
			t.Fatalf("signed health after closure: %+v %v", verified, err)
		}
		w1aPGAssert(t, db, "receipt keeps the original command and generation", `SELECT gate_generation=$2 AND command_id=$3
			FROM jarvis.action_draft_receipts WHERE draft_id=$1`, receipt.DraftID, receipt.GateGeneration, receipt.CommandID)
	})

	for _, kind := range []string{"gate close and reopen", "unrelated authority version", "related regrant", "emergency read only", "logout", "lease takeover", "device capability", "enrollment generation"} {
		t.Run(kind+" wins before reservation", func(t *testing.T) {
			id := "carrier-draft-" + uuid.NewString()
			carrierDraftFixtureDevice(t, db, id)
			carrierDraftFixtureGate(t, db)
			oldStream := uuid.NewString()
			if leased, err := pg.OpenJarvisRebootStream(t.Context(), id, carrierFixtureToken, oldStream); err != nil || !leased {
				t.Fatalf("establish lease: %v %v", leased, err)
			}
			receipt, actor := carrierDraftFixtureConfirm(t, db, pg, srv, id)
			tx, err := db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			var blocker int
			if err := tx.QueryRowContext(t.Context(), `SELECT pg_backend_pid()`).Scan(&blocker); err != nil {
				t.Fatal(err)
			}
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := tx.ExecContext(t.Context(), query, args...); err != nil {
					t.Fatal(err)
				}
			}
			var newStream string
			switch kind {
			case "gate close and reopen":
				exec(carrierGateStatement, false)
				exec(carrierGateStatement, true)
			case "unrelated authority version":
				exec(`SELECT pg_advisory_xact_lock(x'44564f5053303031'::bigint)`)
				exec(`UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
			case "related regrant":
				exec(`SELECT pg_advisory_xact_lock(x'44564f5053303031'::bigint)`)
				exec(`DELETE FROM iam.rbac_role_actions WHERE action='device.reboot'
					AND role_id IN (SELECT role_id FROM iam.rbac_bindings WHERE user_id=$1)`, actor.UserID)
				exec(`INSERT INTO iam.rbac_role_actions(role_id,action)
					SELECT role_id,'device.reboot' FROM iam.rbac_bindings WHERE user_id=$1`, actor.UserID)
				exec(`UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
			case "emergency read only":
				exec(`SELECT pg_advisory_xact_lock(x'44564f5053303031'::bigint)`)
				exec(`UPDATE iam.rbac_authority SET authz_version=authz_version+1, emergency_read_only=true WHERE id=1`)
				defer w1aPGExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1, emergency_read_only=false WHERE id=1`)
			case "logout":
				exec(`DELETE FROM iam.auth_tokens WHERE token_hash=$1`, actor.SessionSHA)
			case "lease takeover":
				newStream = uuid.NewString()
				exec(`SELECT jarvis.open_action_draft_online_lease($1,$2,$3)`, id, newStream, carrierFixtureToken)
			case "device capability":
				exec(`UPDATE fleet.devices SET capabilities='{}' WHERE id=$1`, id)
			case "enrollment generation":
				exec(`UPDATE fleet.device_enrollments SET approved_at=approved_at+interval '1 second' WHERE device_id=$1`, id)
			}
			type result struct {
				claim *store.JarvisReboot
				err   error
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan result, 1)
			go func() {
				claim, err := carrier.reserve(ctx, id, carrierFixtureToken, oldStream)
				done <- result{claim, err}
			}()
			carrierAwaitBlocked(t, ctx, db, pid, blocker)
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			got := <-done
			if kind == "unrelated authority version" {
				if got.claim == nil || got.claim.CommandID != receipt.CommandID || got.err != nil {
					t.Fatalf("unrelated authorization version stopped a valid claim: %+v %v", got.claim, got.err)
				}
				return
			}
			if got.claim != nil || got.err != nil {
				t.Fatalf("winning %s allowed reservation: %+v %v", kind, got.claim, got.err)
			}
			w1aPGAssert(t, db, "winning mutation leaves dispatch unreserved", `SELECT state='QUEUED' AND reserved_at IS NULL
				FROM jarvis.recovery_dispatches WHERE job_id=$1`, receipt.RecoveryJobID)
			if newStream != "" {
				got, err := carrier.reserve(ctx, id, carrierFixtureToken, newStream)
				if err != nil || got == nil || got.CommandID != receipt.CommandID || got.State != "EFFECT_UNKNOWN" {
					t.Fatalf("current stream could not claim: %+v %v", got, err)
				}
			}
		})
	}
}

func TestJarvisActionDraftCarrierDeadlinesPostgres(t *testing.T) {
	db, app, pg, srv := carrierDraftFixturePG(t)
	carrier := &jarvisRecoveryCarrier{srv: srv, pg: pg}
	w1aPGExec(t, db, `CREATE SCHEMA carrier_fixture_clock`)
	w1aPGExec(t, db, `CREATE FUNCTION carrier_fixture_clock.clock_timestamp() RETURNS timestamptz
		LANGUAGE sql VOLATILE AS $$ SELECT COALESCE(NULLIF(current_setting('devlab.carrier_clock',true),'')::timestamptz,
		pg_catalog.clock_timestamp()) $$`)
	w1aPGExec(t, db, `GRANT USAGE ON SCHEMA carrier_fixture_clock TO deviceops_app`)
	// Only this fixture's single app session resolves the test clock. The
	// owner and SECURITY DEFINER functions still use pg_catalog's clock.
	w1aPGExec(t, app, `SET search_path=carrier_fixture_clock,pg_catalog,public`)
	carrierDraftFixtureGate(t, db)
	setClock := func(t *testing.T, id string, when time.Time) {
		t.Helper()
		w1aPGExec(t, app, `SELECT set_config('devlab.carrier_clock',$1,false)`, when.UTC().Format(time.RFC3339Nano))
		w1aPGAssert(t, app, "fixture app clock reached the intended instant", `SELECT clock_timestamp()=$1`, when)
		w1aPGExec(t, db, `UPDATE fleet.devices SET last_heartbeat=$2,capabilities_received_at=$2 WHERE id=$1`, id, when)
	}
	prepare := func(t *testing.T, age time.Duration) (string, string, time.Time, store.JarvisAgentActor, string, store.JarvisActionDraft) {
		t.Helper()
		id, generation := "carrier-clock-"+uuid.NewString(), uuid.NewString()
		carrierDraftFixtureDevice(t, db, id)
		if leased, err := pg.OpenJarvisRebootStream(t.Context(), id, carrierFixtureToken, generation); err != nil || !leased {
			t.Fatalf("establish lease: %v %v", leased, err)
		}
		var q time.Time
		if err := db.QueryRowContext(t.Context(), `SELECT clock_timestamp()`).Scan(&q); err != nil {
			t.Fatal(err)
		}
		setClock(t, id, q.Add(-age))
		actor, thread, draft := carrierDraftFixtureFreeze(t, db, pg, srv, id)
		if !draft.FrozenAt.Add(age).Equal(q) {
			t.Fatalf("fixture did not freeze at the exact requested offset: %v vs %v", draft.FrozenAt, q)
		}
		setClock(t, id, q)
		return id, generation, q, actor, thread, draft
	}
	t.Run("full queue window and claim after confirm deadline", func(t *testing.T) {
		id, generation, q, actor, thread, draft := prepare(t, 4*time.Minute+55*time.Second)
		receipt, err := carrierConfirmFrozen(t, pg, srv, actor, thread, draft)
		if err != nil || !receipt.QueuedAt.Equal(q) || !receipt.DispatchExpiresAt.Equal(q.Add(120*time.Second)) ||
			!receipt.DispatchExpiresAt.Equal(draft.FrozenAt.Add(6*time.Minute+55*time.Second)) {
			t.Fatalf("dual deadlines at Q=T0+4m55s: %+v %v", receipt, err)
		}
		claimAt := draft.FrozenAt.Add(6 * time.Minute)
		setClock(t, id, claimAt)
		w1aPGExec(t, db, `UPDATE jarvis.action_draft_online_leases SET expires_at=$2::timestamptz+interval '10 seconds' WHERE device_id=$1`, id, claimAt)
		got, err := carrier.reserve(t.Context(), id, carrierFixtureToken, generation)
		if err != nil || got == nil || got.ReservedAt == nil || !got.ReservedAt.Equal(claimAt) || got.CommandID != receipt.CommandID {
			t.Fatalf("carrier could not claim after the draft deadline and within the dispatch window: %+v %v", got, err)
		}
	})
	t.Run("unconfirmed exact deadline", func(t *testing.T) {
		_, _, q, actor, thread, draft := prepare(t, 5*time.Minute)
		if _, err := carrierConfirmFrozen(t, pg, srv, actor, thread, draft); !errors.Is(err, store.ErrJarvisDraftExpired) {
			t.Fatalf("Q=T0+5m returned %v", err)
		}
		w1aPGAssert(t, db, "unconfirmed original expires without dispatch", `SELECT state='EXPIRED' AND used_at IS NULL AND expires_at=$2
			AND NOT EXISTS (SELECT FROM jarvis.action_draft_receipts r WHERE r.draft_id=d.id)
			AND NOT EXISTS (SELECT FROM jarvis.recovery_dispatches r WHERE r.device_id=d.requested_target_id)
			FROM jarvis.action_drafts d WHERE id=$1`, draft.ID, q)
	})
	t.Run("last two seconds", func(t *testing.T) {
		id, generation, _, actor, thread, draft := prepare(t, 4*time.Minute+55*time.Second)
		receipt, err := carrierConfirmFrozen(t, pg, srv, actor, thread, draft)
		if err != nil {
			t.Fatal(err)
		}
		claimAt := receipt.DispatchExpiresAt.Add(-2 * time.Second)
		setClock(t, id, claimAt)
		w1aPGExec(t, db, `UPDATE jarvis.action_draft_online_leases SET expires_at=$2::timestamptz+interval '10 seconds' WHERE device_id=$1`, id, claimAt)
		if got, err := carrier.reserve(t.Context(), id, carrierFixtureToken, generation); err != nil || got != nil {
			t.Fatalf("carrier claimed during the final two seconds: %+v %v", got, err)
		}
		w1aPGAssert(t, db, "final appointment guard blocked the CAS", `SELECT reserved_at IS NULL AND state='QUEUED'
			FROM jarvis.recovery_dispatches WHERE job_id=$1`, receipt.RecoveryJobID)
	})
}

func carrierDraftFixturePG(t *testing.T) (*sql.DB, *sql.DB, *store.PGStore, *Server) {
	t.Helper()
	db, app, pg := carrierFixturePG(t)
	if err := pg.CreateUser(store.User{ID: carrierDraftActorID, Username: carrierDraftActorID, Role: "admin", ScopeMode: store.ScopeGlobal}); err != nil {
		t.Fatal(err)
	}
	if err := store.SeedData(app); err != nil {
		t.Fatal(err)
	}
	w1aPGExec(t, db, `UPDATE fleet.label_keys SET controlled=true WHERE key='region'`)
	w1aPGExec(t, db, `INSERT INTO fleet.label_values(key,value) VALUES('region','east') ON CONFLICT DO NOTHING`)
	w1aPGExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions)
		VALUES ('carrier-project','Synthetic carrier project',ARRAY['region'])`)
	srv := NewServer(pg, nil, "")
	srv.EnableUnifiedDashboard()
	srv.jarvisActionDraft = &jarvisActionDraftFeature{key: [32]byte{1}}
	grantJarvisFixtureRole(t, db, carrierDraftActorID, "", "", "device.read", "device.reboot",
		"agent.thread.read", "agent.thread.write", store.RBACActionDraftCreate, store.RBACActionDraftRead,
		store.RBACActionDraftConfirm, store.RBACActionDraftCancel, "operation.reboot.draft.create")
	return db, app, pg, srv
}

func carrierDraftFixtureDevice(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	carrierFixtureDevice(t, db, id)
	const path = `[{"key":"region","value":"east"}]`
	w1aPGExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
		VALUES ('carrier-project',$1,$2) ON CONFLICT DO NOTHING`,
		store.OrganizationNodeID("carrier-project", []store.LabelValue{{Key: "region", Value: "east"}}), path)
	w1aPGExec(t, db, `UPDATE fleet.device_enrollments SET target_org_project_id='carrier-project', target_org_labels=$2 WHERE device_id=$1`, id, path)
	w1aPGExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES ($1,'region','east')`, id)
}

func carrierDraftFixtureGate(t *testing.T, db *sql.DB) {
	t.Helper()
	w1aPGExec(t, db, carrierGateStatement, true)
}

func carrierDraftFixtureConfirm(t *testing.T, db *sql.DB, pg *store.PGStore, srv *Server, id string) (store.JarvisDraftReceipt, store.JarvisAgentActor) {
	t.Helper()
	actor, thread, draft := carrierDraftFixtureFreeze(t, db, pg, srv, id)
	receipt, err := carrierConfirmFrozen(t, pg, srv, actor, thread, draft)
	if err != nil || receipt.RecoveryJobID == "" {
		t.Fatalf("confirm carrier fixture draft: %+v %v", receipt, err)
	}
	return receipt, actor
}

func carrierDraftFixtureFreeze(t *testing.T, db *sql.DB, pg *store.PGStore, srv *Server, id string) (store.JarvisAgentActor, string, store.JarvisActionDraft) {
	t.Helper()
	ctx := t.Context()
	digest := sha256.Sum256([]byte(uuid.NewString()))
	actor := store.JarvisAgentActor{UserID: carrierDraftActorID, SessionSHA: hex.EncodeToString(digest[:])}
	w1aPGExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES ($1,$2,clock_timestamp()+interval '1 hour',1,$3,'browser')`, actor.SessionSHA, actor.UserID, uuid.NewString())
	thread, err := pg.CreateJarvisAgentThread(ctx, actor, uuid.NewString(), "synthetic carrier fixture")
	if err != nil {
		t.Fatal(err)
	}
	access := srv.jarvisActionDraft.access(actor, store.RBACActionDraftCreate)
	draft, created, err := pg.ReserveJarvisActionDraft(ctx, access, thread.ID, store.JarvisActionDraftRequest{
		RequestID: uuid.NewString(), TargetID: id, RequestSHA256: sha256.Sum256([]byte(id)),
	})
	if err != nil || !created {
		t.Fatalf("reserve carrier fixture draft: %v %v", created, err)
	}
	draft, err = pg.FreezeJarvisActionDraft(ctx, access, thread.ID, draft.ID)
	if err != nil {
		t.Fatal(err)
	}
	return actor, thread.ID, draft
}

func carrierConfirmFrozen(t *testing.T, pg *store.PGStore, srv *Server, actor store.JarvisAgentActor, thread string, draft store.JarvisActionDraft) (store.JarvisDraftReceipt, error) {
	t.Helper()
	return pg.ConfirmJarvisActionDraft(t.Context(), srv.jarvisActionDraft.access(actor, store.RBACActionDraftConfirm),
		srv.jarvisActionDraft.access(actor, store.RBACActionDraftRead), thread, draft.ID,
		store.JarvisDraftConfirmation{Key: uuid.NewString(), SnapshotSHA256: draft.SnapshotSHA256,
			ProposalSHA256: draft.ProposalSHA256, RequestSHA256: sha256.Sum256([]byte(draft.ID)),
			VerifyPreview: func(store.JarvisActionDraft, time.Time) error { return nil },
		})
}
