//go:build integration

package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store/migrations"
	"github.com/google/uuid"
)

func TestJarvisActionDraftHandoffMigrationPG(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		db := pgtest.OpenUnmigrated(t)
		applyAndRepeatJarvisDraftMigration(t, db)
		assertJarvisDraftACL(t, db)
		assertJarvisHandoffMigrationACL(t, db)
		assertJarvisHandoffGate(t, db)
		assertJarvisHandoffLeases(t, db)
	})
	t.Run("lease_takeover_waits_for_claim_lock", func(t *testing.T) {
		assertJarvisHandoffLeaseTakeover(t, pgtest.Open(t))
	})
	t.Run("upgrade_010", func(t *testing.T) {
		db := pgtest.OpenUnmigrated(t)
		installJarvisDraftMigrationBaseline(t, db, 10)
		prior := jarvisDraftMigrationLedger(t, db, 10)
		applyAndRepeatJarvisDraftMigration(t, db)
		if jarvisDraftMigrationLedger(t, db, 10) != prior {
			t.Fatal("upgrade rewrote the 010 ledger")
		}
	})
	t.Run("upgrade_011", func(t *testing.T) {
		db := pgtest.OpenUnmigrated(t)
		installJarvisDraftMigrationBaseline(t, db, 11)
		prior := jarvisDraftMigrationLedger(t, db, 11)
		if err := migrations.Verify(t.Context(), db); err == nil || !strings.Contains(err.Error(), "pending schema migration 012_jarvis_action_draft_handoff.sql") {
			t.Fatalf("expected pending migration 012, got %v", err)
		}
		migrationExec(t, db, `UPDATE jarvis.action_draft_runtime_gate
			SET preview_enabled=true,handoff_enabled=true,approval_proof_ref=$1 WHERE action='controlled_reboot'`, uuid.NewString())
		if err := migrations.Apply(t.Context(), db); err != nil {
			t.Fatal(err)
		}
		if err := migrations.Verify(t.Context(), db); err != nil {
			t.Fatal(err)
		}
		if jarvisDraftMigrationLedger(t, db, 11) != prior {
			t.Fatal("upgrade rewrote the 011 ledger")
		}
		migrationAssert(t, db, "013 closes the old preview and advances the gate", `SELECT
			NOT preview_enabled AND NOT handoff_enabled AND approval_proof_ref IS NULL AND generation=3
			FROM jarvis.action_draft_runtime_gate WHERE action='controlled_reboot'`)
		upgraded := jarvisDraftMigrationLedger(t, db, 15)
		if err := migrations.Apply(t.Context(), db); err != nil || jarvisDraftMigrationLedger(t, db, 15) != upgraded {
			t.Fatalf("repeat after 011 upgrade changed the ledger: %v", err)
		}
	})
}

func assertJarvisHandoffMigrationACL(t *testing.T, db *sql.DB) {
	t.Helper()
	migrationAssert(t, db, "reporting has no Draft function privileges", `SELECT NOT EXISTS (
		SELECT FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
		WHERE n.nspname='jarvis' AND p.proname LIKE '%action_draft%'
		AND has_function_privilege('deviceops_ro',p.oid,'EXECUTE'))`)
	migrationAssert(t, db, "013 proofs are an inaccessible historical ledger", `SELECT
		NOT has_table_privilege('deviceops_app','jarvis.action_draft_dual_proofs','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
		AND NOT has_table_privilege('deviceops_ro','jarvis.action_draft_dual_proofs','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')
		AND pg_get_userbyid(relowner)='deviceops_migrator'
		FROM pg_class WHERE oid='jarvis.action_draft_dual_proofs'::regclass`)
	app := jarvisDraftPGRole(t, db, "deviceops_app")
	for _, statement := range []string{
		`INSERT INTO jarvis.action_draft_dual_proofs DEFAULT VALUES`,
		`SELECT jarvis.set_action_draft_gate(true,false)`,
		`UPDATE jarvis.action_drafts SET used_at=clock_timestamp() WHERE FALSE`,
		`UPDATE jarvis.action_draft_online_leases SET expires_at=clock_timestamp() WHERE FALSE`,
	} {
		assertBatch0PermissionDenied(t, t.Context(), app, statement)
	}
	for _, statement := range []string{
		`UPDATE jarvis.action_draft_dual_proofs SET approved_by='other' WHERE FALSE`,
		`DELETE FROM jarvis.action_draft_dual_proofs WHERE FALSE`,
		`TRUNCATE jarvis.action_draft_dual_proofs, jarvis.action_draft_runtime_gate`,
	} {
		assertBatch0PermissionDenied(t, t.Context(), db, statement)
	}
}

func assertJarvisHandoffGate(t *testing.T, db *sql.DB) {
	t.Helper()
	const setGate = `SELECT jarvis.set_action_draft_gate($1,$2)`
	var initial int64
	if err := db.QueryRowContext(t.Context(), "SELECT generation FROM jarvis.action_draft_runtime_gate").Scan(&initial); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "old proof registration and setter are retired", `SELECT
		to_regprocedure('jarvis.register_action_draft_dual_proof(uuid,bigint,text,jsonb,text,timestamp with time zone)') IS NULL
		AND to_regprocedure('jarvis.set_action_draft_gate(boolean,boolean,uuid)') IS NULL`)
	assertMigrationPQError(t, db, "23514", "action_draft_runtime_gate_switch_check", setGate, false, true)
	migrationAssert(t, db, "preview and handoff open at the next generation", setGate+" = $3", true, true, initial+1)
	migrationAssert(t, db, "repeated configuration is a no-op", setGate+" = $3", true, true, initial+1)
	migrationExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	app := jarvisDraftPGRole(t, db, "deviceops_app")
	migrationAssert(t, app, "unrelated authorization version does not disable the gate", `SELECT
		generation=$1 AND preview_enabled AND handoff_enabled AND approval_proof_ref IS NULL
		FROM jarvis.lock_action_draft_gate()`, initial+1)
	tx, err := app.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := readJarvisDraftGate(t.Context(), tx, true)
	if rollbackErr := tx.Rollback(); rollbackErr != nil {
		t.Fatal(rollbackErr)
	}
	if err != nil || !gate.preview || !gate.handoff || gate.generation != initial+1 {
		t.Fatalf("runtime reads both switches after an unrelated authorization change: %+v, %v", gate, err)
	}
	migrationAssert(t, db, "handoff close advances the generation", setGate+" = $3", true, false, initial+2)
	migrationAssert(t, db, "reopening cannot reuse the old generation", setGate+" = $3", true, true, initial+3)
	assertMigrationPQError(t, db, "23514", "", `UPDATE jarvis.action_draft_runtime_gate SET generation=0`)
}

func assertJarvisHandoffLeases(t *testing.T, db *sql.DB) {
	t.Helper()
	app := jarvisDraftPGRole(t, db, "deviceops_app")
	const open = `SELECT jarvis.open_action_draft_online_lease($1,$2,$3)`
	const renew = `SELECT jarvis.renew_action_draft_online_lease($1,$2,$3)`
	const release = `SELECT jarvis.release_action_draft_online_lease($1,$2)`
	id, token := seedJarvisHandoffDevice(t, db)
	old, current := uuid.NewString(), uuid.NewString()
	migrationAssert(t, app, "mismatched token cannot install a lease", open+" = false", id, old, "wrong")
	migrationAssert(t, app, "first session may open and renew", open, id, old, token)
	migrationAssert(t, app, "first session may renew", renew, id, old, token)
	migrationAssert(t, app, "second session takes over", open, id, current, token)
	migrationAssert(t, app, "old stream cannot renew takeover", renew+" = false", id, old, token)
	migrationAssert(t, app, "old stream cannot release takeover", release+" = false", id, old)
	migrationAssert(t, app, "lease carries the new generation and enrollment", `SELECT l.stream_generation=$2 AND
		l.enrollment_id=e.id AND l.enrollment_generation=e.approved_at AND l.expires_at>clock_timestamp()
		AND l.expires_at<=clock_timestamp()+interval '15 seconds'
		FROM jarvis.lock_action_draft_online_lease($1) l JOIN fleet.device_enrollments e USING(device_id)`, id, current)
	migrationExec(t, db, `UPDATE fleet.device_enrollments SET approved_at=approved_at+interval '1 second' WHERE device_id=$1`, id)
	migrationAssert(t, app, "enrollment changes prevent renewal", renew+" = false", id, current, token)
	migrationAssert(t, app, "current stream may release its own lease", release, id, current)
	migrationAssert(t, app, "release removes only its current row", `SELECT NOT EXISTS (SELECT FROM jarvis.lock_action_draft_online_lease($1))`, id)
}

func assertJarvisHandoffLeaseTakeover(t *testing.T, db *sql.DB) {
	t.Helper()
	app := jarvisDraftPGRole(t, db, "deviceops_app")
	peer := jarvisDraftPGRole(t, db, "deviceops_app")
	id, token := seedJarvisHandoffDevice(t, db)
	old, replacement := uuid.NewString(), uuid.NewString()
	const open = `SELECT jarvis.open_action_draft_online_lease($1,$2,$3)`
	migrationAssert(t, app, "open first stream lease", open, id, old, token)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	reader, err := app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Rollback()
	var readerPID, writerPID int
	if err := reader.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM jarvis.lock_action_draft_online_lease($1)`, id).Scan(&readerPID); err != nil {
		t.Fatal(err)
	}
	writer, err := peer.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Rollback()
	if err := writer.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&writerPID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		var opened bool
		err := writer.QueryRowContext(ctx, open, id, replacement, token).Scan(&opened)
		if err == nil && !opened {
			err = ErrJarvisConflict
		}
		if err == nil {
			err = writer.Commit()
		}
		done <- err
	}()
	for {
		var blocked bool
		err := db.QueryRowContext(ctx, `SELECT $1::int=ANY(pg_blocking_pids($2))`, readerPID, writerPID).Scan(&blocked)
		if err != nil {
			t.Fatalf("observe stream takeover lock: %v", err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("replacement stream bypassed the held claim lock: %v", err)
		case <-ctx.Done():
			t.Fatal("stream takeover did not wait for the claim lock")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if err := reader.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, app, "old stream cannot remove replacement lease",
		`SELECT NOT jarvis.release_action_draft_online_lease($1,$2)`, id, old)
	migrationAssert(t, app, "replacement committed after the claim lock released",
		`SELECT stream_generation=$2 FROM jarvis.lock_action_draft_online_lease($1)`, id, replacement)
}

func seedJarvisHandoffDevice(t *testing.T, db *sql.DB) (id, token string) {
	t.Helper()
	const fixtureID, fixtureToken = "draft-handoff-domain-fixture", "synthetic-enrollment-token"
	migrationExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,token)
		VALUES($1,'Fixture','desktop','fixture','online',clock_timestamp(),'fixture','{}',clock_timestamp(),'{}',$2)`, fixtureID, fixtureToken)
	migrationExec(t, db, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES('fixture','fixture')`)
	migrationExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,
		status,short_code,device_token,approved_at) VALUES($1,'fixture','fixture','active','fixture',$2,clock_timestamp())`, fixtureID, fixtureToken)
	return fixtureID, fixtureToken
}

func TestJarvisActionDraftHandoffDomainPG(t *testing.T) {
	db := pgtest.Open(t)
	app := jarvisDraftPGRole(t, db, "deviceops_app")
	id, token := seedJarvisHandoffDevice(t, db)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tx, err := beginDeviceEffectTx(ctx, app)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := lockDeviceEffectRows(ctx, tx, []string{id}, true); err != nil {
		t.Fatal(err)
	}
	var t0 time.Time
	var pid int
	if err := tx.QueryRowContext(ctx, `SELECT clock_timestamp()-interval '6 minutes',pg_backend_pid()`).Scan(&t0, &pid); err != nil {
		t.Fatal(err)
	}
	q := t0.Add(4*time.Minute + 55*time.Second)
	draft := JarvisActionDraft{ID: uuid.NewString(), Action: JarvisDraftControlledReboot,
		Risk: "R1", SchemaVersion: 1, Target: JarvisActionDraftTarget{DeviceID: id}}
	if err := freezeJarvisDraftOriginals(&draft, t0); err != nil {
		t.Fatal(err)
	}
	original := draft.Proposal
	var proposal JarvisRecoveryProposal
	if err := json.Unmarshal(original, &proposal); err != nil {
		t.Fatal(err)
	}
	if _, err := handoffApprovedJarvisRecoveryTx(ctx, tx, draft, "fixture-user", "fixture-user", draft.ExpiresAt); !errors.Is(err, ErrJarvisConflict) {
		t.Fatalf("handoff at the Draft expiry was not rejected: %v", err)
	}
	job, err := handoffApprovedJarvisRecoveryTx(ctx, tx, draft, "fixture-user", "fixture-user", q)
	if err != nil {
		t.Fatal(err)
	}
	if job.ID != proposal.ID || !bytes.Equal(job.Proposal, original) || job.SHA256 != draft.ProposalSHA256 ||
		!job.ExpiresAt.Equal(t0.Add(7*time.Minute)) || job.ApprovedAt == nil || !job.ApprovedAt.Equal(q) || job.ApprovedBy != "fixture-user" {
		t.Fatalf("domain job diverged from frozen original: %+v", job)
	}
	dispatch, err := queueJarvisRebootTx(ctx, tx, job, token, "fixture-user", jarvisDigest([]byte("synthetic-session")), q)
	if err != nil {
		t.Fatal(err)
	}
	if !dispatch.QueuedAt.Equal(q) || !dispatch.ExpiresAt.Equal(q.Add(2*time.Minute)) ||
		!dispatch.ExpiresAt.Equal(t0.Add(6*time.Minute+55*time.Second)) {
		t.Fatalf("dispatch has a shorter time window: %+v", dispatch)
	}
	if _, err = reserveJarvisRebootTx(ctx, tx, job.ID, id, token, t0.Add(6*time.Minute)); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expired live claim deadline remained eligible: %v", err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jarvis.recovery_dispatches
		SET expires_at=clock_timestamp()+interval '2 seconds' WHERE job_id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = reserveJarvisRebootTx(ctx, tx, job.ID, id, token); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("final two-second window remained eligible: %v", err)
	}
	if _, err = tx.ExecContext(ctx, `UPDATE jarvis.recovery_dispatches SET expires_at=$2 WHERE job_id=$1`, job.ID, dispatch.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	claim, err := reserveJarvisRebootTx(ctx, tx, job.ID, id, token)
	if err != nil || claim.State != "EFFECT_UNKNOWN" || claim.CommandID != dispatch.CommandID || claim.ReservedAt == nil ||
		claim.ReservedAt.Before(t0.Add(6*time.Minute)) || !claim.ReservedAt.Before(dispatch.ExpiresAt) {
		t.Fatalf("reservation around T0+6m: %+v, %v", claim, err)
	}
	var finalPID int
	if err := tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&finalPID); err != nil || pid != finalPID {
		t.Fatalf("domain handoff and reservation did not reuse one connection: %d, %d, %v", pid, finalPID, err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "all domain effects rolled back with the caller", `SELECT
		NOT EXISTS(SELECT FROM jarvis.recovery_jobs WHERE id=$1) AND NOT EXISTS(SELECT FROM jarvis.recovery_dispatches WHERE job_id=$1)`, job.ID)
}
