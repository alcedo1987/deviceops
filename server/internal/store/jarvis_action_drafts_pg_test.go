//go:build integration

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store/migrations"
	"github.com/google/uuid"
)

var jarvisDraftFrozenMigrations = [...]string{
	"7e8d77bb99a77dd4cacd018b385b34764c603ee37a602575bb591feb034a242d",
	"7228bfd7362b0895812504eedfce94280cd13409dfb88373b6a8a1f0a5d304af",
	"5400545c6d1205f1d9416397e0ad188de928c85582c368d40eefd9f62b4cd35d",
	"8bcaf5250064f0b8dc0ab5cb6df9876220ce3cb8a2177a9d46392aa4a461219e",
	"dc68ccb20c53e332c3f4e877dc9eed30d05f1d2f64d44d1c54616329dbd91c95",
	"23dab8d02fa01633aeb6fef73f9dd5177e86d7f11b4493967a4661946b8cf78c",
	"303b50b51054a93d9e304f19e57a43b6ead83cad03b3e5d15a89a86ac5524508",
	"19a451de73ff514660c531a288fc357373579f329b37f948d5d305550084cb67",
	"7ae953493bb89f3f38042586272310d845541d8c14f994e221e723578d2a022e",
	"b6504c71ca229655ee23c39fa9c0dcc20228e14e235a3911741dc6366dc2bf66",
	"a7d9fda3d2bea25606a535f7ea97a4557b69e194bd70f461476c64122ac2f638",
	"7d7895db6f19d1b70677e04719ce4c171308ca53e6ea1d9275e47855e0734e5b",
	"da55ceff3adb2d580e679771402654b2cafa020fde8586389acd2e83ef78a11d",
}

func TestJarvisActionDraftMigrationPG(t *testing.T) {
	t.Run("fresh", func(t *testing.T) {
		db := pgtest.OpenUnmigrated(t)
		applyAndRepeatJarvisDraftMigration(t, db)
		assertJarvisDraftACL(t, db)
	})
	t.Run("upgrade_010", func(t *testing.T) {
		db := pgtest.OpenUnmigrated(t)
		installJarvisDraftMigrationBaseline(t, db, 10)
		thread, turn := uuid.NewString(), uuid.NewString()
		migrationExec(t, db, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha,next_ordinal)
			VALUES($1,'fixture',now(),$2,sha256('thread'),2)`, thread, uuid.NewString())
		migrationExec(t, db, `INSERT INTO jarvis.turns(id,thread_id,ordinal,request_id,request_sha256,turn_kind,actor_authz_version)
			VALUES($1,$2,1,$3,sha256('turn'),'query',1)`, turn, thread, uuid.NewString())
		if err := migrations.Verify(t.Context(), db); err == nil || !strings.Contains(err.Error(), "pending schema migration 011_jarvis_action_drafts.sql") {
			t.Fatalf("expected pre-upgrade migration verification error, got %v", err)
		}
		prior := jarvisDraftMigrationLedger(t, db, 10)
		turnChecks := jarvisDraftTurnChecks(t, db)
		applyAndRepeatJarvisDraftMigration(t, db)
		if jarvisDraftMigrationLedger(t, db, 10) != prior || jarvisDraftTurnChecks(t, db) != turnChecks {
			t.Fatal("upgrade altered previous migration ledger rows or turn checks")
		}
		migrationAssert(t, db, "prior thread and its ordinal preserved", `SELECT EXISTS(SELECT
			FROM jarvis.turns q JOIN jarvis.threads t ON t.id=q.thread_id WHERE q.id=$1 AND t.id=$2
			AND q.ordinal=1 AND q.turn_kind='query' AND t.next_ordinal=2)`, turn, thread)
	})
}

// Reconstruct a historical baseline from its exact checked-in migrations.
func installJarvisDraftMigrationBaseline(t *testing.T, db *sql.DB, through int) {
	t.Helper()
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "SET LOCAL search_path TO pg_catalog"); err != nil {
		t.Fatal(err)
	}
	for i, expected := range jarvisDraftFrozenMigrations[:through] {
		version := i + 1
		files, err := filepath.Glob(fmt.Sprintf("migrations/%03d_*.sql", version))
		if err != nil || len(files) != 1 {
			t.Fatalf("find migration %d: %v", version, err)
		}
		body, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatal(err)
		}
		actual := fmt.Sprintf("%x", sha256.Sum256(body))
		if actual != expected {
			t.Fatalf("migration %d differs: %s", version, actual)
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("apply historical migration %d: %v", version, err)
		}
		if i == 0 {
			if _, err := tx.ExecContext(ctx, "SET LOCAL ROLE deviceops_migrator"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.deviceops_schema_migrations(version,name,checksum)
			VALUES($1,$2,$3)`, version, filepath.Base(files[0]), actual); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func applyAndRepeatJarvisDraftMigration(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := t.Context()
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	prior := jarvisDraftMigrationLedger(t, db, 16)
	for i, expected := range jarvisDraftFrozenMigrations {
		migrationAssert(t, db, "frozen migration checksum", `SELECT checksum=$2
			FROM public.deviceops_schema_migrations WHERE version=$1`, i+1, expected)
	}
	migrationAssert(t, db, "exact migration ledger", `SELECT array_agg(version ORDER BY version)
		=ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16] FROM public.deviceops_schema_migrations`)
	const candidate = "014_operation_review.sql"
	body, err := os.ReadFile(filepath.Join("migrations", candidate))
	if err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "migration 014 checksum and timestamp", `SELECT name=$1 AND checksum=$2 AND applied_at IS NOT NULL
		FROM public.deviceops_schema_migrations WHERE version=14`, candidate, fmt.Sprintf("%x", sha256.Sum256(body)))
	migrationAssert(t, db, "preview and handoff start closed", `SELECT NOT preview_enabled AND NOT handoff_enabled
		AND approval_proof_ref IS NULL FROM jarvis.action_draft_runtime_gate WHERE action='controlled_reboot'`)
	body15, err := os.ReadFile(filepath.Join("migrations", "015_operation_domain_generation.sql"))
	if err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "migration 015 checksum and timestamp", `SELECT name='015_operation_domain_generation.sql' AND checksum=$1 AND applied_at IS NOT NULL
	 FROM public.deviceops_schema_migrations WHERE version=15`, fmt.Sprintf("%x", sha256.Sum256(body15)))
	body16, err := os.ReadFile(filepath.Join("migrations", "016_jarvis_llm_settings.sql"))
	if err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "migration 016 checksum and timestamp", `SELECT name='016_jarvis_llm_settings.sql' AND checksum=$1 AND applied_at IS NOT NULL
	 FROM public.deviceops_schema_migrations WHERE version=16`, fmt.Sprintf("%x", sha256.Sum256(body16)))
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	if err := migrations.Verify(ctx, db); err != nil {
		t.Fatal(err)
	}
	if jarvisDraftMigrationLedger(t, db, 16) != prior {
		t.Fatal("repeating migration changed the ledger")
	}
}

func jarvisDraftMigrationLedger(t *testing.T, db *sql.DB, version int) string {
	t.Helper()
	var out string
	if err := db.QueryRowContext(t.Context(), `SELECT json_agg(m ORDER BY version)::text
		FROM public.deviceops_schema_migrations m WHERE version <= $1`, version).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func jarvisDraftTurnChecks(t *testing.T, db *sql.DB) string {
	t.Helper()
	var out string
	if err := db.QueryRowContext(t.Context(), `SELECT string_agg(pg_get_constraintdef(oid), ';' ORDER BY conname)
		FROM pg_constraint WHERE conrelid='jarvis.turns'::regclass AND contype IN ('c','u')`).Scan(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func assertJarvisDraftACL(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := t.Context()
	migrationAssert(t, db, "draft ACL restricted to app operations", `SELECT
		(SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid='jarvis.action_draft_events'::regclass)='deviceops_migrator'
		AND has_table_privilege('deviceops_app','jarvis.action_draft_events','SELECT')
		AND has_table_privilege('deviceops_app','jarvis.action_draft_events','INSERT')
		AND NOT has_table_privilege('deviceops_app','jarvis.action_draft_events','UPDATE,DELETE,TRUNCATE')
		AND NOT has_column_privilege('deviceops_app','jarvis.action_drafts','after_ordinal','UPDATE')
		AND NOT has_column_privilege('deviceops_app','jarvis.action_drafts','snapshot','UPDATE')
		AND NOT has_column_privilege('deviceops_app','jarvis.action_drafts','used_at','UPDATE')
		AND NOT has_table_privilege('deviceops_app','jarvis.action_draft_runtime_gate','UPDATE')
		AND NOT has_any_column_privilege('deviceops_ro','jarvis.action_drafts','SELECT,INSERT,UPDATE')`)
	app, ro := jarvisDraftPGRole(t, db, "deviceops_app"), jarvisDraftPGRole(t, db, "deviceops_ro")
	if _, err := ro.ExecContext(ctx, "SET default_transaction_read_only=off"); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"action_drafts", "action_draft_targets", "action_draft_receipts", "action_draft_events",
		"action_draft_runtime_gate", "action_draft_online_leases"} {
		assertBatch0PermissionDenied(t, ctx, ro, "SELECT * FROM jarvis."+table)
		assertBatch0PermissionDenied(t, ctx, ro, "DELETE FROM jarvis."+table+" WHERE FALSE")
	}
	assertBatch0PermissionDenied(t, ctx, ro, "INSERT INTO jarvis.action_drafts DEFAULT VALUES")
	assertBatch0PermissionDenied(t, ctx, app, "DELETE FROM jarvis.action_drafts WHERE FALSE")
	assertBatch0PermissionDenied(t, ctx, app, "UPDATE jarvis.action_drafts SET after_ordinal=0 WHERE FALSE")
	assertBatch0PermissionDenied(t, ctx, app, "UPDATE jarvis.action_drafts SET snapshot=decode('00','hex') WHERE FALSE")
	for _, stmt := range []string{
		"UPDATE jarvis.action_draft_events SET actor_id='other' WHERE FALSE",
		"DELETE FROM jarvis.action_draft_events WHERE FALSE",
		"TRUNCATE jarvis.action_draft_events",
	} {
		assertBatch0PermissionDenied(t, ctx, app, stmt)
		// The privileged fixture connection also hits the append-only trigger.
		assertBatch0PermissionDenied(t, ctx, db, stmt)
	}
}

func jarvisDraftPGRole(t *testing.T, fixture *sql.DB, role string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", pgtest.RoleDSN(t, fixture, role))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	return db
}

func TestJarvisActionDraftStorePG(t *testing.T) {
	ctx := t.Context()
	db := pgtest.Open(t)
	app := jarvisDraftPGRole(t, db, "deviceops_app")
	st := NewPGStore(app)
	actor := jarvisAgentPGActor(t, db, "draft-admin", "admin", ScopeGlobal)
	thread, err := st.CreateJarvisAgentThread(ctx, actor, uuid.NewString(), "draft fixture")
	if err != nil {
		t.Fatal(err)
	}
	authority := sha256.Sum256([]byte("fixture draft authority"))
	available, denied := true, false
	access := JarvisActionDraftAccess{
		Actor: actor,
		Authorize: func(_ context.Context, _ *sql.Tx, _ JarvisActionDraftPrincipal, id string) (JarvisActionDraftTarget, [32]byte, error) {
			if denied && id != "" {
				return JarvisActionDraftTarget{}, [32]byte{}, ErrJarvisAgentForbidden
			}
			return JarvisActionDraftTarget{
				DeviceID: id, DisplayName: "Fixture Device", Platform: "linux", ProjectID: "fixture-project",
				OrgNodeID: strings.Repeat("a", 64), EnrollmentID: "42",
				EnrollmentGeneration: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), ReadyForReboot: available,
			}, authority, nil
		},
		Ready: func(context.Context, JarvisActionDraftTarget) bool { return available },
	}
	req := JarvisActionDraftRequest{RequestID: uuid.NewString(), TargetID: "draft-device", RequestSHA256: sha256.Sum256([]byte("fixture request"))}
	first, created, err := st.ReserveJarvisActionDraft(ctx, access, thread.ID, req)
	if err != nil || !created || first.AfterOrdinal != 0 || first.State != jarvisDraftPlanning {
		t.Fatalf("reserve: %s created=%v waterline=%d %v", first.State, created, first.AfterOrdinal, err)
	}
	if replay, created, err := st.ReserveJarvisActionDraft(ctx, access, thread.ID, req); err != nil || created || replay.ID != first.ID {
		t.Fatalf("repeat reservation: %v %v", created, err)
	}
	other := req
	other.RequestSHA256 = sha256.Sum256([]byte("other request"))
	if _, _, err := st.ReserveJarvisActionDraft(ctx, access, thread.ID, other); !errors.Is(err, ErrJarvisDraftIdempotency) {
		t.Fatalf("reservation hash reuse: %v", err)
	}
	if err := st.CheckJarvisActionDraftPlanning(ctx, access, thread.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	d, err := st.FreezeJarvisActionDraft(ctx, access, thread.ID, first.ID)
	if err != nil || d.State != jarvisDraftDrafted || !validJarvisActionDraftOriginals(d) ||
		d.ExpiresAt.Sub(d.FrozenAt) != 5*time.Minute || d.ProposalExpiresAt.Sub(d.FrozenAt) != 7*time.Minute {
		t.Fatalf("freeze: %s %v", d.State, err)
	}
	if updated, err := st.VerifyJarvisActionDraft(ctx, access, thread.ID, d.ID, func(r JarvisActionDraft, _ time.Time) error {
		if !bytes.Equal(r.Snapshot, d.Snapshot) || !bytes.Equal(r.Proposal, d.Proposal) {
			return errors.New("original bytes changed on retrieval")
		}
		return nil
	}); err != nil || updated.State != jarvisDraftDrafted {
		t.Fatalf("verify: %s %v", updated.State, err)
	}
	otherSession := access
	token := sha256.Sum256([]byte("fixture other session"))
	otherSession.Actor.SessionSHA = hex.EncodeToString(token[:])
	migrationExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES($1,$2,now()+interval '10 minutes',1,$3,'browser')`, otherSession.Actor.SessionSHA, actor.UserID, uuid.NewString())
	if item, err := st.GetJarvisActionDraft(ctx, otherSession, thread.ID, d.ID); err != nil || item.SameSession || len(item.Snapshot) != 0 {
		t.Fatalf("metadata on new session: %v", err)
	}
	if _, err := st.VerifyJarvisActionDraft(ctx, otherSession, thread.ID, d.ID, func(JarvisActionDraft, time.Time) error {
		t.Error("cross-session verify invoked callback")
		return nil
	}); !errors.Is(err, ErrJarvisDraftSession) {
		t.Fatalf("cross-session verify: %v", err)
	}
	req2 := JarvisActionDraftRequest{RequestID: uuid.NewString(), TargetID: "draft-device-two", SupersedesDraftID: d.ID,
		RequestSHA256: sha256.Sum256([]byte("fixture replacement"))}
	replacement, _, err := st.ReserveJarvisActionDraft(ctx, access, thread.ID, req2)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err = st.FreezeJarvisActionDraft(ctx, access, thread.ID, replacement.ID)
	if err != nil || replacement.State != jarvisDraftDrafted {
		t.Fatalf("freeze replacement: %s %v", replacement.State, err)
	}
	if old, err := st.GetJarvisActionDraft(ctx, access, thread.ID, d.ID); err != nil || old.State != "SUPERSEDED" {
		t.Fatalf("replaced draft: %s %v", old.State, err)
	}
	if cancelled, err := st.CancelJarvisActionDraft(ctx, access, thread.ID, replacement.ID, "fixture-key", replacement.Revision); err != nil || cancelled.State != "CANCELLED" {
		t.Fatalf("cancel: %s %v", cancelled.State, err)
	}
	if replay, err := st.CancelJarvisActionDraft(ctx, access, thread.ID, replacement.ID, "fixture-key", replacement.Revision); err != nil || replay.State != "CANCELLED" {
		t.Fatalf("cancel replay: %s %v", replay.State, err)
	}
	if _, err := st.CancelJarvisActionDraft(ctx, access, thread.ID, replacement.ID, "fixture-key", replacement.Revision+1); !errors.Is(err, ErrJarvisDraftIdempotency) {
		t.Fatalf("cancel changed replay: %v", err)
	}
	available = false
	req.RequestID = uuid.NewString()
	unready, _, err := st.ReserveJarvisActionDraft(ctx, access, thread.ID, req)
	if err != nil {
		t.Fatal(err)
	}
	unready, err = st.FreezeJarvisActionDraft(ctx, access, thread.ID, unready.ID)
	if !errors.Is(err, ErrJarvisDraftDeviceNotReady) || unready.State != "REJECTED" ||
		unready.SnapshotSHA256 != "" || len(unready.Proposal) != 0 {
		t.Fatalf("unready target: %s %v", unready.State, err)
	}
	if items, err := st.ListJarvisActionDrafts(ctx, access, thread.ID); err != nil || len(items) != 3 {
		t.Fatalf("list: items=%d %v", len(items), err)
	}
	available = true
	req.RequestID = uuid.NewString()
	drift, _, err := st.ReserveJarvisActionDraft(ctx, access, thread.ID, req)
	if err != nil {
		t.Fatal(err)
	}
	planning := access
	planning.ExpectedReservationAuthority = &drift.ReservationAuthority
	authority = sha256.Sum256([]byte("new authorization generation"))
	if err := st.CheckJarvisActionDraftPlanning(ctx, planning, thread.ID, drift.ID); !errors.Is(err, ErrJarvisDraftStale) {
		t.Fatalf("changed authority still permits model call: %v", err)
	}
	if stale, err := st.FreezeJarvisActionDraft(ctx, planning, thread.ID, drift.ID); !errors.Is(err, ErrJarvisDraftStale) || stale.State != "REJECTED" {
		t.Fatalf("changed authority still permits freeze: state=%s %v", stale.State, err)
	}

	req.RequestID = uuid.NewString()
	revoked, _, err := st.ReserveJarvisActionDraft(ctx, access, thread.ID, req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.FreezeJarvisActionDraft(ctx, access, thread.ID, revoked.ID); err != nil {
		t.Fatal(err)
	}
	denied = true
	if _, err := st.VerifyJarvisActionDraft(ctx, access, thread.ID, revoked.ID, func(JarvisActionDraft, time.Time) error {
		t.Error("target permission loss invoked proof callback")
		return nil
	}); !errors.Is(err, ErrJarvisAgentNotFound) {
		t.Fatalf("target permission loss: %v", err)
	}
	migrationAssert(t, db, "permission loss invalidates the original", `SELECT state='REJECTED' AND reason_code='DRAFT_FORBIDDEN'
		FROM jarvis.action_drafts WHERE id=$1`, revoked.ID)
	migrationAssert(t, db, "no domain writes from draft operations", `SELECT
		NOT EXISTS(SELECT FROM jarvis.recovery_jobs) AND NOT EXISTS(SELECT FROM jarvis.recovery_dispatches)
		AND NOT EXISTS(SELECT FROM ops.commands) AND NOT EXISTS(SELECT FROM jarvis.action_draft_receipts WHERE operation='confirm')`)
	migrationAssert(t, db, "all draft transitions audited", `SELECT count(*)=14 FROM jarvis.action_draft_events WHERE thread_id=$1`, thread.ID)
}
