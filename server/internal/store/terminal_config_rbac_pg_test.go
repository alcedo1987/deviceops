//go:build integration

package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestTerminalConfigRBACAuthorityPG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", w3aFixturePassword)
	if err := SeedData(db); err != nil {
		t.Fatal(err)
	}
	admin := loginConfigActor(t, db, RBACProtectedUserID)
	const deviceID = "config-rbac-device"
	seedConfigDevice(t, db, deviceID)
	s := NewPGStore(db)
	active := t.Context()

	old, err := s.CreateTerminalConfigPreview(active, admin, configRuntimeFixture(deviceID))
	if err != nil {
		t.Fatal(err)
	}
	// Old-format stored authority has no current action/scope proof.
	migrationExec(t, db, `UPDATE ops.terminal_config_previews
		SET snapshot=jsonb_set(snapshot,'{authority_sha256}','"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="')
		WHERE id=$1`, old.ID)
	if _, err := s.GetTerminalConfigPreview(active, admin, old.ID); !errors.Is(err, ErrTerminalConfigNotFound) {
		t.Fatalf("legacy preview survived cutover: %v", err)
	}

	preview, err := s.CreateTerminalConfigPreview(active, admin, configRuntimeFixture(deviceID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetTerminalConfigPreview(active, admin, preview.ID); err != nil {
		t.Fatal(err)
	}
	task, err := s.ConfirmTerminalConfigPreview(active, admin, configConfirmRequest(preview))
	if err != nil {
		t.Fatal(err)
	}
	pending, err := s.CreateTerminalConfigPreview(active, admin, configRuntimeFixture(deviceID))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(active, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	apply, err := configOperationAuthority(active, tx, admin.UserID, "apply", []string{deviceID})
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := configOperationAuthority(active, tx, admin.UserID, "rollback", []string{deviceID})
	if err != nil || !configDigest(rollback) || bytes.Equal(rollback, apply) {
		t.Fatalf("rollback authorization reused apply snapshot: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	migrationExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	if _, err := s.GetTerminalConfigPreview(active, admin, pending.ID); !errors.Is(err, ErrTerminalConfigNotFound) {
		t.Fatalf("read stale preview: %v", err)
	}
	if _, err := s.ConfirmTerminalConfigPreview(active, admin, configConfirmRequest(pending)); !errors.Is(err, ErrTerminalConfigNotFound) {
		t.Fatalf("confirm stale preview: %v", err)
	}
	dispatched, err := s.ReserveTerminalConfigAttempt(active, deviceID, uuid.NewString(), true,
		func(context.Context, *sql.Tx, TerminalConfigDispatch) error {
			t.Fatal("stale authorization reached the dispatcher")
			return nil
		})
	if err != nil || dispatched != nil {
		t.Fatalf("stale queued attempt: %+v %v", dispatched, err)
	}
	history, err := s.GetTerminalConfigTask(active, admin, task.ID)
	if err != nil || history.State != "SKIPPED_SCOPE" {
		t.Fatalf("history unavailable after fencing dispatch: %+v %v", history, err)
	}
	migrationAssert(t, db, "stale confirmation and dispatch had no side effect", `SELECT
		(SELECT count(*) FROM ops.terminal_config_tasks) = 1
		AND (SELECT count(*) FROM ops.terminal_config_attempt_authority) = 1
		AND (SELECT count(*) FROM ops.terminal_config_receipts) = 0
		AND (SELECT used_at IS NULL FROM ops.terminal_config_previews WHERE id=$1)`, pending.ID)
}

func TestTerminalConfigRBACMultiTargetPG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	actor := seedConfigWriter(t, db, "config-rbac-multi-actor")
	const first, second = "config-rbac-multi-a", "config-rbac-multi-b"
	for _, id := range []string{first, second} {
		seedConfigDevice(t, db, id)
	}
	ctx, s := t.Context(), NewPGStore(db)
	preview := makeConfigPreview(t, s, actor, first, second)
	task, err := s.ConfirmTerminalConfigPreview(ctx, actor, configConfirmRequest(preview))
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := s.ReserveTerminalConfigAttempt(ctx, first, uuid.NewString(), true,
		func(context.Context, *sql.Tx, TerminalConfigDispatch) error { return nil })
	if err != nil || reserved == nil || reserved.Attempt.TaskID != task.ID {
		t.Fatalf("unchanged multi-device task could not reserve: %+v %v", reserved, err)
	}

	// Change one target's labels without bumping the fixture's global epoch.
	// The unchanged sibling must still detect the altered task roster scope.
	migrationExec(t, db, `INSERT INTO fleet.label_keys(key,kind) VALUES('config-rbac-fixture','dimension')`)
	migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value)
		VALUES($1,'config-rbac-fixture','changed')`, first)
	reserved, err = s.ReserveTerminalConfigAttempt(ctx, second, uuid.NewString(), true,
		func(context.Context, *sql.Tx, TerminalConfigDispatch) error {
			t.Fatal("a changed sibling reached carrier validation")
			return nil
		})
	if err != nil || reserved != nil {
		t.Fatalf("altered multi-device task reserved a sibling: %+v %v", reserved, err)
	}
	migrationAssert(t, db, "altered sibling is blocked before delivery", `SELECT state='SKIPPED_SCOPE'
		FROM ops.terminal_config_targets WHERE task_id=$1 AND device_id=$2`, task.ID, second)
}
