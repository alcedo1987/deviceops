//go:build integration

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

const (
	wave3eFixedMainHead = "98e69b867eedc3ff1d4fbfecd86576658bc13c95"
	wave3eFixedMainTree = "73278579f8ff03b4d5aa08c2f75227d70e7f5524"
	wave3eMainSQLSHA    = "60799180df65172cf806855970642cd6ca4113e45f957754b1fd5ab856308628"
)

// This fixture takes the actual schemaSQL and all seven embedded SQL sources
// from the fixed main, concatenated in that revision's InitSchema order.
// The independent artifact lets the same test run from a staged snapshot.
func TestWave3EFixedMainUpgradePG(t *testing.T) {
	base, dsn := openW3APostgresFixture(t)
	path := os.Getenv("DEVICEOPS_W3E_MAIN_SCHEMA_FILE")
	if path == "" {
		t.Skip("set DEVICEOPS_W3E_MAIN_SCHEMA_FILE to the pinned old main InitSchema SQL composite")
	}
	oldSQL, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(oldSQL))
	if digest != wave3eMainSQLSHA {
		t.Fatalf("old main schema artifact SHA-256 %s != %s", digest, wave3eMainSQLSHA)
	}
	t.Logf("main HEAD=%s TREE=%s composed_schema_sha256=%s bytes=%d", wave3eFixedMainHead, wave3eFixedMainTree, digest, len(oldSQL))
	db := migrationNamespace(t, base, dsn, "wave3e_fixed_main_upgrade")
	db.SetMaxOpenConns(1)
	migrationExec(t, db, string(oldSQL))

	const device = "wave3e-old-device"
	const adminID = "wave3e-old-global"
	const restrictedID = "wave3e-old-restricted"
	admin := seedConfigActor(t, db, adminID, "admin", ScopeGlobal)
	seedConfigActor(t, db, restrictedID, "operator", ScopeRestricted)
	seedConfigDevice(t, db, device)
	migrationExec(t, db, `INSERT INTO user_label_grants (user_id,key,value) VALUES($1,'region','fixture-east')`, restrictedID)
	artifactID := uuid.NewString()
	migrationExec(t, db, `INSERT INTO files(file_id,file_name,file_size,file_type,sha256,storage_path,purpose,platform,target_models,artifact_version)
		VALUES($1,'synthetic-unverified.bin',4,'system',repeat('a',64),'synthetic-unverified.bin','ota_firmware','linux',ARRAY['fixture-model'],'fixture-version')`, artifactID)
	const wave3Absent = `SELECT to_regclass('rbac_authority') IS NULL AND to_regclass('mole_latest') IS NULL
		AND to_regclass('terminal_ota_jobs') IS NULL AND to_regclass('terminal_config_attempt_authority') IS NULL
		AND to_regclass('rbac_jarvis_run_authority') IS NULL`
	migrationAssert(t, db, "fixed main has no Wave 3 domain objects", wave3Absent)
	oldShape := migrationSchemaFingerprint(t, db)

	migrationExec(t, db, "CREATE TABLE terminal_ota_fixture_devices(device_id text)")
	interruptedShape := migrationSchemaFingerprint(t, db)
	var pgErr *pq.Error
	if err := initPreBatch0Schema(db); !errors.As(err, &pgErr) || pgErr.Code != "42P16" ||
		!strings.Contains(pgErr.Message, "incompatible OTA table terminal_ota_fixture_devices") {
		t.Fatalf("expected late fixture migration rejection, got %v", err)
	}
	if got := migrationSchemaFingerprint(t, db); got != interruptedShape {
		t.Fatal("interrupted migration left a partial catalog change")
	}
	migrationAssert(t, db, "earlier Wave 3 schema writes rolled back", wave3Absent)
	migrationExec(t, db, "DROP TABLE terminal_ota_fixture_devices")
	if got := migrationSchemaFingerprint(t, db); got != oldShape {
		t.Fatal("removing the injected conflict did not recover the fixed main catalog")
	}

	applyPreBatch0Fixture(t, db)
	if err := SeedData(db); err != nil {
		t.Fatalf("bootstrap upgraded fixed main: %v", err)
	}
	st := NewPGStore(db)
	version, err := st.RBACAuthorityVersion(t.Context())
	if err != nil || version <= 1 {
		t.Fatalf("legacy binding activation version %d: %v", version, err)
	}
	newShape := migrationSchemaFingerprint(t, db)
	if newShape == oldShape {
		t.Fatal("combined schema showed no upgrade")
	}
	applyPreBatch0Fixture(t, db)
	if err := SeedData(db); err != nil {
		t.Fatalf("repeat initialization on upgraded fixed main: %v", err)
	}
	if got := migrationSchemaFingerprint(t, db); got != newShape {
		t.Fatal("repeat migration changed the upgraded schema")
	}
	if got, err := st.RBACAuthorityVersion(t.Context()); err != nil || got != version {
		t.Fatalf("repeat bootstrap changed authority %d → %d: %v", version, got, err)
	}
	if user, err := st.GetUserByToken(hex.EncodeToString(admin.SessionDigest)); err != nil || user.ID != adminID {
		t.Fatalf("old browser session stopped resolving: %v", err)
	}
	migrationAssert(t, db, "legacy identities, device, grants and unverified file survived", `SELECT
		(SELECT count(*) FROM users) = 2 AND (SELECT count(*) FROM devices) = 1
		AND (SELECT count(*) FROM auth_tokens) = 2
		AND EXISTS (SELECT FROM device_enrollments WHERE device_id=$1 AND status='active')
		AND EXISTS (SELECT FROM user_label_grants WHERE user_id=$3 AND key='region' AND value='fixture-east')
		AND (SELECT count(*) FROM rbac_bindings b JOIN users u ON b.user_id=u.id JOIN rbac_roles r ON b.role_id=r.id
			WHERE b.selector='legacy_current' AND r.builtin_key=u.role AND u.id IN ($2,$3)) = 2
		AND EXISTS (SELECT FROM files WHERE file_id=$4 AND purpose='ota_firmware')
		AND NOT EXISTS (SELECT FROM terminal_ota_artifacts)
		AND NOT EXISTS (SELECT FROM terminal_ota_profiles)
		AND NOT EXISTS (SELECT FROM mole_latest)`, device, adminID, restrictedID, artifactID)
	t.Logf("late DDL rollback verified; catalog %s → %s; idempotent authz_version=%d", oldShape, newShape, version)
}
