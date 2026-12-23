//go:build integration

package store

import (
	"database/sql"
	"errors"
	"os"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"golang.org/x/crypto/bcrypt"
)

const w3aFixturePassword = "synthetic-w3a-bootstrap-password"

func openW3APostgresFixture(t *testing.T) (*sql.DB, string) {
	t.Helper()
	raw := os.Getenv("DEVICEOPS_W3A_TEST_DSN")
	if raw == "" {
		t.Skip("set DEVICEOPS_W3A_TEST_DSN to the isolated pre-Batch 0 PostgreSQL fixture")
	}
	db, dsn := openIsolatedMigrationFixture(t, raw, "deviceops_w3a_test", "")
	migrationAssert(t, db, "PostgreSQL 18.3", `SELECT current_setting('server_version_num') = '180003'`)
	return db, dsn
}

func TestRBACSchemaShapePG(t *testing.T) {
	db := pgtest.Open(t)
	migrationAssert(t, db, "RBAC shape and restricted authority", `SELECT
		(SELECT count(*) FROM iam.rbac_roles WHERE builtin_key IS NOT NULL) = 1
		AND EXISTS (SELECT FROM iam.rbac_roles WHERE builtin_key='superadmin')
		AND (SELECT NOT emergency_read_only FROM iam.rbac_authority WHERE id=1)
		AND NOT has_column_privilege('deviceops_app','iam.rbac_authority','emergency_read_only','UPDATE')
		AND NOT has_schema_privilege('deviceops_ro', 'iam', 'USAGE')
		AND NOT has_schema_privilege('deviceops_ro', 'fleet', 'USAGE')
		AND NOT has_table_privilege('deviceops_ro','ops.command_authority','SELECT,INSERT,UPDATE,DELETE')
		AND (SELECT is_nullable='NO' FROM information_schema.columns
			WHERE table_schema='iam' AND table_name='rbac_role_actions' AND column_name='grant_generation')`)
}

func TestRBACBootstrapPG(t *testing.T) {
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", w3aFixturePassword)
	t.Run("concurrent_seed_keeps_single_protected_binding", func(t *testing.T) {
		db := pgtest.Open(t)
		peer := pgtest.Peer(t, db)
		migrationAssert(t, db, "no account before seed", `SELECT NOT EXISTS (SELECT FROM iam.users)`)
		start := make(chan struct{})
		results := make(chan error, 2)
		for _, conn := range []*sql.DB{db, peer} {
			go func() {
				<-start
				results <- SeedData(conn)
			}()
		}
		close(start)
		for range 2 {
			if err := <-results; err != nil {
				t.Fatal(err)
			}
		}
		assertStep4BootstrapAdmin(t, db)
		var hash string
		if err := db.QueryRowContext(t.Context(), "SELECT password_hash FROM iam.users WHERE id='user-admin'").Scan(&hash); err != nil {
			t.Fatal(err)
		}
		if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(w3aFixturePassword)); err != nil {
			t.Fatal("bootstrap account password does not match the fixture")
		}
	})
	t.Run("seed_does_not_restore_or_extend_a_template", func(t *testing.T) {
		db := pgtest.Open(t)
		if err := SeedData(db); err != nil {
			t.Fatal(err)
		}
		migrationExec(t, db, `UPDATE iam.rbac_roles SET name='edited operator template', revision=revision+1
			WHERE name='操作员' AND builtin_key IS NULL`)
		migrationExec(t, db, `DELETE FROM iam.rbac_role_actions a USING iam.rbac_roles r
			WHERE a.role_id=r.id AND r.name='edited operator template' AND a.action='device.read'`)
		before := step4SeedSnapshot(t, db)
		for range 2 {
			if err := SeedData(db); err != nil {
				t.Fatal(err)
			}
		}
		if step4SeedSnapshot(t, db) != before {
			t.Fatal("seed changed an edited template or the authority")
		}
		assertStep4BootstrapAdmin(t, db)
	})
	t.Run("does_not_promote_an_existing_account", func(t *testing.T) {
		db := pgtest.Open(t)
		migrationExec(t, db, `INSERT INTO iam.users(id,username,password_hash) VALUES ('fixture-viewer','fixture-viewer','unused')`)
		if err := SeedData(db); !errors.Is(err, ErrRBACLastAdmin) {
			t.Fatalf("startup without the protected administrator: %v", err)
		}
		migrationAssert(t, db, "no implicit promotion", `SELECT
			(SELECT count(*) FROM iam.users) = 1 AND NOT EXISTS (SELECT FROM iam.rbac_bindings)`)
	})
}

func assertStep4BootstrapAdmin(t *testing.T, db *sql.DB) {
	t.Helper()
	migrationAssert(t, db, "one protected administrator with management actions", `SELECT
		(SELECT count(*) FROM iam.rbac_bindings b JOIN iam.rbac_roles r ON r.id=b.role_id
			WHERE r.builtin_key IS NOT NULL) = 1
		AND EXISTS (SELECT FROM iam.users u JOIN iam.rbac_bindings b ON b.user_id=u.id
			JOIN iam.rbac_roles r ON r.id=b.role_id
			WHERE u.id='user-admin' AND u.principal_kind='human' AND u.rbac_disabled_at IS NULL
			AND b.selector='global' AND r.builtin_key='superadmin')
		AND NOT EXISTS (
			SELECT unnest(ARRAY['role.manage','membership.manage','membership.read','org.read','rbac.audit.read',
				'catalog.read','catalog.write','device.organization.read'])
			EXCEPT SELECT a.action FROM iam.rbac_role_actions a
				JOIN iam.rbac_roles r ON r.id=a.role_id WHERE r.builtin_key='superadmin')
		AND NOT EXISTS (SELECT FROM iam.rbac_role_actions a JOIN iam.rbac_roles r ON r.id=a.role_id
			JOIN iam.rbac_actions d ON d.action=a.action WHERE r.builtin_key='superadmin' AND d.reserved)`)
}

func step4SeedSnapshot(t *testing.T, db *sql.DB) string {
	t.Helper()
	var snapshot string
	err := db.QueryRowContext(t.Context(), `SELECT jsonb_build_array(
		(SELECT jsonb_agg(r ORDER BY id) FROM iam.rbac_roles r),
		(SELECT jsonb_agg(a ORDER BY role_id,action) FROM iam.rbac_role_actions a),
		(SELECT jsonb_agg(b ORDER BY id) FROM iam.rbac_bindings b),
		(SELECT authz_version FROM iam.rbac_authority WHERE id=1))::text`).Scan(&snapshot)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}
