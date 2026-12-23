//go:build integration

package store

import (
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/lib/pq"
)

func TestSetupMigrationPG(t *testing.T) {
	fixture, settings := openPhase1MigrationFixture(t)
	wave1 := schemaSQL + jarvisSchemaSQL + accountSecuritySchemaSQL + terminalPolicySchemaSQL + terminalFilePullSchemaSQL

	t.Run("fresh-and-repeat", func(t *testing.T) {
		db := migrationNamespace(t, fixture, settings, "setup_fresh")
		applyPreBatch0Fixture(t, db)
		assertSetupMigrationShape(t, db)
		assertSetupMigrationValues(t, db)
		before := migrationSchemaFingerprint(t, db)
		applyPreBatch0Fixture(t, db)
		if after := migrationSchemaFingerprint(t, db); after != before {
			t.Fatal("re-running the setup initializer changed the schema")
		}
	})

	t.Run("wave1-upgrade-and-atomic-collision", func(t *testing.T) {
		db := migrationNamespace(t, fixture, settings, "setup_upgrade")
		migrationExec(t, db, phase1HistoricalSchema)
		migrationExec(t, db, phase1HistoricalRows)
		migrationExec(t, db, wave1)
		legacy := migrationLegacyFingerprint(t, db)
		migrationExec(t, db, `CREATE TABLE ix_setup_audit_session_event (collision boolean)`)
		collision := migrationSchemaFingerprint(t, db)
		err := initPreBatch0Schema(db)
		var pgErr *pq.Error
		if !errors.As(err, &pgErr) || string(pgErr.Code) != "55000" {
			t.Fatalf("same-named late migration collision: %v", err)
		}
		if after := migrationSchemaFingerprint(t, db); after != collision {
			t.Fatal("schema changed despite combined migration rollback")
		}
		if after := migrationLegacyFingerprint(t, db); after != legacy {
			t.Fatal("legacy data changed despite combined migration rollback")
		}
		migrationExec(t, db, `DROP TABLE ix_setup_audit_session_event`)
		applyPreBatch0Fixture(t, db)
		assertSetupMigrationShape(t, db)
		assertMigrationLegacyRows(t, db, legacy)
		migrationAssert(t, db, "new markers default on historical rows", `
			SELECT (SELECT NOT setup_only FROM files WHERE file_id=$1)
				AND (SELECT key_origin='manual' FROM enrollment_installer_keys WHERE id='migration-key')`, migrationLegacyFile)
		assertMigrationPQError(t, db, "23514", "files_setup_only_ck",
			`UPDATE files SET setup_only=true WHERE file_id=$1`, migrationLegacyFile)
		before := migrationSchemaFingerprint(t, db)
		applyPreBatch0Fixture(t, db)
		if after := migrationSchemaFingerprint(t, db); after != before {
			t.Fatal("repeating Wave 1 upgrade changed the installed setup schema")
		}
		assertMigrationLegacyRows(t, db, legacy)
	})

	t.Run("legacy-entrypoints-and-durable-audit", func(t *testing.T) {
		db := openVersionedPostgresFixture(t)
		insertKey := `INSERT INTO fleet.enrollment_installer_keys (id,secret_hash,key_origin,revoked,secret_cipher)
			VALUES ($1,repeat('0',64),$2,$3,$4)`
		assertMigrationPQError(t, db, "23514", "enrollment_installer_keys_origin_ck",
			insertKey, "wrong-origin", "unrecognized", true, nil)
		assertMigrationPQError(t, db, "23514", "enrollment_installer_keys_setup_isolation_ck",
			insertKey, "unrevoked-setup", InstallerKeyOriginSetupSession, false, nil)
		assertMigrationPQError(t, db, "23514", "enrollment_installer_keys_setup_isolation_ck",
			insertKey, "cipher-setup", InstallerKeyOriginSetupSession, true, []byte{0})
		migrationExec(t, db, insertKey, setupOriginTestKey, InstallerKeyOriginSetupSession, true, nil)
		migrationExec(t, db, `INSERT INTO fleet.enrollment_installer_key_events(key_id,action) VALUES($1,'create')`, setupOriginTestKey)
		insertEnroll := `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,device_token)
			VALUES ($1,'fixture-fingerprint',$2,$3,'FIXTURE',$4)`
		migrationExec(t, db, insertEnroll, setupOriginTestDevice, setupOriginTestKey, EnrollmentStatusActive, mustTestInstallerSecret(t))
		migrationExec(t, db, insertEnroll, setupOriginPendingDevice, setupOriginTestKey, EnrollmentStatusPending, nil)
		migrationExec(t, db, `INSERT INTO fleet.bootstrap_links (id,token_hash,installer_key_id) VALUES($1,$2,$3)`,
			setupOriginTestLink, HashBootstrapToken(setupOriginTestLinkToken), setupOriginTestKey)
		migrationExec(t, db, `INSERT INTO fleet.bootstrap_link_events (link_id,action) VALUES($1,'create')`, setupOriginTestLink)

		s := &PGStore{db: db}
		exerciseSetupLegacyIsolation(t, s)
		migrationAssert(t, db, "old bootstrap consumed zero times", `
			SELECT use_count=0 AND NOT revoked FROM fleet.bootstrap_links WHERE id=$1`, setupOriginTestLink)
		migrationAssert(t, db, "setup key remained an unmodified placeholder", `
			SELECT key_origin='setup_session' AND revoked AND secret_cipher IS NULL AND enroll_count=0
			FROM fleet.enrollment_installer_keys WHERE id=$1`, setupOriginTestKey)

		assertSetupAuditRuntime(t, db)
	})
}

func assertSetupMigrationShape(t *testing.T, db *sql.DB) {
	t.Helper()
	migrationAssert(t, db, "setup tables exist in the fixture schema", `
		SELECT COUNT(*)=6 FROM information_schema.tables WHERE table_schema=current_schema()
		AND table_name IN ('setup_codes','setup_code_kits','setup_install_sessions',
			'setup_session_tokens','setup_attempt_buckets','setup_audit')`)
	migrationAssert(t, db, "session supports 100 characters and old enrollment still uses 80", `
		SELECT COUNT(*)=2 FROM information_schema.columns
		WHERE table_schema=current_schema() AND column_name='device_id' AND
			(table_name='setup_install_sessions' AND character_maximum_length=100
			OR table_name='device_enrollments' AND character_maximum_length=80)`)
	migrationAssert(t, db, "origin and protected artifact constraints are validated", `
		SELECT COUNT(*)=3 FROM pg_constraint WHERE convalidated AND contype='c' AND
			(conrelid='enrollment_installer_keys'::regclass AND
			 conname IN ('enrollment_installer_keys_origin_ck','enrollment_installer_keys_setup_isolation_ck')
			 OR conrelid='files'::regclass AND conname='files_setup_only_ck')`)
}

func assertSetupMigrationValues(t *testing.T, db *sql.DB) {
	t.Helper()
	const codeID = "d1153fc2-83e0-4445-9161-c84e6a6913ca"
	const requestID = "d1153fc2-83e0-4445-9161-c84e6a6913cb"
	const sessionID = "d1153fc2-83e0-4445-9161-c84e6a6913cc"
	const insertCode = `INSERT INTO setup_codes
		(code_id,pepper_key_id,code_digest,issuer_id,project_id,org_node_id,org_path,kit_mode,approval_mode,max_uses)
		VALUES ($1,'fixture',decode(repeat('ab',32),'hex'),'fixture-owner','fixture-project',
			repeat('a',64),'[{"key":"region","value":"fixture"}]'::jsonb,'single','manual',$2)`
	migrationExec(t, db, insertCode, codeID, 1)
	migrationAssert(t, db, "setup code TTL default 15 minutes", `
		SELECT expires_at-issued_at=interval '15 minutes' AND max_uses=1 AND used=0
		FROM setup_codes WHERE code_id=$1`, codeID)
	assertMigrationPQError(t, db, "23514", "setup_codes_ttl_ck",
		`UPDATE setup_codes SET expires_at=issued_at+interval '61 minutes' WHERE code_id=$1`, codeID)
	assertMigrationPQError(t, db, "23514", "setup_codes_quota_ck",
		`UPDATE setup_codes SET used=2 WHERE code_id=$1`, codeID)
	migrationExec(t, db, `INSERT INTO files(file_id,file_name,file_size,file_type,sha256,storage_path,
		storage_mode,owner_user_id,scope_mode,purpose,platform,artifact_version,setup_only)
		VALUES($1,'fixture.apk',1,'apk',repeat('a',64),'fixture','local','fixture-owner',
			'global_shared','installer_bundle','android','fixture',true)`, setupOriginTestFile)
	migrationExec(t, db, `INSERT INTO setup_code_kits(code_id,platform,file_id,file_sha256,file_size,artifact_version,file_updated_at)
		VALUES ($1,'android',$2,repeat('a',64),1,'fixture',current_timestamp)`, codeID, setupOriginTestFile)
	migrationExec(t, db, `INSERT INTO setup_install_sessions(install_session_id,redeem_request_id,redeem_request_sha256,
		code_id,platform,file_id,stage,created_at,updated_at,expires_at,credential_deadline,device_id)
		VALUES($1,$2,decode(repeat('ab',32),'hex'),$3,'android',$4,'pull',current_timestamp,current_timestamp,
			current_timestamp+interval '5 minutes',current_timestamp+interval '10 minutes',repeat('a',100))`,
		sessionID, requestID, codeID, setupOriginTestFile)
	migrationAssert(t, db, "session holds 100 characters", `
		SELECT char_length(device_id)=100 FROM setup_install_sessions WHERE install_session_id=$1`, sessionID)
	assertMigrationPQError(t, db, "23514", "setup_install_sessions_complete_ck",
		`UPDATE setup_install_sessions SET stage='complete' WHERE install_session_id=$1`, sessionID)
}

func assertSetupAuditRuntime(t *testing.T, db *sql.DB) {
	t.Helper()
	const auditRow = `INSERT INTO fleet.setup_audit(code_id,event_type,detail_code)
		VALUES('948da472-9b56-4f23-88e4-7deede6124e8','issued','fixture')`
	migrationExec(t, db, auditRow)
	if _, err := db.ExecContext(t.Context(), `UPDATE fleet.setup_audit SET detail_code='changed'`); err == nil {
		t.Fatal("audit row can be rewritten by migration owner")
	}

	t.Run("non-owner-runtime", func(t *testing.T) {
		const runtime = "deviceops_app"
		migrationAssert(t, db, "runtime is an independent unprivileged role", `
			SELECT EXISTS(SELECT FROM pg_roles WHERE rolname=$1 AND rolname<>current_user
				AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))`, runtime)
		role := pq.QuoteIdentifier(runtime)
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(t.Context(), "SET LOCAL ROLE "+role); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(t.Context(), auditRow); err != nil {
			t.Fatalf("runtime audit insert failed: %v", err)
		}
		var rows int
		if err := tx.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM fleet.setup_audit").Scan(&rows); err != nil || rows != 2 {
			t.Fatalf("runtime audit read: count=%d error=%v", rows, err)
		}
		for _, stmt := range []string{"UPDATE fleet.setup_audit SET detail_code='bad'", "DELETE FROM fleet.setup_audit", "TRUNCATE fleet.setup_audit"} {
			if _, err := tx.ExecContext(t.Context(), "SAVEPOINT audit_guard"); err != nil {
				t.Fatal(err)
			}
			_, err := tx.ExecContext(t.Context(), stmt)
			var pgErr *pq.Error
			if !errors.As(err, &pgErr) || string(pgErr.Code) != "42501" {
				t.Fatalf("runtime %s expected insufficient privilege: %v", strings.Fields(stmt)[0], err)
			}
			if _, err := tx.ExecContext(t.Context(), "ROLLBACK TO SAVEPOINT audit_guard"); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	})
}
