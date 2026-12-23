//go:build integration

package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/lib/pq"
)

//go:embed testdata/jarvis_phase1_baseline_a06f92d.sql
var phase1HistoricalSchema string

const (
	migrationProject      = "migration-project"
	migrationOperator     = "migration-operator"
	migrationLegacyDevice = "migration-legacy"
	migrationNewDevice    = "migration-new"
	migrationNewToken     = "synthetic-migration-token"
	migrationLegacyFile   = "11111111-1111-4111-8111-111111111111"
	migrationNewFile      = "11111111-1111-4111-8111-111111111112"
	migrationNewTask      = "22222222-2222-4222-8222-222222222223"
	migrationNewBatch     = "33333333-3333-4333-8333-333333333334"
	migrationRootRule     = "44444444-4444-4444-8444-444444444446"
)

func TestJarvisPhase1MigrationPG(t *testing.T) {
	fixture, settings := openPhase1MigrationFixture(t)
	t.Run("empty-and-repeat", func(t *testing.T) {
		db := migrationNamespace(t, fixture, settings, "phase1_fresh")
		applyPreBatch0Fixture(t, db)
		first := migrationSchemaFingerprint(t, db)
		assertPhase1Schema(t, db)
		applyPreBatch0Fixture(t, db)
		// InitSchema already applies Jarvis SQL. Replay that exact script
		// independently as well, under the same isolated search path.
		migrationExec(t, db, jarvisSchemaSQL)
		if second := migrationSchemaFingerprint(t, db); first != second {
			t.Fatal("re-running the combined initializer and Jarvis script changed the fresh schema")
		}
		assertPhase1Schema(t, db)
	})
	t.Run("historical-data-and-rollback-prerequisites", func(t *testing.T) {
		db := migrationNamespace(t, fixture, settings, "phase1_upgrade")
		migrationExec(t, db, phase1HistoricalSchema)
		migrationExec(t, db, phase1HistoricalRows)
		legacyCheck := oldShadowScopeCheck(t, db)
		assertMigrationPQError(t, db, "23514", legacyCheck.name, migrationInsertRootRule, migrationRootRule, migrationProject, migrationOperator)
		before := migrationLegacyFingerprint(t, db)
		applyPreBatch0Fixture(t, db)
		assertMigrationLegacyRows(t, db, before)
		assertPhase1Schema(t, db)
		first := migrationSchemaFingerprint(t, db)
		applyPreBatch0Fixture(t, db)
		assertMigrationLegacyRows(t, db, before)
		assertPhase1Schema(t, db)
		if second := migrationSchemaFingerprint(t, db); first != second {
			t.Fatal("the second migration changed the upgraded schema")
		}
		t.Log("historical a06f92d baseline: both migrations preserve old rows, credentials, grants, telemetry and release state")
		current := pgtest.OpenUnmigrated(t)
		installJarvisDraftMigrationBaseline(t, current, 12)
		migrationExec(t, current, phase1VersionedSeed())
		migrationExec(t, current, `INSERT INTO iam.users(id,username,password_hash,role,scope_mode,principal_kind)
			VALUES('user-admin','admin','synthetic','admin','global','human')`)
		migrationExec(t, current, `UPDATE iam.auth_tokens SET session_id=gen_random_uuid(),session_kind='legacy_human'`)
		migrationAssert(t, current, "012 retains the historical restricted actor and label grant", `
			SELECT u.role='operator' AND u.scope_mode='restricted' AND g.key='site' AND g.value='A'
			FROM iam.users u JOIN iam.user_label_grants g ON g.user_id=u.id WHERE u.id=$1`, migrationOperator)
		priorLedger := jarvisDraftMigrationLedger(t, current, 12)
		initPhase1Migration(t, current)
		if currentLedger := jarvisDraftMigrationLedger(t, current, 12); currentLedger != priorLedger {
			t.Fatal("013 changed the frozen 001–012 ledger")
		}
		assertPhase1MigrationData(t, current)
		rehearsePhase1RollbackPrerequisites(t, current, legacyCheck)
		assertMigrationLegacyRows(t, db, before)
		t.Log("runtime checked on versioned schema: B-7 root isolated, B-8 authenticated evidence settled in-flight work")
	})
}

var migrationIdentifier = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func openPhase1MigrationFixture(t *testing.T) (*sql.DB, string) {
	t.Helper()
	rawDSN := os.Getenv("DEVICEOPS_PHASE1_MIGRATION_TEST_DSN")
	if rawDSN == "" {
		t.Skip("set DEVICEOPS_PHASE1_MIGRATION_TEST_DSN to the empty isolated PostgreSQL 18 fixture")
	}
	return openIsolatedMigrationFixture(t, rawDSN, "deviceops_phase1_migration_test", "")
}

func openIsolatedMigrationFixture(t *testing.T, rawDSN, expectedDB, allowedSchema string) (*sql.DB, string) {
	t.Helper()
	// Reconstruct a strictly local DSN. In particular, no service, passwords,
	// options, multihost, escaped keys or implicit defaults are accepted.
	settings := make(map[string]string)
	for _, part := range strings.Fields(rawDSN) {
		key, value, ok := strings.Cut(part, "=")
		if !ok || value == "" || settings[key] != "" {
			t.Fatal("invalid isolated migration fixture connection parameter")
		}
		switch key {
		case "host", "port", "dbname", "user", "sslmode":
			settings[key] = value
		default:
			t.Fatal("unexpected isolated migration fixture connection parameter")
		}
	}
	port, err := strconv.ParseUint(settings["port"], 10, 16)
	user := settings["user"]
	if settings["dbname"] != expectedDB || err != nil || port == 0 ||
		!migrationIdentifier.MatchString(user) || settings["sslmode"] != "disable" {
		t.Fatal("use the named migration fixture database, explicit fixture user and port, and sslmode=disable")
	}
	socket := settings["host"]
	if !filepath.IsAbs(socket) || strings.ContainsAny(socket, ",\\'\"") {
		t.Fatal("migration fixture requires a single absolute Unix socket directory")
	}
	fi, err := os.Lstat(socket)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatal("migration fixture requires a private temporary Unix socket directory with mode 0700")
	}
	socket, err = filepath.EvalSymlinks(socket)
	if err != nil || !migrationTempChild(socket) || strings.ContainsAny(socket, ",\\'\" \t\n\r") {
		t.Fatal("migration fixture Unix socket must resolve inside a temporary directory")
	}
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s sslmode=disable connect_timeout=3 lock_timeout=5000 statement_timeout=30000",
		socket, port, expectedDB, user)
	db := openPhase1MigrationDB(t, dsn, "public")
	var safe bool
	err = db.QueryRowContext(t.Context(), `
		SELECT current_database()=$1 AND current_user=$2
			AND inet_client_addr() IS NULL AND inet_server_addr() IS NULL
			AND current_setting('listen_addresses') = ''
			AND current_setting('server_version_num')::int / 10000 = 18
			AND EXISTS (SELECT FROM pg_roles WHERE rolname=current_user
				AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
			AND NOT EXISTS (SELECT FROM pg_namespace
				WHERE nspname NOT IN ('public', 'information_schema', $3) AND nspname !~ '^pg_')
			AND NOT EXISTS (SELECT FROM pg_class c
				JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public')
			AND NOT EXISTS (SELECT FROM pg_proc p
				JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='public')
			AND NOT EXISTS (SELECT FROM pg_type ty
				JOIN pg_namespace n ON n.oid=ty.typnamespace WHERE n.nspname='public')`, expectedDB, user, allowedSchema).Scan(&safe)
	if err != nil || !safe {
		t.Fatalf("refusing migration fixture: require an empty isolated PostgreSQL 18 database and unprivileged fixture role: %v", err)
	}
	return db, dsn
}

func migrationTempChild(path string) bool {
	for _, root := range []string{"/tmp", "/private/tmp", os.TempDir()} {
		resolved, err := filepath.EvalSymlinks(root)
		if err != nil {
			continue
		}
		relative, err := filepath.Rel(resolved, path)
		if err == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func openPhase1MigrationDB(t *testing.T, dsn, schema string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn+" search_path="+schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	var actual string
	if err := db.QueryRowContext(t.Context(), `SELECT current_schema()`).Scan(&actual); err != nil || actual != schema {
		t.Fatalf("cannot verify isolated fixture search path %q: %v", schema, err)
	}
	return db
}

func migrationNamespace(t *testing.T, db *sql.DB, dsn, schema string) *sql.DB {
	t.Helper()
	quoted := pq.QuoteIdentifier(schema)
	migrationExec(t, db, "CREATE SCHEMA "+quoted)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		if _, err := db.ExecContext(ctx, "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("clean up owned fixture schema: %v", err)
		}
	})
	return openPhase1MigrationDB(t, dsn, schema)
}

func initPhase1Migration(t *testing.T, db *sql.DB) {
	t.Helper()
	if err := InitSchema(db); err != nil {
		t.Fatalf("apply real combined core and Jarvis initializer: %v", err)
	}
}

func migrationExec(t *testing.T, db *sql.DB, statement string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), statement, args...); err != nil {
		t.Fatal(err)
	}
}

func migrationAssert(t *testing.T, db *sql.DB, description, statement string, args ...any) {
	t.Helper()
	var ok bool
	if err := db.QueryRowContext(t.Context(), statement, args...).Scan(&ok); err != nil || !ok {
		t.Fatalf("%s: condition=%v error=%v", description, ok, err)
	}
}

func assertMigrationPQError(t *testing.T, db *sql.DB, code, constraint, statement string, args ...any) {
	t.Helper()
	_, err := db.ExecContext(t.Context(), statement, args...)
	var pgErr *pq.Error
	if !errors.As(err, &pgErr) || string(pgErr.Code) != code || pgErr.Constraint != constraint {
		t.Fatalf("want SQLSTATE %s from %s, got %v", code, constraint, err)
	}
}

func migrationSchemaFingerprint(t *testing.T, db *sql.DB) string {
	t.Helper()
	var fingerprint string
	if err := db.QueryRowContext(t.Context(), `
		SELECT md5(jsonb_build_object(
			'columns', (SELECT jsonb_agg(to_jsonb(c) - 'table_catalog' ORDER BY table_name, ordinal_position)
				FROM information_schema.columns c WHERE table_schema = current_schema()),
			'constraints', (SELECT jsonb_agg(jsonb_build_array(r.relname, c.conname, c.convalidated, pg_get_constraintdef(c.oid))
				ORDER BY r.relname, c.conname) FROM pg_constraint c JOIN pg_class r ON r.oid=c.conrelid
				WHERE c.connamespace=current_schema()::regnamespace),
			'indexes', (SELECT jsonb_agg(indexdef ORDER BY tablename, indexname)
				FROM pg_indexes WHERE schemaname=current_schema()))::text)`).Scan(&fingerprint); err != nil {
		t.Fatal(err)
	}
	return fingerprint
}

func assertPhase1Schema(t *testing.T, db *sql.DB) {
	t.Helper()
	migrationAssert(t, db, "Phase 1 names and validates required constraints", `
		SELECT COUNT(*)=5
		FROM (VALUES ('files','files_metadata_shape'), ('files','files_scope_shape'),
			('release_tasks','release_task_upgrade_kind'), ('jarvis_shadow_rules','jarvis_shadow_rule_scope_shape'),
			('release_attended_attempts','release_attended_attempt_state')) required(table_name,constraint_name)
		JOIN pg_constraint c ON c.conrelid=required.table_name::regclass AND c.conname=required.constraint_name
		WHERE c.contype='c' AND c.convalidated`)
	migrationAssert(t, db, "one validated, partial, unique index for in-flight attendance by batch and member", `
		SELECT indisunique AND indisvalid AND indpred IS NOT NULL
			AND pg_get_indexdef(indexrelid,1,true)='batch_id'
			AND pg_get_indexdef(indexrelid,2,true)='device_id'
			AND pg_get_expr(indpred,indrelid) LIKE '%dispatching%'
			AND pg_get_expr(indpred,indrelid) LIKE '%attending%'
			AND pg_get_expr(indpred,indrelid) LIKE '%delivery_unknown%'
		FROM pg_index WHERE indexrelid='release_attended_one_inflight'::regclass
			AND indrelid='release_attended_attempts'::regclass`)
	migrationAssert(t, db, "new metadata stays nullable for old file/release/enrollment writers", `
		SELECT COUNT(*)=7 AND bool_and(is_nullable='YES' AND column_default IS NULL)
		FROM information_schema.columns WHERE table_schema=current_schema() AND (
			(table_name='files' AND column_name IN ('purpose','platform','target_models','artifact_version'))
			OR (table_name='release_tasks' AND column_name='upgrade_kind')
			OR (table_name='device_enrollments' AND column_name IN ('target_org_project_id','target_org_labels')))`)
	migrationAssert(t, db, "B-1 and B-5 tables plus original management and Jarvis audit tables", `
		SELECT to_regclass('project_organization_paths') IS NOT NULL
			AND to_regclass('device_enrollment_approval_audit') IS NOT NULL
			AND to_regclass('remote_desktop_sessions') IS NOT NULL
			AND to_regclass('jarvis_shadow_events') IS NOT NULL
			AND to_regclass('auth_tokens') IS NOT NULL`)
}

type migrationShadowCheck struct {
	name       string
	definition string
}

func oldShadowScopeCheck(t *testing.T, db *sql.DB) migrationShadowCheck {
	t.Helper()
	var check migrationShadowCheck
	if err := db.QueryRowContext(t.Context(), `
		SELECT conname,pg_get_expr(conbin,conrelid)
		FROM pg_constraint WHERE conrelid='jarvis_shadow_rules'::regclass
			AND contype='c' AND cardinality(conkey)=3`).Scan(&check.name, &check.definition); err != nil {
		t.Fatal(err)
	}
	if check.name == "jarvis_shadow_rule_scope_shape" ||
		check.definition != "(((project_id IS NULL) = (label_key IS NULL)) AND ((label_key IS NULL) = (label_value IS NULL)))" {
		t.Fatalf("historical shadow scope shape differs: %+v", check)
	}
	return check
}

const migrationInsertRootRule = `INSERT INTO jarvis_shadow_rules(id,project_id,name,predicate,window_seconds,created_by)
	VALUES($1,$2,'synthetic project root','DEVICE_ERROR',60,$3)`

const phase1HistoricalRows = `
INSERT INTO devices (id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
VALUES ('migration-legacy','synthetic legacy','fixture','','offline',now(),'','{}',now(),'{}'),
	('migration-hidden','synthetic hidden','fixture','','offline',now(),'','{}',now(),'{}');
INSERT INTO users(id,username,password_hash,role,scope_mode,principal_kind)
VALUES ('migration-operator','fixture-operator','synthetic','operator','restricted','human'),
	('migration-viewer','fixture-viewer','synthetic','viewer','restricted','human');
INSERT INTO auth_tokens(token_hash,user_id,credential_version,expires_at)
VALUES (repeat('a',64),'migration-operator',1,now()+interval '1 hour');
INSERT INTO remote_desktop_sessions (id, initiator_user_id, initiator_username, device_id, label_scope, entry, status, end_reason)
VALUES ('migration-remote-audit','migration-operator','fixture-operator','migration-legacy','[]','dashboard','denied','denied:scope');
INSERT INTO label_keys (key,kind,controlled) VALUES ('site','dimension',true),('area','dimension',true);
INSERT INTO label_values (key,value) VALUES ('site','A'),('site','B'),('site','C'),('area','one');
INSERT INTO user_label_grants (user_id,key,value) VALUES ('migration-operator','site','A');
INSERT INTO projects (id,display_name,dimensions) VALUES ('migration-project','Migration Ops',ARRAY['site','area']);
INSERT INTO device_labels (device_id,key,value) VALUES
	('migration-legacy','site','A'),('migration-legacy','area','one'),('migration-hidden','site','B');
INSERT INTO device_network(device_id,net_type,received_at) VALUES ('migration-legacy','NET_UNKNOWN',now());
INSERT INTO device_telemetry_samples(device_id,cpu_percent,memory_percent,network_rx_bytes,received_at)
VALUES ('migration-legacy',0,NULL,128,now());
INSERT INTO enrollment_installer_keys (id,secret_hash) VALUES ('migration-key',repeat('b',64));
INSERT INTO device_enrollments (device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,hostname,label_key,label_value)
VALUES ('migration-legacy-request','synthetic','migration-key','pending','FIXTURE','fixture','site','A');
INSERT INTO files(file_id,file_name,file_size,file_type,sha256,storage_path,scope_mode,scope_key,scope_value,owner_user_id)
VALUES ('11111111-1111-4111-8111-111111111111','legacy.apk',128,'apk',repeat('c',64),'synthetic/legacy.apk',
	'restricted','site','A','migration-operator');
INSERT INTO release_tasks(task_id,name,file_id,file_type,status,needs_attended_devices)
VALUES ('22222222-2222-4222-8222-222222222222','synthetic legacy','11111111-1111-4111-8111-111111111111','apk','running',1);
INSERT INTO release_batches(task_id,batch_id,batch_number,status,total_devices)
VALUES ('22222222-2222-4222-8222-222222222222','33333333-3333-4333-8333-333333333333',1,'pushing',1);
INSERT INTO release_batch_devices(batch_id,device_id,file_id,status,downloaded_bytes)
VALUES ('33333333-3333-4333-8333-333333333333','migration-legacy','11111111-1111-4111-8111-111111111111','needs_attended',128);
INSERT INTO jarvis_shadow_rules(id,project_id,label_key,label_value,name,predicate,window_seconds,created_by)
VALUES ('44444444-4444-4444-8444-444444444444',NULL,NULL,NULL,'legacy all','DEVICE_ERROR',60,'migration-operator'),
	('44444444-4444-4444-8444-444444444445','migration-project','site','A','legacy exact','DEVICE_ERROR',60,'migration-operator');
INSERT INTO jarvis_shadow_events(id,rule_id,device_id,state,evidence,updated_by)
VALUES ('55555555-5555-4555-8555-555555555555','44444444-4444-4444-8444-444444444445',
	'migration-legacy','NEEDS_EVIDENCE','{}','migration-operator');
`

func phase1VersionedSeed() string {
	return strings.NewReplacer(
		"INSERT INTO devices", "INSERT INTO fleet.devices",
		"INSERT INTO users", "INSERT INTO iam.users",
		"INSERT INTO auth_tokens", "INSERT INTO iam.auth_tokens",
		"INSERT INTO remote_desktop_sessions", "INSERT INTO ops.remote_desktop_sessions",
		"INSERT INTO label_keys", "INSERT INTO fleet.label_keys",
		"INSERT INTO label_values", "INSERT INTO fleet.label_values",
		"INSERT INTO user_label_grants", "INSERT INTO iam.user_label_grants",
		"INSERT INTO projects", "INSERT INTO fleet.projects",
		"INSERT INTO device_labels", "INSERT INTO fleet.device_labels",
		"INSERT INTO device_network", "INSERT INTO fleet.device_network",
		"INSERT INTO device_telemetry_samples", "INSERT INTO telemetry.device_telemetry_samples",
		"INSERT INTO enrollment_installer_keys", "INSERT INTO fleet.enrollment_installer_keys",
		"INSERT INTO device_enrollments", "INSERT INTO fleet.device_enrollments",
		"INSERT INTO files", "INSERT INTO delivery.files",
		"INSERT INTO release_tasks", "INSERT INTO delivery.release_tasks",
		"INSERT INTO release_batches", "INSERT INTO delivery.release_batches",
		"INSERT INTO release_batch_devices", "INSERT INTO delivery.release_batch_devices",
		"INSERT INTO jarvis_shadow_rules", "INSERT INTO jarvis.shadow_rules",
		"INSERT INTO jarvis_shadow_events", "INSERT INTO jarvis.shadow_events",
	).Replace(phase1HistoricalRows)
}

func migrationLegacyFingerprint(t *testing.T, db *sql.DB) string {
	t.Helper()
	var fingerprint string
	if err := db.QueryRowContext(t.Context(), `
		SELECT jsonb_build_object(
			'device',(SELECT to_jsonb(d) FROM devices d WHERE id='migration-legacy'),
			'file',(SELECT to_jsonb(f)-ARRAY['purpose','platform','target_models','artifact_version','setup_only'] FROM files f
				WHERE file_id='11111111-1111-4111-8111-111111111111'),
			'task',(SELECT to_jsonb(r)-'upgrade_kind' FROM release_tasks r WHERE task_id='22222222-2222-4222-8222-222222222222'),
			'batch',(SELECT to_jsonb(r) FROM release_batches r WHERE batch_id='33333333-3333-4333-8333-333333333333'),
			'member',(SELECT to_jsonb(r) FROM release_batch_devices r WHERE batch_id='33333333-3333-4333-8333-333333333333'),
			'enrollment',(SELECT to_jsonb(e)-ARRAY['target_org_project_id','target_org_labels']
				FROM device_enrollments e WHERE device_id='migration-legacy-request'),
			'installer',(SELECT to_jsonb(k)-'key_origin' FROM enrollment_installer_keys k WHERE id='migration-key'),
			'users',(SELECT jsonb_agg(to_jsonb(u)-'rbac_disabled_at' ORDER BY id) FROM users u),
			'auth',(SELECT jsonb_agg(to_jsonb(a)-ARRAY['session_id','session_kind','client_summary',
				'client_ip_prefix','last_seen_at','revoked_at'] ORDER BY token_hash) FROM auth_tokens a),
			'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY user_id,key,value) FROM user_label_grants g),
			'remote_audit',(SELECT to_jsonb(a) FROM remote_desktop_sessions a WHERE id='migration-remote-audit'),
			'network',(SELECT to_jsonb(n) FROM device_network n WHERE device_id='migration-legacy'),
			'telemetry',(SELECT to_jsonb(t) FROM device_telemetry_samples t WHERE device_id='migration-legacy'),
			'shadow_rules',(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM jarvis_shadow_rules r
				WHERE id IN ('44444444-4444-4444-8444-444444444444','44444444-4444-4444-8444-444444444445')),
			'shadow_event',(SELECT to_jsonb(e) FROM jarvis_shadow_events e WHERE id='55555555-5555-4555-8555-555555555555')
		)::text`).Scan(&fingerprint); err != nil {
		t.Fatal(err)
	}
	return fingerprint
}

func assertMigrationLegacyRows(t *testing.T, db *sql.DB, original string) {
	t.Helper()
	if got := migrationLegacyFingerprint(t, db); got != original {
		t.Fatal("historical migration changed an existing row or audit record")
	}
	// Phase 2 intentionally annotates eligible Phase 1 credentials. Keep
	// comparing every old field above, and require only the approved new fields.
	migrationAssert(t, db, "historical human token gains only legacy session identity", `
		SELECT session_id IS NOT NULL AND session_kind='legacy_human' AND client_summary IS NULL
			AND client_ip_prefix IS NULL AND last_seen_at IS NULL AND revoked_at IS NULL
		FROM auth_tokens WHERE token_hash=repeat('a',64)`)
	migrationAssert(t, db, "old records retain SQL NULL for all additive fields", `
		SELECT (SELECT purpose IS NULL AND platform IS NULL AND target_models IS NULL AND artifact_version IS NULL
			FROM files WHERE file_id='11111111-1111-4111-8111-111111111111')
		AND (SELECT upgrade_kind IS NULL FROM release_tasks WHERE task_id='22222222-2222-4222-8222-222222222222')
		AND (SELECT target_org_project_id IS NULL AND target_org_labels IS NULL
			FROM device_enrollments WHERE device_id='migration-legacy-request')`)
}

func assertPhase1MigrationData(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := t.Context()
	st := NewPGStore(db)
	migrationAssert(t, db, "migration introduces no synthetic org paths, approval audit or attendance data", `
		SELECT NOT EXISTS(SELECT FROM fleet.project_organization_paths)
			AND NOT EXISTS(SELECT FROM fleet.device_enrollment_approval_audit)
			AND NOT EXISTS(SELECT FROM delivery.release_attended_attempts)`)

	// B-1: a materialized empty path is visible to a global account, but
	// cannot disclose sibling org names or counts to a restricted account.
	node, created, err := st.RegisterOrganizationPath(ctx, migrationProject, []LabelValue{{Key: "site", Value: "C"}})
	if err != nil || !created || node.DeviceCount != 0 || node.ID == "" {
		t.Fatalf("register controlled empty branch on upgraded schema: %+v, created=%t, error=%v", node, created, err)
	}
	if again, created, err := st.RegisterOrganizationPath(ctx, migrationProject, node.Path); err != nil || created || again.ID != node.ID {
		t.Fatalf("registered organization path is not idempotent: %+v, created=%t, error=%v", again, created, err)
	}
	migrationAssert(t, db, "B-1 path physically exists with zero matched device labels", `
		SELECT EXISTS (SELECT FROM fleet.project_organization_paths WHERE project_id=$1 AND node_id=$2)
			AND NOT EXISTS (SELECT FROM fleet.device_labels WHERE key='site' AND value='C')`, migrationProject, node.ID)
	assertMigrationPQError(t, db, "23514", "project_organization_paths_path_check",
		`INSERT INTO fleet.project_organization_paths(project_id,node_id,path) VALUES($1,repeat('0',64),'{}')`, migrationProject)
	// 013 retains the ordinary human credential but does not infer a node
	// grant from a historical standalone label.
	user, err := st.GetUserByToken(strings.Repeat("a", 64))
	if err != nil || user == nil || user.ID != migrationOperator || user.ScopeMode != ScopeRestricted ||
		user.PrincipalKind != PrincipalHuman || len(user.LabelGrants) != 0 {
		t.Fatalf("013 historical credential or discarded authority: %+v, %v", user, err)
	}
	migrationAssert(t, db, "013 discards unproven historical grants", `
		SELECT NOT EXISTS(SELECT FROM iam.user_label_grants)
			AND NOT EXISTS(SELECT FROM iam.rbac_bindings WHERE user_id=$1)`, migrationOperator)
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	for _, site := range []string{"A", "B"} {
		if _, _, err := st.RegisterOrganizationPath(ctx, migrationProject, []LabelValue{{Key: "site", Value: site}}); err != nil {
			t.Fatal(err)
		}
	}
	pathA := []LabelValue{{Key: "site", Value: "A"}}
	grantJarvisPGRole(t, db, migrationOperator, migrationProject, OrganizationNodeID(migrationProject, pathA), true,
		"enrollment.read", "enrollment.approve", "device.read", "file.read")
	projection, err := st.ReadRBACNodeProjection(ctx, migrationOperator, "device.read")
	if err != nil || !projection.Allowed() {
		t.Fatalf("explicit migration fixture node unavailable: %+v, %v", projection, err)
	}
	for _, hidden := range []string{"B", "C"} {
		query := OrganizationTreeQuery{ProjectID: migrationProject, Search: hidden, Page: 1, PageSize: 20}
		global, err := st.ListOrganizationTree(ctx, OrganizationScope{Global: true}, query)
		if err != nil || global.Total != 1 || len(global.Nodes) != 1 || global.Nodes[0].Name != hidden {
			t.Fatalf("B-1 global organization projection for %q: %+v, error=%v", hidden, global, err)
		}
		page, err := st.ListOrganizationTree(ctx, OrganizationScope{Nodes: projection.Nodes}, query)
		if err != nil || page.Total != 0 || len(page.Nodes) != 0 || len(page.Ancestors) != 0 {
			t.Fatalf("B-1 restricted projection exposed %q: %+v, error=%v", hidden, page, err)
		}
	}

	// B-4: old samples still distinguish a real zero from an unavailable field.
	telemetry, err := st.GetLatestDeviceTelemetry(ctx, migrationLegacyDevice)
	if err != nil || telemetry == nil || telemetry.CPUPercent == nil || *telemetry.CPUPercent != 0 ||
		telemetry.MemoryPercent != nil || telemetry.NetworkRxBytes == nil || *telemetry.NetworkRxBytes != 128 {
		t.Fatalf("B-4 legacy telemetry changed: %+v, %v", telemetry, err)
	}
	network, err := st.GetDeviceNetworkInfo(ctx, migrationLegacyDevice)
	if err != nil || network == nil || network.NetType != "NET_UNKNOWN" || network.ReportedAt != nil || network.ReceivedAt == nil {
		t.Fatalf("B-4 legacy network availability changed: %+v, %v", network, err)
	}

	assertPhase1MigrationEnrollment(t, db, st)

	// B-6: an old reader's file_type stays intact, and a new reader computes a
	// fallback only for display. Exercise DB enforcement separately.
	file, err := st.GetFileByID(migrationLegacyFile)
	if err != nil || file == nil || file.FileType != "apk" {
		t.Fatalf("B-6 legacy file binding: %+v, %v", file, err)
	}
	effective, source := file.EffectiveMetadata()
	if source != FilePurposeLegacyFallback || effective.Purpose != FilePurposeBusinessApp || effective.Platform != "android" {
		t.Fatalf("B-6 wrong effective legacy metadata: %+v, source=%s", effective, source)
	}
	filter := FileCatalogQuery{Purpose: FilePurposeBusinessApp, Platform: "android"}
	files, total, err := st.ListFilteredFilesForScope(ctx, FileCatalogScopeForRBAC(projection), filter, 1, 10)
	if err != nil || total != 1 || len(files) != 1 || files[0].FileID != migrationLegacyFile {
		t.Fatalf("B-6 effective legacy metadata filter under authorized scope: total=%d, error=%v", total, err)
	}
	files, total, err = st.ListFilteredFilesForScope(ctx,
		FileCatalogScopeForRBAC(RBACNodeProjection{Nodes: []RBACDeviceNode{
			{ProjectID: migrationProject, PathKeys: []string{"site"}, PathValues: []string{"B"}},
		}}), filter, 1, 10)
	if err != nil || total != 0 || len(files) != 0 {
		t.Fatalf("B-6 legacy file escaped ACL after new metadata filter: total=%d, error=%v", total, err)
	}
	assertMigrationPQError(t, db, "23514", "files_metadata_shape", `UPDATE delivery.files SET platform='windows' WHERE file_id=$1`, migrationLegacyFile)
	assertMigrationPQError(t, db, "23514", "files_metadata_shape", `UPDATE delivery.files SET purpose='invented' WHERE file_id=$1`, migrationLegacyFile)
	assertMigrationPQError(t, db, "23514", "release_task_upgrade_kind", `UPDATE delivery.release_tasks SET upgrade_kind='ota_firmware'`)
	migrationExec(t, db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,purpose,platform,target_models,artifact_version)
		VALUES($1,'synthetic.bin',8,'system',repeat('d',64),'synthetic/new.bin','ota_firmware','linux',ARRAY['fixture-model'],'v1')`, migrationNewFile)
	assertMigrationPQError(t, db, "23514", "files_metadata_shape", `UPDATE delivery.files SET target_models=NULL WHERE file_id=$1`, migrationNewFile)
	migrationAssert(t, db, "B-6 explicitly typed artifact preserves legacy system transport", `
		SELECT file_type='system' AND purpose='ota_firmware' AND platform='linux'
			AND target_models=ARRAY['fixture-model'] AND artifact_version='v1' FROM delivery.files WHERE file_id=$1`, migrationNewFile)

	// B-7: project root succeeds; half-shapes still fail the named CHECK.
	migrationExec(t, db, strings.Replace(migrationInsertRootRule, "jarvis_shadow_rules", "jarvis.shadow_rules", 1), migrationRootRule, migrationProject, migrationOperator)
	assertMigrationPQError(t, db, "23514", "jarvis_shadow_rule_scope_shape", `UPDATE jarvis.shadow_rules SET label_key='site' WHERE id=$1`, migrationRootRule)
	assertMigrationPQError(t, db, "23514", "jarvis_shadow_rule_scope_shape", `UPDATE jarvis.shadow_rules SET label_value='A' WHERE id=$1`, migrationRootRule)
}

func assertPhase1MigrationEnrollment(t *testing.T, db *sql.DB, st *PGStore) {
	t.Helper()
	ctx := t.Context()
	filter := ScopedEnrollmentFilter{
		EnrollmentFilter: EnrollmentFilter{Status: EnrollmentStatusPending}, Page: 1, PageSize: 10,
	}
	page, err := st.ListScopedEnrollments(ctx, migrationOperator, filter)
	if err != nil || page.Total != 0 {
		t.Fatalf("B-5 an unclassified historical enrollment escaped the explicit node scope: %+v, error=%v", page, err)
	}
	page, err = st.ListScopedEnrollments(ctx, RBACProtectedUserID, filter)
	if err != nil || page.Total != 1 || len(page.Records) != 1 || page.Records[0].DeviceID != "migration-legacy-request" ||
		page.Records[0].TargetOrg != nil || page.Records[0].DeviceToken != "" {
		t.Fatalf("B-5 historical unclassified enrollment was not preserved: %+v, error=%v", page, err)
	}
	migrationExec(t, db, `INSERT INTO fleet.device_enrollments
		(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,hostname,label_key,label_value,
		 target_org_project_id,target_org_labels)
		VALUES('migration-approval','synthetic','migration-key','pending','FIXTURE','fixture approval','site','A',
		 'migration-project','[{"key":"site","value":"A"}]')`)
	target := &EnrollmentOrganization{ProjectID: migrationProject, Path: []LabelValue{{Key: "site", Value: "B"}}}
	selector := EnrollmentSelector{DeviceIDs: []string{"migration-approval"}, ShortCode: "FIXTURE"}
	if n, err := st.ApproveEnrollmentsScoped(ctx, migrationOperator, selector, target); n != 0 || !errors.Is(err, ErrEnrollmentForbidden) {
		t.Fatalf("B-5 cross-Scope approval should fail: count=%d, error=%v", n, err)
	}
	target.Path = []LabelValue{{Key: "site", Value: "A"}, {Key: "area", Value: "undefined"}}
	if n, err := st.ApproveEnrollmentsScoped(ctx, migrationOperator, selector, target); n != 0 || !errors.Is(err, ErrEnrollmentOrgInvalid) {
		t.Fatalf("B-5 invalid controlled label should fail: count=%d, error=%v", n, err)
	}
	migrationAssert(t, db, "B-5 refusals leave state, device and approval audit unchanged", `
		SELECT status='pending' AND target_org_project_id='migration-project'
			AND target_org_labels='[{"key":"site","value":"A"}]'::jsonb
			AND NOT EXISTS (SELECT FROM fleet.device_enrollment_approval_audit)
			AND NOT EXISTS (SELECT FROM fleet.devices WHERE id=e.device_id)
		FROM fleet.device_enrollments e WHERE e.device_id='migration-approval'`)
	target.Path[1].Value = "one"
	if n, err := st.ApproveEnrollmentsScoped(ctx, migrationOperator, selector, target); n != 1 || err != nil {
		t.Fatalf("B-5 legitimate approval on upgraded schema: count=%d, error=%v", n, err)
	}
	migrationAssert(t, db, "B-5 successful approval includes the label set and named audit", `
		SELECT e.status='active' AND e.target_org_project_id='migration-project'
			AND e.target_org_labels='[{"key":"site","value":"A"},{"key":"area","value":"one"}]'::jsonb
			AND a.actor_user_id='migration-operator' AND a.actor_username='fixture-operator'
			AND (SELECT COUNT(*) FROM fleet.device_labels WHERE device_id=e.device_id AND source='enroll' AND locked)=2
		FROM fleet.device_enrollments e JOIN fleet.device_enrollment_approval_audit a ON a.enrollment_id=e.id
		WHERE e.device_id='migration-approval'`)
}

func rehearsePhase1RollbackPrerequisites(t *testing.T, db *sql.DB, legacyCheck migrationShadowCheck) {
	t.Helper()
	ctx := t.Context()
	st := NewPGStore(db)
	migrationExec(t, db, `
		INSERT INTO fleet.devices (id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES ('migration-new','synthetic new','fixture','','offline',now(),'','{}',now(),'{}');
		INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,upgrade_kind,status,needs_attended_devices)
		VALUES ('22222222-2222-4222-8222-222222222223','synthetic new','11111111-1111-4111-8111-111111111111',
			'apk','business_app','running',1);
		INSERT INTO delivery.release_batches(task_id,batch_id,batch_number,status,total_devices)
		VALUES ('22222222-2222-4222-8222-222222222223','33333333-3333-4333-8333-333333333334',1,'pushing',1);
		INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status,downloaded_bytes)
		VALUES ('33333333-3333-4333-8333-333333333334','migration-new','11111111-1111-4111-8111-111111111111','needs_attended',128);
	`)
	migrationExec(t, db, `INSERT INTO fleet.device_enrollments
		(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,device_token)
		VALUES($1,'synthetic','migration-key','active','FIXTURE',$2)`, migrationNewDevice, migrationNewToken)

	now := time.Now().UTC().Truncate(time.Microsecond)
	attempt, err := st.ReserveReleaseAttendance(ctx, ReleaseAttendanceReservation{
		TaskID: migrationNewTask, BatchID: migrationNewBatch, DeviceID: migrationNewDevice, FileID: migrationLegacyFile,
		CommandID: "migration-attended-command", ActorID: migrationOperator, ActorName: "fixture-operator",
		RequestedAt: now, ExpiresAt: now.Add(time.Hour),
	})
	if err != nil || attempt == nil || attempt.State != ReleaseAttendanceDispatching {
		t.Fatalf("B-8 reserve on upgraded schema: %+v, error=%v", attempt, err)
	}
	const insertAudit = `INSERT INTO delivery.release_attended_attempts
		(attempt_id,batch_id,device_id,command_id,revision,actor_id,actor_name,state,requested_at,expires_at)
		VALUES($1,$2,$3,$1::uuid::text,now(),'synthetic','fixture',$4,now(),now()+interval '1 hour')`
	assertMigrationPQError(t, db, "23505", "release_attended_one_inflight", insertAudit,
		"66666666-6666-4666-8666-666666666666", migrationNewBatch, migrationNewDevice, ReleaseAttendanceAttending)
	assertMigrationPQError(t, db, "23514", "release_attended_attempt_state", insertAudit,
		"66666666-6666-4666-8666-666666666666", migrationNewBatch, migrationNewDevice, "invalid")
	assertMigrationPQError(t, db, "23503", "release_attended_attempts_batch_id_device_id_fkey", insertAudit,
		"66666666-6666-4666-8666-666666666666", migrationNewBatch, migrationLegacyDevice, ReleaseAttendanceAttending)
	// A terminal attempt can coexist with the in-flight attempt.
	migrationExec(t, db, `INSERT INTO delivery.release_attended_attempts
		(attempt_id,batch_id,device_id,command_id,revision,actor_id,actor_name,state,requested_at,expires_at,resolved_at,result_code)
		VALUES('66666666-6666-4666-8666-666666666666',$1,$2,'historical-dispatch-failure',
			now(),'synthetic','fixture','dispatch_failed',now(),now()+interval '1 hour',now(),'SYNTHETIC_FAILURE')`,
		migrationNewBatch, migrationNewDevice)
	attempt, err = st.FinalizeReleaseAttendance(ctx, attempt.AttemptID, ReleaseAttendanceDeliveryUnknown, "SYNTHETIC_UNCERTAIN")
	if err != nil || attempt == nil || attempt.State != ReleaseAttendanceDeliveryUnknown || attempt.ResolvedAt != nil || !attempt.InFlight() {
		t.Fatalf("B-8 uncertain delivery still blocks rollback: %+v, error=%v", attempt, err)
	}
	assertMigrationPQError(t, db, "23505", "release_attended_one_inflight", insertAudit,
		"66666666-6666-4666-8666-666666666667", migrationNewBatch, migrationNewDevice, ReleaseAttendanceDispatching)
	migrationAssert(t, db, "both project-root scope and unsettled attendance require isolation before rollback", `
		SELECT EXISTS (SELECT FROM jarvis.shadow_rules WHERE id=$1 AND enabled)
			AND EXISTS (SELECT FROM delivery.release_attended_attempts WHERE attempt_id=$2 AND state='delivery_unknown')`, migrationRootRule, attempt.AttemptID)

	// B-7: turning off a rule stops evaluation. The old CHECK rejects even a
	// disabled root, so move this fixture's root to a separate archive before
	// testing old-schema compatibility. Old rules and dependent events remain.
	reinstateLegacyCheck := "ALTER TABLE jarvis.shadow_rules ADD CONSTRAINT " +
		pq.QuoteIdentifier(legacyCheck.name) + " CHECK (" + legacyCheck.definition + ")"
	assertMigrationPQError(t, db, "23514", legacyCheck.name, reinstateLegacyCheck)
	migrationExec(t, db, `UPDATE jarvis.shadow_rules SET enabled=false WHERE id=$1`, migrationRootRule)
	assertMigrationPQError(t, db, "23514", legacyCheck.name, reinstateLegacyCheck)
	migrationExec(t, db, `CREATE TABLE phase1_fixture_shadow_archive AS SELECT * FROM jarvis.shadow_rules WITH NO DATA`)
	migrationExec(t, db, `
		WITH isolated AS (
			DELETE FROM jarvis.shadow_rules r WHERE r.id=$1 AND r.project_id=$2
				AND r.label_key IS NULL AND r.label_value IS NULL AND NOT r.enabled
				AND NOT EXISTS (SELECT FROM jarvis.shadow_events WHERE rule_id=r.id)
			RETURNING r.*
		)
		INSERT INTO phase1_fixture_shadow_archive SELECT * FROM isolated`, migrationRootRule, migrationProject)
	migrationAssert(t, db, "B-7 disabled fixture rule and attribution survive isolation", `
		SELECT EXISTS (SELECT FROM phase1_fixture_shadow_archive WHERE id=$1 AND project_id=$2
			AND created_by=$3 AND NOT enabled) AND NOT EXISTS (SELECT FROM jarvis.shadow_rules WHERE id=$1)`,
		migrationRootRule, migrationProject, migrationOperator)
	migrationExec(t, db, reinstateLegacyCheck)

	// B-8: settle through the real authenticated report transaction using
	// synthetic evidence. Keep both audit attempts and the batch member.
	report := &ReleaseBatchDevice{
		BatchID: migrationNewBatch, DeviceID: migrationNewDevice, FileID: migrationLegacyFile, Status: "installed", DownloadedBytes: 128,
	}
	evidence := ReleaseAttendanceEvidence{FileID: migrationLegacyFile, DeviceIDs: []string{migrationNewDevice}, Tokens: []string{"wrong-fixture-token"}}
	if applied, err := st.ApplyReleaseStatusReport(ctx, report, evidence); applied || !errors.Is(err, ErrReleaseAttendanceEvidence) {
		t.Fatalf("B-8 unauthenticated evidence affected an in-flight attempt: applied=%t, error=%v", applied, err)
	}
	migrationAssert(t, db, "denied proof leaves unresolved attempt and original member state", `
		SELECT a.state='delivery_unknown' AND a.resolved_at IS NULL AND d.status='needs_attended'
		FROM delivery.release_attended_attempts a JOIN delivery.release_batch_devices d USING (batch_id,device_id)
		WHERE a.attempt_id=$1`, attempt.AttemptID)
	evidence.Tokens[0] = migrationNewToken
	if applied, err := st.ApplyReleaseStatusReport(ctx, report, evidence); !applied || err != nil {
		t.Fatalf("B-8 authenticated terminal report: applied=%t, error=%v", applied, err)
	}
	migrationAssert(t, db, "no B-7 root or B-8 in-flight state remains, with resolution and audit intact", `
		SELECT a.state='succeeded' AND a.result_code='INSTALLED' AND a.resolved_at IS NOT NULL AND d.status='installed'
			AND (SELECT COUNT(*)=2 FROM delivery.release_attended_attempts)
			AND NOT EXISTS (SELECT FROM delivery.release_attended_attempts WHERE state IN ('dispatching','attending','delivery_unknown'))
			AND NOT EXISTS (SELECT FROM jarvis.shadow_rules WHERE project_id IS NOT NULL AND label_key IS NULL)
		FROM delivery.release_attended_attempts a JOIN delivery.release_batch_devices d USING (batch_id,device_id)
		WHERE a.attempt_id=$1`, attempt.AttemptID)
	migrationAssert(t, db, "reinstating the old rule-shape constraint preserves terminal audit and archived rule", `
		SELECT (SELECT COUNT(*)=2 FROM delivery.release_attended_attempts)
			AND EXISTS (SELECT FROM phase1_fixture_shadow_archive WHERE id=$1 AND NOT enabled)
			AND EXISTS (SELECT FROM pg_constraint WHERE conrelid='jarvis.shadow_rules'::regclass
				AND conname=$2 AND convalidated)`, migrationRootRule, legacyCheck.name)
}
