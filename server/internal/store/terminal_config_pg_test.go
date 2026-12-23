//go:build integration

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

func configFixtureDB(t *testing.T, key string) (*sql.DB, string, string) {
	t.Helper()
	dsn := os.Getenv(key)
	if dsn == "" {
		t.Skip(key + " not set")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	migrationAssert(t, db, "isolated PostgreSQL 18.3 owner", `SELECT current_setting('server_version_num')='180003'
		AND current_database() LIKE 'deviceops_%_test' AND inet_server_addr() IS NULL
		AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolreplication OR rolbypassrls)
		FROM pg_roles WHERE rolname=current_user`)
	schema := "config_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	out := migrationNamespace(t, db, dsn, schema)
	out.SetMaxOpenConns(12)
	return out, dsn, schema
}

func configSchemaDSN(dsn, schema string) string {
	if strings.Contains(dsn, "://") {
		if u, err := url.Parse(dsn); err == nil {
			values := u.Query()
			values.Set("search_path", schema)
			u.RawQuery = values.Encode()
			return u.String()
		}
	}
	return dsn + " search_path=" + schema
}

const configCatalogSignature = `SELECT encode(sha256(convert_to(string_agg(entry,E'\n' ORDER BY entry COLLATE "C"),'UTF8')),'hex')
	FROM (
	  SELECT 'constraint:'||rel.relname||':'||c.conname||':'||pg_get_constraintdef(c.oid,false) AS entry
	    FROM pg_constraint c JOIN pg_class rel ON rel.oid=c.conrelid
	   WHERE rel.relnamespace=current_schema()::regnamespace AND rel.relname IN
	      ('terminal_config_previews','terminal_config_tasks','terminal_config_targets','terminal_config_attempts',
	       'terminal_config_receipts','terminal_config_audit') AND c.contype<>'n'
	  UNION ALL
	  SELECT 'default:'||rel.relname||':'||a.attname||':'||pg_get_expr(def.adbin,def.adrelid,false)
	    FROM pg_attrdef def JOIN pg_class rel ON rel.oid=def.adrelid JOIN pg_attribute a
	      ON a.attrelid=def.adrelid AND a.attnum=def.adnum
	   WHERE rel.relnamespace=current_schema()::regnamespace AND rel.relname IN
	      ('terminal_config_previews','terminal_config_tasks','terminal_config_targets','terminal_config_attempts',
	       'terminal_config_receipts','terminal_config_audit')
	) catalog`

func configMigrationRuns(t *testing.T, db *sql.DB, dsn, schema, bin string) {
	t.Helper()
	var setupCode bool
	if bin != "" {
		cmd := exec.CommandContext(t.Context(), bin, configSchemaDSN(dsn, schema))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("real prior schema init failed: %v %s", err, out)
		}
		migrationAssert(t, db, "baseline has no config tables", `SELECT to_regclass('terminal_config_tasks') IS NULL`)
		migrationExec(t, db, `INSERT INTO devices (id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
			VALUES('baseline_keep','Synthetic legacy','fixture','offline','offline',now(),'fixture','{}',now(),'{}')`)
		migrationExec(t, db, `INSERT INTO users(id,username,password_hash,role,scope_mode,principal_kind)
			VALUES('baseline_config_owner','baseline_config_owner','unused fixture','operator','restricted','human');
			INSERT INTO auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
			VALUES(encode(sha256('synthetic baseline config session'::bytea),'hex'),
				'baseline_config_owner',now()+interval '20 minutes',1,gen_random_uuid(),'browser')`)
		migrationExec(t, db, `INSERT INTO user_label_grants(user_id,key,value) VALUES('baseline_config_owner','region','fixture');
			INSERT INTO device_labels(device_id,key,value,source) VALUES('baseline_keep','region','fixture','manual');
			INSERT INTO projects(id,display_name,dimensions) VALUES('baseline_config_org','Fixture org',ARRAY['region'])`)
		node := OrganizationNodeID("baseline_config_org", []LabelValue{{Key: "region", Value: "fixture"}})
		migrationExec(t, db, `INSERT INTO project_organization_paths(project_id,node_id,path)
			VALUES('baseline_config_org',$1,'[{"key":"region","value":"fixture"}]')`, node)
		migrationExec(t, db, `INSERT INTO terminal_app_config_profiles
			(id,name,platform,org_node_id,org_project_id,org_path_node_id,root,paths,enabled,revision,created_by,updated_by)
			VALUES($1,'Prior application profile','linux',$2,'baseline_config_org',$2,'/opt/fixture',ARRAY['config.json'],
				true,7,'baseline_config_owner','baseline_config_owner')`, uuid.NewString(), node)
		migrationExec(t, db, `INSERT INTO terminal_file_pull_policies
			(id,name,platform,path,comparable_path,extensions,max_mb,enabled,revision,created_by,updated_by)
			VALUES($1,'Prior pull policy','linux','/opt/fixture','/opt/fixture',ARRAY['*.log'],25,true,8,
				'baseline_config_owner','baseline_config_owner')`, uuid.NewString())
		migrationExec(t, db, `INSERT INTO files(file_id,file_name,file_size,file_type,sha256,storage_path)
			VALUES($1,'prior-fixture.apk',12,'apk',repeat('a',64),'fixture/payload.apk')`, uuid.NewString())
		if err := db.QueryRowContext(t.Context(), `SELECT to_regclass('setup_codes') IS NOT NULL`).Scan(&setupCode); err != nil {
			t.Fatal(err)
		}
		if setupCode {
			migrationExec(t, db, `INSERT INTO setup_codes(code_id,pepper_key_id,code_digest,issuer_id,project_id,
				org_node_id,org_path,kit_mode,approval_mode,max_uses)
			VALUES($1,'fixture',sha256('fixture'::bytea),'baseline_config_owner','baseline_config_org',$2,
				'[{"key":"region","value":"fixture"}]','auto','manual',3)`, uuid.NewString(), node)
		}
	}
	for i := 0; i < 2; i++ {
		if err := initPreBatch0Schema(db); err != nil {
			t.Fatalf("init iteration %d: %v", i+1, err)
		}
		var fingerprint string
		if err := db.QueryRowContext(t.Context(), configCatalogSignature).Scan(&fingerprint); err != nil {
			t.Fatal(err)
		}
		t.Logf("config catalog constraint/default SHA-256 %s", fingerprint)
		migrationAssert(t, db, "six deployment tables", `SELECT count(*)=6 FROM pg_class
			WHERE relnamespace=current_schema()::regnamespace AND relkind='r' AND relname IN (
			    'terminal_config_previews','terminal_config_tasks','terminal_config_targets',
			    'terminal_config_attempts','terminal_config_receipts','terminal_config_audit')`)
		migrationAssert(t, db, "empty deployment ledgers", `SELECT NOT EXISTS(SELECT 1 FROM terminal_config_attempts)
			AND NOT EXISTS(SELECT 1 FROM terminal_config_audit)`)
		if bin != "" {
			migrationAssert(t, db, "legacy device data still usable", `SELECT EXISTS(SELECT 1 FROM devices
				WHERE id='baseline_keep' AND name='Synthetic legacy' AND status='offline')
			  AND EXISTS(SELECT 1 FROM device_labels WHERE device_id='baseline_keep' AND key='region' AND value='fixture')
			  AND EXISTS(SELECT 1 FROM auth_tokens WHERE user_id='baseline_config_owner' AND session_kind='browser')
			  AND EXISTS(SELECT 1 FROM terminal_app_config_profiles WHERE name='Prior application profile' AND revision=7)
			  AND EXISTS(SELECT 1 FROM terminal_file_pull_policies WHERE name='Prior pull policy' AND revision=8)
			  AND EXISTS(SELECT 1 FROM files WHERE file_name='prior-fixture.apk' AND file_size=12 AND NOT setup_only)`)
			if setupCode {
				migrationAssert(t, db, "shortcode lineage remains usable", `SELECT EXISTS(SELECT 1 FROM setup_codes
					WHERE pepper_key_id='fixture' AND project_id='baseline_config_org' AND max_uses=3 AND used=0)`)
			}
		}
	}
}

func TestTerminalConfigPGMigration(t *testing.T) {
	t.Run("fresh_twice", func(t *testing.T) {
		db, dsn, schema := configFixtureDB(t, "DEVICEOPS_W2C_CONFIG_TEST_DSN")
		configMigrationRuns(t, db, dsn, schema, "")
	})
	for _, tc := range []struct{ name, dsn, bin string }{
		{"wave1_exact_twice", "DEVICEOPS_W2C_WAVE1_TEST_DSN", "DEVICEOPS_W2C_WAVE1_INIT_BIN"},
		{"w2a1_exact_twice", "DEVICEOPS_W2C_W2A1_TEST_DSN", "DEVICEOPS_W2C_W2A1_INIT_BIN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, dsn, schema := configFixtureDB(t, tc.dsn)
			bin := os.Getenv(tc.bin)
			if bin == "" {
				t.Fatalf("missing exact old initializer %s", tc.bin)
			}
			configMigrationRuns(t, db, dsn, schema, bin)
		})
	}
	t.Run("late_conflict_atomic", func(t *testing.T) {
		db, _, _ := configFixtureDB(t, "DEVICEOPS_W2C_CONFIG_TEST_DSN")
		migrationExec(t, db, `CREATE TABLE terminal_config_audit (
			audit_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,task_id uuid,device_id varchar(40),
			attempt_id uuid,actor_kind text,actor_id varchar(100),action text,reason text,before_state text,after_state text,occurred_at timestamptz)`)
		migrationExec(t, db, `INSERT INTO terminal_config_audit(reason) VALUES('fixture keep')`)
		if err := initPreBatch0Schema(db); err == nil {
			t.Fatal("incompatible table accepted")
		}
		migrationAssert(t, db, "entire earlier migration rolled back",
			`SELECT to_regclass('devices') IS NULL AND to_regclass('terminal_config_tasks') IS NULL
			AND to_regclass('terminal_config_previews') IS NULL AND
			(SELECT reason='fixture keep' FROM terminal_config_audit WHERE audit_id=1)`)
	})
	t.Run("wrong_index_rejected", func(t *testing.T) {
		db, _, _ := configFixtureDB(t, "DEVICEOPS_W2C_CONFIG_TEST_DSN")
		applyPreBatch0Fixture(t, db)
		migrationExec(t, db, `DROP INDEX ix_terminal_config_attempts_dispatch;
			CREATE INDEX ix_terminal_config_attempts_dispatch ON terminal_config_attempts(device_id,id,deadline_at) WHERE state='QUEUED'`)
		var pg *pq.Error
		if err := initPreBatch0Schema(db); !errors.As(err, &pg) || pg.Code != "42P16" {
			t.Fatalf("wrong index: %v", err)
		}
	})
	t.Run("same_shape_wrong_constraint", func(t *testing.T) {
		db, _, _ := configFixtureDB(t, "DEVICEOPS_W2C_CONFIG_TEST_DSN")
		applyPreBatch0Fixture(t, db)
		migrationExec(t, db, `ALTER TABLE terminal_config_previews DROP CONSTRAINT tc_preview_digest_ck,
			ADD CONSTRAINT tc_preview_digest_ck CHECK (octet_length(session_digest)=16 AND octet_length(request_sha256)=32)`)
		var pg *pq.Error
		if err := initPreBatch0Schema(db); !errors.As(err, &pg) || pg.Code != "42P16" {
			t.Fatalf("same-count wrong constraint: %v", err)
		}
		migrationAssert(t, db, "wrong prior constraint preserved by atomic rejection", `SELECT
			pg_get_constraintdef(oid) LIKE '%session_digest) = 16%' FROM pg_constraint
			WHERE conrelid='terminal_config_previews'::regclass AND conname='tc_preview_digest_ck'`)
	})
	t.Run("disabled_append_only_trigger", func(t *testing.T) {
		db, _, _ := configFixtureDB(t, "DEVICEOPS_W2C_CONFIG_TEST_DSN")
		applyPreBatch0Fixture(t, db)
		migrationExec(t, db, `ALTER TABLE terminal_config_receipts DISABLE TRIGGER tc_receipts_append_only`)
		var pg *pq.Error
		if err := initPreBatch0Schema(db); !errors.As(err, &pg) || pg.Code != "42P16" {
			t.Fatalf("prior invalid trigger silently masked: %v", err)
		}
	})
}

func seedConfigActor(t *testing.T, db *sql.DB, id, role, mode string) TerminalConfigActor {
	t.Helper()
	migrationExec(t, db, `INSERT INTO iam.users(id,username,password_hash,role,scope_mode,principal_kind)
		VALUES($1,$1,'unused fixture',$2,$3,'human')`, id, role, mode)
	return loginConfigActor(t, db, id)
}

func loginConfigActor(t *testing.T, db *sql.DB, id string) TerminalConfigActor {
	t.Helper()
	sum := sha256.Sum256([]byte("synthetic config session " + id))
	migrationExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES($1,$2,now()+interval '20 minutes',1,$3,'browser')`, hex.EncodeToString(sum[:]), id, uuid.NewString())
	return TerminalConfigActor{UserID: id, SessionDigest: sum[:]}
}

func seedConfigWriter(t *testing.T, db *sql.DB, id string) TerminalConfigActor {
	t.Helper()
	if err := withRBACMutation(t.Context(), db, func(tx *sql.Tx) error {
		return seedRBACActions(t.Context(), tx)
	}); err != nil {
		t.Fatal(err)
	}
	actor := seedConfigActor(t, db, id, "viewer", ScopeRestricted)
	role := uuid.NewString()
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,$2)`, role, "Fixture configuration writer "+id)
	migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
		SELECT $1,action FROM iam.rbac_actions WHERE action IN
		('device.read','file.read','config.read','config.preview.read','config.preview','config.confirm','config.rollback')`, role)
	migrationExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector) VALUES($1,$2,'global')`, id, role)
	return actor
}

func seedConfigDevice(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	migrationExec(t, db, `INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES('config-fixture',repeat('b',64)) ON CONFLICT DO NOTHING`)
	migrationExec(t, db, `INSERT INTO fleet.devices (id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,
	    platform,agent_version,capabilities,capabilities_received_at)
		VALUES($1,$1,'fixture','offline','online',now(),'test','{}',now(),'{}','linux','1.25.0',
		 '{"supportedFeatures":["capability_manifest_v1","config_runtime_v1"]}',now())`, id)
	migrationExec(t, db, `INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code)
		VALUES($1,repeat('a',64),'config-fixture','active','FIXT-URES')`, id)
}

func configRuntimeFixture(deviceIDs ...string) TerminalConfigPreviewSpec {
	rawOld, rawNew := "info", "warn"
	old, new := sha256.Sum256([]byte(rawOld)), sha256.Sum256([]byte(rawNew))
	res := TerminalConfigPreviewSpec{Kind: TerminalConfigRuntimeKind}
	for _, id := range deviceIDs {
		res.Targets = append(res.Targets, TerminalConfigPreviewTarget{DeviceID: id, State: "QUEUED", Platform: "linux", BaselineSHA256: old[:],
			TargetSHA256: new[:], Parameters: []TerminalConfigParameter{{Key: "agent_log_level", DefinitionRevision: 1, Text: &rawNew}},
			BaselineParameters: []TerminalConfigParameter{{Key: "agent_log_level", DefinitionRevision: 1, Text: &rawOld}}})
	}
	return res
}

func makeConfigPreview(t *testing.T, s *PGStore, actor TerminalConfigActor, ids ...string) TerminalConfigPreview {
	t.Helper()
	result, err := s.CreateTerminalConfigPreview(t.Context(), actor, configRuntimeFixture(ids...))
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func configConfirmRequest(preview TerminalConfigPreview) TerminalConfigConfirmInput {
	return TerminalConfigConfirmInput{PreviewID: preview.ID, PreviewSHA256: preview.RequestSHA256, IdempotencyKey: uuid.NewString(),
		Reason: "Approved synthetic test"}
}

func TestTerminalConfigPGStateMachine(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	s := NewPGStore(db)
	user := seedConfigWriter(t, db, "config-admin")
	viewer := seedConfigActor(t, db, "config-viewer", "viewer", "restricted")
	seedConfigDevice(t, db, "config-device")
	migrationExec(t, db, `INSERT INTO fleet.label_keys(key,kind,controlled) VALUES('config_site','dimension',true);
		INSERT INTO fleet.label_values(key,value) VALUES('config_site','west'),('config_site','east');
		INSERT INTO fleet.projects(id,display_name,dimensions) VALUES('config-scope-fixture','Config scope fixture',ARRAY['config_site']);
		INSERT INTO fleet.device_labels(device_id,key,value,source) VALUES('config-device','config_site','west','manual')`)
	for _, site := range []string{"west", "east"} {
		if _, _, err := s.RegisterOrganizationPath(t.Context(), "config-scope-fixture", []LabelValue{{Key: "config_site", Value: site}}); err != nil {
			t.Fatal(err)
		}
	}
	reader := uuid.NewString()
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Fixture configuration reader')`, reader)
	migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'config.read')`, reader)
	bind := func(actor TerminalConfigActor, site string) {
		node := OrganizationNodeID("config-scope-fixture", []LabelValue{{Key: "config_site", Value: site}})
		migrationExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id)
			VALUES($1,$2,'device_node','config-scope-fixture',$3)`, actor.UserID, reader, node)
	}
	bind(viewer, "west")
	preview := makeConfigPreview(t, s, user, "config-device")
	if _, err := s.GetTerminalConfigPreview(t.Context(), viewer, preview.ID); !errors.Is(err, ErrTerminalConfigForbidden) {
		t.Fatalf("viewer inspect: %v", err)
	}
	request := configConfirmRequest(preview)
	var ids [2]string
	var failures [2]error
	start := make(chan struct{})
	var done sync.WaitGroup
	for i := range ids {
		done.Add(1)
		go func() {
			defer done.Done()
			<-start
			task, err := s.ConfirmTerminalConfigPreview(t.Context(), user, request)
			ids[i], failures[i] = task.ID, err
		}()
	}
	close(start)
	done.Wait()
	if ids[0] == "" || ids[0] != ids[1] || failures[0] != nil || failures[1] != nil {
		t.Fatalf("idempotency: %v %v", ids, failures)
	}
	changed := request
	changed.Reason = "Different requested value"
	if _, err := s.ConfirmTerminalConfigPreview(t.Context(), user, changed); !errors.Is(err, ErrTerminalConfigConflict) {
		t.Fatalf("changed request: %v", err)
	}
	changed = request
	changed.IdempotencyKey = uuid.NewString()
	if _, err := s.ConfirmTerminalConfigPreview(t.Context(), user, changed); !errors.Is(err, ErrTerminalConfigConflict) {
		t.Fatalf("used preview CAS: %v", err)
	}
	page, err := s.ListTerminalConfigTasks(t.Context(), viewer, TerminalConfigListQuery{})
	if err != nil || page.Total != 1 {
		t.Fatalf("restricted visible task total=%d err=%v", page.Total, err)
	}
	generation := uuid.NewString()
	reserve, err := s.ReserveTerminalConfigAttempt(t.Context(), "config-device", generation, true,
		func(_ context.Context, _ *sql.Tx, _ TerminalConfigDispatch) error { return nil })
	if err != nil || reserve == nil {
		t.Fatalf("reserve: %v", err)
	}
	r := &v1.TerminalConfigReceipt{Version: 1, Seq: 1, Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED, TaskId: reserve.Task.ID,
		AttemptId: reserve.Attempt.ID, TargetSha256: reserve.Target.TargetSHA256, ObservedSha256: reserve.Target.TargetSHA256}
	result := &v1.CommandResult{CommandId: reserve.Attempt.CommandID, DeviceId: "config-device", TerminalConfig: r}
	body := sha256.Sum256([]byte("receipt synthetic"))
	if err := s.RecordTerminalConfigAttemptReceipt(t.Context(), "config-device", uuid.NewString(), result, body); !errors.Is(err, ErrTerminalConfigConflict) {
		t.Fatalf("old generation receipt: %v", err)
	}
	if err := s.RecordTerminalConfigAttemptReceipt(t.Context(), "config-device", generation, result, body); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishTerminalConfigAttempt(t.Context(), "config-device", generation, result.CommandId, "sent"); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordTerminalConfigAttemptReceipt(t.Context(), "config-device", generation, result, body); err != nil {
		t.Fatal(err)
	}
	different := sha256.Sum256([]byte("other receipt"))
	if err := s.RecordTerminalConfigAttemptReceipt(t.Context(), "config-device", generation, result, different); !errors.Is(err, ErrTerminalConfigConflict) {
		t.Fatalf("changed receipt: %v", err)
	}
	migrationAssert(t, db, "one durable receipt, finish kept actual device proof", `SELECT
		(SELECT count(*)=1 FROM ops.terminal_config_receipts) AND (SELECT state='APPLIED' FROM ops.terminal_config_targets)`)
	targets, err := s.ListTerminalConfigTargets(t.Context(), viewer, ids[0], TerminalConfigListQuery{})
	if err != nil || targets.Total != 1 || targets.Items[0].CanRollback || targets.Items[0].State != "APPLIED" ||
		!bytes.Equal(targets.Items[0].ObservedSHA256, r.ObservedSha256) {
		t.Fatalf("scoped target=%#v err=%v", targets, err)
	}
	newViewer := seedConfigActor(t, db, "config-new-viewer", "viewer", "restricted")
	migrationExec(t, db, `UPDATE fleet.device_labels SET value='east' WHERE device_id='config-device' AND key='config_site'`)
	bind(newViewer, "east")
	if _, err := s.GetTerminalConfigTask(t.Context(), newViewer, ids[0]); !errors.Is(err, ErrTerminalConfigNotFound) {
		t.Fatalf("moved receipt exposure: %v", err)
	}
	if _, err := s.GetTerminalConfigTask(t.Context(), user, ids[0]); err != nil {
		t.Fatalf("global audit hidden: %v", err)
	}
}

func TestTerminalConfigPGLedgersAndRevocation(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	runtimeRole := os.Getenv("DEVICEOPS_W2C_RUNTIME_ROLE")
	if runtimeRole == "" {
		t.Fatal("missing non-owner ledger role")
	}
	s := NewPGStore(db)
	actor := seedConfigWriter(t, db, "config-owner")
	seedConfigDevice(t, db, "config-device")
	preview := makeConfigPreview(t, s, actor, "config-device")
	in := configConfirmRequest(preview)
	locked, revoke, confirmed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	revoked := make(chan error, 1)
	go func() {
		var storeErr error
		err := s.WithScopeAuthority(t.Context(), true, func() {
			close(locked)
			<-revoke
			_, storeErr = db.ExecContext(t.Context(), `UPDATE iam.auth_tokens SET expires_at=statement_timestamp(),revoked_at=statement_timestamp()
				WHERE user_id='config-owner'`)
		})
		revoked <- errors.Join(err, storeErr)
	}()
	select {
	case <-locked:
	case err := <-revoked:
		t.Fatalf("revoke authority lock: %v", err)
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	go func() {
		var confirmErr error
		err := s.WithScopeAuthority(t.Context(), false, func() {
			_, confirmErr = s.ConfirmTerminalConfigPreview(t.Context(), actor, in)
		})
		confirmed <- errors.Join(err, confirmErr)
	}()
	close(revoke)
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
	if err := <-confirmed; !errors.Is(err, ErrTerminalConfigForbidden) {
		t.Fatalf("revoked confirm: %v", err)
	}
	migrationAssert(t, db, "revocation before CAS", `SELECT NOT EXISTS(SELECT 1 FROM ops.terminal_config_tasks)
	  AND EXISTS(SELECT 1 FROM ops.terminal_config_previews WHERE used_at IS NULL)`)
	replacement := seedConfigWriter(t, db, "config-operator")
	next := makeConfigPreview(t, s, replacement, "config-device")
	task, err := s.ConfirmTerminalConfigPreview(t.Context(), replacement, configConfirmRequest(next))
	if err != nil {
		t.Fatal(err)
	}
	migrationExec(t, db, "GRANT USAGE ON SCHEMA ops TO "+pq.QuoteIdentifier(runtimeRole))
	migrationExec(t, db, "GRANT SELECT,INSERT ON ops.terminal_config_audit,ops.terminal_config_receipts TO "+pq.QuoteIdentifier(runtimeRole))
	for _, table := range []string{"ops.terminal_config_audit", "ops.terminal_config_receipts"} {
		for _, statement := range []string{"UPDATE " + table + " SET " + map[string]string{"ops.terminal_config_audit": "reason=''", "ops.terminal_config_receipts": "error_code=''"}[table],
			"DELETE FROM " + table, "TRUNCATE " + table} {
			tx, err := db.BeginTx(t.Context(), nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.ExecContext(t.Context(), "SET LOCAL ROLE "+pq.QuoteIdentifier(runtimeRole)); err != nil {
				tx.Rollback()
				t.Fatal(err)
			}
			_, err = tx.ExecContext(t.Context(), statement)
			_ = tx.Rollback()
			var pg *pq.Error
			if !errors.As(err, &pg) || pg.Code != "42501" {
				t.Fatalf("runtime ledger mutation %s: %v", statement, err)
			}
		}
	}
	assertMigrationPQError(t, db, "42501", "", `UPDATE ops.terminal_config_audit SET reason='changed'`)
	assertMigrationPQError(t, db, "42501", "", `TRUNCATE ops.terminal_config_receipts`)
	assertMigrationPQError(t, db, "23505", "uq_terminal_config_attempts_active", `INSERT INTO ops.terminal_config_attempts
	 (id,task_id,device_id,target_key,op,command_id,actor_id,session_digest,idempotency_key,request_sha256,state,deadline_at)
	 SELECT $1,task_id,device_id,target_key,'apply',$2,actor_id,session_digest,$3,request_sha256,'UNKNOWN',
	  clock_timestamp()+interval '5 minutes' FROM ops.terminal_config_attempts WHERE task_id=$4`,
		uuid.NewString(), uuid.NewString(), uuid.NewString(), task.ID)
	// Even a syntactically valid rollback cannot associate a command from a
	// different target or its own ID. Neither must disturb the queued apply.
	command := uuid.NewString()
	assertMigrationPQError(t, db, "23514", "tc_attempt_op_ck", `INSERT INTO ops.terminal_config_attempts
	 (id,task_id,device_id,target_key,op,command_id,original_command_id,actor_id,session_digest,idempotency_key,
	  request_sha256,state,deadline_at)
	 VALUES($1,$2,'config-device',sha256('r'::bytea),'rollback',$3,$3,'config-operator',sha256('s'::bytea),$4,
	   sha256('q'::bytea),'QUEUED',clock_timestamp()+interval '5 minutes')`, uuid.NewString(), task.ID, command, uuid.NewString())
	assertMigrationPQError(t, db, "23503", "tc_attempt_original_fk", `INSERT INTO ops.terminal_config_attempts
	 (id,task_id,device_id,target_key,op,command_id,original_command_id,actor_id,session_digest,idempotency_key,
	  request_sha256,state,deadline_at)
	 VALUES($1,$2,'config-device',sha256('r'::bytea),'rollback',$3,$4,'config-operator',sha256('s'::bytea),$5,
	   sha256('q'::bytea),'QUEUED',clock_timestamp()+interval '5 minutes')`, uuid.NewString(), task.ID, command, uuid.NewString(), uuid.NewString())
	migrationExec(t, db, `UPDATE iam.auth_tokens SET expires_at=statement_timestamp(),revoked_at=statement_timestamp() WHERE user_id='config-operator'`)
	validatorRan := false
	out, err := s.ReserveTerminalConfigAttempt(t.Context(), "config-device", uuid.NewString(), true,
		func(_ context.Context, _ *sql.Tx, _ TerminalConfigDispatch) error { validatorRan = true; return nil })
	if err != nil || out != nil || validatorRan {
		t.Fatalf("revoked reserve: %#v %v", out, err)
	}
	migrationAssert(t, db, "revoked origin marked scope skip", `SELECT state='SKIPPED_SCOPE' FROM ops.terminal_config_attempts`)
}

func TestTerminalConfigPGUncertainGeneration(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	s := NewPGStore(db)
	actor := seedConfigWriter(t, db, "config-reconciler")
	seedConfigDevice(t, db, "config-device")
	preview := makeConfigPreview(t, s, actor, "config-device")
	_, err := s.ConfirmTerminalConfigPreview(t.Context(), actor, configConfirmRequest(preview))
	if err != nil {
		t.Fatal(err)
	}
	validate := func(_ context.Context, _ *sql.Tx, _ TerminalConfigDispatch) error { return nil }
	generation := uuid.NewString()
	reserve, err := s.ReserveTerminalConfigAttempt(t.Context(), "config-device", generation, true, validate)
	if err != nil || reserve == nil {
		t.Fatalf("reserve %#v %v", reserve, err)
	}
	otherGeneration := uuid.NewString()
	if again, err := s.ReserveTerminalConfigAttempt(t.Context(), "config-device", otherGeneration, true, validate); err != nil || again != nil {
		t.Fatalf("second lease during reserved send window: %#v %v", again, err)
	}
	if premature, err := s.NextTerminalConfigReconcile(t.Context(), "config-device"); err != nil || premature != nil {
		t.Fatalf("second lease reconciled before send/expiry: %#v %v", premature, err)
	}
	if err := s.FinishTerminalConfigAttempt(t.Context(), "config-device", generation, reserve.Attempt.CommandID, "sent"); err != nil {
		t.Fatal(err)
	}
	if again, err := s.ReserveTerminalConfigAttempt(t.Context(), "config-device", otherGeneration, true, validate); err != nil || again != nil {
		t.Fatalf("new lease reoffered side-effect %#v %v", again, err)
	}
	original, err := s.NextTerminalConfigReconcile(t.Context(), "config-device")
	if err != nil || original == nil || original.Attempt.State != "UNKNOWN" {
		t.Fatalf("missing reconciliation evidence %#v %v", original, err)
	}
	another := makeConfigPreview(t, s, actor, "config-device")
	if _, err := s.ConfirmTerminalConfigPreview(t.Context(), actor, configConfirmRequest(another)); !errors.Is(err, ErrTerminalConfigConflict) {
		t.Fatalf("unknown original did not block same target: %v", err)
	}
	migrationAssert(t, db, "blocked second apply did not consume its preview",
		`SELECT used_at IS NULL FROM ops.terminal_config_previews WHERE id=$1`, another.ID)
	receipt := &v1.TerminalConfigReceipt{Version: 1, Seq: 1, Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_APPLIED,
		TargetSha256: original.Target.TargetSHA256, ObservedSha256: original.Target.TargetSHA256}
	digest := sha256.Sum256([]byte("synthetic current readback"))
	if err := s.RecordTerminalConfigReconcile(t.Context(), "config-device", *original, receipt, digest); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "reconcile reused attempt and append-only evidence", `SELECT
		(SELECT count(*)=1 FROM ops.terminal_config_attempts) AND
		(SELECT count(*)=1 FROM ops.terminal_config_receipts) AND
		(SELECT state='APPLIED' FROM ops.terminal_config_targets)`)
}

func seedConfigPGArtifact(t *testing.T, db *sql.DB) (string, []byte) {
	t.Helper()
	id := uuid.NewString()
	content := []byte(`{"setting":"synthetic"}`)
	digest := sha256.Sum256(content)
	migrationExec(t, db, `INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path,storage_mode,purpose,platform)
		VALUES($1,'config.json',$2,'system',$3,'fixture/config.json','config_private','business_config','linux')`,
		id, len(content), hex.EncodeToString(digest[:]))
	return id, digest[:]
}

func TestTerminalConfigPGReconcileRotation(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	s := NewPGStore(db)
	ctx := t.Context()
	actor := seedConfigWriter(t, db, "config-rotation-admin")
	const deviceID = "config-device"
	business := configReviewedBusinessFixture(t, s, db, actor, deviceID)
	grantFixtureGlobalActions(t, db, actor.UserID, "operation.config_file_deploy.draft.create")

	generation := uuid.NewString()
	validate := func(_ context.Context, _ *sql.Tx, _ TerminalConfigDispatch) error { return nil }
	var attempts []TerminalConfigAttempt
	for _, spec := range []TerminalConfigPreviewSpec{configRuntimeFixture(deviceID), business} {
		preview, err := s.CreateTerminalConfigPreview(ctx, actor, spec)
		if err != nil {
			t.Fatalf("%s preview: %v", spec.Kind, err)
		}
		request := configConfirmRequest(preview)
		var task TerminalConfigTask
		reserveContext := ctx
		if spec.Kind == TerminalConfigBusinessKind {
			proof := configTestProof(t, s, preview, deviceID)
			submitContext := WithTerminalConfigReviewEvidence(ctx, []TerminalConfigReviewObservation{proof}, "", configTestArtifact)
			receipt, err := s.SubmitTerminalConfigNativeGesture(submitContext, configTestOperationActor(actor), request)
			if err != nil || receipt.State != operationQueued {
				t.Fatalf("business native review %+v: %v", receipt, err)
			}
			task, err = s.TerminalConfigTaskForReview(ctx, actor, receipt.ID)
			if err != nil {
				t.Fatal(err)
			}
			reserveContext = WithTerminalConfigReviewEvidence(ctx, []TerminalConfigReviewObservation{proof}, deviceID, nil)
		} else {
			task, err = s.ConfirmTerminalConfigPreview(ctx, actor, request)
			if err != nil {
				t.Fatalf("%s confirm: %v", spec.Kind, err)
			}
		}
		reserved, err := s.ReserveTerminalConfigAttempt(reserveContext, deviceID, generation, true, validate)
		if err != nil || reserved == nil || reserved.Task.ID != task.ID {
			t.Fatalf("%s reserve: %v", spec.Kind, err)
		}
		a := reserved.Attempt
		attempts = append(attempts, a)
		digest := sha256.Sum256([]byte(a.CommandID))
		if err := s.RecordTerminalConfigAttemptReceipt(ctx, deviceID, generation,
			&v1.CommandResult{DeviceId: deviceID, CommandId: a.CommandID,
				TerminalConfig: &v1.TerminalConfigReceipt{Version: 1, Seq: 1, TaskId: task.ID, AttemptId: a.ID,
					Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_UNKNOWN, ErrorCode: v1.TerminalConfigError_TERMINAL_CONFIG_ERROR_UNVERIFIABLE}}, digest); err != nil {
			t.Fatalf("%s initial UNKNOWN receipt: %v", spec.Kind, err)
		}
	}
	first, second := attempts[0], attempts[1]
	if bytes.Equal(first.TargetKey, second.TargetKey) {
		t.Fatal("fixture did not establish two distinct active target keys")
	}
	// Put both timestamps in the past to order the queue without a wall-clock wait.
	migrationExec(t, db, `UPDATE ops.terminal_config_attempts SET updated_at=clock_timestamp()-interval '2 minutes' WHERE id=$1`, first.ID)
	migrationExec(t, db, `UPDATE ops.terminal_config_attempts SET updated_at=clock_timestamp()-interval '1 minute' WHERE id=$1`, second.ID)
	snapshot := func() string {
		t.Helper()
		var state string
		err := db.QueryRowContext(ctx, `SELECT jsonb_build_array(
			(SELECT jsonb_agg(to_jsonb(r) ORDER BY attempt_id,seq) FROM ops.terminal_config_receipts r),
			(SELECT jsonb_agg(to_jsonb(a) ORDER BY audit_id) FROM ops.terminal_config_audit a),
			(SELECT jsonb_agg(to_jsonb(t) ORDER BY task_id,device_id) FROM ops.terminal_config_targets t),
			(SELECT jsonb_agg(CASE WHEN a.id=$1 THEN to_jsonb(a) - 'updated_at' ELSE to_jsonb(a) END ORDER BY id)
				FROM ops.terminal_config_attempts a))::text`, first.ID).Scan(&state)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	unchanged := snapshot()
	firstRead, err := s.NextTerminalConfigReconcile(ctx, deviceID)
	if err != nil || firstRead == nil || firstRead.Attempt.ID != first.ID || firstRead.Attempt.State != "UNKNOWN" {
		t.Fatalf("expected oldest UNKNOWN attempt before rotation: %v", err)
	}
	again := &v1.TerminalConfigReceipt{Version: 1, Seq: 1, Phase: v1.TerminalConfigPhase_TERMINAL_CONFIG_PHASE_UNKNOWN,
		ErrorCode: v1.TerminalConfigError_TERMINAL_CONFIG_ERROR_UNVERIFIABLE}
	digest := sha256.Sum256([]byte("synthetic unresolved readback"))
	if err := s.RecordTerminalConfigReconcile(ctx, deviceID, *firstRead, again, digest); err != nil {
		t.Fatal(err)
	}
	next, err := s.NextTerminalConfigReconcile(ctx, deviceID)
	if err != nil || next == nil || next.Attempt.ID != second.ID || next.Attempt.State != "UNKNOWN" {
		t.Fatalf("unresolved reconcile did not rotate to the other active target: %v", err)
	}
	if snapshot() != unchanged {
		t.Fatal("cursor-only reconcile changed receipts, audit, target rows or non-cursor attempt fields")
	}
}

func TestTerminalConfigPGArtifactPlatform(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	file, digest := seedConfigPGArtifact(t, db)
	ctx := t.Context()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	spec := TerminalConfigPreviewSpec{ArtifactID: file, ArtifactSHA256: digest, Binding: &TerminalConfigBinding{Platform: "linux"}}
	check := func(want error) {
		t.Helper()
		if err := configBusinessArtifact(ctx, tx, OrganizationScope{Global: true}, RBACNodeProjection{Global: true}, nil, spec, time.Now(), nil); !errors.Is(err, want) {
			t.Fatalf("platform check returned %v, want %v", err, want)
		}
	}
	check(nil) // Exact platform.
	if _, err := tx.ExecContext(ctx, `UPDATE delivery.files SET platform=NULL WHERE file_id=$1`, file); err != nil {
		t.Fatal(err)
	}
	check(nil) // Platform omitted.
	if _, err := tx.ExecContext(ctx, `UPDATE delivery.files SET platform='android' WHERE file_id=$1`, file); err != nil {
		t.Fatal(err)
	}
	check(ErrTerminalConfigConflict)

	// The normal constraint rejects this legacy value. Simulate an old row in
	// this disposable transaction to exercise the store check independently.
	if _, err := tx.ExecContext(ctx, `ALTER TABLE delivery.files DROP CONSTRAINT files_metadata_shape`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE delivery.files SET platform='any' WHERE file_id=$1`, file); err != nil {
		t.Fatal(err)
	}
	check(ErrTerminalConfigConflict)
}

func configReviewedBusinessFixture(t *testing.T, s *PGStore, db *sql.DB, actor TerminalConfigActor, deviceID string) TerminalConfigPreviewSpec {
	t.Helper()
	ctx := t.Context()
	seedConfigDevice(t, db, deviceID)
	migrationExec(t, db, `INSERT INTO fleet.label_keys (key,kind,controlled) VALUES ('fixture_site','dimension',true);
		INSERT INTO fleet.label_values (key,value) VALUES ('fixture_site','west');
		INSERT INTO fleet.projects (id,display_name,dimensions) VALUES ('config-org','Fixture config organization',ARRAY['fixture_site'])`)
	path := []LabelValue{{Key: "fixture_site", Value: "west"}}
	node, _, err := s.RegisterOrganizationPath(ctx, "config-org", path)
	if err != nil {
		t.Fatal(err)
	}
	migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value,source)
		VALUES($1,'fixture_site','west','manual')`, deviceID)
	migrationExec(t, db, `UPDATE fleet.device_enrollments SET target_org_project_id='config-org',
		target_org_labels='[{"key":"fixture_site","value":"west"}]', device_token=repeat('d',64), approved_at=clock_timestamp() WHERE device_id=$1`, deviceID)
	migrationExec(t, db, `UPDATE fleet.devices SET capabilities='{"supportedFeatures":["capability_manifest_v1","config_runtime_v1","config_business_file_v1"]}',
		capabilities_received_at=clock_timestamp(), token=repeat('d',64) WHERE id=$1`, deviceID)

	profile := uuid.NewString()
	migrationExec(t, db, `INSERT INTO ops.terminal_app_config_profiles
		(id,name,platform,org_node_id,org_project_id,org_path_node_id,root,paths,enabled,revision,created_by,updated_by)
		VALUES($1,'Fixture application profile','linux',$2,'config-org',$2,'/opt/fixture',ARRAY['config.json'],true,1,$3,$3)`,
		profile, node.ID, actor.UserID)
	file, fileSHA := seedConfigPGArtifact(t, db)
	baseline := sha256.Sum256([]byte(`{"setting":"prior"}`))
	business := TerminalConfigPreviewSpec{Kind: TerminalConfigBusinessKind, ArtifactID: file, ArtifactSHA256: fileSHA,
		Binding: &TerminalConfigBinding{ProfileID: profile, ProfileRevision: 1, Platform: "linux", Root: "/opt/fixture",
			RelativePath: "config.json", Action: "reboot_required"},
		Targets: []TerminalConfigPreviewTarget{{DeviceID: deviceID, State: "QUEUED", Platform: "linux",
			BaselineSHA256: baseline[:], TargetSHA256: fileSHA}}}

	return business
}
