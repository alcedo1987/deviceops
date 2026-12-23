//go:build integration

package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store/migrations"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

func TestOperationReviewMigrationPG(t *testing.T) {
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", w3aFixturePassword)
	for _, baseline := range []string{"empty", "upgrade_013"} {
		t.Run(baseline, func(t *testing.T) {
			db := pgtest.OpenUnmigrated(t)
			const deviceID = "operation-review-migration-device"
			var oldLedger string
			var oldAuthority int64
			if baseline == "upgrade_013" {
				installJarvisDraftMigrationBaseline(t, db, 13)
				oldLedger = jarvisDraftMigrationLedger(t, db, 13)
				if err := migrations.Verify(t.Context(), db); err == nil ||
					!strings.Contains(err.Error(), "pending schema migration 014_operation_review.sql") {
					t.Fatalf("expected 014 pending after the frozen baseline, got %v", err)
				}
				migrationAssert(t, db, "013 keeps the ten actions reserved", `SELECT count(*)=10
					AND bool_and(reserved AND NOT custom_assignable)
					FROM iam.rbac_actions WHERE action=ANY($1::text[])`, pq.Array(step5OperationActions()))
				migrationExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+4 WHERE id=1`)
				if err := db.QueryRowContext(t.Context(), `SELECT authz_version FROM iam.rbac_authority WHERE id=1`).Scan(&oldAuthority); err != nil {
					t.Fatal(err)
				}
				insertOperationReviewMigrationDevice(t, db, deviceID)
			}
			applyAndRepeatJarvisDraftMigration(t, db)
			if baseline == "upgrade_013" {
				if got := jarvisDraftMigrationLedger(t, db, 13); got != oldLedger {
					t.Fatal("014 rewrote historical migration rows")
				}
			} else {
				if err := db.QueryRowContext(t.Context(), `SELECT policy_version FROM iam.rbac_audit
					WHERE operation='rbac.explicit_roles.migrate'`).Scan(&oldAuthority); err != nil {
					t.Fatal(err)
				}
				insertOperationReviewMigrationDevice(t, db, deviceID)
			}
			migrationAssert(t, db, "014 advances the existing authority version once and audits the change", `SELECT
				(SELECT authz_version FROM iam.rbac_authority WHERE id=1)=$1::bigint+1
				AND count(*)=1 AND bool_and(actor_user_id='system:migration:014' AND subject_ref='authority'
					AND policy_version=$1::bigint+1
					AND (before_state->>'authz_version')::bigint=$1::bigint
					AND (after_state->>'authz_version')::bigint=$1::bigint+1
					AND after_state->>'superadmin_action'='operation.review_policy.manage')
				FROM iam.rbac_audit WHERE operation='rbac.operation_review.migrate'`, oldAuthority)
			assertOperationReviewMigrationMatrix(t, db)
			if err := SeedData(db); err != nil {
				t.Fatal(err)
			}
			assertOperationReviewMigrationMatrix(t, db)
			before := step4SeedSnapshot(t, db)
			if err := SeedData(db); err != nil {
				t.Fatal(err)
			}
			if step4SeedSnapshot(t, db) != before {
				t.Fatal("runtime reseed changed the 014 RBAC authority")
			}
			assertOperationReviewMigrationACL(t, db)
			assertOperationReviewDeviceIncarnation(t, db, deviceID)
		})
	}

	t.Run("Go_and_database_role_compatibility", func(t *testing.T) {
		testOperationReviewRoleConflicts(t, openStep4ManagementFixture(t))
	})
	t.Run("agent_request_source_shape", testOperationReviewMigrationSource)
	t.Run("R2_approval_consumption", testOperationReviewDraftR2)
}

func testOperationReviewMigrationSource(t *testing.T) {
	ctx := t.Context()
	db := pgtest.Open(t)
	app := jarvisDraftPGRole(t, db, "deviceops_app")
	actor := seedConfigActor(t, db, "operation-source-owner", "viewer", ScopeGlobal)
	const device = "operation-source-device"
	insertOperationReviewMigrationDevice(t, db, device)
	thread := uuid.NewString()
	migrationExec(t, db, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha,next_ordinal)
		SELECT $1,id,created_at,gen_random_uuid(),sha256('fixture thread'),2
		FROM iam.users WHERE id=$2`, thread, actor.UserID)
	migrationExec(t, db, `INSERT INTO jarvis.turns(id,thread_id,ordinal,request_id,request_sha256,turn_kind,status,actor_authz_version,completed_at)
		SELECT gen_random_uuid(),$1,1,gen_random_uuid(),sha256('fixture turn'),'ops_run','completed',authz_version,clock_timestamp()
		FROM iam.rbac_authority WHERE id=1`, thread)
	const createRequest = `WITH tick AS (SELECT clock_timestamp() AS now)
		INSERT INTO ops.operation_requests(id,source,kind,verb,initiator_user_id,initiator_session_id,initiator_generation,
			initiator_authority_sha256,policy_version,policy_mode,effective_mode,emergency_generation,target_count,
			targets_sha256,snapshot,snapshot_sha256,review_expires_at,dispatch_expires_at,state,thread_id,source_ordinal,created_at)
		SELECT $1,$2,'reboot',$3,u.id,t.session_id,u.created_at,sha256('fixture authority'),1,'direct','direct',
			0,1,sha256(convert_to(encode(sha256($4),'hex'),'UTF8')),'fixture request',sha256('fixture request'),
			now+interval '5 minutes',now+interval '5 minutes','authorized',$6,$7,now
		FROM iam.users u JOIN iam.auth_tokens t ON t.user_id=u.id CROSS JOIN tick WHERE u.id=$5`
	for _, tc := range []struct {
		name, source, verb string
		thread, ordinal    any
		reject             bool
	}{
		{"reject_agent_batch_without_ordinal", "agent_draft", "reboot.batch", thread, nil, true},
		{"allow_agent_batch_with_ordinal", "agent_draft", "reboot.batch", thread, 1, false},
		{"allow_controlled_without_ordinal", "agent_draft", "reboot.controlled", thread, nil, false},
		{"allow_native_batch_without_ordinal", "native", "reboot.batch", nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx, err := app.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			var targetSnapshot []byte
			if err := tx.QueryRowContext(ctx, `SELECT convert_to(jsonb_build_object('Policy',jsonb_build_object(
				'DeviceID',id,'InstanceID',instance_id::text),'ProtectionGeneration',0)::text,'UTF8')
				FROM fleet.devices WHERE id=$1`, device).Scan(&targetSnapshot); err != nil {
				t.Fatal(err)
			}
			id := uuid.NewString()
			_, err = tx.ExecContext(ctx, createRequest, id, tc.source, tc.verb, targetSnapshot, actor.UserID, tc.thread, tc.ordinal)
			if tc.reject {
				var pgErr *pq.Error
				if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.Constraint != "operation_requests_source_shape" {
					t.Fatalf("expected the source check to reject the request, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_targets(request_id,device_id,instance_id,protection_generation,snapshot)
				SELECT $1,id,instance_id,0,$3 FROM fleet.devices WHERE id=$2`, id, device, targetSnapshot); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func assertOperationReviewMigrationMatrix(t *testing.T, db *sql.DB) {
	t.Helper()
	migrationAssert(t, db, "014 unlocks the exact actions with the correct SQL attributes", `SELECT
		count(*)=10 AND bool_and(resource_kind='agent' AND side_effect_kind='control' AND custom_assignable AND NOT reserved)
		FROM iam.rbac_actions WHERE action=ANY($1::text[])`, pq.Array(step5OperationActions()))
	migrationAssert(t, db, "the only default grant is the protected policy manager", `SELECT count(*)=1
		AND bool_and(a.action='operation.review_policy.manage' AND r.builtin_key IS NOT DISTINCT FROM 'superadmin')
		FROM iam.rbac_role_actions a JOIN iam.rbac_roles r ON r.id=a.role_id
		WHERE a.action=ANY($1::text[])`, pq.Array(step5OperationActions()))
}

func assertOperationReviewMigrationACL(t *testing.T, db *sql.DB) {
	t.Helper()
	migrationAssert(t, db, "read-only reporting cannot access operational review data", `SELECT NOT EXISTS (
		SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
		WHERE n.nspname='ops' AND c.relkind='r' AND c.relname LIKE 'operation_%'
		  AND has_table_privilege('deviceops_ro',c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE'))`)
	for _, table := range []string{"operation_decisions", "operation_audit"} {
		migrationAssert(t, db, "application append-only rights for "+table, `SELECT
			has_table_privilege('deviceops_app',$1::regclass,'SELECT')
			AND has_table_privilege('deviceops_app',$1::regclass,'INSERT')
			AND NOT has_table_privilege('deviceops_app',$1::regclass,'UPDATE,DELETE,TRUNCATE')`, "ops."+table)
	}
	migrationAssert(t, db, "R2 functions are app-only and owned by the migrator", `SELECT count(*)=2 AND bool_and(
		pg_get_userbyid(p.proowner)='deviceops_migrator'
		AND has_function_privilege('deviceops_app',p.oid,'EXECUTE')
		AND NOT has_function_privilege('deviceops_ro',p.oid,'EXECUTE')
		AND NOT EXISTS (SELECT FROM aclexplode(COALESCE(p.proacl, acldefault('f',p.proowner))) a
			WHERE a.grantee=0 AND a.privilege_type='EXECUTE'))
		FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace
		WHERE n.nspname='jarvis' AND p.proname IN ('freeze_action_draft_for_review','consume_approved_action_draft')`)
	migrationAssert(t, db, "device snapshots preserve history without a fleet row foreign key", `SELECT NOT EXISTS(
		SELECT FROM pg_constraint c
		WHERE c.contype='f' AND c.confrelid='fleet.devices'::regclass AND
			c.conrelid IN ('ops.operation_targets'::regclass,'ops.operation_protection_members'::regclass))`)
}

func insertOperationReviewMigrationDevice(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	migrationExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES($1,$1,'synthetic','','online',now(),'fixture','{}',now(),'{}')`, id)
}

func assertOperationReviewDeviceIncarnation(t *testing.T, db *sql.DB, id string) {
	t.Helper()
	var prior string
	if err := db.QueryRowContext(t.Context(), `SELECT instance_id::text FROM fleet.devices WHERE id=$1`, id).Scan(&prior); err != nil {
		t.Fatal(err)
	}
	if parsed, err := uuid.Parse(prior); err != nil || parsed == uuid.Nil {
		t.Fatalf("invalid instance UUID for a migrated device: %s", prior)
	}
	app := jarvisDraftPGRole(t, db, "deviceops_app")
	if _, err := app.ExecContext(t.Context(), `UPDATE fleet.devices SET instance_id=gen_random_uuid() WHERE id=$1`, id); err == nil {
		t.Fatal("application role changed device instance")
	} else {
		var pgErr *pq.Error
		if !errors.As(err, &pgErr) || (pgErr.Code != "23514" && pgErr.Code != "42501") {
			t.Fatalf("unexpected instance change error: %v", err)
		}
	}
	migrationExec(t, db, `DELETE FROM fleet.devices WHERE id=$1`, id)
	insertOperationReviewMigrationDevice(t, db, id)
	migrationAssert(t, db, "recreation under the same ID has a new instance", `SELECT instance_id<>$2::uuid
		FROM fleet.devices WHERE id=$1`, id, prior)
}

func testOperationReviewRoleConflicts(t *testing.T, f step4ManagementFixture) {
	t.Helper()
	app := jarvisDraftPGRole(t, f.db, "deviceops_app")
	pairs := [][2]string{
		{"ota.apply.request", "ota.apply.approve"},
		{"ota.reboot.request", "ota.reboot.approve"},
		{"ota.recover.request", "ota.recover.approve"},
		{"operation.reboot.draft.create", "operation.reboot.review.decide"},
		{"operation.software_release.draft.create", "operation.software_release.review.decide"},
		{"operation.ota_upgrade.draft.create", "operation.ota_upgrade.review.decide"},
		{"operation.config_file_deploy.draft.create", "operation.config_file_deploy.review.decide"},
		{RBACActionDraftCreate, RBACActionDraftApprove},
		{RBACActionDraftConfirm, RBACActionDraftApprove},
	}
	ctx := t.Context()
	for i, pair := range pairs {
		name := fmt.Sprintf("Operation review duty %d", i+1)
		conflict := RBACRoleInput{Name: name, Actions: pair[:]}
		if _, err := f.store.CreateRBACRole(ctx, f.request(), conflict); !errors.Is(err, ErrRBACRoleSoDConflict) {
			t.Fatalf("Go create accepted %v: %v", pair, err)
		}
		single := f.must(f.store.CreateRBACRole(ctx, f.request(), RBACRoleInput{Name: name, Actions: pair[1:]}))
		if _, err := f.store.UpdateRBACRole(ctx, f.request(), single.SubjectRef, RBACRoleUpdate{
			ExpectedRevision: 1, RBACRoleInput: conflict,
		}); !errors.Is(err, ErrRBACRoleSoDConflict) {
			t.Fatalf("Go edit accepted %v: %v", pair, err)
		}

		tx, err := app.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2)`, single.SubjectRef, pair[0]); err != nil {
			tx.Rollback()
			t.Fatalf("the SQL check should be deferred for %v: %v", pair, err)
		}
		var pgErr *pq.Error
		if err = tx.Commit(); !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.Constraint != "rbac_role_actions_sod" {
			t.Fatalf("database accepted or misclassified %v: %v", pair, err)
		}
	}
}
