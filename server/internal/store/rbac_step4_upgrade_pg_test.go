//go:build integration

package store

import (
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
)

func TestRBACStep4UpgradePG(t *testing.T) {
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", w3aFixturePassword)
	for _, from012 := range []bool{false, true} {
		name := "empty"
		if from012 {
			name = "upgrade_012"
		}
		t.Run(name, func(t *testing.T) {
			db := pgtest.OpenUnmigrated(t)
			var oldLedger string
			var generation int64
			if from012 {
				installJarvisDraftMigrationBaseline(t, db, 12)
				oldLedger = jarvisDraftMigrationLedger(t, db, 12)
				migrationExec(t, db, `
					INSERT INTO iam.users(id,username,password_hash,role,scope_mode)
						VALUES ('user-admin','admin','fixture-only','admin','global'),
						       ('old-global','global-fixture','fixture-only','operator','global'),
						       ('old-local','local-fixture','fixture-only','viewer','restricted');
					INSERT INTO iam.rbac_bindings(user_id,role_id,selector)
						SELECT u.id,r.id,'legacy_current' FROM iam.users u
						JOIN iam.rbac_roles r ON r.builtin_key=u.role;
					INSERT INTO iam.user_label_grants(user_id,key,value) VALUES ('old-local','site','legacy-only');
					SELECT jarvis.set_action_draft_gate(true,false,NULL);
				`)
				if err := db.QueryRowContext(t.Context(), `SELECT generation FROM jarvis.action_draft_runtime_gate`).Scan(&generation); err != nil {
					t.Fatal(err)
				}
			}
			applyAndRepeatJarvisDraftMigration(t, db)
			if from012 {
				if got := jarvisDraftMigrationLedger(t, db, 12); got != oldLedger {
					t.Fatal("013 modified historical ledger entries")
				}
				migrationAssert(t, db, "013 advanced the generation and closed both gates", `SELECT generation=$1+1
					AND NOT preview_enabled AND NOT handoff_enabled FROM jarvis.action_draft_runtime_gate`, generation)
				migrationAssert(t, db, "global scope converted, unverified local scope stayed ungranted", `SELECT
					EXISTS (SELECT FROM iam.rbac_bindings WHERE user_id='old-global' AND selector='global')
					AND NOT EXISTS (SELECT FROM iam.rbac_bindings WHERE user_id='old-local')`)
			}
			if err := SeedData(db); err != nil {
				t.Fatal(err)
			}
			assertStep4BootstrapAdmin(t, db)
			before := step4SeedSnapshot(t, db)
			if err := SeedData(db); err != nil {
				t.Fatal(err)
			}
			if step4SeedSnapshot(t, db) != before {
				t.Fatal("repeat seed changed applied roles, bindings or authority")
			}
			migrationAssert(t, db, "reporting isolation and 013 prerequisites", `SELECT
				NOT has_schema_privilege('deviceops_ro','iam','USAGE')
				AND NOT has_schema_privilege('deviceops_ro','fleet','USAGE')
				AND NOT has_table_privilege('deviceops_ro','ops.command_authority','SELECT')
				AND has_table_privilege('deviceops_ro','reporting.organization_bindable_paths_v','SELECT')
				AND EXISTS (SELECT FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid
					WHERE n.nspname='reporting' AND p.proname='jarvis_release_task_visible_v2'
					AND has_function_privilege('deviceops_ro',p.oid,'EXECUTE'))`)
		})
	}
}
