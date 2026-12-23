//go:build integration

package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

const c5PGAdmin = store.RBACProtectedUserID

func TestTerminalPolicySchemaPG(t *testing.T) {
	root, dsn := w1aPGFixture(t)
	for _, tc := range []struct {
		name     string
		schema   string
		baseline func(*testing.T) string
	}{
		{"empty-twice", "c5_empty", nil},
		{"a257fe44-twice", "c5_phase1", w1aPGBaselineSQL},
		{"8b65e3e7-twice", "c5_wave1a", c5PGWave1aBaseline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := w1aPGNamespace(t, root, dsn, tc.schema)
			if tc.baseline != nil {
				w1aPGExec(t, db, tc.baseline(t))
				w1aPGAssert(t, db, "the historical fixture already had C-5 tables",
					`SELECT to_regclass('terminal_policy_audit') IS NULL`)
				w1aPGExec(t, db, `
					INSERT INTO users(id,username,password_hash) VALUES('c5-legacy','c5-legacy','old-fixture-hash');
					INSERT INTO auth_tokens(token_hash,user_id,expires_at,credential_version)
						VALUES ('c5-legacy-token','c5-legacy',NOW()+interval '1 hour',1);
					INSERT INTO label_keys(key,kind,controlled) VALUES ('c5_legacy_area','dimension',true);
					INSERT INTO label_values(key,value) VALUES ('c5_legacy_area','A');
					INSERT INTO projects(id,display_name,dimensions) VALUES('c5-legacy','Legacy project',ARRAY['c5_legacy_area']);
					INSERT INTO project_organization_paths(project_id,node_id,path)
						VALUES ('c5-legacy', repeat('a',64), '[{"key":"c5_legacy_area","value":"A"}]')`)
			}
			w1aPGLegacyInit(t, db)
			first := c5PGSchemaFingerprint(t, db)
			w1aPGLegacyInit(t, db)
			if first != c5PGSchemaFingerprint(t, db) {
				t.Fatal("second historical schema replay changed C-5 catalog, seeds or audit")
			}
			w1aPGAssert(t, db, "C-5 initial schema or seven seed audits are incomplete", `
				SELECT (SELECT count(*)=7 FROM terminal_parameter_definitions
					WHERE builtin AND enabled AND revision=1)
				AND (SELECT count(*)=7 AND count(DISTINCT object_key)=7 FROM terminal_policy_audit
					WHERE module='params' AND action='seed' AND revision=1)
				AND NOT EXISTS (SELECT FROM terminal_parameter_templates)
				AND NOT EXISTS (SELECT FROM terminal_file_pull_policies)
				AND NOT EXISTS (SELECT FROM terminal_app_config_profiles)
				AND (SELECT i.indnullsnotdistinct AND i.indisunique
					AND pg_get_expr(i.indpred,i.indrelid) = '(deleted_at IS NULL)'
					FROM pg_index i WHERE i.indexrelid='uq_terminal_file_pull_policy_live_path'::regclass)
				AND (SELECT count(*)=4 FROM pg_constraint WHERE connamespace=current_schema()::regnamespace
					AND confdeltype='r' AND conrelid IN ('terminal_file_pull_policies'::regclass,'terminal_app_config_profiles'::regclass))
				AND NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid='terminal_policy_audit'::regclass AND contype='f')`)
			if tc.baseline != nil {
				w1aPGAssert(t, db, "old account, token, organization path or labels changed", `
					SELECT EXISTS (SELECT FROM users WHERE id='c5-legacy' AND password_hash='old-fixture-hash')
					AND EXISTS (SELECT FROM auth_tokens WHERE token_hash='c5-legacy-token'
						AND credential_version=1 AND expires_at>NOW())
					AND EXISTS (SELECT FROM project_organization_paths WHERE project_id='c5-legacy'
						AND node_id=repeat('a',64) AND path='[{"key":"c5_legacy_area","value":"A"}]'::jsonb)
					AND EXISTS (SELECT FROM label_values WHERE key='c5_legacy_area' AND value='A')`)
			}
			// Replay must retain an administrator's revision of a built-in seed
			// and avoid recording another seed audit in the archived database.
			w1aPGExec(t, db, `UPDATE terminal_parameter_definitions SET revision=2,enabled=false
				WHERE key='agent_log_level' AND revision=1 AND builtin`)
			w1aPGLegacyInit(t, db)
			w1aPGAssert(t, db, "migration overwrote an edited built-in or duplicated seed audit", `
				SELECT EXISTS (SELECT FROM terminal_parameter_definitions
					WHERE key='agent_log_level' AND revision=2 AND NOT enabled AND builtin)
				AND (SELECT count(*)=7 FROM terminal_policy_audit WHERE action='seed')`)
		})
	}
}

func c5PGSchemaFingerprint(t *testing.T, db *sql.DB) string {
	t.Helper()
	var fingerprint string
	if err := db.QueryRowContext(t.Context(), `
		SELECT jsonb_build_object(
			'columns', (SELECT jsonb_agg(to_jsonb(c) ORDER BY table_name,ordinal_position) FROM information_schema.columns c
				WHERE table_schema=current_schema() AND table_name LIKE 'terminal_%'),
			'constraints', (SELECT jsonb_agg(pg_get_constraintdef(oid) ORDER BY conrelid::regclass::text,conname)
				FROM pg_constraint WHERE connamespace=current_schema()::regnamespace AND conrelid::regclass::text LIKE 'terminal_%'),
			'indexes', (SELECT jsonb_agg(indexdef ORDER BY indexname) FROM pg_indexes
				WHERE schemaname=current_schema() AND tablename LIKE 'terminal_%'),
			'audit_trigger', (SELECT jsonb_agg(pg_get_triggerdef(oid) ORDER BY tgname)
				FROM pg_trigger WHERE tgrelid='terminal_policy_audit'::regclass AND NOT tgisinternal),
			'seed_rows', (SELECT jsonb_agg(to_jsonb(d) ORDER BY key) FROM terminal_parameter_definitions d),
			'audit_rows', (SELECT jsonb_agg(to_jsonb(a) ORDER BY audit_id) FROM terminal_policy_audit a)
		)::text`).Scan(&fingerprint); err != nil {
		t.Fatal(err)
	}
	return fingerprint
}

func TestTerminalPolicyLifecyclePG(t *testing.T) {
	t.Run("concurrent-uniqueness-revision-and-no-op", func(t *testing.T) {
		db := pgtest.Open(t)
		db2 := pgtest.Peer(t, db)
		s1, s2 := c5PGAdminStore(t, db), store.NewPGStore(db2)
		path := "/opt/example-fixture/shared"
		item := c5PGRace(t, []*store.PGStore{s1, s2}, store.ErrTerminalPolicyConflict, func(i int) store.TerminalPolicyMutation {
			return c5PGPull(fmt.Sprintf("fixture rule %d", i), path, "", true)
		})
		if item.Revision != 1 {
			t.Fatalf("new policy revision=%d", item.Revision)
		}
		updated := c5PGRace(t, []*store.PGStore{s1, s2}, store.ErrTerminalPolicyRevisionConflict, func(i int) store.TerminalPolicyMutation {
			change := c5PGPull(fmt.Sprintf("updated rule %d", i), path, "", true)
			change.Key, change.Revision = item.ID, item.Revision
			return change
		})
		if updated.ID != item.ID || updated.Revision != 2 {
			t.Fatalf("updated policy %s revision=%d", updated.ID, updated.Revision)
		}
		noop := c5PGPull(updated.Name, path, "", true)
		noop.Key, noop.Revision = updated.ID, updated.Revision
		_, err := s1.MutateTerminalPolicy(t.Context(), c5PGAdmin, store.TerminalPolicyPull, noop)
		c5PGError(t, err, store.ErrNoPolicyChange)
		w1aPGAssert(t, db, "conflicts or no-op wrote a row or audit event", `
			SELECT (SELECT COUNT(*)=1 FROM ops.terminal_file_pull_policies WHERE revision=2)
			AND (SELECT COUNT(*)=2 FROM ops.terminal_policy_audit WHERE module='pull')`)
	})

	t.Run("bound-organization-dictionary-and-audited-detach", func(t *testing.T) {
		db := pgtest.Open(t)
		db2 := pgtest.Peer(t, db)
		s1, s2 := c5PGAdminStore(t, db), store.NewPGStore(db2)
		project, nodeA, _ := c5PGOrganization(t, s1)
		pull := c5PGCreatePull(t, s1, c5PGPull("disabled bound rule", "/opt/example-fixture/bound", nodeA, false))
		appEntry, err := s1.MutateTerminalPolicy(t.Context(), c5PGAdmin, store.TerminalPolicyApps, store.TerminalPolicyMutation{
			Reason: "bind app profile", Item: &store.AppConfigProfileInput{
				Name: "disabled app profile", Platform: "linux", OrgNodeID: json.RawMessage(strconv.Quote(nodeA)),
				Root: "/opt/example-fixture/configs", Paths: []string{"client.json"}, Enabled: false,
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		app := appEntry.(*store.TerminalAppConfigProfile)
		ctx := t.Context()
		c5PGError(t, s2.UpsertLabelKey(ctx, store.LabelKey{Key: "c5_site", Kind: store.LabelKindFree}), store.ErrOrgPolicyInUse)
		c5PGError(t, s2.UpsertLabelKey(ctx, store.LabelKey{Key: "c5_site", Kind: store.LabelKindDimension}), store.ErrOrgPolicyInUse)
		c5PGError(t, s2.DeleteLabelKey(ctx, "c5_site"), store.ErrOrgPolicyInUse)
		c5PGError(t, s2.DeleteLabelValue(ctx, "c5_site", "A"), store.ErrOrgPolicyInUse)
		c5PGError(t, s2.UpsertProject(ctx, store.Project{ID: project.ID, DisplayName: "wrong prefix", Dimensions: []string{"c5_site", "c5_area"}}), store.ErrOrgPolicyInUse)
		c5PGError(t, s2.DeleteProject(ctx, project.ID), store.ErrOrgPolicyInUse)
		project.DisplayName = "renamed fixture"
		c5PGMust(t, s2.UpsertProject(ctx, project))
		c5PGMust(t, s2.UpsertLabelKey(ctx, store.LabelKey{Key: "c5_site", Kind: store.LabelKindDimension, Controlled: true, Description: "rename description"}))
		// A sibling value is not a dependency of this leaf binding.
		c5PGMust(t, s2.DeleteLabelValue(ctx, "c5_site", "B"))
		withExtra := project
		withExtra.Dimensions = append(slices.Clone(project.Dimensions), "c5_extra")
		c5PGMust(t, s2.UpsertProject(ctx, withExtra))
		root := c5PGCreatePull(t, s1, c5PGPull("bound root", "/opt/example-fixture/root", store.OrganizationNodeID(project.ID, nil), true))
		c5PGError(t, s2.UpsertProject(ctx, project), store.ErrOrgPolicyInUse)
		c5PGError(t, s2.DeleteLabelValue(ctx, "c5_area", "west"), store.ErrOrgPolicyInUse)
		for _, drop := range []struct {
			module store.TerminalPolicyModule
			id     string
			rev    int64
		}{{store.TerminalPolicyPull, pull.ID, pull.Revision}, {store.TerminalPolicyPull, root.ID, root.Revision}, {store.TerminalPolicyApps, app.ID, app.Revision}} {
			_, err := s1.MutateTerminalPolicy(ctx, c5PGAdmin, drop.module, store.TerminalPolicyMutation{
				Key: drop.id, Revision: drop.rev, Reason: "remove audited binding",
			})
			c5PGMust(t, err)
			if drop.id == root.ID {
				// The remaining disabled application independently fences the project.
				c5PGError(t, s2.DeleteProject(ctx, project.ID), store.ErrOrgPolicyInUse)
			}
		}
		c5PGMust(t, s2.DeleteLabelValue(ctx, "c5_site", "A"))
		c5PGMust(t, s2.DeleteLabelKey(ctx, "c5_site"))
		c5PGMust(t, s2.DeleteProject(ctx, project.ID))
		w1aPGAssert(t, db, "soft delete did not detach live FKs and retain audited history", `
			SELECT NOT EXISTS (SELECT FROM fleet.project_organization_paths WHERE project_id=$1)
			AND (SELECT COUNT(*)=3 FROM ops.terminal_policy_audit
				WHERE action='delete' AND before_state->>'org_node_id' IS NOT NULL)`, project.ID)
	})

	t.Run("audit-failure-rollback-and-append-only", func(t *testing.T) {
		db := pgtest.Open(t)
		st := c5PGAdminStore(t, db)
		existing := c5PGCreatePull(t, st, c5PGPull("committed", "/opt/example-fixture/audit", "", true))
		w1aPGExec(t, db, `
			CREATE FUNCTION c5_fixture_audit_error() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'synthetic policy audit failure'; END; $$;
			CREATE TRIGGER c5_fixture_audit_error BEFORE INSERT ON ops.terminal_policy_audit
				FOR EACH ROW EXECUTE FUNCTION c5_fixture_audit_error()`)
		update := c5PGPull("must roll back", existing.Path, "", false)
		update.Key, update.Revision = existing.ID, existing.Revision
		for _, change := range []store.TerminalPolicyMutation{update, c5PGPull("cannot create", "/opt/example-fixture/audit-new", "", true),
			{Key: existing.ID, Revision: existing.Revision, Reason: "cannot delete without audit"}} {
			_, err := st.MutateTerminalPolicy(t.Context(), c5PGAdmin, store.TerminalPolicyPull, change)
			var pgErr *pq.Error
			if !errors.As(err, &pgErr) || string(pgErr.Code) != "P0001" {
				t.Fatalf("mutation did not reach the synthetic audit failure: %v", err)
			}
		}
		for _, statement := range []string{"UPDATE ops.terminal_policy_audit SET reason=reason", "DELETE FROM ops.terminal_policy_audit", "TRUNCATE ops.terminal_policy_audit"} {
			_, err := db.ExecContext(t.Context(), statement)
			var pgErr *pq.Error
			if !errors.As(err, &pgErr) || string(pgErr.Code) != "55000" {
				t.Fatalf("audit mutation did not hit append-only trigger: %v", err)
			}
		}
		w1aPGAssert(t, db, "blocked audit mutation changed configuration or ledger", `
			SELECT (SELECT COUNT(*)=1 FROM ops.terminal_file_pull_policies
					WHERE name='committed' AND revision=1 AND enabled AND deleted_at IS NULL)
				AND (SELECT COUNT(*)=1 FROM ops.terminal_file_pull_policies)
				AND (SELECT COUNT(*)=1 FROM ops.terminal_policy_audit WHERE module='pull')`)
	})

	t.Run("dictionary-check-sees-newly-committed-binding", func(t *testing.T) {
		db := pgtest.Open(t)
		db2 := pgtest.Peer(t, db)
		s1, s2 := c5PGAdminStore(t, db), store.NewPGStore(db2)
		project, node, _ := c5PGOrganization(t, s1)
		tx, err := db.BeginTx(t.Context(), nil)
		c5PGMust(t, err)
		defer tx.Rollback()
		// Reproduce a binding's locked phase using an independent connection.
		// The dictionary write must take its snapshot after this lock releases.
		var id string
		c5PGMust(t, tx.QueryRowContext(t.Context(), `SELECT id FROM fleet.projects WHERE id=$1 FOR SHARE`, project.ID).Scan(&id))
		_, err = tx.ExecContext(t.Context(), `INSERT INTO ops.terminal_file_pull_policies
			(id,name,platform,org_node_id,org_project_id,org_path_node_id,path,comparable_path,
				extensions,max_mb,enabled,revision,created_by,updated_by)
			VALUES (gen_random_uuid(),'new binding','linux',$1,$2,$1,
				'/opt/example-fixture/bind-race','/opt/example-fixture/bind-race',ARRAY['*.log'],10,false,1,$3,$3)`,
			node, project.ID, c5PGAdmin)
		c5PGMust(t, err)
		result := make(chan error, 1)
		go func() { result <- s2.DeleteLabelValue(t.Context(), "c5_site", "A") }()
		deadline := time.NewTimer(3 * time.Second)
		defer deadline.Stop()
		poll := time.NewTicker(20 * time.Millisecond)
		defer poll.Stop()
		for {
			var waiting bool
			c5PGMust(t, db.QueryRowContext(t.Context(), `SELECT EXISTS (
				SELECT FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'
				AND query LIKE '%ORDER BY p.id FOR UPDATE OF p%')`).Scan(&waiting))
			if waiting {
				break
			}
			select {
			case err := <-result:
				t.Fatalf("dictionary mutation did not wait for the reference writer: %v", err)
			case <-deadline.C:
				t.Fatal("dictionary mutation never attempted the common project lock")
			case <-poll.C:
			}
		}
		c5PGMust(t, tx.Commit())
		select {
		case err := <-result:
			c5PGError(t, err, store.ErrOrgPolicyInUse)
		case <-time.After(5 * time.Second):
			t.Fatal("dictionary mutation did not resume")
		}
		w1aPGAssert(t, db, "concurrent dictionary deletion removed the bound value",
			`SELECT EXISTS (SELECT FROM fleet.label_values WHERE key='c5_site' AND value='A')`)
	})

	t.Run("device-projection-rechecks-scope-organization-and-platform", func(t *testing.T) {
		db := pgtest.Open(t)
		db2 := pgtest.Peer(t, db)
		admin, mover := c5PGAdminStore(t, db), store.NewPGStore(db2)
		project, a, b := c5PGOrganization(t, admin)
		const viewer, deviceID = "c5-fixture-viewer", "c5-policy-device"
		w1aPGAddUser(t, db, viewer, store.ScopeRestricted)
		role := uuid.NewString()
		parent := store.OrganizationNodeID(project.ID, []store.LabelValue{{Key: "c5_area", Value: "west"}})
		w1aPGExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Synthetic policy reader')`, role)
		w1aPGExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'terminal_policy.applicable.read')`, role)
		w1aPGExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id,descendants)
			VALUES($1,$2,'device_node',$3,$4,true)`, viewer, role, project.ID, parent)
		w1aPGExec(t, db, `INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats,platform)
			VALUES ($1,'C5 fixture','test','','online',NOW(),'','{}',NOW(),'{}','linux')`, deviceID)
		c5PGMust(t, mover.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: deviceID, Key: "c5_area", Value: "west"}))
		c5PGMust(t, mover.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: deviceID, Key: "c5_site", Value: "A"}))
		c5PGCreatePull(t, admin, c5PGPull("visible A", "/opt/example-fixture/A", a, true))
		c5PGCreatePull(t, admin, c5PGPull("visible A nested", "/opt/example-fixture/A/overlap", a, true))
		c5PGCreatePull(t, admin, c5PGPull("visible B", "/opt/example-fixture/B", b, true))
		c5PGCreatePull(t, admin, c5PGPull("disabled name", "/opt/example-fixture/disabled", a, false))
		win := c5PGPull("Windows name", `D:\Business\Private`, a, true)
		win.Item.(*store.PullPolicyInput).Platform = "windows"
		c5PGCreatePull(t, admin, win)

		h := w1aPGHandler(db)
		c := w1aPGLogin(t, h, viewer, w1aPGOldPassword)
		path := func(deviceID string) string {
			return dashboardDevicesPath + "/" + deviceID + "/terminal-file-pull-policies"
		}
		list := func(want ...string) {
			t.Helper()
			w := w1aPGExpect(t, h, w1aPGRequest("GET", path(deviceID), "", c), http.StatusOK)
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("projection response is cacheable")
			}
			var page store.ApplicableFilePullPolicyPage
			if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
				t.Fatal(err)
			}
			if page.Total != len(want) || len(page.Policies) != len(want) {
				t.Fatalf("projection contains %d of %d policies, expected %d", len(page.Policies), page.Total, len(want))
			}
			for _, p := range page.Policies {
				if !slices.Contains(want, p.Name) {
					t.Fatalf("projection returned a nonmatching rule: %s", p.Name)
				}
			}
			for _, hidden := range []string{`"path"`, `"comparable_path"`, `"org_node_id"`, `"org_project_id"`,
				a, b, "/opt/example-fixture/", "Windows name", "disabled name"} {
				if strings.Contains(w.Body.String(), hidden) {
					t.Fatal("projection leaked an organization, a path, or an excluded policy")
				}
			}
		}
		list("visible A", "visible A nested")
		c5PGMust(t, mover.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: deviceID, Key: "c5_site", Value: "B"}))
		list("visible B")
		w1aPGExec(t, db, `DELETE FROM iam.rbac_bindings WHERE user_id=$1`, viewer)
		denied := w1aPGExpect(t, h, w1aPGRequest("GET", path(deviceID), "", c), http.StatusForbidden)
		missing := w1aPGExpect(t, h, w1aPGRequest("GET", path("synthetic-absent-device"), "", c), http.StatusForbidden)
		if denied.Body.String() != missing.Body.String() {
			t.Fatal("module denial disclosed device existence")
		}
	})
}

func c5PGAdminStore(t *testing.T, db *sql.DB) *store.PGStore {
	t.Helper()
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", "synthetic-c5-admin-fixture")
	c5PGMust(t, store.SeedData(db))
	return store.NewPGStore(db)
}

func c5PGOrganization(t *testing.T, st *store.PGStore) (store.Project, string, string) {
	t.Helper()
	ctx := t.Context()
	for key, values := range map[string][]string{"c5_area": {"west"}, "c5_site": {"A", "B", "unrelated"}} {
		c5PGMust(t, st.UpsertLabelKey(ctx, store.LabelKey{Key: key, Kind: store.LabelKindDimension, Controlled: true}))
		for _, value := range values {
			c5PGMust(t, st.UpsertLabelValue(ctx, store.LabelValue{Key: key, Value: value}))
		}
	}
	project := store.Project{ID: "c5-organization", DisplayName: "C5 Fixture", Dimensions: []string{"c5_area", "c5_site"}}
	c5PGMust(t, st.UpsertProject(ctx, project))
	nodes := make([]string, 0, 2)
	for _, site := range []string{"A", "B"} {
		node, _, err := st.RegisterOrganizationPath(ctx, project.ID, []store.LabelValue{{Key: "c5_area", Value: "west"}, {Key: "c5_site", Value: site}})
		c5PGMust(t, err)
		nodes = append(nodes, node.ID)
	}
	return project, nodes[0], nodes[1]
}

func c5PGPull(name, path, node string, enabled bool) store.TerminalPolicyMutation {
	binding := json.RawMessage("null")
	if node != "" {
		binding = json.RawMessage(strconv.Quote(node))
	}
	return store.TerminalPolicyMutation{Reason: "synthetic change", Item: &store.PullPolicyInput{
		Name: name, Platform: "linux", OrgNodeID: binding, Path: path, Extensions: []string{"*.log"}, MaxMB: 10, Enabled: enabled,
	}}
}

func c5PGCreatePull(t *testing.T, st *store.PGStore, mutation store.TerminalPolicyMutation) *store.TerminalFilePullPolicy {
	t.Helper()
	out, err := st.MutateTerminalPolicy(t.Context(), c5PGAdmin, store.TerminalPolicyPull, mutation)
	c5PGMust(t, err)
	return out.(*store.TerminalFilePullPolicy)
}

func c5PGRace(t *testing.T, peers []*store.PGStore, conflict error, mutation func(int) store.TerminalPolicyMutation) *store.TerminalFilePullPolicy {
	t.Helper()
	type result struct {
		item store.TerminalPolicyItem
		err  error
	}
	results := make(chan result, len(peers))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, peer := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			item, err := peer.MutateTerminalPolicy(t.Context(), c5PGAdmin, store.TerminalPolicyPull, mutation(i))
			results <- result{item, err}
		}()
	}
	close(start)
	t.Cleanup(wg.Wait)
	var winner *store.TerminalFilePullPolicy
	conflicts := 0
	for range peers {
		select {
		case r := <-results:
			switch {
			case errors.Is(r.err, conflict):
				conflicts++
			case r.err != nil:
				t.Fatal(r.err)
			case winner != nil:
				t.Fatal("conflicting mutations both succeeded")
			default:
				winner = r.item.(*store.TerminalFilePullPolicy)
			}
		case <-time.After(8 * time.Second):
			t.Fatal("concurrent mutations did not finish")
		}
	}
	if winner == nil || conflicts != len(peers)-1 {
		t.Fatal("did not observe one success and one expected concurrent conflict")
	}
	return winner
}

func c5PGError(t *testing.T, err, expected error) {
	t.Helper()
	if !errors.Is(err, expected) {
		t.Fatalf("want %v, got %v", expected, err)
	}
}

func c5PGMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
