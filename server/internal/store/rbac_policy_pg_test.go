//go:build integration

package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
)

func seedRBACPolicyNodes(t *testing.T, db *sql.DB, project, north, south string) string {
	t.Helper()
	migrationExec(t, db, `INSERT INTO fleet.label_keys(key,kind,controlled)
		VALUES('fixture_policy_region','dimension',true)`)
	migrationExec(t, db, `INSERT INTO fleet.label_values(key,value)
		VALUES('fixture_policy_region',$1),('fixture_policy_region',$2)`, north, south)
	migrationExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions)
		VALUES($1,'Synthetic Policy Matrix',ARRAY['fixture_policy_region'])`, project)
	for _, id := range []string{north, south} {
		seedConfigDevice(t, db, id)
		migrationExec(t, db, `INSERT INTO fleet.device_labels(device_id,key,value,source)
			VALUES($1,'fixture_policy_region',$1,'manual')`, id)
		path := []LabelValue{{Key: "fixture_policy_region", Value: id}}
		raw, err := json.Marshal(path)
		if err != nil {
			t.Fatal(err)
		}
		migrationExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
			VALUES($1,$2,$3)`, project, OrganizationNodeID(project, path), string(raw))
	}
	return OrganizationNodeID(project, []LabelValue{{Key: "fixture_policy_region", Value: north}})
}

func TestRBACPolicySnapshotPG(t *testing.T) {
	db := pgtest.Open(t)
	ctx := t.Context()
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	const actor = "rbac-fixture-operator"
	const noRoles = "rbac-fixture-no-roles"
	const project = "rbac-fixture-project"
	const north = "rbac-fixture-north"
	const south = "rbac-fixture-south"
	const role = "RBAC snapshot fixture"
	node := seedRBACPolicyNodes(t, db, project, north, south)
	seedConfigActor(t, db, actor, "viewer", ScopeRestricted)
	seedConfigActor(t, db, noRoles, "admin", ScopeGlobal)
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(name) VALUES($1)`, role)
	migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
		SELECT id,'device.read' FROM iam.rbac_roles WHERE name=$1`, role)
	migrationExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id,descendants)
		SELECT $1,id,'device_node',$3,$4,true FROM iam.rbac_roles WHERE name=$2`, actor, role, project, node)
	st := NewPGStore(db)
	readRoute := RBACPolicyRequest{Route: RBACRouteKey{"GET", "/api/v1/ops/devices/{device_id}"}, Family: RBACFamilyDevice}
	check := func(r RBACPolicyRequest, id string, devices []string, want RBACDecision) {
		t.Helper()
		got, err := st.ReadRBACRoutePolicy(ctx, r, id, devices)
		if err != nil || got != want {
			t.Fatalf("route %v principal %q: decision=%+v error=%v, want %+v", r.Route, id, got, err, want)
		}
	}
	check(readRoute, actor, []string{north}, rbacAllow)
	check(readRoute, actor, []string{south}, rbacDeny(404))
	check(readRoute, noRoles, []string{north}, rbacDeny(403))
	check(RBACPolicyRequest{Route: RBACRouteKey{"GET", "/api/v1/ops/devices"}, Family: RBACFamilyDevice}, actor, nil, rbacAllow)
	check(RBACPolicyRequest{Route: RBACRouteKey{"POST", "/dashboard/logout"}, Family: RBACFamilyAccount}, noRoles, nil, rbacAllow)

	snapshot := func() RBACActionAuthority {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		admission, err := ReadRBACActionCapabilityTx(ctx, tx, actor, "device.read")
		if err != nil || !admission.Allowed {
			t.Fatalf("valid node must admit resolution: %+v / %v", admission, err)
		}
		unresolved, err := ReadRBACActionAuthorityTx(ctx, tx, actor, "device.read", nil)
		if err != nil || unresolved.Allowed {
			t.Fatalf("node admission used without a target: %+v / %v", unresolved, err)
		}
		authority, err := ReadRBACActionAuthorityTx(ctx, tx, actor, "device.read", []string{north})
		if err != nil || !authority.Allowed {
			t.Fatalf("valid device authority: %+v / %v", authority, err)
		}
		return authority
	}
	before := snapshot()
	migrationExec(t, db, `UPDATE iam.rbac_authority SET authz_version=authz_version+1 WHERE id=1`)
	unrelated := snapshot()
	if unrelated.Version != before.Version+1 || unrelated.Digest != before.Digest {
		t.Fatal("unrelated authority version changed a target/action digest")
	}
	migrationExec(t, db, `DELETE FROM iam.rbac_role_actions a USING iam.rbac_roles r
		WHERE a.role_id=r.id AND r.name=$1 AND a.action='device.read'`, role)
	check(readRoute, actor, []string{north}, rbacDeny(403))
	migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
		SELECT id,'device.read' FROM iam.rbac_roles WHERE name=$1`, role)
	if restored := snapshot(); restored.Digest == before.Digest {
		t.Fatal("removing and regranting an action revived its old authority digest")
	}
}

// This matrix tests canonical store admission, not the HTTP resolvers or
// provider-specific credential and delivery paths.
func TestRBACPolicyEveryRouteFixturePG(t *testing.T) {
	db := pgtest.Open(t)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", w3aFixturePassword)
	if err := SeedData(db); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	const target = "rbac-matrix-device"
	const zero = "rbac-matrix-zero"
	const explicit = "rbac-matrix-explicit"
	const explicitRole = "Synthetic all assignable human route actions"
	seedConfigDevice(t, db, target)
	seedConfigActor(t, db, zero, "admin", ScopeGlobal)
	seedConfigActor(t, db, explicit, "viewer", ScopeRestricted)
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(name) VALUES($1)`, explicitRole)
	// OTA and Step 5 review duties have separate scoped-role tests. The broad
	// route fixture holds neither of those request/approve pairs.
	migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action)
		SELECT r.id,d.action FROM iam.rbac_roles r CROSS JOIN iam.rbac_actions d
		WHERE r.name=$1 AND d.custom_assignable AND NOT d.reserved AND d.resource_kind<>'ota'
			AND d.action NOT LIKE 'operation.%' AND d.action<>'agent.action_draft.approve'`, explicitRole)
	migrationExec(t, db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector)
		SELECT $1,id,'global' FROM iam.rbac_roles WHERE name=$2`, explicit, explicitRole)

	st := NewPGStore(db)
	for _, route := range RBACRoutes() {
		if route.Resolver == RBACResolveDashboardShare || route.Resolver == RBACResolveTyped {
			// Domain HTTP suites exercise typed and dynamic action paths.
			continue
		}
		request := RBACPolicyRequest{Route: route.Key, Family: route.Family}
		var devices []string
		if route.Resolver == RBACResolveDevice {
			devices = []string{target}
		}
		for _, actor := range []struct {
			id      string
			allowed bool
		}{
			{zero, route.Resolver == RBACResolveSelf},
			{explicit, (route.CustomAssignable || route.Resolver == RBACResolveSelf) && route.Resolver != RBACResolveCarrier},
			{RBACProtectedUserID, route.Resolver != RBACResolveCarrier && route.Action != RBACActionDraftApprove && route.Action != RBACActionJarvisStatsRead},
		} {
			want := rbacDeny(403)
			if actor.allowed {
				want = rbacAllow
			}
			got, err := st.ReadRBACRoutePolicy(ctx, request, actor.id, devices)
			if err != nil || got != want {
				t.Fatalf("%v actor=%s: got %+v / %v, want %+v", route.Key, actor.id, got, err, want)
			}
		}
	}
	unknown := RBACPolicyRequest{Route: RBACRouteKey{"GET", "/unregistered"}, Family: RBACFamilyDevice}
	if got, err := st.ReadRBACRoutePolicy(ctx, unknown, explicit, nil); got != rbacDeny(503) || !errors.Is(err, ErrRBACRouteUnregistered) {
		t.Fatalf("unregistered policy route unexpectedly allowed: %+v / %v", got, err)
	}
}

func TestRBACRetiresRemoteCredentialActionPG(t *testing.T) {
	db := pgtest.OpenUnmigrated(t)
	installJarvisDraftMigrationBaseline(t, db, 12)
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", w3aFixturePassword)
	const retired = "remote_desktop.credential.manage"
	migrationExec(t, db, "INSERT INTO iam.rbac_actions(action,resource_kind,custom_assignable) VALUES ($1,'remote_desktop',false)", retired)
	migrationExec(t, db, "INSERT INTO iam.rbac_role_actions(role_id,action) SELECT id,$1 FROM iam.rbac_roles WHERE builtin_key='admin'", retired)
	if err := InitSchema(db); err != nil {
		t.Fatal(err)
	}
	if err := SeedData(db); err != nil {
		t.Fatal(err)
	}
	before := step4SeedSnapshot(t, db)
	if err := SeedData(db); err != nil {
		t.Fatal(err)
	}
	if before != step4SeedSnapshot(t, db) {
		t.Fatal("reseeding changed protected/ordinary roles or the authority")
	}
	migrationAssert(t, db, "obsolete action removed and current remote desktop authority seeded",
		`SELECT NOT EXISTS(SELECT FROM iam.rbac_actions WHERE action=$1)
			AND EXISTS(SELECT FROM iam.rbac_role_actions a JOIN iam.rbac_roles r ON r.id=a.role_id
				WHERE a.action='remote_desktop.session.manage' AND r.builtin_key='superadmin')`, retired)
}
