//go:build integration

package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestRBACManagementStorePG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	// A new write must reuse the exactly held connection. A second pool lease
	// cannot possibly succeed while a transaction is using the only slot.
	db.SetMaxOpenConns(1)
	if err := InitSchema(db); err != nil {
		t.Fatal(err)
	}
	admin := seedStep4ManagementAdmin(t, db)
	member := seedConfigActor(t, db, "fixture-w3b-member", "viewer", ScopeGlobal)
	restricted := seedConfigActor(t, db, "fixture-w3b-restricted", "admin", ScopeRestricted)
	service := seedConfigActor(t, db, "fixture-w3b-service", "viewer", ScopeGlobal)
	migrationExec(t, db, `UPDATE iam.users SET principal_kind='service',service_target='fixture' WHERE id=$1`, service.UserID)
	ctx := t.Context()
	s := NewPGStore(db)
	actor := RBACManagementActor{ActorUserID: admin.UserID, SessionDigest: [32]byte(admin.SessionDigest)}
	makeActor := func(a TerminalConfigActor) RBACManagementActor {
		return RBACManagementActor{ActorUserID: a.UserID, SessionDigest: [32]byte(a.SessionDigest)}
	}
	req := func() RBACMutationRequest {
		t.Helper()
		var version int64
		if err := db.QueryRowContext(ctx, `SELECT authz_version FROM iam.rbac_authority WHERE id=1`).Scan(&version); err != nil {
			t.Fatal(err)
		}
		return RBACMutationRequest{ActorUserID: actor.ActorUserID, SessionDigest: actor.SessionDigest,
			RequestID: uuid.NewString(), ExpectedAuthzVersion: version}
	}
	must := func(result RBACMutationReceipt, err error) RBACMutationReceipt {
		t.Helper()
		if err != nil || result.SubjectRef == "" {
			t.Fatalf("mutation missing receipt: %+v %v", result, err)
		}
		return result
	}
	expect := func(err, want error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("expected %v, got %v", want, err)
		}
	}

	creation := req()
	var custom RBACMutationReceipt
	var writeErr error
	leaseCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := s.WithScopeAuthorityContext(leaseCtx, true, func(held context.Context) {
		custom, writeErr = s.CreateRBACRole(held, creation, RBACRoleInput{Name: "Fixture % custom", Actions: []string{"device.read", "device.monitor.read"}})
	}); err != nil {
		t.Fatal(err)
	}
	must(custom, writeErr)
	if again := must(s.CreateRBACRole(ctx, creation, RBACRoleInput{Name: "Fixture % custom", Actions: []string{"device.monitor.read", "device.read"}})); again != custom {
		t.Fatalf("same semantic role request did not replay the original receipt: %+v", again)
	}
	_, err := s.CreateRBACRole(ctx, creation, RBACRoleInput{Name: "Fixture another", Actions: []string{"device.read"}})
	expect(err, ErrRBACMutationConflict)
	_, err = s.CreateRBACRole(ctx, req(), RBACRoleInput{Name: "Fixture reserved", Actions: []string{"role.manage"}})
	expect(err, ErrRBACMutationForbidden)
	_, err = s.CreateRBACRole(ctx, req(), RBACRoleInput{Name: "Fixture unknown", Actions: []string{"unknown.action"}})
	expect(err, ErrRBACMutationInvalid)
	role, err := s.GetRBACRole(ctx, actor, custom.SubjectRef)
	if err != nil || role.Revision != 1 || role.BindingCount != 0 || !slices.Equal(role.Actions, []string{"device.monitor.read", "device.read"}) {
		t.Fatalf("role detail mismatch: %+v %v", role, err)
	}
	for _, nonAdmin := range []TerminalConfigActor{member, restricted, service} {
		page, err := s.ListRBACRoles(ctx, makeActor(nonAdmin), RBACManagementListQuery{})
		expect(err, ErrRBACMutationForbidden)
		if len(page.Items) != 0 || page.Total != 0 {
			t.Fatalf("unauthorized reader learned role counts: %+v", page)
		}
	}
	onlyCustom, err := s.ListRBACRoles(ctx, actor, RBACManagementListQuery{Search: "%", PageSize: 1})
	if err != nil || onlyCustom.Total != 1 || len(onlyCustom.Items) != 1 || onlyCustom.Items[0].ID != custom.SubjectRef {
		t.Fatalf("pagination or literal SQL search: %+v %v", onlyCustom, err)
	}
	page2, err := s.ListRBACRoles(ctx, actor, RBACManagementListQuery{Search: "%", Page: 2, PageSize: 1})
	if err != nil || page2.Total != 1 || page2.Items == nil || len(page2.Items) != 0 {
		t.Fatalf("filtered count drifted on empty page: %+v %v", page2, err)
	}
	var builtIn string
	if err := db.QueryRowContext(ctx, `SELECT id::text FROM iam.rbac_roles WHERE builtin_key='superadmin'`).Scan(&builtIn); err != nil {
		t.Fatal(err)
	}
	_, err = s.UpdateRBACRole(ctx, req(), builtIn, RBACRoleUpdate{RBACRoleInput: RBACRoleInput{Name: "tampered", Actions: []string{}}, ExpectedRevision: 1})
	expect(err, ErrRBACMutationForbidden)
	_, err = s.RetireRBACRole(ctx, req(), builtIn, 1)
	expect(err, ErrRBACMutationForbidden)

	parent := must(s.CreateRBACOrgUnit(ctx, req(), RBACOrgUnitInput{Name: "Fixture Parent"}))
	child := must(s.CreateRBACOrgUnit(ctx, req(), RBACOrgUnitInput{Name: "Fixture Child", ParentID: parent.SubjectRef}))
	must(s.PutRBACMembership(ctx, req(), member.UserID, RBACMembershipInput{OrgUnitID: child.SubjectRef}))
	org, err := s.ListRBACOrgUnits(ctx, actor, parent.SubjectRef, RBACManagementListQuery{})
	if err != nil || org.Total != 1 || len(org.Items) != 1 || org.Items[0].ID != child.SubjectRef || org.Items[0].MemberCount != 1 {
		t.Fatalf("org page drifted: %+v %v", org, err)
	}
	groupMembers, err := s.ListRBACMembers(ctx, actor, child.SubjectRef, RBACManagementListQuery{})
	if err != nil || groupMembers.Total != 1 || len(groupMembers.Items) != 1 || groupMembers.Items[0].UserID != member.UserID {
		t.Fatalf("member filter was missing before count/page: %+v %v", groupMembers, err)
	}
	allMembers, err := s.ListRBACMembers(ctx, actor, "", RBACManagementListQuery{})
	if err != nil || allMembers.Total != 3 || slices.ContainsFunc(allMembers.Items, func(item RBACMemberItem) bool { return item.UserID == service.UserID }) {
		t.Fatalf("global human-only picker included a service or omitted unassigned users: %+v %v", allMembers, err)
	}
	_, err = s.ListRBACMembers(ctx, actor, uuid.NewString(), RBACManagementListQuery{})
	expect(err, ErrRBACMutationNotFound)
	reserved, err := s.ListRBACActions(ctx, actor, RBACManagementListQuery{Search: "rbac.audit.read"})
	if err != nil || reserved.Total != 1 || reserved.Items[0].CustomAssignable {
		t.Fatalf("reserved management action catalog mismatch: %+v %v", reserved, err)
	}

	const project = "fixture-w3b-controls"
	migrationExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Fixture Project',ARRAY['region'])`, project)
	node := OrganizationNodeID(project, nil)
	must(s.ReplaceRBACOrgDefaults(ctx, req(), child.SubjectRef, RBACOrgDefaultsInput{ExpectedRevision: 1,
		Defaults: []RBACOrgDefault{{RoleID: role.ID, ProjectID: project, NodeID: node}}}))
	suggestions, err := s.ListRBACOrgDefaults(ctx, actor, child.SubjectRef, RBACManagementListQuery{})
	if err != nil || suggestions.Total != 1 || suggestions.Items[0].RoleID != role.ID {
		t.Fatalf("department defaults read mismatch: %+v %v", suggestions, err)
	}
	bind := must(s.CreateRBACBinding(ctx, req(), member.UserID, RBACBindingInput{RoleID: role.ID, Selector: "device_node", ProjectID: project, NodeID: node}))
	bindings, err := s.ListRBACBindings(ctx, actor, member.UserID, RBACManagementListQuery{Search: project})
	if err != nil || bindings.Total != 1 || bindings.Items[0].ID != bind.SubjectRef {
		t.Fatalf("binding page included wrong subject/scope: %+v %v", bindings, err)
	}
	updated := must(s.UpdateRBACRole(ctx, req(), role.ID, RBACRoleUpdate{RBACRoleInput: RBACRoleInput{Name: "Fixture % custom", Actions: []string{"device.read"}}, ExpectedRevision: 1}))
	if updated.AuthzVersion != bind.AuthzVersion+1 {
		t.Fatal("changed actions on bound role did not invalidate authorization")
	}
	_, err = s.UpdateRBACRole(ctx, req(), role.ID, RBACRoleUpdate{RBACRoleInput: RBACRoleInput{Name: "Fixture stale", Actions: []string{"device.read"}}, ExpectedRevision: 1})
	expect(err, ErrRBACMutationConflict)
	retireReq := req()
	retired := must(s.RetireRBACRole(ctx, retireReq, role.ID, 2))
	if retired.AuthzVersion != retireReq.ExpectedAuthzVersion+1 {
		t.Fatal("retiring a bound role did not invalidate its permission")
	}
	removed := must(s.DeleteRBACBinding(ctx, req(), member.UserID, bind.SubjectRef))
	if removed.AuthzVersion != retired.AuthzVersion {
		t.Fatal("removing an already ineffective retired binding changed authorization")
	}
	if retried := must(s.RetireRBACRole(ctx, retireReq, role.ID, 2)); retried != retired {
		t.Fatalf("role deletion replay lost its retained authorization boundary: %+v", retried)
	}
	_, err = s.GetRBACRole(ctx, actor, role.ID)
	expect(err, ErrRBACMutationNotFound)
	suggestions, err = s.ListRBACOrgDefaults(ctx, actor, child.SubjectRef, RBACManagementListQuery{})
	if err != nil || suggestions.Total != 0 {
		t.Fatalf("retired role was still recommended: %+v %v", suggestions, err)
	}

	// The audit endpoint uses a typed projection, not the stored JSON blob.
	migrationExec(t, db, `INSERT INTO iam.rbac_audit(actor_user_id,operation,subject_ref,request_id,request_sha256,policy_version,after_state)
		VALUES($1,'fixture.projection','fixture',gen_random_uuid(),decode(repeat('00',32),'hex'),1,'{"revision":1,"password_hash":"fixture-never-return"}')`, admin.UserID)
	audit, err := s.ListRBACAudit(ctx, actor, RBACManagementListQuery{Search: "fixture.projection"})
	if err != nil || audit.Total != 1 {
		t.Fatalf("audit search did not select its own data: %+v %v", audit, err)
	}
	encoded, err := json.Marshal(audit)
	if err != nil || strings.Contains(string(encoded), "never-return") || strings.Contains(string(encoded), "request_sha256") {
		t.Fatalf("audit leaked raw content: %s %v", encoded, err)
	}
	if _, err := s.CreateRBACBinding(ctx, req(), member.UserID,
		RBACBindingInput{RoleID: builtIn, Selector: "global"}); !errors.Is(err, ErrRBACMutationForbidden) {
		t.Fatalf("the protected role could be delegated: %v", err)
	}
}

// Seed the protected account through the ordinary bootstrap and add a synthetic
// browser session for the caller. Nothing in this fixture gives roles to other
// accounts implicitly.
func seedStep4ManagementAdmin(t *testing.T, db *sql.DB) TerminalConfigActor {
	t.Helper()
	t.Setenv("ADMIN_BOOTSTRAP_PASSWORD", w3aFixturePassword)
	if err := SeedData(db); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("synthetic protected RBAC session"))
	migrationExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES($1,$2,clock_timestamp()+interval '20 minutes',1,gen_random_uuid(),'browser')`,
		hex.EncodeToString(digest[:]), RBACProtectedUserID)
	return TerminalConfigActor{UserID: RBACProtectedUserID, SessionDigest: digest[:]}
}
