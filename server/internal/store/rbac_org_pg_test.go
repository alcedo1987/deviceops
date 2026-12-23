//go:build integration

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

func TestRBACOrganizationMutationsPG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	db.SetMaxOpenConns(4)
	if err := InitSchema(db); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	s := NewPGStore(db)
	admin := seedStep4ManagementAdmin(t, db)
	otherSession := sha256.Sum256([]byte("second synthetic browser session"))
	migrationExec(t, db, `INSERT INTO iam.auth_tokens(token_hash,user_id,expires_at,credential_version,session_id,session_kind)
		VALUES($1,$2,clock_timestamp()+interval '20 minutes',1,$3,'browser')`, hex.EncodeToString(otherSession[:]), admin.UserID, uuid.NewString())
	member := seedConfigActor(t, db, "fixture-rbac-human", "viewer", ScopeRestricted)
	req := RBACMutationRequest{ActorUserID: admin.UserID}
	copy(req.SessionDigest[:], admin.SessionDigest)
	loadVersion := func() int64 {
		t.Helper()
		var version int64
		if err := db.QueryRowContext(ctx, `SELECT authz_version FROM iam.rbac_authority WHERE id=1`).Scan(&version); err != nil {
			t.Fatal(err)
		}
		return version
	}
	fresh := func() RBACMutationRequest {
		x := req
		x.ExpectedAuthzVersion, x.RequestID = loadVersion(), uuid.NewString()
		return x
	}
	must := func(result RBACMutationReceipt, err error) RBACMutationReceipt {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	refuse := func(result RBACMutationReceipt, err, want error) {
		t.Helper()
		if result != (RBACMutationReceipt{}) || !errors.Is(err, want) {
			t.Fatalf("expected empty receipt and %v, got %+v, %v", want, result, err)
		}
	}
	auditCount := func(requestID string, count int) {
		t.Helper()
		migrationAssert(t, db, "request audit count", `SELECT count(*)=$2 FROM iam.rbac_audit WHERE request_id=$1`, requestID, count)
	}

	version := loadVersion()
	create := fresh()
	start := make(chan struct{})
	type reply struct {
		result RBACMutationReceipt
		err    error
	}
	var replies [2]reply
	var workers sync.WaitGroup
	for i := range replies {
		workers.Go(func() {
			<-start
			x := create
			if i == 1 {
				x.SessionDigest = otherSession
			}
			replies[i].result, replies[i].err = s.CreateRBACOrgUnit(ctx, x, RBACOrgUnitInput{Name: "Fixture Region"})
		})
	}
	close(start)
	workers.Wait()
	parent := must(replies[0].result, replies[0].err)
	if second := must(replies[1].result, replies[1].err); parent != second || parent.Status != 201 {
		t.Fatalf("concurrent loser did not return the original receipt: %+v %+v", parent, second)
	}
	auditCount(create.RequestID, 1)
	for _, statement := range []string{`UPDATE iam.rbac_audit SET operation='altered'`, `DELETE FROM iam.rbac_audit`, `TRUNCATE iam.rbac_audit`} {
		assertMigrationPQError(t, db, "55000", "", statement)
	}
	migrationAssert(t, db, "same retries create one row", `SELECT count(*)=1 FROM iam.org_units`)
	r, err := s.CreateRBACOrgUnit(ctx, create, RBACOrgUnitInput{Name: "Different"})
	refuse(r, err, ErrRBACMutationConflict)
	// The same key is independent across route operations, including DELETE.
	child := must(s.CreateRBACOrgUnit(ctx, fresh(), RBACOrgUnitInput{Name: "Fixture Team", ParentID: parent.SubjectRef}))
	r, err = s.UpdateRBACOrgUnit(ctx, fresh(), parent.SubjectRef, RBACOrgUnitUpdate{RBACOrgUnitInput: RBACOrgUnitInput{Name: "Fixture Region", ParentID: child.SubjectRef}, ExpectedRevision: 1})
	refuse(r, err, ErrRBACMutationConflict)
	r, err = s.RetireRBACOrgUnit(ctx, create, parent.SubjectRef, 1)
	refuse(r, err, ErrRBACMutationConflict)
	must(s.PutRBACMembership(ctx, fresh(), member.UserID, RBACMembershipInput{OrgUnitID: child.SubjectRef}))
	r, err = s.RetireRBACOrgUnit(ctx, fresh(), child.SubjectRef, 1)
	refuse(r, err, ErrRBACMutationConflict)
	membershipDelete := fresh()
	detach := must(s.DeleteRBACMembership(ctx, membershipDelete, member.UserID, child.SubjectRef))
	if reply := must(s.DeleteRBACMembership(ctx, membershipDelete, member.UserID, child.SubjectRef)); reply != detach {
		t.Fatalf("membership deletion replay changed response: %+v", reply)
	}
	retire := fresh()
	retired := must(s.RetireRBACOrgUnit(ctx, retire, child.SubjectRef, 1))
	if reply := must(s.RetireRBACOrgUnit(ctx, retire, child.SubjectRef, 1)); reply != retired {
		t.Fatalf("retired tombstone did not permit authorized replay: %+v", reply)
	}
	r, err = s.PutRBACMembership(ctx, fresh(), member.UserID, RBACMembershipInput{OrgUnitID: child.SubjectRef})
	refuse(r, err, ErrRBACMutationConflict)
	if got := loadVersion(); got != version {
		t.Fatalf("personnel-only operations advanced runtime authorization: %d to %d", version, got)
	}

	const project = "fixture-rbac-project"
	migrationExec(t, db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Fixture Project',ARRAY['region'])`, project)
	migrationExec(t, db, `UPDATE fleet.label_keys SET controlled=true WHERE key='region';
		INSERT INTO fleet.label_values(key,value) VALUES('region','fixture-east'),('region','fixture-west'),('region','fixture-north')`)
	east := OrganizationNodeID(project, []LabelValue{{Key: "region", Value: "fixture-east"}})
	west := OrganizationNodeID(project, []LabelValue{{Key: "region", Value: "fixture-west"}})
	migrationExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path) VALUES
		($1,$2,'[{"key":"region","value":"fixture-east"}]'),($1,$3,'[{"key":"region","value":"fixture-west"}]')`, project, east, west)
	role := uuid.NewString()
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Fixture Role')`, role)
	migrationExec(t, db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'device.read')`, role)
	defaults := RBACOrgDefaultsInput{ExpectedRevision: 1, Defaults: []RBACOrgDefault{{RoleID: role, ProjectID: project, NodeID: east}}}
	must(s.ReplaceRBACOrgDefaults(ctx, create, parent.SubjectRef, defaults))
	auditCount(create.RequestID, 2) // Operations namespace identical caller keys independently.
	migrationAssert(t, db, "default suggestion did not bind", `SELECT NOT EXISTS(SELECT 1 FROM iam.rbac_bindings WHERE user_id=$1)`, member.UserID)
	input := RBACBindingInput{RoleID: role, Selector: "device_node", ProjectID: project, NodeID: east}
	invalidHash := input
	invalidHash.NodeID = OrganizationNodeID(project, []LabelValue{{Key: "region", Value: "forged"}})
	migrationExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
		VALUES ($1,$2,'[{"key":"region","value":"fixture-north"}]')`, project, invalidHash.NodeID)
	r, err = s.CreateRBACBinding(ctx, fresh(), member.UserID, invalidHash)
	refuse(r, err, ErrRBACMutationNotFound)
	outside := input
	outside.NodeID = west
	addedWest := must(s.CreateRBACBinding(ctx, fresh(), member.UserID, outside))
	must(s.DeleteRBACBinding(ctx, fresh(), member.UserID, addedWest.SubjectRef))
	outside.ProjectID = "other-project"
	r, err = s.CreateRBACBinding(ctx, fresh(), member.UserID, outside)
	refuse(r, err, ErrRBACMutationNotFound)
	r, err = s.CreateRBACBinding(ctx, fresh(), admin.UserID, input)
	refuse(r, err, ErrRBACMutationForbidden)
	forbiddenRole := uuid.NewString()
	migrationExec(t, db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Blocked Fixture Role')`, forbiddenRole)
	assertMigrationPQError(t, db, "23514", "rbac_role_actions_assignable", `INSERT INTO iam.rbac_role_actions(role_id,action)
		VALUES($1,'membership.manage')`, forbiddenRole)
	reserved := input
	reserved.RoleID = forbiddenRole
	r, err = s.CreateRBACBinding(ctx, fresh(), member.UserID, reserved)
	refuse(r, err, ErrRBACMutationForbidden)
	bind := fresh()
	got := must(s.CreateRBACBinding(ctx, bind, member.UserID, input))
	if got.AuthzVersion != bind.ExpectedAuthzVersion+1 || must(s.CreateRBACBinding(ctx, bind, member.UserID, input)) != got {
		t.Fatal("successful binding must bump once and replay the response across the version increase")
	}
	auditCount(bind.RequestID, 1)
	migrationExec(t, db, `DELETE FROM fleet.project_organization_paths WHERE project_id=$1 AND node_id=$2`, project, east)
	r, err = s.CreateRBACBinding(ctx, bind, member.UserID, input)
	refuse(r, err, ErrRBACMutationNotFound) // A retired selector cannot authorize the original receipt.
	migrationExec(t, db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
		VALUES ($1,$2,'[{"key":"region","value":"fixture-east"}]')`, project, east)
	unbind := fresh()
	unbound := must(s.DeleteRBACBinding(ctx, unbind, member.UserID, got.SubjectRef))
	if unbound.AuthzVersion != unbind.ExpectedAuthzVersion+1 || must(s.DeleteRBACBinding(ctx, unbind, member.UserID, got.SubjectRef)) != unbound {
		t.Fatal("successful deletion must bump once and replay by retained account scope")
	}

	// Reject receipt INSERT after the binding and audit writes. All must roll back.
	failReq := fresh()
	migrationExec(t, db, `ALTER TABLE iam.rbac_idempotency ADD CONSTRAINT fixture_reject_receipt CHECK (request_id <> `+pq.QuoteLiteral(failReq.RequestID)+`::uuid)`)
	if _, err := s.CreateRBACBinding(ctx, failReq, member.UserID, input); err == nil {
		t.Fatal("synthetic receipt INSERT unexpectedly succeeded")
	}
	migrationAssert(t, db, "receipt failure rolled back domain row", `SELECT NOT EXISTS(SELECT 1 FROM iam.rbac_bindings WHERE user_id=$1)`, member.UserID)
	auditCount(failReq.RequestID, 0)
	if loadVersion() != failReq.ExpectedAuthzVersion {
		t.Fatal("receipt failure did not roll back authorization version")
	}
	left := must(s.CreateRBACOrgUnit(ctx, fresh(), RBACOrgUnitInput{Name: "Concurrent Left"}))
	right := must(s.CreateRBACOrgUnit(ctx, fresh(), RBACOrgUnitInput{Name: "Concurrent Right"}))
	moveReqs := []RBACMutationRequest{fresh(), fresh()}
	moveReqs[1].SessionDigest = otherSession
	moveStart := make(chan struct{})
	moveIDs := []string{left.SubjectRef, right.SubjectRef}
	moveNames := []string{"Concurrent Left", "Concurrent Right"}
	var moves [2]reply
	for i := range moves {
		workers.Go(func() {
			<-moveStart
			moves[i].result, moves[i].err = s.UpdateRBACOrgUnit(ctx, moveReqs[i], moveIDs[i], RBACOrgUnitUpdate{
				RBACOrgUnitInput: RBACOrgUnitInput{Name: moveNames[i], ParentID: moveIDs[1-i]}, ExpectedRevision: 1,
			})
		})
	}
	close(moveStart)
	workers.Wait()
	if !((moves[0].err == nil && errors.Is(moves[1].err, ErrRBACMutationConflict)) ||
		(moves[1].err == nil && errors.Is(moves[0].err, ErrRBACMutationConflict))) {
		t.Fatalf("competing reparent must commit once and reject one cycle: %+v", moves)
	}
	migrationAssert(t, db, "concurrent moves created only one edge", `SELECT count(*)=1 FROM iam.org_units WHERE id IN ($1,$2) AND parent_id IN ($1,$2)`, moveIDs[0], moveIDs[1])
	migrationExec(t, db, `UPDATE iam.auth_tokens SET revoked_at=statement_timestamp(),expires_at=LEAST(expires_at,statement_timestamp()) WHERE token_hash=$1`, hex.EncodeToString(req.SessionDigest[:]))
	r, err = s.CreateRBACOrgUnit(ctx, create, RBACOrgUnitInput{Name: "Fixture Region"})
	refuse(r, err, ErrRBACMutationForbidden)
	auditCount(create.RequestID, 2)
}
