//go:build integration

package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

type step4ManagementFixture struct {
	t      *testing.T
	db     *sql.DB
	store  *PGStore
	admin  TerminalConfigActor
	member TerminalConfigActor
}

func openStep4ManagementFixture(t *testing.T) step4ManagementFixture {
	t.Helper()
	db := openVersionedPostgresFixture(t)
	return step4ManagementFixture{t: t, db: db, store: NewPGStore(db),
		admin:  seedStep4ManagementAdmin(t, db),
		member: seedConfigActor(t, db, "step4-member", "viewer", ScopeRestricted)}
}

func (f step4ManagementFixture) request() RBACMutationRequest {
	f.t.Helper()
	var version int64
	if err := f.db.QueryRowContext(f.t.Context(), `SELECT authz_version FROM iam.rbac_authority WHERE id=1`).Scan(&version); err != nil {
		f.t.Fatal(err)
	}
	return RBACMutationRequest{ActorUserID: f.admin.UserID, SessionDigest: [32]byte(f.admin.SessionDigest),
		RequestID: uuid.NewString(), ExpectedAuthzVersion: version}
}

func (f step4ManagementFixture) must(r RBACMutationReceipt, err error) RBACMutationReceipt {
	f.t.Helper()
	if err != nil || r.Result != "ok" || r.SubjectRef == "" {
		f.t.Fatalf("RBAC mutation failed: %+v %v", r, err)
	}
	return r
}

func (f step4ManagementFixture) grantGeneration(role, action string) string {
	f.t.Helper()
	var generation string
	err := f.db.QueryRowContext(f.t.Context(), `SELECT grant_generation::text
		FROM iam.rbac_role_actions WHERE role_id=$1 AND action=$2`, role, action).Scan(&generation)
	if err != nil || generation == "" {
		f.t.Fatalf("missing grant generation: %v", err)
	}
	return generation
}

func TestRBACStep4AssignmentMatrixPG(t *testing.T) {
	t.Run("delegation_and_database_sod", func(t *testing.T) {
		f := openStep4ManagementFixture(t)
		ctx := t.Context()
		// The superadmin is a delegator. It does not need the delegated OTA action.
		migrationAssert(t, f.db, "OTA approvals are not bootstrapped into the protected role", `SELECT NOT EXISTS (
			SELECT 1 FROM iam.rbac_role_actions a JOIN iam.rbac_roles r ON r.id=a.role_id
			WHERE r.builtin_key='superadmin' AND a.action='ota.apply.approve')`)
		role := f.must(f.store.CreateRBACRole(ctx, f.request(), RBACRoleInput{Name: "OTA checker",
			Actions: []string{"ota.apply.approve", "ota.artifact.publish"}}))
		_, err := f.store.CreateRBACRole(ctx, f.request(), RBACRoleInput{Name: "Unsafe OTA role",
			Actions: []string{"ota.apply.request", "ota.apply.approve"}})
		if !errors.Is(err, ErrRBACRoleSoDConflict) {
			t.Fatalf("management SoD: %v", err)
		}
		const project = "step4-delegation"
		migrationExec(t, f.db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Delegation',ARRAY['region'])`, project)
		manager := f.must(f.store.CreateRBACRole(ctx, f.request(), RBACRoleInput{Name: "Operation Policy Manager",
			Actions: []string{RBACActionOperationReviewPolicyManage}}))
		_, err = f.store.CreateRBACBinding(ctx, f.request(), f.member.UserID, RBACBindingInput{
			RoleID: manager.SubjectRef, Selector: "device_node", ProjectID: project, NodeID: OrganizationNodeID(project, nil)})
		if !errors.Is(err, ErrRBACMutationForbidden) {
			t.Fatalf("node binding of the policy manager: %v", err)
		}
		f.must(f.store.CreateRBACBinding(ctx, f.request(), f.member.UserID,
			RBACBindingInput{RoleID: manager.SubjectRef, Selector: "global"}))
		for _, actor := range []string{f.admin.UserID, f.member.UserID} {
			authority, err := f.store.ReadScopedRBACAction(ctx, actor, RBACActionOperationReviewPolicyManage, nil)
			if err != nil || !authority.Allowed {
				t.Fatalf("global policy manager %s: %+v, %v", actor, authority, err)
			}
		}
		_, err = f.store.CreateRBACBinding(ctx, f.request(), f.member.UserID, RBACBindingInput{
			RoleID: role.SubjectRef, Selector: "device_node", ProjectID: project, NodeID: OrganizationNodeID(project, nil)})
		if !errors.Is(err, ErrRBACMutationForbidden) {
			t.Fatalf("node binding of a global artifact action: %v", err)
		}
		binding := RBACBindingInput{RoleID: role.SubjectRef, Selector: "global"}
		f.must(f.store.CreateRBACBinding(ctx, f.request(), f.member.UserID, binding))
		_, err = f.store.CreateRBACBinding(ctx, f.request(), f.admin.UserID, binding)
		if !errors.Is(err, ErrRBACMutationForbidden) {
			t.Fatalf("self grant: %v", err)
		}

		tx, err := f.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE deviceops_app`); err != nil {
			t.Fatal(err)
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'ota.apply.request')`, role.SubjectRef)
		if err != nil {
			t.Fatalf("SoD must allow a transaction to repair its action set before commit: %v", err)
		}
		var pgErr *pq.Error
		if err := tx.Commit(); !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.Constraint != "rbac_role_actions_sod" {
			t.Fatalf("direct application-role write escaped deferred SoD: %v", err)
		}
		migrationAssert(t, f.db, "SoD transaction rolled back", `SELECT NOT EXISTS(SELECT 1 FROM iam.rbac_role_actions
			WHERE role_id=$1 AND action='ota.apply.request')`, role.SubjectRef)
	})

	t.Run("version_audit_and_grant_generations", func(t *testing.T) {
		f := openStep4ManagementFixture(t)
		ctx := t.Context()
		initial := f.request().ExpectedAuthzVersion
		role := f.must(f.store.CreateRBACRole(ctx, f.request(), RBACRoleInput{Name: "Duty", Actions: []string{"device.read"}}))
		firstGrant := f.grantGeneration(role.SubjectRef, "device.read")
		meta := f.must(f.store.UpdateRBACRole(ctx, f.request(), role.SubjectRef, RBACRoleUpdate{
			ExpectedRevision: 1, RBACRoleInput: RBACRoleInput{Name: "Device duty", Description: "Duty roster", Actions: []string{"device.monitor.read", "device.read"}}}))
		if role.AuthzVersion != initial || meta.AuthzVersion != initial || f.grantGeneration(role.SubjectRef, "device.read") != firstGrant {
			t.Fatal("an unbound role edit affected authorization or replaced an unchanged grant")
		}
		migrationAssert(t, f.db, "typed role diff", `SELECT before_state->>'name'='Duty' AND
			before_state->'actions'='["device.read"]'::jsonb AND after_state->>'description'='Duty roster' AND
			after_state->'actions'='["device.monitor.read","device.read"]'::jsonb AND after_state->>'revision'='2'
			FROM iam.rbac_audit WHERE operation='rbac.role.patch' AND subject_ref=$1`, role.SubjectRef)
		beforeEmpty := f.request()
		f.must(f.store.UpdateRBACRole(ctx, beforeEmpty, role.SubjectRef, RBACRoleUpdate{ExpectedRevision: 2,
			RBACRoleInput: RBACRoleInput{Name: "Device duty", Description: "Duty roster", Actions: []string{"device.read", "device.monitor.read"}}}))
		migrationAssert(t, f.db, "no-op edit is neither versioned nor audited",
			`SELECT (SELECT authz_version FROM iam.rbac_authority)= $1
			AND (SELECT revision FROM iam.rbac_roles WHERE id=$2)=2
			AND NOT EXISTS (SELECT 1 FROM iam.rbac_audit WHERE request_id=$3)`, initial, role.SubjectRef, beforeEmpty.RequestID)

		bindings := []RBACBindingInput{{RoleID: role.SubjectRef, Selector: "global"}}
		assignment := f.must(f.store.ReplaceRBACBindings(ctx, f.request(), f.member.UserID,
			RBACBindingsReplaceInput{ExpectedRevision: 1, Bindings: bindings}))
		if assignment.AuthzVersion != initial+1 {
			t.Fatal("binding did not advance authority once")
		}
		boundRename := f.must(f.store.UpdateRBACRole(ctx, f.request(), role.SubjectRef, RBACRoleUpdate{ExpectedRevision: 2,
			RBACRoleInput: RBACRoleInput{Name: "Shift duty", Description: "Edited roster", Actions: []string{"device.read", "device.monitor.read"}}}))
		if boundRename.AuthzVersion != assignment.AuthzVersion {
			t.Fatal("renaming a bound role changed its effective authorization")
		}
		delegated := f.must(f.store.UpdateRBACRole(ctx, f.request(), role.SubjectRef, RBACRoleUpdate{ExpectedRevision: 3,
			RBACRoleInput: RBACRoleInput{Name: "Shift duty", Actions: []string{"device.monitor.read"}}}))
		regranted := f.must(f.store.UpdateRBACRole(ctx, f.request(), role.SubjectRef, RBACRoleUpdate{ExpectedRevision: 4,
			RBACRoleInput: RBACRoleInput{Name: "Shift duty", Actions: []string{"device.read", "device.monitor.read"}}}))
		if delegated.AuthzVersion != assignment.AuthzVersion+1 || regranted.AuthzVersion != delegated.AuthzVersion+1 ||
			f.grantGeneration(role.SubjectRef, "device.read") == firstGrant {
			t.Fatal("regrant revived the old authorization generation or failed to invalidate authorization")
		}
		unbound := f.must(f.store.CreateRBACRole(ctx, f.request(), RBACRoleInput{Name: "Unused duty", Actions: []string{"device.read"}}))
		retired := f.must(f.store.RetireRBACRole(ctx, f.request(), unbound.SubjectRef, 1))
		if retired.AuthzVersion != regranted.AuthzVersion {
			t.Fatal("retiring an unbound role changed authorization")
		}
	})

	t.Run("zero_role_self_and_node_resolution", func(t *testing.T) {
		f := openStep4ManagementFixture(t)
		ctx := t.Context()
		view, err := f.store.ReadRBACAuthorityView(ctx, f.member.UserID, hex.EncodeToString(f.member.SessionDigest), RBACAuthorityOptions{Management: true})
		if err != nil || len(view.Capabilities) == 0 || !slices.Contains(view.Capabilities, "account.password.change") ||
			!slices.Contains(view.Capabilities, "account.session.revoke") || slices.Contains(view.Capabilities, "device.read") {
			t.Fatalf("zero-role account had wrong self capabilities: %+v %v", view, err)
		}
		role := f.must(f.store.CreateRBACRole(ctx, f.request(), RBACRoleInput{Name: "Scoped Device", Actions: []string{"device.read"}}))
		const project = "step4-scope"
		migrationExec(t, f.db, `INSERT INTO fleet.label_keys(key,kind,controlled) VALUES('step4_site','dimension',true);
			INSERT INTO fleet.label_values(key,value) VALUES('step4_site','north');
			INSERT INTO fleet.projects(id,display_name,dimensions) VALUES('step4-scope','Scope',ARRAY['step4_site'])`)
		seedConfigDevice(t, f.db, "step4-in-scope")
		seedConfigDevice(t, f.db, "step4-outside")
		migrationExec(t, f.db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES('step4-in-scope','step4_site','north')`)
		f.must(f.store.CreateRBACBinding(ctx, f.request(), f.member.UserID, RBACBindingInput{RoleID: role.SubjectRef,
			Selector: "device_node", ProjectID: project, NodeID: OrganizationNodeID(project, nil), Descendants: true}))
		if err := withRBACManagementRead(ctx, f.db, RBACManagementActor{ActorUserID: f.admin.UserID, SessionDigest: [32]byte(f.admin.SessionDigest)},
			"membership.read", func(ctx context.Context, tx *sql.Tx) error {
				admit, err := ReadRBACActionCapabilityTx(ctx, tx, f.member.UserID, "device.read")
				if err != nil || !admit.Allowed {
					t.Fatalf("node role failed safe resolution admission: %+v %v", admit, err)
				}
				for _, tc := range []struct {
					ids     []string
					allowed bool
				}{
					{nil, false},
					{[]string{"step4-in-scope"}, true},
					{[]string{"step4-outside"}, false},
					{[]string{"step4-in-scope", "step4-outside"}, false},
				} {
					auth, err := ReadRBACActionAuthorityTx(ctx, tx, f.member.UserID, "device.read", tc.ids)
					if err != nil || auth.Allowed != tc.allowed {
						t.Fatalf("node authority for %v: %+v %v", tc.ids, auth, err)
					}
				}
				return nil
			}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("protected_emergency_switch", func(t *testing.T) {
		f := openStep4ManagementFixture(t)
		ctx := t.Context()
		req := f.request()
		forbidden := req
		forbidden.ActorUserID = f.member.UserID
		forbidden.SessionDigest = [32]byte(f.member.SessionDigest)
		if _, err := f.store.SetRBACEmergencyReadOnly(ctx, forbidden, true); !errors.Is(err, ErrRBACMutationForbidden) {
			t.Fatalf("ordinary account changed emergency protection: %v", err)
		}
		on := f.must(f.store.SetRBACEmergencyReadOnly(ctx, req, true))
		if on.AuthzVersion != req.ExpectedAuthzVersion+1 {
			t.Fatal("emergency protection was not versioned")
		}
		if dup := f.must(f.store.SetRBACEmergencyReadOnly(ctx, req, true)); dup != on {
			t.Fatal("emergency toggle replay lost its receipt")
		}
		t.Run("rejects_account_creation_without_advancing_version", func(t *testing.T) {
			const id = "step4-emergency-new-account"
			err := f.store.CreateUser(User{ID: id, Username: id, PasswordHash: "fixture-only"})
			if !errors.Is(err, ErrRBACEmergencyReadOnly) {
				t.Fatalf("emergency read-only accepted account creation: %v", err)
			}
			migrationAssert(t, f.db, "account creation left no row or version change", `SELECT
				authz_version=$1 AND NOT EXISTS (SELECT FROM iam.users WHERE id=$2)
				FROM iam.rbac_authority WHERE id=1`, on.AuthzVersion, id)
		})
		_, err := f.store.CreateRBACRole(ctx, f.request(), RBACRoleInput{Name: "Emergency write", Actions: []string{"device.read"}})
		if !errors.Is(err, ErrRBACEmergencyReadOnly) {
			t.Fatalf("emergency read-only accepted a normal IAM write: %v", err)
		}
		off := f.must(f.store.SetRBACEmergencyReadOnly(ctx, f.request(), false))
		if off.AuthzVersion != on.AuthzVersion+1 {
			t.Fatal("emergency protection did not return to normal authorization")
		}
		migrationAssert(t, f.db, "emergency changes are independently audited", `SELECT count(*)=2 AND
			count(*) FILTER (WHERE before_state->>'emergency_read_only'='false' AND after_state->>'emergency_read_only'='true')=1
			FROM iam.rbac_audit WHERE operation='rbac.emergency_read_only.set'`)
	})
}

func TestRBACStep4LastAdminRacePG(t *testing.T) {
	f := openStep4ManagementFixture(t)
	ctx := t.Context()
	peer := NewPGStore(pgtest.Peer(t, f.db))
	var roleID, bindingID string
	var revision int64
	if err := f.db.QueryRowContext(ctx, `SELECT r.id::text,b.id::text,u.rbac_revision FROM iam.rbac_roles r
		JOIN iam.rbac_bindings b ON b.role_id=r.id JOIN iam.users u ON u.id=b.user_id WHERE r.builtin_key='superadmin'`).
		Scan(&roleID, &bindingID, &revision); err != nil {
		t.Fatal(err)
	}
	req, deleteReq := f.request(), f.request()
	start := make(chan struct{})
	errorsSeen := make(chan error, 4)
	go func() {
		<-start
		_, err := f.store.SetRBACMemberDisabled(ctx, req, f.admin.UserID, RBACMemberStatusInput{ExpectedRevision: revision, Disabled: true})
		if errors.Is(err, ErrRBACLastAdmin) {
			err = nil
		} else if err == nil {
			err = errors.New("managed suspension disabled the protected user")
		}
		errorsSeen <- err
	}()
	go func() {
		<-start
		err := peer.DeleteRBACUser(ctx, f.admin.UserID)
		if errors.Is(err, ErrRBACLastAdmin) {
			err = nil
		} else if err == nil {
			err = errors.New("trusted deletion removed the protected user")
		}
		errorsSeen <- err
	}()
	go func() {
		<-start
		_, err := peer.DeleteRBACBinding(ctx, deleteReq, f.admin.UserID, bindingID)
		if errors.Is(err, ErrRBACMutationForbidden) {
			err = nil
		} else if err == nil {
			err = errors.New("mutation removed the protected binding")
		}
		errorsSeen <- err
	}()
	go func() {
		<-start
		_, err := f.store.CreateRBACBinding(ctx, deleteReq, f.member.UserID, RBACBindingInput{RoleID: roleID, Selector: "global"})
		if errors.Is(err, ErrRBACMutationForbidden) {
			err = nil
		} else if err == nil {
			err = errors.New("mutation issued a second protected binding")
		}
		errorsSeen <- err
	}()
	close(start)
	for range 4 {
		if err := <-errorsSeen; err != nil {
			t.Error(err)
		}
	}
	assertStep4BootstrapAdmin(t, f.db)
	t.Run("protected_trigger_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			query string
			args  []any
		}{
			{"delete_role_action", `DELETE FROM iam.rbac_role_actions WHERE role_id=$1 AND action='role.manage'`, []any{roleID}},
			{"delete_role", `DELETE FROM iam.rbac_roles WHERE id=$1`, []any{roleID}},
			{"update_role", `UPDATE iam.rbac_roles SET name='Protected role change' WHERE id=$1`, []any{roleID}},
			{"delete_binding", `DELETE FROM iam.rbac_bindings WHERE id=$1`, []any{bindingID}},
			{"insert_binding", `INSERT INTO iam.rbac_bindings (user_id,role_id,selector)
				VALUES ($1,$2,'global')`, []any{f.member.UserID, roleID}},
			{"disable_subject", `UPDATE iam.users SET rbac_disabled_at=clock_timestamp() WHERE id=$1`, []any{f.admin.UserID}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := f.db.ExecContext(t.Context(), tc.query, tc.args...)
				var pgErr *pq.Error
				if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.Constraint != "rbac_protected_superadmin" {
					t.Fatalf("expected named protected-superadministrator violation, got %v (%#v)", err, pgErr)
				}
				if !errors.Is(rbacMutationError(err), ErrRBACLastAdmin) {
					t.Fatalf("protected-superadministrator violation did not map to ErrRBACLastAdmin: %v", err)
				}
			})
		}
	})
	if current := f.request().ExpectedAuthzVersion; current != req.ExpectedAuthzVersion {
		t.Fatal("denied protected writes changed authorization")
	}
	f.must(f.store.CreateRBACRole(ctx, f.request(), RBACRoleInput{Name: "Management still available", Actions: []string{"device.read"}}))
}
