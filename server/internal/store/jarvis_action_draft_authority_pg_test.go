//go:build integration

package store

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestRBACStep4DraftAuthorityDigestPG(t *testing.T) {
	f := openStep4ManagementFixture(t)
	ctx := t.Context()
	const (
		project = "step4-draft-digest"
		key     = "step4_draft_site"
		value   = "north"
	)
	node := OrganizationNodeID(project, []LabelValue{{Key: key, Value: value}})
	deviceID, _ := seedJarvisHandoffDevice(t, f.db)
	migrationExec(t, f.db, `INSERT INTO fleet.label_keys(key,kind,controlled) VALUES($1,'dimension',true)`, key)
	migrationExec(t, f.db, `INSERT INTO fleet.label_values(key,value) VALUES($1,$2)`, key, value)
	migrationExec(t, f.db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Draft scope',ARRAY[$2::text])`, project, key)
	migrationExec(t, f.db, `INSERT INTO fleet.project_organization_paths(project_id,node_id,path)
		VALUES($1,$2,jsonb_build_array(jsonb_build_object('key',$3::text,'value',$4::text)))`, project, node, key, value)
	migrationExec(t, f.db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,$2,$3)`, deviceID, key, value)
	migrationExec(t, f.db, `UPDATE fleet.device_enrollments SET target_org_project_id=$1,
		target_org_labels=jsonb_build_array(jsonb_build_object('key',$2::text,'value',$3::text)) WHERE device_id=$4`,
		project, key, value, deviceID)
	migrationExec(t, f.db, `UPDATE fleet.devices SET platform='linux',
		capabilities='{"supportedFeatures":["capability_manifest_v1","command_reboot"]}',
		capabilities_received_at=clock_timestamp() WHERE id=$1`, deviceID)

	draftRole := RBACRoleInput{Name: "Scoped Draft reader", Actions: []string{RBACActionDraftRead, "device.read"}}
	role := f.must(f.store.CreateRBACRole(ctx, f.request(), draftRole))
	f.must(f.store.CreateRBACBinding(ctx, f.request(), f.member.UserID, RBACBindingInput{RoleID: role.SubjectRef,
		Selector: "device_node", ProjectID: project, NodeID: node}))
	originalGeneration := f.grantGeneration(role.SubjectRef, RBACActionDraftRead)
	actor := JarvisAgentActor{UserID: f.member.UserID, SessionSHA: hex.EncodeToString(f.member.SessionDigest)}
	digest := func() ([32]byte, error) {
		t.Helper()
		tx, err := beginJarvisActionDraftTx(ctx, f.db)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		principal, err := readJarvisActionDraftPrincipal(ctx, tx, actor)
		if err != nil {
			t.Fatal(err)
		}
		target, sum, err := AuthorizeJarvisActionDraftTx(ctx, tx, principal, deviceID, RBACActionDraftRead)
		if err == nil && (target.DeviceID != deviceID || target.ProjectID != project || target.OrgNodeID != node ||
			target.EnrollmentGeneration.IsZero() || !target.ReadyForReboot) {
			t.Fatalf("authorization missed the enrolled scoped target: %+v", target)
		}
		return sum, err
	}

	unrelatedActor := seedConfigActor(t, f.db, "step4-draft-unrelated", "viewer", ScopeRestricted)
	unrelatedRole := f.must(f.store.CreateRBACRole(ctx, f.request(), RBACRoleInput{
		Name: "Unrelated monitor", Actions: []string{"device.monitor.read"},
	}))
	original, err := digest()
	if err != nil {
		t.Fatal(err)
	}
	req := f.request()
	unrelated := f.must(f.store.CreateRBACBinding(ctx, req, unrelatedActor.UserID,
		RBACBindingInput{RoleID: unrelatedRole.SubjectRef, Selector: "global"}))
	if unrelated.AuthzVersion != req.ExpectedAuthzVersion+1 {
		t.Fatalf("unrelated binding did not advance authority: %+v", unrelated)
	}
	if unchanged, err := digest(); err != nil || unchanged != original {
		t.Fatalf("unrelated authority version invalidated Draft digest: got %x, want %x, err=%v", unchanged, original, err)
	}

	f.must(f.store.UpdateRBACRole(ctx, f.request(), role.SubjectRef, RBACRoleUpdate{
		ExpectedRevision: 1, RBACRoleInput: RBACRoleInput{Name: draftRole.Name, Actions: []string{"device.read"}},
	}))
	if _, err := digest(); !errors.Is(err, ErrJarvisAgentForbidden) {
		t.Fatalf("revoked Draft action still authorized: %v", err)
	}
	f.must(f.store.UpdateRBACRole(ctx, f.request(), role.SubjectRef, RBACRoleUpdate{
		ExpectedRevision: 2, RBACRoleInput: draftRole,
	}))
	if generation := f.grantGeneration(role.SubjectRef, RBACActionDraftRead); generation == originalGeneration {
		t.Fatalf("regrant reused the old action generation: %s", generation)
	}
	if changed, err := digest(); err != nil || changed == original {
		t.Fatalf("regrant did not authorize with a new Draft digest: got %x, original %x, err=%v", changed, original, err)
	}
	regranted, err := digest()
	if err != nil {
		t.Fatal(err)
	}
	migrationExec(t, f.db, `INSERT INTO fleet.label_values(key,value) VALUES($1,'south')`, key)
	migrationExec(t, f.db, `UPDATE fleet.device_labels SET value='south',updated_at=clock_timestamp()
		WHERE device_id=$1 AND key=$2`, deviceID, key)
	if _, err := digest(); !errors.Is(err, ErrJarvisAgentForbidden) {
		t.Fatalf("Draft continued to authorize a moved device: %v", err)
	}
	migrationExec(t, f.db, `UPDATE fleet.device_labels SET value=$3,updated_at=clock_timestamp()
		WHERE device_id=$1 AND key=$2`, deviceID, key, value)
	if restored, err := digest(); err != nil || restored == regranted {
		t.Fatalf("restoring a device label revived its prior Draft authority: got %x, prior %x, err=%v", restored, regranted, err)
	}
}
