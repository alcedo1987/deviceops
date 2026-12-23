//go:build integration

package store

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
)

func testOperationPolicyFixups(t *testing.T) {
	t.Run("policy_changes_check_both_node_scopes", testOperationPolicyNodeChanges)
	t.Run("retired_protection_requires_global_read", testOperationPolicyRetiredMembers)
	t.Run("protection_rule_attachment_advances_frozen_generation", testOperationPolicyRuleAttachments)
}

func publishOperationPolicyForTest(f operationLifecycleFixture, actor RBACManagementActor, p OperationPolicy) (int64, error) {
	f.t.Helper()
	return f.review.pg.PublishOperationPolicy(f.t.Context(), actor, OperationPolicyUpdate{
		ExpectedVersion: p.Version, IdempotencyKey: uuid.NewString(), Reason: "fixture policy revision",
		Defaults: p.Defaults, Rules: p.Rules, Sets: p.Sets,
	})
}

func testOperationPolicyNodeChanges(t *testing.T) {
	f := newOperationLifecycleFixture(t)
	manager := f.actor("policy-only", RBACActionOperationReviewPolicyManage)
	exactReader := f.actor("policy-exact-node", RBACActionOperationReviewPolicyManage)
	subtreeReader := f.actor("policy-subtree-node", RBACActionOperationReviewPolicyManage)
	const visible, hidden = "visible-site", "hidden-site"
	migrationExec(t, f.db, `INSERT INTO fleet.projects(id,display_name,dimensions)
		VALUES($1,'Visible site',ARRAY['region']),($2,'Hidden site',ARRAY['region'])`, visible, hidden)
	visibleNode, hiddenNode := OrganizationNodeID(visible, nil), OrganizationNodeID(hidden, nil)
	bindNodeReader := func(actor RBACManagementActor, descendants bool) {
		role := uuid.NewString()
		migrationExec(t, f.db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,$2)`, role, actor.ActorUserID+" org read")
		migrationExec(t, f.db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'device.organization.read')`, role)
		migrationExec(t, f.db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id,descendants)
			VALUES($1,$2,'device_node',$3,$4,$5)`, actor.ActorUserID, role, visible, visibleNode, descendants)
	}
	bindNodeReader(exactReader, false)
	bindNodeReader(subtreeReader, true)

	rule := OperationPolicyRule{ID: uuid.NewString(), Kind: OperationReboot, Mode: OperationDualReview,
		Threshold: 1, Scope: OperationDeviceNode, NodeID: hiddenNode}
	p := f.policy()
	p.Rules = append(p.Rules, rule)
	f.publish(p)
	p = f.policy()
	for i := range p.Rules {
		if p.Rules[i].Scope == OperationGlobal {
			p.Rules[i].Threshold++
			break
		}
	}
	if _, err := publishOperationPolicyForTest(f, manager, p); err != nil {
		t.Fatalf("carry an unchanged hidden rule while updating a global rule: %v", err)
	}
	p = f.policy()
	index := slices.Index(p.Rules, rule)
	if index < 0 {
		t.Fatal("hidden rule copy changed")
	}
	for _, tc := range []struct {
		name string
		edit func(*OperationPolicyRule)
	}{
		{"kind", func(r *OperationPolicyRule) { r.Kind = OperationConfig }},
		{"mode", func(r *OperationPolicyRule) { r.Mode = OperationSelfConfirm }},
		{"threshold", func(r *OperationPolicyRule) { r.Threshold++ }},
		{"include_descendants", func(r *OperationPolicyRule) { r.IncludeDescendants = true }},
		{"id", func(r *OperationPolicyRule) { r.ID = uuid.NewString() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := p
			next.Rules = slices.Clone(p.Rules)
			tc.edit(&next.Rules[index])
			if _, err := publishOperationPolicyForTest(f, manager, next); !errors.Is(err, ErrOperationDenied) {
				t.Fatalf("changed hidden node rule: %v", err)
			}
		})
	}
	next := p
	next.Rules = slices.Delete(slices.Clone(p.Rules), index, index+1)
	if _, err := publishOperationPolicyForTest(f, manager, next); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("delete hidden node rule: %v", err)
	}
	next.Rules = slices.Clone(p.Rules)
	next.Rules[index].NodeID = visibleNode
	if _, err := publishOperationPolicyForTest(f, exactReader, next); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("move hidden rule to a readable node: %v", err)
	}
	newRule := OperationPolicyRule{ID: uuid.NewString(), Kind: OperationReboot, Mode: OperationSelfConfirm,
		Threshold: 1, Scope: OperationDeviceNode, NodeID: visibleNode, IncludeDescendants: true}
	next.Rules = append(slices.Clone(p.Rules), newRule)
	if _, err := publishOperationPolicyForTest(f, exactReader, next); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("exact node reader created subtree rule: %v", err)
	}
	next.Rules[len(next.Rules)-1].IncludeDescendants = false
	if _, err := publishOperationPolicyForTest(f, exactReader, next); err != nil {
		t.Fatalf("matching exact node permission: %v", err)
	}
	next = f.policy()
	index = slices.IndexFunc(next.Rules, func(r OperationPolicyRule) bool { return r.ID == newRule.ID })
	if index < 0 {
		t.Fatal("new scoped rule missing after successful publish")
	}
	next.Rules[index].IncludeDescendants = true
	if _, err := publishOperationPolicyForTest(f, subtreeReader, next); err != nil {
		t.Fatalf("matching subtree permission: %v", err)
	}
}

func operationProtectionMemberForTest(f operationLifecycleFixture, deviceID string) OperationProtectionMember {
	f.t.Helper()
	m := OperationProtectionMember{DeviceID: deviceID}
	if err := f.db.QueryRowContext(f.t.Context(), `SELECT instance_id::text FROM fleet.devices WHERE id=$1`, deviceID).
		Scan(&m.InstanceID); err != nil {
		f.t.Fatal(err)
	}
	return m
}

func testOperationPolicyRetiredMembers(t *testing.T) {
	f := newOperationLifecycleFixture(t)
	manager := f.actor("policy-without-device-read", RBACActionOperationReviewPolicyManage)
	globalReader := f.actor("policy-with-global-device-read", RBACActionOperationReviewPolicyManage, "device.read")
	retired := operationProtectionMemberForTest(f, f.devices[0])
	live := operationProtectionMemberForTest(f, f.devices[1])
	p := f.policy()
	p.Sets = []OperationProtectionSet{{ID: uuid.NewString(), Name: "protected retired reference",
		Members: []OperationProtectionMember{retired, live}}}
	f.publish(p)
	migrationExec(t, f.db, `DELETE FROM fleet.devices WHERE id=$1`, retired.DeviceID)
	p = f.policy()
	p.Sets[0].Members = []OperationProtectionMember{live}
	if _, err := publishOperationPolicyForTest(f, manager, p); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("retired removal without device.read: %v", err)
	}
	if _, err := publishOperationPolicyForTest(f, globalReader, p); err != nil {
		t.Fatalf("retired removal with global device.read: %v", err)
	}
	p = f.policy()
	p.Sets[0].Members = nil
	if _, err := publishOperationPolicyForTest(f, manager, p); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("live removal without device.read: %v", err)
	}
	p.Sets[0].Members = []OperationProtectionMember{live, {DeviceID: "missing-target", InstanceID: uuid.NewString()}}
	if _, err := publishOperationPolicyForTest(f, globalReader, p); !errors.Is(err, ErrOperationTarget) || errors.Is(err, ErrOTANotFound) {
		t.Fatalf("missing addition must map to ErrOperationTarget: %v", err)
	}

	const project = "replacement-device-site"
	scopedReader := f.actor("policy-with-replacement-read", RBACActionOperationReviewPolicyManage)
	role := uuid.NewString()
	migrationExec(t, f.db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'Replacement site',ARRAY['region'])`, project)
	migrationExec(t, f.db, `INSERT INTO iam.rbac_roles(id,name) VALUES($1,'Scoped replacement device reader')`, role)
	migrationExec(t, f.db, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,'device.read')`, role)
	migrationExec(t, f.db, `INSERT INTO iam.rbac_bindings(user_id,role_id,selector,project_id,node_id,descendants)
		VALUES($1,$2,'device_node',$3,$4,true)`, scopedReader.ActorUserID, role, project, OrganizationNodeID(project, nil))
	migrationExec(t, f.db, `DELETE FROM fleet.devices WHERE id=$1`, live.DeviceID)
	migrationExec(t, f.db, `DELETE FROM fleet.device_enrollments WHERE device_id=$1`, live.DeviceID)
	seedOperationDevice(t, f.db, live.DeviceID)
	migrationExec(t, f.db, `INSERT INTO fleet.device_labels(device_id,key,value) VALUES($1,'region','fixture-replacement-region')`, live.DeviceID)
	next := f.policy()
	replacement := operationProtectionMemberForTest(f, live.DeviceID)
	next.Sets = append(next.Sets, OperationProtectionSet{ID: uuid.NewString(), Name: "replacement scope proof", Members: []OperationProtectionMember{replacement}})
	if _, err := publishOperationPolicyForTest(f, scopedReader, next); err != nil {
		t.Fatalf("replacement device should be readable with its scoped grant: %v", err)
	}
	next = f.policy()
	oldIndex := slices.IndexFunc(next.Sets, func(set OperationProtectionSet) bool { return set.Name == "protected retired reference" })
	next.Sets[oldIndex].Members = nil
	if _, err := publishOperationPolicyForTest(f, scopedReader, next); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("scope over replaced ID must not authorize removing old instance: %v", err)
	}
	if _, err := publishOperationPolicyForTest(f, globalReader, next); err != nil {
		t.Fatalf("global reader could not remove replaced instance: %v", err)
	}
}

func testOperationPolicyRuleAttachments(t *testing.T) {
	f := newOperationLifecycleFixture(t)
	protected := operationProtectionMemberForTest(f, f.devices[0])
	unrelated := operationProtectionMemberForTest(f, f.devices[1])
	p := f.policy()
	for i := range p.Defaults {
		if p.Defaults[i].Kind == OperationReboot || p.Defaults[i].Kind == OperationRelease {
			p.Defaults[i].Mode = OperationDualReview
		}
	}
	attached := OperationProtectionSet{ID: uuid.NewString(), Name: "attach protected set", Members: []OperationProtectionMember{protected}}
	unattached := OperationProtectionSet{ID: uuid.NewString(), Name: "unreferenced set"}
	p.Sets = []OperationProtectionSet{attached, unattached}
	f.publish(p)

	submit := func(verb OperationVerb, id string) operationReceipt {
		t.Helper()
		r := f.submit(f.preview(verb, id))
		if r.State != operationAwaitReview {
			t.Fatalf("expected frozen dual review, got %+v", r)
		}
		return r
	}
	approve := func(r operationReceipt, wantState, wantReason string) {
		t.Helper()
		out, err := f.review.decide(t.Context(), f.checker, r.ID, true, operationTestDecision(r))
		if err != nil || out.State != wantState || out.ReasonCode != wantReason {
			t.Fatalf("approve %+v: got %+v, %v; want %s %s", r, out, err, wantState, wantReason)
		}
	}
	pending := submit(OperationRebootDevice, protected.DeviceID)
	otherDevice := submit(OperationRebootDevice, unrelated.DeviceID)
	otherKind := submit(OperationReleaseStart, protected.DeviceID)
	rule := OperationPolicyRule{ID: uuid.NewString(), Kind: OperationReboot, Mode: OperationDualReview,
		Threshold: 1, Scope: OperationProtectedSet, ProtectionSetID: attached.ID}
	p = f.policy()
	p.Rules = append(p.Rules, rule)
	index := slices.IndexFunc(p.Sets, func(s OperationProtectionSet) bool { return s.ID == unattached.ID })
	p.Sets[index].Members = []OperationProtectionMember{unrelated}
	f.publish(p)
	approve(pending, operationInvalidated, "PROTECTION_CHANGED")
	approve(otherDevice, operationQueued, "")
	approve(otherKind, operationQueued, "")

	aba := submit(OperationRebootDevice, protected.DeviceID)
	p = f.policy()
	p.Rules = slices.DeleteFunc(p.Rules, func(r OperationPolicyRule) bool { return r.ID == rule.ID })
	f.publish(p)
	p = f.policy()
	p.Rules = append(p.Rules, rule)
	f.publish(p)
	approve(aba, operationInvalidated, "PROTECTION_CHANGED")
	migrationAssert(t, f.db, "attach/detach/reattach changes only the referenced kind and device", `SELECT
		(SELECT generation FROM ops.operation_protection_generations WHERE kind='reboot' AND device_id=$1::text)=3
		AND (SELECT count(*) FROM ops.operation_protection_generations)=1
		AND EXISTS(SELECT FROM ops.operation_audit WHERE request_id=$2 AND reason='PROTECTION_CHANGED'
			AND detail->'protection_changes'->($1::text)='[1,3]'::jsonb)`, protected.DeviceID, aba.ID)
}
