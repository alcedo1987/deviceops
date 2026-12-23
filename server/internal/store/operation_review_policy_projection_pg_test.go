//go:build integration

package store

import (
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
)

func TestOperationReviewPolicyProjectionPG(t *testing.T) {
	f := newOperationLifecycleFixture(t)
	ctx := t.Context()
	const project = "5b-private-policy-project"
	migrationExec(t, f.db, `INSERT INTO fleet.projects(id,display_name,dimensions) VALUES($1,'fixture',ARRAY['region'])`, project)
	node := OrganizationNodeID(project, nil)
	device := f.devices[0]
	var instance string
	if err := f.db.QueryRowContext(ctx, `SELECT instance_id::text FROM fleet.devices WHERE id=$1`, device).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	private := OperationProtectionSet{ID: uuid.NewString(), Name: "sensitive synthetic name", Members: []OperationProtectionMember{{DeviceID: device, InstanceID: instance}}}
	p := f.policy()
	p.Sets = append(p.Sets, private)
	r := OperationPolicyRule{ID: uuid.NewString(), Kind: OperationReboot, Mode: OperationDualReview, Threshold: 1, Scope: OperationDeviceNode, NodeID: node}
	p.Rules = append(p.Rules, r)
	first := f.publish(p)
	actor := f.actor("5b-policy-only", RBACActionOperationReviewPolicyManage)
	projectPolicy, err := f.review.pg.ReadOperationPolicy(ctx, actor, first)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(projectPolicy.RestrictedRules, r.ID) || !slices.Contains(projectPolicy.RestrictedSets, private.ID) {
		t.Fatal(projectPolicy)
	}
	for _, rule := range projectPolicy.Policy.Rules {
		if rule.ID == r.ID && rule.NodeID != "" {
			t.Fatal("hidden node disclosed")
		}
	}
	for _, set := range projectPolicy.Policy.Sets {
		if set.ID == private.ID && (set.Name != "" || len(set.Members) != 0) {
			t.Fatal("restricted set metadata disclosed")
		}
	}
	i := slices.IndexFunc(projectPolicy.Policy.Defaults, func(d OperationPolicyDefault) bool { return d.Kind == OperationReboot })
	projectPolicy.Policy.Defaults[i].Mode = OperationSelfConfirm
	update := OperationPolicyUpdate{ExpectedVersion: first, IdempotencyKey: uuid.NewString(), Reason: "synthetic policy update",
		Defaults: projectPolicy.Policy.Defaults, Rules: projectPolicy.Policy.Rules, Sets: projectPolicy.Policy.Sets}
	published, err := f.review.pg.PublishOperationPolicyProjection(ctx, actor, update, projectPolicy.AuthzVersion)
	if err != nil || published != first+1 {
		t.Fatalf("projection-safe write: %d %v", published, err)
	}
	readback, err := f.review.pg.ReadOperationPolicy(ctx, f.manager, published)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(readback.Policy.Rules, r) || len(readback.Policy.Sets) != 1 || !slices.Equal(readback.Policy.Sets[0].Members, private.Members) {
		t.Fatal("hidden selectors not retained exactly")
	}
	if _, err := f.review.pg.SimulateOperationPolicy(ctx, actor, OperationRebootBatch, []string{device}, 0); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("real target simulation should require device scope: %v", err)
	}
	out, err := f.review.pg.SimulateOperationPolicy(ctx, actor, OperationRebootBatch, nil, 5)
	if err != nil || out.TargetCount != 5 || out.EffectiveMode != OperationDualReview {
		t.Fatalf("synthetic simulation: %+v %v", out, err)
	}
}
