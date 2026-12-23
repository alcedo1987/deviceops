package store

import (
	"errors"
	"fmt"
	"testing"
)

func operationTestID(n int) string {
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
}

func factoryOperationPolicyForTest() OperationPolicy {
	p := OperationPolicy{Version: 1}
	for i, kind := range operationKinds {
		mode := OperationSelfConfirm
		if kind == OperationReboot {
			mode = OperationDirect
		}
		p.Defaults = append(p.Defaults, OperationPolicyDefault{kind, true, mode})
		p.Rules = append(p.Rules, OperationPolicyRule{ID: operationTestID(i + 1), Kind: kind,
			Mode: OperationDualReview, Threshold: 5, Scope: OperationGlobal})
	}
	return p
}

func TestOperationReviewPolicy(t *testing.T) {
	p := factoryOperationPolicyForTest()
	targets := make([]OperationPolicyTarget, 5)
	for i := range targets {
		targets[i] = OperationPolicyTarget{DeviceID: fmt.Sprintf("device-%d", i+1), InstanceID: operationTestID(i + 10)}
	}
	evaluate := func(p OperationPolicy, verb OperationVerb, targets []OperationPolicyTarget, mode OperationMode, count int) OperationPolicyResult {
		t.Helper()
		out, err := EvaluateOperationPolicy(p, verb, targets)
		if err != nil || out.EffectiveMode != mode || out.TargetCount != count {
			t.Fatalf("%s: got %+v, %v; want %s on %d", verb, out, err, mode, count)
		}
		return out
	}
	for _, verb := range []OperationVerb{OperationRebootBatch, OperationReleaseStart, OperationOTAStage, OperationConfigConfirm} {
		mode := OperationSelfConfirm
		if verb == OperationRebootBatch {
			mode = OperationDirect
		}
		evaluate(p, verb, append(append([]OperationPolicyTarget{}, targets[:4]...), targets[0]), mode, 4)
		evaluate(p, verb, targets, OperationDualReview, 5)
	}
	for _, verb := range []OperationVerb{OperationOTAApply, OperationOTAReboot, OperationOTARecover} {
		evaluate(p, verb, targets[:1], OperationDualReview, 1)
	}
	p.Defaults[2].Enabled = false
	evaluate(p, OperationOTAStage, targets, OperationDirect, 5)
	evaluate(p, OperationOTAApply, targets, OperationDualReview, 5)

	targets[1].Nodes = []string{"child"}
	targets[1].Ancestors = []string{"hospital"}
	nodeRule := OperationPolicyRule{ID: operationTestID(100), Kind: OperationReboot, Mode: OperationDualReview,
		Threshold: 1, Scope: OperationDeviceNode, NodeID: "hospital"}
	p.Rules = append(p.Rules, nodeRule)
	evaluate(p, OperationRebootBatch, targets[:4], OperationDirect, 4)
	p.Rules[len(p.Rules)-1].IncludeDescendants = true
	p.Rules = append(p.Rules, OperationPolicyRule{ID: operationTestID(101), Kind: OperationReboot, Mode: OperationSelfConfirm,
		Threshold: 1, Scope: OperationDeviceNode, NodeID: "child"})
	result := evaluate(p, OperationRebootBatch, targets[:4], OperationDualReview, 4)
	if len(result.Matches) != 2 || len(result.Matches[0].DeviceIDs) != 1 || result.Matches[0].DeviceIDs[0] != targets[1].DeviceID {
		t.Fatalf("bad explanation: %+v", result)
	}
	set := OperationProtectionSet{ID: operationTestID(102), Name: "priority", Members: []OperationProtectionMember{
		{targets[0].DeviceID, targets[0].InstanceID},
	}}
	p.Sets = append(p.Sets, set)
	p.Rules = append(p.Rules, OperationPolicyRule{ID: operationTestID(103), Kind: OperationConfig, Mode: OperationDualReview,
		Threshold: 1, Scope: OperationProtectedSet, ProtectionSetID: set.ID})
	evaluate(p, OperationConfigConfirm, targets[:1], OperationDualReview, 1)
	targets[0].InstanceID = operationTestID(200)
	if _, err := EvaluateOperationPolicy(p, OperationConfigConfirm, targets[:1]); !errors.Is(err, ErrOperationTarget) {
		t.Fatalf("stale protection instance: %v", err)
	}
	mixed := append(append([]OperationPolicyTarget{}, targets...), targets[0])
	mixed[len(mixed)-1].InstanceID = operationTestID(201)
	if _, err := EvaluateOperationPolicy(p, OperationRebootBatch, mixed); !errors.Is(err, ErrOperationInvalid) {
		t.Fatalf("inconsistent duplicate identity: %v", err)
	}
	p.Defaults = p.Defaults[:3]
	if _, err := EvaluateOperationPolicy(p, OperationRebootBatch, targets[:1]); !errors.Is(err, ErrOperationInvalid) {
		t.Fatalf("missing baseline: %v", err)
	}
}
