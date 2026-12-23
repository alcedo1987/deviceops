//go:build integration

package server

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/google/uuid"
)

func TestOperationReviewStep5CRestrictedNodePolicyPG(t *testing.T) {
	f := newOperationHTMLFixture(t)
	a, b := f.handlers[0], f.handlers[1]
	hiddenNode, _ := step5cPolicyFixture(t, f)
	grantJarvisFixtureRole(t, f.db, "5b-hidden", "", "", store.RBACActionOperationReviewPolicyManage)
	admin := w1aPGLogin(t, a, "admin", f.password)
	manager := w1aPGLogin(t, b, "5b-hidden", f.password)
	original := store.OperationPolicyRule{
		ID: uuid.NewString(), Kind: store.OperationReboot, Mode: store.OperationDualReview, Threshold: 2,
		Scope: store.OperationDeviceNode, NodeID: hiddenNode, IncludeDescendants: true,
	}
	seed := step5cReadPolicy(t, a, admin)
	seed.Rules = append(seed.Rules, original)
	seed.Sets = []store.OperationProtectionSet{}
	step5cPublishPolicy(t, a, admin, seed)

	assertRule := func(p step5cPolicy, want store.OperationPolicyRule, masked bool) int {
		t.Helper()
		if masked {
			want.NodeID = ""
		}
		index := slices.Index(p.Rules, want)
		if index < 0 || slices.Contains(p.MaskedRules, want.ID) != masked {
			t.Fatalf("policy %s: expected rule %+v with masked=%t, got %+v", p.PolicyVersion, want, masked, p)
		}
		return index
	}
	makeBody := func(p step5cPolicy) operationPolicyBody {
		return operationPolicyBody{
			Version: p.PolicyVersion, AuthzVersion: p.AuthzVersion, Reason: "isolated restricted-node edit",
			Defaults: p.Defaults, Rules: slices.Clone(p.Rules), Sets: append([]store.OperationProtectionSet{}, p.Sets...),
		}
	}
	simulatePath := operationPolicyPath + "/simulate"
	assessAndPublish := func(body operationPolicyBody) string {
		t.Helper()
		var impact store.OperationPolicyImpact
		assessment := step5cJSONRequest(t, b, manager, http.MethodPost, simulatePath, operationPolicySimulation{Candidate: &body}, http.StatusOK)
		jarvisTestRead(t, assessment, &impact)
		if impact.CountsVisible || len(impact.ByKind) != 0 || strings.Contains(assessment.Body.String(), hiddenNode) {
			t.Fatalf("restricted impact disclosed result details: %s", assessment.Body.String())
		}
		var receipt step5cPolicy
		jarvisTestRead(t, step5cJSONRequest(t, a, manager, http.MethodPut, operationPolicyPath, body, http.StatusOK), &receipt)
		before, valid := operationParseVersion(body.Version, false)
		if !valid || receipt.PolicyVersion != strconv.FormatInt(before+1, 10) {
			t.Fatalf("policy publication from version %s returned %s", body.Version, receipt.PolicyVersion)
		}
		return receipt.PolicyVersion
	}

	projected := step5cReadPolicy(t, b, manager)
	index := assertRule(projected, original, true)
	edit := makeBody(projected)
	edit.Rules[index].Mode, edit.Rules[index].Threshold = store.OperationSelfConfirm, 4
	published := assessAndPublish(edit)
	changed := original
	changed.Mode, changed.Threshold = edit.Rules[index].Mode, edit.Rules[index].Threshold
	readback := step5cReadPolicy(t, b, admin)
	assertRule(readback, changed, false)
	if readback.PolicyVersion != published {
		t.Fatalf("admin read-back policy version %s, want %s", readback.PolicyVersion, published)
	}

	var history step5cPolicy
	historical := step5cJSONRequest(t, a, manager, http.MethodGet, operationPolicyPath+"/versions/"+projected.PolicyVersion, nil, http.StatusOK)
	jarvisTestRead(t, historical, &history)
	oldIndex := assertRule(history, original, true)
	current := step5cReadPolicy(t, b, manager)
	index = assertRule(current, changed, true)
	restore := makeBody(current)
	restore.Rules[index].Mode = history.Rules[oldIndex].Mode
	restore.Rules[index].Threshold = history.Rules[oldIndex].Threshold
	restored := assessAndPublish(restore)
	readback = step5cReadPolicy(t, b, admin)
	assertRule(readback, original, false)
	if readback.PolicyVersion != restored {
		t.Fatalf("admin read-back restored policy version %s, want %s", readback.PolicyVersion, restored)
	}

	current = step5cReadPolicy(t, b, manager)
	index = assertRule(current, original, true)
	maskedRule := current.Rules[index]
	otherNode := store.OrganizationNodeID(step5cProject, []store.LabelValue{{Key: step5cOrgKey, Value: "missing"}})
	newRule := original
	newRule.ID = uuid.NewString()
	editRule := func(edit func(*store.OperationPolicyRule)) []store.OperationPolicyRule {
		rules := slices.Clone(current.Rules)
		edit(&rules[index])
		return rules
	}
	var denial string
	for _, tc := range []struct {
		name  string
		rules []store.OperationPolicyRule
	}{
		{"add_node_rule", append(slices.Clone(current.Rules), newRule)},
		{"delete_node_rule", slices.Delete(slices.Clone(current.Rules), index, index+1)},
		{"nonempty_node_id", editRule(func(r *store.OperationPolicyRule) { r.NodeID = hiddenNode })},
		{"unknown_node_id", editRule(func(r *store.OperationPolicyRule) { r.NodeID = otherNode })},
		{"include_descendants", editRule(func(r *store.OperationPolicyRule) { r.IncludeDescendants = false })},
		{"kind", editRule(func(r *store.OperationPolicyRule) { r.Kind = store.OperationConfig })},
		{"scope", editRule(func(r *store.OperationPolicyRule) { r.Scope = store.OperationGlobal })},
		{"protection_set_id", editRule(func(r *store.OperationPolicyRule) { r.ProtectionSetID = uuid.NewString() })},
		{"duplicate_masked_id", append(slices.Clone(current.Rules), maskedRule)},
		{"duplicate_id_with_real_selector", append(slices.Clone(current.Rules), original)},
		{"duplicate_id_with_real_selector_first", append([]store.OperationPolicyRule{original}, current.Rules...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := makeBody(current)
			candidate.Rules = tc.rules
			assessment := step5cJSONRequest(t, b, manager, http.MethodPost, simulatePath, operationPolicySimulation{Candidate: &candidate}, http.StatusForbidden)
			publication := step5cJSONRequest(t, a, manager, http.MethodPut, operationPolicyPath, candidate, http.StatusForbidden)
			if denial == "" {
				denial = assessment.Body.String()
			}
			if !containsOperationError(assessment.Body.Bytes(), "OPERATION_FORBIDDEN") ||
				assessment.Body.String() != denial || publication.Body.String() != denial || strings.Contains(denial, hiddenNode) {
				t.Fatalf("expected identical scope-safe 403s, assessment=%s publish=%s", assessment.Body.String(), publication.Body.String())
			}
		})
	}
	final := step5cReadPolicy(t, b, admin)
	assertRule(final, original, false)
	if final.PolicyVersion != restored {
		t.Fatalf("forbidden edits advanced policy version from %s to %s", restored, final.PolicyVersion)
	}
}
