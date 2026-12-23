package store

import (
	"crypto/sha256"
	"strings"
	"testing"
)

func TestRBACMutationCanonicalDigest(t *testing.T) {
	route := orgMutationRoute("PATCH", "rbac.org_unit.patch", "/org-units/801ec798-2358-4b97-87aa-bd0199dc821a", 200)
	body := RBACOrgUnitUpdate{RBACOrgUnitInput: RBACOrgUnitInput{Name: "Operations"}, ExpectedRevision: 9}
	digest, err := rbacCanonicalMutation(route, 17, body)
	want := sha256.Sum256([]byte(`{"method":"PATCH","path":"/api/v1/ops/rbac/org-units/801ec798-2358-4b97-87aa-bd0199dc821a","body":{"expected_authz_version":"17","name":"Operations","parent_id":"","expected_revision":"9"}}`))
	if err != nil || digest != want {
		t.Fatalf("unexpected v1 digest: %x, %v", digest, err)
	}
	for _, tc := range []struct {
		name    string
		route   rbacMutationRoute
		version int64
		body    RBACOrgUnitUpdate
	}{
		{"method", orgMutationRoute("DELETE", "rbac.org_unit.delete", strings.TrimPrefix(route.path, rbacMutationPath), 200), 17, body},
		{"object ID", orgMutationRoute("PATCH", "rbac.org_unit.patch", "/org-units/0df12270-f25e-4a93-8db9-fe8a58ddcb5b", 200), 17, body},
		{"authorization version", route, 18, body},
		{"resource revision", route, 17, RBACOrgUnitUpdate{RBACOrgUnitInput: body.RBACOrgUnitInput, ExpectedRevision: 10}},
		{"DTO", route, 17, RBACOrgUnitUpdate{RBACOrgUnitInput: RBACOrgUnitInput{Name: "Support"}, ExpectedRevision: 9}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := rbacCanonicalMutation(tc.route, tc.version, tc.body)
			if err != nil || got == digest {
				t.Fatalf("changed request must have a different digest: %x, %v", got, err)
			}
		})
	}
	for _, path := range []string{"/api/v1/ops/rbac/org-units?bad=1", "/api/v1/ops/rbac/org-units/%31", "/outside"} {
		bad := route
		bad.path = path
		if _, err := rbacCanonicalMutation(bad, 17, body); err != ErrRBACMutationInvalid {
			t.Fatalf("accepted noncanonical path %q: %v", path, err)
		}
	}
}

func TestRBACOrgDefaultsCanonicalSet(t *testing.T) {
	const role = "adc49cba-1d92-4625-97a0-8fce73c02059"
	a := RBACOrgDefault{role, "p", OrganizationNodeID("p", nil), false}
	b := a
	b.Descendants = true
	input := RBACOrgDefaultsInput{ExpectedRevision: 1, Defaults: []RBACOrgDefault{b, a}}
	first, err := canonicalRBACOrgDefaults(input)
	if err != nil || first.Defaults[0] != a || input.Defaults[0] != b {
		t.Fatalf("canonical set must sort a private copy: %#v, %v", first, err)
	}
	second, err := canonicalRBACOrgDefaults(RBACOrgDefaultsInput{ExpectedRevision: 1, Defaults: []RBACOrgDefault{a, b}})
	if err != nil {
		t.Fatal(err)
	}
	route := orgMutationRoute("PUT", "rbac.org_defaults.put", "/org-units/adc49cba-1d92-4625-97a0-8fce73c02059/defaults", 200)
	left, err := rbacCanonicalMutation(route, 1, first)
	if err != nil {
		t.Fatal(err)
	}
	right, err := rbacCanonicalMutation(route, 1, second)
	if err != nil || left != right {
		t.Fatalf("unordered permutations gave different digests: %x, %x, %v", left, right, err)
	}
	if _, err := canonicalRBACOrgDefaults(RBACOrgDefaultsInput{ExpectedRevision: 1, Defaults: []RBACOrgDefault{a, a}}); err != ErrRBACMutationInvalid {
		t.Fatalf("duplicate suggestion accepted: %v", err)
	}
	if _, err := canonicalRBACOrgDefaults(RBACOrgDefaultsInput{ExpectedRevision: 1}); err != ErrRBACMutationInvalid {
		t.Fatalf("absent suggestion list was treated as an explicit clear: %v", err)
	}
	if _, err := canonicalRBACOrgDefaults(RBACOrgDefaultsInput{ExpectedRevision: 1, Defaults: []RBACOrgDefault{}}); err != nil {
		t.Fatalf("explicit empty suggestion list must be valid: %v", err)
	}
}

func TestRBACDeviceNodeSelectorOrderAndCeiling(t *testing.T) {
	p := []LabelValue{{Key: "zone", Value: "A"}}
	child := []LabelValue{{Key: "zone", Value: "A"}, {Key: "unit", Value: "1"}}
	other := []LabelValue{{Key: "zone", Value: "B"}, {Key: "unit", Value: "1"}}
	if !rbacPathIncludes(p, child, true) || rbacPathIncludes(p, child, false) ||
		rbacPathIncludes(p, other, true) || rbacPathIncludes(child, p, true) || !rbacPathIncludes(p, p, false) {
		t.Fatal("exact/descendant selector is not directional")
	}
	in := RBACBindingInput{RoleID: "adc49cba-1d92-4625-97a0-8fce73c02059", Selector: "device_node", ProjectID: "p", NodeID: OrganizationNodeID("p", p)}
	if !validRBACBindingInput(in) {
		t.Fatal("canonical device selector rejected")
	}
	for _, forbidden := range []string{"legacy_current", "global", "unknown"} {
		in.Selector = forbidden
		if validRBACBindingInput(in) {
			t.Fatalf("ordinary binding accepted %q", forbidden)
		}
	}
}
