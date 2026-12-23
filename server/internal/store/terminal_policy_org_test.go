package store

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

func TestOrganizationTreePolicyBindingRequiresCurrentExactRegistration(t *testing.T) {
	const projectID = "fixture-binding"
	project := Project{ID: projectID, DisplayName: "Fixture", Dimensions: []string{"area", "site"}}
	projects := map[string]Project{projectID: project}
	dimensions := map[string]organizationDimension{
		"area": {controlled: true, values: map[string]bool{"registered-area": true, "derive-only": true, "stale-area": true}},
		"site": {controlled: true, values: map[string]bool{"registered-site": true}},
	}
	registered := []LabelValue{{Key: "area", Value: "registered-area"}, {Key: "site", Value: "registered-site"}}
	stale := []LabelValue{{Key: "area", Value: "stale-area"}, {Key: "site", Value: "removed-value"}}
	paths := map[string]map[string][]LabelValue{projectID: {
		OrganizationNodeID(projectID, registered): registered,
		OrganizationNodeID(projectID, stale):      stale,
	}}
	records := []organizationDeviceRecord{
		{device: device.Device{ID: "derived-fixture"}, labels: map[string]string{"area": "derive-only"}},
		{device: device.Device{ID: "stale-fixture"}, labels: map[string]string{"area": "stale-area", "site": "removed-value"}},
	}
	result := projectOrganizationSnapshot(projects, dimensions, paths, records, OrganizationScope{Global: true})
	for _, tc := range []struct {
		name string
		path []LabelValue
		want bool
	}{
		{"registered project", nil, true},
		{"exact valid registered leaf", registered, true},
		{"unregistered ancestor of registered leaf", registered[:1], false},
		{"derived device node", []LabelValue{{Key: "area", Value: "derive-only"}}, false},
		{"historical registered leaf with a removed dictionary value", stale, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := result.nodes[OrganizationNodeID(projectID, tc.path)]
			if entry == nil {
				t.Fatal("fixture node did not appear in the organization tree")
			}
			if entry.node.PolicyBindable != tc.want {
				t.Fatalf("policy_bindable=%v, want %v", entry.node.PolicyBindable, tc.want)
			}
		})
	}
}

func TestMockTerminalPolicyIncludesDisabledOrgReferencesUntilSoftDelete(t *testing.T) {
	ctx := t.Context()
	st := NewMockStore()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	requireConflict := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrOrgPolicyInUse) {
			t.Fatalf("want organization policy conflict, got %v", err)
		}
	}
	const admin = "c5-fixture-admin"
	must(st.CreateUser(User{ID: admin, Username: admin, Role: "admin", ScopeMode: ScopeGlobal, PasswordHash: "synthetic-only"}))
	must(st.UpsertLabelKey(ctx, LabelKey{Key: "c5_area", Kind: LabelKindDimension, Controlled: true}))
	must(st.UpsertLabelValue(ctx, LabelValue{Key: "c5_area", Value: "A"}))
	must(st.UpsertLabelValue(ctx, LabelValue{Key: "c5_area", Value: "B"}))
	project := Project{ID: "c5-fixture-project", DisplayName: "Fixture", Dimensions: []string{"c5_area"}}
	must(st.UpsertProject(ctx, project))
	node, _, err := st.RegisterOrganizationPath(ctx, project.ID, []LabelValue{{Key: "c5_area", Value: "A"}})
	must(err)
	entry, err := st.MutateTerminalPolicy(ctx, admin, TerminalPolicyApps, TerminalPolicyMutation{
		Reason: "fixture app binding",
		Item: &AppConfigProfileInput{Name: "Disabled fixture", Platform: "linux", OrgNodeID: json.RawMessage(strconv.Quote(node.ID)),
			Root: "/opt/example-fixture/configs", Paths: []string{"app.json"}, Enabled: false},
	})
	must(err)
	app := entry.(*TerminalAppConfigProfile)

	must(st.DeleteLabelValue(ctx, "c5_area", "B"))
	must(st.UpsertLabelKey(ctx, LabelKey{Key: "c5_area", Kind: LabelKindDimension, Controlled: true, Description: "new description"}))
	project.DisplayName = "Renamed"
	must(st.UpsertProject(ctx, project))
	requireConflict(st.UpsertProject(ctx, Project{ID: project.ID, DisplayName: "Fixture", Dimensions: []string{"different"}}))
	requireConflict(st.UpsertLabelKey(ctx, LabelKey{Key: "c5_area", Kind: LabelKindDimension}))
	requireConflict(st.DeleteLabelKey(ctx, "c5_area"))
	requireConflict(st.DeleteLabelValue(ctx, "c5_area", "A"))
	requireConflict(st.DeleteProject(ctx, project.ID))

	_, err = st.MutateTerminalPolicy(ctx, admin, TerminalPolicyApps, TerminalPolicyMutation{
		Key: app.ID, Revision: app.Revision, Reason: "remove fixture binding",
	})
	must(err)
	must(st.DeleteLabelValue(ctx, "c5_area", "A"))
	must(st.DeleteLabelKey(ctx, "c5_area"))
	must(st.DeleteProject(ctx, project.ID))
}
