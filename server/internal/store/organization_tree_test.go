package store

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

func organizationFixture(t *testing.T) *MockStore {
	t.Helper()
	s := NewMockStore()
	ctx := t.Context()
	projects := []Project{
		{ID: "plant", DisplayName: "Plant", Dimensions: []string{"site", "building", "floor"}},
		{ID: "unrelated", DisplayName: "Private project", Dimensions: []string{"department"}},
	}
	for _, project := range projects {
		if err := s.UpsertProject(ctx, project); err != nil {
			t.Fatal(err)
		}
	}
	dictionary := map[string][]string{
		"site": {"east", "west", "empty"}, "building": {"shared"}, "floor": {"ground"},
		"department": {"private"},
	}
	for key, values := range dictionary {
		if err := s.UpsertLabelKey(ctx, LabelKey{Key: key, Kind: LabelKindDimension, Controlled: true}); err != nil {
			t.Fatal(err)
		}
		for _, value := range values {
			if err := s.UpsertLabelValue(ctx, LabelValue{Key: key, Value: value}); err != nil {
				t.Fatal(err)
			}
		}
	}
	now := time.Now()
	s.devices = []device.Device{
		{ID: "east-01", Name: "East One", Platform: "win", Status: device.StatusOnline, LastHeartbeat: now},
		{ID: "east-02", Name: "East Two", Platform: "linux", Status: device.StatusOnline, LastHeartbeat: now},
		{ID: "west-01", Name: "West One", Platform: "windows", Status: device.StatusOnline, LastHeartbeat: now},
		{ID: "orphan-01", Name: "No Site", Platform: "linux", Status: device.StatusOnline, LastHeartbeat: now},
	}
	labels := map[string]map[string]string{
		"east-01":   {"site": "east", "building": "shared", "floor": "ground", "department": "private"},
		"east-02":   {"site": "east", "building": "shared", "floor": "ground"},
		"west-01":   {"site": "west", "building": "shared", "floor": "ground"},
		"orphan-01": {"floor": "ground"},
	}
	for deviceID, values := range labels {
		for key, value := range values {
			if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: deviceID, Key: key, Value: value}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return s
}

func TestOrganizationTreeScopedProjection(t *testing.T) {
	s := organizationFixture(t)
	ctx := t.Context()
	east := OrganizationScope{Grants: []UserLabelGrant{{Key: "site", Value: "east"}}}
	rootID := OrganizationNodeID("plant", nil)
	eastID := OrganizationNodeID("plant", []LabelValue{{Key: "site", Value: "east"}})
	westID := OrganizationNodeID("plant", []LabelValue{{Key: "site", Value: "west"}})

	page, err := s.ListOrganizationTree(ctx, east, OrganizationTreeQuery{})
	if err != nil || page.Total != 1 || page.Nodes[0].ID != rootID || page.Nodes[0].Selectable || page.Nodes[0].DeviceCount != 2 || !page.Nodes[0].HasChildren {
		t.Fatalf("root: %+v, %v", page, err)
	}
	page, err = s.ListOrganizationTree(ctx, east, OrganizationTreeQuery{ParentID: rootID})
	if err != nil || page.Total != 1 || page.Nodes[0].ID != eastID || page.Nodes[0].DeviceCount != 2 {
		t.Fatalf("children: %+v, %v", page, err)
	}
	for _, query := range []OrganizationTreeQuery{
		{ParentID: westID}, {ParentID: OrganizationNodeID("unknown", nil)}, {ProjectID: "unrelated"},
		{ProjectID: "unrelated", ParentID: rootID}, {Search: "west"},
	} {
		page, err = s.ListOrganizationTree(ctx, east, query)
		if err != nil || page.Total != 0 || len(page.Nodes) != 0 || len(page.Ancestors) != 0 {
			t.Fatalf("hidden or unknown query %+v: %+v, %v", query, page, err)
		}
	}
	page, err = s.ListOrganizationTree(ctx, east, OrganizationTreeQuery{ParentID: rootID, Search: "ground"})
	if err != nil || page.Total != 1 || len(page.Ancestors) != 3 || page.Nodes[0].DeviceCount != 2 {
		t.Fatalf("search: %+v, %v", page, err)
	}
	for _, ancestor := range page.Ancestors {
		if ancestor.ID == westID || ancestor.ProjectID != "plant" || ancestor.DeviceCount != 2 {
			t.Fatalf("leaked ancestor: %+v", ancestor)
		}
	}

	all, err := s.ListOrganizationTree(ctx, OrganizationScope{Global: true}, OrganizationTreeQuery{Search: "shared"})
	if err != nil || all.Total != 2 || all.Nodes[0].ID == all.Nodes[1].ID {
		t.Fatalf("different paths with duplicate names: %+v, %v", all, err)
	}
	none, err := s.ListOrganizationTree(ctx, OrganizationScope{}, OrganizationTreeQuery{})
	if err != nil || none.Total != 0 || none.Nodes == nil || none.Ancestors == nil {
		t.Fatalf("empty scope: %+v, %v", none, err)
	}
}

func TestOrganizationTreeRegisterControlledEmptyPath(t *testing.T) {
	s := organizationFixture(t)
	ctx := t.Context()
	path := []LabelValue{{Key: "site", Value: "empty"}, {Key: "building", Value: "shared"}}
	node, created, err := s.RegisterOrganizationPath(ctx, "plant", path)
	if err != nil || !created || node.DeviceCount != 0 || !node.Selectable || !reflect.DeepEqual(node.Path, path) {
		t.Fatalf("register: %+v, %t, %v", node, created, err)
	}
	repeated, created, err := s.RegisterOrganizationPath(ctx, "plant", path)
	if err != nil || created || repeated.ID != node.ID {
		t.Fatalf("repeat: %+v, %t, %v", repeated, created, err)
	}
	for _, tc := range []struct {
		projectID string
		path      []LabelValue
		want      error
	}{
		{"not-found", path, sql.ErrNoRows},
		{"plant", nil, ErrInvalidOrganizationPath},
		{"plant", path[1:], ErrInvalidOrganizationPath},
		{"plant", []LabelValue{path[0], {Key: "building", Value: "unregistered"}}, ErrControlledLabelValue},
	} {
		if _, _, err := s.RegisterOrganizationPath(ctx, tc.projectID, tc.path); !errors.Is(err, tc.want) {
			t.Fatalf("register %s (%v) = %v, want %v", tc.projectID, tc.path, err, tc.want)
		}
	}
	leafScope := OrganizationScope{Grants: []UserLabelGrant{{Key: "building", Value: "shared"}}}
	parentID := OrganizationNodeID("plant", path[:1])
	parentPage, err := s.ListOrganizationTree(ctx, leafScope, OrganizationTreeQuery{ParentID: OrganizationNodeID("plant", nil), Search: "empty"})
	if err != nil || parentPage.Total != 1 || parentPage.Nodes[0].ID != parentID || parentPage.Nodes[0].Selectable || !parentPage.Nodes[0].HasChildren {
		t.Fatalf("context-only parent: %+v, %v", parentPage, err)
	}
	leafPage, err := s.ListOrganizationTree(ctx, leafScope, OrganizationTreeQuery{ParentID: parentID})
	if err != nil || leafPage.Total != 1 || leafPage.Nodes[0].ID != node.ID || !leafPage.Nodes[0].Selectable {
		t.Fatalf("scoped empty leaf: %+v, %v", leafPage, err)
	}
	if err := s.DeleteLabelValue(ctx, "site", "empty"); err != nil {
		t.Fatal(err)
	}
	leafPage, err = s.ListOrganizationTree(ctx, leafScope, OrganizationTreeQuery{ParentID: parentID})
	if err != nil || leafPage.Total != 0 {
		t.Fatalf("invalidated empty path remains visible: %+v, %v", leafPage, err)
	}
}

func TestOrganizationTreeRegisterNewLeafValue(t *testing.T) {
	s := organizationFixture(t)
	assertOrganizationTreeNewLeafValue(t, s, "plant", LabelValue{"site", "empty"}, "building")
	ctx := t.Context()
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "department", Kind: LabelKindDimension}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.RegisterOrganizationPathWithLeafValue(ctx, "unrelated", []LabelValue{{"department", "new"}}); !errors.Is(err, ErrControlledLabelValue) {
		t.Fatalf("uncontrolled leaf = %v, want %v", err, ErrControlledLabelValue)
	}
}

func assertOrganizationTreeNewLeafValue(t *testing.T, s interface {
	OrganizationLeafValueRegistrar
	RegisterOrganizationPath(context.Context, string, []LabelValue) (OrganizationNode, bool, error)
	ListLabelValues(context.Context, string) ([]string, error)
}, projectID string, parent LabelValue, leafKey string) {
	t.Helper()
	ctx := t.Context()
	leaf := LabelValue{Key: leafKey, Value: "new-test-leaf"}
	path := []LabelValue{parent, leaf}
	unknownParent := []LabelValue{{Key: parent.Key, Value: "missing-test-parent"}, leaf}
	if _, _, err := s.RegisterOrganizationPath(ctx, projectID, path); !errors.Is(err, ErrControlledLabelValue) {
		t.Fatalf("strict registration of unknown leaf = %v, want %v", err, ErrControlledLabelValue)
	}
	if _, _, err := s.RegisterOrganizationPathWithLeafValue(ctx, projectID, unknownParent); !errors.Is(err, ErrControlledLabelValue) {
		t.Fatalf("unknown ancestor = %v, want %v", err, ErrControlledLabelValue)
	}
	values, err := s.ListLabelValues(ctx, leaf.Key)
	if err != nil || slices.Contains(values, leaf.Value) {
		t.Fatalf("failed registration changed dictionary: %v, %v", values, err)
	}
	node, created, err := s.RegisterOrganizationPathWithLeafValue(ctx, projectID, path)
	if err != nil || !created || node.ID != OrganizationNodeID(projectID, path) ||
		node.DeviceCount != 0 || !node.PolicyBindable || !slices.Equal(node.Path, path) {
		t.Fatalf("register new leaf: %+v, %t, %v", node, created, err)
	}
	values, err = s.ListLabelValues(ctx, leaf.Key)
	if err != nil || !slices.Contains(values, leaf.Value) {
		t.Fatalf("new leaf missing from dictionary: %v, %v", values, err)
	}
	repeated, created, err := s.RegisterOrganizationPathWithLeafValue(ctx, projectID, path)
	if err != nil || created || repeated.ID != node.ID {
		t.Fatalf("repeat new leaf: %+v, %t, %v", repeated, created, err)
	}
	strict, created, err := s.RegisterOrganizationPath(ctx, projectID, path)
	if err != nil || created || strict.ID != node.ID {
		t.Fatalf("strict registration should see committed dictionary: %+v, %t, %v", strict, created, err)
	}
}

func TestOrganizationDevicesNodePlatformAndScope(t *testing.T) {
	s := organizationFixture(t)
	ctx := t.Context()
	rootID := OrganizationNodeID("plant", nil)
	east := OrganizationScope{Grants: []UserLabelGrant{{Key: "site", Value: "east"}}}
	query := OrganizationDeviceQuery{OrgNodeID: rootID, Platform: "windows", Page: 1, PageSize: 10}
	page, err := s.ListOrganizationDevices(ctx, east, query)
	if err != nil || page.Total != 1 || page.Devices[0].Device.ID != "east-01" || len(page.Devices[0].OrganizationPath) != 3 ||
		page.Devices[0].OrganizationProjectID != "plant" {
		t.Fatalf("scoped device: %+v, %v", page, err)
	}

	query.OrgNodeID = OrganizationNodeID("plant", []LabelValue{{Key: "site", Value: "west"}})
	page, err = s.ListOrganizationDevices(ctx, east, query)
	if err != nil || page.Total != 0 || page.Devices == nil {
		t.Fatalf("hidden node: %+v, %v", page, err)
	}
	query = OrganizationDeviceQuery{OrgNodeID: rootID, Page: 2, PageSize: 10}
	page, err = s.ListOrganizationDevices(ctx, east, query)
	if err != nil || page.Total != 2 || page.Page != 2 || len(page.Devices) != 0 {
		t.Fatalf("scoped page count: %+v, %v", page, err)
	}

	page, err = s.ListOrganizationDevices(ctx, OrganizationScope{Global: true}, OrganizationDeviceQuery{})
	if err != nil || page.Total != 4 {
		t.Fatalf("global device list: %+v, %v", page, err)
	}
	eastOne := page.Devices[0]
	if len(eastOne.OrganizationPath) != 0 || eastOne.OrganizationProjectID != "" || len(eastOne.OrganizationCandidates) != 2 {
		t.Fatalf("ambiguous device memberships: %+v", eastOne)
	}

	floor := OrganizationScope{Grants: []UserLabelGrant{{Key: "floor", Value: "ground"}}}
	page, err = s.ListOrganizationDevices(ctx, floor, OrganizationDeviceQuery{
		OrgNodeID: rootID, Filters: device.DeviceFilters{Keyword: "no site"},
	})
	if err != nil || page.Total != 1 || page.Devices[0].Device.ID != "orphan-01" ||
		page.Devices[0].OrganizationProjectID != "plant" || len(page.Devices[0].OrganizationPath) != 0 {
		t.Fatalf("project membership without an inferable path: %+v, %v", page, err)
	}
}

func TestOrganizationTreeCancellation(t *testing.T) {
	s := organizationFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.ListOrganizationTree(ctx, OrganizationScope{Global: true}, OrganizationTreeQuery{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("list cancellation: %v", err)
	}
}

func TestOrganizationTreeLegacyRegionFallback(t *testing.T) {
	s := NewMockStore()
	ctx := t.Context()
	if err := s.UpsertProject(ctx, Project{ID: "legacy", DisplayName: "Legacy", Dimensions: []string{"region"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "region", Kind: LabelKindDimension}); err != nil {
		t.Fatal(err)
	}
	s.devices = []device.Device{{ID: "legacy", Region: "east"}, {ID: "moved", Region: "east"}}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "moved", Key: "region", Value: "west"}); err != nil {
		t.Fatal(err)
	}

	scope := OrganizationScope{Grants: []UserLabelGrant{{Key: "region", Value: "east"}}}
	rootID := OrganizationNodeID("legacy", nil)
	page, err := s.ListOrganizationDevices(ctx, scope, OrganizationDeviceQuery{OrgNodeID: rootID})
	if err != nil || page.Total != 1 || page.Devices[0].Device.ID != "legacy" || len(page.Devices[0].OrganizationPath) != 1 ||
		page.Devices[0].OrganizationPath[0].Value != "east" {
		t.Fatalf("legacy region must apply only without an authoritative label: %+v, %v", page, err)
	}
}
