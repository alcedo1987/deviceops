package store

import "testing"

func TestFilePullPolicyFollowsOnlyCurrentOrderedRegisteredPrefix(t *testing.T) {
	project := Project{ID: "fixture", Dimensions: []string{"area", "site"}}
	dimensions := map[string]organizationDimension{
		"area": {controlled: true, values: map[string]bool{"east": true, "west": true}},
		"site": {controlled: true, values: map[string]bool{"same": true}},
	}
	projects := map[string]Project{project.ID: project}
	registered := []LabelValue{{Key: "area", Value: "east"}, {Key: "site", Value: "same"}}
	node := OrganizationNodeID(project.ID, registered)
	root := OrganizationNodeID(project.ID, nil)
	leaf := &TerminalFilePullPolicy{OrgNodeID: &node}
	top := &TerminalFilePullPolicy{OrgNodeID: &root}

	for _, c := range []struct {
		name                  string
		policy                *TerminalFilePullPolicy
		projectID, pathNodeID *string
		path                  []LabelValue
		labels                map[string]string
		want                  bool
	}{
		{"matching leaf", leaf, &project.ID, &node, registered, map[string]string{"area": "east", "site": "same"}, true},
		{"same site in different area", leaf, &project.ID, &node, registered, map[string]string{"area": "west", "site": "same"}, false},
		{"missing first dimension", leaf, &project.ID, &node, registered, map[string]string{"site": "same"}, false},
		{"not registered", leaf, &project.ID, &node, nil, map[string]string{"area": "east", "site": "same"}, false},
		{"registered ID is authoritative", leaf, &project.ID, &node, []LabelValue{{Key: "area", Value: "west"}, {Key: "site", Value: "same"}},
			map[string]string{"area": "west", "site": "same"}, false},
		{"root matches controlled prefix", top, &project.ID, nil, nil, map[string]string{"area": "west"}, true},
		{"root without prefix", top, &project.ID, nil, nil, map[string]string{"site": "same"}, false},
		{"root without valid dictionary value", top, &project.ID, nil, nil, map[string]string{"area": "unregistered"}, false},
		{"only explicit global", &TerminalFilePullPolicy{}, nil, nil, nil, nil, true},
		{"broken binding gives no global fallback", leaf, nil, nil, nil, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := filePullPolicyApplies(c.policy, c.projectID, c.pathNodeID, c.path, c.labels, projects, dimensions); got != c.want {
				t.Fatalf("applicable=%t want=%t", got, c.want)
			}
		})
	}
}
