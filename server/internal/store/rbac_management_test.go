package store

import (
	"slices"
	"testing"
)

func TestRBACManagementRoleCanonicalActions(t *testing.T) {
	input := RBACRoleInput{Name: "Read only", Actions: []string{"device.read", "device.monitor.read"}}
	ordered, err := canonicalRBACRoleInput(input)
	if err != nil || !slices.Equal(ordered.Actions, []string{"device.monitor.read", "device.read"}) || input.Actions[0] != "device.read" {
		t.Fatalf("canonical sort changed caller input or retained input ordering: %+v %v", ordered, err)
	}
	for _, actions := range [][]string{nil, {"device.read", "device.read"}, {"Device.Read"}, {"device/read"}, {"device.read\n"}} {
		_, err := canonicalRBACRoleInput(RBACRoleInput{Name: "Read only", Actions: actions})
		if err != ErrRBACMutationInvalid {
			t.Fatalf("malformed actions accepted: %+v %v", actions, err)
		}
	}
	if empty, err := canonicalRBACRoleInput(RBACRoleInput{Name: "Empty role", Actions: []string{}}); err != nil || empty.Actions == nil {
		t.Fatalf("explicit empty actions not preserved: %+v %v", empty, err)
	}
}

func TestRBACManagementPaginationInput(t *testing.T) {
	q, err := validateRBACManagementPage(RBACManagementListQuery{Search: "  部门 %  "})
	if err != nil || q != (RBACManagementListQuery{Page: 1, PageSize: 20, Search: "部门 %"}) {
		t.Fatalf("unexpected defaults and literal search: %+v %v", q, err)
	}
	for _, q := range []RBACManagementListQuery{{Page: 100001}, {PageSize: -1}, {PageSize: 101}, {Search: "unsafe\x00"}, {Search: "nonutf8\xff"}} {
		if _, err := validateRBACManagementPage(q); err != ErrRBACMutationInvalid {
			t.Fatalf("invalid page accepted: %+v %v", q, err)
		}
	}
}
