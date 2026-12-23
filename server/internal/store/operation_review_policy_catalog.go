package store

import (
	"context"
	"slices"
	"strings"
)

type OperationPolicyDeviceOption struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type OperationPolicyDevicePage struct {
	Items   []OperationPolicyDeviceOption `json:"items"`
	HasMore bool                          `json:"has_more"`
}

// ReadOperationPolicyDevices uses only the device.read projection. It returns
// no organization fields, labels, addresses, instance IDs, or hidden counts.
func (pg *PGStore) ReadOperationPolicyDevices(ctx context.Context, credential RBACManagementActor, query string, page int) (OperationPolicyDevicePage, error) {
	const pageSize = 20
	out := OperationPolicyDevicePage{Items: []OperationPolicyDeviceOption{}}
	tx, _, err := beginSetup(ctx, pg, false)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	actor, err := operationPolicyAccess(ctx, tx, credential)
	if err != nil {
		return out, err
	}
	scope, err := ReadRBACNodeProjectionTx(ctx, tx, actor.user, "device.read")
	if err != nil {
		return out, err
	}
	if !scope.Allowed() {
		return out, ErrOperationDenied
	}
	snapshot, err := readOrganizationSnapshot(ctx, tx, OrganizationScope{Global: scope.Global, Nodes: scope.Nodes}, false)
	if err != nil {
		return out, err
	}
	needle := strings.ToLower(strings.TrimSpace(query))
	for _, entry := range snapshot.devices {
		id, name := entry.device.ID, entry.device.Name
		if strings.Contains(strings.ToLower(id), needle) || strings.Contains(strings.ToLower(name), needle) {
			out.Items = append(out.Items, OperationPolicyDeviceOption{ID: id, Name: name})
		}
	}
	slices.SortFunc(out.Items, func(a, b OperationPolicyDeviceOption) int { return strings.Compare(a.ID, b.ID) })
	_, _, start, end := organizationPageBounds(page, pageSize, len(out.Items))
	out.HasMore = end < len(out.Items)
	out.Items = out.Items[start:end]
	return out, tx.Commit()
}
