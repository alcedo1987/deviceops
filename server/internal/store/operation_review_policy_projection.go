package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
)

type OperationPolicyProjection struct {
	Policy                          OperationPolicy
	AuthzVersion                    int64
	RestrictedRules, RestrictedSets []string
}
type OperationPolicyAuditEntry struct {
	Version int64
	At      time.Time
}

func operationPolicyAccess(ctx context.Context, tx *sql.Tx, credential RBACManagementActor) (operationActor, error) {
	actor, err := authenticateOperationActor(ctx, tx, credential)
	if err != nil {
		return actor, err
	}
	_, err = operationAuthority(ctx, tx, actor, []string{RBACActionOperationReviewPolicyManage}, nil, organizationSnapshot{})
	return actor, err
}
func operationNodeReadable(ctx context.Context, tx *sql.Tx, actor operationActor, r OperationPolicyRule) (bool, error) {
	allowed := validateOperationPolicyChanges(ctx, tx, actor, OperationPolicy{}, OperationPolicy{Rules: []OperationPolicyRule{r}}, operationPolicyChanges{}, false)
	if errors.Is(allowed, ErrOperationDenied) || errors.Is(allowed, ErrOperationTarget) {
		return false, nil
	}
	return allowed == nil, allowed
}
func operationMemberReadable(ctx context.Context, tx *sql.Tx, actor operationActor, m OperationProtectionMember) (bool, error) {
	targets, err := readRBACDeviceTargets(ctx, tx, []string{m.DeviceID})
	if err != nil {
		return false, err
	}
	org, err := readOperationOrganization(ctx, tx, targets)
	if err != nil {
		return false, err
	}
	var current string
	err = tx.QueryRowContext(ctx, `SELECT instance_id::text FROM fleet.devices WHERE id=$1`, m.DeviceID).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if current != m.InstanceID || len(targets) != 1 {
		targets = nil
	}
	_, err = operationAuthority(ctx, tx, actor, []string{"device.read"}, targets, org)
	if errors.Is(err, ErrOperationDenied) {
		return false, nil
	}
	return err == nil, err
}
func operationPolicyProjection(ctx context.Context, tx *sql.Tx, a operationActor, p OperationPolicy) (OperationPolicyProjection, error) {
	view := OperationPolicyProjection{Policy: p}
	v, _, _, err := readOperationFence(ctx, tx)
	if err != nil {
		return view, err
	}
	view.AuthzVersion = v
	for i, r := range view.Policy.Rules {
		if r.Scope != OperationDeviceNode {
			continue
		}
		ok, err := operationNodeReadable(ctx, tx, a, r)
		if err != nil {
			return view, err
		}
		if !ok {
			view.Policy.Rules[i].NodeID = ""
			view.RestrictedRules = append(view.RestrictedRules, r.ID)
		}
	}
	for i, set := range view.Policy.Sets {
		visible := make([]OperationProtectionMember, 0)
		restricted := false
		for _, member := range set.Members {
			ok, err := operationMemberReadable(ctx, tx, a, member)
			if err != nil {
				return view, err
			}
			if ok {
				visible = append(visible, member)
			} else {
				restricted = true
			}
		}
		view.Policy.Sets[i].Members = visible
		if restricted {
			view.Policy.Sets[i].Name = ""
			view.RestrictedSets = append(view.RestrictedSets, set.ID)
		}
	}
	return view, nil
}
func preserveRestrictedPolicy(ctx context.Context, tx *sql.Tx, a operationActor, old OperationPolicy, next *OperationPolicy) error {
	for _, r := range old.Rules {
		if r.Scope != OperationDeviceNode {
			continue
		}
		ok, err := operationNodeReadable(ctx, tx, a, r)
		if err != nil {
			return err
		}
		if ok {
			continue
		}
		found := false
		for i := range next.Rules {
			incoming := &next.Rules[i]
			if incoming.ID != r.ID {
				continue
			}
			if found || incoming.Scope != r.Scope || incoming.Kind != r.Kind || incoming.IncludeDescendants != r.IncludeDescendants ||
				incoming.NodeID != "" || incoming.ProtectionSetID != "" {
				return ErrOperationDenied
			}
			found = true
			incoming.NodeID = r.NodeID
		}
		if !found {
			return ErrOperationDenied
		}
	}
	restrictedSets := make(map[string]bool)
	for _, set := range old.Sets {
		var preserve []OperationProtectionMember
		for _, m := range set.Members {
			ok, err := operationMemberReadable(ctx, tx, a, m)
			if err != nil {
				return err
			}
			if !ok {
				preserve = append(preserve, m)
			}
		}
		if len(preserve) == 0 {
			continue
		}
		restrictedSets[set.ID] = true
		hiddenDevices := make(map[string]bool, len(preserve))
		for _, member := range preserve {
			hiddenDevices[member.DeviceID] = true
		}
		found := false
		for i := range next.Sets {
			incoming := &next.Sets[i]
			if incoming.ID != set.ID {
				continue
			}
			found = true
			if incoming.Name != "" {
				return ErrOperationDenied
			}
			for _, member := range incoming.Members {
				if hiddenDevices[member.DeviceID] {
					return ErrOperationDenied
				}
			}
			incoming.Name = set.Name
			incoming.Members = append(incoming.Members, preserve...)
		}
		if !found {
			next.Sets = append(next.Sets, set)
		}
	}
	// A policy-only editor can change the visible level and threshold,
	// while an opaque protection selector keeps its current targets.
	restrictedRules := make(map[string]bool)
	for _, previous := range old.Rules {
		if previous.Scope != OperationProtectedSet || !restrictedSets[previous.ProtectionSetID] {
			continue
		}
		restrictedRules[previous.ID] = true
		i := slices.IndexFunc(next.Rules, func(rule OperationPolicyRule) bool { return rule.ID == previous.ID })
		if i < 0 {
			next.Rules = append(next.Rules, previous)
			continue
		}
		proposed := next.Rules[i]
		if proposed.Scope != previous.Scope || proposed.Kind != previous.Kind ||
			proposed.ProtectionSetID != previous.ProtectionSetID {
			return ErrOperationDenied
		}
	}
	for _, rule := range next.Rules {
		if rule.Scope == OperationProtectedSet && restrictedSets[rule.ProtectionSetID] && !restrictedRules[rule.ID] {
			return ErrOperationDenied
		}
	}
	return nil
}

func (pg *PGStore) ReadOperationPolicy(ctx context.Context, a RBACManagementActor, version int64) (OperationPolicyProjection, error) {
	tx, _, err := beginSetup(ctx, pg, false)
	if err != nil {
		return OperationPolicyProjection{}, err
	}
	defer tx.Rollback()
	actor, err := operationPolicyAccess(ctx, tx, a)
	if err != nil {
		return OperationPolicyProjection{}, err
	}
	var p OperationPolicy
	if version == 0 {
		p, err = readOperationPolicy(ctx, tx)
	} else {
		p, err = readOperationPolicyAt(ctx, tx, version)
	}
	if err != nil {
		return OperationPolicyProjection{}, err
	}
	if len(p.Defaults) == 0 {
		return OperationPolicyProjection{}, ErrOperationTarget
	}
	out, err := operationPolicyProjection(ctx, tx, actor, p)
	if err != nil {
		return OperationPolicyProjection{}, err
	}
	return out, tx.Commit()
}

// OperationPolicyDevice returns an incarnation only for an authorized catalog
// selection. Missing and inaccessible devices use the same denial.
func (pg *PGStore) OperationPolicyDevice(ctx context.Context, credential RBACManagementActor, id string) (OperationProtectionMember, error) {
	var member OperationProtectionMember
	if !validOperationText(id, 100) {
		return member, ErrOperationDenied
	}
	tx, _, err := beginSetup(ctx, pg, false)
	if err != nil {
		return member, err
	}
	defer tx.Rollback()
	actor, err := operationPolicyAccess(ctx, tx, credential)
	if err != nil {
		return member, err
	}
	member.DeviceID = id
	err = tx.QueryRowContext(ctx, `SELECT instance_id::text FROM fleet.devices WHERE id=$1`, id).Scan(&member.InstanceID)
	if errors.Is(err, sql.ErrNoRows) {
		return OperationProtectionMember{}, ErrOperationDenied
	}
	if err != nil {
		return OperationProtectionMember{}, err
	}
	allowed, err := operationMemberReadable(ctx, tx, actor, member)
	if err != nil {
		return OperationProtectionMember{}, err
	}
	if !allowed {
		return OperationProtectionMember{}, ErrOperationDenied
	}
	return member, tx.Commit()
}

func (pg *PGStore) ReadOperationPolicyAudit(ctx context.Context, a RBACManagementActor, before int64) ([]OperationPolicyAuditEntry, error) {
	tx, _, err := beginSetup(ctx, pg, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = operationPolicyAccess(ctx, tx, a); err != nil {
		return nil, err
	}
	out, err := operationRows(ctx, tx, `SELECT policy_version,published_at FROM ops.operation_policy_versions
 WHERE ($1::bigint=0 OR policy_version<$1) ORDER BY policy_version DESC LIMIT 100`, func(rows *sql.Rows, row *OperationPolicyAuditEntry) error {
		return rows.Scan(&row.Version, &row.At)
	}, before)
	if err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

type OperationSyntheticNode struct {
	Mode               OperationMode `json:"mode"`
	Threshold          int           `json:"threshold"`
	Descendants        int           `json:"descendant_count"`
	IncludeDescendants bool          `json:"include_descendants"`
}

func (pg *PGStore) SimulateOperationPolicy(ctx context.Context, a RBACManagementActor, verb OperationVerb, deviceIDs []string, syntheticN int) (OperationPolicyResult, error) {
	return pg.SimulateOperationPolicyNode(ctx, a, verb, deviceIDs, syntheticN, nil)
}

func (pg *PGStore) SimulateOperationPolicyNode(ctx context.Context, a RBACManagementActor, verb OperationVerb, deviceIDs []string, syntheticN int, node *OperationSyntheticNode) (OperationPolicyResult, error) {
	tx, _, err := beginSetup(ctx, pg, false)
	if err != nil {
		return OperationPolicyResult{}, err
	}
	defer tx.Rollback()
	actor, err := operationPolicyAccess(ctx, tx, a)
	if err != nil {
		return OperationPolicyResult{}, err
	}
	policy, err := readOperationPolicy(ctx, tx)
	if err != nil {
		return OperationPolicyResult{}, err
	}
	if node != nil && (syntheticN < 1 || len(deviceIDs) != 0 ||
		node.Descendants < 0 || node.Descendants > syntheticN) {
		return OperationPolicyResult{}, ErrOperationInvalid
	}
	var targets []OperationPolicyTarget
	if syntheticN > 0 && syntheticN <= maxOperationTargets && len(deviceIDs) == 0 {
		// Synthetic simulation only exercises global rules, never discovers
		// an actual protected device or organization selector.
		policy.Rules = slices.DeleteFunc(policy.Rules, func(r OperationPolicyRule) bool { return r.Scope != OperationGlobal })
		policy.Sets = nil
		const anonymousNode = "synthetic-node"
		if node != nil {
			policy.Rules = append(policy.Rules, OperationPolicyRule{ID: uuid.NewString(), Kind: operationKindForVerb(verb),
				Mode: node.Mode, Threshold: node.Threshold, Scope: OperationDeviceNode, NodeID: anonymousNode,
				IncludeDescendants: node.IncludeDescendants})
		}
		for i := 0; i < syntheticN; i++ {
			target := OperationPolicyTarget{DeviceID: fmt.Sprintf("synthetic-%d", i), InstanceID: fmt.Sprintf("00000000-0000-4000-8000-%012x", i)}
			if node != nil {
				if i < node.Descendants {
					target.Ancestors = []string{anonymousNode}
				} else {
					target.Nodes = []string{anonymousNode}
				}
			}
			targets = append(targets, target)
		}
	} else if syntheticN == 0 && len(deviceIDs) > 0 && len(deviceIDs) <= maxOperationTargets {
		ids := slices.Compact(sortedOperationStrings(deviceIDs))
		actual, err := readOperationTargets(ctx, tx, operationSpec{Verb: verb, DeviceIDs: ids})
		if errors.Is(err, ErrOperationTarget) {
			return OperationPolicyResult{}, ErrOperationDenied
		}
		if err != nil {
			return OperationPolicyResult{}, err
		}
		if _, err := operationAuthority(ctx, tx, actor, []string{"device.read", "device.organization.read"}, actual.devices, actual.org); err != nil {
			return OperationPolicyResult{}, err
		}
		targets = actual.policyTargets()
	} else {
		return OperationPolicyResult{}, ErrOperationInvalid
	}
	out, err := EvaluateOperationPolicy(policy, verb, targets)
	if err != nil {
		return out, err
	}
	return out, tx.Commit()
}
