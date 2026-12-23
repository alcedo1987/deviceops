package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
)

// OperationPolicyImpact summarizes in-scope, still-pending requests as of
// assessment. It is not a reservation and does not replace publish-time guards.
type OperationPolicyImpact struct {
	CountsVisible bool                  `json:"counts_visible"`
	ByKind        map[OperationKind]int `json:"by_kind,omitempty"`
}

func (pg *PGStore) AssessOperationPolicyProjection(ctx context.Context, credential RBACManagementActor,
	in OperationPolicyUpdate, expectedAuthz int64) (OperationPolicyImpact, error) {
	var out OperationPolicyImpact
	if in.ExpectedVersion < 1 || expectedAuthz < 1 {
		return out, ErrOperationInvalid
	}
	tx, _, err := beginSetup(ctx, pg, false)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	actor, err := operationPolicyAccess(ctx, tx, credential)
	if err != nil {
		return out, err
	}
	old, err := readOperationPolicy(ctx, tx)
	if err != nil {
		return out, err
	}
	authz, _, _, err := readOperationFence(ctx, tx)
	if err != nil {
		return out, err
	}
	if old.Version != in.ExpectedVersion || authz != expectedAuthz {
		return out, ErrOperationConflict
	}
	raw := OperationPolicy{Defaults: in.Defaults, Rules: in.Rules, Sets: in.Sets}
	if err := preserveRestrictedPolicy(ctx, tx, actor, old, &raw); err != nil {
		return out, err
	}
	changes := operationProtectionChanges(old, raw)
	if err := validateOperationPolicyChanges(ctx, tx, actor, old, raw, changes, true); err != nil {
		return out, err
	}
	next, err := canonicalOperationPolicy(raw)
	if err != nil {
		return out, err
	}
	next.Version = old.Version
	if _, err := operationAuthority(ctx, tx, actor, []string{"device.read", "device.organization.read"}, nil, organizationSnapshot{}); err != nil {
		if errors.Is(err, ErrOperationDenied) {
			return out, tx.Commit()
		}
		return out, err
	}
	out.CountsVisible = true
	out.ByKind = make(map[OperationKind]int)
	after := ""
	for {
		ids, err := operationRows(ctx, tx, `SELECT r.id::text FROM ops.operation_requests r
			WHERE (NULLIF($1,'') IS NULL OR r.id>NULLIF($1,'')::uuid) AND
			(r.state IN ('awaiting_confirmation','awaiting_review','authorized','queued') OR
				(r.state='in_progress' AND EXISTS(SELECT FROM ops.operation_permits p WHERE p.request_id=r.id AND p.state='queued')))
			ORDER BY r.id LIMIT 64`, func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, after)
		if err != nil {
			return OperationPolicyImpact{}, err
		}
		for _, id := range ids {
			record, err := readOperationRecord(ctx, tx, id, false)
			if err != nil {
				return OperationPolicyImpact{}, err
			}
			view, err := pg.operationReadScope(ctx, tx, actor, record)
			if errors.Is(err, ErrOperationTarget) || err == nil && !view.Full {
				continue
			}
			if err != nil {
				return OperationPolicyImpact{}, err
			}
			if affected, err := operationPolicyWouldInvalidate(ctx, tx, record, changes, next); err != nil {
				return OperationPolicyImpact{}, err
			} else if affected {
				out.ByKind[view.Kind]++
			}
		}
		if len(ids) < 64 {
			return out, tx.Commit()
		}
		after = ids[len(ids)-1]
	}
}

func operationPolicyWouldInvalidate(ctx context.Context, tx *sql.Tx, record operationRecord, changes operationPolicyChanges, next OperationPolicy) (bool, error) {
	kind := operationKindForVerb(record.snapshot.Spec.Verb)
	if slices.ContainsFunc(record.snapshot.Spec.DeviceIDs, func(device string) bool {
		return changes.generations[operationGenerationKey{kind, device}]
	}) {
		return true, nil
	}
	targets, err := readOperationTargets(ctx, tx, record.snapshot.Spec)
	if errors.Is(err, ErrOperationTarget) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	result, err := EvaluateOperationPolicy(next, record.snapshot.Spec.Verb, targets.policyTargets())
	if errors.Is(err, ErrOperationTarget) {
		return true, nil
	}
	return operationModeRank(result.EffectiveMode) > operationModeRank(record.snapshot.Policy.EffectiveMode), err
}
