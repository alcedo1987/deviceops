package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

type OperationQuery struct {
	View, Source, State, After string
	Kind                       OperationKind
	Limit                      int
}
type OperationView struct {
	Receipt        OperationReceipt
	Full           bool
	Kind           OperationKind
	Verb           OperationVerb
	Source         string
	Policy         OperationPolicyResult
	TargetCount    int
	AllowedActions []string
	Targets        []string
	TargetChanges  map[string]OperationTargetChange
	AgentDraft     *OperationAgentDraftPreview
	Frozen         *OperationFrozenView
	DomainReceipt  *OperationDomainReceiptView
	DecisionReason string
}
type OperationAgentDraftPreview struct {
	DraftID         string          `json:"draft_id"`
	Risk            string          `json:"risk"`
	SnapshotSHA256  string          `json:"snapshot_sha256"`
	ProposalSHA256  string          `json:"proposal_sha256"`
	ReviewExpiresAt time.Time       `json:"review_expires_at"`
	Original        json.RawMessage `json:"original"`
}

type OperationPage struct {
	Items []OperationView
	Next  string
}

func (pg *PGStore) operationReadScope(ctx context.Context, tx *sql.Tx, actor operationActor, r operationRecord) (OperationView, error) {
	out := OperationView{Receipt: r.operationReceipt, AllowedActions: []string{}}
	targets, err := readOperationTargets(ctx, tx, r.snapshot.Spec)
	retired := errors.Is(err, ErrOperationTarget)
	if err != nil && !retired {
		return OperationView{}, err
	}
	own := r.initiator.user == actor.user && r.initiator.generation.Equal(actor.generation)
	if own {
		out.Receipt.ReasonCode = ""
		if retired {
			return out, nil
		}
		if _, err := operationAuthority(ctx, tx, actor, []string{"device.read"}, targets.devices, targets.org); err != nil {
			if errors.Is(err, ErrOperationDenied) {
				return out, nil
			}
			return OperationView{}, err
		}
	} else {
		if retired {
			return OperationView{}, ErrOperationTarget
		}
		actions := append(append([]string{}, operationReviewerActions(r.snapshot.Spec)...), "device.read")
		if _, err := operationAuthority(ctx, tx, actor, actions, targets.devices, targets.org); err != nil {
			if errors.Is(err, ErrOperationDenied) {
				return OperationView{}, ErrOperationTarget
			}
			return OperationView{}, err
		}
		if err := productionOperationReview(pg).domainReviewer(ctx, tx, actor, r); err != nil {
			if errors.Is(err, ErrOperationDenied) {
				return OperationView{}, ErrOperationTarget
			}
			return OperationView{}, err
		}
	}
	_, emergencyGeneration, emergency, err := readOperationFence(ctx, tx)
	if err != nil {
		return OperationView{}, err
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return OperationView{}, err
	}
	expired := operationExpiry(r, now) != ""
	if operationCanWithdraw(r.State) || r.State == operationInProgress {
		stale, err := operationReadStale(ctx, tx, r, targets, emergencyGeneration)
		if err != nil {
			return OperationView{}, err
		}
		if emergency || expired || stale {
			if own {
				return out, nil
			}
			return OperationView{}, ErrOperationTarget
		}
	}
	out.Full = true
	out.Receipt.ReasonCode = r.ReasonCode
	out.Kind = operationKindForVerb(r.snapshot.Spec.Verb)
	out.Verb = r.snapshot.Spec.Verb
	out.Source = r.snapshot.Spec.Source
	out.Policy = r.snapshot.Policy
	out.Targets = slices.Clone(r.snapshot.Spec.DeviceIDs)
	out.TargetCount = len(out.Targets)
	if emergency || expired {
		return out, nil
	}
	if own && r.initiator.session == actor.session {
		if operationCanWithdraw(r.State) {
			out.AllowedActions = append(out.AllowedActions, "withdraw")
		}
		if r.State == operationAwaitConfirm {
			_, err := operationAuthority(ctx, tx, actor, operationInitiatorActions(r.snapshot.Spec), targets.devices, targets.org)
			if err == nil {
				out.AllowedActions = append(out.AllowedActions, "confirm")
			} else if !errors.Is(err, ErrOperationDenied) {
				return OperationView{}, err
			}
		}
	} else if !own && r.State == operationAwaitReview {
		out.AllowedActions = append(out.AllowedActions, "approve", "reject")
	}
	return out, nil
}

// Reads check the frozen authority inputs without using the dispatch adapter,
// which may need fresh external-domain observations and write locks.
func operationReadStale(ctx context.Context, tx *sql.Tx, record operationRecord, targets operationTargetContext, emergency int64) (bool, error) {
	snap := record.snapshot
	if emergency != snap.EmergencyGeneration {
		return true, nil
	}
	reason, err := compareOperationTargets(ctx, tx, record.ID, targets)
	if err != nil || reason != "" {
		return reason != "", err
	}
	initiator, err := readOperationActor(ctx, tx, record.initiator.user, "", record.initiator.session)
	if errors.Is(err, ErrOperationDenied) || err == nil && !initiator.generation.Equal(record.initiator.generation) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	current, err := operationAuthority(ctx, tx, initiator, operationInitiatorActions(snap.Spec), targets.devices, targets.org)
	if errors.Is(err, ErrOperationDenied) || err == nil && current != snap.InitiatorAuthoritySHA256 {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	policy, err := readOperationPolicy(ctx, tx)
	if err != nil {
		return false, err
	}
	if policy.Version == snap.Policy.PolicyVersion {
		return false, nil
	}
	result, err := EvaluateOperationPolicy(policy, snap.Spec.Verb, targets.policyTargets())
	if errors.Is(err, ErrOperationTarget) {
		return true, nil
	}
	return operationModeRank(result.EffectiveMode) > operationModeRank(snap.Policy.EffectiveMode), err
}

func (pg *PGStore) ReadOperation(ctx context.Context, credential RBACManagementActor, id, source string) (OperationView, error) {
	return pg.readOperationProjection(ctx, credential, id, source, true)
}

func (pg *PGStore) ReadOperationTargets(ctx context.Context, credential RBACManagementActor, id, source string) (OperationView, error) {
	return pg.readOperationProjection(ctx, credential, id, source, false)
}

func (pg *PGStore) readOperationProjection(ctx context.Context, credential RBACManagementActor, id, source string, detail bool) (OperationView, error) {
	if !operationUUID(id) {
		return OperationView{}, ErrOperationTarget
	}
	tx, _, err := beginSetup(ctx, pg, false)
	if err != nil {
		return OperationView{}, err
	}
	defer tx.Rollback()
	actor, err := authenticateOperationActor(ctx, tx, credential)
	if err != nil {
		return OperationView{}, err
	}
	r, err := readOperationRecord(ctx, tx, id, false)
	if errors.Is(err, sql.ErrNoRows) {
		return OperationView{}, ErrOperationTarget
	}
	if err != nil {
		return OperationView{}, err
	}
	if source != "" && r.snapshot.Spec.Source != source {
		return OperationView{}, ErrOperationTarget
	}
	out, err := pg.operationReadScope(ctx, tx, actor, r)
	if err != nil {
		return OperationView{}, err
	}
	if detail && out.Full {
		if err := readOperationReviewDetail(ctx, tx, actor, r, &out); err != nil {
			return OperationView{}, err
		}
	} else if out.Full && out.Kind == OperationConfig {
		out.TargetChanges, err = readOperationConfigChanges(ctx, tx, actor, r)
		if err != nil {
			return OperationView{}, err
		}
	}
	if source == "agent_draft" && out.Full && r.snapshot.Spec.Verb == OperationControlledBoot &&
		r.snapshot.Policy.EffectiveMode == OperationDualReview {
		var draft OperationAgentDraftPreview
		var original []byte
		err := tx.QueryRowContext(ctx, `SELECT d.id::text,d.risk,encode(d.snapshot_sha256,'hex'),
			encode(d.proposal_sha256,'hex'),d.expires_at,d.snapshot
			FROM jarvis.action_drafts d JOIN jarvis.action_draft_receipts f ON f.draft_id=d.id
				AND f.operation_request_id=d.operation_request_id AND f.operation='submit_review'
			WHERE d.operation_request_id=$1 AND d.risk='R2'`, r.ID).
			Scan(&draft.DraftID, &draft.Risk, &draft.SnapshotSHA256, &draft.ProposalSHA256, &draft.ReviewExpiresAt, &original)
		if err != nil {
			return OperationView{}, err
		}
		if !json.Valid(original) || jarvisDigest(original) != draft.SnapshotSHA256 {
			return OperationView{}, ErrOperationDenied
		}
		draft.Original = json.RawMessage(original)
		out.AgentDraft = &draft
	}
	return out, tx.Commit()
}

func (pg *PGStore) ListOperations(ctx context.Context, credential RBACManagementActor, q OperationQuery) (OperationPage, error) {
	empty := OperationPage{Items: []OperationView{}}
	if q.Limit < 1 || q.Limit > 100 || q.View != "assigned_to_me" && q.View != "initiated_by_me" ||
		q.After != "" && !operationUUID(q.After) || q.Kind != "" && !slices.Contains(operationKinds[:], q.Kind) {
		return empty, ErrOperationInvalid
	}
	tx, _, err := beginSetup(ctx, pg, false)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	actor, err := authenticateOperationActor(ctx, tx, credential)
	if err != nil {
		return empty, err
	}
	after := q.After
	for {
		ids, err := operationRows(ctx, tx, `SELECT id::text FROM ops.operation_requests
   WHERE (NULLIF($1,'') IS NULL OR id>NULLIF($1,'')::uuid)
    AND ($2='' OR kind=$2) AND ($3='' OR state=$3) AND ($4='' OR source=$4)
    AND CASE WHEN $5='assigned_to_me' THEN initiator_user_id<>$6 AND state='awaiting_review'
             ELSE initiator_user_id=$6 AND initiator_generation=$7 END
   ORDER BY id LIMIT 64`, func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, after, q.Kind, q.State, q.Source, q.View, actor.user, actor.generation)
		if err != nil {
			return OperationPage{}, err
		}
		for _, id := range ids {
			r, err := readOperationRecord(ctx, tx, id, false)
			if err != nil {
				return OperationPage{}, err
			}
			out, err := pg.operationReadScope(ctx, tx, actor, r)
			if errors.Is(err, ErrOperationTarget) {
				continue
			}
			if err != nil {
				return OperationPage{}, err
			}
			if q.View == "assigned_to_me" && !slices.Contains(out.AllowedActions, "approve") {
				continue
			}
			if len(empty.Items) == q.Limit {
				empty.Next = empty.Items[len(empty.Items)-1].Receipt.ID
				return empty, tx.Commit()
			}
			empty.Items = append(empty.Items, out)
		}
		if len(ids) < 64 {
			return empty, tx.Commit()
		}
		after = ids[len(ids)-1]
	}
}
