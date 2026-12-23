package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// submitted freezes a new R2 from the reviewed R1 source. The original R1
// timestamps and original bytes never change.
func (a rebootOperationAdapter) submitted(ctx context.Context, tx *sql.Tx, record operationRecord) error {
	spec := record.snapshot.Spec
	if spec.Verb != OperationControlledBoot {
		return nil
	}
	actor := record.initiator
	in, err := readRebootOperationInput(spec)
	if err != nil {
		return err
	}
	draft, gate, lease, err := a.controlledMaterial(ctx, tx, actor, spec, in, nil)
	if err != nil {
		return err
	}
	var hasOther bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.operation_requests r
		WHERE r.id<>$1 AND r.thread_id=$2 AND r.verb='reboot.controlled' AND
		  convert_from(r.snapshot,'UTF8')::jsonb #>> '{Operation,Spec,DraftID}'=$3)`,
		record.ID, spec.ThreadID, spec.DraftID).Scan(&hasOther); err != nil {
		return err
	}
	if hasOther {
		return ErrOperationConflict
	}
	if record.snapshot.Policy.EffectiveMode != OperationDualReview {
		return nil
	}
	source := draft
	draft.ID = uuid.NewString()
	draft.Risk, draft.State, draft.Revision = "R2", "PLANNING", 1
	draft.CreatedAt = record.created.UTC()
	draft.FrozenAt = record.created.UTC()
	draft.PlanningExpiresAt = draft.CreatedAt.Add(30 * time.Second)
	draft.ExpiresAt = record.ReviewExpiresAt.UTC()
	draft.ProposalExpiresAt = operationEarliest(draft.ExpiresAt.Add(2*time.Minute), record.DispatchExpiresAt).UTC()

	if err := encodeJarvisDraftOriginals(&draft); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO jarvis.action_drafts
		(id,thread_id,source_ordinal,after_ordinal,creator_id,creator_generation,session_id,request_id,
		 request_sha256,requested_target_id,supersedes_draft_id,action,risk,schema_version,state,created_at,planning_expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'R2',1,'PLANNING',$13,$14)`,
		draft.ID, draft.ThreadID, draft.sourceOrdinal, draft.AfterOrdinal, actor.user, actor.generation, actor.session,
		record.ID, record.SnapshotSHA256[:], draft.requestedTarget, source.ID, draft.Action, draft.CreatedAt, draft.PlanningExpiresAt); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `INSERT INTO jarvis.action_draft_targets(draft_id,ordinal,device_id,display_name,
		platform,project_id,org_node_id,enrollment_id,enrollment_generation)
		SELECT $1,ordinal,device_id,display_name,platform,project_id,org_node_id,enrollment_id,enrollment_generation
		FROM jarvis.action_draft_targets WHERE draft_id=$2 RETURNING draft_id::text`, draft.ID, source.ID).Scan(&draft.ID); err != nil {
		return err
	}
	sha, err := hex.DecodeString(draft.AuthoritySHA256)
	if err != nil || len(sha) != 32 {
		return ErrOperationDenied
	}
	var frozen bool
	err = tx.QueryRowContext(ctx, `SELECT jarvis.freeze_action_draft_for_review($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		draft.ID, actor.session, record.ID, draft.Snapshot, draft.Proposal, sha, gate.generation, lease.stream,
		draft.ProposalExpiresAt).Scan(&frozen)
	if err != nil {
		return err
	}
	if !frozen {
		return ErrOperationConflict
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO jarvis.action_draft_receipts
		(draft_id,operation,actor_generation,idempotency_key,request_sha256,result_revision,code,action,operation_request_id)
		VALUES($1,'submit_review',$2,$3::text,$4,3,'AWAITING_APPROVAL',$5,$3::uuid)`,
		draft.ID, actor.generation, record.ID, record.SnapshotSHA256[:], draft.Action); err != nil {
		return err
	}
	draft.State, draft.Revision = "AWAITING_APPROVAL", 3
	if err := appendJarvisActionDraftEvent(ctx, tx, draft, actor.user, jarvisDraftDrafted, "REVIEW_SUBMITTED"); err != nil {
		return err
	}
	return transitionJarvisActionDraft(ctx, tx, &source, actor.user, "SUPERSEDED", "REVIEW_SUBMITTED")
}

func (a rebootOperationAdapter) enqueueControlledReboot(ctx context.Context, tx *sql.Tx, env operationEnvelope) error {
	spec, actor := env.Spec, env.Record.initiator
	in, err := readRebootOperationInput(spec)
	if err != nil {
		return err
	}
	draft, gate, lease, err := a.controlledMaterial(ctx, tx, actor, spec, in, &env.Record)
	if err != nil {
		return err
	}
	q, err := operationClock(ctx, tx)
	if err != nil {
		return err
	}
	digest, err := operationBrowserDigest(ctx, tx, actor)
	if err != nil {
		return err
	}
	var consumed bool
	reviewer := actor
	operation := "confirm"
	requestRef := ""
	if env.Record.snapshot.Policy.EffectiveMode == OperationDualReview {
		reviewer, operation, requestRef = env.Decider, "approve", env.RequestID
		if reviewer.user == "" || reviewer.user == actor.user || reviewer.session == "" {
			return ErrOperationSelfApproval
		}
		var id string
		if err := tx.QueryRowContext(ctx, `SELECT id::text FROM jarvis.action_drafts WHERE operation_request_id=$1
			AND risk='R2' AND operation_gate_generation=$2 AND operation_lease_generation=$3`,
			env.RequestID, gate.generation, lease.stream).Scan(&id); err != nil {
			return err
		}
		p := JarvisActionDraftPrincipal{UserID: actor.user, SessionID: actor.session, Generation: actor.generation, ExpiresAt: actor.expires}
		draft, err = readJarvisActionDraft(ctx, tx, p, spec.ThreadID, id, true, true)
		if err != nil {
			return err
		}
		if !validJarvisActionDraftOriginals(draft) || lease.enrollment != draft.Target.EnrollmentID ||
			!lease.generation.Equal(draft.Target.EnrollmentGeneration) || !q.Before(lease.until) {
			return ErrOperationDenied
		}
		draftSHA, err := hex.DecodeString(draft.SnapshotSHA256)
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT jarvis.consume_approved_action_draft($1,$2,$3,$4,$5,$6)`,
			draft.ID, env.RequestID, reviewer.session, env.SnapshotSHA256[:], draftSHA, q).Scan(&consumed); err != nil {
			return err
		}
		draft.Revision += 2
	} else {
		if err := transitionJarvisActionDraft(ctx, tx, &draft, actor.user, "CONFIRMING", "CONFIRMED"); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT jarvis.consume_action_draft($1,$2,$3)`, draft.ID, actor.session, q).Scan(&consumed); err != nil {
			return err
		}
		draft.Revision++
	}
	if !consumed {
		return ErrOperationConflict
	}
	job, err := handoffApprovedJarvisRecoveryTx(ctx, tx, draft, actor.user, reviewer.user, q)
	if err != nil {
		return err
	}
	dispatch, err := a.queueRecovery(ctx, tx, env.RequestID, job, actor, digest, q)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO jarvis.action_draft_receipts
		(draft_id,operation,actor_generation,idempotency_key,request_sha256,result_revision,code,action,
		 recovery_job_id,command_id,gate_generation,queued_at,dispatch_expires_at,operation_request_id)
		VALUES($1,$2,$3,$4,$5,$6,'DISPATCHED',$7,$8,$9,$10,$11,$12,NULLIF($13,'')::uuid)`,
		draft.ID, operation, reviewer.generation, env.RequestID, env.SnapshotSHA256[:], draft.Revision, draft.Action,
		job.ID, dispatch.CommandID, gate.generation, dispatch.QueuedAt, dispatch.ExpiresAt, requestRef); err != nil {
		return err
	}
	var reviewerID string
	if draft.Risk == "R2" {
		reviewerID = reviewer.user
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.action_draft_events
		(thread_id,draft_id,source_ordinal,actor_id,reviewer_id,snapshot_sha256,authority_sha256,from_state,to_state,
		reason_code,recovery_job_id,command_id,created_at)
		VALUES($1,$2,$3,$4,NULLIF($5,''),decode($6,'hex'),decode($7,'hex'),'CONFIRMING','DISPATCHED',
		'HANDOFF_COMMITTED',$8,$9,$10)`, draft.ThreadID, draft.ID, draft.sourceOrdinal, actor.user, reviewerID,
		draft.SnapshotSHA256, draft.AuthoritySHA256, job.ID, dispatch.CommandID, q)
	return err
}

func operationDraftKey(draftID, key string) string {
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte("deviceops.reboot.controlled:"+draftID+":"+key)).String()
}

func (s *PGStore) findDraftOperation(ctx context.Context, credential RBACManagementActor, threadID, draftID, key string,
	in rebootOperationInput) (JarvisDraftReceipt, bool, error) {
	out := JarvisDraftReceipt{DraftID: draftID}
	tx, err := beginDeviceEffectTx(ctx, s.db, sql.LevelReadCommitted)
	if err != nil {
		return out, false, err
	}
	defer tx.Rollback()
	actor, err := authenticateOperationActor(ctx, tx, credential)
	if err != nil {
		return out, false, ErrJarvisDraftSession
	}
	var id string
	err = tx.QueryRowContext(ctx, `SELECT r.request_id::text FROM ops.operation_receipts r
		JOIN ops.operation_requests op ON op.id=r.request_id
		WHERE r.actor_user_id=$1 AND r.verb='reboot.controlled' AND r.scope_key=$2 AND r.idempotency_key=$3
		  AND op.thread_id=$4 AND op.initiator_session_id=$5 AND op.initiator_generation=$6`,
		actor.user, draftID, key, threadID, actor.session, actor.generation).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return out, false, nil
	}
	if err != nil {
		return out, false, err
	}
	record, err := lockOperationRecord(ctx, tx, id)
	if err != nil {
		return out, false, err
	}
	spec := record.snapshot.Spec
	if err := checkOperationSource(ctx, tx, actor, spec); err != nil {
		return out, false, err
	}
	targets, err := readOperationTargets(ctx, tx, spec)
	if err != nil {
		return out, false, err
	}
	if _, err := operationAuthority(ctx, tx, actor, []string{"device.read", RBACActionDraftRead}, targets.devices, targets.org); err != nil {
		if errors.Is(err, ErrOperationDenied) {
			err = ErrJarvisAgentNotFound
		}
		return out, false, err
	}
	previous, err := readRebootOperationInput(spec)
	if err != nil {
		return out, false, err
	}
	if in != previous {
		return out, false, ErrJarvisDraftIdempotency
	}
	out.RequestID, out.Revision = record.ID, record.Revision
	switch record.State {
	case operationAwaitReview:
		out.State = "AWAITING_APPROVAL"
	case operationAwaitConfirm:
		out.State = "AWAITING_CONFIRMATION"
	default:
		err := tx.QueryRowContext(ctx, `SELECT f.draft_id::text,f.code,f.result_revision,f.recovery_job_id::text,
			f.command_id::text,f.gate_generation,f.queued_at,f.dispatch_expires_at
			FROM ops.operation_domain_bindings b JOIN jarvis.action_draft_receipts f ON f.command_id=b.recovery_command_id
			WHERE b.request_id=$1 AND b.kind='reboot' AND f.operation IN ('confirm','approve')`, id).
			Scan(&out.DraftID, &out.State, &out.Revision, &out.RecoveryJobID, &out.CommandID, &out.GateGeneration, &out.QueuedAt, &out.DispatchExpiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			out.State = record.State
		} else if err != nil {
			return out, false, err
		}
	}
	out.QueuedAt, out.DispatchExpiresAt = out.QueuedAt.UTC(), out.DispatchExpiresAt.UTC()
	return out, true, tx.Commit()
}

// PreviewJarvisDraftOperation computes the current operation mode for the
// already verified R1 original, without submitting or consuming it.
func (s *PGStore) PreviewJarvisDraftOperation(ctx context.Context, actor JarvisAgentActor, draft JarvisActionDraft) (OperationPreview, error) {
	var credential RBACManagementActor
	credential.ActorUserID = actor.UserID
	auth, err := hex.DecodeString(actor.SessionSHA)
	if err != nil || len(auth) != len(credential.SessionDigest) {
		return OperationPreview{}, ErrJarvisDraftSession
	}
	copy(credential.SessionDigest[:], auth)
	in := rebootOperationInput{ProposalSHA256: draft.ProposalSHA256, SnapshotSHA256: draft.SnapshotSHA256,
		Confirmation: strings.Repeat("1", 64)}
	raw, err := json.Marshal(in)
	if err != nil {
		return OperationPreview{}, err
	}
	wire := OperationInput{Verb: OperationControlledBoot, ObjectID: draft.ID, DeviceIDs: []string{draft.requestedTarget},
		Source: "agent_draft", ThreadID: draft.ThreadID, DraftID: draft.ID, Input: raw}
	if draft.sourceOrdinal != nil {
		wire.SourceOrdinal = *draft.sourceOrdinal
	}
	return s.PreviewOperation(ctx, credential, wire)
}

func (s *PGStore) submitJarvisDraftOperation(ctx context.Context, access JarvisActionDraftAccess,
	threadID, draftID string, req JarvisDraftConfirmation) (JarvisDraftReceipt, error) {
	var empty JarvisDraftReceipt
	if !canonicalAccountUUID(threadID) || !canonicalAccountUUID(draftID) || req.VerifyPreview == nil ||
		access.Authorize == nil || !setupHex(req.SnapshotSHA256, 64) || !setupHex(req.ProposalSHA256, 64) ||
		len(req.Key) == 0 || len(req.Key) > 128 {
		return empty, ErrJarvisAgentInvalid
	}
	auth, err := hex.DecodeString(access.Actor.SessionSHA)
	if err != nil || len(auth) != 32 {
		return empty, ErrJarvisDraftSession
	}
	var credential RBACManagementActor
	credential.ActorUserID = access.Actor.UserID
	copy(credential.SessionDigest[:], auth)
	in := rebootOperationInput{ProposalSHA256: req.ProposalSHA256, SnapshotSHA256: req.SnapshotSHA256,
		Confirmation: hex.EncodeToString(req.RequestSHA256[:])}
	key := operationDraftKey(draftID, req.Key)
	if out, found, err := s.findDraftOperation(ctx, credential, threadID, draftID, key, in); found || err != nil {
		return out, err
	}
	// Confirmation resolves only this user's exact Draft and masks lost
	// target authority. Collection-level admission returns a visible 403.
	access.Admit = nil
	draft, err := s.VerifyJarvisActionDraft(ctx, access, threadID, draftID, func(d JarvisActionDraft, now time.Time) error {
		if d.SnapshotSHA256 != req.SnapshotSHA256 || d.ProposalSHA256 != req.ProposalSHA256 {
			return ErrJarvisDraftStale
		}
		return req.VerifyPreview(d, now)
	})
	if err != nil {
		if out, found, readErr := s.findDraftOperation(ctx, credential, threadID, draftID, key, in); found || readErr != nil {
			return out, readErr
		}
		return empty, err
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return empty, err
	}
	spec := operationSpec{
		Verb: OperationControlledBoot, ObjectID: draftID, DeviceIDs: []string{draft.requestedTarget},
		Source: "agent_draft", ThreadID: threadID, DraftID: draftID, Input: raw,
	}
	if draft.sourceOrdinal != nil {
		spec.SourceOrdinal = *draft.sourceOrdinal
	}
	review := productionOperationReview(s)
	preview, err := review.preview(ctx, credential, spec)
	if err != nil {
		if out, found, readErr := s.findDraftOperation(ctx, credential, threadID, draftID, key, in); found || readErr != nil {
			return out, readErr
		}
		return empty, err
	}
	if req.ExpectedPolicyVersion != 0 && (preview.result.PolicyVersion != req.ExpectedPolicyVersion ||
		preview.authzVersion != req.ExpectedAuthzVersion) {
		return empty, ErrOperationConflict
	}
	if _, err := review.submit(ctx, credential, preview, key); err != nil {
		if out, found, readErr := s.findDraftOperation(ctx, credential, threadID, draftID, key, in); found || readErr != nil {
			return out, readErr
		}
		return empty, err
	}
	out, found, err := s.findDraftOperation(ctx, credential, threadID, draftID, key, in)
	if err == nil && !found {
		return empty, ErrOperationConflict
	}
	return out, err
}
