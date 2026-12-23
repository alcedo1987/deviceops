//go:build integration

package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

func otaReviewFixtureActor(ctx context.Context, user string) RBACManagementActor {
	token, _ := ctx.Value(otaDashboardSessionKey{}).(string)
	raw, _ := hex.DecodeString(token)
	var actor RBACManagementActor
	actor.ActorUserID = user
	copy(actor.SessionDigest[:], raw)
	return actor
}

func reviewedOTAStageInput(in OTAJobInput, digest [32]byte) OperationInput {
	raw, _ := json.Marshal(OTAOperationInput{FileID: in.ArtifactID, WindowStart: in.WindowStart.Format(time.RFC3339Nano),
		WindowEnd: in.WindowEnd.Format(time.RFC3339Nano), IANATimeZone: in.IANATimeZone, BatchSize: in.BatchSize,
		PreviewSHA256: hex.EncodeToString(digest[:])})
	return OperationInput{Verb: OperationOTAStage, ObjectID: in.ArtifactID, DeviceIDs: in.DeviceIDs, Input: raw}
}

func createReviewedOTAJob(st *PGStore, ctx context.Context, user string, in OTAJobInput, digest [32]byte, key string) (OTAJob, error) {
	actor := otaReviewFixtureActor(ctx, user)
	input := reviewedOTAStageInput(in, digest)
	preview, err := st.PreviewOperation(ctx, actor, input)
	if err != nil {
		return OTAJob{}, err
	}
	r, err := st.SubmitOperation(ctx, actor, input, preview.Proof, key)
	if err != nil {
		return OTAJob{}, err
	}
	if r.State == operationAwaitConfirm {
		r, err = st.MutateOperation(ctx, actor, r.ID, "confirm", OperationMutation{ExpectedRevision: r.Revision,
			SnapshotSHA256: r.SnapshotSHA256, IdempotencyKey: key, Reason: "SYNTHETIC_TEST"})
	}
	if err != nil || r.State != operationQueued && r.State != operationInProgress {
		return OTAJob{}, fmt.Errorf("stage review not queued (%s): %w", r.State, err)
	}
	var id string
	err = st.db.QueryRowContext(ctx, `SELECT ota_job_id::text FROM ops.operation_domain_bindings WHERE request_id=$1 AND ota_job_id IS NOT NULL`,
		r.ID).Scan(&id)
	if err != nil {
		return OTAJob{}, err
	}
	return st.ReadOTAJob(ctx, user, id)
}

func requestReviewedOTAPhase(st *PGStore, ctx context.Context, user, job string, in OTAPhaseRequest) (OTAApproval, error) {
	actor := otaReviewFixtureActor(ctx, user)
	raw, _ := json.Marshal(OTAOperationInput{AttemptID: in.AttemptID, ExpectedVersion: in.ExpectedJobVersion, Reason: in.Reason})
	op := OperationInput{Verb: otaOperationVerb(in.Phase), ObjectID: job, Input: raw}
	proof, err := st.PreviewOperation(ctx, actor, op)
	if err != nil {
		return OTAApproval{}, err
	}
	out, err := st.SubmitOperation(ctx, actor, op, proof.Proof, in.IdempotencyKey)
	if err != nil || out.State != operationAwaitReview {
		return OTAApproval{}, fmt.Errorf("missing mandatory stage review: %w", err)
	}
	return otaTx(ctx, st, true, func(ctx context.Context, tx *sql.Tx) (OTAApproval, error) {
		id, err := otaBoundApproval(ctx, tx, out.ID)
		if err != nil {
			return OTAApproval{}, err
		}
		row, _, _, _, _, _, err := otaLoadApproval(ctx, tx, id, false)
		return row, err
	})
}

func approveReviewedOTAPhase(st *PGStore, ctx context.Context, user, job, approval string, in OTAApprovalInput) (OTAApproval, error) {
	actor := otaReviewFixtureActor(ctx, user)
	id, verb, err := st.OTAOperationRequestForApproval(ctx, actor, job, approval)
	if err != nil {
		if errors.Is(err, ErrOperationSelfApproval) {
			return OTAApproval{}, ErrOTAForbidden
		}
		if errors.Is(err, ErrOperationDenied) || errors.Is(err, ErrOperationTarget) {
			return OTAApproval{}, ErrOTANotFound
		}
		return OTAApproval{}, err
	}
	tx, err := st.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return OTAApproval{}, err
	}
	r, err := readOperationRecord(ctx, tx, id, false)
	tx.Rollback()
	if err != nil {
		return OTAApproval{}, err
	}
	_, err = st.MutateOperation(ctx, actor, id, "approve", OperationMutation{ExpectedRevision: r.Revision,
		SnapshotSHA256: r.SnapshotSHA256, IdempotencyKey: in.IdempotencyKey, Reason: in.Reason, Verb: verb})
	if err != nil {
		return OTAApproval{}, err
	}
	return otaTx(ctx, st, true, func(ctx context.Context, tx *sql.Tx) (OTAApproval, error) {
		row, _, _, _, _, _, err := otaLoadApproval(ctx, tx, approval, false)
		return row, err
	})
}

func TestOperationReviewOTAStageSoDPG(t *testing.T) {
	t.Run("stage-entry-matrix", testOperationReviewOTAEntryMatrix)
	db := openVersionedPostgresFixture(t)
	ctx := t.Context()
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	requester := otaActorPG(t, db, "review-ota-requester", otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate)
	st := NewPGStore(db)
	file := otaArtifactPG(t, st, db, requester)
	peer := otaBindPGDevice(t, db, "review-ota-device", file.Profile.ID, [32]byte{8})
	now := time.Now().UTC().Truncate(time.Millisecond)
	in := OTAJobInput{ArtifactID: file.ID, DeviceIDs: []string{peer.DeviceID}, WindowStart: now.Add(-time.Minute),
		WindowEnd: now.Add(3 * time.Minute), IANATimeZone: "UTC", BatchSize: 1}
	legacy, err := st.PreviewOTAJob(requester.ctx, requester.id, in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateOTAJob(requester.ctx, requester.id, in, legacy.PreviewDigest, uuid.NewString()); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("old store entry got %v", err)
	}
	actor := otaReviewFixtureActor(requester.ctx, requester.id)
	input := reviewedOTAStageInput(in, legacy.PreviewDigest)
	preview, err := st.PreviewOperation(ctx, actor, input)
	if err != nil || preview.Policy.EffectiveMode != OperationSelfConfirm {
		t.Fatalf("preview %+v: %v", preview, err)
	}
	idem := uuid.NewString()
	out, err := st.SubmitOperation(ctx, actor, input, preview.Proof, idem)
	if err != nil || out.State != operationAwaitConfirm {
		t.Fatalf("submit %+v: %v", out, err)
	}
	migrationAssert(t, db, "STAGE has no domain effect before confirmation", `SELECT
		NOT EXISTS(SELECT FROM delivery.terminal_ota_jobs)
		AND NOT EXISTS(SELECT FROM delivery.terminal_ota_outbox)
		AND NOT EXISTS(SELECT FROM ops.operation_permits)`)
	out, err = st.MutateOperation(ctx, actor, out.ID, "confirm", OperationMutation{ExpectedRevision: out.Revision, SnapshotSHA256: out.SnapshotSHA256,
		IdempotencyKey: idem, Reason: "SYNTHETIC_TEST"})
	if err != nil || out.State != operationQueued {
		t.Fatalf("confirm %+v: %v", out, err)
	}
	stage, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || stage.Action != OTAStage {
		t.Fatalf("stage %+v: %v", stage, err)
	}
	if _, err = st.ReserveOTACommand(ctx, peer); !errors.Is(err, ErrOTANotFound) {
		t.Fatalf("repeated reserve %v", err)
	}
	migrationAssert(t, db, "exactly one stage reservation", `SELECT
		(SELECT count(*) FROM delivery.terminal_ota_attempts)=1 AND (SELECT count(*) FROM delivery.terminal_ota_outbox)=1
		AND (SELECT count(*) FROM ops.operation_permits WHERE state='claimed')=1`)
}

func TestOperationReviewOTAPhaseAuthorityIsolationPG(t *testing.T) {
	for _, phase := range []string{OTAApply, OTAReboot} {
		t.Run(phase+"/unrelated_rbac_changes", func(t *testing.T) {
			f := newOTAPhaseAuthorityFixture(t, phase)
			other := otaActorPG(t, f.db, "ota-unrelated-authority", otaActionRead)
			changeUnrelated := func(disabled bool) {
				t.Helper()
				var before int64
				if err := f.db.QueryRowContext(t.Context(), `SELECT authz_version FROM iam.rbac_authority WHERE id=1`).Scan(&before); err != nil {
					t.Fatal(err)
				}
				if err := f.store.SetUserRBACDisabled(t.Context(), other.id, disabled); err != nil {
					t.Fatal(err)
				}
				migrationAssert(t, f.db, "unrelated principal advanced global authority", `SELECT authz_version=$1+1 FROM iam.rbac_authority WHERE id=1`, before)
			}
			changeUnrelated(true)
			if out := f.approve(t); out.State != operationQueued {
				t.Fatalf("unrelated change invalidated pending operation: %+v", out)
			}
			changeUnrelated(false)
			command := f.reserve(t)
			changeUnrelated(true)
			grant, err := f.store.ClaimOTAStep(t.Context(), f.peer, otaAuthorityClaim(command))
			if err != nil || grant.Serial == "" || grant.CommandID != command.ID {
				t.Fatalf("unrelated change prevented irreversible claim: %+v, %v", grant, err)
			}
			migrationAssert(t, f.db, "unrelated changes preserve domain approval and operation permit", `SELECT
				EXISTS(SELECT FROM delivery.terminal_ota_step_grants WHERE command_id=$1 AND approval_id=$2)
				AND EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$3 AND state='claimed')`, command.ID, f.approval.ID, f.requestID)
		})
		t.Run(phase+"/requester_grant_revoked", func(t *testing.T) {
			f := newOTAPhaseAuthorityFixture(t, phase)
			frozen := f.pendingView(t)
			f.changeRequesterGrant(t, false)
			reviewer := otaReviewFixtureActor(f.reviewer.ctx, f.reviewer.id)
			if view, err := f.store.ReadOperation(t.Context(), reviewer, f.requestID, ""); !errors.Is(err, ErrOperationTarget) || view.Full {
				t.Fatalf("revoked requester left stale frozen detail visible: %+v, %v", view, err)
			}
			// Preserve the stale-request write regression independently of the
			// UI projection. The reviewer obtained this proof before revocation.
			if out := f.approveFrozen(t, frozen); out.State != operationInvalidated || out.ReasonCode != "ACTOR_AUTHORITY_CHANGED" {
				t.Fatalf("revoked requester grant did not invalidate pending operation: %+v", out)
			}
			migrationAssert(t, f.db, "revoked requester grant leaves no approval, command or permit", `SELECT
				EXISTS(SELECT FROM delivery.terminal_ota_approvals WHERE approval_id=$1 AND approved_at IS NULL)
				AND NOT EXISTS(SELECT FROM delivery.terminal_ota_outbox WHERE approval_id=$1)
				AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$2)`, f.approval.ID, f.requestID)
		})
		t.Run(phase+"/requester_grant_replaced", func(t *testing.T) {
			f := newOTAPhaseAuthorityFixture(t, phase)
			if out := f.approve(t); out.State != operationQueued {
				t.Fatalf("approval did not queue operation: %+v", out)
			}
			command := f.reserve(t)
			f.changeRequesterGrant(t, true)
			grant, err := f.store.ClaimOTAStep(t.Context(), f.peer, otaAuthorityClaim(command))
			if !errors.Is(err, ErrOTAConflict) || grant.Serial != "" {
				t.Fatalf("replacement grant authorized stale intent: %+v, %v", grant, err)
			}
			migrationAssert(t, f.db, "replacement grant closes intent without irreversible claim", `SELECT
				EXISTS(SELECT FROM ops.operation_requests WHERE id=$1 AND state='invalidated' AND reason_code='ACTOR_AUTHORITY_CHANGED')
				AND EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1 AND state='cancelled')
				AND EXISTS(SELECT FROM delivery.terminal_ota_outbox WHERE command_id=$2 AND closed_at IS NOT NULL)
				AND NOT EXISTS(SELECT FROM delivery.terminal_ota_step_grants WHERE command_id=$2)`, f.requestID, command.ID)
		})
	}
}

type otaPhaseAuthorityFixture struct {
	db                  *sql.DB
	store               *PGStore
	requester, reviewer otaTestActor
	peer                OTADevicePeer
	approval            OTAApproval
	requestID           string
	verb                OperationVerb
}

func newOTAPhaseAuthorityFixture(t *testing.T, phase string) otaPhaseAuthorityFixture {
	t.Helper()
	db, ctx := openVersionedPostgresFixture(t), t.Context()
	seedStep4ManagementAdmin(t, db)
	requester := otaActorPG(t, db, "ota-authority-requester", otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate,
		otaActionFor(OTAApply, "request"), otaActionFor(OTAReboot, "request"))
	reviewer := otaActorPG(t, db, "ota-authority-reviewer", otaActionRead, otaActionFor(OTAApply, "approve"), otaActionFor(OTAReboot, "approve"))
	st := NewPGStore(db)
	file := otaArtifactPGProfile(t, st, db, requester, 5*time.Minute, phase == OTAReboot)
	peer := otaBindPGDevice(t, db, "ota-authority-fixture", file.Profile.ID, [32]byte{7})
	now := time.Now().UTC().Truncate(time.Millisecond)
	in := OTAJobInput{ArtifactID: file.ID, DeviceIDs: []string{peer.DeviceID}, WindowStart: now.Add(-time.Minute),
		WindowEnd: now.Add(3 * time.Minute), IANATimeZone: "UTC", BatchSize: 1}
	preview, err := st.PreviewOTAJob(requester.ctx, requester.id, in)
	if err != nil {
		t.Fatal(err)
	}
	job, err := createReviewedOTAJob(st, requester.ctx, requester.id, in, preview.PreviewDigest, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	stage, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || stage.Action != OTAStage {
		t.Fatalf("reserve staged prerequisite: %+v, %v", stage, err)
	}
	record := func(command OTACommand, outcome string) {
		t.Helper()
		receipt := OTAReceipt{Command: command, Sequence: 1, Outcome: outcome, Reason: "OK", ObservedAt: time.Now().UTC()}
		if dup, err := st.RecordOTAReceipt(ctx, peer, receipt); err != nil || dup {
			t.Fatalf("%s prerequisite receipt: duplicate=%v, err=%v", command.Action, dup, err)
		}
	}
	record(stage, "STAGED")
	request := func(action string) otaPhaseAuthorityFixture {
		t.Helper()
		current, err := st.ReadOTAJob(requester.ctx, requester.id, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		approval, err := requestReviewedOTAPhase(st, requester.ctx, requester.id, job.ID, OTAPhaseRequest{
			ExpectedJobVersion: current.RowVersion, AttemptID: stage.AttemptID, Phase: action, Reason: "MAINTENANCE_CHANGE", IdempotencyKey: uuid.NewString()})
		if err != nil {
			t.Fatal(err)
		}
		id, verb, err := st.OTAOperationRequestForApproval(ctx, otaReviewFixtureActor(reviewer.ctx, reviewer.id), job.ID, approval.ID)
		if err != nil {
			t.Fatal(err)
		}
		return otaPhaseAuthorityFixture{db: db, store: st, requester: requester, reviewer: reviewer, peer: peer, approval: approval, requestID: id, verb: verb}
	}
	if phase == OTAReboot {
		apply := request(OTAApply)
		if out := apply.approve(t); out.State != operationQueued {
			t.Fatalf("apply prerequisite did not queue: %+v", out)
		}
		command := apply.reserve(t)
		if grant, err := st.ClaimOTAStep(ctx, peer, otaAuthorityClaim(command)); err != nil || grant.Serial == "" {
			t.Fatalf("apply prerequisite claim: %+v, %v", grant, err)
		}
		record(command, "APPLIED_PENDING_REBOOT")
	}
	return request(phase)
}

func (f otaPhaseAuthorityFixture) approve(t *testing.T) OperationReceipt {
	t.Helper()
	return f.approveFrozen(t, f.pendingView(t))
}

func (f otaPhaseAuthorityFixture) pendingView(t *testing.T) OperationView {
	t.Helper()
	actor := otaReviewFixtureActor(f.reviewer.ctx, f.reviewer.id)
	view, err := f.store.ReadOperation(t.Context(), actor, f.requestID, "")
	if err != nil || view.Receipt.State != operationAwaitReview || !view.Full {
		t.Fatalf("read pending request: %+v, %v", view, err)
	}
	return view
}

func (f otaPhaseAuthorityFixture) approveFrozen(t *testing.T, view OperationView) OperationReceipt {
	t.Helper()
	actor := otaReviewFixtureActor(f.reviewer.ctx, f.reviewer.id)
	out, err := f.store.MutateOperation(t.Context(), actor, f.requestID, "approve", OperationMutation{
		ExpectedRevision: view.Receipt.Revision, SnapshotSHA256: view.Receipt.SnapshotSHA256, IdempotencyKey: uuid.NewString(),
		Reason: "MAINTENANCE_CHANGE", Verb: f.verb})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f otaPhaseAuthorityFixture) reserve(t *testing.T) OTACommand {
	t.Helper()
	command, err := f.store.ReserveOTACommand(t.Context(), f.peer)
	if err != nil || command.Action != f.approval.Phase {
		t.Fatalf("reserve %s intent: %+v, %v", f.approval.Phase, command, err)
	}
	return command
}

func otaAuthorityClaim(command OTACommand) OTAClaim {
	return OTAClaim{CommandID: command.ID, AttemptID: command.AttemptID, Action: command.Action, LeaseEpoch: command.LeaseEpoch,
		BindingSHA256: command.BindingSHA256, Challenge: command.Challenge}
}

func (f otaPhaseAuthorityFixture) changeRequesterGrant(t *testing.T, restore bool) {
	t.Helper()
	ctx, action := t.Context(), otaActionFor(f.approval.Phase, "request")
	if err := withRBACMutation(ctx, f.db, func(tx *sql.Tx) error {
		var role, generation string
		if err := tx.QueryRowContext(ctx, `DELETE FROM iam.rbac_role_actions a USING iam.rbac_bindings b
			WHERE a.role_id=b.role_id AND b.user_id=$1 AND a.action=$2 RETURNING a.role_id::text,a.grant_generation::text`,
			f.requester.id, action).Scan(&role, &generation); err != nil {
			return err
		}
		if restore {
			var replacement string
			if err := tx.QueryRowContext(ctx, `INSERT INTO iam.rbac_role_actions(role_id,action) VALUES($1,$2) RETURNING grant_generation::text`,
				role, action).Scan(&replacement); err != nil {
				return err
			}
			if replacement == generation {
				return fmt.Errorf("restored grant kept the same generation")
			}
		}
		return bumpRBACVersion(ctx, tx)
	}); err != nil {
		t.Fatal(err)
	}
}
