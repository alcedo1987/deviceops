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

func reviewedNativeRecoveryFixture(t *testing.T, ctx context.Context, pg *PGStore, user string, digest []byte, job JarvisRecovery) func() error {
	t.Helper()
	actor := RBACManagementActor{ActorUserID: user}
	copy(actor.SessionDigest[:], digest)
	raw, _ := json.Marshal(rebootOperationInput{ProposalSHA256: job.SHA256})
	in := OperationInput{Verb: OperationRebootRecovery, ObjectID: job.ID, Input: raw}
	proof, err := pg.PreviewOperation(ctx, actor, in)
	if err != nil {
		t.Fatal(err)
	}
	return func() error {
		out, err := pg.SubmitOperation(ctx, actor, proof.Proof.Input, proof.Proof, uuid.NewString())
		if err == nil && out.State != operationQueued {
			return fmt.Errorf("native recovery is %s", out.State)
		}
		return err
	}
}

func seedReviewedDomainCandidate(t *testing.T, db *sql.DB, user string, in OperationInput) OperationInput {
	t.Helper()
	candidate, err := json.Marshal(map[string]any{"operation_candidate": in})
	if err != nil {
		t.Fatal(err)
	}
	in.Source, in.ThreadID, in.SourceOrdinal = "agent_draft", uuid.NewString(), 1
	migrationExec(t, db, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha,next_ordinal)
		SELECT $1,id,created_at,gen_random_uuid(),sha256('fixture'::bytea),2 FROM iam.users WHERE id=$2`, in.ThreadID, user)
	migrationExec(t, db, `INSERT INTO jarvis.turns(id,thread_id,ordinal,request_id,request_sha256,turn_kind,status,result_payload,actor_authz_version,completed_at)
		VALUES(gen_random_uuid(),$1,1,gen_random_uuid(),sha256('fixture'::bytea),'ops_run','completed',$2::jsonb,1,clock_timestamp())`,
		in.ThreadID, string(candidate))
	return in
}

func publishReviewedMode(f operationLifecycleFixture, kind OperationKind, mode OperationMode) {
	policy := f.policy()
	for index, value := range policy.Defaults {
		if value.Kind == kind {
			policy.Defaults[index].Mode = mode
		}
	}
	f.publish(policy)
}

func assertOperationPendingBoundary(t *testing.T, db *sql.DB, r operationReceipt, duration time.Duration) {
	t.Helper()
	tx, err := db.BeginTx(t.Context(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	record, err := readOperationRecord(t.Context(), tx, r.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if d := r.ReviewExpiresAt.Sub(record.created); d < duration-time.Millisecond || d > duration {
		t.Fatalf("review duration %s want %s", d, duration)
	}
	if operationExpiry(record, r.ReviewExpiresAt.Add(-time.Microsecond)) != "" ||
		operationExpiry(record, r.ReviewExpiresAt) != "REVIEW_EXPIRED" {
		t.Fatal("review boundary must be exclusive")
	}
}

func authorizeReviewedMatrix(t *testing.T, ctx context.Context, pg *PGStore, mode OperationMode, actor, reviewer RBACManagementActor,
	r operationReceipt) operationReceipt {
	t.Helper()
	if mode == OperationDirect {
		if r.State != operationQueued {
			t.Fatalf("direct operation %+v", r)
		}
		return r
	}
	decision := OperationMutation{ExpectedRevision: r.Revision, SnapshotSHA256: r.SnapshotSHA256,
		IdempotencyKey: uuid.NewString(), Reason: "synthetic decision"}
	who, action := actor, "confirm"
	if mode == OperationDualReview {
		if r.State != operationAwaitReview {
			t.Fatalf("dual operation %+v", r)
		}
		if _, err := pg.MutateOperation(ctx, actor, r.ID, "approve", decision); !errors.Is(err, ErrOperationSelfApproval) {
			t.Fatalf("same actor decided own request: %v", err)
		}
		who, action = reviewer, "approve"
	} else if r.State != operationAwaitConfirm {
		t.Fatalf("self-confirmation operation %+v", r)
	}
	authorized, err := pg.MutateOperation(ctx, who, r.ID, action, decision)
	if err != nil || authorized.State != operationQueued {
		t.Fatalf("review did not queue %+v: %v", authorized, err)
	}
	return authorized
}

func testOperationReviewOTAEntryMatrix(t *testing.T) {
	f := newOperationLifecycleFixture(t)
	pg := f.review.pg
	principal := otaActorPG(t, f.db, "ota-entry-matrix-owner", otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate)
	checker := otaActorPG(t, f.db, "ota-entry-matrix-peer", otaActionRead)
	owner, reviewer := otaReviewFixtureActor(principal.ctx, principal.id), otaReviewFixtureActor(checker.ctx, checker.id)
	f.grant(owner.ActorUserID, "OTA agent proposal", RBACActionDraftCreate, RBACActionDraftConfirm)
	f.grant(reviewer.ActorUserID, "OTA reviewed decision", "operation.ota_upgrade.review.decide", RBACActionDraftApprove)
	migrationExec(t, f.db, `UPDATE iam.auth_tokens SET expires_at=clock_timestamp()+interval '4 hours' WHERE user_id=$1`, owner.ActorUserID)
	artifact := otaArtifactPGLifetime(t, pg, f.db, principal, 4*time.Hour)
	for _, mode := range []OperationMode{OperationDirect, OperationSelfConfirm, OperationDualReview} {
		publishReviewedMode(f, OperationOTA, mode)
		for _, source := range []string{"native", "agent_draft"} {
			t.Run(string(mode)+"/"+source, func(t *testing.T) {
				peer := otaBindPGDevice(t, f.db, "ota-matrix-"+string(mode)+"-"+source, artifact.Profile.ID, [32]byte{9})
				now := time.Now().UTC().Truncate(time.Millisecond)
				in := OTAJobInput{ArtifactID: artifact.ID, DeviceIDs: []string{peer.DeviceID}, WindowStart: now.Add(-time.Minute),
					WindowEnd: now.Add(3 * time.Hour), IANATimeZone: "UTC", BatchSize: 1}
				prior, err := pg.PreviewOTAJob(principal.ctx, principal.id, in)
				if err != nil {
					t.Fatal(err)
				}
				input := reviewedOTAStageInput(in, prior.PreviewDigest)
				if source == "agent_draft" {
					input = seedReviewedDomainCandidate(t, f.db, owner.ActorUserID, input)
					mismatched := input
					mismatched.SourceOrdinal = 2
					if _, err := pg.PreviewOperation(t.Context(), owner, mismatched); !errors.Is(err, ErrOperationDenied) {
						t.Fatalf("invalid turn: %v", err)
					}
				}
				proof, err := pg.PreviewOperation(t.Context(), owner, input)
				if err != nil || proof.Policy.EffectiveMode != mode {
					t.Fatalf("preview %+v %v", proof, err)
				}
				out, err := pg.SubmitOperation(t.Context(), owner, input, proof.Proof, uuid.NewString())
				if err != nil {
					t.Fatal(err)
				}
				if mode != OperationDirect {
					migrationAssert(t, f.db, "awaiting stage has no job or permit", `SELECT
						NOT EXISTS(SELECT FROM ops.operation_domain_bindings WHERE request_id=$1)
						AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1)`, out.ID)
					assertOperationPendingBoundary(t, f.db, out, operationReviewWindow(OperationOTA, mode))
				}
				authorizeReviewedMatrix(t, t.Context(), pg, mode, owner, reviewer, out)
				first, err := pg.ReserveOTACommand(t.Context(), peer)
				if err != nil || first.Action != OTAStage {
					t.Fatalf("reserve %+v %v", first, err)
				}
				if _, err := pg.ReserveOTACommand(t.Context(), peer); !errors.Is(err, ErrOTANotFound) {
					t.Fatalf("second reservation: %v", err)
				}
			})
		}
	}
	t.Run("count-only-eligible-and-freeze-exclusions", func(t *testing.T) {
		publishReviewedMode(f, OperationOTA, OperationSelfConfirm)
		now := time.Now().UTC().Truncate(time.Millisecond)
		in := OTAJobInput{ArtifactID: artifact.ID, WindowStart: now.Add(-time.Minute),
			WindowEnd: now.Add(3 * time.Hour), IANATimeZone: "UTC", BatchSize: 1}
		for i := 0; i < 5; i++ {
			id := fmt.Sprintf("ota-eligible-count-%d", i)
			otaBindPGDevice(t, f.db, id, artifact.Profile.ID, [32]byte{11})
			in.DeviceIDs = append(in.DeviceIDs, id)
		}
		excluded := in.DeviceIDs[4]
		migrationExec(t, f.db, `UPDATE fleet.devices SET status='offline' WHERE id=$1`, excluded)
		prior, err := pg.PreviewOTAJob(principal.ctx, principal.id, in)
		if err != nil {
			t.Fatal(err)
		}
		input := reviewedOTAStageInput(in, prior.PreviewDigest)
		input = seedReviewedDomainCandidate(t, f.db, owner.ActorUserID, input)
		proof, err := pg.PreviewOperation(t.Context(), owner, input)
		if err != nil || proof.Policy.TargetCount != 4 || proof.Policy.EffectiveMode != OperationSelfConfirm ||
			len(proof.OTAExcluded) != 1 || proof.OTAExcluded[0].DeviceID != excluded {
			t.Fatalf("eligible preview %+v %v", proof, err)
		}
		migrationExec(t, f.db, `UPDATE fleet.devices SET status='online' WHERE id=$1`, excluded)
		if _, err := pg.SubmitOperation(t.Context(), owner, input, proof.Proof, uuid.NewString()); !errors.Is(err, ErrOperationTarget) {
			t.Fatalf("stage accepted drift of previously excluded target: %v", err)
		}
		// A fresh preview without the earlier legacy domain digest reflects the
		// authoritative now-eligible fifth target and raises the whole request.
		fresh := reviewedOTAStageInput(in, prior.PreviewDigest)
		raw, _ := json.Marshal(OTAOperationInput{FileID: artifact.ID, WindowStart: in.WindowStart.Format(time.RFC3339Nano),
			WindowEnd: in.WindowEnd.Format(time.RFC3339Nano), IANATimeZone: in.IANATimeZone, BatchSize: in.BatchSize})
		fresh.Input = raw
		p, err := pg.PreviewOperation(t.Context(), owner, fresh)
		if err != nil || p.Policy.TargetCount != 5 || p.Policy.EffectiveMode != OperationDualReview {
			t.Fatalf("eligible five preview %+v %v", p, err)
		}
		migrationExec(t, f.db, `UPDATE fleet.devices SET status='offline' WHERE id=$1`, excluded)
		out, err := pg.SubmitOperation(t.Context(), owner, input, proof.Proof, uuid.NewString())
		if err != nil || out.State != operationAwaitConfirm {
			t.Fatalf("submit eligible subset %+v %v", out, err)
		}
		authorizeReviewedMatrix(t, t.Context(), pg, OperationSelfConfirm, owner, reviewer, out)
		migrationAssert(t, f.db, "only the reviewed eligible subset gets targets and permits", `SELECT
			(SELECT target_count FROM ops.operation_requests WHERE id=$1)=4
			AND (SELECT count(*) FROM ops.operation_targets WHERE request_id=$1)=4
			AND (SELECT count(*) FROM ops.operation_permits WHERE request_id=$1)=4
			AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1 AND device_id=$2)`, out.ID, excluded)
	})
}

func testOperationReviewConfigEntryMatrix(t *testing.T) {
	f := newOperationLifecycleFixture(t)
	st := f.review.pg
	principal := seedConfigWriter(t, f.db, "config-entry-matrix-owner")
	peer := seedConfigActor(t, f.db, "config-entry-matrix-peer", "viewer", ScopeRestricted)
	owner, reviewer := configTestOperationActor(principal), configTestOperationActor(peer)
	f.grant(owner.ActorUserID, "configuration agent proposal", "operation.config_file_deploy.draft.create", RBACActionDraftCreate, RBACActionDraftConfirm)
	f.grant(reviewer.ActorUserID, "configuration reviewed decision", "device.read", "operation.config_file_deploy.review.decide", RBACActionDraftApprove)
	migrationExec(t, f.db, `UPDATE iam.auth_tokens SET expires_at=clock_timestamp()+interval '1 hour' WHERE user_id=$1`, owner.ActorUserID)
	const deviceID = "config-matrix-fixture"
	spec := configReviewedBusinessFixture(t, st, f.db, principal, deviceID)
	for _, mode := range []OperationMode{OperationDirect, OperationSelfConfirm, OperationDualReview} {
		publishReviewedMode(f, OperationConfig, mode)
		for _, source := range []string{"native", "agent_draft"} {
			t.Run(string(mode)+"/"+source, func(t *testing.T) {
				preview, err := st.CreateTerminalConfigPreview(t.Context(), principal, spec)
				if err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(ConfigOperationInput{PreviewSHA256: hex.EncodeToString(preview.RequestSHA256), Reason: "synthetic config review"})
				in := OperationInput{Verb: OperationConfigConfirm, ObjectID: preview.ID, DeviceIDs: []string{deviceID}, Input: raw}
				if source == "agent_draft" {
					in = seedReviewedDomainCandidate(t, f.db, owner.ActorUserID, in)
					mismatched := in
					mismatched.Input, _ = json.Marshal(ConfigOperationInput{PreviewSHA256: hex.EncodeToString(preview.RequestSHA256), Reason: "different review intent"})
					if _, err := st.PreviewOperation(t.Context(), owner, mismatched); !errors.Is(err, ErrOperationDenied) {
						t.Fatalf("mismatched turn: %v", err)
					}
				}
				p, err := st.PreviewOperation(t.Context(), owner, in)
				if err != nil || p.Policy.EffectiveMode != mode {
					t.Fatalf("config preview %+v %v", p, err)
				}
				fresh := configTestProof(t, st, preview, deviceID)
				ctx := WithTerminalConfigReviewEvidence(t.Context(), []TerminalConfigReviewObservation{fresh}, "", configTestArtifact)
				r, err := st.SubmitOperation(ctx, owner, in, p.Proof, uuid.NewString())
				if err != nil {
					t.Fatal(err)
				}
				if mode == OperationDualReview {
					assertOperationPendingBoundary(t, f.db, r, 30*time.Minute)
				}
				if mode != OperationDirect {
					migrationAssert(t, f.db, "pending config did not consume preview or reserve", `SELECT
						(SELECT used_at IS NULL FROM ops.terminal_config_previews WHERE id=$2)
						AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1)`, r.ID, preview.ID)
				}
				authorizeReviewedMatrix(t, ctx, st, mode, owner, reviewer, r)
				ctx = WithTerminalConfigReviewEvidence(t.Context(), []TerminalConfigReviewObservation{fresh}, deviceID, nil)
				generation := uuid.NewString()
				attempt, err := st.ReserveTerminalConfigAttempt(ctx, deviceID, generation, true,
					func(context.Context, *sql.Tx, TerminalConfigDispatch) error { return nil })
				if err != nil || attempt == nil {
					t.Fatalf("config reservation %+v %v", attempt, err)
				}
				if err := st.FinishTerminalConfigAttempt(ctx, deviceID, generation, attempt.Attempt.CommandID, "blocked"); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
	t.Run("approval-closes-stale-baseline-before-deadline", func(t *testing.T) {
		publishReviewedMode(f, OperationConfig, OperationDualReview)
		preview, err := st.CreateTerminalConfigPreview(t.Context(), principal, spec)
		if err != nil {
			t.Fatal(err)
		}
		request := configConfirmRequest(preview)
		out, err := st.SubmitTerminalConfigNativeGesture(t.Context(), owner, request)
		if err != nil || out.State != operationAwaitReview || !time.Now().Before(out.ReviewExpiresAt) {
			t.Fatalf("unexpired review %+v %v", out, err)
		}
		proof := configTestProof(t, st, preview, deviceID)
		proof.BaselineSHA256[0] ^= 0xff
		ctx := WithTerminalConfigReviewEvidence(t.Context(), []TerminalConfigReviewObservation{proof}, "", configTestArtifact)
		out, err = st.MutateOperation(ctx, reviewer, out.ID, "approve", OperationMutation{ExpectedRevision: out.Revision,
			SnapshotSHA256: out.SnapshotSHA256, IdempotencyKey: uuid.NewString(), Reason: "synthetic baseline drift"})
		if err != nil || out.State != operationInvalidated || out.ReasonCode != "BASELINE_STALE" {
			t.Fatalf("fresh observation with baseline drift %+v %v", out, err)
		}
		migrationAssert(t, f.db, "drift creates no decision, task or permit", `SELECT
			NOT EXISTS(SELECT FROM ops.operation_decisions WHERE request_id=$1)
			AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1)
			AND NOT EXISTS(SELECT FROM ops.terminal_config_tasks WHERE origin_preview_id=$2)
			AND (SELECT used_at IS NULL FROM ops.terminal_config_previews WHERE id=$2)`, out.ID, preview.ID)
	})
}
