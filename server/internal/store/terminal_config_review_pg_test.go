//go:build integration

package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
)

func configTestProof(t *testing.T, s *PGStore, preview TerminalConfigPreview, device string) TerminalConfigReviewObservation {
	t.Helper()
	proof, err := s.TerminalConfigObservationEnrollment(t.Context(), preview.ID, device)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range preview.Spec.Targets {
		if target.DeviceID == device {
			copy(proof.BaselineSHA256[:], target.BaselineSHA256)
		}
	}
	proof.ObservedAt = time.Now().UTC()
	return proof
}

// Domain store fixture only. The managed carrier tests authenticate the
// actual observation separately with their dedicated loopback mTLS harness.
func configTestArtifact(_ *File, _ string) error { return nil }

func configTestOperationActor(in TerminalConfigActor) RBACManagementActor {
	a := RBACManagementActor{ActorUserID: in.UserID}
	copy(a.SessionDigest[:], in.SessionDigest)
	return a
}

func TestOperationReviewConfigBusinessPG(t *testing.T) {
	t.Run("business-entry-matrix", testOperationReviewConfigEntryMatrix)
	f := newOperationLifecycleFixture(t)
	st := NewPGStore(f.db)
	requester := seedConfigWriter(t, f.db, "review-config-requester")
	reviewer := seedConfigActor(t, f.db, "review-config-reviewer", "viewer", ScopeRestricted)
	grantFixtureGlobalActions(t, f.db, requester.UserID, "operation.config_file_deploy.draft.create")
	grantFixtureGlobalActions(t, f.db, reviewer.UserID, "device.read", "operation.config_file_deploy.review.decide")
	const deviceID = "config-review-fixture"
	spec := configReviewedBusinessFixture(t, st, f.db, requester, deviceID)
	const skippedID = "config-review-unavailable"
	seedConfigDevice(t, f.db, skippedID)
	spec.Targets = append(spec.Targets, TerminalConfigPreviewTarget{DeviceID: skippedID, Platform: "linux",
		State: "SKIPPED_UNSUPPORTED", Reason: "capability_unavailable"})
	p := f.policy()
	for i := range p.Defaults {
		if p.Defaults[i].Kind == OperationConfig {
			p.Defaults[i].Mode = OperationDualReview
		}
	}
	f.publish(p)
	// Keep the initiator's synthetic session alive for the full review window.
	migrationExec(t, f.db, `UPDATE iam.auth_tokens SET expires_at=clock_timestamp()+interval '1 hour' WHERE user_id=$1`, requester.UserID)
	preview, err := st.CreateTerminalConfigPreview(t.Context(), requester, spec)
	if err != nil {
		t.Fatal(err)
	}
	// Seed a historical copy at its original five-minute cutoff. The
	// bounded wait below proves consumption uses the renewed review window.
	shortEnd := time.Now().UTC().Add(2 * time.Second)
	preview, err = scanConfigPreview(f.db.QueryRowContext(t.Context(), `INSERT INTO ops.terminal_config_previews
		(id,actor_id,session_digest,request_sha256,snapshot,created_at,expires_at)
		SELECT $3,actor_id,session_digest,request_sha256,snapshot,$2::timestamptz-interval '5 minutes',$2
		FROM ops.terminal_config_previews WHERE id=$1 RETURNING `+configPreviewColumns,
		preview.ID, shortEnd, uuid.NewString()))
	if err != nil {
		t.Fatal(err)
	}
	input := configConfirmRequest(preview)
	if _, err := st.ConfirmTerminalConfigPreview(t.Context(), requester, input); !errors.Is(err, ErrOperationDenied) {
		t.Fatalf("old business confirmation reached domain: %v", err)
	}
	first, err := st.SubmitTerminalConfigNativeGesture(t.Context(), configTestOperationActor(requester), input)
	if err != nil || first.State != operationAwaitReview {
		t.Fatalf("first submit %+v %v", first, err)
	}
	migrationAssert(t, f.db, "C-2 extends only the bound preview and performs no writes before review", `SELECT
		p.operation_request_id=r.id AND p.used_at IS NULL AND p.expires_at=r.review_expires_at
		AND p.expires_at>p.created_at+interval '5 minutes' AND p.expires_at<=r.created_at+interval '30 minutes'
		AND NOT EXISTS(SELECT FROM ops.terminal_config_tasks)
		AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=r.id)
		FROM ops.terminal_config_previews p JOIN ops.operation_requests r ON r.id=$2 WHERE p.id=$1`, preview.ID, first.ID)
	authorized, err := st.ReadOperationTargets(t.Context(), configTestOperationActor(requester), first.ID, "")
	if err != nil || !authorized.Full || len(authorized.TargetChanges) != 2 {
		t.Fatalf("failed to read frozen C-2 target evidence: %+v %v", authorized, err)
	}
	want := OperationTargetChange{DeviceID: deviceID, State: "eligible",
		BaselineSHA256: hex.EncodeToString(spec.Targets[0].BaselineSHA256),
		TargetSHA256:   hex.EncodeToString(spec.Targets[0].TargetSHA256)}
	skip := OperationTargetChange{DeviceID: skippedID, State: "skipped_unsupported", ReasonCode: "capability_unavailable"}
	if authorized.TargetChanges[deviceID] != want || authorized.TargetChanges[skippedID] != skip {
		t.Fatalf("unexpected frozen per-target evidence: %+v", authorized.TargetChanges)
	}
	masked, err := st.ReadOperationTargets(t.Context(), configTestOperationActor(reviewer), first.ID, "")
	if err != nil || !masked.Full || len(masked.TargetChanges) != 2 {
		t.Fatalf("reviewer did not receive authorized scope: %+v %v", masked, err)
	}
	if row := masked.TargetChanges[deviceID]; row.State != "eligible" || row.BaselineSHA256 != "" || row.TargetSHA256 != "" {
		t.Fatalf("reviewer without file.read received restricted comparison: %+v", row)
	}
	in := OperationMutation{ExpectedRevision: first.Revision, SnapshotSHA256: first.SnapshotSHA256,
		IdempotencyKey: uuid.NewString(), Reason: "synthetic business review"}
	if _, err := st.MutateOperation(t.Context(), configTestOperationActor(requester), first.ID, "approve", in); !errors.Is(err, ErrOperationSelfApproval) {
		t.Fatalf("same-subject approve %v", err)
	}
	select {
	case <-time.After(time.Until(shortEnd.Add(time.Millisecond))):
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	proof := configTestProof(t, st, preview, deviceID)
	ctx := WithTerminalConfigReviewEvidence(t.Context(), []TerminalConfigReviewObservation{proof}, "", configTestArtifact)
	approved, err := st.MutateOperation(ctx, configTestOperationActor(reviewer), first.ID, "approve", in)
	if err != nil || approved.State != operationQueued {
		t.Fatalf("approve %+v %v", approved, err)
	}
	migrationAssert(t, f.db, "C-2 original actor consumes preview and approval keeps reviewer identity", `SELECT
		(SELECT COUNT(*) FROM ops.operation_decisions WHERE request_id=$1 AND decider_user_id=$3)=1
		AND (SELECT COUNT(*) FROM ops.terminal_config_tasks WHERE origin_preview_id=$4 AND actor_id=$2)=1
		AND (SELECT COUNT(*) FROM ops.terminal_config_attempts WHERE actor_id=$2 AND state='QUEUED'
		    AND deadline_at-created_at BETWEEN interval '299 seconds' AND interval '301 seconds')=1`,
		first.ID, requester.UserID, reviewer.UserID, preview.ID)
	validate := func(_ context.Context, _ *sql.Tx, _ TerminalConfigDispatch) error { return nil }
	if row, err := st.ReserveTerminalConfigAttempt(t.Context(), deviceID, uuid.NewString(), true, validate); err != nil || row != nil {
		t.Fatalf("claim without current proof %+v %v", row, err)
	}
	ctx = WithTerminalConfigReviewEvidence(t.Context(), []TerminalConfigReviewObservation{proof}, deviceID, nil)
	if row, err := st.ReserveTerminalConfigAttempt(ctx, deviceID, uuid.NewString(), true, validate); err != nil || row == nil {
		t.Fatalf("claim with validated proof %+v %v", row, err)
	}
}

func TestOperationReviewConfigClaimDenialPG(t *testing.T) {
	for _, tc := range []struct {
		name string
		deny error
		want string
	}{
		{"invalid_artifact", ErrTerminalConfigConflict, "SKIPPED_UNSUPPORTED"},
		{"scope_denied", ErrTerminalConfigForbidden, "SKIPPED_SCOPE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOperationLifecycleFixture(t)
			st := f.review.pg
			requester := seedConfigWriter(t, f.db, "claim-denied-requester")
			grantFixtureGlobalActions(t, f.db, requester.UserID, "operation.config_file_deploy.draft.create")
			const deviceID = "config-claim-denied-fixture"
			spec := configReviewedBusinessFixture(t, NewPGStore(f.db), f.db, requester, deviceID)
			preview, err := st.CreateTerminalConfigPreview(t.Context(), requester, spec)
			if err != nil {
				t.Fatal(err)
			}
			proof := configTestProof(t, st, preview, deviceID)
			observations := []TerminalConfigReviewObservation{proof}
			ctx := WithTerminalConfigReviewEvidence(t.Context(), observations, "", configTestArtifact)
			approved, err := st.SubmitTerminalConfigNativeGesture(ctx, configTestOperationActor(requester), configConfirmRequest(preview))
			if err != nil || approved.State != operationQueued {
				t.Fatalf("self-confirmed business operation was not queued: %+v %v", approved, err)
			}
			var eventVersion int64
			if err := f.db.QueryRowContext(ctx, `SELECT operation_event_version FROM ops.operation_event_head WHERE id=1`).Scan(&eventVersion); err != nil {
				t.Fatal(err)
			}
			calls := 0
			check := func(_ context.Context, _ *sql.Tx, dispatch TerminalConfigDispatch) error {
				calls++
				if dispatch.Attempt.State != "QUEUED" || dispatch.Target.DeviceID != deviceID {
					t.Fatalf("unexpected dispatch passed the permit precheck: %+v", dispatch.Attempt)
				}
				return fmt.Errorf("synthetic dispatch validation failed: %w", tc.deny)
			}
			ctx = WithTerminalConfigReviewEvidence(t.Context(), observations, deviceID, nil)
			for range 2 {
				if row, err := st.ReserveTerminalConfigAttempt(ctx, deviceID, uuid.NewString(), true, check); err != nil || row != nil {
					t.Fatalf("denied dispatch returned a reservation or error: %+v %v", row, err)
				}
			}
			if calls != 1 {
				t.Fatalf("validator ran %d times, want one invocation after permit precheck", calls)
			}
			migrationAssert(t, f.db, "one committed closure invalidated the request and cancelled the bound permit", `SELECT
				(SELECT count(*) FROM ops.operation_permits WHERE request_id=$1 AND state='cancelled')=1
				AND NOT EXISTS(SELECT FROM ops.operation_permits WHERE request_id=$1 AND state IN ('queued','claimed'))
				AND (SELECT state='invalidated' AND reason_code='DOMAIN_FENCE_CHANGED' FROM ops.operation_requests WHERE id=$1)
				AND (SELECT a.state=$2 AND a.generation IS NULL AND t.state=$2 FROM ops.operation_domain_bindings b
				     JOIN ops.terminal_config_attempts a ON a.id=b.config_attempt_id
				     JOIN ops.terminal_config_targets t ON t.task_id=a.task_id AND t.device_id=a.device_id WHERE b.request_id=$1)
				AND (SELECT operation_event_version FROM ops.operation_event_head WHERE id=1)=$3+1`,
				approved.ID, tc.want, eventVersion)
		})
	}
}
