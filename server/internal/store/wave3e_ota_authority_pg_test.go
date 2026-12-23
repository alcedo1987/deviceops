//go:build integration

package store

import (
	"crypto/sha256"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestWave3EOTAPreClaimAuthorityRevocationPG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	ctx := t.Context()
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	st := NewPGStore(db)
	admin := seedStep4ManagementAdmin(t, db)
	operator := otaActorPG(t, db, "wave3e-ota-preclaim-operator",
		otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate, otaActionFor(OTAApply, "request"))
	artifact := otaArtifactPG(t, st, db, operator)
	// Keep signer withdrawal last: it is deliberately irreversible.
	for _, scenario := range []struct {
		name string
		deny error
	}{
		// Disabling the approver bumps the shared authority revision. The
		// stale approval is fenced before evaluating the disabled account.
		{"approver", ErrOTAConflict},
		{"certificate", ErrOTAUnauthenticated},
		{"enrollment", ErrOTAUnauthenticated},
		{"signer", ErrOTAUnavailable},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			reviewer := otaActorPG(t, db, "wave3e-reviewer-"+scenario.name, otaActionFor(OTAApply, "approve"))
			deviceID := "wave3e-effect-device-" + scenario.name
			peer := otaBindPGDevice(t, db, deviceID, artifact.Profile.ID, sha256.Sum256([]byte("cert-"+deviceID)))
			apply := wave3ePendingOTAApply(t, st, operator, reviewer, artifact, peer)
			receipt := OTAClaim{CommandID: apply.ID, AttemptID: apply.AttemptID, Action: OTAApply, LeaseEpoch: apply.LeaseEpoch,
				BindingSHA256: apply.BindingSHA256, Challenge: apply.Challenge}
			switch scenario.name {
			case "approver":
				if err := st.SetUserRBACDisabled(t.Context(), reviewer.id, true); err != nil {
					t.Fatal(err)
				}
			case "certificate":
				newCert := sha256.Sum256([]byte("rotated-synthetic-cert"))
				migrationExec(t, db, `UPDATE delivery.terminal_ota_fixture_devices SET certificate_sha256=$2 WHERE device_id=$1`, deviceID, newCert[:])
				newPeer := peer
				newPeer.CertificateSHA256 = newCert
				if _, err := st.ClaimOTAStep(t.Context(), newPeer, receipt); !errors.Is(err, ErrOTAUnauthenticated) {
					t.Fatalf("new certificate inherited an old pinned stream: %v", err)
				}
			case "enrollment":
				if err := st.RevokeEnrollment(t.Context(), deviceID, admin.UserID, "wave3e synthetic revoke"); err != nil {
					t.Fatal(err)
				}
			case "signer":
				migrationExec(t, db, `UPDATE delivery.terminal_ota_signers SET revoked_at=clock_timestamp() WHERE environment='fixture' AND key_id=$1`, artifact.KeyID)
			}
			if grant, err := st.ClaimOTAStep(t.Context(), peer, receipt); !errors.Is(err, scenario.deny) || grant.Serial != "" {
				t.Fatalf("claim after revocation returned %+v %v, want no grant and %v", grant, err, scenario.deny)
			}
			migrationAssert(t, db, "revoked claim left no permit, irreversible state or new command",
				`SELECT x.status='READY' AND x.last_effect_at IS NULL
				AND NOT EXISTS(SELECT FROM delivery.terminal_ota_step_grants g JOIN delivery.terminal_ota_outbox o ON o.command_id=g.command_id WHERE o.attempt_id=x.attempt_id)
				AND NOT EXISTS(SELECT FROM delivery.terminal_ota_audit a WHERE a.attempt_id=x.attempt_id AND a.action='grant.issue')
				AND (SELECT count(*) FROM delivery.terminal_ota_outbox o WHERE o.attempt_id=x.attempt_id)=2
				FROM delivery.terminal_ota_attempts x WHERE x.attempt_id=$1`, apply.AttemptID)
		})
	}
}

func wave3ePendingOTAApply(t *testing.T, st *PGStore, operator, reviewer otaTestActor, artifact OTAArtifact, peer OTADevicePeer) OTACommand {
	t.Helper()
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	in := OTAJobInput{ArtifactID: artifact.ID, DeviceIDs: []string{peer.DeviceID}, BatchSize: 1,
		IANATimeZone: "UTC", WindowStart: now.Add(-5 * time.Second), WindowEnd: now.Add(time.Minute)}
	preview, err := st.PreviewOTAJob(operator.ctx, operator.id, in)
	if err != nil {
		t.Fatal(err)
	}
	job, err := createReviewedOTAJob(st, operator.ctx, operator.id, in, preview.PreviewDigest, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	stage, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || stage.Action != OTAStage {
		t.Fatalf("stage: %+v %v", stage, err)
	}
	if _, err = st.RecordOTAReceipt(ctx, peer, OTAReceipt{Command: stage, Sequence: 1, Outcome: "STAGED", Reason: "OK", ObservedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	job, err = st.ReadOTAJob(operator.ctx, operator.id, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := requestReviewedOTAPhase(st, operator.ctx, operator.id, job.ID, OTAPhaseRequest{ExpectedJobVersion: job.RowVersion,
		AttemptID: stage.AttemptID, Phase: OTAApply, Reason: "MAINTENANCE_CHANGE", IdempotencyKey: uuid.NewString()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = approveReviewedOTAPhase(st, reviewer.ctx, reviewer.id, job.ID, pending.ID, OTAApprovalInput{ExpectedJobVersion: pending.Revision,
		AttemptID: stage.AttemptID, Reason: "MAINTENANCE_CHANGE", IdempotencyKey: uuid.NewString()}); err != nil {
		t.Fatal(err)
	}
	apply, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || apply.Action != OTAApply {
		t.Fatalf("apply intent: %+v %v", apply, err)
	}
	return apply
}
