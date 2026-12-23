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

func TestOTAExpiryWithoutStreamPG(t *testing.T) {
	db := openVersionedPostgresFixture(t)
	initPhase1Migration(t, db)
	ctx := t.Context()
	if err := withRBACMutation(ctx, db, func(tx *sql.Tx) error { return seedRBACActions(ctx, tx) }); err != nil {
		t.Fatal(err)
	}
	operator := otaActorPG(t, db, "ota-fixture-timeout", otaActionRead, otaActionPublish, otaActionPreview, otaActionCreate)
	st := NewPGStore(db)
	artifact := otaArtifactPG(t, st, db, operator)
	peer := otaBindPGDevice(t, db, "ota-timeout-synthetic", artifact.Profile.ID, sha256.Sum256([]byte("fixture-timeout-certificate")))
	now := time.Now().UTC().Truncate(time.Millisecond)
	input := OTAJobInput{ArtifactID: artifact.ID, DeviceIDs: []string{peer.DeviceID}, WindowStart: now.Add(-5 * time.Second),
		WindowEnd: now.Add(3 * time.Minute), IANATimeZone: "UTC", BatchSize: 1}
	preview, err := st.PreviewOTAJob(operator.ctx, operator.id, input)
	if err != nil {
		t.Fatal(err)
	}
	job, err := createReviewedOTAJob(st, operator.ctx, operator.id, input, preview.PreviewDigest, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	if only, err := st.ReserveOTAReconciliation(ctx, peer); !errors.Is(err, ErrOTANotFound) || only.ID != "" {
		t.Fatalf("read-only mode dispatched new work: %s %v", only.Action, err)
	}
	cmd, err := st.ReserveOTACommand(ctx, peer)
	if err != nil || cmd.Action != OTAStage {
		t.Fatalf("synthetic stage: %s %v", cmd.Action, err)
	}
	migrationExec(t, db, `UPDATE delivery.terminal_ota_outbox SET receipt_due_at=clock_timestamp()-interval '1 second' WHERE command_id=$1`, cmd.ID)
	if err := st.ExpireOTAFixtureAttempts(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.ExpireOTAFixtureAttempts(ctx); err != nil {
		t.Fatal(err)
	}
	migrationAssert(t, db, "disconnected stage elapsed, canary stopped, one expiry event",
		`SELECT (SELECT status='STOPPED' FROM delivery.terminal_ota_jobs WHERE job_id=$1)
		 AND (SELECT status='EXPIRED' FROM delivery.terminal_ota_attempts WHERE attempt_id=$2)
		 AND (SELECT closed_at IS NOT NULL FROM delivery.terminal_ota_outbox WHERE command_id=$3)
		 AND (SELECT count(*)=1 FROM delivery.terminal_ota_audit WHERE attempt_id=$2 AND action='window.expire')`,
		job.ID, cmd.AttemptID, cmd.ID)
}
