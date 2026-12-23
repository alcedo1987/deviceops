package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

type otaAttempt struct {
	ID, JobID, DeviceID, Status string
	RowVersion, Epoch           int64
	PreBoot                     [32]byte
	LastEffect                  *time.Time
}

func otaLoadAttempt(ctx context.Context, tx *sql.Tx, id string, lock bool) (otaAttempt, error) {
	var a otaAttempt
	var boot []byte
	query := `SELECT attempt_id::text,job_id::text,device_id,status,row_version,claim_epoch,pre_boot_id,last_effect_at
		FROM delivery.terminal_ota_attempts WHERE attempt_id=$1`
	if lock {
		query += " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, id).Scan(&a.ID, &a.JobID, &a.DeviceID, &a.Status, &a.RowVersion, &a.Epoch, &boot, &a.LastEffect)
	if err != nil {
		return a, otaErrNotFound(err)
	}
	if len(boot) != 0 {
		err = otaCopySHA(boot, &a.PreBoot)
	}
	return a, err
}

func otaLoadApproval(ctx context.Context, tx *sql.Tx, id string, locking bool) (OTAApproval, string, string, int64, int64, [32]byte, error) {
	var out OTAApproval
	var requester, approver string
	var requesterRev, approverRev int64
	var digest [32]byte
	var raw []byte
	query := `SELECT approval_id::text,job_id::text,target_selector,phase,revision,
		requester_id,coalesce(approver_id,''),requester_auth_rev,coalesce(approver_auth_rev,0),binding_sha256,approved_at,valid_until
		FROM delivery.terminal_ota_approvals WHERE approval_id=$1`
	if locking {
		query += " FOR UPDATE"
	}
	err := tx.QueryRowContext(ctx, query, id).Scan(&out.ID, &out.JobID, &out.AttemptID, &out.Phase, &out.Revision, &requester, &approver,
		&requesterRev, &approverRev, &raw, &out.ApprovedAt, &out.ValidUntil)
	if err != nil {
		return out, requester, approver, requesterRev, approverRev, digest, otaErrNotFound(err)
	}
	out.ValidUntil = out.ValidUntil.UTC()
	out.Status = "PENDING"
	if out.ApprovedAt != nil {
		now := out.ApprovedAt.UTC()
		out.ApprovedAt = &now
		out.Status = "APPROVED"
	}
	return out, requester, approver, requesterRev, approverRev, digest, otaCopySHA(raw, &digest)
}

func otaApprovalDigest(j OTAJob, a OTAArtifact, attempt otaAttempt, phase string) ([32]byte, error) {
	return otaDigest(struct {
		Job, Artifact, Attempt, Device, Phase string
		WindowRevision                        int64
		WindowStart, WindowEnd                time.Time
		Manifest, Targets                     [32]byte
	}{j.ID, a.ID, attempt.ID, attempt.DeviceID, phase, j.WindowRevision, j.WindowStart, j.WindowEnd, a.ManifestSHA256, j.TargetSetDigest})
}

func otaPhaseAvailable(j OTAJob, a otaAttempt, phase string, profile OTAProfile, now time.Time) bool {
	if !now.Before(j.WindowEnd.Add(-2 * time.Second)) {
		return false
	}
	switch phase {
	case OTAApply:
		return (j.Status == "ACTIVE" || j.Status == "APPROVED_FOR_STAGE") && a.Status == "STAGED"
	case OTAReboot:
		return j.Status == "ACTIVE" && a.Status == "APPLIED_PENDING_REBOOT" && profile.RequiresReboot
	case OTARecover:
		return (j.Status == "ACTIVE" || j.Status == "STOPPED") && a.Status == OTAUnknown && profile.NativeRecovery != "NONE"
	}
	return false
}

func otaLockJobTargetRows(ctx context.Context, tx *sql.Tx, jobID string, expectedCount int) error {
	rows, err := tx.QueryContext(ctx, `SELECT device_id FROM delivery.terminal_ota_targets
		WHERE job_id=$1 ORDER BY device_id COLLATE "C" FOR UPDATE`, jobID)
	if err != nil {
		return err
	}
	found, err := otaReadIDs(rows)
	if err != nil {
		return err
	}
	if len(found) == 0 || len(found) != expectedCount {
		return ErrOTAConflict
	}
	return nil
}

func otaPhaseContext(ctx context.Context, tx *sql.Tx, jobID, attemptID string) (OTAJob, OTAArtifact, File, otaAttempt, error) {
	var a OTAArtifact
	var file File
	var x otaAttempt
	j, _, err := otaLoadJob(ctx, tx, jobID, false)
	if err != nil {
		return j, a, file, x, err
	}
	x, err = otaLoadAttempt(ctx, tx, attemptID, false)
	if err != nil {
		return j, a, file, x, err
	}
	if x.JobID != j.ID {
		return j, a, file, x, ErrOTANotFound
	}
	if err = lockDeviceEffectRows(ctx, tx, []string{x.DeviceID}, true); err != nil {
		return j, a, file, x, err
	}
	a, file, err = otaLoadArtifact(ctx, tx, j.ArtifactID, true)
	if err != nil {
		return j, a, file, x, err
	}
	j, _, err = otaLoadJob(ctx, tx, jobID, true)
	if err != nil {
		return j, a, file, x, err
	}
	var eligible bool
	err = tx.QueryRowContext(ctx, `SELECT removed_at IS NULL FROM delivery.terminal_ota_targets
		WHERE job_id=$1 AND device_id=$2 FOR UPDATE`, j.ID, x.DeviceID).Scan(&eligible)
	if err != nil {
		return j, a, file, x, otaErrNotFound(err)
	}
	if !eligible {
		return j, a, file, x, ErrOTAConflict
	}
	x, err = otaLoadAttempt(ctx, tx, attemptID, true)
	return j, a, file, x, err
}

// These legacy signatures cannot carry a unified operation proof. Keep them
// fail-closed for old internal callers as the HTTP alias moves to the service.
func (s *PGStore) RequestOTAPhase(context.Context, string, string, OTAPhaseRequest) (OTAApproval, error) {
	return OTAApproval{}, ErrOperationDenied
}

func (s *PGStore) ApproveOTAPhase(context.Context, string, string, string, OTAApprovalInput) (OTAApproval, error) {
	return OTAApproval{}, ErrOperationDenied
}

func otaEnqueue(ctx context.Context, tx *sql.Tx, a otaAttempt, action, approval, origin string, now time.Time) error {
	if action == OTAReconcile {
		_, _, readOnly, err := readOperationFence(ctx, tx)
		if err != nil || readOnly {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO delivery.terminal_ota_outbox(command_id,attempt_id,action,claim_epoch,binding_sha256,
	    next_dispatch_at,approval_id,previous_command_id)
		VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,'')::uuid,NULLIF($8,'')::uuid)`,
		uuid.NewString(), a.ID, action, a.Epoch+1, make([]byte, 32), now, approval, origin)
	return otaErrConflict(err)
}

func otaSetState(ctx context.Context, tx *sql.Tx, j OTAJob, a otaAttempt, status, action, reason, actor string) error {
	_, err := tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_attempts SET status=$2,row_version=row_version+1,reason_code=$3
		WHERE attempt_id=$1`, a.ID, status, reason)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_jobs SET row_version=row_version+1,
		status=CASE
		WHEN $2 IN ('UNKNOWN','FAILED','EXPIRED') AND EXISTS (SELECT FROM delivery.terminal_ota_targets t WHERE t.job_id=$1 AND t.device_id=$3 AND t.is_canary)
			AND status IN ('APPROVED_FOR_STAGE','ACTIVE') THEN 'STOPPED'
		WHEN status='APPROVED_FOR_STAGE' AND $2='STAGING' THEN 'ACTIVE'
		ELSE status END WHERE job_id=$1`, j.ID, status, a.DeviceID)
	if err != nil {
		return err
	}
	return otaAudit(ctx, tx, actor, j.ID, a.ID, action, a.Status, status, reason)
}

func otaReadBoundDevice(ctx context.Context, tx *sql.Tx, jobID, deviceID string, profile OTAProfile, peer *OTADevicePeer) (otaFixtureDevice, error) {
	f, err := otaReadFixtureDevice(ctx, tx, deviceID, profile)
	if errors.Is(err, sql.ErrNoRows) {
		return f, ErrOTAUnauthenticated
	}
	if err != nil {
		return f, err
	}
	var id int64
	var approved time.Time
	var token []byte
	err = tx.QueryRowContext(ctx, `SELECT enrollment_id,enrollment_approved_at,enrollment_token_sha256
		FROM delivery.terminal_ota_targets WHERE job_id=$1 AND device_id=$2 AND removed_at IS NULL`, jobID, deviceID).Scan(&id, &approved, &token)
	if err != nil {
		return f, otaErrNotFound(err)
	}
	var recorded [32]byte
	if err = otaCopySHA(token, &recorded); err != nil {
		return f, err
	}
	current, err := moleReadEnrollment(ctx, tx, deviceID, false)
	if err != nil {
		return f, err
	}
	if !current.valid || current.id != id || f.enrollmentID != id || !current.approved.Equal(approved) ||
		!f.approvedAt.Equal(approved) || current.digest != recorded || f.tokenSHA != recorded || !f.capable ||
		peer != nil && (!peer.Fixture || peer.DeviceID != deviceID || peer.TokenSHA256 != recorded || peer.CertificateSHA256 != f.cert) {
		return f, ErrOTAUnauthenticated
	}
	return f, nil
}
