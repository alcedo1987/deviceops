package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/contracts/releasereview"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

const (
	JarvisRecoveryObserverTrack = "jarvis-recovery"
	JarvisRecoveryHealthDomain  = "DeviceOps-Jarvis-Reboot-Health-v1\x00"
	JarvisRebootPayload         = `{"force":false}`
)

type JarvisReboot struct {
	JobID         string     `json:"job_id"`
	DeviceID      string     `json:"device_id"`
	CommandID     string     `json:"command_id"`
	ProposalSHA   string     `json:"proposal_sha256"`
	DispatcherID  string     `json:"dispatcher_id"`
	AuthSHA       string     `json:"-"`
	State         string     `json:"state"`
	QueuedAt      time.Time  `json:"queued_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	ReservedAt    *time.Time `json:"reserved_at,omitempty"`
	ReceiptAt     *time.Time `json:"receipt_at,omitempty"`
	ReceiptStatus string     `json:"receipt_status,omitempty"`
	HealthAt      *time.Time `json:"health_at,omitempty"`
	HealthActor   string     `json:"health_actor,omitempty"`
	HealthKeyID   string     `json:"health_key_id,omitempty"`
}

type JarvisRebootHealth struct {
	JobID       string `json:"job_id"`
	DeviceID    string `json:"device_id"`
	CommandID   string `json:"command_id"`
	ProposalSHA string `json:"proposal_sha256"`
	KeyID       string `json:"key_id"`
	Verdict     string `json:"verdict"`
	ObservedAt  int64  `json:"observed_at"`
	BootBefore  int64  `json:"boot_before"`
	BootAfter   int64  `json:"boot_after"`
	EvidenceSHA string `json:"evidence_sha256"`
}

const jarvisRebootColumns = `job_id,device_id,command_id,proposal_sha,dispatcher_id,dispatcher_credential_sha,
	CASE WHEN state='QUEUED' AND expires_at<=clock_timestamp() THEN 'EXPIRED' ELSE state END,
	queued_at,expires_at,reserved_at,receipt_at,COALESCE(receipt_status,''),health_at,
	COALESCE(health_actor,''),COALESCE(health_key_id,'')`

func scanJarvisReboot(row jarvisScanner) (JarvisReboot, error) {
	var r JarvisReboot
	err := row.Scan(&r.JobID, &r.DeviceID, &r.CommandID, &r.ProposalSHA, &r.DispatcherID, &r.AuthSHA, &r.State, &r.QueuedAt,
		&r.ExpiresAt, &r.ReservedAt, &r.ReceiptAt, &r.ReceiptStatus, &r.HealthAt, &r.HealthActor, &r.HealthKeyID)
	return r, err
}

func (s *PGStore) GetJarvisReboot(ctx context.Context, id string) (JarvisReboot, error) {
	return scanJarvisReboot(s.db.QueryRowContext(ctx, `SELECT `+jarvisRebootColumns+` FROM jarvis.recovery_dispatches WHERE job_id=$1`, id))
}

// QueueJarvisReboot is retained as a hard denial for callers built against
// the old bypass. Browser dispatch submits OperationRebootRecovery instead.
func (s *PGStore) QueueJarvisReboot(context.Context, string, string, string, string, ...func(*device.Device) error) (JarvisReboot, error) {
	return JarvisReboot{}, ErrJarvisAgentForbidden
}

// queueJarvisRebootTx reuses the caller's locked enrollment and approved job.
// q is also the handoff/approval clock for Draft callers.
func queueJarvisRebootTx(ctx context.Context, tx *sql.Tx, job JarvisRecovery, token, dispatcher, authSHA string, q time.Time) (JarvisReboot, error) {
	if token == "" || !releasereview.ValidSHA(authSHA) {
		return JarvisReboot{}, ErrJarvisInput
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jarvis.recovery_dispatches SET state='EXPIRED'
		WHERE device_id=$1 AND state='QUEUED' AND expires_at<=$2`, job.DeviceID, q); err != nil {
		return JarvisReboot{}, err
	}
	out, err := scanJarvisReboot(tx.QueryRowContext(ctx, `INSERT INTO jarvis.recovery_dispatches
		(job_id,device_id,command_id,proposal_sha,enrollment_token_sha,dispatcher_id,dispatcher_credential_sha,queued_at,expires_at)
		SELECT id,device_id,$2,proposal_sha,$3,$4,$5,$6,LEAST(expires_at,$6::timestamptz+interval '2 minutes')
		FROM jarvis.recovery_jobs WHERE id=$1 AND expires_at>$6 AND approved_at IS NOT NULL
		RETURNING `+jarvisRebootColumns, job.ID, uuid.NewString(), jarvisDigest([]byte(token)), dispatcher, authSHA, q))
	var p *pq.Error
	if errors.Is(err, sql.ErrNoRows) || errors.As(err, &p) && p.Code == "23505" {
		return JarvisReboot{}, ErrJarvisConflict
	}
	return out, err
}

// A credential-bound reader sees queued metadata, never command bytes. The
// command can only leave the queue after the reservation commits.
func (s *PGStore) PendingJarvisReboot(ctx context.Context, deviceID, token string) (JarvisReboot, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return JarvisReboot{}, err
	}
	defer tx.Rollback()
	if err = lockStrictEnrollment(ctx, tx, deviceID, token); err != nil {
		return JarvisReboot{}, err
	}
	return scanJarvisReboot(tx.QueryRowContext(ctx, `SELECT `+jarvisRebootColumns+` FROM jarvis.recovery_dispatches
		WHERE device_id=$1 AND enrollment_token_sha=$2 AND state='QUEUED' AND expires_at>clock_timestamp()`,
		deviceID, jarvisDigest([]byte(token))))
}

// ReserveJarvisReboot is no longer an alternative transport. The dedicated
// recovery RPC supplies the mutually authenticated stream to ClaimJarvisReboot.
func (s *PGStore) ReserveJarvisReboot(context.Context, string, string, string) (JarvisReboot, error) {
	return JarvisReboot{}, ErrJarvisConflict
}

// reserveJarvisRebootTx claims a dispatch using only the caller's transaction.
// Its caller locks/revalidates the authority, device and optional Draft lease.
func reserveJarvisRebootTx(ctx context.Context, tx *sql.Tx, jobID, deviceID, token string, claimBefore ...time.Time) (JarvisReboot, error) {
	job, err := scanJarvisRecovery(tx.QueryRowContext(ctx, `SELECT `+jarvisRecoveryColumns+` FROM jarvis.recovery_jobs WHERE id=$1 FOR UPDATE`, jobID))
	if err != nil {
		return JarvisReboot{}, err
	}
	if job.DeviceID != deviceID || job.Action != JarvisRecoveryReboot || job.State != "APPROVED" || !job.VerifyProposal() {
		return JarvisReboot{}, ErrJarvisConflict
	}
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM jarvis.recovery_dispatches
		WHERE job_id=$1 AND device_id=$2 AND state='QUEUED' FOR UPDATE`, jobID, deviceID).Scan(&locked); err != nil {
		return JarvisReboot{}, err
	}
	var deadline *time.Time
	for i := range claimBefore {
		if deadline == nil || claimBefore[i].Before(*deadline) {
			deadline = &claimBefore[i]
		}
	}
	return scanJarvisReboot(tx.QueryRowContext(ctx, `WITH claim_clock AS MATERIALIZED (SELECT clock_timestamp() AS q)
		UPDATE jarvis.recovery_dispatches SET state='EFFECT_UNKNOWN',reserved_at=(SELECT q FROM claim_clock)
		WHERE job_id=$1 AND device_id=$2 AND enrollment_token_sha=$3 AND proposal_sha=$4
		AND state='QUEUED' AND expires_at>(SELECT q FROM claim_clock)+interval '2 seconds'
		AND ($5::timestamptz IS NULL OR $5>(SELECT q FROM claim_clock))
		RETURNING `+jarvisRebootColumns, jobID, deviceID, jarvisDigest([]byte(token)), job.SHA256, deadline))
}

func (s *PGStore) RecordJarvisRebootReceipt(ctx context.Context, deviceID, token, commandID, receipt string) error {
	switch receipt {
	case "scheduled", "failed":
	default:
		return ErrJarvisInput
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	operation, err := lockBoundOperationTx(ctx, tx, "recovery_command_id", commandID, OperationRebootRecovery, OperationControlledBoot)
	if err != nil && !errors.Is(err, ErrOperationDenied) {
		return err
	}
	if err := jarvisDeviceEffectLock(ctx, tx, deviceID); err != nil {
		return err
	}
	if err = lockStrictEnrollment(ctx, tx, deviceID, token); err != nil {
		return err
	}
	var previous string
	var reserved bool
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(receipt_status,''),reserved_at IS NOT NULL FROM jarvis.recovery_dispatches
		WHERE command_id=$1 AND device_id=$2 AND enrollment_token_sha=$3 FOR UPDATE`,
		commandID, deviceID, jarvisDigest([]byte(token))).Scan(&previous, &reserved)
	if err != nil {
		return err
	}
	if !reserved || previous != "" && previous != receipt {
		return ErrJarvisConflict
	}
	if previous == receipt {
		return nil
	}
	_, err = tx.ExecContext(ctx, `UPDATE jarvis.recovery_dispatches SET receipt_status=$2,receipt_at=clock_timestamp(),
		state=CASE WHEN state<>'EFFECT_UNKNOWN' THEN state WHEN $2='scheduled' THEN 'SCHEDULED' ELSE 'FAILED' END
		WHERE command_id=$1`, commandID, receipt)
	if err != nil {
		return err
	}
	if receipt == "failed" && operation.ID != "" {
		if err := settleJarvisRebootOperation(ctx, tx, &operation, deviceID, "failed"); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *PGStore) VerifyJarvisRebootHealth(ctx context.Context, id string, raw, sig []byte, actor string) (JarvisReboot, error) {
	return s.verifyJarvisRebootHealth(ctx, id, raw, sig, actor, "")
}

// VerifyHumanJarvisRebootHealth settles an existing appointment after a scoped
// governance check. Its authority cannot be used to create or claim a command.
func (s *PGStore) VerifyHumanJarvisRebootHealth(ctx context.Context, id string, raw, sig []byte, actor, credential string) (JarvisReboot, error) {
	if !releasereview.ValidSHA(credential) {
		return JarvisReboot{}, ErrJarvisAgentForbidden
	}
	return s.verifyJarvisRebootHealth(ctx, id, raw, sig, actor, credential)
}

func (s *PGStore) verifyJarvisRebootHealth(ctx context.Context, id string, raw, sig []byte, actor, credential string) (JarvisReboot, error) {
	var obs JarvisRebootHealth
	if !decodeJarvisSigned(raw, &obs) || obs.JobID != id || !releasereview.ValidID(obs.KeyID) ||
		!releasereview.ValidSHA(obs.EvidenceSHA) || (obs.Verdict != "HEALTHY" && obs.Verdict != "UNHEALTHY") {
		return JarvisReboot{}, ErrJarvisInput
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return JarvisReboot{}, err
	}
	defer tx.Rollback()
	operation, err := lockBoundOperationTx(ctx, tx, "recovery_command_id", obs.CommandID, OperationRebootRecovery, OperationControlledBoot)
	if err != nil && !errors.Is(err, ErrOperationDenied) {
		return JarvisReboot{}, err
	}
	var actorExpires time.Time
	if credential != "" {
		live, err := lockNativeJarvisSession(ctx, tx, actor, credential)
		if err != nil {
			return JarvisReboot{}, err
		}
		actorExpires = live.expiresAt
		var target string
		if err := tx.QueryRowContext(ctx, `SELECT device_id FROM jarvis.recovery_dispatches WHERE job_id=$1`, id).Scan(&target); err != nil {
			return JarvisReboot{}, err
		}
		for _, action := range []string{"governance.recovery.write", "device.read"} {
			state, err := readRBACActionState(ctx, tx, actor, action)
			if err != nil {
				return JarvisReboot{}, err
			}
			// This transaction can only settle a reserved command against a
			// signed, current observation. Keep this exception out of dispatch.
			state.available = state.activeHuman && !state.definition.reserved
			permission, err := state.authority(ctx, tx, []string{target})
			if err != nil {
				return JarvisReboot{}, err
			}
			if !permission.Allowed {
				return JarvisReboot{}, ErrJarvisAgentForbidden
			}
		}
	}
	if err := jarvisDeviceEffectLock(ctx, tx, obs.DeviceID); err != nil {
		return JarvisReboot{}, err
	}
	out, err := scanJarvisReboot(tx.QueryRowContext(ctx, `SELECT `+jarvisRebootColumns+`
		FROM jarvis.recovery_dispatches WHERE job_id=$1 FOR UPDATE`, id))
	if err != nil {
		return JarvisReboot{}, err
	}
	if out.ReservedAt == nil || out.DeviceID != obs.DeviceID || out.CommandID != obs.CommandID || out.ProposalSHA != obs.ProposalSHA ||
		(out.State != "EFFECT_UNKNOWN" && out.State != "SCHEDULED") {
		return JarvisReboot{}, ErrJarvisConflict
	}
	var key []byte
	var now, from, until time.Time
	err = tx.QueryRowContext(ctx, `SELECT k.public_key,k.valid_from,k.valid_until,clock_timestamp()
		FROM jarvis.catalog_signers k WHERE k.track=$1 AND k.key_id=$2 AND k.purpose='observer'
		AND NOT EXISTS(SELECT 1 FROM jarvis.catalog_signers publisher
		 WHERE publisher.purpose='publisher' AND publisher.public_key=k.public_key)`,
		JarvisRecoveryObserverTrack, obs.KeyID).Scan(&key, &from, &until, &now)
	if errors.Is(err, sql.ErrNoRows) {
		return JarvisReboot{}, ErrJarvisConflict
	}
	if err != nil {
		return JarvisReboot{}, err
	}
	if !actorExpires.IsZero() && !now.Before(actorExpires) {
		return JarvisReboot{}, ErrJarvisAgentForbidden
	}
	observed := time.Unix(obs.ObservedAt, 0)
	if observed.Unix() < out.ReservedAt.Unix() || observed.After(now) || observed.Before(from) || !now.Before(until) ||
		now.Sub(observed) > 10*time.Minute || !verifyJarvisSignature(key, raw, sig, JarvisRecoveryHealthDomain) {
		return JarvisReboot{}, ErrJarvisConflict
	}
	next := "UNHEALTHY"
	if obs.Verdict == "HEALTHY" {
		if obs.BootBefore <= 0 || obs.BootBefore >= out.ReservedAt.Unix() || obs.BootAfter <= out.ReservedAt.Unix() ||
			obs.BootAfter <= obs.BootBefore || obs.BootAfter > obs.ObservedAt {
			return JarvisReboot{}, ErrJarvisConflict
		}
		next = "VERIFIED"
	}
	out, err = scanJarvisReboot(tx.QueryRowContext(ctx, `UPDATE jarvis.recovery_dispatches SET
		state=$2,health_at=$3,health_actor=$4,health_key_id=$5,health_original=$6,health_signature=$7
		WHERE job_id=$1 RETURNING `+jarvisRebootColumns, id, next, observed, actor, obs.KeyID, raw, sig))
	if err != nil {
		return JarvisReboot{}, err
	}
	if next == "VERIFIED" {
		evidence := sha256.Sum256(raw)
		if err := appendJarvisAgentResumeOutboxTx(ctx, tx, id, evidence[:]); err != nil {
			return JarvisReboot{}, err
		}
	}
	if operation.ID != "" {
		result := "failed"
		if next == "VERIFIED" {
			result = "succeeded"
		}
		if err := settleJarvisRebootOperation(ctx, tx, &operation, out.DeviceID, result); err != nil {
			return JarvisReboot{}, err
		}
	}
	return out, tx.Commit()
}

func settleJarvisRebootOperation(ctx context.Context, tx *sql.Tx, operation *operationRecord, deviceID, outcome string) error {
	changed, err := settleOperationPermitTx(ctx, tx, operation, deviceID, recoveryRebootSlot, outcome)
	if err != nil || !changed {
		return err
	}
	return advanceOperationEvents(ctx, tx)
}
