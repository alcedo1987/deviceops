package store

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
)

func otaGrantState(action, state string) (string, bool) {
	switch action {
	case OTAApply:
		return "APPLY_MAY_HAVE_STARTED", state == "READY"
	case OTAReboot:
		return "REBOOT_MAY_HAVE_STARTED", state == "APPLIED_PENDING_REBOOT"
	case OTARecover:
		return "RECOVERY_PENDING", state == "RECOVERY_PENDING"
	}
	return "", false
}

func (s *PGStore) ClaimOTAStep(ctx context.Context, peer OTADevicePeer, in OTAClaim) (OTAGrant, error) {
	if !otaPeerValid(peer) || !otaPhase(in.Action) || !canonicalAccountUUID(in.AttemptID) || in.LeaseEpoch != peer.LeaseEpoch {
		return OTAGrant{}, ErrOTAUnauthenticated
	}
	result, err := otaTx(ctx, s, false, func(ctx context.Context, tx *sql.Tx) (OTAGrant, error) {
		var g OTAGrant
		discovered, err := otaLoadOutbox(ctx, tx, in.CommandID, false)
		if err != nil || discovered.Action != in.Action || discovered.AttemptID != in.AttemptID {
			return g, ErrOTAUnauthenticated
		}
		verb := otaOperationVerb(discovered.Action)
		if _, err := lockBoundOperationTx(ctx, tx, "ota_approval_id", discovered.ApprovalID, verb); err != nil {
			return g, err
		}
		j, a, f, x, o, err := otaCommandContext(ctx, tx, peer, in.CommandID)
		if err != nil {
			return g, err
		}
		challenge := otaStreamChallenge(peer, o.CommandID, o.Binding)
		if x.ID != in.AttemptID || o.Action != in.Action || o.Binding != in.BindingSHA256 || o.ClosedAt != nil ||
			subtle.ConstantTimeCompare(o.Challenge[:], in.Challenge[:]) != 1 ||
			subtle.ConstantTimeCompare(challenge[:], in.Challenge[:]) != 1 {
			return g, ErrOTAUnauthenticated
		}
		now, err := otaNow(ctx, tx)
		if err != nil {
			return g, err
		}
		if o.ReceiptDue == nil || !now.Before(*o.ReceiptDue) || !otaEffectWindow(j, now) || j.Status == "STOPPED" && o.Action != OTARecover {
			return g, ErrOTAConflict
		}
		if err = deviceEffectConflict(ctx, tx, peer.DeviceID, deviceEffectOTA); err != nil {
			return g, err
		}
		manifest, err := otaValidateArtifactTrust(ctx, tx, a, f, now, true)
		if err != nil {
			return g, err
		}
		if o.Action == OTAApply {
			_, code, err := otaPreflight(ctx, tx, a, manifest, f, peer.DeviceID, now)
			if err != nil {
				return g, err
			}
			if code != "" {
				return g, ErrOTAUnavailable
			}
		}
		verified, err := verifyBoundOperationTx(ctx, s, tx, "ota_approval_id", o.ApprovalID, peer.DeviceID, otaOperationSlot(verb), verb)
		if err != nil || !verified {
			return OTAGrant{}, err
		}
		approver, err := otaRecheckApproval(ctx, tx, j, a, f, x, o, now)
		if err != nil {
			return g, err
		}
		hash, err := otaDigest(in)
		if err != nil {
			return g, err
		}
		g = OTAGrant{CommandID: o.CommandID, AttemptID: x.ID, Action: o.Action, LeaseEpoch: o.Epoch, BindingSHA256: o.Binding, Challenge: o.Challenge}
		var prior []byte
		err = tx.QueryRowContext(ctx, `SELECT grant_serial::text,claim_sha256,issued_at,expires_at
			FROM delivery.terminal_ota_step_grants WHERE command_id=$1 FOR UPDATE`, o.CommandID).Scan(&g.Serial, &prior, &g.IssuedAt, &g.ExpiresAt)
		if err == nil {
			if subtle.ConstantTimeCompare(prior, hash[:]) != 1 || !now.Before(g.ExpiresAt) {
				return OTAGrant{}, ErrOTAConflict
			}
			g.IssuedAt, g.ExpiresAt = g.IssuedAt.UTC(), g.ExpiresAt.UTC()
			return g, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return g, err
		}
		next, allowed := otaGrantState(o.Action, x.Status)
		if !allowed {
			return g, ErrOTAConflict
		}
		g.Serial, g.IssuedAt, g.ExpiresAt = uuid.NewString(), now, now.Add(10*time.Second)
		for _, deadline := range []time.Time{j.WindowEnd.Add(-2 * time.Second), *o.ReceiptDue, time.UnixMilli(manifest.ValidUntil)} {
			if deadline.Before(g.ExpiresAt) {
				g.ExpiresAt = deadline
			}
		}
		if !g.ExpiresAt.After(now) {
			return g, ErrOTAConflict
		}
		allowed, err = claimBoundOperationTx(ctx, s, tx, "ota_approval_id", o.ApprovalID, peer.DeviceID, otaOperationSlot(verb), true, verb)
		if err != nil || !allowed {
			return OTAGrant{}, err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO delivery.terminal_ota_step_grants(command_id,approval_id,phase,approver_id,grant_serial,claim_sha256,issued_at,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, o.CommandID, o.ApprovalID, o.Action, approver, g.Serial, hash[:], g.IssuedAt, g.ExpiresAt)
		if err != nil {
			return g, otaErrConflict(err)
		}
		if _, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_attempts SET last_effect_at=$2 WHERE attempt_id=$1`, x.ID, now); err != nil {
			return g, err
		}
		return g, otaSetState(ctx, tx, j, x, next, "grant.issue", "PERMIT_CONSUMED", approver)
	})
	if err == nil && result.Serial == "" {
		err = ErrOTAConflict
	}
	return result, err
}

func otaReceiptOutcome(in OTAReceipt) bool {
	switch in.Outcome {
	case "STAGED", "APPLIED_PENDING_REBOOT", "VERIFYING", "OBSERVED", "RECOVERED":
		return in.Reason == "OK"
	case "FAILED", "UNKNOWN", "UNSUPPORTED":
		return slices.Contains([]string{"PREFLIGHT", "TRUST", "CLOCK", "EXPIRED", "CANCELLED", "INTERRUPTED", "UNSUPPORTED"}, in.Reason)
	}
	return false
}

func otaReceiptText(value string, limit int) bool { return value == "" || otaText(value, limit) }

func otaReceiptState(action, state, phase string, grant, requiresReboot bool) (string, bool) {
	if phase == "FAILED" || phase == "UNKNOWN" || phase == "UNSUPPORTED" {
		if action == OTAStage && state == "STAGING" {
			return "FAILED", true
		}
		if action == OTAReconcile || grant {
			return OTAUnknown, true
		}
		// An intent may fail before issuance, but a fresh write requires
		// new authorization instead of silently issuing another command.
		if action == OTAApply && state == "READY" {
			return "FAILED", true
		}
		if action == OTAReboot && state == "APPLIED_PENDING_REBOOT" || action == OTARecover && state == "RECOVERY_PENDING" {
			return OTAUnknown, true
		}
	}
	switch action {
	case OTAStage:
		return "STAGED", state == "STAGING" && phase == "STAGED"
	case OTAApply:
		if requiresReboot {
			return "APPLIED_PENDING_REBOOT", grant && state == "APPLY_MAY_HAVE_STARTED" && phase == "APPLIED_PENDING_REBOOT"
		}
		return "VERIFYING", grant && state == "APPLY_MAY_HAVE_STARTED" && phase == "VERIFYING"
	case OTAReboot:
		return "VERIFYING", grant && state == "REBOOT_MAY_HAVE_STARTED" && phase == "VERIFYING"
	case OTAReconcile:
		return "VERIFYING", (state == "VERIFYING" || state == OTAUnknown) && phase == "OBSERVED"
	case OTARecover:
		return "VERIFYING", grant && state == "RECOVERY_PENDING" && phase == "RECOVERED"
	}
	return "", false
}

func (s *PGStore) RecordOTAReceipt(ctx context.Context, peer OTADevicePeer, in OTAReceipt) (bool, error) {
	if !otaPeerValid(peer) || !otaReceiptOutcome(in) || in.Sequence != 1 || in.ObservedAt.IsZero() ||
		!otaReceiptText(in.SystemVersion, 128) || !otaReceiptText(in.FirmwareVersion, 128) ||
		!otaReceiptText(in.ProofRef, 128) || in.OriginCommandID != "" && !canonicalAccountUUID(in.OriginCommandID) {
		return false, ErrOTAInvalid
	}
	return otaTx(ctx, s, false, func(ctx context.Context, tx *sql.Tx) (bool, error) {
		operation, err := otaReceiptOperation(ctx, tx, peer.DeviceID, in.Command.ID)
		if err != nil {
			return false, err
		}
		j, a, _, x, o, err := otaCommandContext(ctx, tx, peer, in.Command.ID)
		if err != nil {
			return false, err
		}
		hash, err := in.Command.bindingDigest()
		if err != nil {
			return false, err
		}
		if hash != o.Binding || in.Command.LeaseEpoch != o.Epoch || in.OriginCommandID != o.OriginID {
			return false, ErrOTAConflict
		}
		now, err := otaNow(ctx, tx)
		if err != nil {
			return false, err
		}
		bodyHash, err := otaDigest(struct {
			Binding                                        [32]byte
			Sequence, Observed                             int64
			Phase, Reason, System, Firmware, Origin, Proof string
			Boot                                           [32]byte
		}{hash, in.Sequence, in.ObservedAt.UnixMilli(), in.Outcome, in.Reason, in.SystemVersion, in.FirmwareVersion, in.OriginCommandID, in.ProofRef, in.BootRef})
		if err != nil {
			return false, err
		}
		var previous []byte
		err = tx.QueryRowContext(ctx, `SELECT facts_sha256 FROM delivery.terminal_ota_receipts WHERE command_id=$1 AND sequence=$2`, o.CommandID, in.Sequence).Scan(&previous)
		if err == nil {
			if subtle.ConstantTimeCompare(previous, bodyHash[:]) != 1 {
				return false, ErrOTAConflict
			}
			return true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if o.ClosedAt != nil || o.ReceiptDue == nil || !now.Before(*o.ReceiptDue) ||
			in.ObservedAt.Before(o.DispatchAt.Add(-2*time.Second)) || in.ObservedAt.After(now.Add(2*time.Second)) {
			return false, ErrOTAConflict
		}
		var grantAt sql.NullTime
		err = tx.QueryRowContext(ctx, `SELECT issued_at FROM delivery.terminal_ota_step_grants WHERE command_id=$1`, o.CommandID).Scan(&grantAt)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		if grantAt.Valid && in.ObservedAt.Before(grantAt.Time.Add(-2*time.Second)) {
			return false, ErrOTAConflict
		}
		next, legal := otaReceiptState(o.Action, x.Status, in.Outcome, grantAt.Valid, a.Profile.RequiresReboot)
		if !legal {
			return false, ErrOTAConflict
		}
		version := in.SystemVersion
		if a.Category == "firmware" {
			version = in.FirmwareVersion
		}
		var boot []byte
		if in.BootRef != [32]byte{} {
			boot = in.BootRef[:]
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO delivery.terminal_ota_receipts(command_id,sequence,outcome,facts_sha256,received_at,observed_version,boot_ref)
			VALUES($1,$2,$3,$4,$5,NULLIF($6,''),$7)`, o.CommandID, in.Sequence, in.Outcome, bodyHash[:], now, version, boot)
		if err != nil {
			return false, otaErrConflict(err)
		}
		if err = otaCloseCommand(ctx, tx, o.CommandID, now); err != nil {
			return false, err
		}
		if version != "" {
			if _, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_attempts SET observed_at=$2,observed_version=$3 WHERE attempt_id=$1`,
				x.ID, in.ObservedAt, version); err != nil {
				return false, err
			}
		}
		if (next == "VERIFYING" || next == OTAUnknown) && o.Action != OTAReconcile {
			if err = otaEnqueue(ctx, tx, x, OTAReconcile, "", o.CommandID, now); err != nil {
				return false, err
			}
		}
		if err := otaSetState(ctx, tx, j, x, next, "receipt.record", in.Reason, ""); err != nil {
			return false, err
		}
		if operation.ID != "" && (o.Action == OTAStage || grantAt.Valid) {
			outcome := "succeeded"
			switch next {
			case OTAUnknown:
				outcome = "unknown"
			case "FAILED", "CANCELLED", "EXPIRED":
				outcome = "failed"
			}
			changed, err := settleOperationPermitTx(ctx, tx, &operation, peer.DeviceID,
				otaOperationSlot(operation.snapshot.Spec.Verb), outcome)
			if err != nil {
				return false, err
			}
			if changed {
				return false, advanceOperationEvents(ctx, tx)
			}
		}
		return false, nil
	})
}

func otaReceiptOperation(ctx context.Context, tx *sql.Tx, deviceID, commandID string) (operationRecord, error) {
	o, err := otaLoadOutbox(ctx, tx, commandID, false)
	if err != nil {
		return operationRecord{}, err
	}
	if o.Action == OTAReconcile {
		return operationRecord{}, nil
	}
	x, err := otaLoadAttempt(ctx, tx, o.AttemptID, false)
	if err != nil {
		return operationRecord{}, err
	}
	if x.DeviceID != deviceID {
		return operationRecord{}, ErrOTAUnauthenticated
	}
	domain, id, verb := otaDispatchOperationBinding(x.JobID, o)
	operation, err := lockBoundOperationTx(ctx, tx, domain, id, verb)
	// Pre-5B receipts can finish without creating any new forward permit.
	if errors.Is(err, ErrOperationDenied) {
		return operationRecord{}, nil
	}
	return operation, err
}

const otaObservationDomain = "deviceops.ota.fixture.observation.v1\x00"

func OTAObservationSigningBytes(in OTAIndependentObservation) ([]byte, error) {
	in.ObservedAt = in.ObservedAt.UTC()
	raw, err := json.Marshal(in)
	return append([]byte(otaObservationDomain), raw...), err
}

// ReadOTAObservationChallenge is internal to the independently configured
// fixture observer and must never be exposed in a device or browser response.
func (s *PGStore) ReadOTAObservationChallenge(ctx context.Context, attemptID string) (OTAIndependentObservation, error) {
	var out OTAIndependentObservation
	if !canonicalAccountUUID(attemptID) {
		return out, ErrOTAInvalid
	}
	var artifactSHA, nonce []byte
	err := s.db.QueryRowContext(ctx, `SELECT x.attempt_id::text,o.command_id::text,a.blob_sha256,o.observation_nonce
		FROM delivery.terminal_ota_attempts x JOIN delivery.terminal_ota_outbox o ON o.attempt_id=x.attempt_id AND o.action='RECONCILE'
		JOIN delivery.terminal_ota_receipts r ON r.command_id=o.command_id AND r.outcome='OBSERVED'
		JOIN delivery.terminal_ota_jobs j ON j.job_id=x.job_id JOIN delivery.terminal_ota_artifacts a ON a.file_id=j.file_id
		WHERE x.attempt_id=$1 AND x.status='VERIFYING' AND x.last_effect_at IS NOT NULL
		ORDER BY o.next_dispatch_at DESC LIMIT 1`, attemptID).Scan(&out.AttemptID, &out.CommandID, &artifactSHA, &nonce)
	if err != nil {
		return out, otaErrNotFound(err)
	}
	if err = otaCopySHA(artifactSHA, &out.ArtifactSHA256); err != nil {
		return out, err
	}
	return out, otaCopySHA(nonce, &out.Nonce)
}

func (s *PGStore) VerifyOTAObservation(ctx context.Context, in OTAIndependentObservation, signature []byte, key ed25519.PublicKey) error {
	if !canonicalAccountUUID(in.AttemptID) || !canonicalAccountUUID(in.CommandID) || !in.Healthy ||
		!otaText(in.Version, 128) || !otaText(in.ProofRef, 128) || in.BootRef == [32]byte{} ||
		len(key) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return ErrOTAInvalid
	}
	canonical, err := OTAObservationSigningBytes(in)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, canonical, signature) {
		return ErrOTAUnauthenticated
	}
	_, err = otaTx(ctx, s, false, func(ctx context.Context, tx *sql.Tx) (struct{}, error) {
		var empty struct{}
		x, err := otaLoadAttempt(ctx, tx, in.AttemptID, false)
		if err != nil {
			return empty, err
		}
		j, a, _, x, err := otaPhaseContext(ctx, tx, x.JobID, x.ID)
		if err != nil {
			return empty, err
		}
		if _, err = otaReadBoundDevice(ctx, tx, j.ID, x.DeviceID, a.Profile, nil); err != nil {
			return empty, err
		}
		o, err := otaLoadOutbox(ctx, tx, in.CommandID, true)
		if err != nil {
			return empty, err
		}
		now, err := otaNow(ctx, tx)
		if err != nil {
			return empty, err
		}
		if x.Status != "VERIFYING" || x.LastEffect == nil || !in.ObservedAt.After(*x.LastEffect) || in.ObservedAt.After(now.Add(2*time.Second)) ||
			in.ObservedAt.Before(now.Add(-2*time.Minute)) || o.AttemptID != x.ID || o.Action != OTAReconcile || in.Nonce == [32]byte{} ||
			o.Nonce != in.Nonce || a.Environment != OTAEnvironmentFixture || a.BlobSHA256 != in.ArtifactSHA256 || o.ClosedAt == nil {
			return empty, ErrOTAConflict
		}
		var observed bool
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM delivery.terminal_ota_receipts WHERE command_id=$1 AND outcome='OBSERVED')`,
			o.CommandID).Scan(&observed)
		if err != nil {
			return empty, err
		}
		if !observed {
			return empty, ErrOTAConflict
		}
		origin, err := otaLoadOutbox(ctx, tx, o.OriginID, true)
		if err != nil {
			return empty, err
		}
		status, valid := "VERIFIED", in.Version == a.TargetVersion
		if origin.Action == OTARecover {
			var m otaManifest
			status = "RECOVERED"
			valid = a.Profile.NativeRecovery != "NONE" && json.Unmarshal(a.Manifest, &m) == nil && slices.Contains(m.SourceVersions, in.Version)
		}
		bootChanged := in.BootRef != x.PreBoot
		if !valid || a.Profile.RequiresReboot && !bootChanged {
			return empty, ErrOTAConflict
		}
		factsSHA, err := otaDigest(in)
		if err != nil {
			return empty, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_attempts SET observed_at=$2,observed_version=$3,
			restart_verified=$4,verification_sha=$5 WHERE attempt_id=$1`, x.ID, in.ObservedAt, in.Version, bootChanged, factsSHA[:])
		if err != nil {
			return empty, err
		}
		if err = otaSetState(ctx, tx, j, x, status, "observer.verify", "INDEPENDENT_EVIDENCE", ""); err != nil {
			return empty, err
		}
		_, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_jobs SET status='FINISHED'
			WHERE job_id=$1 AND status='ACTIVE' AND NOT EXISTS(SELECT FROM delivery.terminal_ota_targets t WHERE t.job_id=$1
				AND t.removed_at IS NULL AND NOT EXISTS(SELECT FROM delivery.terminal_ota_attempts x WHERE x.job_id=t.job_id
					AND x.device_id=t.device_id AND x.status='VERIFIED'))`, j.ID)
		return empty, err
	})
	return err
}
