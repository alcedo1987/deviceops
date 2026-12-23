package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

type otaOutbox struct {
	CommandID, AttemptID, Action, ApprovalID, OriginID string
	Epoch                                              int64
	Binding, PeerCert, Stream, Challenge, Nonce        [32]byte
	DispatchAt                                         time.Time
	ReceiptDue, ClosedAt                               *time.Time
}

const otaOutboxColumns = `command_id::text,attempt_id::text,action,coalesce(approval_id::text,''),
	coalesce(previous_command_id::text,''),claim_epoch,binding_sha256,peer_cert_sha256,stream_sha256,challenge,
	observation_nonce,next_dispatch_at,receipt_due_at,closed_at`

func otaScanOutbox(row interface{ Scan(...any) error }) (otaOutbox, error) {
	var o otaOutbox
	var binding, cert, stream, challenge, nonce []byte
	err := row.Scan(&o.CommandID, &o.AttemptID, &o.Action, &o.ApprovalID, &o.OriginID, &o.Epoch, &binding,
		&cert, &stream, &challenge, &nonce, &o.DispatchAt, &o.ReceiptDue, &o.ClosedAt)
	if err != nil {
		return o, err
	}
	for _, p := range []struct {
		v []byte
		d *[32]byte
	}{{binding, &o.Binding}, {cert, &o.PeerCert}, {stream, &o.Stream}, {challenge, &o.Challenge}, {nonce, &o.Nonce}} {
		if len(p.v) > 0 {
			if err := otaCopySHA(p.v, p.d); err != nil {
				return o, err
			}
		}
	}
	return o, nil
}

func otaLoadOutbox(ctx context.Context, tx *sql.Tx, id string, lock bool) (otaOutbox, error) {
	if !canonicalAccountUUID(id) {
		return otaOutbox{}, ErrOTANotFound
	}
	q := `SELECT ` + otaOutboxColumns + ` FROM delivery.terminal_ota_outbox WHERE command_id=$1`
	if lock {
		q += " FOR UPDATE"
	}
	o, err := otaScanOutbox(tx.QueryRowContext(ctx, q, id))
	return o, otaErrNotFound(err)
}

func otaPeerValid(p OTADevicePeer) bool {
	return p.Fixture && moleValidDeviceID(p.DeviceID) && p.LeaseEpoch > 0 && p.TokenSHA256 != [32]byte{} &&
		p.CertificateSHA256 != [32]byte{} && p.StreamSHA256 != [32]byte{}
}

func otaEffectWindow(j OTAJob, now time.Time) bool {
	return !now.Add(-2*time.Second).Before(j.WindowStart) && now.Add(2*time.Second).Before(j.WindowEnd)
}

func otaCreatorAuthority(ctx context.Context, tx *sql.Tx, creator, deviceID string, file File) error {
	who, err := otaReadActor(ctx, tx, creator)
	if err != nil {
		return err
	}
	if err = otaFileACL(ctx, tx, who, otaActionCreate, file); err != nil {
		return err
	}
	_, err = otaAuthority(ctx, tx, who, otaActionCreate, []string{deviceID})
	return err
}

func otaRecheckApproval(ctx context.Context, tx *sql.Tx, j OTAJob, a OTAArtifact, f File, x otaAttempt, o otaOutbox, now time.Time) (string, error) {
	approval, requester, approver, _, _, hash, err := otaLoadApproval(ctx, tx, o.ApprovalID, true)
	if err != nil {
		return "", err
	}
	expected, err := otaApprovalDigest(j, a, x, o.Action)
	if err != nil {
		return "", err
	}
	if approval.JobID != j.ID || approval.AttemptID != x.ID || approval.Phase != o.Action || approval.ApprovedAt == nil ||
		!approval.ValidUntil.After(now) || approval.ValidUntil.After(j.WindowEnd) || requester == approver || hash != expected {
		return "", ErrOTAConflict
	}
	// Both callers check the bound operation first. It compares each
	// participant's frozen authority digest, including grant generations.
	// The legacy approval revision fields retain their audit meaning.
	for _, p := range []struct{ id, op string }{{requester, "request"}, {approver, "approve"}} {
		actor, err := otaReadActor(ctx, tx, p.id)
		if err != nil {
			return "", err
		}
		if err = otaFileACL(ctx, tx, actor, otaActionFor(o.Action, p.op), f); err != nil {
			return "", err
		}
		if _, err := otaAuthority(ctx, tx, actor, otaActionFor(o.Action, p.op), []string{x.DeviceID}); err != nil {
			return "", err
		}
	}
	return approver, nil
}

func otaCommandFor(j OTAJob, a OTAArtifact, x otaAttempt, o otaOutbox) OTACommand {
	return OTACommand{
		ID: o.CommandID, JobID: j.ID, AttemptID: x.ID, ArtifactID: a.ID, ProfileID: a.Profile.ID, Environment: a.Environment, Action: o.Action,
		ManifestSHA256: a.ManifestSHA256, ArtifactSHA256: a.BlobSHA256, TargetSetDigest: j.TargetSetDigest, BindingSHA256: o.Binding,
		PreviousCommandID: o.OriginID, PreviousBoot: x.PreBoot, Challenge: o.Challenge,
		ProfileRevision: a.Profile.Revision, WindowRevision: j.WindowRevision, LeaseEpoch: o.Epoch, ArtifactSize: a.SizeBytes,
		WindowStart: j.WindowStart, WindowEnd: j.WindowEnd,
	}
}

func otaStageCanaryGate(ctx context.Context, tx *sql.Tx, j OTAJob, deviceID string) (bool, error) {
	var allowed bool
	err := tx.QueryRowContext(ctx, `SELECT t.is_canary OR (
			EXISTS(SELECT FROM delivery.terminal_ota_targets c JOIN delivery.terminal_ota_attempts x ON x.job_id=c.job_id AND x.device_id=c.device_id
				WHERE c.job_id=t.job_id AND c.is_canary AND x.status='VERIFIED')
			AND (SELECT count(*) FROM delivery.terminal_ota_attempts x JOIN delivery.terminal_ota_targets d ON d.job_id=x.job_id AND d.device_id=x.device_id
				WHERE x.job_id=t.job_id AND NOT d.is_canary AND x.status IN `+otaLiveAttempts+`)<$3)
		FROM delivery.terminal_ota_targets t WHERE t.job_id=$1 AND t.device_id=$2 AND t.removed_at IS NULL`,
		j.ID, deviceID, j.BatchSize).Scan(&allowed)
	return allowed, otaErrNotFound(err)
}

func otaSelectableJob(ctx context.Context, tx *sql.Tx, deviceID string) (string, string, error) {
	var jobID, attemptID string
	err := tx.QueryRowContext(ctx, `SELECT job_id::text,attempt_id::text FROM delivery.terminal_ota_attempts
		WHERE device_id=$1 AND status IN `+otaLiveAttempts+` LIMIT 1`, deviceID).Scan(&jobID, &attemptID)
	if err == nil {
		return jobID, attemptID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}
	err = tx.QueryRowContext(ctx, `SELECT j.job_id::text FROM delivery.terminal_ota_targets t JOIN delivery.terminal_ota_jobs j ON j.job_id=t.job_id
	   WHERE t.device_id=$1 AND t.removed_at IS NULL AND j.status IN ('APPROVED_FOR_STAGE','ACTIVE')
		 AND EXISTS (SELECT FROM ops.operation_domain_bindings b WHERE b.ota_job_id=j.job_id)
		 AND j.window_end>clock_timestamp() AND NOT EXISTS(SELECT FROM delivery.terminal_ota_attempts x WHERE x.job_id=j.job_id AND x.device_id=$1)
		 AND (t.is_canary OR EXISTS(SELECT FROM delivery.terminal_ota_targets c JOIN delivery.terminal_ota_attempts x ON x.job_id=c.job_id AND x.device_id=c.device_id
			  WHERE c.job_id=t.job_id AND c.is_canary AND x.status='VERIFIED'))
	   ORDER BY j.created_at,j.job_id LIMIT 1`, deviceID).Scan(&jobID)
	return jobID, "", otaErrNotFound(err)
}

func otaCloseCommand(ctx context.Context, tx *sql.Tx, id string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_outbox SET closed_at=$2 WHERE command_id=$1 AND closed_at IS NULL`, id, now)
	return err
}

func otaStartStage(ctx context.Context, tx *sql.Tx, j OTAJob, a OTAArtifact, f File, m otaManifest, peer OTADevicePeer, now time.Time) (otaAttempt, error) {
	var x otaAttempt
	if (j.Status != "ACTIVE" && j.Status != "APPROVED_FOR_STAGE") || !now.Add(2*time.Second).Before(j.WindowEnd) {
		return x, ErrOTAConflict
	}
	allowed, err := otaStageCanaryGate(ctx, tx, j, peer.DeviceID)
	if err != nil {
		return x, err
	}
	if !allowed {
		return x, ErrOTANotFound
	}
	preflight, reason, err := otaPreflight(ctx, tx, a, m, f, peer.DeviceID, now)
	if err != nil {
		return x, err
	}
	if reason != "" {
		return x, ErrOTAUnavailable
	}
	x = otaAttempt{ID: uuid.NewString(), JobID: j.ID, DeviceID: peer.DeviceID, Status: "STAGING", RowVersion: 1, Epoch: 1, PreBoot: preflight.BootRef}
	_, err = tx.ExecContext(ctx, `INSERT INTO delivery.terminal_ota_attempts(attempt_id,job_id,device_id,row_version,claim_epoch,pre_boot_id,status)
		VALUES($1,$2,$3,1,1,$4,'STAGING')`, x.ID, j.ID, x.DeviceID, x.PreBoot[:])
	if err != nil {
		return x, otaErrConflict(err)
	}
	if err = otaEnqueue(ctx, tx, x, OTAStage, "", "", now); err != nil {
		return x, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_jobs SET row_version=row_version+1,status='ACTIVE' WHERE job_id=$1`, j.ID)
	if err != nil {
		return x, err
	}
	return x, otaAudit(ctx, tx, "", j.ID, x.ID, "stage.reserve", "", "STAGING", "PREFLIGHT_OK")
}

func otaPendingOutbox(ctx context.Context, tx *sql.Tx, x otaAttempt) (otaOutbox, error) {
	return otaFindPendingOutbox(ctx, tx, x.ID, true)
}

func otaFindPendingOutbox(ctx context.Context, tx *sql.Tx, attemptID string, lock bool) (otaOutbox, error) {
	query := `SELECT ` + otaOutboxColumns + ` FROM delivery.terminal_ota_outbox
		WHERE attempt_id=$1 AND closed_at IS NULL ORDER BY next_dispatch_at,command_id LIMIT 1`
	if lock {
		query += " FOR UPDATE"
	}
	row := tx.QueryRowContext(ctx, query, attemptID)
	o, err := otaScanOutbox(row)
	if errors.Is(err, sql.ErrNoRows) {
		return o, nil
	}
	return o, err
}

func otaExpiredOrMoved(ctx context.Context, tx *sql.Tx, j OTAJob, x otaAttempt, o otaOutbox, peer OTADevicePeer, now time.Time) (otaOutbox, error) {
	if o.CommandID == "" || o.Stream == [32]byte{} {
		return o, nil
	}
	sameStream := o.Stream == peer.StreamSHA256 && o.Epoch == peer.LeaseEpoch
	if sameStream && o.ReceiptDue != nil && now.Before(*o.ReceiptDue) {
		return otaOutbox{}, nil
	}
	if err := otaCloseCommand(ctx, tx, o.CommandID, now); err != nil {
		return otaOutbox{}, err
	}
	switch x.Status {
	case "STAGING", "STAGED", "READY":
		return otaOutbox{}, otaSetState(ctx, tx, j, x, "EXPIRED", "stage.expire", "LEASE_OR_WINDOW_ELAPSED", "")
	case "APPLIED_PENDING_REBOOT", "APPLY_MAY_HAVE_STARTED", "REBOOT_MAY_HAVE_STARTED", "RECOVERY_PENDING", "VERIFYING", OTAUnknown:
		if x.Status != OTAUnknown {
			if err := otaSetState(ctx, tx, j, x, OTAUnknown, "effect.reconcile", "DELIVERY_UNCERTAIN", ""); err != nil {
				return otaOutbox{}, err
			}
		}
		if o.Action == OTAReconcile && sameStream {
			return otaOutbox{}, nil
		}
		origin := o.CommandID
		if o.Action == OTAReconcile && o.OriginID != "" {
			origin = o.OriginID
		}
		if err := otaEnqueue(ctx, tx, x, OTAReconcile, "", origin, now); err != nil {
			return otaOutbox{}, err
		}
		return otaPendingOutbox(ctx, tx, x)
	default:
		return otaOutbox{}, nil
	}
}

func otaQueueObservation(ctx context.Context, tx *sql.Tx, a otaAttempt, peer OTADevicePeer, now time.Time) (otaOutbox, error) {
	var known bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM delivery.terminal_ota_outbox WHERE attempt_id=$1
		AND action='RECONCILE' AND claim_epoch=$2 AND stream_sha256 IS NOT NULL)`, a.ID, peer.LeaseEpoch).Scan(&known)
	if err != nil || known {
		return otaOutbox{}, err
	}
	var origin string
	err = tx.QueryRowContext(ctx, `SELECT o.command_id::text FROM delivery.terminal_ota_outbox o
		JOIN delivery.terminal_ota_step_grants g ON g.command_id=o.command_id WHERE o.attempt_id=$1
		ORDER BY g.issued_at DESC,o.command_id DESC LIMIT 1`, a.ID).Scan(&origin)
	if errors.Is(err, sql.ErrNoRows) {
		return otaOutbox{}, nil
	}
	if err != nil {
		return otaOutbox{}, err
	}
	if err := otaEnqueue(ctx, tx, a, OTAReconcile, "", origin, now); err != nil {
		return otaOutbox{}, err
	}
	return otaPendingOutbox(ctx, tx, a)
}

// ReserveOTACommand claims committed outbox ownership under the physical
// device fence. A different stream can only reconcile a prior delivery.
func (s *PGStore) ReserveOTACommand(ctx context.Context, peer OTADevicePeer) (OTACommand, error) {
	return s.reserveOTACommand(ctx, peer, true)
}

func (s *PGStore) ReserveOTAReconciliation(ctx context.Context, peer OTADevicePeer) (OTACommand, error) {
	return s.reserveOTACommand(ctx, peer, false)
}

func (s *PGStore) reserveOTACommand(ctx context.Context, peer OTADevicePeer, acceptNew bool) (OTACommand, error) {
	if !otaPeerValid(peer) {
		return OTACommand{}, ErrOTAUnauthenticated
	}
	out, err := otaTx(ctx, s, false, func(ctx context.Context, tx *sql.Tx) (OTACommand, error) {
		var out OTACommand
		jobID, attemptID, err := otaSelectableJob(ctx, tx, peer.DeviceID)
		if errors.Is(err, ErrOTANotFound) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		if !acceptNew && attemptID == "" {
			return out, nil
		}
		var boundDomain, boundID string
		var boundVerb OperationVerb
		if acceptNew {
			if attemptID == "" {
				boundDomain, boundID, boundVerb = "ota_job_id", jobID, OperationOTAStage
			} else {
				discovered, err := otaFindPendingOutbox(ctx, tx, attemptID, false)
				if err != nil {
					return out, err
				}
				boundDomain, boundID, boundVerb = otaDispatchOperationBinding(jobID, discovered)
			}
			if boundVerb != "" {
				if _, err := lockBoundOperationTx(ctx, tx, boundDomain, boundID, boundVerb); err != nil {
					if errors.Is(err, ErrOperationTarget) || errors.Is(err, ErrOperationDenied) || errors.Is(err, sql.ErrNoRows) {
						if attemptID == "" {
							return out, nil
						}
						boundDomain, boundID, boundVerb = "", "", ""
					} else {
						return out, err
					}
				}
			}
		}
		if err := lockDeviceEffectRows(ctx, tx, []string{peer.DeviceID}, true); err != nil {
			return out, otaDeviceLockError(err)
		}
		lockedJob, lockedAttempt, err := otaSelectableJob(ctx, tx, peer.DeviceID)
		if errors.Is(err, ErrOTANotFound) || err == nil && (jobID != lockedJob || attemptID != lockedAttempt) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		j, _, err := otaLoadJob(ctx, tx, jobID, false)
		if err != nil {
			return out, err
		}
		a, f, err := otaLoadArtifact(ctx, tx, j.ArtifactID, true)
		if err != nil {
			return out, err
		}
		j, creator, err := otaLoadJob(ctx, tx, jobID, true)
		if err != nil {
			return out, err
		}
		var eligible bool
		err = tx.QueryRowContext(ctx, `SELECT removed_at IS NULL FROM delivery.terminal_ota_targets WHERE job_id=$1 AND device_id=$2 FOR UPDATE`,
			j.ID, peer.DeviceID).Scan(&eligible)
		if err != nil {
			return out, otaErrNotFound(err)
		}
		if !eligible {
			return out, ErrOTANotFound
		}
		if _, err = otaReadBoundDevice(ctx, tx, j.ID, peer.DeviceID, a.Profile, &peer); err != nil {
			return out, err
		}
		now, err := otaNow(ctx, tx)
		if err != nil {
			return out, err
		}
		var x otaAttempt
		if attemptID == "" {
			if err = deviceEffectConflict(ctx, tx, peer.DeviceID, deviceEffectOTA); err != nil {
				return out, err
			}
			if err = otaCreatorAuthority(ctx, tx, creator, peer.DeviceID, f); err != nil {
				return out, err
			}
			manifest, err := otaValidateArtifactTrust(ctx, tx, a, f, now, true)
			if err != nil {
				return out, err
			}
			allowed, err := claimBoundOperationTx(ctx, s, tx, boundDomain, boundID, peer.DeviceID,
				otaOperationSlot(OperationOTAStage), true, OperationOTAStage)
			if err != nil || !allowed {
				return out, err
			}
			x, err = otaStartStage(ctx, tx, j, a, f, manifest, peer, now)
			if err != nil {
				return out, err
			}
		} else {
			x, err = otaLoadAttempt(ctx, tx, attemptID, true)
			if err != nil {
				return out, err
			}
		}
		o, err := otaPendingOutbox(ctx, tx, x)
		if err != nil {
			return out, err
		}
		if (o.CommandID == "" || o.Stream == [32]byte{}) && !now.Before(j.WindowEnd) {
			if o.CommandID != "" && o.Action != OTAReconcile {
				if err = otaCloseCommand(ctx, tx, o.CommandID, now); err != nil {
					return out, err
				}
				o = otaOutbox{}
			}
			switch x.Status {
			case "STAGING", "STAGED", "READY":
				return out, otaSetState(ctx, tx, j, x, "EXPIRED", "window.expire", "LEASE_OR_WINDOW_ELAPSED", "")
			case "APPLIED_PENDING_REBOOT", "RECOVERY_PENDING", "APPLY_MAY_HAVE_STARTED", "REBOOT_MAY_HAVE_STARTED":
				if o.CommandID == "" {
					if err = otaSetState(ctx, tx, j, x, OTAUnknown, "window.expire", "DELIVERY_UNCERTAIN", ""); err != nil {
						return out, err
					}
				}
			}
		}
		o, err = otaExpiredOrMoved(ctx, tx, j, x, o, peer, now)
		if err != nil {
			return out, err
		}
		if o.CommandID == "" && x.LastEffect != nil && (x.Status == "VERIFYING" || x.Status == OTAUnknown || !now.Before(j.WindowEnd)) {
			o, err = otaQueueObservation(ctx, tx, x, peer, now)
			if err != nil {
				return out, err
			}
		}
		if o.CommandID == "" {
			return out, nil
		}
		if o.Action != OTAReconcile {
			if !acceptNew {
				return out, nil
			}
			domain, id, verb := otaDispatchOperationBinding(j.ID, o)
			if id != boundID || domain != boundDomain || verb != boundVerb || verb == "" {
				return out, nil
			}
			if attemptID != "" {
				// A stage reservation and its download grant share a single
				// slot. A later phase is validated here, then consumed at grant.
				if verb == OperationOTAStage {
					return out, nil
				}
				allowed, err := claimBoundOperationTx(ctx, s, tx, domain, id, peer.DeviceID, otaOperationSlot(verb), false, verb)
				if err != nil || !allowed {
					return out, err
				}
			}
			if err = deviceEffectConflict(ctx, tx, peer.DeviceID, deviceEffectOTA); err != nil {
				return out, err
			}
			if _, err = otaValidateArtifactTrust(ctx, tx, a, f, now, true); err != nil {
				return out, err
			}
			if o.Action == OTAStage {
				if err = otaCreatorAuthority(ctx, tx, creator, peer.DeviceID, f); err != nil {
					return out, err
				}
			} else {
				if !otaEffectWindow(j, now) || j.Status == "STOPPED" && o.Action != OTARecover {
					return out, nil
				}
				if _, err = otaRecheckApproval(ctx, tx, j, a, f, x, o, now); err != nil {
					return out, err
				}
			}
		}
		if o.Action == OTAReconcile {
			_, _, readOnly, err := readOperationFence(ctx, tx)
			if err != nil || readOnly {
				return out, err
			}
		}
		o.Epoch = peer.LeaseEpoch
		out = otaCommandFor(j, a, x, o)
		out.BindingSHA256, err = out.bindingDigest()
		if err != nil {
			return out, err
		}
		out.Challenge = otaStreamChallenge(peer, out.ID, out.BindingSHA256)
		var nonce []byte
		if o.Action == OTAReconcile {
			nonce = make([]byte, 32)
			if _, err = rand.Read(nonce); err != nil {
				return out, err
			}
		}
		until := now.Add(90 * time.Second)
		if o.Action != OTAReconcile && j.WindowEnd.Before(until) {
			until = j.WindowEnd
		}
		_, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_outbox SET claim_epoch=$2,binding_sha256=$3,receipt_due_at=$4,
			send_lease_until=$4,peer_cert_sha256=$5,stream_sha256=$6,challenge=$7,observation_nonce=$8,next_dispatch_at=$9
			WHERE command_id=$1 AND stream_sha256 IS NULL AND closed_at IS NULL`,
			out.ID, peer.LeaseEpoch, out.BindingSHA256[:], until, peer.CertificateSHA256[:], peer.StreamSHA256[:], out.Challenge[:], nonce, now)
		if err != nil {
			return out, otaErrConflict(err)
		}
		_, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_attempts SET claim_epoch=$2 WHERE attempt_id=$1`, x.ID, peer.LeaseEpoch)
		return out, err
	})
	if err == nil && out.ID == "" {
		err = ErrOTANotFound
	}
	return out, err
}

func otaDispatchOperationBinding(jobID string, o otaOutbox) (string, string, OperationVerb) {
	switch o.Action {
	case OTAStage:
		return "ota_job_id", jobID, OperationOTAStage
	case OTAApply, OTAReboot, OTARecover:
		return "ota_approval_id", o.ApprovalID, otaOperationVerb(o.Action)
	default:
		return "", "", ""
	}
}

func otaDeviceLockError(err error) error {
	if errors.Is(err, ErrOTANotFound) {
		return ErrOTAUnauthenticated
	}
	return err
}

func otaCommandContext(ctx context.Context, tx *sql.Tx, p OTADevicePeer, commandID string) (OTAJob, OTAArtifact, File, otaAttempt, otaOutbox, error) {
	var o otaOutbox
	var j OTAJob
	var a OTAArtifact
	var f File
	var x otaAttempt
	discovery, err := otaLoadOutbox(ctx, tx, commandID, false)
	if err != nil {
		return j, a, f, x, o, err
	}
	j, a, f, x, err = otaPhaseContextForPeer(ctx, tx, p, discovery.AttemptID)
	if err != nil {
		return j, a, f, x, o, err
	}
	o, err = otaLoadOutbox(ctx, tx, commandID, true)
	if err != nil {
		return j, a, f, x, o, err
	}
	if o.AttemptID != x.ID || o.Epoch != p.LeaseEpoch || o.Stream != p.StreamSHA256 || o.PeerCert != p.CertificateSHA256 {
		return j, a, f, x, o, ErrOTAUnauthenticated
	}
	return j, a, f, x, o, nil
}

func otaPhaseContextForPeer(ctx context.Context, tx *sql.Tx, p OTADevicePeer, attemptID string) (OTAJob, OTAArtifact, File, otaAttempt, error) {
	x, err := otaLoadAttempt(ctx, tx, attemptID, false)
	if err != nil {
		return OTAJob{}, OTAArtifact{}, File{}, x, err
	}
	if x.DeviceID != p.DeviceID {
		return OTAJob{}, OTAArtifact{}, File{}, x, ErrOTAUnauthenticated
	}
	j, a, f, x, err := otaPhaseContext(ctx, tx, x.JobID, attemptID)
	if err != nil {
		return j, a, f, x, err
	}
	_, err = otaReadBoundDevice(ctx, tx, j.ID, p.DeviceID, a.Profile, &p)
	return j, a, f, x, err
}

func (s *PGStore) AuthorizeOTADownload(ctx context.Context, peer OTADevicePeer, artifactID, attemptID string) (OTAArtifact, error) {
	if !otaPeerValid(peer) || !canonicalAccountUUID(artifactID) || !canonicalAccountUUID(attemptID) {
		return OTAArtifact{}, ErrOTAUnauthenticated
	}
	artifact, err := otaTx(ctx, s, false, func(ctx context.Context, tx *sql.Tx) (OTAArtifact, error) {
		attempt, err := otaLoadAttempt(ctx, tx, attemptID, false)
		if err != nil || attempt.DeviceID != peer.DeviceID {
			return OTAArtifact{}, ErrOTAUnauthenticated
		}
		if _, err := lockBoundOperationTx(ctx, tx, "ota_job_id", attempt.JobID, OperationOTAStage); err != nil {
			return OTAArtifact{}, operationOTAError(err)
		}
		j, a, f, x, err := otaPhaseContextForPeer(ctx, tx, peer, attemptID)
		if err != nil {
			return OTAArtifact{}, err
		}
		if x.Status != "STAGING" || a.ID != artifactID || j.Status != "ACTIVE" {
			return OTAArtifact{}, ErrOTAConflict
		}
		o, err := otaPendingOutbox(ctx, tx, x)
		if err != nil {
			return OTAArtifact{}, err
		}
		now, err := otaNow(ctx, tx)
		if err != nil {
			return OTAArtifact{}, err
		}
		if o.Action != OTAStage || o.Epoch != peer.LeaseEpoch || o.Stream != peer.StreamSHA256 ||
			o.PeerCert != peer.CertificateSHA256 || o.ReceiptDue == nil || !now.Before(*o.ReceiptDue) {
			return OTAArtifact{}, ErrOTAUnauthenticated
		}
		allowed, err := verifyBoundOperationTx(ctx, s, tx, "ota_job_id", j.ID, peer.DeviceID, otaOperationSlot(OperationOTAStage), OperationOTAStage)
		if err != nil || !allowed {
			return OTAArtifact{}, err
		}
		_, creator, err := otaLoadJob(ctx, tx, j.ID, false)
		if err != nil {
			return OTAArtifact{}, err
		}
		if err = otaCreatorAuthority(ctx, tx, creator, peer.DeviceID, f); err != nil {
			return OTAArtifact{}, err
		}
		if _, err = otaValidateArtifactTrust(ctx, tx, a, f, now, true); err != nil {
			return OTAArtifact{}, err
		}
		return a, nil
	})
	if err == nil && artifact.ID == "" {
		err = ErrOTAConflict
	}
	return artifact, err
}

// AuthorizeOTAFixturePeer checks enrolled fixture identity before the
// dedicated transport advertises a stream lease. Every later operation repeats
// this identity check with the frozen target in its own transaction.
func (s *PGStore) AuthorizeOTAFixturePeer(ctx context.Context, p OTADevicePeer) error {
	if !otaPeerValid(p) {
		return ErrOTAUnauthenticated
	}
	_, err := otaTx(ctx, s, true, func(ctx context.Context, tx *sql.Tx) (struct{}, error) {
		var out struct{}
		var profile OTAProfile
		var cert []byte
		err := tx.QueryRowContext(ctx, `SELECT f.certificate_sha256,f.profile_id::text,f.profile_revision,p.platform,p.arch
			FROM delivery.terminal_ota_fixture_devices f JOIN delivery.terminal_ota_profiles p ON p.profile_id=f.profile_id AND p.revision=f.profile_revision
			WHERE f.device_id=$1`, p.DeviceID).Scan(&cert, &profile.ID, &profile.Revision, &profile.Platform, &profile.Arch)
		if errors.Is(err, sql.ErrNoRows) {
			return out, ErrOTAUnauthenticated
		}
		if err != nil {
			return out, err
		}
		f, err := otaReadFixtureDevice(ctx, tx, p.DeviceID, profile)
		if err != nil {
			return out, err
		}
		e, err := moleReadEnrollment(ctx, tx, p.DeviceID, false)
		if err != nil {
			return out, otaDeviceLockError(otaErrNotFound(err))
		}
		if !e.valid || !e.approved.Equal(f.approvedAt) || e.id != f.enrollmentID || e.digest != f.tokenSHA || !f.capable ||
			p.TokenSHA256 != e.digest || p.CertificateSHA256 != f.cert {
			return out, ErrOTAUnauthenticated
		}
		return out, nil
	})
	return err
}
