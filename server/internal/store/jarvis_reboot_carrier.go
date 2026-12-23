package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

// OpenJarvisRebootStream authenticates the active enrollment before it offers
// a current recovery lease. Older enrollments without a usable Draft binding
// retain native recovery access and receive no Draft lease.
func (s *PGStore) OpenJarvisRebootStream(ctx context.Context, deviceID, token, generation string) (bool, error) {
	return s.refreshJarvisRebootStream(ctx, deviceID, token, generation, false)
}

func (s *PGStore) RenewJarvisRebootStream(ctx context.Context, deviceID, token, generation string) (bool, error) {
	return s.refreshJarvisRebootStream(ctx, deviceID, token, generation, true)
}

func (s *PGStore) refreshJarvisRebootStream(ctx context.Context, deviceID, token, generation string, renew bool) (bool, error) {
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := lockStrictEnrollment(ctx, tx, deviceID, token); err != nil {
		return false, err
	}
	var leased bool
	if generation != "" {
		query := `SELECT jarvis.open_action_draft_online_lease($1,$2,$3)`
		if renew {
			query = `SELECT jarvis.renew_action_draft_online_lease($1,$2,$3)`
		}
		if err := tx.QueryRowContext(ctx, query, deviceID, generation, token).Scan(&leased); err != nil {
			return false, err
		}
	}
	return leased, tx.Commit()
}

func (s *PGStore) ReleaseJarvisRebootStream(ctx context.Context, deviceID, generation string) error {
	_, err := s.db.ExecContext(ctx, `SELECT jarvis.release_action_draft_online_lease($1,$2)`, deviceID, generation)
	return err
}

type jarvisClaimCandidate struct {
	job     JarvisReboot
	draftID string
}

// The pre-lock read discovers the candidate and its required lock order. It
// never authorizes a send. The same binding is checked after acquiring locks.
func readJarvisClaimCandidate(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, deviceID, token, jobID string) (jarvisClaimCandidate, error) {
	var c jarvisClaimCandidate
	query := `SELECT d.job_id,d.device_id,d.command_id,d.proposal_sha,d.dispatcher_id,d.dispatcher_credential_sha,
		d.queued_at,d.expires_at,COALESCE((SELECT draft_id::text FROM jarvis.action_draft_receipts r
		WHERE r.recovery_job_id=d.job_id),'')
		FROM jarvis.recovery_dispatches d WHERE d.device_id=$1 AND d.enrollment_token_sha=$2
		AND d.state='QUEUED' AND d.expires_at>clock_timestamp()`
	args := []any{deviceID, jarvisDigest([]byte(token))}
	if jobID != "" {
		query += ` AND d.job_id=$3 FOR UPDATE OF d`
		args = append(args, jobID)
	}
	err := q.QueryRowContext(ctx, query, args...).Scan(&c.job.JobID, &c.job.DeviceID, &c.job.CommandID,
		&c.job.ProposalSHA, &c.job.DispatcherID, &c.job.AuthSHA, &c.job.QueuedAt, &c.job.ExpiresAt, &c.draftID)
	return c, err
}

// ClaimJarvisReboot returns a command only after committing its reservation.
// Both the native and Draft paths check current action and device authority.
func (s *PGStore) ClaimJarvisReboot(ctx context.Context, deviceID, token, generation string, options JarvisDraftHandoffOptions) (*JarvisReboot, error) {
	if device.IsTaskLabDevice(deviceID) {
		return nil, ErrStrictEnrollmentInactive
	}
	candidate, err := readJarvisClaimCandidate(ctx, s.db, deviceID, token, "")
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out, err := s.claimJarvisRebootCandidate(ctx, candidate, token, generation, options)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrJarvisConflict) || errors.Is(err, ErrRBACEmergencyReadOnly) {
		return nil, nil
	}
	return out, err
}

func (s *PGStore) claimJarvisRebootCandidate(ctx context.Context, candidate jarvisClaimCandidate, token, generation string,
	options JarvisDraftHandoffOptions) (*JarvisReboot, error) {
	var out *JarvisReboot
	var claimErr error
	lockErr := s.WithScopeAuthorityContext(ctx, false, func(held context.Context) {
		out, claimErr = s.claimJarvisRebootOnScope(held, candidate, token, generation, options)
	})
	if lockErr != nil {
		return nil, lockErr
	}
	return out, claimErr
}

func (s *PGStore) claimJarvisRebootOnScope(ctx context.Context, candidate jarvisClaimCandidate, token, generation string,
	options JarvisDraftHandoffOptions) (*JarvisReboot, error) {
	tx, err := beginDeviceEffectTx(ctx, s.db, sql.LevelReadCommitted)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	job := candidate.job
	if candidate.draftID != "" && !canonicalAccountUUID(generation) {
		return nil, ErrJarvisConflict
	}
	verb := OperationRebootRecovery
	if candidate.draftID != "" {
		verb = OperationControlledBoot
	}
	record, err := lockBoundOperationTx(ctx, tx, "recovery_command_id", job.CommandID, verb)
	if errors.Is(err, ErrOperationDenied) {
		if err := jarvisDeviceEffectLock(ctx, tx, job.DeviceID); err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE jarvis.recovery_dispatches SET state='EXPIRED'
			WHERE job_id=$1 AND command_id=$2 AND state='QUEUED'`, job.JobID, job.CommandID); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return nil, ErrJarvisConflict
	}
	if err != nil {
		return nil, err
	}
	var exactBinding bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.operation_domain_bindings WHERE request_id=$1
		AND kind='reboot' AND recovery_job_id=$2)`, record.ID, job.JobID).Scan(&exactBinding)
	if err != nil {
		return nil, err
	}
	if !exactBinding {
		return nil, ErrJarvisConflict
	}
	if err := lockDeviceEffectRows(ctx, tx, record.snapshot.Spec.DeviceIDs, true); err != nil {
		return nil, err
	}
	var liveUntil time.Time
	if candidate.draftID != "" {
		liveUntil, err = authorizeJarvisDraftClaimTx(ctx, tx, job, candidate.draftID, token, generation, record.ID, options)
		if jarvisDraftClaimDenied(err) {
			return nil, ErrJarvisConflict
		}
	} else {
		liveUntil, err = s.authorizeNativeJarvisClaimTx(ctx, tx, job, token, options.Preflight)
		if errors.Is(err, ErrJarvisAgentForbidden) {
			if _, settleErr := tx.ExecContext(ctx, `UPDATE jarvis.recovery_dispatches SET state='EXPIRED'
				WHERE job_id=$1 AND command_id=$2 AND state='QUEUED'`, job.JobID, job.CommandID); settleErr != nil {
				return nil, settleErr
			}
			if settleErr := tx.Commit(); settleErr != nil {
				return nil, settleErr
			}
			return nil, ErrJarvisConflict
		}
	}
	if err != nil {
		return nil, err
	}
	var lockedJobID string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM jarvis.recovery_jobs WHERE id=$1 FOR UPDATE`, job.JobID).Scan(&lockedJobID); err != nil {
		return nil, err
	}
	current, err := readJarvisClaimCandidate(ctx, tx, job.DeviceID, token, job.JobID)
	if err != nil {
		return nil, err
	}
	if !candidate.sameBinding(current) {
		return nil, ErrJarvisConflict
	}
	allowed, changed, err := productionOperationReview(s).claimPermitTx(ctx, tx, &record, job.DeviceID, recoveryRebootSlot, true)
	if err != nil {
		return nil, err
	}
	if changed {
		if err := advanceOperationEvents(ctx, tx); err != nil {
			return nil, err
		}
	}
	if !allowed {
		if _, err := tx.ExecContext(ctx, `UPDATE jarvis.recovery_dispatches SET state='EXPIRED'
			WHERE job_id=$1 AND command_id=$2 AND state='QUEUED'`, job.JobID, job.CommandID); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return nil, ErrJarvisConflict
	}
	result, err := reserveJarvisRebootTx(ctx, tx, job.JobID, job.DeviceID, token, liveUntil)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &result, nil
}

func jarvisDraftClaimDenied(err error) bool {
	return errors.Is(err, ErrJarvisDraftDisabled) || errors.Is(err, ErrJarvisDraftStale) ||
		errors.Is(err, ErrJarvisDraftSession) || errors.Is(err, ErrJarvisDraftDeviceNotReady) ||
		errors.Is(err, ErrJarvisAgentForbidden) || errors.Is(err, ErrJarvisAgentNotFound) ||
		errors.Is(err, ErrRBACRouteUnregistered) || errors.Is(err, ErrRBACPolicyUnavailable)
}

func (c jarvisClaimCandidate) sameBinding(other jarvisClaimCandidate) bool {
	a, b := c.job, other.job
	return c.draftID == other.draftID && a.JobID == b.JobID && a.DeviceID == b.DeviceID &&
		a.CommandID == b.CommandID && a.ProposalSHA == b.ProposalSHA && a.DispatcherID == b.DispatcherID &&
		a.AuthSHA == b.AuthSHA && a.QueuedAt.Equal(b.QueuedAt) && a.ExpiresAt.Equal(b.ExpiresAt)
}

const nativeJarvisDispatchAudit = "governance.recovery.dispatch"

type nativeJarvisRebootAuthority struct {
	sessionEnd time.Time
	version    int64
	digest     [sha256.Size]byte
}

type nativeJarvisSession struct {
	generation time.Time
	id         string
	expiresAt  time.Time
}

func lockNativeJarvisSession(ctx context.Context, tx *sql.Tx, userID, credentialSHA string) (nativeJarvisSession, error) {
	var live nativeJarvisSession
	// Match account mutation lock order before locking any device rows.
	err := tx.QueryRowContext(ctx, `SELECT created_at FROM iam.users
		WHERE id=$1 AND rbac_disabled_at IS NULL AND principal_kind='human' AND service_target='' FOR SHARE`, userID).Scan(&live.generation)
	if errors.Is(err, sql.ErrNoRows) {
		return live, ErrJarvisAgentForbidden
	}
	if err != nil {
		return live, err
	}
	err = tx.QueryRowContext(ctx, `SELECT expires_at,session_id::text FROM iam.auth_tokens
		WHERE token_hash=$1 AND user_id=$2 AND credential_version=1 AND share_scope IS NULL
		AND session_id IS NOT NULL AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR SHARE`,
		credentialSHA, userID).Scan(&live.expiresAt, &live.id)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisAgentForbidden
	}
	return live, err
}

func readNativeJarvisRebootAuthority(ctx context.Context, tx *sql.Tx, userID, credentialSHA, deviceID string) (nativeJarvisRebootAuthority, error) {
	var out nativeJarvisRebootAuthority
	live, err := lockNativeJarvisSession(ctx, tx, userID, credentialSHA)
	if err != nil {
		return out, err
	}
	out.sessionEnd = live.expiresAt
	var actions []configRBACActionStamp
	for _, action := range []string{"governance.recovery.write", "device.read", "device.reboot"} {
		state, err := readRBACActionState(ctx, tx, userID, action)
		if err != nil {
			return out, err
		}
		if state.emergencyReadOnly {
			return out, ErrRBACEmergencyReadOnly
		}
		permission, err := state.authority(ctx, tx, []string{deviceID})
		if err != nil {
			return out, err
		}
		if !permission.Allowed {
			return out, ErrJarvisAgentForbidden
		}
		out.version = permission.Version
		actions = append(actions, configRBACActionStamp{action, permission.Digest})
	}
	var placement json.RawMessage
	err = tx.QueryRowContext(ctx, `SELECT jsonb_build_array(e.id,EXTRACT(epoch FROM e.approved_at),
		e.target_org_project_id,e.target_org_labels,
		(SELECT jsonb_object_agg(l.key,EXTRACT(epoch FROM l.updated_at)) FROM fleet.device_labels l
		 JOIN fleet.label_keys k ON k.key=l.key AND k.kind='dimension' WHERE l.device_id=e.device_id))
		FROM fleet.device_enrollments e WHERE e.device_id=$1 AND e.status='active' AND e.revoked_at IS NULL`,
		deviceID).Scan(&placement)
	if errors.Is(err, sql.ErrNoRows) {
		return out, ErrJarvisAgentForbidden
	}
	if err != nil {
		return out, err
	}
	raw, err := json.Marshal(struct {
		Format, Actor, Device, Generation, SessionID string
		Placement                                    json.RawMessage
		Actions                                      []configRBACActionStamp
	}{"jarvis-native-reboot-v1", userID, deviceID, live.generation.UTC().Format(jarvisDraftMicros), live.id, placement, actions})
	out.digest = sha256.Sum256(raw)
	return out, err
}

func (s *PGStore) nativeJarvisRebootReady(ctx context.Context, tx *sql.Tx, id string, preflight ...func(*device.Device) error) error {
	dev, err := s.getDeviceForQuery(ctx, tx, id)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(dev.Capabilities.SupportedFeatures, func(feature string) bool {
		return strings.EqualFold(strings.TrimSpace(feature), "command_reboot")
	}) {
		return ErrJarvisConflict
	}
	if len(preflight) != 0 && preflight[0] != nil && preflight[0](dev) != nil {
		return ErrJarvisConflict
	}
	return nil
}

func (s *PGStore) authorizeNativeJarvisClaimTx(ctx context.Context, tx *sql.Tx, job JarvisReboot, token string,
	preflight func(*device.Device) error) (time.Time, error) {
	authority, err := readNativeJarvisRebootAuthority(ctx, tx, job.DispatcherID, job.AuthSHA, job.DeviceID)
	if err != nil {
		return time.Time{}, err
	}
	var frozen []byte
	err = tx.QueryRowContext(ctx, `SELECT request_sha256 FROM iam.rbac_audit
		WHERE actor_user_id=$1 AND operation=$2 AND subject_ref=$3 AND request_id=$4`,
		job.DispatcherID, nativeJarvisDispatchAudit, job.JobID, job.CommandID).Scan(&frozen)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !bytes.Equal(frozen, authority.digest[:]) {
		return time.Time{}, ErrJarvisAgentForbidden
	}
	if err != nil {
		return time.Time{}, err
	}
	if err := jarvisDeviceEffectLock(ctx, tx, job.DeviceID); err != nil {
		return time.Time{}, err
	}
	if err := lockStrictEnrollment(ctx, tx, job.DeviceID, token); err != nil {
		return time.Time{}, err
	}
	if err := s.nativeJarvisRebootReady(ctx, tx, job.DeviceID, preflight); err != nil {
		return time.Time{}, err
	}
	if err := jarvisDeviceEffectAvailable(ctx, tx, job.DeviceID); err != nil {
		return time.Time{}, err
	}
	return authority.sessionEnd, nil
}
