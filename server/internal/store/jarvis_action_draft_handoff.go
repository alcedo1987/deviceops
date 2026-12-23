package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

var ErrJarvisDraftDisabled = errors.New("Jarvis draft handoff disabled")

type JarvisDraftHandoffOptions struct {
	Preflight func(*device.Device) error
}

type JarvisDraftConfirmation struct {
	Key, SnapshotSHA256, ProposalSHA256         string
	RequestSHA256                               [32]byte
	ExpectedPolicyVersion, ExpectedAuthzVersion int64
	VerifyPreview                               func(JarvisActionDraft, time.Time) error
}

type JarvisDraftReceipt struct {
	DraftID           string    `json:"draft_id"`
	RequestID         string    `json:"request_id,omitempty"`
	State             string    `json:"state"`
	Revision          int64     `json:"revision"`
	RecoveryJobID     string    `json:"recovery_job_id"`
	CommandID         string    `json:"command_id"`
	GateGeneration    int64     `json:"gate_generation"`
	QueuedAt          time.Time `json:"queued_at"`
	DispatchExpiresAt time.Time `json:"dispatch_expires_at"`
}

type jarvisDraftGate struct {
	preview, handoff bool
	generation       int64
}

func readJarvisDraftGate(ctx context.Context, tx *sql.Tx, lock bool) (jarvisDraftGate, error) {
	var gate jarvisDraftGate
	source := "jarvis.action_draft_runtime_gate"
	if lock {
		source = "jarvis.lock_action_draft_gate()"
	}
	err := tx.QueryRowContext(ctx, `SELECT preview_enabled,handoff_enabled,generation
		FROM `+source+` WHERE action='controlled_reboot'`).
		Scan(&gate.preview, &gate.handoff, &gate.generation)
	return gate, err
}

type jarvisDraftLease struct {
	stream, enrollment string
	generation, until  time.Time
}

func readJarvisDraftLease(ctx context.Context, tx *sql.Tx, id string, lock bool) (jarvisDraftLease, error) {
	var lease jarvisDraftLease
	source := "jarvis.action_draft_online_leases"
	if lock {
		source = "jarvis.lock_action_draft_online_lease($1)"
	}
	err := tx.QueryRowContext(ctx, `SELECT stream_generation::text,enrollment_id::text,enrollment_generation,expires_at
		FROM `+source+` WHERE device_id=$1 AND channel='jarvis_recovery'`, id).
		Scan(&lease.stream, &lease.enrollment, &lease.generation, &lease.until)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return lease, err
}

func (l jarvisDraftLease) ready(target JarvisActionDraftTarget, now time.Time) bool {
	return jarvisDraftTargetReady(target) && l.enrollment == target.EnrollmentID &&
		l.generation.Equal(target.EnrollmentGeneration) && now.Before(l.until)
}

func (s *PGStore) ConfirmJarvisActionDraft(ctx context.Context, access, _ JarvisActionDraftAccess,
	threadID, draftID string, req JarvisDraftConfirmation,
) (JarvisDraftReceipt, error) {
	return s.submitJarvisDraftOperation(ctx, access, threadID, draftID, req)
}

func readJarvisDraftReceipt(ctx context.Context, tx *sql.Tx, draftID string) (JarvisDraftReceipt, string, []byte, error) {
	r := JarvisDraftReceipt{DraftID: draftID}
	var key string
	var digest []byte
	err := tx.QueryRowContext(ctx, `SELECT code,result_revision,recovery_job_id::text,command_id::text,
		gate_generation,queued_at,dispatch_expires_at,idempotency_key,request_sha256,
		COALESCE(operation_request_id::text,
			(SELECT request_id::text FROM ops.operation_domain_bindings b WHERE b.recovery_command_id=r.command_id),'')
		FROM jarvis.action_draft_receipts r WHERE draft_id=$1 AND operation IN ('confirm','approve')`, draftID).
		Scan(&r.State, &r.Revision, &r.RecoveryJobID, &r.CommandID, &r.GateGeneration,
			&r.QueuedAt, &r.DispatchExpiresAt, &key, &digest, &r.RequestID)
	r.QueuedAt, r.DispatchExpiresAt = r.QueuedAt.UTC(), r.DispatchExpiresAt.UTC()
	return r, key, digest, err
}

func authorizeJarvisDraftClaimTx(ctx context.Context, tx *sql.Tx, job JarvisReboot, draftID, token, streamGeneration, requestID string,
	options JarvisDraftHandoffOptions,
) (time.Time, error) {
	var zero time.Time
	gate, err := readJarvisDraftGate(ctx, tx, true)
	if err != nil {
		return zero, err
	}
	if !gate.preview || !gate.handoff || !canonicalAccountUUID(streamGeneration) {
		return zero, ErrJarvisDraftDisabled
	}
	p, err := readJarvisActionDraftPrincipal(ctx, tx, JarvisAgentActor{UserID: job.DispatcherID, SessionSHA: job.AuthSHA})
	if err != nil {
		return zero, err
	}
	if err := jarvisDeviceEffectLock(ctx, tx, job.DeviceID); err != nil {
		return zero, err
	}
	if err := lockStrictEnrollment(ctx, tx, job.DeviceID, token); err != nil {
		return zero, err
	}
	lease, err := readJarvisDraftLease(ctx, tx, job.DeviceID, true)
	if err != nil {
		return zero, err
	}
	if lease.stream != streamGeneration {
		return zero, ErrJarvisDraftDeviceNotReady
	}
	var threadID string
	err = tx.QueryRowContext(ctx, `SELECT thread_id::text FROM jarvis.action_drafts WHERE id=$1`, draftID).Scan(&threadID)
	if err != nil {
		return zero, err
	}
	_, archived, err := readJarvisActionDraftThread(ctx, tx, p, threadID, true)
	if err != nil {
		return zero, err
	}
	d, err := readJarvisActionDraft(ctx, tx, p, threadID, draftID, true, true)
	if err != nil {
		return zero, err
	}
	if archived || !d.SameSession || d.State != "DISPATCHED" || d.requestedTarget != job.DeviceID ||
		d.ProposalSHA256 != job.ProposalSHA || !validJarvisActionDraftOriginals(d) {
		return zero, ErrJarvisDraftStale
	}
	receipt, _, _, err := readJarvisDraftReceipt(ctx, tx, draftID)
	if err != nil {
		return zero, err
	}
	if receipt.RequestID != requestID || receipt.GateGeneration != gate.generation || receipt.RecoveryJobID != job.JobID ||
		receipt.CommandID != job.CommandID || !receipt.QueuedAt.Equal(job.QueuedAt) ||
		!receipt.DispatchExpiresAt.Equal(job.ExpiresAt) {
		return zero, ErrJarvisDraftStale
	}
	target, sha, err := AuthorizeJarvisActionDraftTx(ctx, tx, p, job.DeviceID, RBACActionDraftConfirm, options.Preflight)
	if err != nil {
		return zero, err
	}
	if !jarvisDraftSameFrozenTarget(d.Target, target) || d.AuthoritySHA256 != hex.EncodeToString(sha[:]) {
		return zero, ErrJarvisDraftStale
	}
	if err := jarvisDeviceEffectAvailable(ctx, tx, job.DeviceID); err != nil {
		return zero, err
	}
	now, err := jarvisActionDraftClock(ctx, tx, p)
	if err != nil {
		return zero, err
	}
	if !lease.ready(target, now) {
		return zero, ErrJarvisDraftDeviceNotReady
	}
	return minJarvisDraftTime(p.ExpiresAt, lease.until), nil
}

func minJarvisDraftTime(first time.Time, other ...time.Time) time.Time {
	for _, t := range other {
		if t.Before(first) {
			first = t
		}
	}
	return first
}

func jarvisDraftPreviewReady(ctx context.Context, tx *sql.Tx, access JarvisActionDraftAccess, target JarvisActionDraftTarget, now time.Time) (bool, error) {
	if access.Ready != nil {
		return jarvisDraftTargetReady(target) && access.Ready(ctx, target), nil
	}
	lease, err := readJarvisDraftLease(ctx, tx, target.DeviceID, false)
	return lease.ready(target, now), err
}

func projectJarvisDraftDispatch(ctx context.Context, tx *sql.Tx, d *JarvisActionDraft) error {
	// R2 binds directly to its work order. R1 may still be awaiting an
	// explicit self-confirm, in which case there is no domain receipt yet.
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(d.operation_request_id::text, (
		SELECT r.id::text FROM ops.operation_requests r
		WHERE r.source='agent_draft' AND r.verb='reboot.controlled'
		  AND r.thread_id=d.thread_id AND r.initiator_user_id=d.creator_id
		  AND r.initiator_generation=d.creator_generation AND r.initiator_session_id=d.session_id
		  AND convert_from(r.snapshot,'UTF8')::jsonb #>> '{Operation,Spec,DraftID}'=d.id::text
		LIMIT 1), '') FROM jarvis.action_drafts d WHERE d.id=$1`, d.ID).Scan(&d.OperationRequestID)
	if err != nil {
		return err
	}
	if d.OperationRequestID != "" {
		// The caller has proved current target visibility and thread ownership.
		// Never present an already bound R1 as a second executable gesture.
		d.AllowedActions = nil
	}

	switch d.State {
	case "DISPATCHED", "UNKNOWN_NEEDS_RECONCILE", "SETTLED":
	default:
		return nil
	}
	r, _, _, err := readJarvisDraftReceipt(ctx, tx, d.ID)
	if err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT state FROM jarvis.recovery_dispatches
		WHERE job_id=$1 AND command_id=$2`, r.RecoveryJobID, r.CommandID).Scan(&d.DispatchState); err != nil {
		return err
	}
	d.Receipt = &r
	if r.RequestID != "" {
		d.OperationRequestID = r.RequestID
	}
	d.State = jarvisDraftStateFromDispatch(d.State, d.DispatchState)
	return nil
}

func jarvisDraftStateFromDispatch(current, dispatch string) string {
	if current == "SETTLED" {
		return current
	}
	switch dispatch {
	case "EFFECT_UNKNOWN", "SCHEDULED":
		return "UNKNOWN_NEEDS_RECONCILE"
	case "VERIFIED", "UNHEALTHY", "FAILED", "EXPIRED":
		return "SETTLED"
	}
	return current
}

func projectJarvisDraftActions(ctx context.Context, tx *sql.Tx, access JarvisActionDraftAccess, p JarvisActionDraftPrincipal,
	d *JarvisActionDraft, authority [32]byte, archived bool,
) error {
	d.AllowedActions = []string{}
	if access.Admit == nil || archived || d.State != jarvisDraftPlanning && d.State != jarvisDraftDrafted {
		return nil
	}
	gate, err := readJarvisDraftGate(ctx, tx, false)
	if err != nil {
		return err
	}
	ids := []string{d.requestedTarget}
	if gate.preview && d.State == jarvisDraftDrafted && d.SameSession && d.AuthoritySHA256 == hex.EncodeToString(authority[:]) {
		read, err := ReadRBACActionAuthorityTx(ctx, tx, p.UserID, RBACActionDraftRead, ids)
		if err != nil {
			return err
		}
		if read.Allowed {
			d.AllowedActions = append(d.AllowedActions, "preview")
		}
	}
	cancel, err := ReadRBACActionAuthorityTx(ctx, tx, p.UserID, RBACActionDraftCancel, ids)
	if err != nil {
		return err
	}
	if cancel.Allowed {
		d.AllowedActions = append(d.AllowedActions, "cancel")
	}
	if gate.handoff && slices.Contains(d.AllowedActions, "preview") {
		confirm, err := ReadRBACActionAuthorityTx(ctx, tx, p.UserID, RBACActionDraftConfirm, ids)
		if err != nil {
			return err
		}
		reboot, err := ReadRBACActionAuthorityTx(ctx, tx, p.UserID, "device.reboot", ids)
		if err != nil {
			return err
		}
		if confirm.Allowed && reboot.Allowed {
			d.AllowedActions = append(d.AllowedActions, "confirm")
		}
	}
	return nil
}

func (s *PGStore) JarvisDraftCapabilities(ctx context.Context, access JarvisActionDraftAccess,
	threadID string,
) (map[string]bool, time.Time, error) {
	tx, err := beginJarvisActionDraftTx(ctx, s.db)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer tx.Rollback()
	gate, err := readJarvisDraftGate(ctx, tx, false)
	if err != nil {
		return nil, time.Time{}, err
	}
	p, err := readJarvisActionDraftPrincipal(ctx, tx, access.Actor)
	if err != nil {
		return nil, time.Time{}, err
	}
	if err := admitJarvisDraftAccess(ctx, tx, p, access); err != nil {
		return nil, time.Time{}, err
	}
	_, archived, err := readJarvisActionDraftThread(ctx, tx, p, threadID, false)
	if err != nil {
		return nil, time.Time{}, err
	}
	caps := map[string]bool{"read": true, "preview": gate.preview && !archived, "create": false, "cancel": false, "confirm": false}
	if !archived {
		for capability, action := range map[string]string{
			"create": RBACActionDraftCreate, "cancel": RBACActionDraftCancel, "confirm": RBACActionDraftConfirm,
		} {
			if capability == "create" && !gate.preview || capability == "confirm" && !gate.handoff {
				continue
			}
			err := AdmitJarvisActionDraftTx(ctx, tx, p, action)
			if err != nil && !errors.Is(err, ErrJarvisAgentForbidden) {
				return nil, time.Time{}, err
			}
			caps[capability] = err == nil
		}
	}
	now, err := jarvisActionDraftClock(ctx, tx, p)
	if err != nil {
		return nil, time.Time{}, err
	}
	return caps, now, tx.Commit()
}

func (s *PGStore) JarvisDraftTargetName(ctx context.Context, access JarvisActionDraftAccess, threadID, deviceID string) (string, error) {
	tx, p, _, archived, err := s.openJarvisActionDraft(ctx, access, threadID, false)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if archived {
		return "", ErrJarvisDraftStale
	}
	target, _, err := exactJarvisDraftTarget(ctx, tx, p, deviceID, access.Authorize)
	if err != nil {
		return "", err
	}
	return target.DisplayName, tx.Commit()
}
