package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/google/uuid"
)

const ordinaryRebootSlot = "reboot:command"
const recoveryRebootSlot = "reboot:recovery"

type rebootOperationAdapter struct{ pg *PGStore }

type rebootOperationInput struct {
	Force          bool   `json:"force,omitempty"`
	ProposalSHA256 string `json:"proposal_sha256,omitempty"`
	SnapshotSHA256 string `json:"snapshot_sha256,omitempty"`
	Confirmation   string `json:"confirmation_sha256,omitempty"`
}

// A reboot is the only operation that accepts force, and then only from the
// ordinary native console. Recovery and Draft dispatch always use force=false.
func readRebootOperationInput(spec operationSpec) (rebootOperationInput, error) {
	var in rebootOperationInput
	raw := bytes.TrimSpace(spec.Input)
	if len(raw) > 512 {
		return in, ErrOperationInvalid
	}
	if len(raw) != 0 {
		d := json.NewDecoder(bytes.NewReader(raw))
		if t, err := d.Token(); err != nil || t != json.Delim('{') {
			return in, ErrOperationInvalid
		}
		keys := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			name, ok := key.(string)
			if err != nil || !ok || keys[name] {
				return in, ErrOperationInvalid
			}
			keys[name] = true
			switch name {
			case "force":
				if spec.Verb != OperationRebootDevice && spec.Verb != OperationRebootBatch {
					return in, ErrOperationInvalid
				}
				value, err := d.Token()
				force, ok := value.(bool)
				if err != nil || !ok {
					return in, ErrOperationInvalid
				}
				in.Force = force
			case "proposal_sha256", "snapshot_sha256", "confirmation_sha256":
				value, err := d.Token()
				digest, ok := value.(string)
				if err != nil || !ok || !setupHex(digest, 64) {
					return in, ErrOperationInvalid
				}
				switch name {
				case "proposal_sha256":
					in.ProposalSHA256 = digest
				case "snapshot_sha256":
					in.SnapshotSHA256 = digest
				default:
					in.Confirmation = digest
				}
			default:
				return in, ErrOperationInvalid
			}
		}
		if t, err := d.Token(); err != nil || t != json.Delim('}') {
			return in, ErrOperationInvalid
		}
		if _, err := d.Token(); !errors.Is(err, io.EOF) {
			return in, ErrOperationInvalid
		}
	}
	switch spec.Verb {
	case OperationRebootDevice, OperationRebootBatch:
		if spec.ObjectID != "" || in.ProposalSHA256 != "" || in.SnapshotSHA256 != "" || in.Confirmation != "" {
			return in, ErrOperationInvalid
		}
	case OperationRebootRecovery:
		if !operationUUID(spec.ObjectID) || in.ProposalSHA256 == "" || in.SnapshotSHA256 != "" || in.Confirmation != "" {
			return in, ErrOperationInvalid
		}
	case OperationControlledBoot:
		if spec.DraftID == "" || spec.ObjectID != spec.DraftID || in.ProposalSHA256 == "" ||
			in.SnapshotSHA256 == "" || in.Confirmation == "" {
			return in, ErrOperationInvalid
		}
	default:
		return in, ErrOperationInvalid
	}
	return in, nil
}

func (a rebootOperationAdapter) resolve(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) (operationSpec, error) {
	in, err := readRebootOperationInput(spec)
	if err != nil {
		return spec, err
	}
	spec.Input, err = json.Marshal(in)
	if err != nil {
		return spec, err
	}
	if spec.Verb != OperationRebootRecovery && spec.Verb != OperationControlledBoot {
		return spec, nil
	}
	var target string
	if spec.Verb == OperationRebootRecovery {
		err = tx.QueryRowContext(ctx, `SELECT device_id FROM jarvis.recovery_jobs WHERE id=$1`, spec.ObjectID).Scan(&target)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT requested_target_id FROM jarvis.action_drafts WHERE id=$1 AND thread_id=$2
			AND creator_id=$3 AND creator_generation=$4 AND session_id=$5`,
			spec.DraftID, spec.ThreadID, actor.user, actor.generation, actor.session).Scan(&target)
	}
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrOperationTarget
	}
	if err != nil {
		return spec, err
	}
	if len(spec.DeviceIDs) != 0 && (len(spec.DeviceIDs) != 1 || spec.DeviceIDs[0] != target) {
		return spec, ErrOperationTarget
	}
	spec.DeviceIDs = []string{target}
	return spec, nil
}

func checkOperationRebootCapability(dev *device.Device, now time.Time) (capability.Decision, error) {
	cfg, err := capability.ConfigFromEnv(os.Getenv)
	if err != nil {
		return capability.Decision{}, err
	}
	gate, err := capability.NewCommandGate(cfg, nil)
	if err != nil {
		return capability.Decision{}, err
	}
	decision, _, allowed := gate.AllowsOrdinary(device.CommandTypeReboot, capability.Facts{
		Platform: dev.Platform, SupportedFeatures: dev.Capabilities.SupportedFeatures,
		CapabilitiesReceivedAt: dev.CapabilitiesReceivedAt,
	}, now)
	if !allowed {
		return decision, ErrOperationTarget
	}
	return decision, nil
}

func (a rebootOperationAdapter) evidence(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) (operationDomainEvidence, error) {
	return a.rebootEvidence(ctx, tx, actor, spec, nil)
}

func (a rebootOperationAdapter) currentEvidence(ctx context.Context, tx *sql.Tx, actor operationActor, record operationRecord) (operationDomainEvidence, error) {
	ev, err := a.rebootEvidence(ctx, tx, actor, record.snapshot.Spec, &record)
	if errors.Is(err, ErrJarvisDraftDisabled) || errors.Is(err, ErrJarvisDraftDeviceNotReady) ||
		errors.Is(err, ErrJarvisDraftStale) || errors.Is(err, ErrJarvisDraftUsed) {
		err = ErrOperationDenied
	}
	return ev, err
}

func (a rebootOperationAdapter) rebootEvidence(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec, record *operationRecord) (operationDomainEvidence, error) {
	var ev operationDomainEvidence
	in, err := readRebootOperationInput(spec)
	if err != nil {
		return ev, err
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return ev, err
	}
	var decisions []struct {
		ID       string
		Platform capability.Platform
		State    capability.State
		Mode     capability.ManifestMode
	}
	for _, id := range spec.DeviceIDs {
		if device.IsTaskLabDevice(id) {
			return ev, ErrOperationTarget
		}
		dev, err := a.pg.getDeviceForQuery(ctx, tx, id)
		if err != nil {
			return ev, err
		}
		decision, err := checkOperationRebootCapability(dev, now)
		if err != nil {
			return ev, err
		}
		decisions = append(decisions, struct {
			ID       string
			Platform capability.Platform
			State    capability.State
			Mode     capability.ManifestMode
		}{id, decision.Platform, decision.State, decision.ManifestMode})
		slot := ordinaryRebootSlot
		if spec.Verb == OperationRebootRecovery || spec.Verb == OperationControlledBoot {
			slot = recoveryRebootSlot
		}
		ev.Slots = append(ev.Slots, operationEffectSlot{id, slot})
	}
	ev.BaselineSHA256, err = operationDigest(decisions)
	if err != nil {
		return ev, err
	}
	switch spec.Verb {
	case OperationRebootDevice, OperationRebootBatch:
		ev.ObjectSHA256, err = operationDigest(in)
	case OperationRebootRecovery:
		job, err := a.nativeJob(ctx, tx, spec, in, now)
		if err != nil {
			return ev, err
		}
		if err := a.pg.nativeJarvisRebootReady(ctx, tx, job.DeviceID); err != nil {
			return ev, ErrOperationTarget
		}
		ev.MaintenanceEnd = job.ExpiresAt.UTC()
		ev.ObjectSHA256 = sha256.Sum256(job.Proposal)
	case OperationControlledBoot:
		d, gate, lease, err := a.controlledMaterial(ctx, tx, actor, spec, in, record)
		if err != nil {
			return ev, err
		}
		var mode OperationMode
		if record != nil {
			mode = record.snapshot.Policy.EffectiveMode
		} else {
			policy, err := readOperationPolicy(ctx, tx)
			if err != nil {
				return ev, err
			}
			targets, err := readOperationTargets(ctx, tx, spec)
			if err != nil {
				return ev, err
			}
			result, err := EvaluateOperationPolicy(policy, spec.Verb, targets.policyTargets())
			if err != nil {
				return ev, err
			}
			mode = result.EffectiveMode
		}
		// Only R2 freezes the exact stream generation. R1 preserves the
		// existing fresh-lease takeover behavior for the same enrollment.
		var stream string
		if mode == OperationDualReview {
			stream = lease.stream
		}
		ev.ObjectSHA256, err = operationDigest(struct {
			SourceSHA, ProposalSHA, Stream string
			Gate                           int64
		}{d.SnapshotSHA256, d.ProposalSHA256, stream, gate.generation})
		if err != nil {
			return ev, err
		}
		if mode != OperationDualReview {
			ev.ReviewEnd = d.ExpiresAt
			ev.DispatchEnd = d.ProposalExpiresAt
		}
	}
	return ev, err
}

func (a rebootOperationAdapter) nativeJob(ctx context.Context, tx *sql.Tx, spec operationSpec, in rebootOperationInput, now time.Time) (JarvisRecovery, error) {
	job, err := scanJarvisRecovery(tx.QueryRowContext(ctx, `SELECT `+jarvisRecoveryColumns+` FROM jarvis.recovery_jobs WHERE id=$1 FOR UPDATE`, spec.ObjectID))
	if errors.Is(err, sql.ErrNoRows) {
		return job, ErrOperationTarget
	}
	if err != nil {
		return job, err
	}
	if err := requireNativeJarvisRecoveryTx(ctx, tx, job.ID); err != nil {
		if errors.Is(err, ErrJarvisConflict) {
			return job, ErrOperationDenied
		}
		return job, err
	}
	if job.DeviceID != spec.DeviceIDs[0] || job.ApprovedAt == nil || job.Action != JarvisRecoveryReboot ||
		!now.Before(job.ExpiresAt) || !validJarvisProposal(job, in.ProposalSHA256) {
		return job, ErrOperationTarget
	}
	return job, nil
}

func operationBrowserDigest(ctx context.Context, tx *sql.Tx, actor operationActor) (string, error) {
	var digest string
	err := tx.QueryRowContext(ctx, `SELECT token_hash FROM iam.auth_tokens WHERE user_id=$1 AND session_id=$2
		AND session_kind='browser' AND credential_version=1 AND share_scope IS NULL
		AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR SHARE`, actor.user, actor.session).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrOperationDenied
	}
	return digest, err
}

func (a rebootOperationAdapter) controlledMaterial(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec,
	input rebootOperationInput, record *operationRecord) (JarvisActionDraft, jarvisDraftGate, jarvisDraftLease, error) {
	var draft JarvisActionDraft
	var gate jarvisDraftGate
	var lease jarvisDraftLease
	p := JarvisActionDraftPrincipal{UserID: actor.user, SessionID: actor.session, Generation: actor.generation, ExpiresAt: actor.expires}
	_, archived, err := readJarvisActionDraftThread(ctx, tx, p, spec.ThreadID, true)
	if errors.Is(err, ErrJarvisAgentNotFound) || archived {
		return draft, gate, lease, ErrOperationDenied
	}
	if err != nil {
		return draft, gate, lease, err
	}
	draft, err = readJarvisActionDraft(ctx, tx, p, spec.ThreadID, spec.DraftID, true, true)
	if errors.Is(err, ErrJarvisAgentNotFound) {
		err = ErrOperationTarget
	}
	if err != nil {
		return draft, gate, lease, err
	}
	if !draft.SameSession || draft.Risk != "R1" || draft.SnapshotSHA256 != input.SnapshotSHA256 ||
		draft.ProposalSHA256 != input.ProposalSHA256 || !validJarvisActionDraftOriginals(draft) {
		return draft, gate, lease, ErrOperationDenied
	}
	var accepted bool
	if record != nil {
		switch record.snapshot.Policy.EffectiveMode {
		case OperationDualReview:
			accepted = draft.State == "SUPERSEDED"
		default:
			accepted = draft.State == jarvisDraftDrafted || draft.State == "DISPATCHED"
		}
	} else {
		accepted = draft.State == jarvisDraftDrafted
	}
	if !accepted {
		if draft.State == "DISPATCHED" || draft.State == "UNKNOWN_NEEDS_RECONCILE" || draft.State == "SETTLED" {
			return draft, gate, lease, ErrJarvisDraftUsed
		}
		return draft, gate, lease, ErrJarvisDraftStale
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return draft, gate, lease, err
	}
	if (record == nil || record.snapshot.Policy.EffectiveMode != OperationDualReview && draft.State == jarvisDraftDrafted) && !now.Before(draft.ExpiresAt) {
		return draft, gate, lease, ErrOperationTarget
	}
	target, authority, err := AuthorizeJarvisActionDraftTx(ctx, tx, p, spec.DeviceIDs[0], RBACActionDraftConfirm, func(dev *device.Device) error {
		_, err := checkOperationRebootCapability(dev, now)
		return err
	})
	if errors.Is(err, ErrJarvisAgentForbidden) || errors.Is(err, ErrJarvisAgentNotFound) || errors.Is(err, ErrOperationTarget) {
		err = ErrOperationTarget
	}
	if err != nil {
		return draft, gate, lease, err
	}
	if !jarvisDraftSameFrozenTarget(draft.Target, target) || draft.AuthoritySHA256 != hex.EncodeToString(authority[:]) {
		return draft, gate, lease, ErrOperationTarget
	}
	gate, err = readJarvisDraftGate(ctx, tx, true)
	if err != nil {
		return draft, gate, lease, err
	}
	lease, err = readJarvisDraftLease(ctx, tx, spec.DeviceIDs[0], true)
	if err != nil {
		return draft, gate, lease, err
	}
	if !gate.preview || !gate.handoff {
		return draft, gate, lease, ErrJarvisDraftDisabled
	}
	if !lease.ready(target, now) {
		return draft, gate, lease, ErrJarvisDraftDeviceNotReady
	}
	return draft, gate, lease, nil
}

func (a rebootOperationAdapter) enqueue(ctx context.Context, tx *sql.Tx, env operationEnvelope) error {
	if env.Spec.Verb == OperationControlledBoot {
		return a.enqueueControlledReboot(ctx, tx, env)
	}
	in, err := readRebootOperationInput(env.Spec)
	if err != nil {
		return err
	}
	actor := env.Record.initiator
	now, err := operationClock(ctx, tx)
	if err != nil {
		return err
	}
	if env.Spec.Verb == OperationRebootRecovery {
		job, err := a.nativeJob(ctx, tx, env.Spec, in, now)
		if err != nil {
			return err
		}
		digest, err := operationBrowserDigest(ctx, tx, actor)
		if err != nil {
			return err
		}
		authority, err := readNativeJarvisRebootAuthority(ctx, tx, actor.user, digest, job.DeviceID)
		if err != nil {
			return err
		}
		dispatch, err := a.queueRecovery(ctx, tx, env.RequestID, job, actor, digest, now)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO iam.rbac_audit
			(actor_user_id,operation,subject_ref,request_id,request_sha256,policy_version)
			VALUES ($1,$2,$3,$4,$5,$6)`, actor.user, nativeJarvisDispatchAudit, job.ID, dispatch.CommandID,
			authority.digest[:], authority.version)
		return err
	}
	payload, err := json.Marshal(struct {
		Force bool `json:"force"`
	}{in.Force})
	if err != nil {
		return err
	}
	for _, id := range env.Spec.DeviceIDs {
		cmdID := uuid.NewString()
		cmd := device.Command{
			ID: "CMD-" + cmdID, CommandID: cmdID, DeviceID: id, CommandType: device.CommandTypeReboot,
			PayloadJSON: string(payload), Status: device.CommandStatusPending, TimeoutSeconds: 60, IssuedAt: now.UnixMilli(),
		}
		if err := a.pg.queueCommandWithAuthorityTx(ctx, tx, cmd, "device.reboot", &CommandActor{UserID: actor.user, SessionID: actor.session},
			func(dev *device.Device, _ device.Command) error {
				_, err := checkOperationRebootCapability(dev, now)
				return err
			}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,command_id) VALUES($1,'reboot',$2)`,
			env.RequestID, cmdID); err != nil {
			return err
		}
	}
	return nil
}

func (a rebootOperationAdapter) queueRecovery(ctx context.Context, tx *sql.Tx, requestID string, job JarvisRecovery, actor operationActor,
	digest string, now time.Time) (JarvisReboot, error) {
	var empty JarvisReboot
	if err := jarvisDeviceEffectAvailable(ctx, tx, job.DeviceID); err != nil {
		return empty, err
	}
	enrollment, err := readCommandEnrollment(ctx, tx, job.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrOperationTarget
	}
	if err != nil {
		return empty, err
	}
	if err := lockStrictEnrollment(ctx, tx, job.DeviceID, enrollment.token); err != nil {
		return empty, err
	}
	dispatch, err := queueJarvisRebootTx(ctx, tx, job, enrollment.token, actor.user, digest, now)
	if err != nil {
		return empty, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,recovery_job_id) VALUES($1,'reboot',$2)`,
		requestID, job.ID); err != nil {
		return empty, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,recovery_command_id) VALUES($1,'reboot',$2)`,
		requestID, dispatch.CommandID); err != nil {
		return empty, err
	}
	return dispatch, nil
}

// closed stops the exact bound forward work and leaves acknowledged or
// reserved effects solely to the existing settlement paths.
func (a rebootOperationAdapter) closed(ctx context.Context, tx *sql.Tx, record operationRecord) error {
	if _, err := tx.ExecContext(ctx, `WITH closed_commands AS (
		UPDATE ops.commands c SET status='rejected', result_message='OPERATION_CLOSED',
			executed_at=clock_timestamp(),updated_at=clock_timestamp()
		FROM ops.operation_domain_bindings b WHERE b.request_id=$1 AND b.kind='reboot'
		  AND b.command_id=c.command_id AND c.status='pending' AND c.sent_at IS NULL
		RETURNING c.command_id
	)
	UPDATE ops.command_authority a SET settlement_state='revoked',settled_at=clock_timestamp()
	FROM closed_commands c WHERE c.command_id=a.command_id AND a.settlement_state='pending'`, record.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jarvis.recovery_dispatches d SET state='EXPIRED'
		FROM ops.operation_domain_bindings b WHERE b.request_id=$1 AND b.kind='reboot'
		  AND b.recovery_command_id=d.command_id AND d.state='QUEUED' AND d.reserved_at IS NULL`, record.ID); err != nil {
		return err
	}
	if record.snapshot.Spec.Verb != OperationControlledBoot {
		return nil
	}
	var draftID string
	if record.snapshot.Policy.EffectiveMode == OperationDualReview {
		err := tx.QueryRowContext(ctx, `SELECT id::text FROM jarvis.action_drafts
			WHERE operation_request_id=$1 AND risk='R2' AND state='AWAITING_APPROVAL'`, record.ID).Scan(&draftID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
	} else {
		draftID = record.snapshot.Spec.DraftID
	}
	actor := record.initiator
	draft, err := readJarvisActionDraft(ctx, tx, JarvisActionDraftPrincipal{SessionID: actor.session},
		record.snapshot.Spec.ThreadID, draftID, true, false)
	if err != nil {
		return err
	}
	if draft.State != "AWAITING_APPROVAL" && draft.State != jarvisDraftDrafted {
		return nil
	}
	switch record.State {
	case operationWithdrawn:
		return transitionJarvisActionDraft(ctx, tx, &draft, actor.user, "CANCELLED", "REVIEW_WITHDRAWN")
	case operationExpired:
		return transitionJarvisActionDraft(ctx, tx, &draft, actor.user, jarvisDraftExpired, "REVIEW_EXPIRED")
	default:
		if draft.State == "AWAITING_APPROVAL" {
			return transitionJarvisActionDraft(ctx, tx, &draft, actor.user, "REJECTED", "REVIEW_CLOSED")
		}
		return invalidateJarvisDraft(ctx, tx, &draft, actor.user, "REVIEW_CLOSED")
	}
}
