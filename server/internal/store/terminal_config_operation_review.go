package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"time"
)

const configOperationSlot = "config.apply"

type ConfigOperationInput struct {
	PreviewSHA256 string `json:"preview_sha256"`
	Reason        string `json:"reason"`
}

type configOperationAdapter struct{ pg *PGStore }

func decodeConfigOperationInput(spec operationSpec) (ConfigOperationInput, []byte, error) {
	var input ConfigOperationInput
	dec := json.NewDecoder(bytes.NewReader(spec.Input))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil || dec.Decode(new(any)) != io.EOF ||
		!configReason(input.Reason) || !canonicalAccountUUID(spec.ObjectID) {
		return input, nil, ErrOperationInvalid
	}
	raw, err := hex.DecodeString(input.PreviewSHA256)
	if err != nil || !configDigest(raw) || hex.EncodeToString(raw) != input.PreviewSHA256 {
		return input, nil, ErrOperationInvalid
	}
	return input, raw, nil
}

func configReviewActor(ctx context.Context, tx *sql.Tx, actor operationActor) (TerminalConfigActor, error) {
	result := TerminalConfigActor{UserID: actor.user}
	var digest string
	err := tx.QueryRowContext(ctx, `SELECT token_hash FROM iam.auth_tokens
		WHERE session_id=$1 AND user_id=$2 AND session_kind='browser' AND share_scope IS NULL AND credential_version=1
		  AND revoked_at IS NULL AND expires_at>clock_timestamp()`, actor.session, actor.user).Scan(&digest)
	if errors.Is(err, sql.ErrNoRows) {
		return result, ErrOperationDenied
	}
	if err != nil {
		return result, err
	}
	result.SessionDigest, err = hex.DecodeString(digest)
	if err != nil || !configDigest(result.SessionDigest) {
		return TerminalConfigActor{}, ErrOperationDenied
	}
	return result, nil
}

func operationConfigError(err error) error {
	switch {
	case errors.Is(err, ErrTerminalConfigInvalid):
		return ErrOperationInvalid
	case errors.Is(err, ErrTerminalConfigForbidden), errors.Is(err, ErrTerminalPolicyForbidden):
		return ErrOperationDenied
	case errors.Is(err, ErrTerminalConfigNotFound), errors.Is(err, ErrTerminalConfigConflict):
		return ErrOperationTarget
	default:
		return err
	}
}

func loadConfigReviewPreview(ctx context.Context, tx *sql.Tx, actor TerminalConfigActor, id string, lock bool) (TerminalConfigPreview, error) {
	query := `SELECT ` + configPreviewColumns + ` FROM ops.terminal_config_previews WHERE id=$1 AND actor_id=$2 AND session_digest=$3`
	if lock {
		query += " FOR UPDATE"
	}
	result, err := scanConfigPreview(tx.QueryRowContext(ctx, query, id, actor.UserID, actor.SessionDigest))
	if err != nil {
		return result, operationConfigError(err)
	}
	if result.Spec.Kind != TerminalConfigBusinessKind || result.Spec.Binding == nil {
		return result, ErrOperationInvalid
	}
	return result, nil
}

func (a configOperationAdapter) resolve(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) (operationSpec, error) {
	_, digest, err := decodeConfigOperationInput(spec)
	if err != nil {
		return spec, err
	}
	configActor, err := configReviewActor(ctx, tx, actor)
	if err != nil {
		return spec, err
	}
	p, err := loadConfigReviewPreview(ctx, tx, configActor, spec.ObjectID, false)
	if err != nil {
		return spec, err
	}
	ids := configPreviewDeviceIDs(p.Spec)
	if !bytes.Equal(digest, p.RequestSHA256) || len(spec.DeviceIDs) != 0 && !slices.Equal(spec.DeviceIDs, ids) {
		return spec, ErrOperationTarget
	}
	spec.DeviceIDs = ids
	return spec, nil
}

func (a configOperationAdapter) evidence(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec) (operationDomainEvidence, error) {
	return a.readEvidence(ctx, tx, actor, spec, nil)
}

func (a configOperationAdapter) currentEvidence(ctx context.Context, tx *sql.Tx, actor operationActor, record operationRecord) (operationDomainEvidence, error) {
	return a.readEvidence(ctx, tx, actor, record.snapshot.Spec, &record)
}

func (a configOperationAdapter) readEvidence(ctx context.Context, tx *sql.Tx, who operationActor,
	spec operationSpec, review *operationRecord) (operationDomainEvidence, error) {
	var evidence operationDomainEvidence
	_, raw, err := decodeConfigOperationInput(spec)
	if err != nil {
		return evidence, err
	}
	actor, err := configReviewActor(ctx, tx, who)
	if err != nil {
		return evidence, err
	}
	p, err := loadConfigReviewPreview(ctx, tx, actor, spec.ObjectID, true)
	if err != nil {
		return evidence, err
	}
	if !bytes.Equal(raw, p.RequestSHA256) || !slices.Equal(spec.DeviceIDs, configPreviewDeviceIDs(p.Spec)) {
		return evidence, ErrOperationTarget
	}
	var bound string
	var created time.Time
	if err = tx.QueryRowContext(ctx, `SELECT COALESCE(operation_request_id::text,''),created_at
		FROM ops.terminal_config_previews WHERE id=$1`, p.ID).Scan(&bound, &created); err != nil {
		return evidence, err
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return evidence, err
	}
	dispatched := review != nil && (review.State == operationQueued || review.State == operationInProgress)
	switch {
	case review == nil:
		if bound != "" || p.UsedAt != nil || !now.Before(p.ExpiresAt) {
			return evidence, ErrOperationTarget
		}
	case bound != review.ID || dispatched != (p.UsedAt != nil):
		return evidence, ErrOperationTarget
	case !dispatched && !now.Before(p.ExpiresAt):
		return evidence, ErrOperationTarget
	}
	_, scope, err := configAuthority(ctx, tx, actor, "config.confirm")
	if err != nil {
		return evidence, operationConfigError(err)
	}
	authority, err := configPreviewAuthorityHash(ctx, tx, actor.UserID, spec.DeviceIDs)
	if err != nil {
		return evidence, operationConfigError(err)
	}
	if !bytes.Equal(authority, p.Spec.AuthoritySHA256) {
		return evidence, ErrOperationDenied
	}
	file, err := scanFile(tx.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM delivery.files WHERE file_id=$1 FOR SHARE`, p.Spec.ArtifactID))
	if errors.Is(err, sql.ErrNoRows) {
		return evidence, ErrOperationTarget
	}
	if err != nil {
		return evidence, err
	}
	if file.ExpiresAt != nil {
		evidence.ArtifactExpiresAt = file.ExpiresAt.UTC()
	}
	copy(evidence.ArtifactSHA256[:], p.Spec.ArtifactSHA256)
	copy(evidence.ObjectSHA256[:], p.RequestSHA256)
	type baseline struct {
		DeviceID string
		SHA256   []byte
	}
	var baselines []baseline
	for _, row := range p.Spec.Targets {
		info, err := readConfigDevice(ctx, tx, row.DeviceID)
		if err != nil {
			return evidence, operationConfigError(err)
		}
		if !bytes.Equal(info.ScopeSHA256, row.ScopeSHA256) {
			return evidence, ErrOperationTarget
		}
		if row.State != "QUEUED" {
			continue
		}
		// The current claim rechecks all scope and the actual device's
		// observation. Other targets may have advanced through this request.
		if err = a.pg.validateConfigDispatchTarget(ctx, tx, actor, scope, p.Spec, row, info, now, true, nil); err != nil {
			return evidence, operationConfigError(err)
		}
		evidence.Slots = append(evidence.Slots, operationEffectSlot{DeviceID: row.DeviceID, Slot: configOperationSlot})
		baselines = append(baselines, baseline{row.DeviceID, row.BaselineSHA256})
	}
	evidence.BaselineSHA256, err = operationDigest(baselines)
	if err != nil {
		return evidence, err
	}
	// The physical preview expiry is mutable once at submit. Freeze the
	// original short deadline for replay and let the policy choose its review
	// deadline. Dispatch expiry is checked independently by the domain attempt.
	evidence.DispatchEnd = who.expires
	evidence.ShortReviewEnd = created.Add(5 * time.Minute)
	if review != nil {
		evidence.DispatchEnd = review.snapshot.Evidence.DispatchEnd
	}
	if review != nil && !dispatched {
		// Rejection does not need a fresh observation. Approval and confirmation
		// perform this mandatory guard in enqueue immediately before writes.
		return evidence, nil
	}
	if dispatched {
		c, _ := ctx.Value(configReviewContextKey{}).(configReviewContext)
		if c.claimDevice != "" {
			for _, target := range p.Spec.Targets {
				if target.DeviceID == c.claimDevice && target.State == "QUEUED" {
					valid, err := validConfigReviewObservation(ctx, tx, now, p.ID, target, c.observations)
					if err != nil {
						return evidence, err
					}
					if !valid {
						evidence.BaselineSHA256 = [32]byte{}
					}
					return evidence, nil
				}
			}
		}
		return evidence, ErrOperationTarget
	}
	return evidence, nil
}

func (a configOperationAdapter) submitted(ctx context.Context, tx *sql.Tx, r operationRecord) error {
	return updateOperationRow(ctx, tx, `UPDATE ops.terminal_config_previews
		SET operation_request_id=$2, expires_at=CASE WHEN $3 THEN $4 ELSE expires_at END
		WHERE id=$1 AND operation_request_id IS NULL AND used_at IS NULL AND expires_at>clock_timestamp()`,
		r.snapshot.Spec.ObjectID, r.ID, r.snapshot.Policy.EffectiveMode == OperationDualReview, r.ReviewExpiresAt)
}

func (a configOperationAdapter) approveEvidence(ctx context.Context, tx *sql.Tx, review operationRecord) (string, error) {
	actor, err := configReviewActor(ctx, tx, review.initiator)
	if err != nil {
		return "", err
	}
	p, err := loadConfigReviewPreview(ctx, tx, actor, review.snapshot.Spec.ObjectID, true)
	if err != nil {
		return "", err
	}
	valid, err := verifyConfigEnqueueObservations(ctx, tx, p)
	if err != nil || valid {
		return "", err
	}
	return "BASELINE_STALE", nil
}

func verifyConfigEnqueueObservations(ctx context.Context, tx *sql.Tx, preview TerminalConfigPreview) (bool, error) {
	now, err := operationClock(ctx, tx)
	if err != nil {
		return false, err
	}
	proof, _ := ctx.Value(configReviewContextKey{}).(configReviewContext)
	for _, row := range preview.Spec.Targets {
		if row.State != "QUEUED" {
			continue
		}
		valid, err := validConfigReviewObservation(ctx, tx, now, preview.ID, row, proof.observations)
		if err != nil || !valid {
			return false, err
		}
	}
	return proof.validateArtifact != nil, nil
}

func (a configOperationAdapter) enqueue(ctx context.Context, tx *sql.Tx, e operationEnvelope) error {
	input, sha, err := decodeConfigOperationInput(e.Spec)
	if err != nil {
		return err
	}
	actor, err := configReviewActor(ctx, tx, e.Record.initiator)
	if err != nil {
		return err
	}
	p, err := loadConfigReviewPreview(ctx, tx, actor, e.Spec.ObjectID, true)
	if err != nil {
		return err
	}
	valid, err := verifyConfigEnqueueObservations(ctx, tx, p)
	if err != nil {
		return err
	}
	if !valid {
		return ErrOperationConflict
	}
	proof, _ := ctx.Value(configReviewContextKey{}).(configReviewContext)
	_, err = a.pg.confirmTerminalConfigPreviewTx(ctx, tx, actor, TerminalConfigConfirmInput{
		PreviewID: p.ID, PreviewSHA256: sha, Reason: input.Reason, IdempotencyKey: e.RequestID,
		ValidateArtifact: proof.validateArtifact,
	}, e.RequestID)
	return operationConfigError(err)
}

func (a configOperationAdapter) closed(ctx context.Context, tx *sql.Tx, r operationRecord) error {
	rows, err := operationRows(ctx, tx, `SELECT a.id::text FROM ops.operation_domain_bindings b
		JOIN ops.terminal_config_attempts a ON a.id=b.config_attempt_id
		WHERE b.request_id=$1 AND a.state='QUEUED' ORDER BY a.device_id COLLATE "C"`,
		func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, r.ID)
	if err != nil {
		return err
	}
	for _, id := range rows {
		_, attempt, err := loadConfigDispatch(ctx, tx, id)
		if err != nil {
			return err
		}
		if attempt.State == "QUEUED" {
			if err = configSetAttempt(ctx, tx, attempt, "SKIPPED_SCOPE", "blocked", "operation_review_closed"); err != nil {
				return err
			}
		}
	}
	return nil
}

type configReviewContextKey struct{}

type configReviewContext struct {
	claimDevice      string
	observations     []TerminalConfigReviewObservation
	validateArtifact func(*File, string) error
}

// TerminalConfigReviewObservation contains an already authenticated mTLS
// observation. It is process-local and never parsed from an HTTP request.
type TerminalConfigReviewObservation struct {
	PreviewID            string
	DeviceID             string
	ObservedAt           time.Time
	BaselineSHA256       [32]byte
	EnrollmentID         int64
	EnrollmentApprovedAt time.Time
	EnrollmentTokenSHA   [32]byte
}

func WithTerminalConfigReviewEvidence(ctx context.Context, observations []TerminalConfigReviewObservation,
	claimDevice string, validateArtifact func(*File, string) error) context.Context {
	return context.WithValue(ctx, configReviewContextKey{}, configReviewContext{claimDevice, slices.Clone(observations), validateArtifact})
}

func validConfigReviewObservation(ctx context.Context, tx *sql.Tx, now time.Time, preview string,
	target TerminalConfigPreviewTarget, proof []TerminalConfigReviewObservation) (bool, error) {
	for _, observation := range proof {
		if observation.PreviewID != preview || observation.DeviceID != target.DeviceID {
			continue
		}
		if !bytes.Equal(observation.BaselineSHA256[:], target.BaselineSHA256) ||
			!observation.ObservedAt.After(now.Add(-5*time.Minute)) || observation.ObservedAt.After(now.Add(time.Second)) {
			return false, nil
		}
		enrollment, err := moleReadEnrollment(ctx, tx, target.DeviceID, false)
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return enrollment.valid && enrollment.id == observation.EnrollmentID &&
			enrollment.approved.Equal(observation.EnrollmentApprovedAt) && enrollment.digest == observation.EnrollmentTokenSHA, nil
	}
	return false, nil
}

// TerminalConfigReviewSource is internal context for a bounded carrier read.
// It must never be serialized into an HTTP response.
type TerminalConfigReviewSource struct {
	PreviewID string
	Actor     TerminalConfigActor
	Spec      TerminalConfigPreviewSpec
}

func (s *PGStore) ReadTerminalConfigReviewSource(ctx context.Context, actor RBACManagementActor,
	previewID, requestID string) (TerminalConfigReviewSource, error) {
	var out TerminalConfigReviewSource
	if (previewID == "") == (requestID == "") || previewID != "" && !canonicalAccountUUID(previewID) ||
		requestID != "" && !canonicalAccountUUID(requestID) {
		return out, ErrOperationInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, s.db, sql.LevelReadCommitted)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	who, err := authenticateOperationActor(ctx, tx, actor)
	if err != nil {
		return out, err
	}
	if requestID != "" {
		record, err := lockOperationRecord(ctx, tx, requestID)
		if err != nil {
			return out, err
		}
		if record.snapshot.Spec.Verb != OperationConfigConfirm {
			return out, nil
		}
		if record.snapshot.Policy.EffectiveMode == OperationDualReview {
			if who.user == record.initiator.user {
				return out, ErrOperationSelfApproval
			}
			if _, _, err = authorizeOperationDecision(ctx, tx, who, record); err != nil {
				return out, err
			}
		} else if who.user != record.initiator.user || who.session != record.initiator.session {
			return out, ErrOperationDenied
		}
		if record.State != operationAwaitReview && record.State != operationAwaitConfirm {
			return out, nil
		}
		who, previewID = record.initiator, record.snapshot.Spec.ObjectID
	}
	out.Actor, err = configReviewActor(ctx, tx, who)
	if errors.Is(err, ErrOperationDenied) && requestID != "" {
		// The authoritative mutation still needs to close a frozen request
		// whose original session was revoked before the current decision.
		return TerminalConfigReviewSource{}, nil
	}
	if err != nil {
		return out, err
	}
	p, err := loadConfigReviewPreview(ctx, tx, out.Actor, previewID, false)
	if err != nil {
		return out, err
	}
	if requestID == "" {
		spec := operationSpec{Verb: OperationConfigConfirm, Source: "native", ObjectID: p.ID, DeviceIDs: configPreviewDeviceIDs(p.Spec)}
		targets, err := readOperationTargets(ctx, tx, spec)
		if err != nil {
			return out, err
		}
		if _, err = operationAuthority(ctx, tx, who, operationInitiatorActions(spec), targets.devices, targets.org); err != nil {
			return out, err
		}
	}
	out.PreviewID, out.Spec = p.ID, p.Spec
	return out, tx.Commit()
}

func (s *PGStore) ReadTerminalConfigClaimSource(ctx context.Context, deviceID string) (TerminalConfigReviewSource, error) {
	var out TerminalConfigReviewSource
	var snapshot []byte
	err := s.db.QueryRowContext(ctx, `SELECT p.id::text,p.actor_id,p.session_digest,p.snapshot
		FROM ops.terminal_config_attempts a JOIN ops.terminal_config_tasks t ON t.id=a.task_id
		JOIN ops.terminal_config_previews p ON p.id=t.origin_preview_id
		JOIN ops.operation_domain_bindings b ON b.config_attempt_id=a.id AND b.request_id=p.operation_request_id
		JOIN ops.operation_requests r ON r.id=b.request_id
		WHERE a.device_id=$1 AND a.state='QUEUED' AND a.op='apply' AND t.kind='business_config' AND a.deadline_at>clock_timestamp()
		  AND r.state IN ('queued','in_progress') AND r.reason_code=''
		ORDER BY a.deadline_at,a.id LIMIT 1`, deviceID).Scan(&out.PreviewID, &out.Actor.UserID, &out.Actor.SessionDigest, &snapshot)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err == nil {
		err = json.Unmarshal(snapshot, &out.Spec)
	}
	return out, err
}

// TerminalConfigObservationEnrollment reads the enrollment before and after a
// carrier observation. The reservation transaction independently verifies it.
func (s *PGStore) TerminalConfigObservationEnrollment(ctx context.Context, preview, device string) (TerminalConfigReviewObservation, error) {
	out := TerminalConfigReviewObservation{PreviewID: preview, DeviceID: device}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return out, err
	}
	defer tx.Rollback()
	row, err := moleReadEnrollment(ctx, tx, device, false)
	if err != nil {
		return out, err
	}
	if !row.valid {
		return out, ErrOperationTarget
	}
	out.EnrollmentID, out.EnrollmentApprovedAt, out.EnrollmentTokenSHA = row.id, row.approved, row.digest
	return out, tx.Commit()
}

type nativeConfigGestureKey struct{}

func nativeConfigGesture(ctx context.Context, spec operationSpec) (string, bool) {
	active, _ := ctx.Value(nativeConfigGestureKey{}).(bool)
	if !active || spec.Source != "native" || spec.Verb != OperationConfigConfirm {
		return "", false
	}
	input, _, err := decodeConfigOperationInput(spec)
	return input.Reason, err == nil
}

// SubmitTerminalConfigNativeGesture preserves the existing first-party
// preview-confirm intent. The domain preview belongs to this exact browser
// session. Only the native alias may combine a self-confirmation with submit.
func (s *PGStore) SubmitTerminalConfigNativeGesture(ctx context.Context, actor RBACManagementActor,
	in TerminalConfigConfirmInput) (OperationReceipt, error) {
	raw, err := json.Marshal(ConfigOperationInput{PreviewSHA256: hex.EncodeToString(in.PreviewSHA256), Reason: in.Reason})
	if err != nil {
		return OperationReceipt{}, err
	}
	input := OperationInput{Verb: OperationConfigConfirm, ObjectID: in.PreviewID, Input: raw}
	p, err := s.PreviewOperation(ctx, actor, input)
	if err != nil {
		if errors.Is(err, ErrOperationTarget) {
			old, found, replayErr := s.readNativeConfigGestureReceipt(ctx, actor, input, in.IdempotencyKey)
			if found || replayErr != nil {
				return old, replayErr
			}
		}
		return OperationReceipt{}, err
	}
	ctx = context.WithValue(ctx, nativeConfigGestureKey{}, true)
	return s.SubmitOperation(ctx, actor, input, p.Proof, in.IdempotencyKey)
}

func (s *PGStore) readNativeConfigGestureReceipt(ctx context.Context, actor RBACManagementActor,
	in OperationInput, idempotencyKey string) (OperationReceipt, bool, error) {
	if !canonicalAccountUUID(idempotencyKey) {
		return OperationReceipt{}, false, ErrOperationInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, s.db, sql.LevelReadCommitted)
	if err != nil {
		return OperationReceipt{}, false, err
	}
	defer tx.Rollback()
	who, err := authenticateOperationActor(ctx, tx, actor)
	if err != nil {
		return OperationReceipt{}, false, err
	}
	var id string
	var raw []byte
	err = tx.QueryRowContext(ctx, `SELECT request_id::text,result FROM ops.operation_receipts
		WHERE actor_user_id=$1 AND verb='config.confirm' AND scope_key=$2 AND idempotency_key=$3`,
		who.user, in.ObjectID, idempotencyKey).Scan(&id, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return OperationReceipt{}, false, nil
	}
	if err != nil {
		return OperationReceipt{}, false, err
	}
	r, err := lockOperationRecord(ctx, tx, id)
	if err != nil {
		return OperationReceipt{}, true, err
	}
	if r.initiator.user != who.user || r.initiator.session != who.session ||
		!r.initiator.generation.Equal(who.generation) {
		return OperationReceipt{}, true, ErrOperationDenied
	}
	if !in.MatchesProofInput(r.snapshot.Spec.wire()) {
		return OperationReceipt{}, true, ErrOperationConflict
	}
	targets, err := readOperationTargets(ctx, tx, r.snapshot.Spec)
	if err != nil {
		return OperationReceipt{}, true, err
	}
	if _, err = operationAuthority(ctx, tx, who, operationInitiatorActions(r.snapshot.Spec), targets.devices, targets.org); err != nil {
		return OperationReceipt{}, true, err
	}
	var receipt OperationReceipt
	if err = json.Unmarshal(raw, &receipt); err != nil {
		return OperationReceipt{}, true, err
	}
	return receipt, true, tx.Commit()
}

func (s *PGStore) TerminalConfigTaskForReview(ctx context.Context, actor TerminalConfigActor, requestID string) (TerminalConfigTask, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT b.config_task_id::text FROM ops.operation_domain_bindings b
		JOIN ops.terminal_config_tasks t ON t.id=b.config_task_id
		WHERE b.request_id=$1 AND t.actor_id=$2`, requestID, actor.UserID).Scan(&id)
	if err != nil {
		return TerminalConfigTask{}, err
	}
	return s.GetTerminalConfigTask(ctx, actor, id)
}
