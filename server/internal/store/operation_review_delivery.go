package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
)

func (r operationReview) validateCurrent(ctx context.Context, tx *sql.Tx, record operationRecord) (int64, string, error) {
	snap := record.snapshot
	version := snap.Policy.PolicyVersion
	_, emergency, readOnly, err := readOperationFence(ctx, tx)
	if err != nil {
		return version, "", err
	}
	if readOnly || emergency != snap.EmergencyGeneration {
		return version, "EMERGENCY_READ_ONLY", nil
	}
	targets, err := readOperationTargets(ctx, tx, snap.Spec)
	if errors.Is(err, ErrOperationTarget) {
		return version, "TARGET_RETIRED", nil
	}
	if err != nil {
		return version, "", err
	}
	reason, err := compareOperationTargets(ctx, tx, record.ID, targets)
	if reason != "" || err != nil {
		return version, reason, err
	}
	actor, err := readOperationActor(ctx, tx, record.initiator.user, "", record.initiator.session)
	if errors.Is(err, ErrOperationDenied) || err == nil && !actor.generation.Equal(record.initiator.generation) {
		return version, "ACTOR_AUTHORITY_CHANGED", nil
	}
	if err != nil {
		return version, "", err
	}
	fingerprint, err := operationAuthority(ctx, tx, actor, operationInitiatorActions(snap.Spec), targets.devices, targets.org)
	if errors.Is(err, ErrOperationDenied) || err == nil && fingerprint != snap.InitiatorAuthoritySHA256 {
		return version, "ACTOR_AUTHORITY_CHANGED", nil
	}
	if err != nil {
		return version, "", err
	}
	if err := checkOperationSource(ctx, tx, actor, snap.Spec); err != nil {
		if errors.Is(err, ErrOperationDenied) {
			return version, "ACTOR_AUTHORITY_CHANGED", nil
		}
		return version, "", err
	}
	if !targets.readyForEffects(snap.Spec.Verb, snap.Evidence.Slots) {
		return version, "TARGET_UNAVAILABLE", nil
	}
	if snap.Policy.EffectiveMode == OperationDualReview && (record.State == operationQueued ||
		record.State == operationAuthorized || record.State == operationInProgress) {
		allowed, err := checkFrozenOperationReviewer(ctx, tx, r.adapter, record, targets)
		if err != nil {
			return version, "", err
		}
		if !allowed {
			return version, "REVIEWER_AUTHORITY_CHANGED", nil
		}
	}
	policy, err := readOperationPolicy(ctx, tx)
	if err != nil {
		return version, "", err
	}
	version = policy.Version
	current, err := EvaluateOperationPolicy(policy, snap.Spec.Verb, targets.policyTargets())
	if errors.Is(err, ErrOperationTarget) {
		return version, "PROTECTION_CHANGED", nil
	}
	if err != nil {
		return version, "", err
	}
	if operationModeRank(current.EffectiveMode) > operationModeRank(snap.Policy.EffectiveMode) {
		return version, "POLICY_TIGHTENED", nil
	}
	evidence, err := r.currentEvidence(ctx, tx, actor, record)
	if errors.Is(err, ErrOperationDenied) || errors.Is(err, ErrOperationTarget) {
		return version, "DOMAIN_FENCE_CHANGED", nil
	}
	if err != nil {
		return version, "", err
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return version, "", err
	}
	frozen := snap.Evidence
	if evidence.ArtifactAuthoritySHA256 != frozen.ArtifactAuthoritySHA256 {
		return version, "ACTOR_AUTHORITY_CHANGED", nil
	}
	if evidence.ArtifactSHA256 != frozen.ArtifactSHA256 ||
		!evidence.ArtifactExpiresAt.IsZero() && !now.Before(evidence.ArtifactExpiresAt) {
		return version, "ARTIFACT_STALE", nil
	}
	if evidence.BaselineSHA256 != frozen.BaselineSHA256 {
		return version, "BASELINE_STALE", nil
	}
	got, err := operationDigest(evidence)
	if err != nil {
		return version, "", err
	}
	want, err := operationDigest(frozen)
	if err != nil {
		return version, "", err
	}
	if got != want {
		return version, "DOMAIN_FENCE_CHANGED", nil
	}
	return version, "", nil
}

func readFrozenOperationTargets(ctx context.Context, tx *sql.Tx, id string) ([]operationTargetSnapshot, error) {
	return operationRows(ctx, tx, `SELECT snapshot FROM ops.operation_targets WHERE request_id=$1 ORDER BY device_id COLLATE "C"`,
		func(rows *sql.Rows, out *operationTargetSnapshot) error {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				return err
			}
			return json.Unmarshal(b, out)
		}, id)
}

func compareOperationTargets(ctx context.Context, tx *sql.Tx, id string, targets operationTargetContext) (string, error) {
	stored, err := readFrozenOperationTargets(ctx, tx, id)
	if err != nil {
		return "", err
	}
	if len(stored) != len(targets.live) {
		return "TARGET_RETIRED", nil
	}
	for i, old := range stored {
		now := targets.live[i]
		switch {
		case old.Policy.DeviceID != now.Policy.DeviceID || old.Policy.InstanceID != now.Policy.InstanceID:
			return "TARGET_RETIRED", nil
		case old.EnrollmentID != now.EnrollmentID || !old.EnrollmentGeneration.Equal(now.EnrollmentGeneration) ||
			old.EnrollmentTokenSHA != now.EnrollmentTokenSHA:
			return "ENROLLMENT_CHANGED", nil
		case old.Placement != now.Placement:
			return "TARGET_SCOPE_CHANGED", nil
		case old.ProtectionGeneration != now.ProtectionGeneration:
			return "PROTECTION_CHANGED", nil
		}
	}
	return "", nil
}

func authorizeOperationDecision(ctx context.Context, tx *sql.Tx, actor operationActor, record operationRecord) ([32]byte, bool, error) {
	spec := record.snapshot.Spec
	targets, targetErr := readOperationTargets(ctx, tx, spec)
	if targetErr != nil && !errors.Is(targetErr, ErrOperationTarget) {
		return [32]byte{}, false, targetErr
	}
	frozen, err := readFrozenOperationTargets(ctx, tx, record.ID)
	if err != nil {
		return [32]byte{}, false, err
	}
	if len(frozen) == 0 || len(frozen) != len(spec.DeviceIDs) {
		return [32]byte{}, false, ErrOperationDenied
	}
	if targetErr != nil || !slices.EqualFunc(frozen, targets.live, func(old operationTargetSnapshot, current operationLiveTarget) bool {
		return old.Policy.DeviceID == current.Policy.DeviceID && old.Policy.InstanceID == current.Policy.InstanceID
	}) {
		return [32]byte{}, true, authorizeRetiredOperationClosure(ctx, tx, actor, spec, frozen)
	}
	hash, err := operationAuthority(ctx, tx, actor, operationReviewerActions(spec), targets.devices, targets.org)
	return hash, false, err
}

// Frozen placement is sufficient for a currently authorized reviewer to
// close a stale request. It carries no authority to approve or emit effects.
func authorizeRetiredOperationClosure(ctx context.Context, tx *sql.Tx, actor operationActor, spec operationSpec, targets []operationTargetSnapshot) error {
	var org organizationSnapshot
	for _, action := range operationReviewerActions(spec) {
		state, err := readRBACActionState(ctx, tx, actor.user, action)
		if err != nil {
			return err
		}
		if !state.available {
			return ErrOperationDenied
		}
		if hasGlobalRBACBinding(state.bindings) {
			continue
		}
		if len(state.bindings) == 0 {
			return ErrOperationDenied
		}
		if org.nodes == nil {
			org, err = readOperationOrganization(ctx, tx, nil)
			if err != nil {
				return err
			}
		}
		for _, target := range targets {
			if !slices.ContainsFunc(state.bindings, func(b rbacBinding) bool {
				return liveRBACNodeBinding(b, org) && (slices.Contains(target.Policy.Nodes, b.node) ||
					b.descendants && slices.Contains(target.Policy.Ancestors, b.node))
			}) {
				return ErrOperationDenied
			}
		}
	}
	return nil
}

func checkFrozenOperationReviewer(ctx context.Context, tx *sql.Tx, adapter operationEffectAdapter, r operationRecord, targets operationTargetContext) (bool, error) {
	var user, session string
	var auth []byte
	var approved operationActor
	err := tx.QueryRowContext(ctx, `SELECT decider_user_id,decider_session_id::text,decider_generation,authority_sha256
		FROM ops.operation_decisions WHERE request_id=$1 AND decision='approve'`, r.ID).
		Scan(&user, &session, &approved.generation, &auth)
	if errors.Is(err, sql.ErrNoRows) || err == nil && user == r.initiator.user {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	reviewer, err := readOperationActor(ctx, tx, user, "", session)
	if errors.Is(err, ErrOperationDenied) || err == nil && !reviewer.generation.Equal(approved.generation) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	current, err := operationAuthority(ctx, tx, reviewer, operationReviewerActions(r.snapshot.Spec), targets.devices, targets.org)
	if errors.Is(err, ErrOperationDenied) {
		return false, nil
	}
	if err != nil || !bytes.Equal(current[:], auth) {
		return false, err
	}
	err = authorizeDomainOperationReviewer(ctx, tx, adapter, reviewer, r)
	if errors.Is(err, ErrOperationDenied) {
		return false, nil
	}
	return err == nil, err
}

type operationClaim struct {
	Receipt operationReceipt
	Claimed bool
}

func (r operationReview) claim(ctx context.Context, id, device, effectSlot string) (operationClaim, error) {
	if !operationUUID(id) || !validOperationText(device, 100) || !validOperationText(effectSlot, 256) {
		return operationClaim{}, ErrOperationInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, r.pg.db, sql.LevelReadCommitted)
	if err != nil {
		return operationClaim{}, err
	}
	defer tx.Rollback()
	record, err := lockOperationRecord(ctx, tx, id)
	if err != nil {
		return operationClaim{}, err
	}
	allowed, changed, err := r.claimPermitTx(ctx, tx, &record, device, effectSlot, true)
	if err != nil {
		return operationClaim{}, err
	}
	if changed {
		if err := advanceOperationEvents(ctx, tx); err != nil {
			return operationClaim{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return operationClaim{}, err
	}
	return operationClaim{Receipt: record.operationReceipt, Claimed: allowed}, nil
}

// lockBoundOperationTx selects a single operation from a real domain FK. A
// carrier calls it before taking individual device or domain locks so the
// full frozen set is locked together. Multiple matching
// records are rejected instead of borrowing authority from a competing job.
func lockBoundOperationTx(ctx context.Context, tx *sql.Tx, domain, domainID string, verbs ...OperationVerb) (operationRecord, error) {
	switch domain {
	case "command_id", "recovery_job_id", "recovery_command_id", "release_task_id",
		"release_batch_id", "ota_job_id", "ota_approval_id", "ota_attempt_id",
		"config_task_id", "config_attempt_id":
	default:
		return operationRecord{}, ErrOperationInvalid
	}
	if !operationUUID(domainID) || len(verbs) == 0 {
		return operationRecord{}, ErrOperationInvalid
	}
	rows, err := operationRows(ctx, tx, `SELECT r.id::text,r.verb FROM ops.operation_domain_bindings b
		JOIN ops.operation_requests r ON r.id=b.request_id AND r.kind=b.kind WHERE b.`+domain+`=$1`, func(rows *sql.Rows, row *struct {
		id   string
		verb OperationVerb
	}) error {
		return rows.Scan(&row.id, &row.verb)
	}, domainID)
	if err != nil {
		return operationRecord{}, err
	}
	var id string
	for _, row := range rows {
		if !slices.Contains(verbs, row.verb) {
			continue
		}
		if id != "" {
			return operationRecord{}, ErrOperationDenied
		}
		id = row.id
	}
	if id == "" {
		return operationRecord{}, ErrOperationDenied
	}
	record, err := lockOperationRecord(ctx, tx, id)
	if err != nil {
		return operationRecord{}, err
	}
	if !slices.Contains(verbs, record.snapshot.Spec.Verb) {
		return operationRecord{}, ErrOperationDenied
	}
	return record, nil
}

// claimBoundOperationTx validates the exact domain record, frozen device and
// effect slot. Domain reservation and this permit CAS must commit together.
func claimBoundOperationTx(ctx context.Context, pg *PGStore, tx *sql.Tx, domain, domainID, deviceID, slot string, claim bool, verbs ...OperationVerb) (bool, error) {
	record, err := lockBoundOperationTx(ctx, tx, domain, domainID, verbs...)
	if err != nil {
		return false, err
	}
	r := productionOperationReview(pg)
	allowed, changed, err := r.claimPermitTx(ctx, tx, &record, deviceID, slot, claim)
	if err != nil || !changed {
		return allowed, err
	}
	return allowed, advanceOperationEvents(ctx, tx)
}

// verifyBoundOperationTx rechecks authority for a previously claimed effect
// when its dedicated carrier is about to issue an additional protected grant.
func verifyBoundOperationTx(ctx context.Context, pg *PGStore, tx *sql.Tx, domain, domainID, deviceID, slot string, verbs ...OperationVerb) (bool, error) {
	record, err := lockBoundOperationTx(ctx, tx, domain, domainID, verbs...)
	if err != nil {
		return false, err
	}
	allowed, changed, err := productionOperationReview(pg).checkPermitTx(ctx, tx, &record, deviceID, slot, false, true)
	if err != nil || !changed {
		return allowed, err
	}
	return allowed, advanceOperationEvents(ctx, tx)
}

func (r operationReview) claimPermitTx(ctx context.Context, tx *sql.Tx, record *operationRecord, device, effectSlot string, claim bool) (bool, bool, error) {
	return r.checkPermitTx(ctx, tx, record, device, effectSlot, claim, false)
}

func (r operationReview) checkPermitTx(ctx context.Context, tx *sql.Tx, record *operationRecord, device, effectSlot string, claim, acceptClaimed bool) (allowed, changed bool, err error) {
	if (record.State != operationQueued && record.State != operationInProgress) || record.ReasonCode != "" {
		return false, false, nil
	}
	if !slices.Contains(record.snapshot.Evidence.Slots, operationEffectSlot{device, effectSlot}) {
		return false, false, ErrOperationTarget
	}
	var permit string
	err = tx.QueryRowContext(ctx, `SELECT state FROM ops.operation_permits WHERE request_id=$1 AND device_id=$2 AND effect_slot=$3 AND verb=$4`,
		record.ID, device, effectSlot, record.snapshot.Spec.Verb).Scan(&permit)
	if errors.Is(err, sql.ErrNoRows) {
		return false, false, ErrOperationTarget
	}
	if err != nil || permit != "queued" && !(acceptClaimed && permit == "claimed") {
		return false, false, err
	}
	version, reason, err := r.validateCurrent(ctx, tx, *record)
	if err != nil {
		return false, false, err
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return false, false, err
	}
	state := operationInvalidated
	if expiry := operationExpiry(*record, now); expiry != "" {
		reason, state = expiry, operationExpired
	}
	if reason != "" {
		if err := invalidateOperation(ctx, tx, record, version, "", state, reason); err != nil {
			return false, false, err
		}
		err := r.closeDomain(ctx, tx, *record)
		return false, err == nil, err
	}
	if !claim {
		return true, false, nil
	}
	if err := updateOperationRow(ctx, tx, `UPDATE ops.operation_permits SET state='claimed'
		WHERE request_id=$1 AND device_id=$2 AND effect_slot=$3 AND verb=$4 AND state='queued'`,
		record.ID, device, effectSlot, record.snapshot.Spec.Verb); err != nil {
		return false, false, err
	}
	if record.State == operationQueued {
		err = moveOperation(ctx, tx, record, version, "", "request.claim", operationInProgress, "", "")
	} else {
		err = writeOperationAudit(ctx, tx, record.ID, version, "", "request.claim", record.State, record.State, "")
	}
	return err == nil, err == nil, err
}

func commitOperationClaim(ctx context.Context, tx *sql.Tx, record operationRecord, claimed bool) (operationClaim, error) {
	if err := advanceOperationEvents(ctx, tx); err != nil {
		return operationClaim{}, err
	}
	if err := tx.Commit(); err != nil {
		return operationClaim{}, err
	}
	return operationClaim{Receipt: record.operationReceipt, Claimed: claimed}, nil
}

func (r operationReview) expire(ctx context.Context, id string) (operationReceipt, error) {
	if !operationUUID(id) {
		return operationReceipt{}, ErrOperationInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, r.pg.db, sql.LevelReadCommitted)
	if err != nil {
		return operationReceipt{}, err
	}
	defer tx.Rollback()
	if isProductionOperationReview(r.adapter) {
		if err := lockReleaseOperationTaskForRequest(ctx, tx, id); err != nil {
			return operationReceipt{}, err
		}
	}
	record, err := lockOperationRecord(ctx, tx, id)
	if err != nil {
		return operationReceipt{}, err
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return operationReceipt{}, err
	}
	reason := operationExpiry(record, now)
	if reason == "" || record.ReasonCode != "" || !operationCanWithdraw(record.State) && record.State != operationInProgress {
		return record.operationReceipt, nil
	}
	if err := invalidateOperation(ctx, tx, &record, record.snapshot.Policy.PolicyVersion, "", operationExpired, reason); err != nil {
		return operationReceipt{}, err
	}
	if err := r.closeDomain(ctx, tx, record); err != nil {
		return operationReceipt{}, err
	}
	out, err := commitOperationClaim(ctx, tx, record, false)
	return out.Receipt, err
}

// settle models a receipt accepted by an effect adapter. Only already
// reserved slots can settle, and an uncertain effect never becomes claimable.
func (r operationReview) settle(ctx context.Context, id, device, effectSlot, result string) (operationReceipt, error) {
	if !operationUUID(id) || !validOperationText(device, 100) || !validOperationText(effectSlot, 256) ||
		result != "succeeded" && result != "failed" && result != "unknown" {
		return operationReceipt{}, ErrOperationInvalid
	}
	tx, err := beginDeviceEffectTx(ctx, r.pg.db, sql.LevelReadCommitted)
	if err != nil {
		return operationReceipt{}, err
	}
	defer tx.Rollback()
	record, err := lockOperationRecord(ctx, tx, id)
	if err != nil {
		return operationReceipt{}, err
	}
	changed, err := settleOperationPermitTx(ctx, tx, &record, device, effectSlot, result)
	if err != nil {
		return operationReceipt{}, err
	}
	if changed {
		out, err := commitOperationClaim(ctx, tx, record, false)
		return out.Receipt, err
	}
	return record.operationReceipt, nil
}

// settleOperationPermitTx records the domain's outcome in its own transaction.
// Replays leave the audit and version unchanged.
func settleOperationPermitTx(ctx context.Context, tx *sql.Tx, record *operationRecord, device, effectSlot, result string) (bool, error) {
	if result != "succeeded" && result != "failed" && result != "unknown" {
		return false, ErrOperationInvalid
	}
	var state string
	err := tx.QueryRowContext(ctx, `SELECT state FROM ops.operation_permits WHERE request_id=$1 AND device_id=$2 AND effect_slot=$3 AND verb=$4`,
		record.ID, device, effectSlot, record.snapshot.Spec.Verb).Scan(&state)
	if err != nil {
		return false, err
	}
	if state == result {
		return false, nil
	}
	if state != "claimed" && state != "unknown" {
		return false, ErrOperationConflict
	}
	if err := updateOperationRow(ctx, tx, `UPDATE ops.operation_permits SET state=$5
		WHERE request_id=$1 AND device_id=$2 AND effect_slot=$3 AND verb=$4 AND state=$6`,
		record.ID, device, effectSlot, record.snapshot.Spec.Verb, result, state); err != nil {
		return false, err
	}
	next, err := readOperationOutcome(ctx, tx, record.ID)
	if err != nil {
		return false, err
	}
	version := record.snapshot.Policy.PolicyVersion
	if next == "" || next == record.State {
		err = writeOperationAudit(ctx, tx, record.ID, version, "", "request.settle", record.State, record.State, result)
	} else {
		err = moveOperation(ctx, tx, record, version, "", "request.settle", next, record.ReasonCode, result)
	}
	return err == nil, err
}

func readOperationOutcome(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	var active, unknown, total, succeeded int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE state IN ('queued','claimed')),
		count(*) FILTER (WHERE state='unknown'),count(*),count(*) FILTER (WHERE state='succeeded')
		FROM ops.operation_permits WHERE request_id=$1`, id).Scan(&active, &unknown, &total, &succeeded)
	if err != nil {
		return "", err
	}
	switch {
	case active > 0:
		return "", nil
	case unknown > 0:
		return "outcome_unknown", nil
	case succeeded == total && total > 0:
		return "completed", nil
	case succeeded > 0:
		return "partially_completed", nil
	default:
		return "failed", nil
	}
}
