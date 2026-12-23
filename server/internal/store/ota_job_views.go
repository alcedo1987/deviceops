package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
)

func otaLiveTargetIDs(ctx context.Context, tx *sql.Tx, actor otaActor, action string, targets []OTATarget) ([]string, error) {
	scope, err := ReadRBACNodeProjectionTx(ctx, tx, actor.id, action)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(targets))
	for _, target := range targets {
		if target.Status == "REMOVED" {
			if !scope.Global {
				return nil, ErrOTANotFound
			}
			continue
		}
		ids = append(ids, target.DeviceID)
	}
	return ids, nil
}

func otaJobView(ctx context.Context, tx *sql.Tx, actor otaActor, id string, detail bool) (OTAJob, error) {
	j, _, err := otaLoadJob(ctx, tx, id, false)
	if err != nil {
		return j, err
	}
	a, f, err := otaLoadArtifact(ctx, tx, j.ArtifactID, false)
	if err != nil {
		return j, err
	}
	if err = otaFileACL(ctx, tx, actor, otaActionRead, f); err != nil {
		return j, err
	}
	j.Targets, err = otaLoadJobTargets(ctx, tx, id, a)
	if err != nil {
		return j, err
	}
	ids, err := otaLiveTargetIDs(ctx, tx, actor, otaActionRead, j.Targets)
	if err != nil {
		return j, err
	}
	if _, err = otaAuthority(ctx, tx, actor, otaActionRead, ids); err != nil {
		return j, err
	}
	j.CanStop = (j.Status == "APPROVED_FOR_STAGE" || j.Status == "ACTIVE") && otaCan(ctx, tx, actor, otaActionStop, ids)
	if !detail {
		j.Targets = nil
		return j, nil
	}
	now, err := otaNow(ctx, tx)
	if err != nil {
		return j, err
	}
	_, currentTrustErr := otaValidateArtifactTrust(ctx, tx, a, f, now, false)
	if currentTrustErr != nil && !errors.Is(currentTrustErr, ErrOTAUnavailable) && !errors.Is(currentTrustErr, ErrOTAInvalid) {
		return j, currentTrustErr
	}
	targets := make(map[string]string, len(j.Targets))
	for i := range j.Targets {
		t := &j.Targets[i]
		if t.AttemptID == "" || t.Status == "REMOVED" {
			continue
		}
		targets[t.AttemptID] = t.DeviceID
		aState := otaAttempt{Status: t.Status}
		t.CanApply = currentTrustErr == nil && otaPhaseAvailable(j, aState, OTAApply, a.Profile, now) && otaCan(ctx, tx, actor, otaActionFor(OTAApply, "request"), []string{t.DeviceID})
		t.CanReboot = currentTrustErr == nil && otaPhaseAvailable(j, aState, OTAReboot, a.Profile, now) && otaCan(ctx, tx, actor, otaActionFor(OTAReboot, "request"), []string{t.DeviceID})
		t.CanRecover = currentTrustErr == nil && otaPhaseAvailable(j, aState, OTARecover, a.Profile, now) && otaCan(ctx, tx, actor, otaActionFor(OTARecover, "request"), []string{t.DeviceID})
	}
	rows, err := tx.QueryContext(ctx, `SELECT approval_id::text FROM delivery.terminal_ota_approvals WHERE job_id=$1
		ORDER BY revision DESC,approval_id LIMIT 200`, j.ID)
	if err != nil {
		return j, err
	}
	approvalIDs, err := otaReadIDs(rows)
	if err != nil {
		return j, err
	}
	j.Approvals = []OTAApproval{}
	for _, id := range approvalIDs {
		a, requester, _, _, _, _, err := otaLoadApproval(ctx, tx, id, false)
		if err != nil {
			return j, err
		}
		if a.ApprovedAt == nil && !a.ValidUntil.After(now) {
			a.Status = "EXPIRED"
		}
		if deviceID, ok := targets[a.AttemptID]; ok && currentTrustErr == nil && a.Status == "PENDING" && requester != actor.id {
			a.CanApprove = otaCan(ctx, tx, actor, otaActionFor(a.Phase, "approve"), []string{deviceID})
		}
		j.Approvals = append(j.Approvals, a)
	}
	return j, nil
}

// ReadOTAPhaseReviewLink only shows the approval work order if the
// caller has both OTA phase and operation-review authority on its targets.
func (s *PGStore) ReadOTAPhaseReviewLink(ctx context.Context, credential RBACManagementActor, phaseID string) (string, error) {
	tx, _, err := beginSetup(ctx, s, false)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	actor, err := authenticateOperationActor(ctx, tx, credential)
	if err != nil {
		return "", err
	}
	var id string
	err = tx.QueryRowContext(ctx, `SELECT request_id::text FROM ops.operation_domain_bindings
		WHERE ota_approval_id=$1 AND kind='ota_upgrade'`, phaseID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	record, err := readOperationRecord(ctx, tx, id, false)
	if err != nil {
		return "", err
	}
	out, err := s.operationReadScope(ctx, tx, actor, record)
	if errors.Is(err, ErrOperationTarget) || err == nil && (!out.Full || !slices.Contains(out.AllowedActions, "approve")) {
		return "", nil
	}
	return id, err
}

func (s *PGStore) ReadOTAJob(ctx context.Context, actorID, id string) (OTAJob, error) {
	return otaTx(ctx, s, true, func(ctx context.Context, tx *sql.Tx) (OTAJob, error) {
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return OTAJob{}, err
		}
		return otaJobView(ctx, tx, actor, id, true)
	})
}

func (s *PGStore) ReadOTATarget(ctx context.Context, actorID, jobID, deviceID string) (OTATarget, error) {
	return otaTx(ctx, s, true, func(ctx context.Context, tx *sql.Tx) (OTATarget, error) {
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return OTATarget{}, err
		}
		j, err := otaJobView(ctx, tx, actor, jobID, true)
		if err != nil {
			return OTATarget{}, err
		}
		for _, t := range j.Targets {
			if t.DeviceID != deviceID {
				continue
			}
			if t.AttemptID == "" {
				return t, nil
			}
			err = tx.QueryRowContext(ctx, `SELECT event_at,reason_code FROM delivery.terminal_ota_audit
				WHERE job_id=$1 AND attempt_id=$2 ORDER BY event_id DESC LIMIT 1`, j.ID, t.AttemptID).Scan(&t.LastAuditAt, &t.LastAuditReason)
			if errors.Is(err, sql.ErrNoRows) {
				return t, nil
			}
			if t.LastAuditAt != nil {
				now := t.LastAuditAt.UTC()
				t.LastAuditAt = &now
			}
			return t, err
		}
		return OTATarget{}, ErrOTANotFound
	})
}

func (s *PGStore) ListOTAJobs(ctx context.Context, actorID string, limit int, after string) ([]OTAJob, error) {
	if limit < 1 || limit > 101 || after != "" && !canonicalAccountUUID(after) {
		return nil, ErrOTAInvalid
	}
	return otaTx(ctx, s, true, func(ctx context.Context, tx *sql.Tx) ([]OTAJob, error) {
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return nil, err
		}
		if err = otaRequireCapability(ctx, tx, actor, otaActionRead); err != nil {
			return nil, err
		}
		if after != "" {
			if _, err = otaJobView(ctx, tx, actor, after, false); err != nil {
				return nil, err
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT job_id::text FROM delivery.terminal_ota_jobs WHERE
			(NULLIF($1,'')::uuid IS NULL OR (created_at,job_id)<(SELECT created_at,job_id FROM delivery.terminal_ota_jobs WHERE job_id=NULLIF($1,'')::uuid))
			ORDER BY created_at DESC,job_id DESC`, after)
		if err != nil {
			return nil, err
		}
		ids, err := otaReadIDs(rows)
		if err != nil {
			return nil, err
		}
		out := []OTAJob{}
		for _, id := range ids {
			j, err := otaJobView(ctx, tx, actor, id, false)
			if errors.Is(err, ErrOTANotFound) || errors.Is(err, ErrOTAForbidden) {
				continue
			}
			if err != nil {
				return nil, err
			}
			out = append(out, j)
			if len(out) == limit {
				break
			}
		}
		return out, nil
	})
}

func (s *PGStore) StopOTAJob(ctx context.Context, actorID, id string, in OTAStopInput) (OTAJob, error) {
	if in.ExpectedJobVersion <= 0 || in.Reason != "OPERATOR_STOP" {
		return OTAJob{}, ErrOTAInvalid
	}
	return otaTx(ctx, s, false, func(ctx context.Context, tx *sql.Tx) (OTAJob, error) {
		actor, err := otaHumanActor(ctx, tx, actorID)
		if err != nil {
			return OTAJob{}, err
		}
		j, _, err := otaLoadJob(ctx, tx, id, false)
		if err != nil {
			return j, err
		}
		targets, err := otaLoadJobTargets(ctx, tx, j.ID, OTAArtifact{})
		if err != nil {
			return j, err
		}
		ids, err := otaLiveTargetIDs(ctx, tx, actor, otaActionStop, targets)
		if err != nil {
			return j, err
		}
		if _, err = otaAuthority(ctx, tx, actor, otaActionStop, ids); err != nil {
			return j, err
		}
		if err = lockDeviceEffectRows(ctx, tx, ids, false); err != nil {
			return j, err
		}
		a, f, err := otaLoadArtifact(ctx, tx, j.ArtifactID, true)
		if err != nil {
			return j, err
		}
		if err = otaFileACL(ctx, tx, actor, otaActionStop, f); err != nil {
			return j, err
		}
		j, _, err = otaLoadJob(ctx, tx, id, true)
		if err != nil {
			return j, err
		}
		// Freeze the entire target set, including historical rows, after taking
		// the common enrollment and device locks for the live targets.
		if err = otaLockJobTargetRows(ctx, tx, j.ID, len(targets)); err != nil {
			return j, err
		}
		j.Targets, err = otaLoadJobTargets(ctx, tx, id, a)
		if err != nil {
			return j, err
		}
		lockedIDs, err := otaLiveTargetIDs(ctx, tx, actor, otaActionStop, j.Targets)
		if err != nil {
			return j, err
		}
		if !slices.Equal(ids, lockedIDs) {
			return j, ErrOTAConflict
		}
		digest, _ := otaDigest([]any{id, in})
		if out, replay, err := otaReplay[OTAJob](ctx, tx, actor.id, otaActionStop, in.IdempotencyKey, digest); replay || err != nil {
			return out, err
		}
		if j.RowVersion != in.ExpectedJobVersion || j.Status != "ACTIVE" && j.Status != "APPROVED_FOR_STAGE" {
			return j, ErrOTAConflict
		}
		for i, t := range j.Targets {
			if t.AttemptID == "" {
				continue
			}
			switch t.Status {
			case "VERIFIED", "RECOVERED", "FAILED", "CANCELLED", "EXPIRED", "REMOVED":
				continue
			}
			next := OTAUnknown
			if t.Status == "STAGING" || t.Status == "STAGED" || t.Status == "READY" {
				next = "CANCELLED"
			}
			if _, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_attempts SET status=$2,row_version=row_version+1,reason_code=$3
				WHERE attempt_id=$1`, t.AttemptID, next, in.Reason); err != nil {
				return j, err
			}
			if _, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_outbox SET closed_at=clock_timestamp()
				WHERE attempt_id=$1 AND closed_at IS NULL AND action<>'RECONCILE'`, t.AttemptID); err != nil {
				return j, err
			}
			if err = otaAudit(ctx, tx, actor.id, j.ID, t.AttemptID, otaActionStop, t.Status, next, in.Reason); err != nil {
				return j, err
			}
			j.Targets[i].Status = next
		}
		if _, err = tx.ExecContext(ctx, `UPDATE delivery.terminal_ota_jobs SET status='STOPPED',row_version=row_version+1 WHERE job_id=$1`, j.ID); err != nil {
			return j, err
		}
		old := j.Status
		j.Status, j.RowVersion, j.CanStop = "STOPPED", j.RowVersion+1, false
		if err = otaAudit(ctx, tx, actor.id, j.ID, "", otaActionStop, old, j.Status, in.Reason); err != nil {
			return j, err
		}
		return j, otaRemember(ctx, tx, actor.id, otaActionStop, in.IdempotencyKey, j.ID, digest, 200, j)
	})
}

func (s *PGStore) IsOTAObjectReferenced(ctx context.Context, objectID string) (bool, error) {
	if !canonicalAccountUUID(objectID) {
		return false, ErrOTAInvalid
	}
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM delivery.terminal_ota_artifacts WHERE object_id=$1)`, objectID).Scan(&found)
	return found, err
}

func (s *PGStore) IsOTACommand(ctx context.Context, id string) (bool, error) {
	if !canonicalAccountUUID(id) {
		return false, nil
	}
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM delivery.terminal_ota_outbox WHERE command_id=$1)`, id).Scan(&found)
	return found, err
}
