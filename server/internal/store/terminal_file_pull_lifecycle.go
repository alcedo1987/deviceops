package store

import (
	"bytes"
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

func (t terminalFilePGTx) activePullAuthority(job TerminalFilePullJob) error {
	_, scope, err := t.actorForAction(job.ActorID, "terminal_file.create", true)
	if err != nil {
		return err
	}
	authority, err := ReadRBACActionAuthorityTx(t.ctx, t.Tx, job.ActorID, "device.read", []string{job.DeviceID})
	if err != nil {
		return err
	}
	if !authority.Allowed {
		return ErrTerminalPolicyForbidden
	}
	if err = t.activeEnrollment(job.DeviceID); err != nil {
		return err
	}
	if _, err = t.device(job.DeviceID, scope, true); err != nil {
		return err
	}
	p, err := t.policy(job.ActorID, job.DeviceID, job.PolicyID, true)
	if err != nil {
		return err
	}
	if p.Revision != job.PolicyRevision || terminalFilePolicyBytes(p) != job.MaxBytes {
		return ErrTerminalFilePolicyChanged
	}
	return nil
}
func (t terminalFilePGTx) lockPullParent(job TerminalFilePullJob) (TerminalFilePullJob, error) {
	if _, err := t.listing(job.ListingID, true); err != nil && !errors.Is(err, ErrTerminalFileListingNotFound) {
		return TerminalFilePullJob{}, err
	}
	return t.job(job.PullID, true)
}
func terminalFileGrantMatches(g terminalFileGrant, req TerminalFileUploadRequest) bool {
	return g.deviceID == req.DeviceID && g.pullID == req.PullID && subtle.ConstantTimeCompare(g.digest, req.GrantDigest[:]) == 1
}
func (s *PGStore) ClaimTerminalFileUpload(ctx context.Context, req TerminalFileUploadRequest) (TerminalFileUploadClaim, error) {
	if !terminalFileID(req.PullID) || req.SizeBytes < 0 {
		return TerminalFileUploadClaim{}, ErrInvalidUploadGrant
	}
	var rejected error
	claim, err := terminalFilePGRun(ctx, s, false, func(t terminalFilePGTx) (TerminalFileUploadClaim, error) {
		var out TerminalFileUploadClaim
		// Read-first lookup is not authority. Check grant binding before
		// exposing any stage or size fact, then recheck after parent locks.
		j, err := t.job(req.PullID, false)
		if errors.Is(err, ErrTerminalFilePullNotFound) {
			err = ErrInvalidUploadGrant
		}
		if err != nil {
			return out, err
		}
		if j.DeviceID != req.DeviceID {
			return out, ErrInvalidUploadGrant
		}
		g, err := t.grant(j.PullID, false)
		if err != nil {
			return out, err
		}
		if !terminalFileGrantMatches(g, req) {
			return out, ErrInvalidUploadGrant
		}
		if err = t.activePullAuthority(j); err != nil {
			if terminalFileAuthorityChanged(err) || errors.Is(err, ErrStrictEnrollmentInactive) {
				return out, ErrInvalidUploadGrant
			}
			return out, err
		}
		j, err = t.lockPullParent(j)
		if err != nil {
			return out, err
		}
		g, err = t.grant(j.PullID, true)
		if err != nil {
			return out, err
		}
		now, err := t.now()
		if err != nil {
			return out, err
		}
		if !terminalFileGrantMatches(g, req) || !g.expiresAt.After(now) || !j.DeadlineAt.After(now) || g.maxBytes != j.MaxBytes ||
			g.state == "expired" || (g.state == "revoked" && g.claimedAt == nil) {
			return out, ErrInvalidUploadGrant
		}
		if g.state != "issued" {
			return out, ErrUploadGrantUsed
		}
		if j.DeletedAt != nil || j.Stage != "packing" || j.ExpectedSizeBytes == nil || len(j.ExpectedSHA256) != 32 || len(j.Manifest) == 0 {
			return out, ErrTerminalFileInvalidState
		}
		if req.SizeBytes > g.maxBytes {
			rejected = ErrTerminalFileSizeLimit
			return out, t.failJob(j, now, "SIZE_LIMIT_EXCEEDED")
		}
		if *j.ExpectedSizeBytes != req.SizeBytes {
			return out, ErrTerminalFileSizeMismatch
		}
		if !bytes.Equal(j.ExpectedSHA256, req.SHA256[:]) {
			return out, ErrTerminalFileDigestMismatch
		}
		// The conditional UPDATE is the single winner for an issued grant.
		res, err := t.ExecContext(ctx, `UPDATE ops.terminal_file_pull_grants SET state='in_use',claimed_at=$5
			WHERE pull_id=$1 AND device_id=$2 AND credential_digest=$3 AND max_bytes=$4
			  AND state='issued' AND expires_at>$5`, j.PullID, req.DeviceID, req.GrantDigest[:], g.maxBytes, now)
		if err != nil {
			return out, err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			if err != nil {
				return out, err
			}
			return out, ErrUploadGrantUsed
		}
		key := uuid.NewString()
		if _, err = t.ExecContext(ctx, `UPDATE ops.terminal_file_pull_jobs SET stage='uploading',uploading_at=$2,object_key=$3,
			stage_version=stage_version+1 WHERE pull_id=$1`, j.PullID, now, key); err != nil {
			return out, err
		}
		j.Stage, j.UploadingAt, j.ObjectKey, j.StageVersion = "uploading", &now, key, j.StageVersion+1
		deadline := minTerminalTime(j.DeadlineAt, g.expiresAt)
		if err = t.enqueueGC(key, j.PullID, deadline); err != nil {
			return out, err
		}
		out = TerminalFileUploadClaim{Job: j, AttemptID: g.attemptID, ObjectKey: key, Deadline: deadline}
		return out, t.audit(pullAudit(j, "device", j.DeviceID, "upload_claimed", "packing", "uploading", ""))
	})
	if err == nil {
		err = rejected
	}
	return claim, err
}

func (s *PGStore) FinalizeTerminalFileUpload(ctx context.Context, claim TerminalFileUploadClaim, identity string) (TerminalFilePullJob, error) {
	if !validTerminalFileClaim(claim) || identity == "" || !terminalFileSafeText(identity, 256) {
		return TerminalFilePullJob{}, ErrTerminalFileInvalidState
	}
	return terminalFilePGRun(ctx, s, false, func(t terminalFilePGTx) (TerminalFilePullJob, error) {
		j, err := t.job(claim.Job.PullID, false)
		if err != nil {
			return j, err
		}
		if j.DeviceID != claim.Job.DeviceID {
			return j, ErrInvalidUploadGrant
		}
		if err = t.activePullAuthority(j); err != nil {
			if terminalFileAuthorityChanged(err) || errors.Is(err, ErrStrictEnrollmentInactive) {
				return j, ErrInvalidUploadGrant
			}
			return j, err
		}
		j, err = t.lockPullParent(j)
		if err != nil {
			return j, err
		}
		g, err := t.grant(j.PullID, true)
		if err != nil {
			return j, err
		}
		now, err := t.now()
		if err != nil {
			return j, err
		}
		if !g.expiresAt.After(now) || !j.DeadlineAt.After(now) {
			return j, ErrTerminalFilePullExpired
		}
		if j.DeletedAt != nil || !matchingTerminalFileClaim(j, g, claim) || g.state != "in_use" || j.Stage != "uploading" {
			return j, ErrTerminalFileInvalidState
		}
		if _, err = t.ExecContext(ctx, `UPDATE ops.terminal_file_pull_grants SET state='consumed',settled_at=$2
			WHERE pull_id=$1 AND state='in_use'`, j.PullID, now); err != nil {
			return j, err
		}
		expires := now.Add(time.Duration(j.RetentionHours) * time.Hour)
		if _, err = t.ExecContext(ctx, `UPDATE ops.terminal_file_pull_jobs SET stage='ready',object_identity=$2,
			artifact_size_bytes=expected_size_bytes,artifact_sha256=expected_sha256,ready_at=$3,expires_at=$4,stage_version=stage_version+1
			WHERE pull_id=$1 AND stage='uploading'`, j.PullID, identity, now, expires); err != nil {
			return j, err
		}
		if err = t.enqueueGC(j.ObjectKey, j.PullID, expires); err != nil {
			return j, err
		}
		if err = t.audit(pullAudit(j, "device", j.DeviceID, "ready", "uploading", "ready", "")); err != nil {
			return j, err
		}
		j.Stage, j.StageVersion, j.ObjectIdentity, j.ReadyAt, j.ExpiresAt = "ready", j.StageVersion+1, identity, &now, &expires
		j.ArtifactSizeBytes, j.ArtifactSHA256 = j.ExpectedSizeBytes, j.ExpectedSHA256
		return terminalFileProjectJob(j, terminalFileDevice{}, User{}, "", now), nil
	})
}

func validTerminalFileClaim(claim TerminalFileUploadClaim) bool {
	return terminalFileID(claim.Job.PullID) && terminalFileID(claim.AttemptID) && terminalFileID(claim.ObjectKey)
}
func matchingTerminalFileClaim(j TerminalFilePullJob, g terminalFileGrant, claim TerminalFileUploadClaim) bool {
	return j.PullID == claim.Job.PullID && j.DeviceID == claim.Job.DeviceID && j.ObjectKey == claim.ObjectKey &&
		g.pullID == j.PullID && g.deviceID == j.DeviceID && g.maxBytes == j.MaxBytes && g.attemptID == claim.AttemptID &&
		j.ExpectedSizeBytes != nil && claim.Job.ExpectedSizeBytes != nil && *j.ExpectedSizeBytes == *claim.Job.ExpectedSizeBytes &&
		len(j.ExpectedSHA256) == 32 && bytes.Equal(j.ExpectedSHA256, claim.Job.ExpectedSHA256)
}
func terminalFileFailureCode(code string) string {
	switch code {
	case "DIGEST_MISMATCH", "SIZE_MISMATCH", "SIZE_LIMIT_EXCEEDED", "ZIP_INVALID", "STORAGE_UNAVAILABLE",
		"TERMINAL_FILE_STORAGE_UNAVAILABLE", "CANCELLED", "UPLOAD_FAILED", "DEADLINE_EXCEEDED":
		return code
	default:
		return "UPLOAD_FAILED"
	}
}
func (s *PGStore) FailTerminalFileUpload(ctx context.Context, claim TerminalFileUploadClaim, code string) error {
	if !validTerminalFileClaim(claim) {
		return ErrTerminalFileInvalidState
	}
	return terminalFilePGWrite(ctx, s, func(t terminalFilePGTx) error {
		j, err := t.job(claim.Job.PullID, true)
		if err != nil {
			return err
		}
		g, err := t.grant(j.PullID, true)
		if err != nil {
			return err
		}
		if !matchingTerminalFileClaim(j, g, claim) {
			return ErrTerminalFileInvalidState
		}
		if j.Stage != "uploading" || g.state != "in_use" {
			return nil
		}
		now, err := t.now()
		if err != nil {
			return err
		}
		if !j.DeadlineAt.After(now) || !g.expiresAt.After(now) {
			return t.expireJob(j, now)
		}
		return t.failJob(j, now, terminalFileFailureCode(code))
	})
}
func (t terminalFilePGTx) failJob(j TerminalFilePullJob, now time.Time, code string) error {
	if !terminalFileActive(j.Stage) {
		return nil
	}
	if err := t.failJobWithoutAudit(j, now, code); err != nil {
		return err
	}
	return t.audit(pullAudit(j, "system", "terminal-file", "failed", j.Stage, "failed", code))
}
func (t terminalFilePGTx) failJobWithoutAudit(j TerminalFilePullJob, now time.Time, code string) error {
	if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_jobs SET stage='failed',failed_at=$2,error_code=$3,stage_version=stage_version+1
		WHERE pull_id=$1 AND stage IN ('sent','packing','uploading')`, j.PullID, now, code); err != nil {
		return err
	}
	if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_grants SET state='revoked',settled_at=$2
		WHERE pull_id=$1 AND state IN('issued','in_use')`, j.PullID, now); err != nil {
		return err
	}
	return t.enqueueGC(j.ObjectKey, j.PullID, now)
}

func (t terminalFilePGTx) expireListing(l TerminalFileListing, now time.Time) error {
	if l.Status == "expired" {
		return nil
	}
	if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_listings SET status='expired',error_code='DEADLINE_EXCEEDED'
		WHERE listing_id=$1`, l.ListingID); err != nil {
		return err
	}
	if _, err := t.ExecContext(t.ctx, `DELETE FROM ops.terminal_file_listing_entries WHERE listing_id=$1`, l.ListingID); err != nil {
		return err
	}
	if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_dispatch SET state='blocked' WHERE command_id=$1 AND state='queued'`, l.CommandID); err != nil {
		return err
	}
	return t.audit(listingAudit(l, "system", "terminal-file", "listing_expired", l.Status, "expired", "DEADLINE_EXCEEDED"))
}
func (t terminalFilePGTx) expireJob(j TerminalFilePullJob, now time.Time) error {
	if j.DeletedAt != nil || j.Stage == "expired" || j.Stage == "failed" {
		return nil
	}
	if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_jobs SET stage='expired',expired_at=$2,stage_version=stage_version+1
		WHERE pull_id=$1`, j.PullID, now); err != nil {
		return err
	}
	if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_grants SET state='expired',settled_at=$2
		WHERE pull_id=$1 AND state IN ('issued','in_use')`, j.PullID, now); err != nil {
		return err
	}
	if _, err := t.ExecContext(t.ctx, `UPDATE ops.terminal_file_pull_dispatch SET state='blocked' WHERE command_id=$1 AND state='queued'`, j.CommandID); err != nil {
		return err
	}
	if err := t.enqueueGC(j.ObjectKey, j.PullID, now); err != nil {
		return err
	}
	return t.audit(pullAudit(j, "system", "terminal-file", "expired", j.Stage, "expired", ""))
}

func (s *PGStore) DeleteTerminalFilePull(ctx context.Context, actorID, pullID string) error {
	if !terminalFileID(pullID) {
		return ErrTerminalFilePullNotFound
	}
	return terminalFilePGWrite(ctx, s, func(t terminalFilePGTx) error {
		actor, scope, err := t.actorForAction(actorID, "terminal_file.delete", true)
		if err != nil {
			return err
		}
		j, err := t.job(pullID, false)
		if err != nil {
			return err
		}
		if _, err = t.device(j.DeviceID, scope, true); err != nil {
			if errors.Is(err, ErrTerminalPolicyDeviceNotFound) {
				return ErrTerminalFilePullNotFound
			}
			return err
		}
		if err = t.requireDeviceInventory(actor.ID, j.DeviceID); err != nil {
			if errors.Is(err, ErrTerminalPolicyDeviceNotFound) {
				return ErrTerminalFilePullNotFound
			}
			return err
		}
		j, err = t.job(pullID, true)
		if err != nil {
			return err
		}
		if j.DeletedAt != nil {
			return nil
		}
		now, err := t.now()
		if err != nil {
			return err
		}
		if terminalFileProjectJob(j, terminalFileDevice{}, actor, "", now).Stage == "expired" && j.Stage != "expired" {
			if err = t.expireJob(j, now); err != nil {
				return err
			}
			j.Stage = "expired"
		}
		if j.Stage != "ready" && j.Stage != "failed" && j.Stage != "expired" {
			return ErrTerminalFileInvalidState
		}
		if _, err = t.ExecContext(ctx, `UPDATE ops.terminal_file_pull_jobs SET deleted_at=$2,stage_version=stage_version+1
			WHERE pull_id=$1`, pullID, now); err != nil {
			return err
		}
		if err = t.enqueueGC(j.ObjectKey, j.PullID, now); err != nil {
			return err
		}
		return t.audit(pullAudit(j, "human", actor.ID, "deleted", j.Stage, j.Stage, ""))
	})
}

func (s *PGStore) AcquireTerminalFileRead(ctx context.Context, actorID, pullID, purpose string) (TerminalFileReadLease, error) {
	if purpose != "download" && purpose != "preview" {
		return TerminalFileReadLease{}, ErrTerminalFileInvalidTarget
	}
	if !terminalFileID(pullID) {
		return TerminalFileReadLease{}, ErrTerminalFilePullNotFound
	}
	return terminalFilePGRun(ctx, s, false, func(t terminalFilePGTx) (TerminalFileReadLease, error) {
		var out TerminalFileReadLease
		actor, scope, err := t.actorForAction(actorID, "terminal_file.content.read", false)
		if err != nil {
			return out, err
		}
		j, err := t.job(pullID, false)
		if err != nil || j.DeletedAt != nil {
			if err == nil {
				err = ErrTerminalFilePullNotFound
			}
			return out, err
		}
		dev, err := t.device(j.DeviceID, scope, false)
		if errors.Is(err, ErrTerminalPolicyDeviceNotFound) {
			err = ErrTerminalFilePullNotFound
		}
		if err != nil {
			return out, err
		}
		j, err = t.job(pullID, true)
		if err != nil {
			return out, err
		}
		if j.DeletedAt != nil {
			return out, ErrTerminalFilePullNotFound
		}
		now, err := t.now()
		if err != nil {
			return out, err
		}
		proj := terminalFileProjectJob(j, dev, actor, "", now)
		if proj.Stage == "expired" {
			return out, ErrTerminalFilePullExpired
		}
		if j.Stage != "ready" || j.ObjectKey == "" || j.ObjectIdentity == "" {
			return out, ErrTerminalFileInvalidState
		}
		out = TerminalFileReadLease{Job: proj, AttemptID: uuid.NewString(), ExpiresAt: now.Add(TerminalFileReadLifetime)}
		if _, err = t.ExecContext(ctx, `INSERT INTO ops.terminal_file_pull_read_leases(attempt_id,object_key,pull_id,actor_id,purpose,expires_at)
			VALUES($1,$2,$3,$4,$5,$6)`, out.AttemptID, j.ObjectKey, j.PullID, actor.ID, purpose, out.ExpiresAt); err != nil {
			return out, err
		}
		return out, t.audit(pullAudit(j, "human", actor.ID, "read_authorized", "ready", "ready", purpose))
	})
}
func (s *PGStore) FinishTerminalFileRead(ctx context.Context, attemptID, outcome string) error {
	if !terminalFileID(attemptID) {
		return ErrTerminalFileInvalidTarget
	}
	switch outcome {
	case "complete", "cancelled", "unavailable":
	default:
		return ErrTerminalFileInvalidTarget
	}
	return terminalFilePGWrite(ctx, s, func(t terminalFilePGTx) error {
		var pullID, actorID, purpose string
		err := t.QueryRowContext(ctx, `UPDATE ops.terminal_file_pull_read_leases SET finished_at=clock_timestamp()
			WHERE attempt_id=$1 AND finished_at IS NULL RETURNING pull_id::text,actor_id,purpose`, attemptID).
			Scan(&pullID, &actorID, &purpose)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		j, err := t.job(pullID, false)
		if err != nil {
			return err
		}
		return t.audit(pullAudit(j, "human", actorID, "read_"+outcome, j.Stage, j.Stage, purpose))
	})
}

func (t terminalFilePGTx) enqueueGC(key, pullID string, due time.Time) error {
	if key == "" {
		return nil
	}
	_, err := t.ExecContext(t.ctx, `INSERT INTO ops.terminal_file_pull_gc(object_key,pull_id,due_at,state)
		VALUES($1,$2,$3,'queued') ON CONFLICT(object_key) DO UPDATE SET due_at=EXCLUDED.due_at
		WHERE terminal_file_pull_gc.state='queued'`, key, pullID, due)
	return err
}

func (s *PGStore) ExpireTerminalFiles(ctx context.Context, limit int) error {
	if limit < 1 || limit > 200 {
		return ErrTerminalFileInvalidTarget
	}
	err := terminalFilePGWrite(ctx, s, func(t terminalFilePGTx) error {
		now, err := t.now()
		if err != nil {
			return err
		}
		rows, err := t.QueryContext(ctx, "SELECT "+terminalFileListingColumns+` FROM ops.terminal_file_listings
			WHERE status<>'expired' AND (expires_at<=$1 OR (status IN('queued','reading') AND dispatch_deadline_at<=$1))
			ORDER BY listing_id LIMIT $2 FOR UPDATE SKIP LOCKED`, now, limit)
		if err != nil {
			return err
		}
		var listings []TerminalFileListing
		for rows.Next() {
			l, err := scanTerminalFileListing(rows)
			if err != nil {
				rows.Close()
				return err
			}
			listings = append(listings, l)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, l := range listings {
			if err := t.expireListing(l, now); err != nil {
				return err
			}
		}
		rows, err = t.QueryContext(ctx, "SELECT "+terminalFileJobColumns+` FROM ops.terminal_file_pull_jobs p
			WHERE p.deleted_at IS NULL AND ((p.stage='ready' AND p.expires_at<=$1)
			 OR (p.stage IN('sent','packing','uploading') AND (p.deadline_at<=$1 OR EXISTS(
			  SELECT FROM ops.terminal_file_pull_grants g WHERE g.pull_id=p.pull_id
			  AND g.state IN('issued','in_use') AND g.expires_at<=$1))))
			ORDER BY p.pull_id LIMIT $2 FOR UPDATE OF p SKIP LOCKED`, now, limit)
		if err != nil {
			return err
		}
		var jobs []TerminalFilePullJob
		for rows.Next() {
			j, err := scanTerminalFileJob(rows)
			if err != nil {
				rows.Close()
				return err
			}
			jobs = append(jobs, j)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, j := range jobs {
			if err := t.expireJob(j, now); err != nil {
				return err
			}
		}
		// Retain idempotency through all nonterminal work. The per-object
		// history and immutable audit do not depend on the retry ledger.
		_, err = t.ExecContext(ctx, `DELETE FROM ops.terminal_file_pull_idempotency i WHERE i.expires_at<=$1 AND NOT EXISTS(
			SELECT FROM ops.terminal_file_listings l WHERE i.operation='listing' AND l.listing_id=i.object_id AND l.status IN('queued','reading'))
			AND NOT EXISTS(SELECT FROM ops.terminal_file_pull_jobs j WHERE i.operation='pull' AND j.pull_id=i.object_id
				AND j.stage IN('sent','packing','uploading'))`, now)
		return err
	})
	if err != nil {
		return err
	}
	return terminalFilePGWrite(ctx, s, func(t terminalFilePGTx) error {
		now, err := t.now()
		if err != nil {
			return err
		}
		return t.purgeTerminalFileTransient(now.Add(-24*time.Hour), limit)
	})
}

func (t terminalFilePGTx) purgeTerminalFileTransient(before time.Time, limit int) error {
	// At this age every legitimate receipt and idempotent retry window has
	// elapsed. Keep the job snapshot and ledger, even after deleting the
	// listing and its short-lived receipt/outbox rows.
	rows, err := t.QueryContext(t.ctx, `SELECT l.listing_id::text,l.command_id::text FROM ops.terminal_file_listings l
		WHERE l.status='expired' AND l.expires_at<=$1
		AND NOT EXISTS(SELECT FROM ops.terminal_file_pull_idempotency i WHERE i.operation='listing' AND i.object_id=l.listing_id)
		ORDER BY l.listing_id LIMIT $2 FOR UPDATE OF l SKIP LOCKED`, before, limit)
	if err != nil {
		return err
	}
	type oldListing struct{ listing, command string }
	var listings []oldListing
	for rows.Next() {
		var v oldListing
		if err := rows.Scan(&v.listing, &v.command); err != nil {
			rows.Close()
			return err
		}
		listings = append(listings, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, v := range listings {
		if err := t.purgeTerminalFileDispatch(v.command); err != nil {
			return err
		}
		if _, err := t.ExecContext(t.ctx, `DELETE FROM ops.terminal_file_listings WHERE listing_id=$1`, v.listing); err != nil {
			return err
		}
	}
	rows, err = t.QueryContext(t.ctx, `SELECT d.command_id::text FROM ops.terminal_file_pull_dispatch d
		WHERE d.queued_at<=$1 AND EXISTS(SELECT FROM ops.terminal_file_pull_jobs j WHERE j.pull_id=d.pull_id
		AND j.stage IN('ready','failed','expired'))
		ORDER BY d.queued_at,d.command_id LIMIT $2 FOR UPDATE OF d SKIP LOCKED`, before, limit)
	if err != nil {
		return err
	}
	var commands []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		commands = append(commands, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range commands {
		if err := t.purgeTerminalFileDispatch(id); err != nil {
			return err
		}
	}
	_, err = t.ExecContext(t.ctx, `DELETE FROM ops.terminal_file_pull_read_leases WHERE attempt_id IN (
		SELECT attempt_id FROM ops.terminal_file_pull_read_leases WHERE expires_at<=$1
		ORDER BY attempt_id LIMIT $2 FOR UPDATE SKIP LOCKED)`, before, limit)
	return err
}

func (t terminalFilePGTx) purgeTerminalFileDispatch(commandID string) error {
	if _, err := t.ExecContext(t.ctx, `DELETE FROM ops.terminal_file_pull_receipts WHERE command_id=$1`, commandID); err != nil {
		return err
	}
	_, err := t.ExecContext(t.ctx, `DELETE FROM ops.terminal_file_pull_dispatch WHERE command_id=$1`, commandID)
	return err
}

func (s *PGStore) LeaseTerminalFileGC(ctx context.Context, limit int, duration time.Duration) ([]TerminalFileGCItem, error) {
	if limit < 1 || limit > 200 || duration <= 0 || duration > 10*time.Minute {
		return nil, ErrTerminalFileInvalidTarget
	}
	return terminalFilePGRun(ctx, s, false, func(t terminalFilePGTx) ([]TerminalFileGCItem, error) {
		now, err := t.now()
		if err != nil {
			return nil, err
		}
		rows, err := t.QueryContext(ctx, `SELECT g.object_key::text,g.pull_id::text FROM ops.terminal_file_pull_gc g
			WHERE g.due_at<=$1 AND (g.state='queued' OR g.state='leased' AND g.leased_until<=$1)
			 AND NOT EXISTS(SELECT FROM ops.terminal_file_pull_jobs p WHERE p.pull_id=g.pull_id AND p.object_key=g.object_key AND
			  p.deleted_at IS NULL AND (p.stage='ready' OR p.stage='uploading'))
			 AND NOT EXISTS(SELECT FROM ops.terminal_file_pull_read_leases l WHERE
			  l.object_key=g.object_key AND l.finished_at IS NULL AND l.expires_at>$1)
			ORDER BY g.due_at,g.object_key LIMIT $2 FOR UPDATE OF g SKIP LOCKED`, now, limit)
		if err != nil {
			return nil, err
		}
		out := []TerminalFileGCItem{}
		for rows.Next() {
			var item TerminalFileGCItem
			if err := rows.Scan(&item.ObjectKey, &item.PullID); err != nil {
				rows.Close()
				return nil, err
			}
			item.LeaseID, item.LeaseUntil = uuid.NewString(), now.Add(duration)
			out = append(out, item)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for _, i := range out {
			if _, err = t.ExecContext(ctx, `UPDATE ops.terminal_file_pull_gc SET state='leased',lease_id=$2,leased_until=$3,
				attempts=attempts+1 WHERE object_key=$1`, i.ObjectKey, i.LeaseID, i.LeaseUntil); err != nil {
				return nil, err
			}
		}
		return out, nil
	})
}
func (s *PGStore) FinishTerminalFileGC(ctx context.Context, item TerminalFileGCItem, success bool) error {
	if !terminalFileID(item.ObjectKey) || !terminalFileID(item.LeaseID) {
		return ErrTerminalFileInvalidTarget
	}
	return terminalFilePGWrite(ctx, s, func(t terminalFilePGTx) error {
		var pullID string
		action := "cleanup_complete"
		stmt := `UPDATE ops.terminal_file_pull_gc SET state='complete',lease_id=NULL,leased_until=NULL,finished_at=clock_timestamp(),last_error_code=NULL`
		if !success {
			action = "cleanup_retry"
			stmt = `UPDATE ops.terminal_file_pull_gc SET state='queued',lease_id=NULL,leased_until=NULL,
				due_at=clock_timestamp()+interval '1 minute',last_error_code='UNLINK_FAILED'`
		}
		err := t.QueryRowContext(ctx, stmt+` WHERE object_key=$1 AND state='leased' AND lease_id=$2 RETURNING pull_id::text`,
			item.ObjectKey, item.LeaseID).Scan(&pullID)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		j, err := t.job(pullID, false)
		if err != nil {
			return err
		}
		return t.audit(pullAudit(j, "system", "terminal-file", action, j.Stage, j.Stage, ""))
	})
}

var _ TerminalFileStore = (*PGStore)(nil)
