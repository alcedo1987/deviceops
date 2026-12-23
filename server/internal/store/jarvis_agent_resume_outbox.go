package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strconv"
)

// The health transaction holds the existing dispatch row lock. The Agent link
// is an ordinary MVCC read and the outbox FK points only to that dispatch.
func appendJarvisAgentResumeOutboxTx(ctx context.Context, tx *sql.Tx, jobID string, digest []byte) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO jarvis.resume_outbox(job_id,verified_evidence_sha)
		SELECT $1,$2 WHERE EXISTS(SELECT 1 FROM jarvis.governance_links WHERE recovery_id=$1)
		ON CONFLICT(job_id) DO NOTHING`, jobID, digest)
	if err != nil {
		return err
	}
	var recorded []byte
	err = tx.QueryRowContext(ctx, `SELECT verified_evidence_sha FROM jarvis.resume_outbox WHERE job_id=$1`, jobID).Scan(&recorded)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(recorded, digest) {
		return ErrJarvisConflict
	}
	return nil
}

// Backfill a bounded set of already verified linked jobs after returning from
// an older Go version. Existing outbox evidence is never rewritten.
func (s *PGStore) BackfillJarvisAgentResumeOutbox(ctx context.Context, limit int) error {
	if limit < 1 || limit > 100 {
		return ErrJarvisInput
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO jarvis.resume_outbox(job_id,verified_evidence_sha)
		SELECT d.job_id,sha256(d.health_original)
		FROM jarvis.governance_links l JOIN jarvis.recovery_dispatches d ON d.job_id=l.recovery_id
		WHERE d.state='VERIFIED' AND octet_length(d.health_signature)=64 AND octet_length(d.health_original)>0
		  AND NOT EXISTS (SELECT 1 FROM jarvis.resume_outbox o WHERE o.job_id=d.job_id)
		ORDER BY d.health_at,d.job_id LIMIT $1 ON CONFLICT(job_id) DO NOTHING`, limit)
	return err
}

func (s *PGStore) ProcessJarvisAgentResumeOutbox(ctx context.Context, limit int) error {
	if limit < 1 || limit > 100 {
		return ErrJarvisInput
	}
	rows, err := s.db.QueryContext(ctx, `SELECT job_id FROM jarvis.resume_outbox
		WHERE processed_at IS NULL ORDER BY created_at,job_id LIMIT $1`, limit)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var failures error
	for _, id := range ids {
		if _, err := s.ConsumeJarvisAgentResume(ctx, id); err != nil {
			failures = errors.Join(failures, err)
		}
	}
	return failures
}

func (s *PGStore) ConsumeJarvisAgentResume(ctx context.Context, jobID string) (bool, error) {
	if !canonicalAccountUUID(jobID) {
		return false, ErrJarvisInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var threadID, runID string
	err = tx.QueryRowContext(ctx, `SELECT r.thread_id,r.id FROM jarvis.governance_links l
		JOIN jarvis.runs r ON r.id=l.run_id WHERE l.recovery_id=$1`, jobID).Scan(&threadID, &runID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrJarvisConflict
	}
	if err != nil {
		return false, err
	}
	var locked string
	err = tx.QueryRowContext(ctx, `SELECT id FROM jarvis.threads WHERE id=$1 FOR UPDATE SKIP LOCKED`, threadID).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var state string
	err = tx.QueryRowContext(ctx, `SELECT state FROM jarvis.runs WHERE id=$1 AND thread_id=$2 FOR UPDATE`,
		runID, threadID).Scan(&state)
	if err != nil {
		return false, err
	}
	var digest, original []byte
	var interrupt int64
	var pending bool
	err = tx.QueryRowContext(ctx, `SELECT o.verified_evidence_sha,d.health_original,l.interrupt_revision,o.processed_at IS NULL
		FROM jarvis.resume_outbox o JOIN jarvis.recovery_dispatches d ON d.job_id=o.job_id
		JOIN jarvis.governance_links l ON l.recovery_id=o.job_id
		JOIN jarvis.checkpoints c ON c.run_id=l.run_id AND c.revision=l.interrupt_revision
		WHERE o.job_id=$1 AND l.run_id=$2 AND d.state='VERIFIED' AND c.stage=3
		  AND octet_length(d.health_signature)=64`, jobID, runID).Scan(&digest, &original, &interrupt, &pending)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrJarvisConflict
	}
	if err != nil {
		return false, err
	}
	proof := sha256.Sum256(original)
	if len(original) == 0 || !bytes.Equal(proof[:], digest) {
		return false, ErrJarvisConflict
	}
	if !pending {
		return false, tx.Commit()
	}
	event := sha256.Sum256([]byte("deviceops-jarvis-agent-resume-v1\n" + runID + "\n" + jobID + "\n" +
		strconv.FormatInt(interrupt, 10) + "\n" + hex.EncodeToString(digest)))
	found, err := ensureJarvisAgentResumeWork(ctx, tx, runID, jobID, interrupt, digest, event[:], state)
	if err != nil {
		return false, err
	}
	if !found && state != "HOLD" {
		var revision uint64
		err = tx.QueryRowContext(ctx, `UPDATE jarvis.runs SET state='RESUME_READY',stage=4,deadline=clock_timestamp()+interval '180 seconds',
			revision=revision+1,updated_at=clock_timestamp() WHERE id=$1 RETURNING revision`, runID).Scan(&revision)
		if err != nil {
			return false, err
		}
		_, err = appendJarvisAgentEventTx(ctx, tx, runID, "run", map[string]any{
			"state": "RESUME_READY", "stage": 4, "revision": revision, "governance_state": "VERIFIED", "proposal_id": jobID,
		})
		if err != nil {
			return false, err
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE jarvis.resume_outbox SET processed_at=clock_timestamp()
		WHERE job_id=$1 AND processed_at IS NULL AND verified_evidence_sha=$2`, jobID, digest)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	if n != 1 {
		return false, ErrJarvisConflict
	}
	return true, tx.Commit()
}

func ensureJarvisAgentResumeWork(ctx context.Context, tx *sql.Tx, runID, jobID string, interrupt int64, digest, event []byte, runState string) (bool, error) {
	var priorJob, kind string
	var priorRevision int64
	var priorDigest, priorEvent []byte
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(resume_job_id::text,''),kind,COALESCE(interrupt_revision,0),verified_evidence_sha,event_sha
		FROM jarvis.work WHERE run_id=$1 AND generation=2 FOR UPDATE`, runID).
		Scan(&priorJob, &kind, &priorRevision, &priorDigest, &priorEvent)
	if err == nil {
		if kind != "resume" || priorJob != jobID || priorRevision != interrupt ||
			!bytes.Equal(priorDigest, digest) || !bytes.Equal(priorEvent, event) {
			return false, ErrJarvisConflict
		}
		return true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if runState != "INTERRUPTED" && runState != "WAITING_GO" && runState != "RESUME_READY" && runState != "HOLD" {
		return false, ErrJarvisConflict
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.work
		(run_id,generation,kind,resume_job_id,interrupt_revision,verified_evidence_sha,event_sha)
		VALUES ($1,2,'resume',$2,$3,$4,$5)`, runID, jobID, interrupt, digest, event)
	return false, err
}

// Approval and dispatch stay in the existing governance APIs. The Agent
// publishes only the state already committed in those ledgers.
const jarvisAgentGovernanceView = ` FROM jarvis.runs r
	JOIN jarvis.governance_links l ON l.run_id=r.id JOIN jarvis.recovery_jobs j ON j.id=l.recovery_id
	LEFT JOIN jarvis.recovery_dispatches d ON d.job_id=j.id
	CROSS JOIN LATERAL (SELECT CASE
		WHEN d.state='QUEUED' AND d.expires_at<=clock_timestamp() THEN 'EXPIRED'
		WHEN d.state IS NOT NULL THEN d.state
		WHEN j.expires_at<=clock_timestamp() THEN 'EXPIRED'
		WHEN j.approved_at IS NOT NULL THEN 'APPROVED'
		ELSE 'PROPOSED' END AS phase) g
	WHERE r.state IN ('INTERRUPTED','WAITING_GO') AND g.phase NOT IN ('PROPOSED','VERIFIED')
	AND NOT EXISTS (SELECT 1 FROM jarvis.stream_events e WHERE e.run_id=r.id
		AND e.payload->>'governance_state'=g.phase)`

func (s *PGStore) ProjectJarvisAgentGovernance(ctx context.Context, limit int) error {
	if limit < 1 || limit > 100 {
		return ErrJarvisInput
	}
	rows, err := s.db.QueryContext(ctx, `SELECT r.id,r.thread_id`+jarvisAgentGovernanceView+
		` ORDER BY r.updated_at,r.id LIMIT $1`, limit)
	if err != nil {
		return err
	}
	type binding struct{ run, thread string }
	var ids []binding
	for rows.Next() {
		var id binding
		if err := rows.Scan(&id.run, &id.thread); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	var failures error
	for _, id := range ids {
		failures = errors.Join(failures, s.projectJarvisAgentGovernance(ctx, id.thread, id.run))
	}
	return failures
}

func (s *PGStore) projectJarvisAgentGovernance(ctx context.Context, threadID, runID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var locked string
	err = tx.QueryRowContext(ctx, `SELECT id FROM jarvis.threads WHERE id=$1 FOR UPDATE SKIP LOCKED`, threadID).Scan(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var stage int
	err = tx.QueryRowContext(ctx, `SELECT stage FROM jarvis.runs WHERE id=$1 AND thread_id=$2 FOR UPDATE`,
		runID, threadID).Scan(&stage)
	if err != nil {
		return err
	}
	var phase, jobID string
	err = tx.QueryRowContext(ctx, `SELECT g.phase,j.id`+jarvisAgentGovernanceView+` AND r.id=$1`, runID).Scan(&phase, &jobID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	next := "WAITING_GO"
	eventType := "run"
	switch phase {
	case "EXPIRED":
		next, eventType = "TIMED_OUT", "terminal"
	case "FAILED":
		next, eventType = "FAILED", "terminal"
	case "UNHEALTHY":
		next = "HOLD"
	}
	var revision uint64
	err = tx.QueryRowContext(ctx, `UPDATE jarvis.runs SET state=$2,revision=revision+1,updated_at=clock_timestamp()
		WHERE id=$1 RETURNING revision`, runID, next).Scan(&revision)
	if err != nil {
		return err
	}
	payload := map[string]any{
		"state": next, "stage": stage, "revision": revision, "governance_state": phase, "proposal_id": jobID,
	}
	if eventType == "terminal" {
		payload = map[string]any{"state": next, "code": "GOVERNANCE_" + phase}
	}
	_, err = appendJarvisAgentEventTx(ctx, tx, runID, eventType, payload)
	if err != nil {
		return err
	}
	return tx.Commit()
}
