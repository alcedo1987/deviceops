package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

const jarvisAgentMaxFence = 1<<53 - 1

// Tool retries may consume only the initial event budget of each run.
// Checkpoints and terminal events remain available after the watermark.
const jarvisAgentToolStreamWatermark = 64

type jarvisAgentWork struct {
	item              JarvisAgentWorkerItem
	run               JarvisAgentRun
	actor             JarvisAgentActor
	interruptRevision uint64
	worker            string
	epoch             string
	liveLease         bool
	available         bool
	completed         bool
	timedOut          bool
	authorized        bool
}

func (s *PGStore) beginJarvisAgentWork(ctx context.Context) (*sql.Tx, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, int64(scopeAuthorityLock)); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func jarvisAgentWorkTx(ctx context.Context, tx *sql.Tx, threadID, runID string, generation uint64, skip bool) (jarvisAgentWork, error) {
	var w jarvisAgentWork
	lock := " FOR UPDATE"
	if skip {
		lock += " SKIP LOCKED"
	}
	var ownerCreatedAt time.Time
	var archived, deleted bool
	err := tx.QueryRowContext(ctx, `SELECT owner_user_id,owner_created_at,archived_at IS NOT NULL,deleted_at IS NOT NULL
  FROM jarvis.threads WHERE id=$1`+lock, threadID).
		Scan(&w.actor.UserID, &ownerCreatedAt, &archived, &deleted)
	if errors.Is(err, sql.ErrNoRows) {
		return w, ErrJarvisAgentFenced
	}
	if err != nil {
		return w, err
	}
	if archived || deleted {
		return w, ErrJarvisAgentFenced
	}
	w.run, err = scanJarvisAgentRun(tx.QueryRowContext(ctx, `SELECT `+jarvisAgentRunFields+` FROM jarvis.runs r
  WHERE thread_id=$1 AND id=$2`+lock, threadID, runID))
	if errors.Is(err, ErrJarvisAgentNotFound) {
		return w, ErrJarvisAgentFenced
	}
	if err != nil {
		return w, err
	}
	var tokenLive bool
	err = tx.QueryRowContext(ctx, `SELECT encode(initiating_session_sha,'hex'),initiating_session_expires_at>clock_timestamp(),
  deadline<=clock_timestamp() FROM jarvis.runs WHERE id=$1`, runID).Scan(&w.actor.SessionSHA, &tokenLive, &w.timedOut)
	if err != nil {
		return w, err
	}
	if tokenLive {
		authority, authErr := jarvisAgentAuthorityTx(ctx, tx, w.actor, true)
		if authErr != nil && !errors.Is(authErr, ErrJarvisAgentForbidden) {
			return w, authErr
		}
		if authErr == nil && authority.ownerCreatedAt.Equal(ownerCreatedAt) {
			_, visibleErr := jarvisAgentThreadTx(ctx, tx, authority, threadID, false)
			if visibleErr != nil && !errors.Is(visibleErr, ErrJarvisAgentNotFound) {
				return w, visibleErr
			}
			if visibleErr == nil {
				w.authorized, authErr = matchJarvisAgentRunAuthority(ctx, tx, authority, w.run)
				if authErr != nil {
					return w, authErr
				}
			}
		}
	}
	w.item.Lease = JarvisAgentLease{Tenant: JarvisAgentWorkTenant, Parent: threadID, Operation: runID, Generation: generation}
	w.item.CheckpointRevision = w.run.Revision
	err = tx.QueryRowContext(ctx, `SELECT kind,COALESCE(resume_job_id::text,''),COALESCE(interrupt_revision,0),
  COALESCE(encode(verified_evidence_sha,'hex'),''),encode(event_sha,'hex'),COALESCE(worker_id,''),
  COALESCE(epoch::text,''),fence,COALESCE(lease_until>clock_timestamp(),false),
  available_at<=clock_timestamp(),completed_at IS NOT NULL
  FROM jarvis.work WHERE run_id=$1 AND generation=$2`+lock, runID, generation).Scan(
		&w.item.WorkKind, &w.item.AuthorizedInput.ProposalID, &w.interruptRevision, &w.item.AuthorizedInput.VerifiedEvidenceSHA,
		&w.item.Lease.EventSHA, &w.worker, &w.epoch, &w.item.Lease.Fence, &w.liveLease, &w.available, &w.completed)
	if errors.Is(err, sql.ErrNoRows) {
		return w, ErrJarvisAgentFenced
	}
	w.item.Lease.Epoch = strings.ReplaceAll(w.epoch, "-", "")
	return w, err
}

func jarvisAgentWorkInput(ctx context.Context, tx *sql.Tx, w *jarvisAgentWork) error {
	input := &w.item.AuthorizedInput
	input.Mode = w.run.Intent
	input.DeviceIDs = []string{}
	if w.run.DeviceID != "" {
		input.DeviceIDs = append(input.DeviceIDs, w.run.DeviceID)
	}
	if w.item.WorkKind == "resume" {
		input.Mode = "read_only"
		var verified bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jarvis.recovery_dispatches d
    JOIN jarvis.governance_links g ON g.recovery_id=d.job_id
    WHERE g.run_id=$1 AND g.interrupt_revision=$2 AND d.job_id=$3 AND d.device_id=$4
      AND d.state='VERIFIED' AND d.health_original IS NOT NULL
      AND sha256(d.health_original)=decode($5,'hex'))`,
			w.run.ID, w.interruptRevision, input.ProposalID, w.run.DeviceID, input.VerifiedEvidenceSHA).Scan(&verified)
		if err != nil {
			return err
		}
		if !verified {
			return ErrJarvisAgentFenced
		}
		cp, err := jarvisAgentCheckpointTx(ctx, tx, w.run.ID, w.interruptRevision)
		if err != nil {
			return err
		}
		if cp == nil || cp.Stage != 3 {
			return ErrJarvisAgentFenced
		}
		state, canonical, err := parseJarvisAgentNode(cp.NodeState, "interrupt")
		digest := sha256.Sum256(canonical)
		if err != nil || state.Graph == nil || !bytes.Equal(digest[:], cp.StateSHA) {
			return ErrJarvisAgentFenced
		}
		input.NodeState = canonical
		// Renewed review input is limited to the authorized target and the signed
		// verification digest instead of carrying the original human prompt.
		return nil
	}
	return tx.QueryRowContext(ctx, `SELECT body FROM jarvis.messages WHERE run_id=$1 AND ordinal=1 AND sender='human'`, w.run.ID).Scan(&input.Text)
}

func validJarvisAgentWorker(worker string) bool {
	return configID(worker, 128) && strings.TrimSpace(worker) == worker
}
func validJarvisAgentLeaseTTL(ttl time.Duration) bool {
	return ttl >= time.Second && ttl <= 2*time.Minute
}
func validJarvisAgentLease(l JarvisAgentLease) bool {
	return l.Tenant == JarvisAgentWorkTenant && canonicalAccountUUID(l.Parent) && canonicalAccountUUID(l.Operation) &&
		(l.Generation == 1 || l.Generation == 2) && l.Fence > 0 && l.Fence <= jarvisAgentMaxFence &&
		setupHex(l.Epoch, 32) && setupHex(l.EventSHA, 64)
}

func (s *PGStore) PullJarvisAgentWork(ctx context.Context, worker string, limit int, ttl time.Duration) ([]JarvisAgentWorkerItem, error) {
	out := []JarvisAgentWorkerItem{}
	if !validJarvisAgentWorker(worker) || !validJarvisAgentLeaseTTL(ttl) || limit < 1 || limit > 20 {
		return out, ErrJarvisAgentInvalid
	}
	rows, err := s.db.QueryContext(ctx, `SELECT r.thread_id::text,w.run_id::text,w.generation
  FROM jarvis.work w JOIN jarvis.runs r ON r.id=w.run_id JOIN jarvis.threads t ON t.id=r.thread_id
  WHERE w.completed_at IS NULL AND w.available_at<=clock_timestamp() AND w.fence<$1
    AND t.archived_at IS NULL AND t.deleted_at IS NULL
    AND ((w.kind='investigate' AND r.state IN ('QUEUED','INVESTIGATING')) OR
         (w.kind='resume' AND r.state IN ('RESUME_READY','REVIEWING')))
  ORDER BY w.available_at,w.run_id,w.generation LIMIT $2`, jarvisAgentMaxFence, 4*limit)
	if err != nil {
		return out, err
	}
	type candidate struct {
		thread, run string
		generation  uint64
	}
	candidates := []candidate{}
	for rows.Next() {
		var c candidate
		if err = rows.Scan(&c.thread, &c.run, &c.generation); err != nil {
			rows.Close()
			return out, err
		}
		candidates = append(candidates, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return out, err
	}
	for _, c := range candidates {
		item, err := s.claimJarvisAgentWork(ctx, worker, c.thread, c.run, c.generation, ttl)
		if errors.Is(err, ErrJarvisAgentFenced) {
			continue
		}
		if err != nil {
			return out, err
		}
		if item != nil {
			out = append(out, *item)
			if len(out) == limit {
				break
			}
		}
	}
	return out, nil
}

// ExpireJarvisAgentRuns advances elapsed investigation and review deadlines
// even when the remote worker is unavailable. Governance has separate clocks.
func (s *PGStore) ExpireJarvisAgentRuns(ctx context.Context, limit int) error {
	if limit < 1 || limit > 100 {
		return ErrJarvisAgentInvalid
	}
	rows, err := s.db.QueryContext(ctx, `SELECT thread_id::text,id::text,
        CASE WHEN state IN ('QUEUED','INVESTIGATING') THEN 1 ELSE 2 END
        FROM jarvis.runs WHERE state IN ('QUEUED','INVESTIGATING','RESUME_READY','REVIEWING')
        AND deadline<=clock_timestamp() ORDER BY deadline,id LIMIT $1`, limit)
	if err != nil {
		return err
	}
	type candidate struct {
		thread, run string
		generation  uint64
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.thread, &c.run, &c.generation); err != nil {
			rows.Close()
			return err
		}
		candidates = append(candidates, c)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	var failures error
	for _, c := range candidates {
		err := s.expireJarvisAgentRun(ctx, c.thread, c.run, c.generation)
		if err != nil && !errors.Is(err, ErrJarvisAgentFenced) {
			failures = errors.Join(failures, err)
		}
	}
	return failures
}

func (s *PGStore) expireJarvisAgentRun(ctx context.Context, threadID, runID string, generation uint64) error {
	tx, err := s.beginJarvisAgentWork(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	w, err := jarvisAgentWorkTx(ctx, tx, threadID, runID, generation, true)
	if err != nil {
		return err
	}
	if !w.timedOut || !w.isWorkingState() || w.completed {
		return nil
	}
	if err := jarvisAgentEndTx(ctx, tx, runID, "TIMED_OUT", "RUN_TIMEOUT"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PGStore) claimJarvisAgentWork(ctx context.Context, worker, threadID, runID string, generation uint64, ttl time.Duration) (*JarvisAgentWorkerItem, error) {
	tx, err := s.beginJarvisAgentWork(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	w, err := jarvisAgentWorkTx(ctx, tx, threadID, runID, generation, true)
	if err != nil {
		return nil, err
	}
	l := &w.item.Lease
	if w.completed || !w.available || w.liveLease || l.Fence >= jarvisAgentMaxFence {
		return nil, ErrJarvisAgentFenced
	}
	if !w.isWorkingState() {
		return nil, ErrJarvisAgentFenced
	}
	if !w.authorized {
		state := "FAILED"
		if w.item.WorkKind == "resume" {
			state = "HOLD"
		}
		if err := jarvisAgentEndTx(ctx, tx, runID, state, "AUTHORITY_LOST"); err != nil {
			return nil, err
		}
		return nil, tx.Commit()
	}
	if w.timedOut {
		if err := jarvisAgentEndTx(ctx, tx, runID, "TIMED_OUT", "RUN_TIMEOUT"); err != nil {
			return nil, err
		}
		return nil, tx.Commit()
	}
	if err := jarvisAgentWorkInput(ctx, tx, &w); err != nil {
		return nil, err
	}
	newEpoch := uuid.NewString()
	var oldEpoch any
	if w.epoch != "" {
		oldEpoch = w.epoch
	}
	err = tx.QueryRowContext(ctx, `WITH tick AS (SELECT clock_timestamp() AS stamp)
  UPDATE jarvis.work SET worker_id=$3,epoch=$4,fence=fence+1,
    lease_until=tick.stamp+$5*interval '1 millisecond',available_at=tick.stamp+$5*interval '1 millisecond'
  FROM tick WHERE run_id=$1 AND generation=$2 AND fence=$6 AND epoch IS NOT DISTINCT FROM $7::uuid
    AND completed_at IS NULL AND available_at<=tick.stamp AND (lease_until IS NULL OR lease_until<=tick.stamp)
  RETURNING fence`, runID, generation, worker, newEpoch, ttl.Milliseconds(), l.Fence, oldEpoch).Scan(&l.Fence)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrJarvisAgentFenced
	}
	if err != nil {
		return nil, err
	}
	l.Epoch = strings.ReplaceAll(newEpoch, "-", "")
	return &w.item, tx.Commit()
}

func (w jarvisAgentWork) isWorkingState() bool {
	if w.item.WorkKind == "investigate" {
		return w.run.State == "QUEUED" || w.run.State == "INVESTIGATING"
	}
	return w.item.WorkKind == "resume" && (w.run.State == "RESUME_READY" || w.run.State == "REVIEWING")
}

func jarvisAgentMatchLease(ctx context.Context, tx *sql.Tx, worker string, lease JarvisAgentLease, readback bool) (jarvisAgentWork, error) {
	var empty jarvisAgentWork
	if !validJarvisAgentWorker(worker) || !validJarvisAgentLease(lease) {
		return empty, ErrJarvisAgentInvalid
	}
	w, err := jarvisAgentWorkTx(ctx, tx, lease.Parent, lease.Operation, lease.Generation, false)
	if err != nil {
		return w, err
	}
	if !w.authorized || w.worker != worker || w.item.Lease != lease || (!w.completed && (!w.liveLease || w.timedOut || !w.isWorkingState())) || (!readback && w.completed) {
		return w, ErrJarvisAgentFenced
	}
	if w.item.WorkKind == "resume" {
		if err := jarvisAgentWorkInput(ctx, tx, &w); err != nil {
			return w, err
		}
	}
	return w, nil
}

func jarvisAgentProgress(ctx context.Context, tx *sql.Tx, w jarvisAgentWork) (JarvisAgentWorkerProgress, error) {
	result := JarvisAgentWorkerProgress{Revision: w.run.Revision, Fence: w.item.Lease.Fence, State: w.run.State}
	var interruptRevision uint64
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(recovery_id::text,''),COALESCE(interrupt_revision,0)
      FROM jarvis.governance_links WHERE run_id=$1`, w.run.ID).Scan(&result.ProposalID, &interruptRevision)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return result, err
	}
	if w.completed && w.item.WorkKind == "investigate" && interruptRevision > 0 {
		result.Revision, result.State = interruptRevision, "INTERRUPTED"
	}
	cp, err := jarvisAgentCheckpointTx(ctx, tx, w.run.ID, result.Revision)
	if err != nil {
		return result, err
	}
	if cp != nil {
		result.NodeState = cp.NodeState
	}

	return result, err
}

func (s *PGStore) ReadbackJarvisAgentWork(ctx context.Context, worker string, lease JarvisAgentLease) (JarvisAgentWorkerProgress, error) {
	var result JarvisAgentWorkerProgress
	tx, err := s.beginJarvisAgentWork(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	w, err := jarvisAgentMatchLease(ctx, tx, worker, lease, true)
	if err != nil {
		return result, err
	}
	result, err = jarvisAgentProgress(ctx, tx, w)
	if err != nil {
		return result, err
	}
	return result, tx.Commit()
}

func (s *PGStore) RenewJarvisAgentWork(ctx context.Context, worker string, lease JarvisAgentLease, ttl time.Duration) (JarvisAgentWorkerProgress, error) {
	var result JarvisAgentWorkerProgress
	if !validJarvisAgentLeaseTTL(ttl) {
		return result, ErrJarvisAgentInvalid
	}
	tx, err := s.beginJarvisAgentWork(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	w, err := jarvisAgentMatchLease(ctx, tx, worker, lease, false)
	if err != nil {
		return result, err
	}
	image, err := tx.ExecContext(ctx, `WITH tick AS (SELECT clock_timestamp() AS stamp)
  UPDATE jarvis.work SET lease_until=GREATEST(lease_until,tick.stamp+$3*interval '1 millisecond'),
    available_at=GREATEST(lease_until,tick.stamp+$3*interval '1 millisecond')
  FROM tick WHERE run_id=$1 AND generation=$2 AND completed_at IS NULL AND lease_until>tick.stamp
   AND worker_id=$4 AND fence=$5 AND epoch=$6`, lease.Operation, lease.Generation, ttl.Milliseconds(), worker, lease.Fence, w.epoch)
	if err != nil {
		return result, err
	}
	if n, err := image.RowsAffected(); err != nil || n != 1 {
		return result, ErrJarvisAgentFenced
	}
	result, err = jarvisAgentProgress(ctx, tx, w)
	if err != nil {
		return result, err
	}
	return result, tx.Commit()
}

type jarvisAgentGraphState struct {
	CheckpointID   string `json:"checkpoint_id"`
	CheckpointTS   string `json:"checkpoint_ts"`
	TaskID         string `json:"task_id"`
	InterruptID    string `json:"interrupt_id"`
	Alerts         *int   `json:"alerts"`
	Logs           *int   `json:"logs"`
	Governance     *int   `json:"governance"`
	Recommendation string `json:"recommendation"`
}

type jarvisAgentNode struct {
	Version     int                    `json:"version"`
	Node        string                 `json:"node"`
	Graph       *jarvisAgentGraphState `json:"graph,omitempty"`
	SummaryCode string                 `json:"summary_code,omitempty"`
}

var jarvisAgentRecommendations = []string{"NO_RECOMMENDATION", "REVIEW_ALERTS", "REVIEW_LOG_SUMMARY", "REVIEW_GOVERNANCE"}
var jarvisAgentProviderCodes = []string{"PROVIDER_AUTH", "PROVIDER_LIMIT", "PROVIDER_TIMEOUT", "PROVIDER_STREAM", "PROVIDER_HTTP", "PROVIDER_JSON", "WORKER_FAULT"}

func jarvisAgentStrictJSON(raw json.RawMessage, dest any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := jarvisAgentJSONKeys(decoder, 0); err != nil {
		return ErrJarvisAgentInvalid
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrJarvisAgentInvalid
	}
	decoder = json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dest); err != nil {
		return ErrJarvisAgentInvalid
	}
	return nil
}

func jarvisAgentJSONKeys(d *json.Decoder, depth int) error {
	if depth > 12 {
		return ErrJarvisAgentInvalid
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			token, err := d.Token()
			key, ok := token.(string)
			if err != nil || !ok || seen[key] {
				return ErrJarvisAgentInvalid
			}
			seen[key] = true
			if err := jarvisAgentJSONKeys(d, depth+1); err != nil {
				return err
			}
		}
	case json.Delim('['):
		for d.More() {
			if err := jarvisAgentJSONKeys(d, depth+1); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = d.Token()
	return err
}

func parseJarvisAgentNode(body json.RawMessage, kind string) (jarvisAgentNode, json.RawMessage, error) {
	var state jarvisAgentNode
	if len(body) == 0 || len(body) > 65536 || jarvisAgentStrictJSON(body, &state) != nil || state.Version != 1 {
		return state, nil, ErrJarvisAgentInvalid
	}
	var valid bool
	switch kind {
	case "checkpoint":
		valid = (state.Node == "investigating" || state.Node == "reviewing") && state.Graph == nil && state.SummaryCode == ""
	case "interrupt":
		graph := state.Graph
		if graph == nil {
			return state, nil, ErrJarvisAgentInvalid
		}
		_, stampErr := time.Parse("2006-01-02T15:04:05.000Z", graph.CheckpointTS)
		valid = state.Node == "awaiting_review" && state.SummaryCode == "" && stampErr == nil &&
			canonicalAccountUUID(graph.CheckpointID) && canonicalAccountUUID(graph.TaskID) && setupHex(graph.InterruptID, 32) &&
			slices.Contains(jarvisAgentRecommendations, graph.Recommendation)
		for _, count := range []*int{graph.Alerts, graph.Logs, graph.Governance} {
			if count == nil || *count < 0 || *count > 1000000 {
				valid = false
			}
		}
	case "complete":
		valid = state.Node == "completed" && state.Graph == nil && (state.SummaryCode == "VERIFIED_REVIEW_COMPLETE" || slices.Contains(jarvisAgentRecommendations, state.SummaryCode))
	case "failed":
		valid = state.Node == "failed" && state.Graph == nil && slices.Contains(jarvisAgentProviderCodes, state.SummaryCode)
	}
	if !valid {
		return state, nil, ErrJarvisAgentInvalid
	}
	// Reject missing, null, case-aliased and otherwise unused fields even
	// though encoding/json treats them as the same zero-valued struct member.
	canonical, err := json.Marshal(state)
	if err != nil {
		return state, nil, err
	}
	var original, normalized any
	if json.Unmarshal(body, &original) != nil || json.Unmarshal(canonical, &normalized) != nil {
		return state, nil, ErrJarvisAgentInvalid
	}
	originalJSON, err := json.Marshal(original)
	if err != nil {
		return state, nil, ErrJarvisAgentInvalid
	}
	normalizedJSON, err := json.Marshal(normalized)
	if err != nil || !bytes.Equal(originalJSON, normalizedJSON) {
		return state, nil, ErrJarvisAgentInvalid
	}
	return state, canonical, nil
}

func jarvisAgentFixedSummary(code string) string {
	switch code {
	case "REVIEW_ALERTS":
		return "调查已完成。建议查看该终端的告警汇总。"
	case "REVIEW_LOG_SUMMARY":
		return "调查已完成。建议核对该终端的日志摘要。"
	case "REVIEW_GOVERNANCE":
		return "调查已完成。建议查看该终端的治理记录。"
	case "VERIFIED_REVIEW_COMPLETE":
		return "已核对独立健康验证证据，复盘完成。"
	default:
		return "只读调查已完成。"
	}
}

func (s *PGStore) CheckpointJarvisAgentWork(ctx context.Context, worker string, in JarvisAgentCheckpointInput, interrupt JarvisAgentInterruptTx) (JarvisAgentWorkerProgress, error) {
	var result JarvisAgentWorkerProgress
	if in.ExpectedRevision == 0 || in.ExpectedRevision >= jarvisAgentMaxFence || (in.Kind == "interrupt") != (in.Draft != nil) {
		return result, ErrJarvisAgentInvalid
	}
	state, canonical, err := parseJarvisAgentNode(in.NodeState, in.Kind)
	if err != nil {
		return result, err
	}
	if in.Draft != nil {
		if in.Draft.Kind != "reboot" || strings.TrimSpace(in.Draft.Reason) == "" || !jarvisAgentText(in.Draft.Reason, 280) ||
			len(in.Draft.EvidenceRefs) < 1 || len(in.Draft.EvidenceRefs) > 8 {
			return result, ErrJarvisAgentInvalid
		}
	}
	hash, err := configHash(struct {
		Kind  string
		State json.RawMessage
		Draft *JarvisAgentDraft
	}{in.Kind, canonical, in.Draft})
	if err != nil {
		return result, err
	}
	tx, err := s.beginJarvisAgentWork(ctx)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	w, err := jarvisAgentMatchLease(ctx, tx, worker, in.Lease, true)
	if err != nil {
		return result, err
	}
	if w.completed || w.run.Revision != in.ExpectedRevision {
		observed, err := jarvisAgentProgress(ctx, tx, w)
		if err != nil {
			return result, err
		}
		if observed.Revision == in.ExpectedRevision+1 {
			cp, err := jarvisAgentCheckpointTx(ctx, tx, w.run.ID, observed.Revision)
			if err != nil {
				return result, err
			}
			if cp != nil && bytes.Equal(cp.RequestSHA, hash) {
				return observed, tx.Commit()
			}
		}
		return result, ErrJarvisAgentConflict
	}
	modeResume := w.item.WorkKind == "resume"
	stage, nextState := 2, "INVESTIGATING"
	if modeResume {
		stage, nextState = 4, "REVIEWING"
	}
	switch in.Kind {
	case "checkpoint":
		if (state.Node == "reviewing") != modeResume {
			return result, ErrJarvisAgentConflict
		}
	case "interrupt":
		if modeResume || w.run.Intent != "draft_recovery" || w.run.DeviceID == "" || w.run.State != "INVESTIGATING" {
			return result, ErrJarvisAgentConflict
		}
		stage, nextState = 3, "INTERRUPTED"
	case "complete":
		if (state.SummaryCode == "VERIFIED_REVIEW_COMPLETE") != modeResume ||
			(!modeResume && w.run.Intent != "read_only") {
			return result, ErrJarvisAgentConflict
		}
		stage, nextState = 5, "COMPLETED"
	case "failed":
		nextState = "FAILED"
	}
	revision := w.run.Revision + 1
	digest := sha256.Sum256(canonical)
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.checkpoints(run_id,revision,stage,schema_version,state,state_sha,request_sha)
   VALUES($1,$2,$3,1,$4::jsonb,$5,$6)`, w.run.ID, revision, stage, string(canonical), digest[:], hash)
	if err != nil {
		return result, err
	}
	payload := map[string]any{"state": nextState, "stage": stage, "revision": revision}
	if in.Draft != nil {
		refs, err := jarvisAgentDraftEvidence(ctx, tx, w.run.DeviceID, in.Draft.EvidenceRefs)
		if err != nil {
			return result, err
		}
		if interrupt == nil {
			interrupt = s.createJarvisAgentInterruptTx
		}
		link, err := interrupt(ctx, tx, JarvisAgentDraftContext{Actor: w.actor, ThreadID: w.run.ThreadID, RunID: w.run.ID,
			DeviceID: w.run.DeviceID, Revision: revision, ApprovedEvidenceRefs: refs}, *in.Draft)
		if errors.Is(err, ErrJarvisInput) {
			err = ErrJarvisAgentInvalid
		}
		if errors.Is(err, ErrJarvisConflict) {
			err = ErrJarvisAgentConflict
		}
		if err != nil {
			return result, err
		}
		if !canonicalAccountUUID(link.RecoveryID) || !canonicalAccountUUID(link.IncidentID) || link.InterruptRevision != revision {
			return result, ErrJarvisAgentConflict
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.governance_links(run_id,incident_id,recovery_id,canary_id,shadow_id,interrupt_revision)
   VALUES($1,$2,$3,NULLIF($4,'')::uuid,NULLIF($5,'')::uuid,$6)`,
			w.run.ID, link.IncidentID, link.RecoveryID, link.CanaryID, link.ShadowID, revision)
		if err != nil {
			return result, err
		}
		payload["proposal_id"] = link.RecoveryID
	}
	change, err := tx.ExecContext(ctx, `UPDATE jarvis.runs SET stage=$2,state=$3,revision=$4,updated_at=clock_timestamp()
  WHERE id=$1 AND revision=$5`, w.run.ID, stage, nextState, revision, in.ExpectedRevision)
	if err != nil {
		return result, err
	}
	if n, err := change.RowsAffected(); err != nil || n != 1 {
		return result, ErrJarvisAgentConflict
	}
	if in.Kind != "checkpoint" {
		change, err = tx.ExecContext(ctx, `UPDATE jarvis.work SET completed_at=clock_timestamp()
   WHERE run_id=$1 AND generation=$2 AND worker_id=$3 AND fence=$4 AND epoch=$5
     AND completed_at IS NULL AND lease_until>clock_timestamp()`, w.run.ID, in.Lease.Generation, worker, in.Lease.Fence, w.epoch)
		if err != nil {
			return result, err
		}
		if n, err := change.RowsAffected(); err != nil || n != 1 {
			return result, ErrJarvisAgentFenced
		}
	} else {
		var leaseLive bool
		err := tx.QueryRowContext(ctx, `SELECT lease_until>clock_timestamp()
    FROM jarvis.work WHERE run_id=$1 AND generation=$2`, w.run.ID, in.Lease.Generation).Scan(&leaseLive)
		if err != nil {
			return result, err
		}
		if !leaseLive {
			return result, ErrJarvisAgentFenced
		}
	}
	if _, err := appendJarvisAgentEventTx(ctx, tx, w.run.ID, "checkpoint", payload); err != nil {
		return result, err
	}
	if proposal, ok := payload["proposal_id"].(string); ok {
		if _, err := appendJarvisAgentEventTx(ctx, tx, w.run.ID, "action", map[string]string{
			"kind": "open_entity", "entity_type": "recovery", "id": proposal}); err != nil {
			return result, err
		}
	}
	if in.Kind == "complete" {
		summary := jarvisAgentFixedSummary(state.SummaryCode)
		if _, err := tx.ExecContext(ctx, `INSERT INTO jarvis.messages(thread_id,run_id,ordinal,sender,body)
    VALUES($1,$2,2,'assistant',$3)`, w.run.ThreadID, w.run.ID, summary); err != nil {
			return result, err
		}
		if _, err := appendJarvisAgentEventTx(ctx, tx, w.run.ID, "message", map[string]any{"sender": "assistant", "text": summary, "ordinal": 2}); err != nil {
			return result, err
		}
	}
	if in.Kind == "complete" || in.Kind == "failed" {
		if _, err := appendJarvisAgentEventTx(ctx, tx, w.run.ID, "terminal", map[string]string{"state": nextState, "code": state.SummaryCode}); err != nil {
			return result, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE jarvis.threads SET updated_at=clock_timestamp() WHERE id=$1`, w.run.ThreadID); err != nil {
			return result, err
		}
	}
	w.run.Revision, w.run.State = revision, nextState
	result, err = jarvisAgentProgress(ctx, tx, w)
	if err != nil {
		return result, err
	}
	return result, tx.Commit()
}

func jarvisAgentEvidenceQuery(kind string) string {
	switch kind {
	case "incident":
		return `SELECT id::text FROM jarvis.incidents WHERE device_id=$1 ORDER BY id LIMIT 8`
	case "recovery":
		return `SELECT id::text FROM jarvis.recovery_jobs WHERE device_id=$1 ORDER BY id LIMIT 8`
	case "canary":
		return `SELECT id::text FROM jarvis.canary_plans WHERE cardinality(target_ids)=1 AND target_ids[1]=$1 ORDER BY id LIMIT 8`
	case "shadow":
		return `SELECT id::text FROM jarvis.shadow_events WHERE device_id=$1 ORDER BY id LIMIT 8`
	default:
		return ""
	}
}

func jarvisAgentGovernanceEvidence(ctx context.Context, tx *sql.Tx, device string) ([]string, error) {
	refs := []string{}
	for _, kind := range []string{"incident", "recovery", "canary", "shadow"} {
		rows, err := tx.QueryContext(ctx, jarvisAgentEvidenceQuery(kind), device)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			refs = append(refs, kind+":"+id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
	}
	return refs, nil
}

func jarvisAgentDraftEvidence(ctx context.Context, tx *sql.Tx, device string, refs []string) ([]string, error) {
	allowed, err := jarvisAgentGovernanceEvidence(ctx, tx, device)
	if err != nil {
		return nil, err
	}
	allowed = append(allowed, "device:"+device, "alerts:"+device, "logs:"+device)
	seen := map[string]bool{}
	for _, ref := range refs {
		if seen[ref] || !slices.Contains(allowed, ref) {
			return nil, ErrJarvisAgentInvalid
		}
		seen[ref] = true
	}
	return slices.Clone(refs), nil
}

func (s *PGStore) ReadJarvisAgentTool(ctx context.Context, worker string, lease JarvisAgentLease, tool string, args json.RawMessage) (JarvisAgentToolResult, error) {
	return s.readJarvisAgentTool(ctx, worker, lease, tool, args, nil)
}

// ReadJarvisAgentToolWithMole is reserved for the Worker listener after both
// the listener rollout and the authenticated static worker grant opt in.
func (s *PGStore) ReadJarvisAgentToolWithMole(ctx context.Context, worker string, lease JarvisAgentLease, tool string, args json.RawMessage, policy MolePolicy) (JarvisAgentToolResult, error) {
	return s.readJarvisAgentTool(ctx, worker, lease, tool, args, &policy)
}

func (s *PGStore) readJarvisAgentTool(ctx context.Context, worker string, lease JarvisAgentLease, tool string, args json.RawMessage, mole *MolePolicy) (JarvisAgentToolResult, error) {
	var empty JarvisAgentToolResult
	var input struct {
		DeviceID string `json:"device_id"`
	}
	if len(args) > 1024 || jarvisAgentStrictJSON(args, &input) != nil || !jarvisAgentDeviceID(input.DeviceID) {
		return empty, ErrJarvisAgentInvalid
	}
	canonical, err := json.Marshal(input)
	if err != nil {
		return empty, err
	}
	var normalized any
	if json.Unmarshal(args, &normalized) != nil {
		return empty, ErrJarvisAgentInvalid
	}
	normalizedBytes, err := json.Marshal(normalized)
	if err != nil || !bytes.Equal(canonical, normalizedBytes) {
		return empty, ErrJarvisAgentInvalid
	}
	if !slices.Contains([]string{"device_status", "device_alerts", "log_summary", "governance_refs"}, tool) {
		return empty, ErrJarvisAgentInvalid
	}
	tx, err := s.beginJarvisAgentWork(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	w, err := jarvisAgentMatchLease(ctx, tx, worker, lease, false)
	if err != nil {
		return empty, err
	}
	if w.run.DeviceID == "" || w.run.DeviceID != input.DeviceID {
		return empty, ErrJarvisAgentForbidden
	}
	if tool == "device_alerts" || tool == "log_summary" || tool == "governance_refs" {
		action := "device.monitor.read"
		if tool == "governance_refs" {
			action = "governance.read"
		}
		authority, err := ReadRBACActionAuthorityTx(ctx, tx, w.actor.UserID, action, []string{input.DeviceID})
		if err != nil {
			return empty, err
		}
		if !authority.Allowed {
			return empty, ErrJarvisAgentForbidden
		}
	}
	result := JarvisAgentToolResult{Tool: tool, DeviceID: input.DeviceID, Facts: []JarvisAgentToolFact{}, EvidenceRefs: []string{}}
	switch tool {
	case "device_status":
		var status string
		err = tx.QueryRowContext(ctx, `SELECT CASE status WHEN 'online' THEN 'DEVICE_ONLINE' WHEN 'offline' THEN 'DEVICE_OFFLINE'
   WHEN 'error' THEN 'DEVICE_ERROR' WHEN 'maintenance' THEN 'DEVICE_MAINTENANCE' ELSE 'DEVICE_UNKNOWN' END
   FROM fleet.devices WHERE id=$1`, input.DeviceID).Scan(&status)
		if err != nil {
			return empty, err
		}
		result.Summary = status
		result.Facts = append(result.Facts, JarvisAgentToolFact{Code: status, Count: 1})
		result.EvidenceRefs = append(result.EvidenceRefs, "device:"+input.DeviceID)
		if mole != nil {
			result.MoleSummary, err = ReadMoleSummaryTx(ctx, tx, w.actor.UserID, input.DeviceID, *mole)
			if err != nil {
				return empty, err
			}
		}
	case "device_alerts", "log_summary":
		var count int
		code, ref, filter := "RECENT_LOG_COUNT", "logs", ""
		if tool == "device_alerts" {
			code, ref, filter = "UNRESOLVED_ALERT_COUNT", "alerts", " AND NOT resolved"
		}
		err = tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM telemetry.fault_logs
    WHERE device_id=$1 AND timestamp>=clock_timestamp()-interval '24 hours'`+filter+` LIMIT 1000000) bounded`, input.DeviceID).Scan(&count)
		if err != nil {
			return empty, err
		}
		result.Summary = code
		result.Facts = append(result.Facts, JarvisAgentToolFact{Code: code, Count: count})
		result.EvidenceRefs = append(result.EvidenceRefs, ref+":"+input.DeviceID)
	case "governance_refs":
		refs, err := jarvisAgentGovernanceEvidence(ctx, tx, input.DeviceID)
		if err != nil {
			return empty, err
		}
		result.Summary = "GOVERNANCE_REF_COUNT"
		result.Facts = append(result.Facts, JarvisAgentToolFact{Code: result.Summary, Count: len(refs)})
		result.EvidenceRefs = refs
	}
	// Matching the lease locks this run, serializing the durable watermark
	// and its append across concurrent or reclaimed worker requests.
	if w.run.LastSeq < jarvisAgentToolStreamWatermark {
		if _, err := appendJarvisAgentEventTx(ctx, tx, w.run.ID, "step", map[string]any{
			"tool": tool, "status": "OK", "summary": result.Summary, "stage": w.run.Stage,
		}); err != nil {
			return empty, err
		}
	}
	return result, tx.Commit()
}
