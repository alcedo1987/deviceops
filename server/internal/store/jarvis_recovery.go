package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

var (
	ErrJarvisInput    = errors.New("invalid Jarvis input")
	ErrJarvisConflict = errors.New("Jarvis state or evidence conflict")
)

const JarvisRecoveryReboot = "reboot"

type JarvisRecoveryProposal struct {
	ID           string    `json:"id"`
	DeviceID     string    `json:"device_id"`
	Action       string    `json:"action"`
	Reason       string    `json:"reason"`
	Expires      time.Time `json:"expires_at"`
	EvidenceRefs []string  `json:"evidence_refs,omitempty"`
}

type JarvisRecovery struct {
	ID         string     `json:"id"`
	DeviceID   string     `json:"device_id"`
	Action     string     `json:"action"`
	Proposal   []byte     `json:"-"`
	SHA256     string     `json:"proposal_sha256"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	ApprovedBy string     `json:"approved_by,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
	State      string     `json:"state"`
}

func jarvisDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

const jarvisRecoveryColumns = `id, device_id, action, proposal, proposal_sha, created_by, created_at, expires_at,
	COALESCE(approved_by,''), approved_at,
	CASE WHEN expires_at <= CURRENT_TIMESTAMP THEN 'EXPIRED' WHEN approved_at IS NOT NULL THEN 'APPROVED' ELSE 'PROPOSED' END`

type jarvisScanner interface{ Scan(...any) error }

func scanJarvisRecovery(row jarvisScanner) (JarvisRecovery, error) {
	var job JarvisRecovery
	err := row.Scan(&job.ID, &job.DeviceID, &job.Action, &job.Proposal, &job.SHA256,
		&job.CreatedBy, &job.CreatedAt, &job.ExpiresAt, &job.ApprovedBy, &job.ApprovedAt, &job.State)
	return job, err
}

func (s *PGStore) CreateJarvisRecovery(ctx context.Context, deviceID, action, reason, actor string, ttl time.Duration, shadowID string) (JarvisRecovery, error) {
	reason = strings.TrimSpace(reason)
	if action != JarvisRecoveryReboot || reason == "" || len(reason) > 4096 || ttl < time.Minute || ttl > 24*time.Hour {
		return JarvisRecovery{}, ErrJarvisInput
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return JarvisRecovery{}, err
	}
	defer tx.Rollback()
	job, err := createJarvisRecoveryTx(ctx, tx, deviceID, action, reason, actor, ttl, nil)
	if err != nil {
		return JarvisRecovery{}, err
	}
	if shadowID != "" {
		result, err := tx.ExecContext(ctx, `UPDATE jarvis.shadow_events SET recovery_id=$1, revision=revision+1,
			updated_by=$2, updated_at=CURRENT_TIMESTAMP WHERE id=$3 AND device_id=$4 AND state='ACTIONABLE' AND recovery_id IS NULL`,
			job.ID, actor, shadowID, deviceID)
		if err != nil {
			return JarvisRecovery{}, err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return JarvisRecovery{}, ErrJarvisConflict
		}
	}
	return job, tx.Commit()
}

func createJarvisRecoveryTx(ctx context.Context, tx *sql.Tx, deviceID, action, reason, actor string, ttl time.Duration, evidence []string) (JarvisRecovery, error) {
	reason = strings.TrimSpace(reason)
	if action != JarvisRecoveryReboot || reason == "" || len(reason) > 4096 || ttl < time.Minute || ttl > 24*time.Hour {
		return JarvisRecovery{}, ErrJarvisInput
	}
	proposal := JarvisRecoveryProposal{ID: uuid.NewString(), DeviceID: deviceID, Action: action, Reason: reason, EvidenceRefs: evidence}
	if err := tx.QueryRowContext(ctx, `SELECT date_trunc('microseconds', CURRENT_TIMESTAMP) + $1 * interval '1 second'`, int64(ttl/time.Second)).Scan(&proposal.Expires); err != nil {
		return JarvisRecovery{}, err
	}
	proposal.Expires = proposal.Expires.UTC()
	raw, err := encodeJarvisRecoveryProposal(proposal)
	if err != nil {
		return JarvisRecovery{}, err
	}
	return scanJarvisRecovery(tx.QueryRowContext(ctx, `INSERT INTO jarvis.recovery_jobs
		(id, device_id, action, proposal, proposal_sha, created_by, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING `+jarvisRecoveryColumns,
		proposal.ID, deviceID, action, raw, jarvisDigest(raw), actor, proposal.Expires))
}

// encodeJarvisRecoveryProposal is the shared original-byte encoder.
func encodeJarvisRecoveryProposal(proposal JarvisRecoveryProposal) ([]byte, error) {
	return json.Marshal(proposal)
}

// handoffJarvisRecoveryTx inserts the frozen original and approves it at the
// transaction's handoff clock. The caller owns all authority and device locks.
func handoffApprovedJarvisRecoveryTx(ctx context.Context, tx *sql.Tx, draft JarvisActionDraft, actor, reviewer string, q time.Time) (JarvisRecovery, error) {
	var proposal JarvisRecoveryProposal
	if err := json.Unmarshal(draft.Proposal, &proposal); err != nil {
		return JarvisRecovery{}, ErrJarvisConflict
	}
	job := JarvisRecovery{ID: proposal.ID, DeviceID: draft.Target.DeviceID, Action: JarvisRecoveryReboot,
		Proposal: draft.Proposal, SHA256: draft.ProposalSHA256, ExpiresAt: draft.ProposalExpiresAt}
	if !validJarvisActionDraftOriginals(draft) || !job.VerifyProposal() || !q.Before(draft.ExpiresAt) ||
		(draft.Risk == "R2" && actor == reviewer) || (draft.Risk == "R1" && actor != reviewer) {
		return JarvisRecovery{}, ErrJarvisConflict
	}
	return scanJarvisRecovery(tx.QueryRowContext(ctx, `INSERT INTO jarvis.recovery_jobs
		(id,device_id,action,proposal,proposal_sha,created_by,created_at,expires_at,approved_by,approved_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$7) RETURNING `+jarvisRecoveryColumns,
		job.ID, job.DeviceID, job.Action, job.Proposal, job.SHA256, actor, q, job.ExpiresAt, reviewer))
}

func (s *PGStore) GetJarvisRecovery(ctx context.Context, id string) (JarvisRecovery, error) {
	return scanJarvisRecovery(s.db.QueryRowContext(ctx, `SELECT `+jarvisRecoveryColumns+` FROM jarvis.recovery_jobs WHERE id=$1`, id))
}

func (s *PGStore) ListJarvisRecoveries(ctx context.Context, global bool, ids []string, query string, offset int) ([]JarvisRecovery, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+jarvisRecoveryColumns+` FROM jarvis.recovery_jobs
		WHERE ($1 OR device_id=ANY($2)) AND ($3='' OR device_id=$3)
		ORDER BY created_at DESC,id DESC LIMIT 100 OFFSET $4`, global, pq.Array(ids), query, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JarvisRecovery{}
	for rows.Next() {
		job, err := scanJarvisRecovery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, job)
	}
	return out, rows.Err()
}

func (s *PGStore) ApproveJarvisRecovery(ctx context.Context, id, digest, actor string) (JarvisRecovery, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return JarvisRecovery{}, err
	}
	defer tx.Rollback()
	job, err := scanJarvisRecovery(tx.QueryRowContext(ctx, `SELECT `+jarvisRecoveryColumns+` FROM jarvis.recovery_jobs WHERE id=$1 FOR UPDATE`, id))
	if err != nil {
		return JarvisRecovery{}, err
	}
	if err := requireNativeJarvisRecoveryTx(ctx, tx, id); err != nil {
		return JarvisRecovery{}, err
	}
	if job.State != "PROPOSED" || !validJarvisProposal(job, digest) {
		return JarvisRecovery{}, ErrJarvisConflict
	}
	job, err = scanJarvisRecovery(tx.QueryRowContext(ctx, `UPDATE jarvis.recovery_jobs
		SET approved_by=$2, approved_at=clock_timestamp() WHERE id=$1 AND expires_at > clock_timestamp()
		RETURNING `+jarvisRecoveryColumns, id, actor))
	if errors.Is(err, sql.ErrNoRows) {
		return JarvisRecovery{}, ErrJarvisConflict
	}
	if err != nil {
		return JarvisRecovery{}, err
	}
	return job, tx.Commit()
}

// Native HTTP mutations cannot act on jobs whose authority is a Draft receipt.
func requireNativeJarvisRecoveryTx(ctx context.Context, tx *sql.Tx, id string) error {
	var fromDraft bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM jarvis.action_draft_receipts
		WHERE recovery_job_id=$1)`, id).Scan(&fromDraft); err != nil {
		return err
	}
	if fromDraft {
		return ErrJarvisConflict
	}
	return nil
}

func validJarvisProposal(job JarvisRecovery, digest string) bool {
	var proposal JarvisRecoveryProposal
	return digest == job.SHA256 && digest == jarvisDigest(job.Proposal) && json.Unmarshal(job.Proposal, &proposal) == nil &&
		proposal.ID == job.ID && proposal.DeviceID == job.DeviceID && proposal.Action == job.Action && proposal.Expires.Equal(job.ExpiresAt)
}

func (job JarvisRecovery) VerifyProposal() bool {
	return validJarvisProposal(job, job.SHA256)
}
