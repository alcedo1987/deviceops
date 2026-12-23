package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/QF1987/terminal-agent-go/internal/jarvisquery"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	JarvisAgentWorkTenant       = "jarvis-console-agent-v1"
	JarvisAgentRunTimeout       = 180 * time.Second
	JarvisAgentMaxThreadTargets = 32
)

var (
	ErrJarvisAgentInvalid   = errors.New("invalid Jarvis Agent request")
	ErrJarvisAgentNotFound  = errors.New("Jarvis Agent record not found")
	ErrJarvisAgentForbidden = errors.New("Jarvis Agent access forbidden")
	ErrJarvisAgentConflict  = errors.New("Jarvis Agent state conflict")
	ErrJarvisAgentCursor    = errors.New("Jarvis Agent cursor reset")
	ErrJarvisAgentFenced    = errors.New("Jarvis Agent lease fenced")
)

type JarvisAgentActor struct {
	UserID     string
	SessionSHA string
}

type JarvisAgentListQuery struct {
	Bucket string
	Cursor string
	Q      string
	Limit  int
}

type JarvisAgentMessageQuery struct {
	Cursor string
	Limit  int
}

type JarvisAgentTurnInput struct {
	RequestID        string
	ExpectedRevision uint64
	Text             string
	DeviceID         string
	Intent           string
}

type JarvisAgentThread struct {
	ID         string               `json:"id"`
	Title      string               `json:"title"`
	Revision   uint64               `json:"revision"`
	Archived   bool                 `json:"archived"`
	Manageable bool                 `json:"manageable"`
	Pinned     bool                 `json:"pinned"`
	CreatedAt  time.Time            `json:"created_at"`
	UpdatedAt  time.Time            `json:"updated_at"`
	Messages   []JarvisAgentMessage `json:"messages,omitempty"`
	LatestRun  *JarvisAgentRun      `json:"latest_run,omitempty"`
	DeviceIDs  []string             `json:"device_ids,omitempty"`
	NextCursor string               `json:"next_cursor,omitempty"`
}

type JarvisAgentThreadCounts struct {
	Active   int `json:"active"`
	Archived int `json:"archived"`
}

type JarvisAgentThreadPage struct {
	Items      []JarvisAgentThread     `json:"items"`
	NextCursor string                  `json:"next_cursor,omitempty"`
	Counts     JarvisAgentThreadCounts `json:"counts"`
}

type JarvisAgentMessage struct {
	RunID     string    `json:"run_id"`
	Ordinal   int       `json:"ordinal"`
	Sender    string    `json:"sender"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

type JarvisAgentRun struct {
	ID          string                     `json:"run_id"`
	ThreadID    string                     `json:"thread_id"`
	Intent      string                     `json:"intent"`
	DeviceID    string                     `json:"device_id,omitempty"`
	Stage       int                        `json:"stage"`
	State       string                     `json:"state"`
	Revision    uint64                     `json:"revision"`
	LastSeq     uint64                     `json:"-"`
	LastEventID string                     `json:"last_event_id"`
	Deadline    time.Time                  `json:"deadline"`
	CreatedAt   time.Time                  `json:"created_at"`
	UpdatedAt   time.Time                  `json:"updated_at"`
	Checkpoint  *JarvisAgentCheckpoint     `json:"checkpoint,omitempty"`
	Governance  *JarvisAgentGovernanceLink `json:"governance,omitempty"`
}

type JarvisAgentCheckpoint struct {
	Revision   uint64          `json:"revision"`
	Stage      int             `json:"stage"`
	CreatedAt  time.Time       `json:"created_at"`
	NodeState  json.RawMessage `json:"-"`
	StateSHA   []byte          `json:"-"`
	RequestSHA []byte          `json:"-"`
}

type JarvisAgentGovernanceLink struct {
	IncidentID        string `json:"incident_id,omitempty"`
	RecoveryID        string `json:"recovery_id,omitempty"`
	CanaryID          string `json:"canary_id,omitempty"`
	ShadowID          string `json:"shadow_id,omitempty"`
	InterruptRevision uint64 `json:"interrupt_revision,omitempty"`
}

type JarvisAgentStreamEvent struct {
	Seq       uint64          `json:"seq"`
	Type      string          `json:"type"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
}

type JarvisAgentStreamBatch struct {
	Run              JarvisAgentRun           `json:"run"`
	Events           []JarvisAgentStreamEvent `json:"events"`
	AuthorityVersion int64                    `json:"-"`
	AuthorityDigest  [32]byte                 `json:"-"`
}

// JarvisAgentLease mirrors tasks.WorkerLease's transport shape without
// importing the older device-offer subsystem into the storage package.
type JarvisAgentLease struct {
	Tenant     string `json:"tenant"`
	Parent     string `json:"parent"`
	Operation  string `json:"operation"`
	Generation uint64 `json:"generation"`
	Epoch      string `json:"epoch"`
	Fence      uint64 `json:"fence"`
	EventSHA   string `json:"eventSha"`
}

type JarvisAgentWorkerItem struct {
	Lease              JarvisAgentLease           `json:"lease"`
	WorkKind           string                     `json:"work_kind"`
	CheckpointRevision uint64                     `json:"checkpoint_revision"`
	AuthorizedInput    JarvisAgentAuthorizedInput `json:"authorized_input"`
}

type JarvisAgentAuthorizedInput struct {
	Mode                string          `json:"mode"`
	Text                string          `json:"text"`
	DeviceIDs           []string        `json:"device_ids"`
	NodeState           json.RawMessage `json:"node_state,omitempty"`
	ProposalID          string          `json:"proposal_id,omitempty"`
	VerifiedEvidenceSHA string          `json:"verified_evidence_sha,omitempty"`
}

type JarvisAgentWorkerProgress struct {
	Revision   uint64          `json:"revision"`
	Fence      uint64          `json:"fence"`
	State      string          `json:"state"`
	ProposalID string          `json:"proposal_id,omitempty"`
	NodeState  json.RawMessage `json:"node_state,omitempty"`
}

type JarvisAgentCheckpointInput struct {
	Lease            JarvisAgentLease  `json:"lease"`
	ExpectedRevision uint64            `json:"expected_revision"`
	Kind             string            `json:"kind"`
	NodeState        json.RawMessage   `json:"node_state"`
	Draft            *JarvisAgentDraft `json:"draft,omitempty"`
}

type JarvisAgentDraft struct {
	Kind         string   `json:"kind"`
	Reason       string   `json:"reason"`
	EvidenceRefs []string `json:"evidence_refs"`
}

type JarvisAgentDraftContext struct {
	Actor                JarvisAgentActor
	ThreadID, RunID      string
	DeviceID             string
	Revision             uint64
	ApprovedEvidenceRefs []string
}

type JarvisAgentInterruptTx func(context.Context, *sql.Tx, JarvisAgentDraftContext, JarvisAgentDraft) (JarvisAgentGovernanceLink, error)

type JarvisAgentToolResult struct {
	Tool         string                `json:"tool"`
	DeviceID     string                `json:"device_id"`
	Summary      string                `json:"summary"`
	Facts        []JarvisAgentToolFact `json:"facts"`
	EvidenceRefs []string              `json:"evidence_refs"`
	MoleSummary  *MoleSummary          `json:"mole_summary,omitempty"`
}

type JarvisAgentToolFact struct {
	Code  string `json:"code"`
	Count int    `json:"count"`
}

type jarvisAgentAuthority struct {
	actor          JarvisAgentActor
	ownerCreatedAt time.Time
	expiresAt      time.Time
	deviceScope    RBACNodeProjection
	action         string
	rbac           RBACNodeProjection
}

func jarvisAgentAuthorityTx(ctx context.Context, tx *sql.Tx, actor JarvisAgentActor, write bool, actions ...string) (jarvisAgentAuthority, error) {
	return readJarvisAgentAuthorityTx(ctx, tx, actor, write, actions...)
}

func readJarvisAgentAuthorityTx(ctx context.Context, tx *sql.Tx, actor JarvisAgentActor, write bool, actions ...string) (jarvisAgentAuthority, error) {
	action := actionForJarvisAgent(write)
	if len(actions) == 1 {
		action = actions[0]
	}
	authority := jarvisAgentAuthority{actor: actor, action: action}
	if !configID(actor.UserID, 50) || !setupHex(actor.SessionSHA, 64) {
		return authority, ErrJarvisAgentForbidden
	}
	err := tx.QueryRowContext(ctx, `SELECT u.created_at,a.expires_at FROM iam.auth_tokens a JOIN iam.users u ON u.id=a.user_id
		WHERE a.token_hash=$1 AND a.user_id=$2 AND a.credential_version=1 AND a.share_scope IS NULL
		  AND a.session_kind='browser' AND a.revoked_at IS NULL AND a.expires_at>clock_timestamp()
		  AND u.principal_kind='human' AND u.service_target='' AND u.rbac_disabled_at IS NULL`,
		actor.SessionSHA, actor.UserID).Scan(&authority.ownerCreatedAt, &authority.expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return authority, ErrJarvisAgentForbidden
	}
	if err != nil {
		return authority, err
	}
	authority.rbac, err = ReadRBACNodeProjectionTx(ctx, tx, actor.UserID, action)
	if err != nil {
		return authority, err
	}
	if !authority.rbac.Allowed() {
		return authority, ErrJarvisAgentForbidden
	}
	if authority.rbac.Version <= 0 {
		return authority, ErrRBACPolicyUnavailable
	}
	authority.deviceScope, err = ReadRBACNodeProjectionTx(ctx, tx, actor.UserID, "device.read")
	return authority, err
}

func (s *PGStore) CheckJarvisAgentActor(ctx context.Context, actor JarvisAgentActor, write bool) error {
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := jarvisAgentAuthorityTx(ctx, tx, actor, write); err != nil {
		return err
	}
	return tx.Commit()
}

// ResolveJarvisAgentActor is the context-bounded credential lookup used by
// the SSE handshake. Each subsequent batch independently revalidates actor.
func (s *PGStore) ResolveJarvisAgentActor(ctx context.Context, digest string) (JarvisAgentActor, error) {
	var actor JarvisAgentActor
	if !setupHex(digest, 64) {
		return actor, ErrAuthTokenNotFound
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return actor, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT user_id FROM iam.auth_tokens WHERE token_hash=$1 AND revoked_at IS NULL
     AND (expires_at IS NULL OR expires_at>clock_timestamp())`, digest).Scan(&actor.UserID)
	if errors.Is(err, sql.ErrNoRows) {
		return JarvisAgentActor{}, ErrAuthTokenNotFound
	}
	if err != nil {
		return JarvisAgentActor{}, err
	}
	actor.SessionSHA = digest
	if _, err := jarvisAgentAuthorityTx(ctx, tx, actor, false); err != nil {
		return JarvisAgentActor{}, err
	}
	return actor, tx.Commit()
}

const jarvisAgentVisible = `t.owner_user_id=$1 AND t.owner_created_at=$2 AND t.deleted_at IS NULL`

const jarvisAgentLive = `('QUEUED','INVESTIGATING','INTERRUPTED','WAITING_GO','RESUME_READY','REVIEWING','HOLD')`

const jarvisAgentManageable = `NOT EXISTS(SELECT 1 FROM jarvis.runs r WHERE r.thread_id=t.id AND r.state IN ` + jarvisAgentLive + `)
	AND NOT EXISTS(SELECT 1 FROM jarvis.turns q WHERE q.thread_id=t.id AND q.status='pending')
	AND NOT EXISTS(SELECT 1 FROM jarvis.runs r JOIN jarvis.governance_links g ON g.run_id=r.id
	  LEFT JOIN jarvis.recovery_jobs j ON j.id=g.recovery_id LEFT JOIN jarvis.recovery_dispatches d ON d.job_id=j.id
	  LEFT JOIN jarvis.canary_plans c ON c.id=g.canary_id LEFT JOIN jarvis.shadow_events sh ON sh.id=g.shadow_id
	  WHERE r.thread_id=t.id AND ((j.id IS NOT NULL AND (
	    (d.job_id IS NULL AND j.expires_at>clock_timestamp())
	    OR (d.state='QUEUED' AND d.expires_at>clock_timestamp())
	    OR d.state IN ('EFFECT_UNKNOWN','SCHEDULED','UNHEALTHY')))
	    OR c.state IN ('DRAFT','OBSERVING') OR sh.state IN ('NEEDS_EVIDENCE','ACTIONABLE')))
	AND NOT EXISTS(SELECT 1 FROM jarvis.action_drafts a WHERE a.thread_id=t.id AND (
	  (a.state='PLANNING' AND a.planning_expires_at>clock_timestamp())
	  OR (a.state IN ('DRAFTED','AWAITING_APPROVAL') AND a.expires_at>clock_timestamp())
	  OR a.state IN ('CONFIRMING','DISPATCHED','UNKNOWN_NEEDS_RECONCILE')))`

const jarvisAgentThreadFields = `t.id::text,t.title,t.revision,t.archived_at IS NOT NULL,` +
	jarvisAgentManageable + `,t.created_at,t.updated_at,t.pinned`

func scanJarvisAgentThread(row configScanner) (JarvisAgentThread, error) {
	var item JarvisAgentThread
	err := row.Scan(&item.ID, &item.Title, &item.Revision, &item.Archived, &item.Manageable, &item.CreatedAt, &item.UpdatedAt, &item.Pinned)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisAgentNotFound
	}
	return item, err
}

func jarvisAgentThreadTx(ctx context.Context, tx *sql.Tx, a jarvisAgentAuthority, id string, lock bool) (JarvisAgentThread, error) {
	args := []any{a.actor.UserID, a.ownerCreatedAt, id}
	visible, args := jarvisAgentScopedVisibility(a, args)
	statement := `SELECT ` + jarvisAgentThreadFields + ` FROM jarvis.threads t WHERE ` + visible + ` AND t.id=$3`
	if lock {
		statement += ` FOR UPDATE OF t`
	}
	return scanJarvisAgentThread(tx.QueryRowContext(ctx, statement, args...))
}

func jarvisAgentDeviceVisible(ctx context.Context, tx *sql.Tx, a jarvisAgentAuthority, id string) (bool, error) {
	var allowed bool
	scope := jarvisquery.Scope{Global: a.deviceScope.Global, Nodes: a.deviceScope.Nodes,
		Additional: []jarvisquery.NodeScope{{Global: a.rbac.Global, Nodes: a.rbac.Nodes}}}
	args := append(jarvisScopeArgs(scope), id)
	err := tx.QueryRowContext(ctx, `WITH `+jarvisScopeSelectors+`
		SELECT EXISTS(SELECT 1 FROM fleet.devices d WHERE d.id=$5 AND `+jarvisScopeDevicePredicate+`)`, args...).Scan(&allowed)
	return allowed, err
}

func jarvisAgentDeviceID(id string) bool {
	return id != "" && id != "." && id != ".." && len(id) <= 100 && utf8.ValidString(id) &&
		!strings.ContainsFunc(id, func(r rune) bool {
			return !(unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsNumber(r) || strings.ContainsRune("._:-", r))
		})
}

func jarvisAgentText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsRune(s, 0)
}

func (s *PGStore) CreateJarvisAgentThread(ctx context.Context, actor JarvisAgentActor, requestID, title string) (JarvisAgentThread, error) {
	title = strings.TrimSpace(title)
	var empty JarvisAgentThread
	if !canonicalAccountUUID(requestID) || !jarvisAgentText(title, 256) {
		return empty, ErrJarvisAgentInvalid
	}
	hash := sha256.Sum256([]byte(title))
	tx, err := beginDomainScopeTx(ctx, s.db, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, true)
	if err != nil {
		return empty, err
	}
	id := uuid.NewString()
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.threads(id,owner_user_id,owner_created_at,create_request_id,create_request_sha,title)
	  VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (owner_user_id,owner_created_at,create_request_id) DO NOTHING`, id, actor.UserID, a.ownerCreatedAt, requestID, hash[:], title)
	if err != nil {
		return empty, err
	}
	var storedHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id::text,create_request_sha FROM jarvis.threads
	  WHERE owner_user_id=$1 AND owner_created_at=$2 AND create_request_id=$3`, actor.UserID, a.ownerCreatedAt, requestID).Scan(&id, &storedHash)
	if err != nil {
		return empty, err
	}
	if !bytes.Equal(hash[:], storedHash) {
		return empty, ErrJarvisAgentConflict
	}
	result, err := jarvisAgentThreadTx(ctx, tx, a, id, false)
	if err != nil {
		return empty, err
	}
	return result, tx.Commit()
}

type jarvisAgentPageCursor struct {
	Query   string    `json:"q"`
	ID      string    `json:"id"`
	Time    time.Time `json:"t"`
	Ordinal int       `json:"o,omitempty"`
}

func jarvisAgentCursorContext(a jarvisAgentAuthority, parts ...string) string {
	if a.rbac.Version != 0 {
		parts = append(parts, a.action, strconv.FormatInt(a.rbac.Version, 10), fmt.Sprintf("%x", a.rbac.Digest))
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(append([]string{a.actor.UserID, a.ownerCreatedAt.UTC().Format(time.RFC3339Nano)}, parts...), "\x00"))))
}

func jarvisAgentReadCursor(raw, key string) (jarvisAgentPageCursor, error) {
	var c jarvisAgentPageCursor
	if raw == "" {
		return c, nil
	}
	if len(raw) > 512 {
		return c, ErrJarvisAgentCursor
	}
	body, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || json.Unmarshal(body, &c) != nil || c.Query != key || !canonicalAccountUUID(c.ID) || c.Time.IsZero() {
		return c, ErrJarvisAgentCursor
	}
	return c, nil
}

func jarvisAgentWriteCursor(c jarvisAgentPageCursor) string {
	data, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(data)
}

func jarvisAgentLimit(limit int) (int, error) {
	switch limit {
	case 0:
		return 20, nil
	case 10, 20, 50:
		return limit, nil
	default:
		return 0, ErrJarvisAgentInvalid
	}
}

func (s *PGStore) ListJarvisAgentThreads(ctx context.Context, actor JarvisAgentActor, q JarvisAgentListQuery) (JarvisAgentThreadPage, error) {
	page := JarvisAgentThreadPage{Items: []JarvisAgentThread{}}
	limit, err := jarvisAgentLimit(q.Limit)
	if err != nil {
		return page, err
	}
	if q.Bucket == "" {
		q.Bucket = "active"
	}
	q.Q = strings.TrimSpace(q.Q)
	if (q.Bucket != "active" && q.Bucket != "archived") || !jarvisAgentText(q.Q, 256) {
		return page, ErrJarvisAgentInvalid
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return page, err
	}
	defer tx.Rollback()
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, false)
	if err != nil {
		return page, err
	}
	key := jarvisAgentCursorContext(a, "threads", q.Bucket, q.Q, strconv.Itoa(limit))
	cursor, err := jarvisAgentReadCursor(q.Cursor, key)
	if err != nil || cursor.Ordinal != 0 {
		return page, ErrJarvisAgentCursor
	}
	search := ` AND ($3='' OR position(lower($3) in lower(t.title))>0)`
	args := []any{actor.UserID, a.ownerCreatedAt, q.Q}
	visible, args := jarvisAgentScopedVisibility(a, args)
	err = tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE t.archived_at IS NULL),count(*) FILTER (WHERE t.archived_at IS NOT NULL)
	  FROM jarvis.threads t WHERE `+visible+search, args...).Scan(&page.Counts.Active, &page.Counts.Archived)
	if err != nil {
		return page, err
	}
	var cursorTime, cursorID any
	if q.Cursor != "" {
		cursorTime, cursorID = cursor.Time, cursor.ID
	}
	n := len(args)
	pageSQL := fmt.Sprintf(` AND (t.archived_at IS NOT NULL)=$%d
	  AND ($%d::timestamptz IS NULL OR (t.updated_at,t.id)<($%d,$%d::uuid))
	  ORDER BY t.updated_at DESC,t.id DESC LIMIT $%d`, n+1, n+2, n+2, n+3, n+4)
	args = append(args, q.Bucket == "archived", cursorTime, cursorID, limit+1)
	rows, err := tx.QueryContext(ctx, `SELECT `+jarvisAgentThreadFields+` FROM jarvis.threads t WHERE `+visible+search+pageSQL, args...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		item, err := scanJarvisAgentThread(rows)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, item)
	}
	if err := rows.Err(); err != nil {
		return page, err
	}
	if len(page.Items) > limit {
		last := page.Items[limit-1]
		page.NextCursor = jarvisAgentWriteCursor(jarvisAgentPageCursor{Query: key, ID: last.ID, Time: last.UpdatedAt})
		page.Items = page.Items[:limit]
	}
	return page, tx.Commit()
}

func (s *PGStore) GetJarvisAgentThread(ctx context.Context, actor JarvisAgentActor, id string, q JarvisAgentMessageQuery) (JarvisAgentThread, error) {
	var empty JarvisAgentThread
	limit, err := jarvisAgentLimit(q.Limit)
	if err != nil || !canonicalAccountUUID(id) {
		return empty, ErrJarvisAgentInvalid
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, false)
	if err != nil {
		return empty, err
	}
	item, err := jarvisAgentThreadTx(ctx, tx, a, id, false)
	if err != nil {
		return empty, err
	}
	key := jarvisAgentCursorContext(a, "messages", id, strconv.Itoa(limit))
	cursor, err := jarvisAgentReadCursor(q.Cursor, key)
	if err != nil || (q.Cursor != "" && cursor.Ordinal < 1) {
		return empty, ErrJarvisAgentCursor
	}
	var cursorTime, cursorID any
	if q.Cursor != "" {
		cursorTime, cursorID = cursor.Time, cursor.ID
	}
	rows, err := tx.QueryContext(ctx, `SELECT m.run_id::text,m.ordinal,m.sender,m.body,m.created_at
	  FROM jarvis.messages m WHERE m.thread_id=$1
	  AND ($2::timestamptz IS NULL OR (m.created_at,m.run_id,m.ordinal)<($2,$3::uuid,$4))
	  ORDER BY m.created_at DESC,m.run_id DESC,m.ordinal DESC LIMIT $5`, id, cursorTime, cursorID, cursor.Ordinal, limit+1)
	if err != nil {
		return empty, err
	}
	defer rows.Close()
	for rows.Next() {
		var m JarvisAgentMessage
		if err := rows.Scan(&m.RunID, &m.Ordinal, &m.Sender, &m.Body, &m.CreatedAt); err != nil {
			return empty, err
		}
		item.Messages = append(item.Messages, m)
	}
	if err := rows.Err(); err != nil {
		return empty, err
	}
	if len(item.Messages) > limit {
		last := item.Messages[limit-1]
		item.NextCursor = jarvisAgentWriteCursor(jarvisAgentPageCursor{Query: key, ID: last.RunID, Time: last.CreatedAt, Ordinal: last.Ordinal})
		item.Messages = item.Messages[:limit]
	}
	slices.Reverse(item.Messages)
	rows, err = tx.QueryContext(ctx, `SELECT device_id FROM jarvis.thread_targets WHERE thread_id=$1 ORDER BY device_id`, id)
	if err != nil {
		return empty, err
	}
	defer rows.Close()
	for rows.Next() {
		var deviceID string
		if err := rows.Scan(&deviceID); err != nil {
			return empty, err
		}
		item.DeviceIDs = append(item.DeviceIDs, deviceID)
	}
	if err := rows.Err(); err != nil {
		return empty, err
	}
	var runID string
	err = tx.QueryRowContext(ctx, `SELECT id::text FROM jarvis.runs WHERE thread_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1`, id).Scan(&runID)
	if err == nil {
		run, err := jarvisAgentRunTx(ctx, tx, id, runID, false)
		if err != nil {
			return empty, err
		}
		item.LatestRun = &run
	} else if !errors.Is(err, sql.ErrNoRows) {
		return empty, err
	}
	return item, tx.Commit()
}

const jarvisAgentRunFields = `r.id::text,r.thread_id::text,r.intent,COALESCE(r.target_device_id,''),r.stage,r.state,r.revision,
	r.last_seq,r.deadline,r.created_at,r.updated_at`

func scanJarvisAgentRun(row configScanner) (JarvisAgentRun, error) {
	var r JarvisAgentRun
	err := row.Scan(&r.ID, &r.ThreadID, &r.Intent, &r.DeviceID, &r.Stage, &r.State, &r.Revision, &r.LastSeq, &r.Deadline, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisAgentNotFound
	}
	if err == nil && r.LastSeq > 0 {
		r.LastEventID = r.ID + ":" + strconv.FormatUint(r.LastSeq, 10)
	}
	return r, err
}

func jarvisAgentRunTx(ctx context.Context, tx *sql.Tx, threadID, runID string, lock bool) (JarvisAgentRun, error) {
	q := `SELECT ` + jarvisAgentRunFields + ` FROM jarvis.runs r WHERE r.thread_id=$1 AND r.id=$2`
	if lock {
		q += ` FOR UPDATE OF r`
	}
	run, err := scanJarvisAgentRun(tx.QueryRowContext(ctx, q, threadID, runID))
	if err != nil {
		return run, err
	}
	run.Checkpoint, err = jarvisAgentCheckpointTx(ctx, tx, runID, 0)
	if err != nil {
		return run, err
	}
	var link JarvisAgentGovernanceLink
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(incident_id::text,''),COALESCE(recovery_id::text,''),
	  COALESCE(canary_id::text,''),COALESCE(shadow_id::text,''),COALESCE(interrupt_revision,0)
	  FROM jarvis.governance_links WHERE run_id=$1`, runID).
		Scan(&link.IncidentID, &link.RecoveryID, &link.CanaryID, &link.ShadowID, &link.InterruptRevision)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	} else if err == nil {
		run.Governance = &link
	}
	return run, err
}

func jarvisAgentCheckpointTx(ctx context.Context, tx *sql.Tx, runID string, revision uint64) (*JarvisAgentCheckpoint, error) {
	var c JarvisAgentCheckpoint
	err := tx.QueryRowContext(ctx, `SELECT revision,stage,state,state_sha,request_sha,created_at
	  FROM jarvis.checkpoints WHERE run_id=$1 AND ($2=0 OR revision=$2)
	  ORDER BY revision DESC LIMIT 1`, runID, revision).Scan(&c.Revision, &c.Stage, &c.NodeState, &c.StateSHA, &c.RequestSHA, &c.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &c, err
}

func appendJarvisAgentEventTx(ctx context.Context, tx *sql.Tx, runID, eventType string, payload any) (uint64, error) {
	var seq uint64
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	err = tx.QueryRowContext(ctx, `UPDATE jarvis.runs SET last_seq=last_seq+1 WHERE id=$1 RETURNING last_seq`, runID).Scan(&seq)
	if err != nil {
		return 0, err
	}
	if eventType == "terminal" {
		_, err = tx.ExecContext(ctx, `UPDATE jarvis.turns t
			SET status=CASE WHEN r.state='COMPLETED' THEN 'completed' ELSE 'failed' END, completed_at=clock_timestamp()
			FROM jarvis.runs r
			WHERE r.id=$1 AND r.state IN ('COMPLETED','CANCELLED','TIMED_OUT','FAILED')
			AND t.thread_id=r.thread_id AND t.run_id=r.id AND t.turn_kind='ops_run' AND t.status='pending'`, runID)
		if err != nil {
			return 0, err
		}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.stream_events(run_id,seq,event_type,payload) VALUES($1,$2,$3,$4::jsonb)`, runID, seq, eventType, string(body))
	return seq, err
}

func (s *PGStore) CreateJarvisAgentTurn(ctx context.Context, actor JarvisAgentActor, threadID string, in JarvisAgentTurnInput) (JarvisAgentRun, error) {
	var run JarvisAgentRun
	if in.Intent == "" {
		in.Intent = "read_only"
	}
	if !canonicalAccountUUID(threadID) || !canonicalAccountUUID(in.RequestID) || in.ExpectedRevision < 1 ||
		!jarvisAgentText(in.Text, 8192) || strings.TrimSpace(in.Text) == "" ||
		(in.Intent != "read_only" && in.Intent != "draft_recovery") ||
		(in.DeviceID != "" && !jarvisAgentDeviceID(in.DeviceID)) || (in.Intent == "draft_recovery" && in.DeviceID == "") {
		return run, ErrJarvisAgentInvalid
	}
	hash, err := configHash(in)
	if err != nil {
		return run, err
	}
	tx, err := beginDomainScopeTx(ctx, s.db, nil)
	if err != nil {
		return run, err
	}
	defer tx.Rollback()
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, true)
	if err != nil {
		return run, err
	}
	t, err := jarvisAgentThreadTx(ctx, tx, a, threadID, true)
	if err != nil {
		return run, err
	}
	var runID string
	var existingHash []byte
	err = tx.QueryRowContext(ctx, `SELECT id::text,request_sha FROM jarvis.runs WHERE thread_id=$1 AND request_id=$2`, threadID, in.RequestID).Scan(&runID, &existingHash)
	if err == nil {
		if !bytes.Equal(existingHash, hash) {
			return run, ErrJarvisAgentConflict
		}
		run, err = jarvisAgentRunTx(ctx, tx, threadID, runID, false)
		if err != nil {
			return run, err
		}
		return run, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return run, err
	}
	if t.Archived || t.Revision != in.ExpectedRevision {
		return run, ErrJarvisAgentConflict
	}
	var requestInTurns bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM jarvis.turns WHERE thread_id=$1 AND request_id=$2)`,
		threadID, in.RequestID).Scan(&requestInTurns)
	if err != nil {
		return run, err
	}
	if requestInTurns {
		return run, ErrJarvisAgentConflict
	}
	var activeRun string
	err = tx.QueryRowContext(ctx, `SELECT id::text FROM jarvis.runs WHERE thread_id=$1 AND state IN `+
		jarvisAgentLive+` FOR UPDATE`, threadID).Scan(&activeRun)
	if err == nil {
		return run, ErrJarvisAgentConflict
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return run, err
	}
	if in.DeviceID != "" {
		allowed, err := jarvisAgentDeviceVisible(ctx, tx, a, in.DeviceID)
		if err != nil {
			return run, err
		}
		if !allowed {
			return run, ErrJarvisAgentNotFound
		}
		var count int
		var exists bool
		err = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(bool_or(device_id=$2),false)
		  FROM jarvis.thread_targets WHERE thread_id=$1`, threadID, in.DeviceID).Scan(&count, &exists)
		if err != nil {
			return run, err
		}
		if !exists {
			if count >= JarvisAgentMaxThreadTargets {
				return run, ErrJarvisAgentConflict
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO jarvis.thread_targets(thread_id,device_id) VALUES($1,$2)`, threadID, in.DeviceID); err != nil {
				return run, err
			}
		}
	}
	runID = uuid.NewString()
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.runs(id,thread_id,request_id,request_sha,intent,target_device_id,
	  initiating_session_sha,initiating_session_expires_at,state,deadline)
	  VALUES($1,$2,$3,$4,$5,NULLIF($6,''),decode($7,'hex'),$8,'QUEUED',clock_timestamp()+$9*interval '1 second')`,
		runID, threadID, in.RequestID, hash, in.Intent, in.DeviceID, actor.SessionSHA, a.expiresAt, int(JarvisAgentRunTimeout/time.Second))
	if err != nil {
		return run, err
	}
	if err := freezeJarvisAgentRunAuthority(ctx, tx, a, threadID, runID, in.DeviceID); err != nil {
		return run, err
	}
	ordinal, err := jarvisConsoleOrdinalTx(ctx, tx, threadID)
	if err != nil {
		return run, err
	}
	if ordinal > jarvisConsoleMaxJSNumber {
		return run, ErrJarvisAgentConflict
	}
	version, err := jarvisConsoleVersion(ctx, tx)
	if err != nil {
		return run, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO jarvis.turns
		(id,thread_id,ordinal,request_id,request_sha256,turn_kind,user_input,run_id,actor_authz_version)
		VALUES($1,$2,$3,$4,$5,'ops_run',$6,$7,$8)`, uuid.NewString(), threadID, ordinal, in.RequestID, hash, in.Text, runID, version); err != nil {
		return run, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.messages(thread_id,run_id,ordinal,sender,body) VALUES($1,$2,1,'human',$3)`, threadID, runID, in.Text)
	if err != nil {
		return run, err
	}
	eventSHA := sha256.Sum256([]byte(JarvisAgentWorkTenant + "/investigate/" + threadID + "/" + runID))
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.work(run_id,generation,kind,event_sha) VALUES($1,1,'investigate',$2)`, runID, eventSHA[:])
	if err != nil {
		return run, err
	}
	if _, err := appendJarvisAgentEventTx(ctx, tx, runID, "run", map[string]any{"state": "QUEUED", "stage": 1, "revision": 1}); err != nil {
		return run, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE jarvis.threads SET revision=revision+1,updated_at=clock_timestamp() WHERE id=$1 AND revision=$2`, threadID, in.ExpectedRevision)
	if err != nil {
		return run, err
	}
	run, err = jarvisAgentRunTx(ctx, tx, threadID, runID, false)
	if err != nil {
		return run, err
	}
	return run, tx.Commit()
}

func (s *PGStore) SetJarvisAgentThreadState(ctx context.Context, actor JarvisAgentActor, threadID, action string, expected uint64) (JarvisAgentThread, error) {
	var empty JarvisAgentThread
	if !canonicalAccountUUID(threadID) || expected < 1 {
		return empty, ErrJarvisAgentInvalid
	}
	var change string
	switch action {
	case "archive":
		change = "archived_at=clock_timestamp()"
	case "restore":
		change = "archived_at=NULL"
	case "delete":
		change = "deleted_at=clock_timestamp()"
	default:
		return empty, ErrJarvisAgentInvalid
	}
	tx, err := beginDomainScopeTx(ctx, s.db, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, true)
	if err != nil {
		return empty, err
	}
	t, err := jarvisAgentThreadTx(ctx, tx, a, threadID, true)
	if err != nil {
		return empty, err
	}
	// Recalculate after acquiring the thread lock. PostgreSQL takes the
	// statement snapshot of a locking SELECT before it can finish waiting.
	if action != "restore" {
		var activeRun string
		err = tx.QueryRowContext(ctx, `SELECT id::text FROM jarvis.runs WHERE thread_id=$1 AND state IN `+
			jarvisAgentLive+` FOR UPDATE`, threadID).Scan(&activeRun)
		if err == nil {
			return empty, ErrJarvisAgentConflict
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return empty, err
		}
		t, err = jarvisAgentThreadTx(ctx, tx, a, threadID, false)
		if err != nil {
			return empty, err
		}
	}
	if t.Revision != expected || ((action == "archive") == t.Archived) || (action != "restore" && !t.Manageable) {
		return empty, ErrJarvisAgentConflict
	}
	_, err = tx.ExecContext(ctx, `UPDATE jarvis.threads SET `+change+`,revision=revision+1 WHERE id=$1 AND revision=$2`, threadID, expected)
	if err != nil {
		return empty, err
	}
	t.Revision++
	t.Archived = action != "restore"
	return t, tx.Commit()
}

func (s *PGStore) GetJarvisAgentRun(ctx context.Context, actor JarvisAgentActor, threadID, runID string) (JarvisAgentRun, error) {
	batch, err := s.ReadJarvisAgentStream(ctx, actor, threadID, runID, 0, 0)
	return batch.Run, err
}

func (s *PGStore) ReadJarvisAgentStream(ctx context.Context, actor JarvisAgentActor, threadID, runID string, after uint64, limit int) (JarvisAgentStreamBatch, error) {
	result := JarvisAgentStreamBatch{Events: []JarvisAgentStreamEvent{}}
	if !canonicalAccountUUID(threadID) || !canonicalAccountUUID(runID) || limit < 0 || limit > 256 {
		return result, ErrJarvisAgentInvalid
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, false)
	if err != nil {
		return result, err
	}
	if _, err := jarvisAgentThreadTx(ctx, tx, a, threadID, false); err != nil {
		return result, err
	}
	result.AuthorityVersion, result.AuthorityDigest = a.rbac.Version, a.rbac.Digest
	result.Run, err = jarvisAgentRunTx(ctx, tx, threadID, runID, false)
	if err != nil {
		return result, err
	}
	if after > result.Run.LastSeq {
		return result, ErrJarvisAgentCursor
	}
	if limit == 0 || after == result.Run.LastSeq {
		return result, tx.Commit()
	}
	rows, err := tx.QueryContext(ctx, `SELECT seq,event_type,payload,created_at FROM jarvis.stream_events
	  WHERE run_id=$1 AND seq>$2 ORDER BY seq LIMIT $3`, runID, after, limit)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var e JarvisAgentStreamEvent
		if err := rows.Scan(&e.Seq, &e.Type, &e.Payload, &e.CreatedAt); err != nil {
			return result, err
		}
		if e.Seq != after+uint64(len(result.Events))+1 {
			return result, ErrJarvisAgentCursor
		}
		result.Events = append(result.Events, e)
	}
	if err := rows.Err(); err != nil {
		return result, err
	}
	if len(result.Events) == 0 {
		return result, ErrJarvisAgentCursor
	}
	return result, tx.Commit()
}

func (s *PGStore) CancelJarvisAgentRun(ctx context.Context, actor JarvisAgentActor, threadID, runID string, expected uint64) (JarvisAgentRun, error) {
	var empty JarvisAgentRun
	if !canonicalAccountUUID(threadID) || !canonicalAccountUUID(runID) || expected == 0 {
		return empty, ErrJarvisAgentInvalid
	}
	tx, err := beginDomainScopeTx(ctx, s.db, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, true, jarvisRunCancelAction)
	if err != nil {
		return empty, err
	}
	if _, err := jarvisAgentThreadTx(ctx, tx, a, threadID, true); err != nil {
		return empty, err
	}
	run, err := jarvisAgentRunTx(ctx, tx, threadID, runID, true)
	if err != nil {
		return empty, err
	}
	if run.Revision != expected || (run.State != "QUEUED" && run.State != "INVESTIGATING") {
		return empty, ErrJarvisAgentConflict
	}
	if err = jarvisAgentEndTx(ctx, tx, runID, "CANCELLED", "CANCELLED"); err != nil {
		return empty, err
	}
	run, err = jarvisAgentRunTx(ctx, tx, threadID, runID, false)
	if err != nil {
		return empty, err
	}
	return run, tx.Commit()
}

func jarvisAgentEndTx(ctx context.Context, tx *sql.Tx, runID, state, code string) error {
	var stage int
	var revision uint64
	if err := tx.QueryRowContext(ctx, `UPDATE jarvis.runs SET state=$2,revision=revision+1,updated_at=clock_timestamp()
	  WHERE id=$1 RETURNING stage,revision`, runID, state).Scan(&stage, &revision); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jarvis.work SET fence=fence+1,completed_at=clock_timestamp()
	  WHERE run_id=$1 AND completed_at IS NULL`, runID); err != nil {
		return err
	}
	if state == "HOLD" {
		_, err := appendJarvisAgentEventTx(ctx, tx, runID, "run", map[string]any{"state": state, "stage": stage, "revision": revision})
		return err
	}
	_, err := appendJarvisAgentEventTx(ctx, tx, runID, "terminal", map[string]string{"state": state, "code": code})
	return err
}

func (s *PGStore) JarvisAgentThreadSource(ctx context.Context, actor JarvisAgentActor, entityType, id string) (string, error) {
	columns := map[string]string{"incident": "incident_id", "recovery": "recovery_id", "canary": "canary_id", "shadow": "shadow_id"}
	column := columns[entityType]
	if column == "" || !canonicalAccountUUID(id) {
		return "", ErrJarvisAgentInvalid
	}
	tx, err := beginDomainScopeTx(ctx, s.db, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	a, err := jarvisAgentAuthorityTx(ctx, tx, actor, false)
	if err != nil {
		return "", err
	}
	args := []any{actor.UserID, a.ownerCreatedAt, id}
	visible, args := jarvisAgentScopedVisibility(a, args)
	var threadID string
	err = tx.QueryRowContext(ctx, `SELECT t.id::text FROM jarvis.threads t JOIN jarvis.runs r ON r.thread_id=t.id
	  JOIN jarvis.governance_links g ON g.run_id=r.id WHERE `+visible+` AND g.`+column+`=$3
	  ORDER BY t.updated_at DESC,t.id DESC LIMIT 1`, args...).Scan(&threadID)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisAgentNotFound
	}
	if err != nil {
		return "", err
	}
	return threadID, tx.Commit()
}
