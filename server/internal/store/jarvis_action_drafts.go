package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

const (
	JarvisDraftControlledReboot = "controlled_reboot"
	jarvisDraftPlanning         = "PLANNING"
	jarvisDraftDrafted          = "DRAFTED"
	jarvisDraftExpired          = "EXPIRED"
)

var (
	ErrJarvisDraftSession        = errors.New("Jarvis draft requires the initiating browser session")
	ErrJarvisDraftExpired        = errors.New("Jarvis draft expired")
	ErrJarvisDraftStale          = errors.New("Jarvis draft changed")
	ErrJarvisDraftUsed           = errors.New("Jarvis draft was already consumed")
	ErrJarvisDraftIdempotency    = errors.New("Jarvis draft idempotency key conflict")
	ErrJarvisDraftDeviceNotReady = errors.New("Jarvis draft target has no current readiness proof")
)

// JarvisActionDraftPrincipal contains the live named account and the private
// session reference. SessionID must not enter a model request or response DTO.
type JarvisActionDraftPrincipal struct {
	UserID, SessionID     string
	Generation, ExpiresAt time.Time
}

type JarvisActionDraftTarget struct {
	DeviceID             string    `json:"device_id"`
	DisplayName          string    `json:"display_name"`
	Platform             string    `json:"platform"`
	ProjectID            string    `json:"project_id"`
	OrgNodeID            string    `json:"org_node_id"`
	EnrollmentID         string    `json:"enrollment_id"`
	EnrollmentGeneration time.Time `json:"enrollment_generation"`
	ReadyForReboot       bool      `json:"-"`
}

type JarvisActionDraftAuthorize func(context.Context, *sql.Tx, JarvisActionDraftPrincipal, string) (JarvisActionDraftTarget, [32]byte, error)

// Admit permits resource resolution. Authorize checks the current action and exact target.
// Ready supports the synthetic Store fixture. Server requests use database leases.
type JarvisActionDraftAccess struct {
	Actor                        JarvisAgentActor
	Authorize                    JarvisActionDraftAuthorize
	Admit                        func(context.Context, *sql.Tx, JarvisActionDraftPrincipal) error
	Ready                        func(context.Context, JarvisActionDraftTarget) bool
	ExpectedReservationAuthority *[32]byte
	RequirePreview               bool
}

type JarvisActionDraftRequest struct {
	RequestID, TargetID, TargetName, SupersedesDraftID string
	SourceOrdinal                                      *int64
	RequestSHA256                                      [32]byte
}

type JarvisActionDraft struct {
	ID, ThreadID, RequestID, Action, Risk, State, ReasonCode string
	SchemaVersion                                            int
	Target                                                   JarvisActionDraftTarget
	Revision, AfterOrdinal                                   int64
	PlanningExpiresAt, ExpiresAt, ProposalExpiresAt          time.Time
	FrozenAt, CreatedAt                                      time.Time
	Snapshot, Proposal                                       []byte
	SnapshotSHA256, ProposalSHA256, AuthoritySHA256          string
	SameSession                                              bool
	Receipt                                                  *JarvisDraftReceipt
	DispatchState, OperationRequestID                        string
	AllowedActions                                           []string  `json:"-"`
	ReservationAuthority                                     [32]byte  `json:"-"`
	SessionExpiresAt                                         time.Time `json:"-"`
	requestedTarget, sessionID, supersedesID                 string
	requestSHA                                               []byte
	sourceOrdinal                                            *int64
}

type jarvisActionDraftPreview struct {
	SchemaVersion int                     `json:"schema_version"`
	DraftID       string                  `json:"draft_id"`
	Action        string                  `json:"action"`
	Risk          string                  `json:"risk"`
	Target        JarvisActionDraftTarget `json:"target"`
	Parameters    struct {
		Force bool `json:"force"`
	} `json:"parameters"`
	FrozenAt          time.Time `json:"frozen_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	ProposalExpiresAt time.Time `json:"proposal_expires_at"`
	ProposalSHA256    string    `json:"proposal_sha256"`
	Proposal          []byte    `json:"proposal_base64"`
	Impact            string    `json:"impact"`
	StopConditions    []string  `json:"stop_conditions"`
	Reconciliation    string    `json:"reconciliation"`
}

func beginJarvisActionDraftTx(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	tx, err := beginDomainScopeTx(ctx, db, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock_shared($1)", int64(scopeAuthorityLock)); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func readJarvisActionDraftPrincipal(ctx context.Context, tx *sql.Tx, actor JarvisAgentActor) (JarvisActionDraftPrincipal, error) {
	p := JarvisActionDraftPrincipal{UserID: actor.UserID}
	if !configID(actor.UserID, 50) || !setupHex(actor.SessionSHA, 64) {
		return p, ErrJarvisDraftSession
	}
	// Account operations lock user then session. Reuse that order and check
	// expiration again after the thread and draft locks have been taken.
	err := tx.QueryRowContext(ctx, `SELECT created_at FROM iam.users
		WHERE id=$1 AND principal_kind='human' AND service_target='' AND rbac_disabled_at IS NULL FOR SHARE`,
		actor.UserID).Scan(&p.Generation)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrJarvisDraftSession
	}
	if err != nil {
		return p, err
	}
	err = tx.QueryRowContext(ctx, `SELECT session_id::text,expires_at FROM iam.auth_tokens
		WHERE token_hash=$1 AND user_id=$2 AND session_kind='browser' AND session_id IS NOT NULL
		AND credential_version=1 AND share_scope IS NULL AND revoked_at IS NULL
		AND expires_at>clock_timestamp() FOR SHARE`, actor.SessionSHA, actor.UserID).Scan(&p.SessionID, &p.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrJarvisDraftSession
	}
	p.Generation = p.Generation.UTC()
	p.ExpiresAt = p.ExpiresAt.UTC()
	return p, err
}

func readJarvisActionDraftThread(ctx context.Context, tx *sql.Tx, p JarvisActionDraftPrincipal, threadID string, lock bool) (int64, bool, error) {
	statement := `SELECT next_ordinal,archived_at IS NOT NULL FROM jarvis.threads t
		WHERE id=$1 AND owner_user_id=$2 AND owner_created_at=$3 AND deleted_at IS NULL`
	if lock {
		statement += " FOR UPDATE OF t"
	}
	var next int64
	var archived bool
	err := tx.QueryRowContext(ctx, statement, threadID, p.UserID, p.Generation).Scan(&next, &archived)
	if errors.Is(err, sql.ErrNoRows) {
		return next, archived, ErrJarvisAgentNotFound
	}
	if err != nil {
		return next, archived, err
	}
	var targets []string
	if err := tx.QueryRowContext(ctx, `SELECT ARRAY(SELECT device_id FROM jarvis.thread_targets WHERE thread_id=$1 ORDER BY device_id)`,
		threadID).Scan(pq.Array(&targets)); err != nil {
		return next, archived, err
	}
	if len(targets) != 0 {
		authority, err := ReadRBACActionAuthorityTx(ctx, tx, p.UserID, "device.read", targets)
		if err != nil {
			return next, archived, err
		}
		if !authority.Allowed {
			return next, archived, ErrJarvisAgentNotFound
		}
	}
	return next, archived, nil
}

func admitJarvisDraftAccess(ctx context.Context, tx *sql.Tx, p JarvisActionDraftPrincipal, access JarvisActionDraftAccess) error {
	if access.Admit != nil {
		return access.Admit(ctx, tx, p)
	}
	return nil
}

func (s *PGStore) openJarvisActionDraft(ctx context.Context, access JarvisActionDraftAccess, threadID string, lock bool) (*sql.Tx, JarvisActionDraftPrincipal, int64, bool, error) {
	var p JarvisActionDraftPrincipal
	if !canonicalAccountUUID(threadID) || access.Authorize == nil {
		return nil, p, 0, false, ErrJarvisAgentInvalid
	}
	tx, err := beginJarvisActionDraftTx(ctx, s.db)
	if err != nil {
		return nil, p, 0, false, err
	}
	if access.RequirePreview {
		gate, gateErr := readJarvisDraftGate(ctx, tx, true)
		if gateErr != nil || !gate.preview {
			tx.Rollback()
			if gateErr != nil {
				return nil, p, 0, false, gateErr
			}
			return nil, p, 0, false, ErrJarvisDraftDisabled
		}
	}
	p, err = readJarvisActionDraftPrincipal(ctx, tx, access.Actor)
	if err == nil {
		err = admitJarvisDraftAccess(ctx, tx, p, access)
	}
	if err != nil {
		tx.Rollback()
		return nil, p, 0, false, err
	}
	next, archived, err := readJarvisActionDraftThread(ctx, tx, p, threadID, lock)
	if err != nil {
		tx.Rollback()
		return nil, p, 0, false, err
	}
	return tx, p, next, archived, nil
}

const jarvisActionDraftFields = `d.id::text,d.thread_id::text,d.request_id::text,d.action,d.risk,d.state,
	COALESCE(d.reason_code,''),d.schema_version,d.revision,d.after_ordinal,d.created_at,
	d.planning_expires_at,d.frozen_at,d.expires_at,d.proposal_expires_at,
	COALESCE(encode(d.snapshot_sha256,'hex'),''),COALESCE(encode(d.proposal_sha256,'hex'),''),
	COALESCE(encode(d.authority_sha256,'hex'),''),d.requested_target_id,d.session_id::text,
	COALESCE(d.supersedes_draft_id::text,''),d.request_sha256,d.source_ordinal,
	COALESCE(t.device_id,''),COALESCE(t.display_name,''),COALESCE(t.platform,''),
	COALESCE(t.project_id,''),COALESCE(t.org_node_id::text,''),COALESCE(t.enrollment_id::text,''),t.enrollment_generation`

func jarvisActionDraftSelect(original bool) string {
	blobs := ",NULL::bytea,NULL::bytea"
	if original {
		blobs = ",d.snapshot,d.proposal"
	}
	return "SELECT " + jarvisActionDraftFields + blobs + ` FROM jarvis.action_drafts d
		LEFT JOIN jarvis.action_draft_targets t ON t.draft_id=d.id`
}

func scanJarvisActionDraft(row jarvisScanner, p JarvisActionDraftPrincipal) (JarvisActionDraft, error) {
	var d JarvisActionDraft
	var frozen, expires, proposalExpires, enrollmentGeneration sql.NullTime
	err := row.Scan(&d.ID, &d.ThreadID, &d.RequestID, &d.Action, &d.Risk, &d.State,
		&d.ReasonCode, &d.SchemaVersion, &d.Revision, &d.AfterOrdinal, &d.CreatedAt,
		&d.PlanningExpiresAt, &frozen, &expires, &proposalExpires,
		&d.SnapshotSHA256, &d.ProposalSHA256, &d.AuthoritySHA256, &d.requestedTarget, &d.sessionID,
		&d.supersedesID, &d.requestSHA, &d.sourceOrdinal,
		&d.Target.DeviceID, &d.Target.DisplayName, &d.Target.Platform, &d.Target.ProjectID,
		&d.Target.OrgNodeID, &d.Target.EnrollmentID, &enrollmentGeneration, &d.Snapshot, &d.Proposal)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrJarvisAgentNotFound
	}
	d.SameSession = p.SessionID != "" && d.sessionID == p.SessionID
	d.SessionExpiresAt = p.ExpiresAt
	d.FrozenAt, d.ExpiresAt, d.ProposalExpiresAt = frozen.Time.UTC(), expires.Time.UTC(), proposalExpires.Time.UTC()
	d.CreatedAt, d.PlanningExpiresAt = d.CreatedAt.UTC(), d.PlanningExpiresAt.UTC()
	d.Target.EnrollmentGeneration = enrollmentGeneration.Time.UTC()
	return d, err
}

func readJarvisActionDraft(ctx context.Context, tx *sql.Tx, p JarvisActionDraftPrincipal, threadID, draftID string, lock, original bool) (JarvisActionDraft, error) {
	statement := jarvisActionDraftSelect(original) + " WHERE d.thread_id=$1 AND d.id=$2"
	if lock {
		statement += " FOR UPDATE OF d"
	}
	return scanJarvisActionDraft(tx.QueryRowContext(ctx, statement, threadID, draftID), p)
}

func jarvisActionDraftClock(ctx context.Context, tx *sql.Tx, p JarvisActionDraftPrincipal) (time.Time, error) {
	var now time.Time
	if err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return time.Time{}, err
	}
	if !p.ExpiresAt.IsZero() && !now.Before(p.ExpiresAt) {
		return time.Time{}, ErrJarvisDraftSession
	}
	return now.UTC(), nil
}

func exactJarvisDraftTarget(ctx context.Context, tx *sql.Tx, p JarvisActionDraftPrincipal, id string, check JarvisActionDraftAuthorize) (JarvisActionDraftTarget, [32]byte, error) {
	t, sha, err := check(ctx, tx, p, id)
	if err == nil && t.DeviceID != id {
		err = ErrJarvisAgentForbidden
	}
	t.EnrollmentGeneration = t.EnrollmentGeneration.UTC()
	return t, sha, err
}

func (s *PGStore) ReserveJarvisActionDraft(ctx context.Context, access JarvisActionDraftAccess, threadID string, req JarvisActionDraftRequest) (JarvisActionDraft, bool, error) {
	var empty JarvisActionDraft
	if !canonicalAccountUUID(req.RequestID) || !jarvisAgentDeviceID(req.TargetID) ||
		(req.SupersedesDraftID != "" && !canonicalAccountUUID(req.SupersedesDraftID)) ||
		(req.SourceOrdinal != nil && *req.SourceOrdinal <= 0) {
		return empty, false, ErrJarvisAgentInvalid
	}
	tx, p, next, archived, err := s.openJarvisActionDraft(ctx, access, threadID, true)
	if err != nil {
		return empty, false, err
	}
	defer tx.Rollback()
	target, authority, err := exactJarvisDraftTarget(ctx, tx, p, req.TargetID, access.Authorize)
	if err != nil {
		return empty, false, err
	}
	now, err := jarvisActionDraftClock(ctx, tx, p)
	if err != nil {
		return empty, false, err
	}
	prior, err := scanJarvisActionDraft(tx.QueryRowContext(ctx, jarvisActionDraftSelect(false)+
		" WHERE d.thread_id=$1 AND d.request_id=$2", threadID, req.RequestID), p)
	if err == nil {
		if prior.requestedTarget != req.TargetID || !bytes.Equal(prior.requestSHA, req.RequestSHA256[:]) {
			return empty, false, ErrJarvisDraftIdempotency
		}
		projectJarvisDraftState(&prior, target, now)
		if err := projectJarvisDraftActions(ctx, tx, access, p, &prior, authority, archived); err != nil {
			return empty, false, err
		}
		return prior, false, tx.Commit()
	}
	if !errors.Is(err, ErrJarvisAgentNotFound) {
		return empty, false, err
	}
	if archived || (req.TargetName != "" && target.DisplayName != req.TargetName) {
		return empty, false, ErrJarvisDraftStale
	}
	if req.SourceOrdinal != nil {
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM jarvis.turns
			WHERE thread_id=$1 AND ordinal=$2 AND ordinal<$3)`, threadID, *req.SourceOrdinal, next).Scan(&exists); err != nil {
			return empty, false, err
		}
		if !exists {
			return empty, false, ErrJarvisAgentInvalid
		}
	}
	if req.SupersedesDraftID != "" {
		old, err := readJarvisActionDraft(ctx, tx, p, threadID, req.SupersedesDraftID, true, false)
		if err != nil {
			return empty, false, err
		}
		if _, _, err := exactJarvisDraftTarget(ctx, tx, p, old.requestedTarget, access.Authorize); err != nil {
			return empty, false, obscureJarvisDraft(err)
		}
		if old.State != jarvisDraftDrafted || !now.Before(old.ExpiresAt) {
			return empty, false, ErrJarvisDraftStale
		}
	}
	id := uuid.NewString()
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.action_drafts
		(id,thread_id,source_ordinal,after_ordinal,creator_id,creator_generation,session_id,request_id,
		 request_sha256,requested_target_id,supersedes_draft_id,action,risk,schema_version,state,created_at,planning_expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,'')::uuid,$12,'R1',1,'PLANNING',$13::timestamptz,$13::timestamptz+interval '30 seconds')`,
		id, threadID, req.SourceOrdinal, next-1, p.UserID, p.Generation, p.SessionID,
		req.RequestID, req.RequestSHA256[:], req.TargetID, req.SupersedesDraftID, JarvisDraftControlledReboot, now)
	if err != nil {
		return empty, false, err
	}
	d, err := readJarvisActionDraft(ctx, tx, p, threadID, id, false, false)
	if err != nil {
		return empty, false, err
	}
	if err := appendJarvisActionDraftEvent(ctx, tx, d, p.UserID, "", "RESERVED"); err != nil {
		return empty, false, err
	}
	d.Target, d.ReservationAuthority = target, authority
	if access.RequirePreview {
		ready, err := jarvisDraftPreviewReady(ctx, tx, access, target, now)
		if err != nil {
			return empty, false, err
		}
		if !ready {
			if err := transitionJarvisActionDraft(ctx, tx, &d, p.UserID, "REJECTED", "DEVICE_NOT_READY"); err != nil {
				return empty, false, err
			}
			if err := tx.Commit(); err != nil {
				return empty, false, err
			}
			return d, false, ErrJarvisDraftDeviceNotReady
		}
	}
	return d, true, tx.Commit()
}

func appendJarvisActionDraftEvent(ctx context.Context, tx *sql.Tx, d JarvisActionDraft, actor, prior, reason string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO jarvis.action_draft_events(thread_id,draft_id,source_ordinal,
		actor_id,snapshot_sha256,authority_sha256,from_state,to_state,reason_code)
		VALUES($1,$2,$3,NULLIF($4,''),decode(NULLIF($5,''),'hex'),decode(NULLIF($6,''),'hex'),NULLIF($7,''),$8,$9)`,
		d.ThreadID, d.ID, d.sourceOrdinal, actor, d.SnapshotSHA256, d.AuthoritySHA256, prior, d.State, reason)
	return err
}

func transitionJarvisActionDraft(ctx context.Context, tx *sql.Tx, d *JarvisActionDraft, actor, to, reason string) error {
	result, err := tx.ExecContext(ctx, `UPDATE jarvis.action_drafts
		SET state=$2,reason_code=$3,revision=revision+1 WHERE id=$1 AND revision=$4`, d.ID, to, reason, d.Revision)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n != 1 {
		return ErrJarvisDraftStale
	}
	prior := d.State
	d.State, d.ReasonCode, d.Revision = to, reason, d.Revision+1
	return appendJarvisActionDraftEvent(ctx, tx, *d, actor, prior, reason)
}

func jarvisDraftHasExpired(d JarvisActionDraft, now time.Time) bool {
	switch d.State {
	case jarvisDraftPlanning:
		return !now.Before(d.PlanningExpiresAt)
	case jarvisDraftDrafted, "AWAITING_APPROVAL":
		return !now.Before(d.ExpiresAt)
	case jarvisDraftExpired:
		return true
	}
	return false
}

func projectJarvisDraftState(d *JarvisActionDraft, target JarvisActionDraftTarget, now time.Time) {
	if d.Target.DeviceID == "" {
		d.Target = target
	}
	if d.State != jarvisDraftExpired && jarvisDraftHasExpired(*d, now) {
		d.State, d.ReasonCode = jarvisDraftExpired, "DRAFT_EXPIRED"
	}
}

func obscureJarvisDraft(err error) error {
	if errors.Is(err, ErrJarvisAgentForbidden) {
		return ErrJarvisAgentNotFound
	}
	return err
}

func checkJarvisDraftPlanning(d JarvisActionDraft, now time.Time) error {
	if !d.SameSession {
		return ErrJarvisDraftSession
	}
	if jarvisDraftHasExpired(d, now) {
		return ErrJarvisDraftExpired
	}
	if d.State != jarvisDraftPlanning {
		return ErrJarvisDraftStale
	}
	return nil
}

func (s *PGStore) CheckJarvisActionDraftPlanning(ctx context.Context, access JarvisActionDraftAccess, threadID, draftID string) error {
	if !canonicalAccountUUID(draftID) {
		return ErrJarvisAgentInvalid
	}
	tx, p, _, archived, err := s.openJarvisActionDraft(ctx, access, threadID, false)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if archived {
		return ErrJarvisDraftStale
	}
	d, err := readJarvisActionDraft(ctx, tx, p, threadID, draftID, false, false)
	if err != nil {
		return err
	}
	target, authority, err := exactJarvisDraftTarget(ctx, tx, p, d.requestedTarget, access.Authorize)
	if err != nil {
		return err
	}
	if access.ExpectedReservationAuthority != nil && authority != *access.ExpectedReservationAuthority {
		return ErrJarvisDraftStale
	}
	now, err := jarvisActionDraftClock(ctx, tx, p)
	if err != nil {
		return err
	}
	if err := checkJarvisDraftPlanning(d, now); err != nil {
		return err
	}
	if access.RequirePreview {
		ready, err := jarvisDraftPreviewReady(ctx, tx, access, target, now)
		if err != nil {
			return err
		}
		if !ready {
			return ErrJarvisDraftDeviceNotReady
		}
	}
	return tx.Commit()
}

func (s *PGStore) RejectJarvisActionDraft(ctx context.Context, access JarvisActionDraftAccess, threadID, draftID, state, reason string) (JarvisActionDraft, error) {
	var empty JarvisActionDraft
	if !canonicalAccountUUID(draftID) || (state != "REJECTED" && state != "FAILED") ||
		len(reason) == 0 || len(reason) > 64 || reason[0] < 'A' || reason[0] > 'Z' || strings.ContainsFunc(reason, func(r rune) bool {
		return r != '_' && (r < 'A' || r > 'Z') && (r < '0' || r > '9')
	}) {
		return empty, ErrJarvisAgentInvalid
	}
	tx, p, _, archived, err := s.openJarvisActionDraft(ctx, access, threadID, true)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	if archived {
		return empty, ErrJarvisDraftStale
	}
	d, err := readJarvisActionDraft(ctx, tx, p, threadID, draftID, true, false)
	if err != nil {
		return empty, err
	}
	target, _, err := exactJarvisDraftTarget(ctx, tx, p, d.requestedTarget, access.Authorize)
	if err != nil && !(reason == "DRAFT_FORBIDDEN" && errors.Is(err, ErrJarvisAgentForbidden)) {
		return empty, err
	}
	now, err := jarvisActionDraftClock(ctx, tx, p)
	if err != nil {
		return empty, err
	}
	if err := checkJarvisDraftPlanning(d, now); err != nil {
		return empty, err
	}
	if err := transitionJarvisActionDraft(ctx, tx, &d, p.UserID, state, reason); err != nil {
		return empty, err
	}
	d.Target = target
	return d, tx.Commit()
}

func jarvisDraftTargetReady(t JarvisActionDraftTarget) bool {
	enrollmentID, err := strconv.ParseInt(t.EnrollmentID, 10, 64)
	return t.ReadyForReboot && err == nil && enrollmentID > 0 && !t.EnrollmentGeneration.IsZero() &&
		t.DisplayName != "" && len(t.DisplayName) <= 800 && t.Platform != "" && len(t.Platform) <= 32 &&
		t.ProjectID != "" && len(t.ProjectID) <= 64 && setupHex(t.OrgNodeID, 64)
}

func (s *PGStore) FreezeJarvisActionDraft(ctx context.Context, access JarvisActionDraftAccess, threadID, draftID string) (JarvisActionDraft, error) {
	var empty JarvisActionDraft
	if !canonicalAccountUUID(draftID) {
		return empty, ErrJarvisAgentInvalid
	}
	tx, p, _, archived, err := s.openJarvisActionDraft(ctx, access, threadID, true)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	if archived {
		return empty, ErrJarvisDraftStale
	}
	d, err := readJarvisActionDraft(ctx, tx, p, threadID, draftID, true, false)
	if err != nil {
		return empty, err
	}
	target, authority, err := exactJarvisDraftTarget(ctx, tx, p, d.requestedTarget, access.Authorize)
	if err != nil {
		return empty, err
	}
	var superseded JarvisActionDraft
	if d.supersedesID != "" {
		superseded, err = readJarvisActionDraft(ctx, tx, p, threadID, d.supersedesID, true, false)
		if err != nil {
			return empty, err
		}
		if _, _, err := exactJarvisDraftTarget(ctx, tx, p, superseded.requestedTarget, access.Authorize); err != nil {
			return empty, obscureJarvisDraft(err)
		}
	}
	t0, err := jarvisActionDraftClock(ctx, tx, p)
	if err != nil {
		return empty, err
	}
	if err := checkJarvisDraftPlanning(d, t0); err != nil {
		return empty, err
	}
	d.Target = target
	if access.ExpectedReservationAuthority != nil && authority != *access.ExpectedReservationAuthority {
		if err := transitionJarvisActionDraft(ctx, tx, &d, p.UserID, "REJECTED", "DRAFT_STALE"); err != nil {
			return empty, err
		}
		if err := tx.Commit(); err != nil {
			return empty, err
		}
		return d, ErrJarvisDraftStale
	}
	ready, err := jarvisDraftPreviewReady(ctx, tx, access, target, t0)
	if err != nil {
		return empty, err
	}
	if !ready {
		if err := transitionJarvisActionDraft(ctx, tx, &d, p.UserID, "REJECTED", "DEVICE_NOT_READY"); err != nil {
			return empty, err
		}
		if err := tx.Commit(); err != nil {
			return empty, err
		}
		return d, ErrJarvisDraftDeviceNotReady
	}
	if superseded.ID != "" {
		if superseded.State != jarvisDraftDrafted || !t0.Before(superseded.ExpiresAt) {
			if err := transitionJarvisActionDraft(ctx, tx, &d, p.UserID, "REJECTED", "DRAFT_STALE"); err != nil {
				return empty, err
			}
			if err := tx.Commit(); err != nil {
				return empty, err
			}
			return d, ErrJarvisDraftStale
		}
		if err := transitionJarvisActionDraft(ctx, tx, &superseded, p.UserID, "SUPERSEDED", "SUPERSEDED"); err != nil {
			return empty, err
		}
	}
	if err := freezeJarvisDraftOriginals(&d, t0); err != nil {
		return empty, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.action_draft_targets(draft_id,ordinal,device_id,display_name,
		platform,project_id,org_node_id,enrollment_id,enrollment_generation) VALUES($1,1,$2,$3,$4,$5,$6,$7,$8)`,
		d.ID, target.DeviceID, target.DisplayName, target.Platform, target.ProjectID,
		target.OrgNodeID, target.EnrollmentID, target.EnrollmentGeneration)
	if err != nil {
		return empty, err
	}
	var frozen bool
	err = tx.QueryRowContext(ctx, `SELECT jarvis.freeze_action_draft($1,$2,$3,$4,$5,$6)`, d.ID, p.SessionID,
		d.FrozenAt, d.Snapshot, d.Proposal, authority[:]).Scan(&frozen)
	if err != nil {
		return empty, err
	}
	if !frozen {
		return empty, ErrJarvisDraftStale
	}
	d.AuthoritySHA256 = hex.EncodeToString(authority[:])
	d.State, d.Revision = jarvisDraftDrafted, d.Revision+1
	if err := appendJarvisActionDraftEvent(ctx, tx, d, p.UserID, jarvisDraftPlanning, "FROZEN"); err != nil {
		return empty, err
	}
	if err := projectJarvisDraftActions(ctx, tx, access, p, &d, authority, archived); err != nil {
		return empty, err
	}
	return d, tx.Commit()
}

func freezeJarvisDraftOriginals(d *JarvisActionDraft, t0 time.Time) error {
	d.FrozenAt = t0.UTC().Truncate(time.Microsecond)
	d.ExpiresAt, d.ProposalExpiresAt = d.FrozenAt.Add(5*time.Minute), d.FrozenAt.Add(7*time.Minute)
	return encodeJarvisDraftOriginals(d)
}

func encodeJarvisDraftOriginals(d *JarvisActionDraft) error {
	proposal := JarvisRecoveryProposal{
		ID: uuid.NewString(), DeviceID: d.Target.DeviceID, Action: JarvisRecoveryReboot,
		Reason: "Operator-confirmed Jarvis action draft", Expires: d.ProposalExpiresAt,
		EvidenceRefs: []string{"jarvis:action-draft:" + d.ID},
	}
	var err error
	d.Proposal, err = encodeJarvisRecoveryProposal(proposal)
	if err != nil {
		return err
	}
	d.ProposalSHA256 = jarvisDigest(d.Proposal)
	d.Snapshot, err = json.Marshal(jarvisActionDraftPreview{
		SchemaVersion: d.SchemaVersion, DraftID: d.ID, Action: d.Action, Risk: d.Risk, Target: d.Target,
		FrozenAt: d.FrozenAt, ExpiresAt: d.ExpiresAt, ProposalExpiresAt: d.ProposalExpiresAt,
		Proposal: d.Proposal, ProposalSHA256: d.ProposalSHA256,
		Impact:         "The selected device may restart and be temporarily unavailable.",
		StopConditions: []string{"Authorization or target readiness changes", "Confirmation deadline passes"},
		Reconciliation: "Read the recovery record and verify signed device health after handoff.",
	})
	if err != nil {
		return err
	}
	d.SnapshotSHA256 = jarvisDigest(d.Snapshot)
	return nil
}

func (s *PGStore) GetJarvisActionDraft(ctx context.Context, access JarvisActionDraftAccess, threadID, draftID string) (JarvisActionDraft, error) {
	var empty JarvisActionDraft
	if !canonicalAccountUUID(draftID) {
		return empty, ErrJarvisAgentInvalid
	}
	tx, p, _, archived, err := s.openJarvisActionDraft(ctx, access, threadID, false)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	d, err := readJarvisActionDraft(ctx, tx, p, threadID, draftID, false, false)
	if err != nil {
		return empty, err
	}
	target, authority, err := exactJarvisDraftTarget(ctx, tx, p, d.requestedTarget, access.Authorize)
	if err != nil {
		return empty, obscureJarvisDraft(err)
	}
	now, err := jarvisActionDraftClock(ctx, tx, p)
	if err != nil {
		return empty, err
	}
	projectJarvisDraftState(&d, target, now)
	if err := projectJarvisDraftDispatch(ctx, tx, &d); err != nil {
		return empty, err
	}
	if err := projectJarvisDraftActions(ctx, tx, access, p, &d, authority, archived); err != nil {
		return empty, err
	}
	if d.OperationRequestID != "" {
		d.AllowedActions = nil
	}
	return d, tx.Commit()
}

func (s *PGStore) ListJarvisActionDrafts(ctx context.Context, access JarvisActionDraftAccess, threadID string) ([]JarvisActionDraft, error) {
	tx, p, _, archived, err := s.openJarvisActionDraft(ctx, access, threadID, false)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	query, args := jarvisActionDraftSelect(false)+" WHERE d.thread_id=$1", []any{threadID}
	if access.Admit != nil {
		query, args, err = jarvisDraftCollectionScope(ctx, tx, p, RBACActionDraftRead, "d.requested_target_id", query, args)
		if err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, query+" ORDER BY d.created_at DESC,d.id DESC LIMIT 100", args...)
	if err != nil {
		return nil, err
	}
	items := []JarvisActionDraft{}
	for rows.Next() {
		d, err := scanJarvisActionDraft(rows, p)
		if err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := items[:0]
	for _, d := range items {
		target, authority, err := exactJarvisDraftTarget(ctx, tx, p, d.requestedTarget, access.Authorize)
		if errors.Is(err, ErrJarvisAgentForbidden) || errors.Is(err, ErrJarvisAgentNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		now, err := jarvisActionDraftClock(ctx, tx, p)
		if err != nil {
			return nil, err
		}
		projectJarvisDraftState(&d, target, now)
		if err := projectJarvisDraftDispatch(ctx, tx, &d); err != nil {
			return nil, err
		}
		if err := projectJarvisDraftActions(ctx, tx, access, p, &d, authority, archived); err != nil {
			return nil, err
		}
		if d.OperationRequestID != "" {
			d.AllowedActions = nil
		}
		out = append(out, d)
	}
	if _, err := jarvisActionDraftClock(ctx, tx, p); err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

// VerifyJarvisActionDraft guards original-byte reads and confirmation checks.
// Verification never writes to a domain queue.
func (s *PGStore) VerifyJarvisActionDraft(ctx context.Context, access JarvisActionDraftAccess, threadID, draftID string,
	check func(JarvisActionDraft, time.Time) error,
) (JarvisActionDraft, error) {
	var empty JarvisActionDraft
	if !canonicalAccountUUID(draftID) || check == nil {
		return empty, ErrJarvisAgentInvalid
	}
	tx, p, _, archived, err := s.openJarvisActionDraft(ctx, access, threadID, true)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	d, err := readJarvisActionDraft(ctx, tx, p, threadID, draftID, true, true)
	if err != nil {
		return empty, err
	}
	target, authority, authErr := exactJarvisDraftTarget(ctx, tx, p, d.requestedTarget, access.Authorize)
	if authErr != nil {
		if d.SameSession && d.State == jarvisDraftDrafted &&
			(errors.Is(authErr, ErrJarvisAgentForbidden) || errors.Is(authErr, ErrJarvisAgentNotFound)) {
			now, err := jarvisActionDraftClock(ctx, tx, p)
			if err != nil {
				return empty, err
			}
			if jarvisDraftHasExpired(d, now) {
				err = transitionJarvisActionDraft(ctx, tx, &d, p.UserID, jarvisDraftExpired, "DRAFT_EXPIRED")
			} else {
				err = invalidateJarvisDraft(ctx, tx, &d, p.UserID, "DRAFT_FORBIDDEN")
			}
			if err != nil {
				return empty, err
			}
			if err := tx.Commit(); err != nil {
				return empty, err
			}
		}
		return empty, obscureJarvisDraft(authErr)
	}
	if !d.SameSession {
		return empty, ErrJarvisDraftSession
	}
	now, err := jarvisActionDraftClock(ctx, tx, p)
	if err != nil {
		return empty, err
	}
	if d.State == jarvisDraftExpired || jarvisDraftHasExpired(d, now) {
		if d.State == jarvisDraftDrafted || d.State == jarvisDraftPlanning || d.State == "AWAITING_APPROVAL" {
			if err := transitionJarvisActionDraft(ctx, tx, &d, p.UserID, jarvisDraftExpired, "DRAFT_EXPIRED"); err != nil {
				return empty, err
			}
			if err := tx.Commit(); err != nil {
				return empty, err
			}
		}
		return empty, ErrJarvisDraftExpired
	}
	if d.State == "DISPATCHED" || d.State == "UNKNOWN_NEEDS_RECONCILE" || d.State == "SETTLED" {
		return empty, ErrJarvisDraftUsed
	}
	if archived || d.State != jarvisDraftDrafted {
		if d.ReasonCode == "DEVICE_NOT_READY" {
			return empty, ErrJarvisDraftDeviceNotReady
		}
		return empty, ErrJarvisDraftStale
	}
	ready, err := jarvisDraftPreviewReady(ctx, tx, access, target, now)
	if err != nil {
		return empty, err
	}
	if !ready || !jarvisDraftSameFrozenTarget(d.Target, target) || d.AuthoritySHA256 != hex.EncodeToString(authority[:]) || !validJarvisActionDraftOriginals(d) {
		result, reason := ErrJarvisDraftStale, "DRAFT_STALE"
		if !ready {
			result, reason = ErrJarvisDraftDeviceNotReady, "DEVICE_NOT_READY"
		}
		if err := invalidateJarvisDraft(ctx, tx, &d, p.UserID, reason); err != nil {
			return empty, err
		}
		if err := tx.Commit(); err != nil {
			return empty, err
		}
		return empty, result
	}
	if err := check(d, now); err != nil {
		return empty, err
	}
	return d, tx.Commit()
}

func invalidateJarvisDraft(ctx context.Context, tx *sql.Tx, d *JarvisActionDraft, actor, reason string) error {
	// Record the two state-machine edges in one transaction. No confirming
	// state is ever externally visible and no handoff is attempted.
	if err := transitionJarvisActionDraft(ctx, tx, d, actor, "CONFIRMING", "REVALIDATING"); err != nil {
		return err
	}
	return transitionJarvisActionDraft(ctx, tx, d, actor, "REJECTED", reason)
}

func jarvisDraftSameFrozenTarget(frozen, current JarvisActionDraftTarget) bool {
	frozen.ReadyForReboot, current.ReadyForReboot = false, false
	frozen.EnrollmentGeneration, current.EnrollmentGeneration = frozen.EnrollmentGeneration.UTC(), current.EnrollmentGeneration.UTC()
	return frozen == current
}

func validJarvisActionDraftOriginals(d JarvisActionDraft) bool {
	var proposal JarvisRecoveryProposal
	var snapshot jarvisActionDraftPreview
	return d.SnapshotSHA256 == jarvisDigest(d.Snapshot) && d.ProposalSHA256 == jarvisDigest(d.Proposal) &&
		json.Unmarshal(d.Snapshot, &snapshot) == nil && json.Unmarshal(d.Proposal, &proposal) == nil &&
		snapshot.SchemaVersion == d.SchemaVersion && snapshot.DraftID == d.ID && snapshot.Action == d.Action &&
		snapshot.Risk == d.Risk && jarvisDraftSameFrozenTarget(snapshot.Target, d.Target) && !snapshot.Parameters.Force &&
		snapshot.FrozenAt.Equal(d.FrozenAt) && snapshot.ExpiresAt.Equal(d.ExpiresAt) &&
		snapshot.ProposalExpiresAt.Equal(d.ProposalExpiresAt) && snapshot.ProposalSHA256 == d.ProposalSHA256 &&
		string(snapshot.Proposal) == string(d.Proposal) && canonicalAccountUUID(proposal.ID) &&
		proposal.DeviceID == d.Target.DeviceID && proposal.Action == JarvisRecoveryReboot && proposal.Expires.Equal(d.ProposalExpiresAt)
}

func (s *PGStore) CancelJarvisActionDraft(ctx context.Context, access JarvisActionDraftAccess,
	threadID, draftID, key string, expected int64,
) (JarvisActionDraft, error) {
	var empty JarvisActionDraft
	if !canonicalAccountUUID(draftID) || len(key) == 0 || len(key) > 128 || expected < 1 ||
		strings.ContainsFunc(key, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return empty, ErrJarvisAgentInvalid
	}
	tx, p, _, archived, err := s.openJarvisActionDraft(ctx, access, threadID, true)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	d, err := readJarvisActionDraft(ctx, tx, p, threadID, draftID, true, false)
	if err != nil {
		return empty, err
	}
	target, _, err := exactJarvisDraftTarget(ctx, tx, p, d.requestedTarget, access.Authorize)
	if err != nil {
		return empty, obscureJarvisDraft(err)
	}
	now, err := jarvisActionDraftClock(ctx, tx, p)
	if err != nil {
		return empty, err
	}
	digest := sha256.Sum256([]byte("jarvis-action-draft-cancel-v1/" + draftID + "/" + strconv.FormatInt(expected, 10)))
	var oldDigest []byte
	err = tx.QueryRowContext(ctx, `SELECT request_sha256 FROM jarvis.action_draft_receipts
		WHERE draft_id=$1 AND operation='cancel' AND actor_generation=$2 AND idempotency_key=$3`,
		draftID, p.Generation, key).Scan(&oldDigest)
	if err == nil {
		if !bytes.Equal(oldDigest, digest[:]) {
			return empty, ErrJarvisDraftIdempotency
		}
		projectJarvisDraftState(&d, target, now)
		return d, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return empty, err
	}
	if jarvisDraftHasExpired(d, now) {
		return empty, ErrJarvisDraftExpired
	}
	switch d.State {
	case "CONFIRMING", "DISPATCHED", "UNKNOWN_NEEDS_RECONCILE", "SETTLED":
		return empty, ErrJarvisDraftUsed
	case jarvisDraftPlanning, jarvisDraftDrafted, "AWAITING_APPROVAL":
	default:
		return empty, ErrJarvisDraftStale
	}
	if archived || d.Revision != expected {
		return empty, ErrJarvisDraftStale
	}
	if err := transitionJarvisActionDraft(ctx, tx, &d, p.UserID, "CANCELLED", "CANCELLED"); err != nil {
		return empty, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jarvis.action_draft_receipts
		(draft_id,operation,actor_generation,idempotency_key,request_sha256,result_revision,code,action)
		VALUES($1,'cancel',$2,$3,$4,$5,'CANCELLED',$6)`, d.ID, p.Generation, key, digest[:], d.Revision, d.Action)
	if err != nil {
		return empty, err
	}
	projectJarvisDraftState(&d, target, now)
	return d, tx.Commit()
}

// ExpireJarvisActionDrafts releases expired planning or preview work under the
// thread lock. Draft rows (including after_ordinal) and audit remain durable.
func (s *PGStore) ExpireJarvisActionDrafts(ctx context.Context, limit int) (int, error) {
	if limit < 1 || limit > 100 {
		return 0, ErrJarvisAgentInvalid
	}
	tx, err := beginJarvisActionDraftTx(ctx, s.db)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	const expired = `((d.state='PLANNING' AND d.planning_expires_at<=clock_timestamp())
		OR (d.state IN ('DRAFTED','AWAITING_APPROVAL') AND d.expires_at<=clock_timestamp()))`
	// Take thread locks before any draft lock, matching cancellation,
	// reservation, and thread archival.
	threadIDs, err := lockJarvisDraftMaintenanceThreads(ctx, tx,
		`FROM jarvis.action_drafts d WHERE d.thread_id=t.id AND `+expired, limit)
	if err != nil {
		return 0, err
	}
	expiredCount := 0
	for _, id := range threadIDs {
		rows, err := tx.QueryContext(ctx, jarvisActionDraftSelect(false)+
			" WHERE d.thread_id=$1 AND "+expired+" ORDER BY d.id LIMIT $2 FOR UPDATE OF d SKIP LOCKED",
			id, limit-expiredCount)
		if err != nil {
			return 0, err
		}
		var drafts []JarvisActionDraft
		for rows.Next() {
			d, err := scanJarvisActionDraft(rows, JarvisActionDraftPrincipal{})
			if err != nil {
				rows.Close()
				return 0, err
			}
			drafts = append(drafts, d)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, err
		}
		for _, d := range drafts {
			if err := transitionJarvisActionDraft(ctx, tx, &d, "", jarvisDraftExpired, "DRAFT_EXPIRED"); err != nil {
				return 0, err
			}
			expiredCount++
		}
		if expiredCount == limit {
			break
		}
	}
	return expiredCount, tx.Commit()
}
