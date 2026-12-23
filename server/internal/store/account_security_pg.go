package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/authbarrier"
)

const activeOrdinaryAccountToken = `credential_version = 1 AND share_scope IS NULL
	AND revoked_at IS NULL AND expires_at > statement_timestamp()`

// CreateHumanLoginToken closes the login/password-change race: bcrypt was
// already checked without row locks, so issuance must compare that very hash
// while holding the same user lock used by password changes.
func (s *PGStore) CreateHumanLoginToken(ctx context.Context, token AuthToken, verifiedPasswordHash string) error {
	if err := validateHumanLoginToken(token); err != nil {
		return err
	}
	defer authbarrier.BeginMutation()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	currentHash, err := accountLockHumanUser(ctx, tx, token.UserID)
	if errors.Is(err, ErrAuthTokenNotFound) {
		return ErrPasswordStateChanged
	}
	if err != nil {
		return err
	}
	if verifiedPasswordHash == "" || currentHash != verifiedPasswordHash {
		return ErrPasswordStateChanged
	}
	if _, err := accountInsertHumanSession(ctx, tx, token); err != nil {
		return err
	}
	return tx.Commit()
}

func accountLockHumanUser(ctx context.Context, tx *sql.Tx, userID string) (string, error) {
	var hash string
	err := tx.QueryRowContext(ctx, `SELECT password_hash FROM iam.users
		WHERE id = $1 AND principal_kind = 'human' AND rbac_disabled_at IS NULL FOR UPDATE`, userID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAuthTokenNotFound
	}
	return hash, err
}

// The initial token lookup is read-only and is used only to discover which
// user row to lock. It grants no authority until the caller locks/rechecks
// the token after the user row.
func accountLockActor(ctx context.Context, tx *sql.Tx, tokenHash, action string) (PasswordChangeSnapshot, error) {
	var snapshot PasswordChangeSnapshot
	err := tx.QueryRowContext(ctx, `SELECT user_id FROM iam.auth_tokens WHERE token_hash = $1`, tokenHash).Scan(&snapshot.UserID)
	if errors.Is(err, sql.ErrNoRows) {
		return PasswordChangeSnapshot{}, ErrAuthTokenNotFound
	}
	if err != nil {
		return PasswordChangeSnapshot{}, err
	}
	snapshot.PasswordHash, err = accountLockHumanUser(ctx, tx, snapshot.UserID)
	if err != nil {
		return snapshot, err
	}
	authority, err := ReadRBACActionAuthorityTx(ctx, tx, snapshot.UserID, action, nil)
	if err == nil && !authority.Allowed {
		err = ErrAuthTokenNotFound
	}
	return snapshot, err
}

func accountLockTokens(ctx context.Context, tx *sql.Tx, userID, actorDigest string, targetID string, all bool) error {
	// Lock in digest order before discriminating actor/target validity. NONE of
	// these digests leave this transaction. Locks on already-invalid rows are
	// unnecessary, and validity is always re-evaluated in the next statement.
	rows, err := tx.QueryContext(ctx, `SELECT token_hash FROM iam.auth_tokens
		WHERE user_id = $1 AND `+activeOrdinaryAccountToken+`
		AND ($4 OR token_hash = $2 OR session_id = NULLIF($3, '')::uuid)
		ORDER BY token_hash FOR UPDATE`, userID, actorDigest, targetID, all)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		// Drain the row-locking statement, even when it returned no rows.
	}
	return rows.Err()
}

func accountCurrentSession(ctx context.Context, tx *sql.Tx, userID, tokenHash string) (string, error) {
	var id sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT session_id::text FROM iam.auth_tokens
		WHERE token_hash = $1 AND user_id = $2 AND `+activeOrdinaryAccountToken+`
		AND (session_kind IN ('browser', 'legacy_human') OR session_kind IS NULL)`,
		tokenHash, userID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrAuthTokenNotFound
	}
	return id.String, err
}

func accountInsertHumanSession(ctx context.Context, tx *sql.Tx, t AuthToken) (string, error) {
	var id string
	err := tx.QueryRowContext(ctx, `INSERT INTO iam.auth_tokens
		(token_hash, user_id, created_at, expires_at, credential_version, session_id,
		 session_kind, client_summary, client_ip_prefix, last_seen_at)
		VALUES ($1, $2, statement_timestamp(), $3, 1, gen_random_uuid(), $4,
		        NULLIF($5, ''), NULLIF($6, '')::inet, statement_timestamp())
		RETURNING session_id::text`, t.TokenHash, t.UserID, t.ExpiresAt, t.SessionKind,
		t.ClientSummary, t.ClientIPPrefix).Scan(&id)
	return id, err
}

func (s *PGStore) ReservePasswordChange(ctx context.Context, tokenHash string) (PasswordChangeSnapshot, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return PasswordChangeSnapshot{}, err
	}
	defer tx.Rollback()
	snapshot, err := accountLockActor(ctx, tx, tokenHash, "account.password.change")
	if err != nil {
		return PasswordChangeSnapshot{}, err
	}
	if err := accountLockTokens(ctx, tx, snapshot.UserID, tokenHash, "", false); err != nil {
		return PasswordChangeSnapshot{}, err
	}
	if _, err := accountCurrentSession(ctx, tx, snapshot.UserID, tokenHash); err != nil {
		return PasswordChangeSnapshot{}, err
	}
	var w passwordAttemptWindow
	err = tx.QueryRowContext(ctx, `SELECT window_started_at, attempts FROM iam.account_security_rate_limits
		WHERE user_id = $1 FOR UPDATE`, snapshot.UserID).Scan(&w.started, &w.count)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return PasswordChangeSnapshot{}, err
	}
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT statement_timestamp()`).Scan(&now); err != nil {
		return PasswordChangeSnapshot{}, err
	}
	if w.count == 0 || !now.Before(w.started.Add(passwordAttemptPeriod)) {
		w = passwordAttemptWindow{started: now}
	}
	if w.count >= passwordAttemptLimit {
		return PasswordChangeSnapshot{}, &PasswordRateLimitError{RetryAfter: w.started.Add(passwordAttemptPeriod).Sub(now)}
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO iam.account_security_rate_limits (user_id, window_started_at, attempts)
		VALUES ($1, $2, $3) ON CONFLICT (user_id) DO UPDATE
		SET window_started_at = EXCLUDED.window_started_at, attempts = EXCLUDED.attempts`,
		snapshot.UserID, w.started, w.count+1)
	if err != nil {
		return PasswordChangeSnapshot{}, err
	}
	if err := tx.Commit(); err != nil {
		return PasswordChangeSnapshot{}, err
	}
	return snapshot, nil
}

func (s *PGStore) RecordPasswordRejection(ctx context.Context, tokenHash string, snapshot PasswordChangeSnapshot, requestID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	actor, err := accountLockActor(ctx, tx, tokenHash, "account.password.change")
	if err != nil {
		return err
	}
	if actor.UserID != snapshot.UserID {
		return ErrAuthTokenNotFound
	}
	if err := accountLockTokens(ctx, tx, actor.UserID, tokenHash, "", false); err != nil {
		return err
	}
	currentID, err := accountCurrentSession(ctx, tx, actor.UserID, tokenHash)
	if err != nil {
		return err
	}
	if actor.PasswordHash != snapshot.PasswordHash {
		return ErrPasswordStateChanged
	}
	if err := accountAppendAudit(ctx, tx, accountSecurityAudit{
		userID: actor.UserID, action: "password_rejected", outcome: "rejected",
		sourceSessionID: currentID, requestID: requestID,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PGStore) ChangeOwnPassword(ctx context.Context, tokenHash string, snapshot PasswordChangeSnapshot, newPasswordHash string, replacement AuthToken, requestID string) (int, error) {
	if replacement.SessionKind != AuthSessionBrowser || replacement.UserID != snapshot.UserID ||
		replacement.TokenHash == tokenHash || newPasswordHash == "" {
		return 0, errors.New("invalid account password replacement")
	}
	if err := validateHumanLoginToken(replacement); err != nil {
		return 0, err
	}
	defer authbarrier.BeginMutation()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	actor, err := accountLockActor(ctx, tx, tokenHash, "account.password.change")
	if err != nil {
		return 0, err
	}
	if actor.UserID != snapshot.UserID {
		return 0, ErrAuthTokenNotFound
	}
	if err := accountLockTokens(ctx, tx, actor.UserID, tokenHash, "", true); err != nil {
		return 0, err
	}
	currentID, err := accountCurrentSession(ctx, tx, actor.UserID, tokenHash)
	if err != nil {
		return 0, err
	}
	if actor.PasswordHash != snapshot.PasswordHash {
		return 0, ErrPasswordStateChanged
	}
	if _, err := tx.ExecContext(ctx, `UPDATE iam.users SET password_hash = $2 WHERE id = $1`, actor.UserID, newPasswordHash); err != nil {
		return 0, err
	}
	// In a single snapshot and clock, revoke tracked sessions (including the
	// current browser), and physically remove any just-issued legacy NULL-ID
	// sessions. Count only other sessions; rotation is reported separately.
	var revoked int
	err = tx.QueryRowContext(ctx, `WITH soft AS (
		UPDATE iam.auth_tokens
		SET revoked_at = statement_timestamp(), expires_at = LEAST(expires_at, statement_timestamp())
		WHERE user_id = $1 AND session_id IS NOT NULL AND `+activeOrdinaryAccountToken+`
		RETURNING token_hash
	), legacy AS (
		DELETE FROM iam.auth_tokens WHERE user_id = $1 AND session_id IS NULL AND `+activeOrdinaryAccountToken+`
		RETURNING token_hash
	)
	SELECT (SELECT count(*) FROM soft WHERE token_hash <> $2)
	     + (SELECT count(*) FROM legacy WHERE token_hash <> $2)`, actor.UserID, tokenHash).Scan(&revoked)
	if err != nil {
		return 0, err
	}
	replacementID, err := accountInsertHumanSession(ctx, tx, replacement)
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM iam.account_security_rate_limits WHERE user_id = $1`, actor.UserID); err != nil {
		return 0, err
	}
	if err := accountAppendAudit(ctx, tx, accountSecurityAudit{
		userID: actor.UserID, action: "password_changed", outcome: "succeeded", sourceSessionID: currentID,
		targetSessionID: replacementID, revokedCount: &revoked, requestID: requestID,
	}); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return revoked, nil
}

func (s *PGStore) ListOwnSessions(ctx context.Context, tokenHash string, page, pageSize int) (AccountSessionPage, error) {
	offset, err := accountSessionOffset(page, pageSize)
	if err != nil {
		return AccountSessionPage{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return AccountSessionPage{}, err
	}
	defer tx.Rollback()
	var userID string
	err = tx.QueryRowContext(ctx, `SELECT user_id FROM iam.auth_tokens WHERE token_hash=$1`, tokenHash).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrAuthTokenNotFound
	}
	if err != nil {
		return AccountSessionPage{}, err
	}
	authority, err := ReadRBACActionAuthorityTx(ctx, tx, userID, "account.session.read", nil)
	if err != nil {
		return AccountSessionPage{}, err
	}
	if !authority.Allowed {
		return AccountSessionPage{}, ErrAuthTokenNotFound
	}
	// Use one statement/snapshot for the actor, visibility, the time
	// cut-off, count and page, including when the requested page is empty.
	rows, err := tx.QueryContext(ctx, `WITH actor AS (
		SELECT t.user_id, t.session_id FROM iam.auth_tokens t JOIN iam.users u ON u.id = t.user_id
		WHERE t.token_hash = $1 AND u.principal_kind = 'human' AND u.rbac_disabled_at IS NULL AND `+activeOrdinaryAccountToken+`
		AND (t.session_kind IN ('browser', 'legacy_human') OR t.session_kind IS NULL)
	), active AS (
		SELECT t.session_id, t.session_kind, t.client_summary, t.client_ip_prefix,
		       t.created_at, t.last_seen_at, t.expires_at,
		       coalesce(t.session_id = actor.session_id, false) AS is_current
		FROM iam.auth_tokens t JOIN actor ON actor.user_id = t.user_id
		WHERE t.session_id IS NOT NULL AND `+activeOrdinaryAccountToken+`
	), picked AS (
		SELECT * FROM active ORDER BY is_current DESC, created_at DESC, session_id DESC LIMIT $2 OFFSET $3
	)
	SELECT actor.session_id::text, totals.total, p.session_id::text, p.session_kind, p.client_summary,
	       p.client_ip_prefix::text, p.created_at, p.last_seen_at, p.expires_at, p.is_current
	FROM actor CROSS JOIN (SELECT count(*) AS total FROM active) totals LEFT JOIN picked p ON true
	ORDER BY p.is_current DESC, p.created_at DESC, p.session_id DESC`, tokenHash, pageSize, offset)
	if err != nil {
		return AccountSessionPage{}, err
	}
	defer rows.Close()
	out := AccountSessionPage{Sessions: []AccountSession{}, Page: page, PageSize: pageSize}
	found := false
	for rows.Next() {
		found = true
		var actorID, id, kind, summary, prefix sql.NullString
		var created, seen, expires sql.NullTime
		var current sql.NullBool
		if err := rows.Scan(&actorID, &out.Total, &id, &kind, &summary, &prefix, &created, &seen, &expires, &current); err != nil {
			return AccountSessionPage{}, err
		}
		out.CurrentSessionID = actorID.String
		if !id.Valid {
			continue
		}
		entry := AccountSession{SessionID: id.String, Kind: kind.String, CreatedAt: created.Time.UTC(),
			ExpiresAt: expires.Time.UTC(), Current: current.Bool}
		if summary.Valid {
			entry.ClientSummary = &summary.String
		}
		if prefix.Valid {
			entry.ClientIPPrefix = &prefix.String
		}
		if seen.Valid {
			ts := seen.Time.UTC()
			entry.LastSeenAt = &ts
		}
		out.Sessions = append(out.Sessions, entry)
	}
	if err := rows.Err(); err != nil {
		return AccountSessionPage{}, err
	}
	if !found {
		return AccountSessionPage{}, ErrAuthTokenNotFound
	}
	return out, tx.Commit()
}

func (s *PGStore) RevokeOwnSession(ctx context.Context, tokenHash, sessionID, requestID string) error {
	if !canonicalAccountUUID(sessionID) {
		return ErrSessionNotFound
	}
	defer authbarrier.BeginMutation()()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	actor, err := accountLockActor(ctx, tx, tokenHash, "account.session.revoke")
	if err != nil {
		return err
	}
	if err := accountLockTokens(ctx, tx, actor.UserID, tokenHash, sessionID, false); err != nil {
		return err
	}
	currentID, err := accountCurrentSession(ctx, tx, actor.UserID, tokenHash)
	if err != nil {
		return err
	}
	if currentID == sessionID {
		return ErrCurrentSession
	}
	res, err := tx.ExecContext(ctx, `UPDATE iam.auth_tokens
		SET revoked_at = statement_timestamp(), expires_at = LEAST(expires_at, statement_timestamp())
		WHERE user_id = $1 AND session_id = $2::uuid AND `+activeOrdinaryAccountToken, actor.UserID, sessionID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrSessionNotFound
	}
	count := 1
	if err := accountAppendAudit(ctx, tx, accountSecurityAudit{
		userID: actor.UserID, action: "session_revoked", outcome: "succeeded",
		sourceSessionID: currentID, targetSessionID: sessionID, revokedCount: &count, requestID: requestID,
	}); err != nil {
		return err
	}
	return tx.Commit()
}

func accountAppendAudit(ctx context.Context, tx *sql.Tx, event accountSecurityAudit) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO iam.account_security_audit_events
		(actor_user_id, action, outcome, source_session_id, target_session_id, revoked_count, request_id)
		VALUES ($1, $2, $3, NULLIF($4, '')::uuid, NULLIF($5, '')::uuid, $6, NULLIF($7, '')::uuid)`,
		event.userID, event.action, event.outcome, event.sourceSessionID, event.targetSessionID,
		event.revokedCount, accountRequestID(event.requestID))
	return err
}

func (s *PGStore) TouchAccountSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE iam.auth_tokens AS t SET last_seen_at = statement_timestamp()
		FROM iam.users AS u WHERE u.id = t.user_id AND u.principal_kind = 'human' AND u.rbac_disabled_at IS NULL
		AND t.token_hash = $1 AND t.session_id IS NOT NULL AND `+activeOrdinaryAccountToken+`
		AND (t.last_seen_at IS NULL OR t.last_seen_at < statement_timestamp() - interval '5 minutes')`, tokenHash)
	return err
}
