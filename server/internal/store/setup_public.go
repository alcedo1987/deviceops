package store

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
)

const (
	setupSessionLifetime    = 2 * time.Hour
	setupCredentialLifetime = time.Hour
	setupPairLifetime       = 5 * time.Minute
	setupReportLifetime     = setupCredentialLifetime
	setupReadLifetime       = 30 * time.Minute
)

type setupBucket struct {
	dimension                 string
	digest                    []byte
	limit, requests, failures int
	window                    time.Time
	locked                    *time.Time
}

func setupClock(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var now time.Time
	err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now)
	return now, err
}

// Both dimensions are reserved even when one denies the attempt. The lock
// timestamp is not moved by requests received during the lock.
func (s *SetupStore) setupBuckets(ctx context.Context, tx *sql.Tx, ip, code string, now time.Time) ([2]setupBucket, time.Time, time.Duration, error) {
	if addr, err := netip.ParseAddr(ip); err == nil && addr.Zone() == "" {
		ip = addr.Unmap().String()
	} else {
		ip = "unavailable"
	}
	if code == "" {
		code = "malformed"
	}
	buckets := [2]setupBucket{
		{dimension: "ip", digest: setupMAC(s.sessionKey, "rate/ip", ip), limit: 20},
		{dimension: "code", digest: setupMAC(s.sessionKey, "rate/code", code), limit: 10},
	}
	// Keep the table bounded even when independent gateways see different IPs.
	// One budget-limited insert/expiry pass below is needed only for a new key.
	// A separate short reservation fence serializes bucket creation, not updates.
	var allocated int
	for i := range buckets {
		b := &buckets[i]
		var exists bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM fleet.setup_attempt_buckets WHERE dimension=$1 AND bucket_digest=$2)`,
			b.dimension, b.digest).Scan(&exists); err != nil {
			return buckets, now, 0, err
		}
		if !exists {
			allocated++
		}
	}
	if allocated > 0 {
		const setupRateAllocationLock = 0x44564f5053573241
		if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", int64(setupRateAllocationLock)); err != nil {
			return buckets, now, 0, err
		}
		var total int
		// Count at most the insertion ceiling instead of walking an
		// unbounded relation in case an old deployment left excess rows.
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM fleet.setup_attempt_buckets LIMIT 32768) b`).Scan(&total); err != nil {
			return buckets, now, 0, err
		}
		if total+allocated > 32768 {
			result, err := tx.ExecContext(ctx, `WITH expired AS (
				SELECT dimension,bucket_digest FROM fleet.setup_attempt_buckets
				WHERE touched_at<clock_timestamp()-INTERVAL '2 minutes'
				ORDER BY touched_at LIMIT 64 FOR UPDATE SKIP LOCKED)
				DELETE FROM fleet.setup_attempt_buckets b USING expired e
				WHERE b.dimension=e.dimension AND b.bucket_digest=e.bucket_digest`)
			if err != nil {
				return buckets, now, 0, err
			}
			deleted, err := result.RowsAffected()
			if err != nil {
				return buckets, now, 0, err
			}
			// If the table was above the limit before this process started,
			// continue refusing new keys until cleanup has reduced it.
			if total+allocated-int(deleted) > 32768 {
				return buckets, now, 30 * time.Second, nil
			}
		}
	}
	for i := range buckets {
		b := &buckets[i]
		if _, err := tx.ExecContext(ctx, `INSERT INTO fleet.setup_attempt_buckets(dimension,bucket_digest,window_started_at,request_count,
			consecutive_failures,touched_at) VALUES($1,$2,$3,0,0,$3)
			ON CONFLICT(dimension,bucket_digest) DO NOTHING`, b.dimension, b.digest, now); err != nil {
			return buckets, now, 0, err
		}
		if err := tx.QueryRowContext(ctx, `SELECT window_started_at,request_count,consecutive_failures,locked_until
			FROM fleet.setup_attempt_buckets WHERE dimension=$1 AND bucket_digest=$2 FOR UPDATE`, b.dimension, b.digest).
			Scan(&b.window, &b.requests, &b.failures, &b.locked); err != nil {
			return buckets, now, 0, err
		}
	}
	now, err := setupClock(ctx, tx)
	if err != nil {
		return buckets, now, 0, err
	}
	var retry time.Duration
	for i := range buckets {
		b := &buckets[i]
		if b.locked != nil && !now.Before(*b.locked) {
			b.locked = nil
			b.failures = 0
		}
		if !now.Before(b.window.Add(time.Minute)) {
			b.window = now
			b.requests = 0
		}
		if b.locked != nil {
			retry = max(retry, b.locked.Sub(now))
		}
		if b.requests >= b.limit {
			retry = max(retry, b.window.Add(time.Minute).Sub(now))
		}
		if b.requests < b.limit {
			b.requests++
		}
		if err := b.persist(ctx, tx, now); err != nil {
			return buckets, now, 0, err
		}
	}
	return buckets, now, retry, nil
}

func (b setupBucket) persist(ctx context.Context, tx *sql.Tx, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE fleet.setup_attempt_buckets SET window_started_at=$3,request_count=$4,
		consecutive_failures=$5,locked_until=$6,touched_at=$7 WHERE dimension=$1 AND bucket_digest=$2`,
		b.dimension, b.digest, b.window, b.requests, b.failures, b.locked, now)
	return err
}

func finishSetupAttempt(ctx context.Context, tx *sql.Tx, buckets [2]setupBucket, now time.Time, domainErr error) error {
	if domainErr != nil && !errors.Is(domainErr, ErrSetupUnavailable) && !errors.Is(domainErr, ErrSetupProcessed) {
		return domainErr
	}
	var lockout time.Duration
	for _, b := range buckets {
		if errors.Is(domainErr, ErrSetupUnavailable) {
			b.failures++
			if b.failures >= 5 {
				lockout = 30 * time.Second
				until := now.Add(lockout)
				b.locked = &until
			}
		} else {
			b.failures = 0
		}
		if err := b.persist(ctx, tx, now); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if lockout > 0 {
		return &SetupLimitError{RetryAfter: lockout}
	}
	return domainErr
}

func (s *SetupStore) matchSetupCode(ctx context.Context, tx *sql.Tx, normalized string) (storedSetupCode, error) {
	if normalized == "" {
		normalized = "malformed"
	}
	digests := make([][]byte, 0, len(s.peppers))
	for _, pepper := range s.peppers {
		digests = append(digests, setupMAC(pepper, "code", normalized))
	}
	rows, err := tx.QueryContext(ctx, "SELECT "+setupCodeColumns+" FROM fleet.setup_codes WHERE code_digest=ANY($1::bytea[]) LIMIT 2", pq.ByteaArray(digests))
	if err != nil {
		return storedSetupCode{}, err
	}
	defer rows.Close()
	var found storedSetupCode
	for rows.Next() {
		c, err := readSetupCode(rows)
		if err != nil {
			return c, err
		}
		if found.CodeID != "" {
			return c, ErrSetupUnavailable
		}
		pepper, ok := s.peppers[c.pepperID]
		if !ok || !hmac.Equal(setupMAC(pepper, "code", normalized), c.digest) {
			return c, ErrSetupUnavailable
		}
		found = c
	}
	if err := rows.Err(); err != nil {
		return found, err
	}
	if found.CodeID == "" {
		return found, ErrSetupUnavailable
	}
	return found, nil
}

func (s *SetupStore) Redeem(ctx context.Context, in SetupRedeem) (SetupSession, error) {
	tx, now, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return SetupSession{}, err
	}
	defer tx.Rollback()
	normalized := NormalizeSetupCode(in.Code)
	buckets, now, retry, err := s.setupBuckets(ctx, tx, in.PeerIP, normalized, now)
	if err != nil {
		return SetupSession{}, err
	}
	if retry > 0 {
		if err = tx.Commit(); err != nil {
			return SetupSession{}, err
		}
		return SetupSession{}, &SetupLimitError{RetryAfter: retry}
	}
	session, err := s.redeemTx(ctx, tx, in, normalized, now)
	err = finishSetupAttempt(ctx, tx, buckets, now, err)
	if err != nil {
		return SetupSession{}, err
	}
	return session, nil
}

func (s *SetupStore) redeemTx(ctx context.Context, tx *sql.Tx, in SetupRedeem, normalized string, now time.Time) (SetupSession, error) {
	code, err := s.matchSetupCode(ctx, tx, normalized)
	if err != nil {
		return SetupSession{}, err
	}
	if !setupUUID(in.RequestID) || !setupPlatform(in.Platform) {
		return SetupSession{}, ErrSetupUnavailable
	}
	_, issuerScope, err := setupIssuer(ctx, tx, code)
	if err != nil {
		return SetupSession{}, err
	}
	code, err = loadSetupCode(ctx, tx, code.CodeID, true)
	if err != nil {
		return SetupSession{}, err
	}
	if !setupCodeActive(code, now) {
		return SetupSession{}, ErrSetupUnavailable
	}
	requestSHA := setupRequestSHA(code.CodeID, in.Platform)
	// The INSERT has an outer unique constraint as a second fence for the
	// case where a request ID is concurrently used with different codes.
	var prior []byte
	err = tx.QueryRowContext(ctx, `SELECT redeem_request_sha256 FROM fleet.setup_install_sessions WHERE redeem_request_id=$1`, in.RequestID).Scan(&prior)
	if err == nil {
		if hmac.Equal(prior, requestSHA) {
			return SetupSession{}, ErrSetupProcessed
		}
		return SetupSession{}, ErrSetupUnavailable
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return SetupSession{}, err
	}
	if code.Used >= code.MaxUses {
		return SetupSession{}, ErrSetupUnavailable
	}
	kit, err := setupRevalidateKit(ctx, tx, code, in.Platform, issuerScope)
	if err != nil {
		return SetupSession{}, err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return SetupSession{}, err
	}
	out := SetupSession{SessionID: id.String(), Platform: in.Platform, Stage: "pull", BundleSHA256: kit.SHA256, Version: 1,
		CreatedAt: now, UpdatedAt: now, ExpiresAt: now.Add(setupSessionLifetime), Kit: &kit.SetupArtifact, OrgPath: code.OrgPath}
	res, err := tx.ExecContext(ctx, `INSERT INTO fleet.setup_install_sessions(install_session_id,redeem_request_id,redeem_request_sha256,
		code_id,platform,file_id,stage,created_at,updated_at,expires_at,credential_deadline)
		VALUES($1,$2,$3,$4,$5,$6,'pull',$7,$7,$8,$9) ON CONFLICT(redeem_request_id) DO NOTHING`,
		out.SessionID, in.RequestID, requestSHA, code.CodeID, in.Platform, kit.FileID, now, out.ExpiresAt, now.Add(setupCredentialLifetime))
	if err != nil {
		return SetupSession{}, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return SetupSession{}, err
	}
	if n != 1 {
		if err = tx.QueryRowContext(ctx, `SELECT redeem_request_sha256 FROM fleet.setup_install_sessions WHERE redeem_request_id=$1`, in.RequestID).Scan(&prior); err != nil {
			return SetupSession{}, err
		}
		if hmac.Equal(prior, requestSHA) {
			return SetupSession{}, ErrSetupProcessed
		}
		return SetupSession{}, ErrSetupUnavailable
	}
	if _, err = tx.ExecContext(ctx, `UPDATE fleet.setup_codes SET used=used+1,version=version+1 WHERE code_id=$1`, code.CodeID); err != nil {
		return SetupSession{}, err
	}
	out.ReadToken, err = s.issueSetupToken(ctx, tx, out.SessionID, "read", "", minTime(now.Add(setupReadLifetime), out.ExpiresAt))
	if err != nil {
		return SetupSession{}, err
	}
	if in.Platform == "android" {
		out.APKToken, err = s.issueSetupToken(ctx, tx, out.SessionID, "artifact", "", minTime(code.ExpiresAt, now.Add(setupPairLifetime)))
		if err == nil {
			out.PairingTicket, err = s.issueSetupToken(ctx, tx, out.SessionID, "android_pair", "", minTime(code.ExpiresAt, now.Add(setupPairLifetime)))
		}
	} else {
		out.HandoffToken, err = s.issueSetupToken(ctx, tx, out.SessionID, "handoff", "", minTime(code.ExpiresAt, now.Add(setupPairLifetime)))
	}
	if err != nil {
		return SetupSession{}, err
	}
	if err = setupAudit(ctx, tx, code.CodeID, out.SessionID, "", "redeemed", "ok", "", "pull", 1, now); err != nil {
		return SetupSession{}, err
	}
	return out, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (s *SetupStore) issueSetupToken(ctx context.Context, tx *sql.Tx, session, purpose, stage string, expiry time.Time) (string, error) {
	raw, err := GenerateDeviceToken()
	if err != nil {
		return "", err
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO fleet.setup_session_tokens(token_id,install_session_id,purpose,expected_stage,digest,expires_at)
		VALUES($1,$2,$3,NULLIF($4,''),$5,$6)`, id.String(), session, purpose, stage, s.setupTokenDigest(raw), expiry)
	if err != nil {
		return "", err
	}
	return raw, nil
}
func (s *SetupStore) setupTokenDigest(raw string) []byte {
	return setupMAC(s.sessionKey, "ticket", raw)
}

type storedSetupSession struct {
	SetupSession
	fileID, keyID      string
	credentialDeadline time.Time
	revoked            *time.Time
	enrollmentID       int64
}

func setupSessionCodeID(ctx context.Context, tx *sql.Tx, id string) (string, error) {
	if !setupUUID(id) {
		return "", ErrSetupUnavailable
	}
	var code string
	err := tx.QueryRowContext(ctx, `SELECT code_id::text FROM fleet.setup_install_sessions WHERE install_session_id=$1`, id).Scan(&code)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrSetupUnavailable
	}
	return code, err
}
func loadSetupSession(ctx context.Context, tx *sql.Tx, id string, lock bool) (storedSetupSession, error) {
	query := `SELECT s.install_session_id::text,s.code_id::text,s.platform,s.file_id::text,s.stage,s.version,
		s.created_at,s.updated_at,s.expires_at,s.credential_deadline,COALESCE(s.failure_code,''),
		COALESCE(s.device_id,''),COALESCE(s.enrollment_id,0),COALESCE(s.installer_key_id,''),
		s.approved_at,s.first_heartbeat_at,s.revoked_at,
		k.file_sha256 FROM fleet.setup_install_sessions s JOIN fleet.setup_code_kits k
		ON k.code_id=s.code_id AND k.platform=s.platform AND k.file_id=s.file_id
		WHERE s.install_session_id=$1`
	if lock {
		query += " FOR UPDATE OF s"
	}
	var v storedSetupSession
	err := tx.QueryRowContext(ctx, query, id).Scan(&v.SessionID, &v.CodeID, &v.Platform, &v.fileID, &v.Stage, &v.Version,
		&v.CreatedAt, &v.UpdatedAt, &v.ExpiresAt, &v.credentialDeadline, &v.FailureCode, &v.DeviceID, &v.enrollmentID, &v.keyID,
		&v.ApprovedAt, &v.FirstHeartbeatAt, &v.revoked, &v.BundleSHA256)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrSetupUnavailable
	}
	return v, err
}
func setupSessionOpen(v storedSetupSession, now time.Time) bool {
	return v.revoked == nil && v.Stage != "failed" && v.Stage != "complete" && now.Before(v.ExpiresAt)
}
func setupPublicProjection(v storedSetupSession) SetupSession {
	out := v.SetupSession
	out.CodeID, out.OrgNodeID, out.DeviceID, out.DeviceShortCode = "", "", "", ""
	out.OrgPath, out.Kit = nil, nil
	return out
}

type storedSetupToken struct {
	id                string
	consumed, revoked *time.Time
	expiry            time.Time
	receiptID         string
	receiptDigest     []byte
}

func (s *SetupStore) loadSetupToken(ctx context.Context, tx *sql.Tx, id, raw, purpose string, now time.Time, lock bool) (storedSetupToken, error) {
	if !setupHex(raw, 64) {
		return storedSetupToken{}, ErrSetupUnavailable
	}
	want := s.setupTokenDigest(raw)
	query := `SELECT token_id::text,digest,expires_at,consumed_at,revoked_at,COALESCE(receipt_event_id::text,''),receipt_sha256
		FROM fleet.setup_session_tokens WHERE install_session_id=$1 AND purpose=$2 AND digest=$3`
	if lock {
		query += " FOR UPDATE"
	}
	var t storedSetupToken
	var digest []byte
	err := tx.QueryRowContext(ctx, query, id, purpose, want).Scan(&t.id, &digest, &t.expiry, &t.consumed, &t.revoked, &t.receiptID, &t.receiptDigest)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrSetupUnavailable
	}
	if err != nil {
		return t, err
	}
	if !hmac.Equal(want, digest) || t.revoked != nil || !now.Before(t.expiry) {
		return t, ErrSetupUnavailable
	}
	return t, nil
}
func consumeSetupToken(ctx context.Context, tx *sql.Tx, t storedSetupToken, now time.Time, eventID string, digest []byte) error {
	if t.consumed != nil {
		return ErrSetupUnavailable
	}
	result, err := tx.ExecContext(ctx, `UPDATE fleet.setup_session_tokens SET consumed_at=$2,receipt_event_id=NULLIF($3,'')::uuid,
		receipt_sha256=$4 WHERE token_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL`, t.id, now, eventID, digest)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrSetupUnavailable
	}
	return nil
}

func (s *SetupStore) publicSessionForUpdate(ctx context.Context, tx *sql.Tx, id string, now time.Time) (storedSetupCode, storedSetupSession, OrganizationScope, error) {
	codeID, err := setupSessionCodeID(ctx, tx, id)
	if err != nil {
		return storedSetupCode{}, storedSetupSession{}, OrganizationScope{}, err
	}
	code, err := loadSetupCode(ctx, tx, codeID, false)
	if err != nil {
		return code, storedSetupSession{}, OrganizationScope{}, err
	}
	_, scope, err := setupIssuer(ctx, tx, code)
	if err != nil {
		return code, storedSetupSession{}, OrganizationScope{}, err
	}
	code, err = loadSetupCode(ctx, tx, codeID, true)
	if err != nil {
		return code, storedSetupSession{}, OrganizationScope{}, err
	}
	v, err := loadSetupSession(ctx, tx, id, true)
	if err != nil {
		return code, v, OrganizationScope{}, err
	}
	if !setupSessionOpen(v, now) || code.RevokedAt != nil {
		return code, v, OrganizationScope{}, ErrSetupUnavailable
	}
	return code, v, scope, nil
}

func (s *SetupStore) Handoff(ctx context.Context, id, raw string) (SetupHandoff, error) {
	tx, now, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return SetupHandoff{}, err
	}
	defer tx.Rollback()
	code, v, scope, err := s.publicSessionForUpdate(ctx, tx, id, now)
	if err != nil {
		return SetupHandoff{}, err
	}
	if v.Platform == "android" || !setupCodeActive(code, now) || v.Stage != "pull" || v.keyID != "" {
		return SetupHandoff{}, ErrSetupUnavailable
	}
	token, err := s.loadSetupToken(ctx, tx, id, raw, "handoff", now, true)
	if err != nil {
		return SetupHandoff{}, err
	}
	if _, err = setupRevalidateKit(ctx, tx, code, v.Platform, scope); err != nil {
		return SetupHandoff{}, err
	}
	out, err := s.setupInstallerMaterial(ctx, tx, v, code, token, now, false)
	if err != nil {
		return SetupHandoff{}, err
	}
	if err = tx.Commit(); err != nil {
		return SetupHandoff{}, err
	}
	return out, nil
}

func (s *SetupStore) Pair(ctx context.Context, in SetupPair) (SetupHandoff, error) {
	tx, now, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return SetupHandoff{}, err
	}
	defer tx.Rollback()
	normalized := NormalizeSetupCode(in.Code)
	buckets, now, retry, err := s.setupBuckets(ctx, tx, in.PeerIP, normalized, now)
	if err != nil {
		return SetupHandoff{}, err
	}
	if retry > 0 {
		if err = tx.Commit(); err != nil {
			return SetupHandoff{}, err
		}
		return SetupHandoff{}, &SetupLimitError{RetryAfter: retry}
	}
	out, err := s.pairTx(ctx, tx, in, normalized, now)
	if err = finishSetupAttempt(ctx, tx, buckets, now, err); err != nil {
		return SetupHandoff{}, err
	}
	return out, nil
}

func (s *SetupStore) pairTx(ctx context.Context, tx *sql.Tx, in SetupPair, normalized string, now time.Time) (SetupHandoff, error) {
	code, v, scope, err := s.publicSessionForUpdate(ctx, tx, in.SessionID, now)
	if err != nil {
		return SetupHandoff{}, err
	}
	if v.Platform != "android" || !setupCodeActive(code, now) || v.Stage != "pull" || v.keyID != "" ||
		normalized == "" || !setupHex(in.APKSHA256, 64) || !hmac.Equal([]byte(v.BundleSHA256), []byte(in.APKSHA256)) {
		return SetupHandoff{}, ErrSetupUnavailable
	}
	pepper, ok := s.peppers[code.pepperID]
	if !ok || !hmac.Equal(setupMAC(pepper, "code", normalized), code.digest) {
		return SetupHandoff{}, ErrSetupUnavailable
	}
	token, err := s.loadSetupToken(ctx, tx, v.SessionID, in.PairingTicket, "android_pair", now, true)
	if err != nil {
		return SetupHandoff{}, err
	}
	claimed, err := setupArtifactClaimed(ctx, tx, v.SessionID)
	if err != nil {
		return SetupHandoff{}, err
	}
	if !claimed {
		return SetupHandoff{}, ErrSetupUnavailable
	}
	if _, err = setupRevalidateKit(ctx, tx, code, v.Platform, scope); err != nil {
		return SetupHandoff{}, err
	}
	return s.setupInstallerMaterial(ctx, tx, v, code, token, now, true)
}

func setupArtifactClaimed(ctx context.Context, tx *sql.Tx, sessionID string) (bool, error) {
	var claimed bool
	err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fleet.setup_session_tokens
		WHERE install_session_id=$1 AND purpose='artifact' AND consumed_at IS NOT NULL AND revoked_at IS NULL)
		AND NOT EXISTS(SELECT 1 FROM fleet.setup_audit WHERE install_session_id=$1 AND event_type='artifact_transfer_failed')`,
		sessionID).Scan(&claimed)
	return claimed, err
}

func IsSetupInstallerKey(id string) bool { return strings.HasPrefix(strings.TrimSpace(id), "setup_") }
func (s *SetupStore) installerSecret(sessionID string) string {
	return fmtSetupHex(setupMAC(s.sessionKey, "installer", sessionID))
}

func (s *SetupStore) setupInstallerMaterial(ctx context.Context, tx *sql.Tx, v storedSetupSession, code storedSetupCode,
	token storedSetupToken, now time.Time, android bool) (SetupHandoff, error) {
	if !now.Before(v.credentialDeadline) {
		return SetupHandoff{}, ErrSetupUnavailable
	}
	if err := consumeSetupToken(ctx, tx, token, now, "", nil); err != nil {
		return SetupHandoff{}, err
	}
	out := SetupHandoff{SessionID: v.SessionID, Platform: v.Platform, BundleSHA256: v.BundleSHA256,
		InstallerKeyID: "setup_" + v.SessionID, InstallerKey: s.installerSecret(v.SessionID)}
	_, err := tx.ExecContext(ctx, `INSERT INTO fleet.enrollment_installer_keys(id,key_origin,secret_hash,secret_cipher,require_approval,
		max_enrollments,expires_at,revoked,created_by,created_at)
		VALUES($1,'setup_session',$2,NULL,$3,1,$4,true,$5,$6)`, out.InstallerKeyID,
		fmtSetupHex(setupMAC(s.sessionKey, "installer-placeholder", v.SessionID)), code.ApprovalMode != "auto", v.credentialDeadline, code.issuer, now)
	if err != nil {
		return SetupHandoff{}, err
	}
	event := "android_paired"
	if !android {
		event = "handoff_claimed"
		out.ArtifactToken, err = s.issueSetupToken(ctx, tx, v.SessionID, "artifact", "", minTime(v.credentialDeadline, now.Add(15*time.Minute)))
		if err != nil {
			return SetupHandoff{}, err
		}
	}
	expiry := minTime(v.credentialDeadline, now.Add(setupReportLifetime))
	out.VerifyToken, err = s.issueSetupToken(ctx, tx, v.SessionID, "report_verify", "verify", expiry)
	if err != nil {
		return SetupHandoff{}, err
	}
	out.InstallToken, err = s.issueSetupToken(ctx, tx, v.SessionID, "report_install", "install", expiry)
	if err != nil {
		return SetupHandoff{}, err
	}
	out.FailureToken, err = s.issueSetupToken(ctx, tx, v.SessionID, "report_failed", "failed", expiry)
	if err != nil {
		return SetupHandoff{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE fleet.setup_install_sessions SET installer_key_id=$2,version=version+1,updated_at=$3
		WHERE install_session_id=$1 AND installer_key_id IS NULL`, v.SessionID, out.InstallerKeyID, now); err != nil {
		return SetupHandoff{}, err
	}
	if err = setupAudit(ctx, tx, v.CodeID, v.SessionID, "", event, "ok", v.Stage, v.Stage, v.Version+1, now); err != nil {
		return SetupHandoff{}, err
	}
	return out, nil
}

func (s *SetupStore) ClaimArtifact(ctx context.Context, id, raw string) (SetupArtifact, error) {
	tx, now, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return SetupArtifact{}, err
	}
	defer tx.Rollback()
	code, v, scope, err := s.publicSessionForUpdate(ctx, tx, id, now)
	if err != nil {
		return SetupArtifact{}, err
	}
	if v.Stage != "pull" || v.Platform != "android" && v.keyID == "" {
		return SetupArtifact{}, ErrSetupUnavailable
	}
	token, err := s.loadSetupToken(ctx, tx, id, raw, "artifact", now, true)
	if err != nil {
		return SetupArtifact{}, err
	}
	kit, err := setupRevalidateKit(ctx, tx, code, v.Platform, scope)
	if err != nil {
		return SetupArtifact{}, err
	}
	if err = consumeSetupToken(ctx, tx, token, now, "", nil); err != nil {
		return SetupArtifact{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE fleet.setup_install_sessions SET version=version+1,updated_at=$2 WHERE install_session_id=$1`, id, now); err != nil {
		return SetupArtifact{}, err
	}
	if err = setupAudit(ctx, tx, v.CodeID, id, "", "artifact_claimed", "ok", v.Stage, v.Stage, v.Version+1, now); err != nil {
		return SetupArtifact{}, err
	}
	if err = tx.Commit(); err != nil {
		return SetupArtifact{}, err
	}
	return kit.SetupArtifact, nil
}

func (s *SetupStore) RecordArtifactTransfer(ctx context.Context, sessionID string, success bool) error {
	tx, now, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	codeID, err := setupSessionCodeID(ctx, tx, sessionID)
	if err != nil {
		return err
	}
	if _, err = loadSetupCode(ctx, tx, codeID, true); err != nil {
		return err
	}
	v, err := loadSetupSession(ctx, tx, sessionID, true)
	if err != nil {
		return err
	}
	var recorded bool
	if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM fleet.setup_audit WHERE install_session_id=$1
		AND event_type IN ('artifact_transferred','artifact_transfer_failed'))`, sessionID).Scan(&recorded); err != nil {
		return err
	}
	if recorded {
		return tx.Commit()
	}
	claimed, err := setupArtifactClaimed(ctx, tx, sessionID)
	if err != nil {
		return err
	}
	if !claimed {
		return ErrSetupUnavailable
	}
	event := "artifact_transfer_failed"
	if success {
		event = "artifact_transferred"
	}
	if _, err = tx.ExecContext(ctx, `UPDATE fleet.setup_install_sessions SET version=version+1,updated_at=$2 WHERE install_session_id=$1`, sessionID, now); err != nil {
		return err
	}
	if err = setupAudit(ctx, tx, v.CodeID, sessionID, "", event, "ok", v.Stage, v.Stage, v.Version+1, now); err != nil {
		return err
	}
	return tx.Commit()
}

func setupLoadEvents(ctx context.Context, tx *sql.Tx, sessionID string, after int64) ([]SetupEvent, error) {
	rows, err := tx.QueryContext(ctx, `SELECT event_id,event_type,detail_code,COALESCE(stage_before,''),COALESCE(stage_after,''),occurred_at
		FROM fleet.setup_audit WHERE install_session_id=$1 AND event_id>$2 ORDER BY event_id LIMIT 100`, sessionID, after)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]SetupEvent, 0)
	for rows.Next() {
		var e SetupEvent
		if err = rows.Scan(&e.EventID, &e.Type, &e.DetailCode, &e.StageBefore, &e.StageAfter, &e.OccurredAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *SetupStore) Status(ctx context.Context, id, raw string, after int64) (SetupSession, error) {
	if !setupUUID(id) || after < 0 {
		return SetupSession{}, ErrSetupUnavailable
	}
	tx, now, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return SetupSession{}, err
	}
	defer tx.Rollback()
	if _, err = s.loadSetupToken(ctx, tx, id, raw, "read", now, false); err != nil {
		return SetupSession{}, err
	}
	v, err := loadSetupSession(ctx, tx, id, false)
	if err != nil {
		return SetupSession{}, err
	}
	out := setupPublicProjection(v)
	out.Events, err = setupLoadEvents(ctx, tx, id, after)
	if err != nil {
		return SetupSession{}, err
	}
	if err = tx.Commit(); err != nil {
		return SetupSession{}, err
	}
	return out, nil
}

func setupFailureCode(raw string) string {
	code := strings.ToLower(raw)
	switch code {
	case "download_failed", "integrity_failed", "verify_failed", "install_failed", "start_failed", "timeout", "cancelled":
		return code
	default:
		return ""
	}
}

func (s *SetupStore) Report(ctx context.Context, id, raw string, in SetupReport) (SetupSession, error) {
	if !setupUUID(id) || !setupUUID(in.EventID) {
		return SetupSession{}, ErrSetupUnavailable
	}
	reason := setupFailureCode(in.ReasonCode)
	switch in.Stage {
	case "verify":
		if !setupHex(in.BundleSHA256, 64) || in.ReasonCode != "" {
			return SetupSession{}, ErrSetupUnavailable
		}
	case "install":
		if (in.BundleSHA256 != "" && !setupHex(in.BundleSHA256, 64)) || in.ReasonCode != "" {
			return SetupSession{}, ErrSetupUnavailable
		}
	case "failed":
		if reason == "" || in.BundleSHA256 != "" {
			return SetupSession{}, ErrSetupUnavailable
		}
	default:
		return SetupSession{}, ErrSetupUnavailable
	}
	fingerprint := setupRequestSHA(in.EventID, in.Stage, in.BundleSHA256, reason)
	tx, now, err := beginSetup(ctx, s.pg, false)
	if err != nil {
		return SetupSession{}, err
	}
	defer tx.Rollback()
	codeID, err := setupSessionCodeID(ctx, tx, id)
	if err != nil {
		return SetupSession{}, err
	}
	code, err := loadSetupCode(ctx, tx, codeID, true)
	if err != nil {
		return SetupSession{}, err
	}
	v, err := loadSetupSession(ctx, tx, id, true)
	if err != nil {
		return SetupSession{}, err
	}
	now, err = setupClock(ctx, tx)
	if err != nil {
		return SetupSession{}, err
	}
	token, err := s.loadSetupToken(ctx, tx, id, raw, "report_"+in.Stage, now, true)
	if err != nil {
		return SetupSession{}, err
	}
	if token.consumed != nil {
		if token.receiptID != in.EventID || !hmac.Equal(token.receiptDigest, fingerprint) {
			return SetupSession{}, ErrSetupUnavailable
		}
		return setupPublicProjection(v), tx.Commit()
	}
	if !setupSessionOpen(v, now) || code.RevokedAt != nil || v.keyID == "" || !now.Before(v.credentialDeadline) {
		return SetupSession{}, ErrSetupUnavailable
	}
	valid := (in.Stage == "verify" && v.Stage == "pull") ||
		(in.Stage == "install" && v.Stage == "verify") ||
		(in.Stage == "failed" && (v.Stage == "pull" || v.Stage == "verify" || v.Stage == "install"))
	if !valid || (in.BundleSHA256 != "" && !hmac.Equal([]byte(in.BundleSHA256), []byte(v.BundleSHA256))) {
		return SetupSession{}, ErrSetupUnavailable
	}
	if in.Stage == "verify" {
		claimed, err := setupArtifactClaimed(ctx, tx, id)
		if err != nil {
			return SetupSession{}, err
		}
		if !claimed {
			return SetupSession{}, ErrSetupUnavailable
		}
	}
	if err = consumeSetupToken(ctx, tx, token, now, in.EventID, fingerprint); err != nil {
		return SetupSession{}, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE fleet.setup_install_sessions SET stage=$2,version=version+1,updated_at=$3,failure_code=NULLIF($4,'')
		WHERE install_session_id=$1`, id, in.Stage, now, reason); err != nil {
		return SetupSession{}, err
	}
	if in.Stage == "failed" {
		if err = setupRevokeUnusedTokens(ctx, tx, id, now); err != nil {
			return SetupSession{}, err
		}
	}
	detail := reason
	if detail == "" {
		detail = "ok"
	}
	if err = setupAudit(ctx, tx, v.CodeID, id, "", "report", detail, v.Stage, in.Stage, v.Version+1, now); err != nil {
		return SetupSession{}, err
	}
	out := setupPublicProjection(v)
	out.Stage, out.Version, out.UpdatedAt, out.FailureCode = in.Stage, v.Version+1, now, reason
	if err = tx.Commit(); err != nil {
		return SetupSession{}, err
	}
	return out, nil
}

func setupRevokeUnusedTokens(ctx context.Context, tx *sql.Tx, id string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE fleet.setup_session_tokens SET revoked_at=$2
		WHERE install_session_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL AND purpose<>'read'`, id, now)
	return err
}
