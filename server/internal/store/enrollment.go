package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/secretcipher"
	"github.com/lib/pq"
)

const enrollmentReplayWindow = 10 * time.Minute
const enrollmentInstallerKeyEnv = "ENROLLMENT_INSTALLER_KEY_ENCRYPTION_KEY"

var (
	ErrEnrollmentRateLimited = errors.New("enrollment rate limited")
	ErrEnrollmentReplay      = errors.New("enrollment replay rejected")
)

func HashInstallerKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func GenerateInstallerKeyID() (string, error) {
	b := make([]byte, 10)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return "ik_" + hex.EncodeToString(b), nil
}

func GenerateInstallerKeySecret() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// InstallerKeyProof returns the S2.1 enrollment proof:
// HMAC-SHA256(installer_key, device_id + "\n" + nonce + "\n" + unix_seconds).
func InstallerKeyProof(installerKey, deviceID, nonce string, timestamp time.Time) string {
	mac := hmac.New(sha256.New, []byte(installerKey))
	mac.Write([]byte(deviceID))
	mac.Write([]byte("\n"))
	mac.Write([]byte(nonce))
	mac.Write([]byte("\n"))
	mac.Write([]byte(fmt.Sprintf("%d", timestamp.Unix())))
	return hex.EncodeToString(mac.Sum(nil))
}

func verifyInstallerKeyProof(installerKey string, req EnrollmentRequest) bool {
	want, err := hex.DecodeString(InstallerKeyProof(installerKey, req.DeviceID, req.Nonce, req.Timestamp))
	if err != nil {
		return false
	}
	got, err := hex.DecodeString(req.InstallerKeyProof)
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}

func GenerateDeviceToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func normalizeEnrollmentRequest(req EnrollmentRequest) EnrollmentRequest {
	req.DeviceID = strings.TrimSpace(req.DeviceID)
	req.HardwareFingerprintHash = strings.TrimSpace(req.HardwareFingerprintHash)
	req.InstallerKeyID = strings.TrimSpace(req.InstallerKeyID)
	req.InstallerKeyProof = strings.TrimSpace(req.InstallerKeyProof)
	req.Nonce = strings.TrimSpace(req.Nonce)
	req.ShortCode = strings.TrimSpace(req.ShortCode)
	req.Hostname = strings.TrimSpace(req.Hostname)
	req.Platform = strings.TrimSpace(req.Platform)
	req.OSArch = strings.TrimSpace(req.OSArch)
	req.AgentVersion = strings.TrimSpace(req.AgentVersion)
	req.ClientIP = strings.TrimSpace(req.ClientIP)
	return req
}

func validateEnrollmentRequest(req EnrollmentRequest, now time.Time) error {
	if req.DeviceID == "" || req.HardwareFingerprintHash == "" || req.InstallerKeyID == "" ||
		req.InstallerKeyProof == "" || req.Nonce == "" || req.ShortCode == "" {
		return fmt.Errorf("device_id, hardware_fingerprint_hash, installer_key_id, installer_key_proof, nonce and short_code are required")
	}
	if !utf8.ValidString(req.DeviceID) || utf8.RuneCountInString(req.DeviceID) > 80 {
		return fmt.Errorf("invalid device_id")
	}
	if req.Timestamp.IsZero() || now.Sub(req.Timestamp) > enrollmentReplayWindow || req.Timestamp.Sub(now) > enrollmentReplayWindow {
		return fmt.Errorf("timestamp outside replay window")
	}
	return nil
}

func validateInstallerKey(key EnrollmentInstallerKey, req EnrollmentRequest, now time.Time, enforceQuota bool) error {
	if key.ID == "" || key.Revoked {
		return fmt.Errorf("installer key revoked")
	}
	if !key.ExpiresAt.IsZero() && now.After(key.ExpiresAt) {
		return fmt.Errorf("installer key expired")
	}
	secret, err := installerKeyPlaintext(key)
	if err != nil || secret == "" || !verifyInstallerKeyProof(secret, req) {
		return fmt.Errorf("installer key proof invalid")
	}
	if enforceQuota && key.MaxEnrollments > 0 && key.EnrollCount >= key.MaxEnrollments {
		return fmt.Errorf("installer key enrollment limit exceeded")
	}
	return nil
}

func installerKeyPlaintext(key EnrollmentInstallerKey) (string, error) {
	if key.SecretPlaintext != "" {
		return key.SecretPlaintext, nil
	}
	if len(key.SecretCipher) == 0 {
		return "", fmt.Errorf("installer key secret unavailable")
	}
	c, err := secretcipher.LoadFromEnv(enrollmentInstallerKeyEnv)
	if err != nil {
		return "", err
	}
	return c.OpenString(key.SecretCipher)
}

func sealInstallerKeySecret(raw string) ([]byte, error) {
	c, err := secretcipher.LoadFromEnv(enrollmentInstallerKeyEnv)
	if err != nil {
		return nil, err
	}
	return c.SealString(raw)
}

func activeEnrollmentResult(rec EnrollmentRecord) EnrollmentResult {
	return EnrollmentResult{
		Status:            rec.Status,
		Accepted:          rec.Status == EnrollmentStatusActive,
		Message:           rec.Status,
		DeviceID:          rec.DeviceID,
		DeviceToken:       rec.DeviceToken,
		RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds,
	}
}

func pendingEnrollmentResult(rec EnrollmentRecord) EnrollmentResult {
	return EnrollmentResult{
		Status:            rec.Status,
		Accepted:          false,
		Message:           rec.Status,
		DeviceID:          rec.DeviceID,
		RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds,
	}
}

func (s *PGStore) CreateInstallerKey(ctx context.Context, key EnrollmentInstallerKey) error {
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now()
	}
	if key.SecretPlaintext != "" {
		key.SecretHash = HashInstallerKey(key.SecretPlaintext)
		if len(key.SecretCipher) == 0 {
			secretCipher, err := sealInstallerKeySecret(key.SecretPlaintext)
			if err != nil {
				return err
			}
			key.SecretCipher = secretCipher
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := pgCreateInstallerKeyTx(ctx, tx, key); err != nil {
		return err
	}
	if err := pgInsertInstallerKeyEventTx(ctx, tx, key.ID, "create", key.CreatedBy, ""); err != nil {
		return err
	}
	return tx.Commit()
}

func pgCreateInstallerKeyTx(ctx context.Context, tx *sql.Tx, key EnrollmentInstallerKey) error {
	if !key.isManual() {
		return sql.ErrNoRows
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO fleet.enrollment_installer_keys (
			id, secret_hash, secret_cipher, label_key, label_value, batch_label, require_approval,
			max_enrollments, expires_at, revoked, created_by, created_at, key_origin
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'manual')
		ON CONFLICT (id) DO UPDATE SET
			secret_hash = EXCLUDED.secret_hash,
			secret_cipher = EXCLUDED.secret_cipher,
			label_key = EXCLUDED.label_key,
			label_value = EXCLUDED.label_value,
			batch_label = EXCLUDED.batch_label,
			require_approval = EXCLUDED.require_approval,
			max_enrollments = EXCLUDED.max_enrollments,
			expires_at = EXCLUDED.expires_at,
			revoked = EXCLUDED.revoked
			WHERE enrollment_installer_keys.key_origin = 'manual'`,
		key.ID, key.SecretHash, key.SecretCipher, key.LabelKey, key.LabelValue, key.BatchLabel, key.RequireApproval,
		key.MaxEnrollments, nullTime(key.ExpiresAt), key.Revoked, key.CreatedBy, key.CreatedAt)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *PGStore) ListInstallerKeys(ctx context.Context, filter EnrollmentInstallerKeyFilter) ([]EnrollmentInstallerKey, error) {
	where := []string{"key_origin = 'manual'"}
	args := []interface{}{}
	add := func(cond string, v interface{}) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if filter.ID != "" {
		add("id = $%d", filter.ID)
	}
	if filter.BatchLabel != "" {
		add("batch_label = $%d", filter.BatchLabel)
	}
	if filter.LabelKey != "" {
		add("label_key = $%d", filter.LabelKey)
	}
	if filter.LabelValue != "" {
		add("label_value = $%d", filter.LabelValue)
	}
	if filter.Revoked != nil {
		add("revoked = $%d", *filter.Revoked)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, secret_hash, COALESCE(secret_cipher, ''::bytea), label_key, label_value, batch_label, require_approval,
			max_enrollments, enroll_count, expires_at, revoked, created_by, created_at
		FROM fleet.enrollment_installer_keys
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY created_at DESC
		LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollmentInstallerKey
	for rows.Next() {
		key, err := scanInstallerKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, rows.Err()
}

func (s *PGStore) RotateInstallerKey(ctx context.Context, oldID string, key EnrollmentInstallerKey, actor, reason string) error {
	if key.CreatedAt.IsZero() {
		key.CreatedAt = time.Now()
	}
	if key.SecretPlaintext != "" {
		key.SecretHash = HashInstallerKey(key.SecretPlaintext)
		if len(key.SecretCipher) == 0 {
			secretCipher, err := sealInstallerKeySecret(key.SecretPlaintext)
			if err != nil {
				return err
			}
			key.SecretCipher = secretCipher
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE fleet.enrollment_installer_keys
		SET revoked = true
		WHERE id = $1 AND key_origin = 'manual' AND revoked = false`, oldID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	if err := pgInsertInstallerKeyEventTx(ctx, tx, oldID, "rotate_old", actor, reason); err != nil {
		return err
	}
	if err := pgCreateInstallerKeyTx(ctx, tx, key); err != nil {
		return err
	}
	if err := pgInsertInstallerKeyEventTx(ctx, tx, key.ID, "rotate_new", actor, "rotated from "+oldID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PGStore) RevokeInstallerKey(ctx context.Context, id, actor, reason string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE fleet.enrollment_installer_keys
		SET revoked = true
		WHERE id = $1 AND key_origin = 'manual' AND revoked = false`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	if err := pgInsertInstallerKeyEventTx(ctx, tx, id, "revoke", actor, reason); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *PGStore) ListInstallerKeyEvents(ctx context.Context, keyID string, limit int) ([]EnrollmentInstallerKeyEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args := []interface{}{limit}
	where := "k.key_origin = 'manual'"
	if keyID != "" {
		args = append(args, keyID)
		where += fmt.Sprintf(" AND e.key_id = $%d", len(args))
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT e.id, e.key_id, e.action, e.actor, e.reason, e.created_at
		FROM fleet.enrollment_installer_key_events e JOIN fleet.enrollment_installer_keys k ON k.id=e.key_id
		WHERE `+where+`
		ORDER BY e.created_at DESC
		LIMIT $1`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollmentInstallerKeyEvent
	for rows.Next() {
		var ev EnrollmentInstallerKeyEvent
		if err := rows.Scan(&ev.ID, &ev.KeyID, &ev.Action, &ev.Actor, &ev.Reason, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func (s *PGStore) EnrollDevice(ctx context.Context, req EnrollmentRequest) (EnrollmentResult, error) {
	req = normalizeEnrollmentRequest(req)
	now := time.Now()
	if err := validateEnrollmentRequest(req, now); err != nil {
		return EnrollmentResult{Status: EnrollmentStatusRejected, Message: err.Error(), RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
	}
	var result EnrollmentResult
	err := withRBACMutation(ctx, s.db, func(tx *sql.Tx) error {
		var err error
		result, err = enrollDeviceTx(ctx, tx, req, now)
		return err
	})
	if err != nil {
		return EnrollmentResult{}, err
	}
	return result, nil
}

func enrollDeviceTx(ctx context.Context, tx *sql.Tx, req EnrollmentRequest, now time.Time) (EnrollmentResult, error) {
	key, err := pgGetInstallerKeyForUpdateTx(ctx, tx, req.InstallerKeyID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return EnrollmentResult{Status: EnrollmentStatusRejected, Message: "installer key not found", DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
		}
		return EnrollmentResult{}, err
	}

	if rec, ok, err := pgGetEnrollmentByDeviceTx(ctx, tx, req.DeviceID); err != nil {
		return EnrollmentResult{}, err
	} else if ok {
		var manual bool
		if err := tx.QueryRowContext(ctx, `
			SELECT EXISTS(SELECT FROM fleet.enrollment_installer_keys
				WHERE id=$1 AND key_origin='manual')`, rec.InstallerKeyID).Scan(&manual); err != nil {
			return EnrollmentResult{}, err
		}
		if !manual {
			return EnrollmentResult{Status: EnrollmentStatusRejected, Message: "invalid enrollment", DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
		}
		if rec.HardwareFingerprintHash != "" && rec.HardwareFingerprintHash != req.HardwareFingerprintHash {
			return EnrollmentResult{Status: EnrollmentStatusRejected, Message: "device_id fingerprint mismatch", DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
		}
		if err := validateInstallerKey(key, req, now, false); err != nil {
			return EnrollmentResult{Status: EnrollmentStatusRejected, Message: err.Error(), DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
		}
		if err := pgInsertEnrollmentNonceTx(ctx, tx, req.InstallerKeyID, req.Nonce, req.DeviceID, now); err != nil {
			return EnrollmentResult{}, ErrEnrollmentReplay
		}
		if rec.Status == EnrollmentStatusActive {
			return activeEnrollmentResult(rec), nil
		}
		return pendingEnrollmentResult(rec), nil
	}

	if err := validateInstallerKey(key, req, now, true); err != nil {
		return EnrollmentResult{Status: EnrollmentStatusRejected, Message: err.Error(), DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
	}
	if err := pgInsertEnrollmentNonceTx(ctx, tx, req.InstallerKeyID, req.Nonce, req.DeviceID, now); err != nil {
		return EnrollmentResult{}, ErrEnrollmentReplay
	}

	status := EnrollmentStatusActive
	decision := EnrollmentDecisionAuto
	token := ""
	var scopeShrank bool
	if key.RequireApproval {
		status = EnrollmentStatusPending
		decision = EnrollmentDecisionApproval
	} else {
		token, err = GenerateDeviceToken()
		if err != nil {
			return EnrollmentResult{}, err
		}
		if err := pgUpsertDeviceForEnrollmentTx(ctx, tx, req, key, token, &scopeShrank); err != nil {
			return EnrollmentResult{}, err
		}
	}
	rec := EnrollmentRecord{
		DeviceID:                req.DeviceID,
		HardwareFingerprintHash: req.HardwareFingerprintHash,
		InstallerKeyID:          req.InstallerKeyID,
		Status:                  status,
		ShortCode:               req.ShortCode,
		Hostname:                req.Hostname,
		Platform:                req.Platform,
		OSArch:                  req.OSArch,
		AgentVersion:            req.AgentVersion,
		ClientIP:                req.ClientIP,
		BatchLabel:              key.BatchLabel,
		LabelKey:                key.LabelKey,
		LabelValue:              key.LabelValue,
		DeviceToken:             token,
		DecisionMode:            decision,
		FirstSeenAt:             now,
		UpdatedAt:               now,
	}
	if err := pgInsertEnrollmentTx(ctx, tx, rec); err != nil {
		return EnrollmentResult{}, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE fleet.enrollment_installer_keys SET enroll_count = enroll_count + 1 WHERE id = $1 AND key_origin = 'manual'`, key.ID); err != nil {
		return EnrollmentResult{}, err
	}
	if scopeShrank {
		if err := bumpRBACVersion(ctx, tx); err != nil {
			return EnrollmentResult{}, err
		}
	}
	if status == EnrollmentStatusActive {
		return EnrollmentResult{Status: status, Accepted: true, Message: "active", DeviceID: req.DeviceID, DeviceToken: token}, nil
	}
	return EnrollmentResult{Status: status, Accepted: false, Message: "pending approval", DeviceID: req.DeviceID, RetryAfterSeconds: DefaultEnrollmentRetryAfterSeconds}, nil
}

const manualEnrollmentSQL = `EXISTS (SELECT FROM fleet.enrollment_installer_keys k
	WHERE k.id=device_enrollments.installer_key_id AND k.key_origin='manual')`

func (s *PGStore) ListEnrollments(ctx context.Context, filter EnrollmentFilter) ([]EnrollmentRecord, error) {
	where := []string{"1=1"}
	if filter.ManualOnly {
		where = append(where, manualEnrollmentSQL)
	}
	args := []interface{}{}
	add := func(cond string, v interface{}) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if filter.Status != "" {
		add("status = $%d", filter.Status)
	}
	if filter.DeviceID != "" {
		add("device_id = $%d", filter.DeviceID)
	}
	if filter.InstallerKeyID != "" {
		add("installer_key_id = $%d", filter.InstallerKeyID)
	}
	if filter.BatchLabel != "" {
		add("batch_label = $%d", filter.BatchLabel)
	}
	if filter.LabelKey != "" {
		add("label_key = $%d", filter.LabelKey)
	}
	if filter.LabelValue != "" {
		add("label_value = $%d", filter.LabelValue)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, device_id, hardware_fingerprint_hash, installer_key_id, status,
			short_code, hostname, platform, os_arch, agent_version, client_ip,
			batch_label, label_key, label_value, COALESCE(device_token, ''),
			decision_mode, first_seen_at, updated_at, approved_at, approved_by,
			rejected_at, rejected_by, revoked_at, revoked_by, reason
		FROM fleet.device_enrollments
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY first_seen_at DESC
		LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollmentRecord
	for rows.Next() {
		rec, err := scanEnrollment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func (s *PGStore) ApproveEnrollments(ctx context.Context, selector EnrollmentSelector, actor string) (int, error) {
	return s.transitionEnrollments(ctx, selector, actor, "", EnrollmentStatusActive)
}

func (s *PGStore) RejectEnrollments(ctx context.Context, selector EnrollmentSelector, actor, reason string) (int, error) {
	return s.transitionEnrollments(ctx, selector, actor, reason, EnrollmentStatusRejected)
}

func (s *PGStore) RevokeEnrollment(ctx context.Context, deviceID, actor, reason string) error {
	n, err := s.transitionEnrollments(ctx, EnrollmentSelector{DeviceIDs: []string{deviceID}}, actor, reason, EnrollmentStatusRevoked)
	if err != nil {
		return err
	}
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *PGStore) transitionEnrollments(ctx context.Context, selector EnrollmentSelector, actor, reason, status string) (int, error) {
	if status == EnrollmentStatusActive {
		var count int
		err := withRBACMutation(ctx, s.db, func(tx *sql.Tx) error {
			var err error
			count, err = transitionEnrollmentsTx(ctx, tx, selector, actor, reason, status)
			return err
		})
		if err != nil {
			return 0, err
		}
		return count, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	count, err := transitionEnrollmentsTx(ctx, tx, selector, actor, reason, status)
	if err != nil {
		return 0, err
	}
	return count, tx.Commit()
}

func transitionEnrollmentsTx(ctx context.Context, tx *sql.Tx, selector EnrollmentSelector, actor, reason, status string) (int, error) {
	recs, err := pgSelectEnrollmentsForTransitionTx(ctx, tx, selector, status)
	if err != nil {
		return 0, err
	}
	count := 0
	var scopeShrank bool
	now := time.Now()
	for _, rec := range recs {
		token := rec.DeviceToken
		if status == EnrollmentStatusActive && token == "" {
			token, err = GenerateDeviceToken()
			if err != nil {
				return 0, err
			}
			key := EnrollmentInstallerKey{LabelKey: rec.LabelKey, LabelValue: rec.LabelValue, BatchLabel: rec.BatchLabel}
			req := EnrollmentRequest{DeviceID: rec.DeviceID, HardwareFingerprintHash: rec.HardwareFingerprintHash, Hostname: rec.Hostname, Platform: rec.Platform, OSArch: rec.OSArch, AgentVersion: rec.AgentVersion, ClientIP: rec.ClientIP}
			if err := pgUpsertDeviceForEnrollmentTx(ctx, tx, req, key, token, &scopeShrank); err != nil {
				return 0, err
			}
		}
		if status == EnrollmentStatusRevoked {
			if _, err := tx.ExecContext(ctx, `UPDATE fleet.devices SET token = NULL, status = $1 WHERE id = $2`, device.StatusOffline, rec.DeviceID); err != nil {
				return 0, err
			}
			token = ""
		}
		if err := pgUpdateEnrollmentStatusTx(ctx, tx, rec.DeviceID, status, token, actor, reason, now); err != nil {
			return 0, err
		}
		count++
	}
	if scopeShrank {
		if err := bumpRBACVersion(ctx, tx); err != nil {
			return 0, err
		}
	}
	return count, nil
}

func pgGetInstallerKeyForUpdateTx(ctx context.Context, tx *sql.Tx, id string) (EnrollmentInstallerKey, error) {
	row := tx.QueryRowContext(ctx, `
		SELECT id, secret_hash, COALESCE(secret_cipher, ''::bytea), label_key, label_value, batch_label, require_approval,
			max_enrollments, enroll_count, expires_at, revoked, created_by, created_at
		FROM fleet.enrollment_installer_keys WHERE id = $1 AND key_origin = 'manual' FOR UPDATE`, id)
	return scanInstallerKey(row)
}

func scanInstallerKey(row rowScanner) (EnrollmentInstallerKey, error) {
	key := EnrollmentInstallerKey{KeyOrigin: InstallerKeyOriginManual}
	var expires, created sql.NullTime
	err := row.Scan(
		&key.ID, &key.SecretHash, &key.SecretCipher, &key.LabelKey, &key.LabelValue, &key.BatchLabel, &key.RequireApproval,
		&key.MaxEnrollments, &key.EnrollCount, &expires, &key.Revoked, &key.CreatedBy, &created)
	if expires.Valid {
		key.ExpiresAt = expires.Time
	}
	if created.Valid {
		key.CreatedAt = created.Time
	}
	return key, err
}

func pgInsertInstallerKeyEventTx(ctx context.Context, tx *sql.Tx, keyID, action, actor, reason string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO fleet.enrollment_installer_key_events (key_id, action, actor, reason, created_at)
		VALUES ($1,$2,$3,$4,NOW())`, keyID, action, actor, reason)
	return err
}

func pgGetEnrollmentByDeviceTx(ctx context.Context, tx *sql.Tx, deviceID string) (EnrollmentRecord, bool, error) {
	row := tx.QueryRowContext(ctx, `
		SELECT id, device_id, hardware_fingerprint_hash, installer_key_id, status,
			short_code, hostname, platform, os_arch, agent_version, client_ip,
			batch_label, label_key, label_value, COALESCE(device_token, ''),
			decision_mode, first_seen_at, updated_at, approved_at, approved_by,
			rejected_at, rejected_by, revoked_at, revoked_by, reason
		FROM fleet.device_enrollments WHERE device_id = $1 FOR UPDATE`, deviceID)
	rec, err := scanEnrollment(row)
	if errors.Is(err, sql.ErrNoRows) {
		return EnrollmentRecord{}, false, nil
	}
	return rec, err == nil, err
}

func pgInsertEnrollmentNonceTx(ctx context.Context, tx *sql.Tx, keyID, nonce, deviceID string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO fleet.enrollment_nonces (installer_key_id, nonce, device_id, seen_at)
		VALUES ($1, $2, $3, $4)`, keyID, nonce, deviceID, now)
	return err
}

func pgUpsertDeviceForEnrollmentTx(ctx context.Context, tx *sql.Tx, req EnrollmentRequest, key EnrollmentInstallerKey, token string, scopeShrank *bool) error {
	name := req.Hostname
	if name == "" {
		name = req.DeviceID
	}
	devType := req.Platform
	if devType == "" {
		devType = "auto-enrolled"
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO fleet.devices (id, name, type, address, status, last_heartbeat, firmware, config, installed_at, stats, token,
			platform, os_arch, agent_version)
		VALUES ($1,$2,$3,$4,$5,NOW(),'','{}'::jsonb,NOW(),'{}'::jsonb,$6,$7,$8,$9)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name,
			type = EXCLUDED.type,
			token = EXCLUDED.token,
			platform = EXCLUDED.platform,
			os_arch = EXCLUDED.os_arch,
			agent_version = EXCLUDED.agent_version`,
		req.DeviceID, name, devType, key.BatchLabel, device.StatusOffline, token,
		nullString(req.Platform), nullString(req.OSArch), nullString(req.AgentVersion))
	if err != nil {
		return err
	}
	if key.LabelKey != "" && key.LabelValue != "" {
		var before map[string][]LabelValue
		if scopeShrank != nil {
			before, err = readEnrollmentMemberships(ctx, tx, req.DeviceID)
			if err != nil {
				return err
			}
		}
		if _, err = tx.ExecContext(ctx, `
			INSERT INTO fleet.device_labels (device_id, key, value, source, locked, updated_at)
			VALUES ($1,$2,$3,'enroll',true,NOW())
			ON CONFLICT (device_id, key) DO UPDATE SET
				value = EXCLUDED.value,
				source = EXCLUDED.source,
				locked = EXCLUDED.locked,
				updated_at = NOW()`,
			req.DeviceID, key.LabelKey, key.LabelValue); err != nil {
			return err
		}
		return recordEnrollmentMembershipShrink(ctx, tx, req.DeviceID, before, scopeShrank)
	}
	return nil
}

func pgInsertEnrollmentTx(ctx context.Context, tx *sql.Tx, rec EnrollmentRecord) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO fleet.device_enrollments (
			device_id, hardware_fingerprint_hash, installer_key_id, status, short_code,
			hostname, platform, os_arch, agent_version, client_ip, batch_label,
			label_key, label_value, device_token, decision_mode, first_seen_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NULLIF($14,''),$15,$16,$17)`,
		rec.DeviceID, rec.HardwareFingerprintHash, rec.InstallerKeyID, rec.Status, rec.ShortCode,
		rec.Hostname, rec.Platform, rec.OSArch, rec.AgentVersion, rec.ClientIP, rec.BatchLabel,
		rec.LabelKey, rec.LabelValue, rec.DeviceToken, rec.DecisionMode, rec.FirstSeenAt, rec.UpdatedAt)
	return err
}

type rowScanner interface {
	Scan(dest ...interface{}) error
}

func scanEnrollment(row rowScanner, extra ...any) (EnrollmentRecord, error) {
	var rec EnrollmentRecord
	var approvedAt, rejectedAt, revokedAt sql.NullTime
	var approvedBy, rejectedBy, revokedBy, reason sql.NullString
	columns := []any{&rec.ID, &rec.DeviceID, &rec.HardwareFingerprintHash, &rec.InstallerKeyID, &rec.Status,
		&rec.ShortCode, &rec.Hostname, &rec.Platform, &rec.OSArch, &rec.AgentVersion, &rec.ClientIP,
		&rec.BatchLabel, &rec.LabelKey, &rec.LabelValue, &rec.DeviceToken,
		&rec.DecisionMode, &rec.FirstSeenAt, &rec.UpdatedAt, &approvedAt, &approvedBy,
		&rejectedAt, &rejectedBy, &revokedAt, &revokedBy, &reason}
	err := row.Scan(append(columns, extra...)...)
	if approvedAt.Valid {
		rec.ApprovedAt = &approvedAt.Time
	}
	if rejectedAt.Valid {
		rec.RejectedAt = &rejectedAt.Time
	}
	if revokedAt.Valid {
		rec.RevokedAt = &revokedAt.Time
	}
	if approvedBy.Valid {
		rec.ApprovedBy = approvedBy.String
	}
	if rejectedBy.Valid {
		rec.RejectedBy = rejectedBy.String
	}
	if revokedBy.Valid {
		rec.RevokedBy = revokedBy.String
	}
	if reason.Valid {
		rec.Reason = reason.String
	}
	return rec, err
}

func pgSelectEnrollmentsForTransitionTx(ctx context.Context, tx *sql.Tx, selector EnrollmentSelector, targetStatus string) ([]EnrollmentRecord, error) {
	filter := EnrollmentFilter{
		InstallerKeyID: selector.InstallerKeyID,
		BatchLabel:     selector.BatchLabel,
		LabelKey:       selector.LabelKey,
		LabelValue:     selector.LabelValue,
		Limit:          1000,
	}
	switch targetStatus {
	case EnrollmentStatusActive:
		filter.Status = EnrollmentStatusPending
	case EnrollmentStatusRejected:
		filter.Status = EnrollmentStatusPending
	case EnrollmentStatusRevoked:
		filter.Status = EnrollmentStatusActive
	}
	where := []string{"status = $1", manualEnrollmentSQL}
	args := []interface{}{filter.Status}
	if len(selector.DeviceIDs) > 0 {
		args = append(args, pq.Array(selector.DeviceIDs))
		where = append(where, fmt.Sprintf("device_id = ANY($%d)", len(args)))
	}
	if selector.ShortCode != "" {
		args = append(args, selector.ShortCode)
		where = append(where, fmt.Sprintf("short_code = $%d", len(args)))
	}
	if filter.InstallerKeyID != "" {
		args = append(args, filter.InstallerKeyID)
		where = append(where, fmt.Sprintf("installer_key_id = $%d", len(args)))
	}
	if filter.BatchLabel != "" {
		args = append(args, filter.BatchLabel)
		where = append(where, fmt.Sprintf("batch_label = $%d", len(args)))
	}
	if filter.LabelKey != "" {
		args = append(args, filter.LabelKey)
		where = append(where, fmt.Sprintf("label_key = $%d", len(args)))
	}
	if filter.LabelValue != "" {
		args = append(args, filter.LabelValue)
		where = append(where, fmt.Sprintf("label_value = $%d", len(args)))
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT id, device_id, hardware_fingerprint_hash, installer_key_id, status,
			short_code, hostname, platform, os_arch, agent_version, client_ip,
			batch_label, label_key, label_value, COALESCE(device_token, ''),
			decision_mode, first_seen_at, updated_at, approved_at, approved_by,
			rejected_at, rejected_by, revoked_at, revoked_by, reason
		FROM fleet.device_enrollments WHERE `+strings.Join(where, " AND ")+` ORDER BY device_id FOR UPDATE`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnrollmentRecord
	for rows.Next() {
		rec, err := scanEnrollment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func pgUpdateEnrollmentStatusTx(ctx context.Context, tx *sql.Tx, deviceID, status, token, actor, reason string, now time.Time) error {
	switch status {
	case EnrollmentStatusActive:
		_, err := tx.ExecContext(ctx, `
			UPDATE fleet.device_enrollments
			SET status = $1, device_token = $2, approved_at = $3, approved_by = $4, reason = '', updated_at = $3
			WHERE device_id = $5`, status, token, now, actor, deviceID)
		return err
	case EnrollmentStatusRejected:
		_, err := tx.ExecContext(ctx, `
			UPDATE fleet.device_enrollments
			SET status = $1, rejected_at = $2, rejected_by = $3, reason = $4, updated_at = $2
			WHERE device_id = $5`, status, now, actor, reason, deviceID)
		return err
	case EnrollmentStatusRevoked:
		_, err := tx.ExecContext(ctx, `
			UPDATE fleet.device_enrollments
			SET status = $1, device_token = NULL, revoked_at = $2, revoked_by = $3, reason = $4, updated_at = $2
			WHERE device_id = $5`, status, now, actor, reason, deviceID)
		return err
	default:
		return fmt.Errorf("unsupported enrollment status: %s", status)
	}
}

func nullTime(t time.Time) interface{} {
	if t.IsZero() {
		return nil
	}
	return t
}
