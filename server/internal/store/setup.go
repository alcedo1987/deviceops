package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	setupMaxFile      = 100 << 20
	setupMaxBatch     = 100
	setupCodeAlphabet = "23456789ABCDEFGHJKMNPQRSTVWXYZ"
)

var (
	ErrSetupUnavailable = errors.New("setup unavailable")
	ErrSetupLimit       = errors.New("setup rate limited")
	ErrSetupForbidden   = errors.New("setup forbidden")
	ErrSetupConflict    = errors.New("setup conflict")
	ErrSetupInvalid     = errors.New("invalid setup input")
	ErrSetupProcessed   = errors.New("setup request already processed")
)

type SetupLimitError struct{ RetryAfter time.Duration }

func (e *SetupLimitError) Error() string { return ErrSetupLimit.Error() }
func (e *SetupLimitError) Unwrap() error { return ErrSetupLimit }

type SetupStoreConfig struct {
	PepperID        string
	Pepper          []byte
	PreviousPeppers map[string][]byte
	SessionKey      []byte
}

type SetupStore struct {
	pg         *PGStore
	pepperID   string
	peppers    map[string][]byte
	sessionKey []byte
}

type SetupIssue struct {
	OrgNodeID    string `json:"org_node_id"`
	KitMode      string `json:"kit_mode"`
	ApprovalMode string `json:"approval_mode"`
	FileID       string `json:"file_id,omitempty"`
	TTLMinutes   int    `json:"ttl_minutes,omitempty"`
	MaxUses      int    `json:"max_uses"`
}
type SetupRedeem struct {
	RequestID string `json:"request_id"`
	Code      string `json:"code"`
	Platform  string `json:"platform"`
	PeerIP    string `json:"-"`
}
type SetupPair struct {
	SessionID     string `json:"install_session_id"`
	Code          string `json:"code"`
	APKSHA256     string `json:"apk_sha256"`
	PairingTicket string `json:"-"`
	PeerIP        string `json:"-"`
}
type SetupReport struct {
	EventID      string `json:"event_id"`
	Stage        string `json:"stage"`
	BundleSHA256 string `json:"bundle_sha256,omitempty"`
	ReasonCode   string `json:"reason_code,omitempty"`
}
type SetupApproval struct {
	Items             []SetupApprovalItem `json:"items"`
	OverrideOrgNodeID string              `json:"override_org_node_id,omitempty"`
	Reason            string              `json:"reason"`
}
type SetupApprovalItem struct {
	SessionID       string `json:"install_session_id"`
	ExpectedVersion int64  `json:"expected_version"`
	DeviceShortCode string `json:"device_short_code,omitempty"`
}
type SetupArtifact struct {
	FileID          string    `json:"file_id"`
	Name            string    `json:"name"`
	Platform        string    `json:"platform"`
	SHA256          string    `json:"sha256"`
	ArtifactVersion string    `json:"artifact_version"`
	StoragePath     string    `json:"-"`
	Size            int64     `json:"size"`
	UpdatedAt       time.Time `json:"updated_at"`
}
type SetupEvent struct {
	EventID     int64     `json:"event_id"`
	Type        string    `json:"event_type"`
	DetailCode  string    `json:"detail_code"`
	StageBefore string    `json:"stage_before,omitempty"`
	StageAfter  string    `json:"stage_after,omitempty"`
	OccurredAt  time.Time `json:"occurred_at"`
}
type SetupCode struct {
	CodeID       string          `json:"code_id"`
	Code         string          `json:"code,omitempty"`
	OrgNodeID    string          `json:"org_node_id"`
	ProjectID    string          `json:"project_id"`
	OrgPath      []LabelValue    `json:"org_path"`
	KitMode      string          `json:"kit_mode"`
	ApprovalMode string          `json:"approval_mode"`
	MaxUses      int             `json:"max_uses"`
	Used         int             `json:"used"`
	Version      int64           `json:"version"`
	IssuedAt     time.Time       `json:"issued_at"`
	ExpiresAt    time.Time       `json:"expires_at"`
	RevokedAt    *time.Time      `json:"revoked_at,omitempty"`
	Kits         []SetupArtifact `json:"kits"`
}
type SetupSession struct {
	SessionID        string         `json:"install_session_id"`
	CodeID           string         `json:"code_id,omitempty"`
	Platform         string         `json:"platform"`
	Stage            string         `json:"stage"`
	BundleSHA256     string         `json:"bundle_sha256,omitempty"`
	DeviceID         string         `json:"device_id,omitempty"`
	DeviceShortCode  string         `json:"device_short_code,omitempty"`
	OrgNodeID        string         `json:"org_node_id,omitempty"`
	OrgPath          []LabelValue   `json:"org_path,omitempty"`
	Kit              *SetupArtifact `json:"kit,omitempty"`
	Version          int64          `json:"version"`
	ExpiresAt        time.Time      `json:"expires_at"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
	ApprovedAt       *time.Time     `json:"approved_at,omitempty"`
	FirstHeartbeatAt *time.Time     `json:"first_heartbeat_at,omitempty"`
	FailureCode      string         `json:"failure_code,omitempty"`
	Events           []SetupEvent   `json:"events,omitempty"`
	ReadToken        string         `json:"read_token,omitempty"`
	HandoffToken     string         `json:"handoff_token,omitempty"`
	APKToken         string         `json:"artifact_ticket,omitempty"`
	PairingTicket    string         `json:"pairing_ticket,omitempty"`
}
type SetupHandoff struct {
	SessionID      string `json:"install_session_id"`
	Platform       string `json:"platform"`
	InstallerKeyID string `json:"installer_key_id"`
	InstallerKey   string `json:"installer_key"`
	BundleSHA256   string `json:"bundle_sha256"`
	ArtifactToken  string `json:"artifact_ticket,omitempty"`
	VerifyToken    string `json:"report_verify_token"`
	InstallToken   string `json:"report_install_token"`
	FailureToken   string `json:"report_failed_token"`
}
type SetupSessionFilter struct {
	Stage, OrgNodeID, CodeID, Platform, Query string
	Page, PageSize                            int
}
type SetupSessionPage struct {
	Sessions []SetupSession `json:"sessions"`
	Total    int            `json:"total"`
	Counts   map[string]int `json:"counts"`
}

type setupCredentialKey struct{}

func WithSetupCredential(ctx context.Context, digest string) context.Context {
	return context.WithValue(ctx, setupCredentialKey{}, digest)
}

func setupCredentialFromContext(ctx context.Context) string {
	value, _ := ctx.Value(setupCredentialKey{}).(string)
	return value
}

func NewSetupStore(st Store, cfg SetupStoreConfig) (*SetupStore, error) {
	pg, ok := st.(*PGStore)
	if !ok || pg == nil || pg.db == nil || !setupKeyID(cfg.PepperID) ||
		len(cfg.Pepper) != 32 || len(cfg.SessionKey) != 32 || len(cfg.PreviousPeppers) > 3 ||
		hmac.Equal(cfg.Pepper, cfg.SessionKey) {
		return nil, ErrSetupUnavailable
	}
	peppers := map[string][]byte{cfg.PepperID: append([]byte(nil), cfg.Pepper...)}
	for id, p := range cfg.PreviousPeppers {
		if id == cfg.PepperID || !setupKeyID(id) || len(p) != 32 || hmac.Equal(p, cfg.SessionKey) {
			return nil, ErrSetupUnavailable
		}
		for existing := range maps.Values(peppers) {
			if hmac.Equal(p, existing) {
				return nil, ErrSetupUnavailable
			}
		}
		peppers[id] = append([]byte(nil), p...)
	}
	return &SetupStore{pg: pg, pepperID: cfg.PepperID, peppers: peppers, sessionKey: append([]byte(nil), cfg.SessionKey...)}, nil
}

func setupASCII(v string, minLen, maxLen int, extra string) bool {
	if len(v) < minLen || len(v) > maxLen {
		return false
	}
	for i := range len(v) {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(extra, c) >= 0) {
			return false
		}
	}
	return true
}
func setupKeyID(v string) bool { return setupASCII(v, 1, 48, "-_") }
func setupUUID(v string) bool {
	u, err := uuid.Parse(v)
	return err == nil && u != uuid.Nil && u.String() == v
}
func fmtSetupHex(v []byte) string { return hex.EncodeToString(v) }
func setupHex(v string, n int) bool {
	if len(v) != n {
		return false
	}
	for i := range len(v) {
		if c := v[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func setupPlatform(v string) bool {
	return v == "windows" || v == "linux" || v == "macos" || v == "android"
}
func setupStage(v string) bool {
	switch v {
	case "pull", "verify", "install", "pending", "complete", "failed":
		return true
	}
	return false
}

func NormalizeSetupCode(v string) string {
	if len(v) == 7 && v[3] == '-' {
		v = v[:3] + v[4:]
	}
	if len(v) != 6 {
		return ""
	}
	b := []byte(v)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if strings.IndexByte(setupCodeAlphabet, c) < 0 {
			return ""
		}
		b[i] = c
	}
	return string(b)
}

func randomSetupCode() (string, error) {
	var out [6]byte
	for i := range out {
		for {
			var b [1]byte
			if _, err := rand.Read(b[:]); err != nil {
				return "", err
			}
			if int(b[0]) < (256/len(setupCodeAlphabet))*len(setupCodeAlphabet) {
				out[i] = setupCodeAlphabet[int(b[0])%len(setupCodeAlphabet)]
				break
			}
		}
	}
	return string(out[:]), nil
}

func setupMAC(key []byte, purpose, v string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("deviceops-setup-v1\x00"))
	m.Write([]byte(purpose))
	m.Write([]byte{0})
	m.Write([]byte(v))
	return m.Sum(nil)
}

func setupRequestSHA(fields ...string) []byte {
	body, _ := json.Marshal(fields)
	d := sha256.Sum256(body)
	return d[:]
}

func beginSetup(ctx context.Context, pg *PGStore, writeScope bool) (*sql.Tx, time.Time, error) {
	tx, err := pg.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	fn := "pg_advisory_xact_lock_shared"
	if writeScope {
		fn = "pg_advisory_xact_lock"
	}
	if _, err = tx.ExecContext(ctx, "SELECT "+fn+"($1)", int64(scopeAuthorityLock)); err != nil {
		_ = tx.Rollback()
		return nil, time.Time{}, err
	}
	var now time.Time
	if err = tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		_ = tx.Rollback()
		return nil, time.Time{}, err
	}
	return tx, now, nil
}

func setupActor(ctx context.Context, tx *sql.Tx, id, action string) (User, OrganizationScope, error) {
	if credential, present := ctx.Value(setupCredentialKey{}).(string); present {
		if !setupHex(credential, 64) {
			return User{}, OrganizationScope{}, ErrSetupForbidden
		}
		var valid bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM iam.auth_tokens
			WHERE token_hash=$1 AND user_id=$2 AND credential_version=1 AND share_scope IS NULL
			AND session_kind='browser' AND revoked_at IS NULL AND expires_at>clock_timestamp())`, credential, id).Scan(&valid); err != nil {
			return User{}, OrganizationScope{}, err
		}
		if !valid {
			return User{}, OrganizationScope{}, ErrSetupForbidden
		}
	}
	actor, scope, err := readDomainRBACActor(ctx, tx, id, action, action != "setup.read")
	if errors.Is(err, ErrEnrollmentForbidden) {
		err = ErrSetupForbidden
	}
	return actor, scope, err
}

const setupCodeColumns = `code_id::text, pepper_key_id, code_digest, issuer_id, project_id,org_node_id,org_path,
	kit_mode,approval_mode,max_uses,used,issued_at,expires_at,revoked_at,version`

type storedSetupCode struct {
	SetupCode
	pepperID string
	digest   []byte
	issuer   string
}

func readSetupCode(row rowScanner) (storedSetupCode, error) {
	var c storedSetupCode
	var raw []byte
	err := row.Scan(&c.CodeID, &c.pepperID, &c.digest, &c.issuer, &c.ProjectID, &c.OrgNodeID, &raw, &c.KitMode,
		&c.ApprovalMode, &c.MaxUses, &c.Used, &c.IssuedAt, &c.ExpiresAt, &c.RevokedAt, &c.Version)
	if err != nil {
		return c, err
	}
	if err = json.Unmarshal(raw, &c.OrgPath); err != nil || c.OrgNodeID != OrganizationNodeID(c.ProjectID, c.OrgPath) {
		return c, fmt.Errorf("invalid recorded setup organization")
	}
	return c, nil
}
func loadSetupCode(ctx context.Context, tx *sql.Tx, id string, lock bool) (storedSetupCode, error) {
	query := "SELECT " + setupCodeColumns + " FROM fleet.setup_codes WHERE code_id=$1"
	if lock {
		query += " FOR UPDATE"
	}
	c, err := readSetupCode(tx.QueryRowContext(ctx, query, id))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrSetupUnavailable
	}
	return c, err
}
func setupCodeActive(c storedSetupCode, now time.Time) bool {
	return c.RevokedAt == nil && now.Before(c.ExpiresAt)
}
func setupApprovalAllowed(scope OrganizationScope, mode string) bool {
	return mode == "manual" || mode == "auto" && scope.Global
}

func setupAudit(ctx context.Context, tx *sql.Tx, code, session, actor, event, detail, before, after string, version int64, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO fleet.setup_audit(code_id,install_session_id,seq,actor_id,event_type,detail_code,
		stage_before,stage_after,occurred_at) VALUES(NULLIF($1,'')::uuid,NULLIF($2,'')::uuid,
		NULLIF($3,0),NULLIF($4,''),$5,$6,NULLIF($7,''),NULLIF($8,''),$9)`,
		code, session, version, actor, event, detail, before, after, now)
	return err
}
