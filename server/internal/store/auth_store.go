// ============================================================
// auth_store.go - 真实鉴权存储层（Slice 1 · ADR-20260604-01）
// ============================================================
// users + auth_tokens 的 PGStore 实现。口令存 bcrypt hash，token 存 sha256 hash。
// ============================================================

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/authbarrier"
)

// User：运维用户（本地账号）。
const (
	ScopeRestricted  = "restricted"
	ScopeGlobal      = "global"
	PrincipalHuman   = "human"
	PrincipalService = "service"
)

type User struct {
	ScopeMode         string
	PrincipalKind     string
	ServiceTarget     string
	ShareScope        *ShareScope
	ID                string
	Username          string
	PasswordHash      string // bcrypt
	Role              string // viewer / operator / admin
	Regions           []string
	LabelGrants       []UserLabelGrant
	CreatedAt         time.Time
	SessionLastSeenAt *time.Time `json:"-"`
}

type UserLabelGrant struct {
	UserID string `json:"user_id,omitempty"`
	Key    string `json:"key"`
	Value  string `json:"value"`
}

// AuthToken：登录签发的不透明 token（DB 存 sha256 hash，不存明文）。
type AuthToken struct {
	ShareScope     *ShareScope
	TokenHash      string
	UserID         string
	CreatedAt      time.Time
	ExpiresAt      time.Time
	SessionKind    string
	ClientSummary  string
	ClientIPPrefix string
	sessionID      string
	lastSeenAt     *time.Time
	revokedAt      *time.Time
}

// CreateUser：插入用户（username 唯一）。
func (s *PGStore) CreateUser(u User) error {
	return s.CreateUserContext(context.Background(), u, nil)
}

// CreateUserContext creates a human account with no business role binding.
// Explicit role assignment is a separate authorization mutation.
func (s *PGStore) CreateUserContext(ctx context.Context, u User, grants []UserLabelGrant) error {
	u = normalizePrincipal(u)
	if err := validatePrincipal(u); err != nil {
		return err
	}
	if len(grants) != 0 || len(u.Regions) != 0 || len(u.LabelGrants) != 0 {
		return ErrRBACLegacyAccessRetired
	}
	if u.ID == RBACProtectedUserID {
		return ErrRBACLastAdmin
	}
	if u.PrincipalKind == PrincipalHuman {
		u.Role, u.ScopeMode = "viewer", ScopeRestricted
	}
	return withRBACMutation(ctx, s.db, func(tx *sql.Tx) error {
		if err := requireRBACAuthorityWritable(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO iam.users (id, username, password_hash, role, scope_mode, principal_kind, service_target, created_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())`,
			u.ID, u.Username, u.PasswordHash, u.Role, u.ScopeMode, u.PrincipalKind, u.ServiceTarget); err != nil {
			return err
		}
		return bumpRBACVersion(ctx, tx)
	})
}

// These fields support legacy DTOs and handlers which have not yet been moved
// to an action/selector resolver. Only the protected binding can project the
// old admin/global shape. Ordinary grants carry no authority in those fields.
const protectedIdentitySQL = `u.id = '` + RBACProtectedUserID + `' AND
	u.principal_kind='human' AND u.rbac_disabled_at IS NULL AND u.service_target='' AND EXISTS (
		SELECT FROM iam.rbac_bindings b JOIN iam.rbac_roles r ON r.id=b.role_id
		WHERE b.user_id=u.id AND b.selector='global' AND r.builtin_key='` + RBACProtectedRoleKey + `' AND r.retired_at IS NULL
	)`

const projectedUserColumns = `u.id, u.username, u.password_hash,
	CASE WHEN ` + protectedIdentitySQL + ` THEN 'admin' ELSE 'viewer' END,
	CASE WHEN ` + protectedIdentitySQL + ` THEN 'global' ELSE 'restricted' END,
	u.principal_kind, u.service_target, u.created_at`

// GetUserByUsername returns the authenticated identity without obsolete label grants.
func (s *PGStore) GetUserByUsername(username string) (*User, error) {
	var u User
	err := s.db.QueryRow(`SELECT `+projectedUserColumns+`
		FROM iam.users u WHERE u.username=$1 AND u.rbac_disabled_at IS NULL`, username).
		Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.ScopeMode, &u.PrincipalKind, &u.ServiceTarget, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// GetUserByToken：按 token hash 取用户（要求 token 未过期）。
func (s *PGStore) GetUserByToken(tokenHash string) (*User, error) {
	return s.GetUserByTokenContext(context.Background(), tokenHash)
}

// GetUserByTokenContext reads the authenticated principal from the existing
// Scope lease connection when the caller already holds one.
func (s *PGStore) GetUserByTokenContext(ctx context.Context, tokenHash string) (*User, error) {
	var q interface {
		QueryRowContext(context.Context, string, ...any) *sql.Row
	} = s.db
	if tx := s.scopeReadTransaction(ctx); tx != nil {
		q = tx
	} else if lease, ok := ctx.Value(scopeLeaseKey{}).(*scopeLease); ok && lease.db == s.db && lease.active.Load() {
		q = lease.conn
	}
	var u User
	var share []byte
	err := q.QueryRowContext(ctx,
		`SELECT `+projectedUserColumns+`, t.share_scope, t.last_seen_at
		 FROM iam.auth_tokens t JOIN iam.users u ON u.id = t.user_id
		 WHERE t.token_hash = $1 AND t.credential_version = 1 AND t.revoked_at IS NULL AND t.expires_at > NOW() AND u.rbac_disabled_at IS NULL`, tokenHash,
	).Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.ScopeMode, &u.PrincipalKind, &u.ServiceTarget, &u.CreatedAt, &share, &u.SessionLastSeenAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrAuthTokenNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(share) != 0 {
		var scope ShareScope
		if err := json.Unmarshal(share, &scope); err != nil {
			return nil, err
		}
		u.ShareScope = &scope
	}
	return &u, nil
}

// CreateToken：写入一条 token（hash）。
func (s *PGStore) CreateToken(t AuthToken) error {
	defer authbarrier.BeginMutation()()

	var share any
	if t.ShareScope != nil {
		raw, err := json.Marshal(t.ShareScope)
		if err != nil {
			return err
		}
		share = string(raw)
	}
	res, err := s.db.Exec(
		`INSERT INTO iam.auth_tokens (token_hash, user_id, created_at, expires_at, credential_version, share_scope, session_id, session_kind)
		 SELECT $1, owner.id, NOW(), $3, 1, $4::jsonb,
		        CASE WHEN $4::jsonb IS NULL AND $3 > NOW() AND principal_kind = 'human' THEN gen_random_uuid() END,
		        CASE WHEN $4::jsonb IS NULL AND $3 > NOW() AND principal_kind = 'human' THEN 'legacy_human' END
		 FROM iam.users AS owner WHERE owner.id = $2 AND owner.rbac_disabled_at IS NULL FOR SHARE OF owner`,
		t.TokenHash, t.UserID, t.ExpiresAt, share,
	)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrAuthTokenNotFound
	}
	return err
}

// DeleteToken：吊销 token（登出 / Slice 3 用）。
func (s *PGStore) DeleteToken(tokenHash string) error {
	defer authbarrier.BeginMutation()()

	_, err := s.db.Exec(`DELETE FROM iam.auth_tokens WHERE token_hash = $1`, tokenHash)
	return err
}

// CountUsers：用户总数（seed 判空用）。
func (s *PGStore) CountUsers() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM iam.users`).Scan(&n)
	return n, err
}

// UpdateUser only served the retired role and label authorization interface.
func (s *PGStore) UpdateUser(u User) error {
	return s.UpdateUserContext(context.Background(), u)
}

func (s *PGStore) UpdateUserContext(_ context.Context, u User) error {
	if u.ID == RBACProtectedUserID {
		return ErrRBACLastAdmin
	}
	return ErrRBACLegacyAccessRetired
}

func (s *PGStore) ListUsers() ([]User, error) {
	rows, err := s.db.Query(`SELECT u.id,u.username,
		CASE WHEN ` + protectedIdentitySQL + ` THEN 'admin' ELSE 'viewer' END,
		CASE WHEN ` + protectedIdentitySQL + ` THEN 'global' ELSE 'restricted' END,
		u.principal_kind,u.service_target,u.created_at FROM iam.users u ORDER BY u.username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.ScopeMode, &u.PrincipalKind, &u.ServiceTarget, &u.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func regionsFromLabelGrants(grants []UserLabelGrant) []string {
	var regions []string
	for _, g := range grants {
		if g.Key == "region" && g.Value != "" {
			regions = append(regions, g.Value)
		}
	}
	return regions
}

func (s *PGStore) UpsertUserLabelGrant(UserLabelGrant) error {
	return ErrRBACLegacyAccessRetired
}

func (s *PGStore) DeleteUserLabelGrant(string, string, string) error {
	return ErrRBACLegacyAccessRetired
}

func (s *PGStore) DeleteUserLabelGrantContext(context.Context, string, string, string) error {
	return ErrRBACLegacyAccessRetired
}

func (s *PGStore) ListUserLabelGrants(string) ([]UserLabelGrant, error) {
	return nil, nil
}

// The remaining legacy domain adapter receives an empty grant projection so
// an ordinary user cannot gain access through old account labels.
func readUserLabelGrants(context.Context, *sql.Tx, string) ([]UserLabelGrant, error) {
	return nil, nil
}

func (s *PGStore) SyncRegionLabelGrants(string, []string) error {
	return ErrRBACLegacyAccessRetired
}
