package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

var ErrDashboardShareForbidden = errors.New("dashboard share not authorized")

func DashboardShareAction(path string) string {
	switch path {
	case "/dashboard/":
		return "release.read"
	case "/dashboard/p2p":
		return "reports.p2p.read"
	case "/dashboard/enrollments", "/dashboard/enrollment-keys":
		return "enrollment.catalog.read"
	case "/dashboard/recovery":
		return "governance.read"
	default:
		return ""
	}
}

// IssueDashboardShare freezes a canonical scope and its grant generations in
// the same transaction as the token. The browser credential cannot be a share.
func (s *PGStore) IssueDashboardShare(ctx context.Context, browserDigest, path string, token AuthToken) error {
	action := DashboardShareAction(path)
	if action == "" || len(token.TokenHash) != 64 || len(browserDigest) != 64 ||
		!token.ExpiresAt.After(time.Now()) || token.ExpiresAt.After(time.Now().Add(15*time.Minute)) {
		return ErrDashboardShareForbidden
	}
	return s.dashboardShareTransaction(ctx, func(held context.Context, tx *sql.Tx) error {
		var generation time.Time
		err := tx.QueryRowContext(held, `SELECT u.created_at FROM iam.auth_tokens t JOIN iam.users u ON u.id=t.user_id
			WHERE t.token_hash=$1 AND t.user_id=$2 AND t.session_kind='browser' AND t.credential_version=1
			AND t.share_scope IS NULL AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
			AND u.principal_kind='human' AND u.service_target='' AND u.rbac_disabled_at IS NULL`,
			browserDigest, token.UserID).Scan(&generation)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAuthTokenNotFound
		}
		if err != nil {
			return err
		}
		if err := requireRBACAuthorityWritable(held, tx); err != nil {
			return err
		}
		scope, err := ReadRBACNodeProjectionTx(held, tx, token.UserID, action)
		if err != nil {
			return err
		}
		if !scope.Allowed() || scope.Version <= 0 {
			return ErrDashboardShareForbidden
		}
		// The legacy share_scope field still separates credential namespaces.
		// Only the authority table carries the effective projection.
		ref, err := json.Marshal(ShareScope{Path: path})
		if err != nil {
			return err
		}
		nodes, err := json.Marshal(scope.Nodes)
		if err != nil {
			return err
		}
		if len(nodes) > 64<<10 {
			return ErrDashboardShareForbidden
		}
		if _, err := tx.ExecContext(held, `INSERT INTO iam.auth_tokens
			(token_hash,user_id,created_at,expires_at,credential_version,share_scope)
			VALUES($1,$2,clock_timestamp(),$3,1,$4::jsonb)`, token.TokenHash, token.UserID, token.ExpiresAt, string(ref)); err != nil {
			return err
		}
		_, err = tx.ExecContext(held, `INSERT INTO iam.dashboard_share_authority
			(token_hash,issuer_user_id,issuer_generation,module_action,target_ref,global_scope,node_selectors,authority_sha256,authz_version)
			VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)`,
			token.TokenHash, token.UserID, generation, action, path, scope.Global, string(nodes), scope.Digest[:], scope.Version)
		return err
	})
}

// ReadDashboardShareContext proves the issuer's live account and the original
// action generations. Once those grants change, require a new share.
func (s *PGStore) ReadDashboardShareContext(ctx context.Context, digest string) (*User, error) {
	var out *User
	err := s.dashboardShareTransaction(ctx, func(held context.Context, tx *sql.Tx) error {
		var u User
		var frozen ShareScope
		var action string
		var storedDigest, rawNodes []byte
		err := tx.QueryRowContext(held, `SELECT u.id,u.username,u.created_at,a.target_ref,a.module_action,a.global_scope,a.node_selectors,a.authority_sha256
			FROM iam.dashboard_share_authority a
			JOIN iam.auth_tokens t ON t.token_hash=a.token_hash AND t.user_id=a.issuer_user_id
			JOIN iam.users u ON u.id=a.issuer_user_id AND u.created_at=a.issuer_generation
			WHERE a.token_hash=$1 AND a.revoked_at IS NULL AND t.credential_version=1 AND t.share_scope IS NOT NULL
			AND t.share_scope->>'Path'=a.target_ref AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()
			AND u.principal_kind='human' AND u.service_target='' AND u.rbac_disabled_at IS NULL`, digest).
			Scan(&u.ID, &u.Username, &u.CreatedAt, &frozen.Path, &action, &frozen.Global, &rawNodes, &storedDigest)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal(rawNodes, &frozen.Nodes); err != nil {
			return err
		}
		current, err := ReadRBACNodeProjectionTx(held, tx, u.ID, action)
		if err != nil {
			return err
		}
		if DashboardShareAction(frozen.Path) != action || !current.Allowed() || !bytes.Equal(current.Digest[:], storedDigest) ||
			!sameDashboardShareScope(frozen, current) {
			_, err := tx.ExecContext(held, `UPDATE iam.dashboard_share_authority SET revoked_at=clock_timestamp()
				WHERE token_hash=$1 AND revoked_at IS NULL`, digest)
			return err
		}
		u.PrincipalKind, u.Role, u.ScopeMode, u.ShareScope = PrincipalHuman, "viewer", ScopeRestricted, &frozen
		if frozen.Global {
			u.ScopeMode = ScopeGlobal
		}
		out = &u
		return nil
	})
	if err == nil && out == nil {
		return nil, ErrAuthTokenNotFound
	}
	return out, err
}

func sameDashboardShareScope(frozen ShareScope, current RBACNodeProjection) bool {
	if frozen.Global != current.Global || len(frozen.Nodes) != len(current.Nodes) {
		return false
	}
	for i, node := range frozen.Nodes {
		if !sameRBACDeviceNode(node, current.Nodes[i]) {
			return false
		}
	}
	return true
}

func (s *PGStore) dashboardShareTransaction(ctx context.Context, run func(context.Context, *sql.Tx) error) error {
	var result error
	err := withPGScopeAuthorityContext(ctx, s.db, false, func(held context.Context, conn *sql.Conn) {
		tx, err := conn.BeginTx(held, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
		if err != nil {
			result = err
			return
		}
		defer tx.Rollback()
		result = run(held, tx)
		if result == nil {
			result = tx.Commit()
		}
	})
	return errors.Join(err, result)
}
