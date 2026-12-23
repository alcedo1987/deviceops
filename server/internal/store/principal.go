package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

func normalizePrincipal(u User) User {
	if u.ScopeMode == "" {
		u.ScopeMode = ScopeRestricted
	}
	if u.PrincipalKind == "" {
		u.PrincipalKind = PrincipalHuman
	}
	return u
}

func validatePrincipal(u User) error {
	switch u.PrincipalKind {
	case PrincipalHuman:
		if u.ServiceTarget == "" && (u.ScopeMode == ScopeRestricted || u.ScopeMode == ScopeGlobal) {
			return nil
		}
	case PrincipalService:
		if u.ScopeMode == ScopeRestricted && u.Role == "viewer" && u.ServiceTarget != "" {
			return nil
		}
	}
	return errors.New("invalid principal scope or kind")
}

// ScopeAuthority serializes management requests that read or mutate authorization.
// All participating gateways must use the same PostgreSQL database.
type ScopeAuthority interface {
	WithScopeAuthority(ctx context.Context, write bool, run func()) error
}

// ContextScopeAuthority lets synchronous HTTP store calls reuse their existing lease.
type ContextScopeAuthority interface {
	WithScopeAuthorityContext(ctx context.Context, write bool, run func(context.Context)) error
}

const scopeAuthorityLock = 0x44564f5053303031 // DeviceOps management authority.

type scopeLeaseKey struct{}

type scopeLease struct {
	db     *sql.DB
	conn   *sql.Conn
	write  bool
	active atomic.Bool
}

// WithPGScopeAuthority also protects the independent recovery controller. A
// dedicated connection owns the advisory lock while the handler uses the pool.
func WithPGScopeAuthority(ctx context.Context, db *sql.DB, write bool, run func()) error {
	return withPGScopeAuthorityContext(ctx, db, write, func(context.Context, *sql.Conn) { run() })
}

func withPGScopeAuthorityContext(ctx context.Context, db *sql.DB, write bool, run func(context.Context, *sql.Conn)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if lease, ok := ctx.Value(scopeLeaseKey{}).(*scopeLease); ok && lease.db == db && lease.active.Load() {
		if write && !lease.write {
			return errors.New("scope authority: cannot upgrade a shared lease")
		}
		run(ctx, lease.conn)
		return nil
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	lock, unlock := "pg_advisory_lock_shared", "pg_advisory_unlock_shared"
	if write {
		lock, unlock = "pg_advisory_lock", "pg_advisory_unlock"
	}
	// Mark the connection unusable when lock acquisition is interrupted or
	// release cannot be proven. A pooled session must never retain the lock.
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("SELECT %s($1)", lock), int64(scopeAuthorityLock)); err != nil {
		discardScopeConnection(conn)
		return err
	}
	defer func() {
		unlockCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancel()
		if _, err := conn.ExecContext(unlockCtx, fmt.Sprintf("SELECT %s($1)", unlock), int64(scopeAuthorityLock)); err != nil {
			discardScopeConnection(conn)
		}
	}()
	lease := &scopeLease{db: db, conn: conn, write: write}
	lease.active.Store(true)
	defer lease.active.Store(false)
	run(context.WithValue(ctx, scopeLeaseKey{}, lease), conn)
	return nil
}

func discardScopeConnection(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}

func (s *PGStore) WithScopeAuthority(ctx context.Context, write bool, run func()) error {
	return WithPGScopeAuthority(ctx, s.db, write, run)
}

func (s *PGStore) WithScopeAuthorityContext(ctx context.Context, write bool, run func(context.Context)) error {
	return withPGScopeAuthorityContext(ctx, s.db, write, func(held context.Context, _ *sql.Conn) { run(held) })
}

var mockScopeAuthority sync.RWMutex

func (s *MockStore) WithScopeAuthority(ctx context.Context, write bool, run func()) error {
	if write {
		mockScopeAuthority.Lock()
		defer mockScopeAuthority.Unlock()
	} else {
		mockScopeAuthority.RLock()
		defer mockScopeAuthority.RUnlock()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	run()
	return nil
}

type PrincipalAccessChange struct {
	Role      string
	ScopeMode string
	Add       *UserLabelGrant
	Remove    *UserLabelGrant
	Clear     bool
}

func (c PrincipalAccessChange) apply(u *User) error {
	if c.Role != "" {
		u.Role = c.Role
	}
	if c.ScopeMode != "" {
		u.ScopeMode = c.ScopeMode
	}
	return validatePrincipal(*u)
}

func (s *PGStore) ChangePrincipalAccess(id string, c PrincipalAccessChange) (*User, error) {
	return s.ChangePrincipalAccessContext(context.Background(), id, c)
}

// ErrRBACLegacyAccessRetired indicates an old account role or label write
// attempted to modify authority outside the explicit binding API.
var ErrRBACLegacyAccessRetired = ErrRBACMutationForbidden

func (s *PGStore) ChangePrincipalAccessContext(ctx context.Context, id string, c PrincipalAccessChange) (*User, error) {
	if id == RBACProtectedUserID {
		return nil, ErrRBACLastAdmin
	}
	return nil, ErrRBACLegacyAccessRetired
}

func readPrincipalForChange(ctx context.Context, tx *sql.Tx, id string) (User, bool, error) {
	u := User{ID: id}
	var disabled bool
	err := tx.QueryRowContext(ctx, `SELECT username, role, scope_mode, principal_kind, service_target, created_at,
		rbac_disabled_at IS NOT NULL FROM iam.users WHERE id=$1 FOR UPDATE`, id).
		Scan(&u.Username, &u.Role, &u.ScopeMode, &u.PrincipalKind, &u.ServiceTarget, &u.CreatedAt, &disabled)
	return u, disabled, err
}

func finishPrincipalChange(ctx context.Context, tx *sql.Tx, _ User, _ bool) error {
	if err := requireActiveGlobalAdmin(ctx, tx); err != nil {
		return err
	}
	return bumpRBACVersion(ctx, tx)
}

func (s *MockStore) ChangePrincipalAccess(id string, c PrincipalAccessChange) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.users {
		if s.users[i].ID != id {
			continue
		}
		u := s.users[i]
		if err := c.apply(&u); err != nil {
			return nil, err
		}
		kept := s.userLabelGrants[:0]
		for _, grant := range s.userLabelGrants {
			if grant.UserID == id && (c.Clear || c.Remove != nil &&
				c.Remove.Key == grant.Key && c.Remove.Value == grant.Value) {
				continue
			}
			kept = append(kept, grant)
		}
		s.userLabelGrants = kept
		if c.Add != nil {
			grant := *c.Add
			grant.UserID = id
			for _, old := range s.userLabelGrants {
				if old == grant {
					grant.Key = ""
					break
				}
			}
			if grant.Key != "" {
				s.userLabelGrants = append(s.userLabelGrants, grant)
			}
		}
		u.LabelGrants = s.listUserLabelGrantsLocked(id)
		u.Regions = regionsFromLabelGrants(u.LabelGrants)
		s.users[i] = u
		return &u, nil
	}
	return nil, sql.ErrNoRows
}

// ShareScope is the maximum scope captured at link issuance. The gateway
// intersects it with the current user and restricts the requested page.
type ShareScope struct {
	Path   string
	Global bool
	Nodes  []RBACDeviceNode
	Grants []UserLabelGrant
}
