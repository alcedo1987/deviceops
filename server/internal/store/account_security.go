package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"
)

const (
	AuthSessionBrowser     = "browser"
	AuthSessionCLI         = "cli"
	AuthSessionLegacyHuman = "legacy_human"

	passwordAttemptLimit  = 5
	passwordAttemptPeriod = 15 * time.Minute
	accountSeenInterval   = 5 * time.Minute
)

var (
	ErrAuthTokenNotFound    = fmt.Errorf("auth token not found: %w", sql.ErrNoRows)
	ErrPasswordStateChanged = errors.New("password state changed")
	ErrSessionNotFound      = errors.New("account session not found")
	ErrCurrentSession       = errors.New("current session requires logout")
)

// AccountSecurityStore receives only an already domain-separated auth digest and
// bcrypt hashes. The server owns origin/credential checks and the ScopeAuthority
// leases. The store rechecks token ownership and state before any account write.
type AccountSecurityStore interface {
	CreateHumanLoginToken(ctx context.Context, token AuthToken, verifiedPasswordHash string) error
	ReservePasswordChange(ctx context.Context, tokenHash string) (PasswordChangeSnapshot, error)
	RecordPasswordRejection(ctx context.Context, tokenHash string, snapshot PasswordChangeSnapshot, requestID string) error
	ChangeOwnPassword(ctx context.Context, tokenHash string, snapshot PasswordChangeSnapshot, newPasswordHash string, replacement AuthToken, requestID string) (int, error)
	ListOwnSessions(ctx context.Context, tokenHash string, page, pageSize int) (AccountSessionPage, error)
	RevokeOwnSession(ctx context.Context, tokenHash, sessionID, requestID string) error
	TouchAccountSession(ctx context.Context, tokenHash string) error
}

type PasswordChangeSnapshot struct {
	UserID       string `json:"-"`
	PasswordHash string `json:"-"`
}

type PasswordRateLimitError struct {
	RetryAfter time.Duration
}

func (*PasswordRateLimitError) Error() string { return "account password verification rate limited" }

type AccountSession struct {
	SessionID      string     `json:"session_id"`
	Kind           string     `json:"kind"`
	ClientSummary  *string    `json:"client_summary"`
	ClientIPPrefix *string    `json:"client_ip_prefix"`
	CreatedAt      time.Time  `json:"created_at"`
	LastSeenAt     *time.Time `json:"last_seen_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	Current        bool       `json:"current"`
}

type AccountSessionPage struct {
	Sessions         []AccountSession `json:"sessions"`
	CurrentSessionID string           `json:"current_session_id"`
	Page             int              `json:"page"`
	PageSize         int              `json:"page_size"`
	Total            int              `json:"total"`
}

type passwordAttemptWindow struct {
	started time.Time
	count   int
}

type accountSecurityAudit struct {
	userID, action, outcome, sourceSessionID, targetSessionID, requestID string
	revokedCount                                                         *int
}

func validateHumanLoginToken(t AuthToken) error {
	if t.ShareScope != nil || t.TokenHash == "" || t.UserID == "" ||
		(t.SessionKind != AuthSessionBrowser && t.SessionKind != AuthSessionCLI) {
		return errors.New("invalid human login token")
	}
	if !validAccountClientSummary(t.SessionKind, t.ClientSummary) {
		return errors.New("invalid account client summary")
	}
	if t.ClientIPPrefix != "" {
		prefix, err := netip.ParsePrefix(t.ClientIPPrefix)
		if err != nil || prefix.Masked().String() != t.ClientIPPrefix ||
			!(prefix.Addr().Is4() && prefix.Bits() == 24 || prefix.Addr().Is6() && !prefix.Addr().Is4In6() && prefix.Bits() == 48) {
			return errors.New("invalid account client IP prefix")
		}
	}
	return nil
}

// Accept only the coarse output of the HTTP classifier. In particular, no
// caller may persist an arbitrary User-Agent as display metadata.
func validAccountClientSummary(kind, summary string) bool {
	if summary == "" {
		return true
	}
	if kind == AuthSessionCLI {
		return summary == "CLI"
	}
	family, system, hasSystem := strings.Cut(summary, " / ")
	switch family {
	case "Browser", "Edge", "Firefox", "Chrome", "Safari":
	default:
		return false
	}
	if !hasSystem {
		return true
	}
	switch system {
	case "Windows", "Android", "iOS", "macOS", "Linux":
		return true
	default:
		return false
	}
}

func accountSessionOffset(page, pageSize int) (int, error) {
	if page < 1 || (pageSize != 10 && pageSize != 20 && pageSize != 50) || page-1 > math.MaxInt/pageSize {
		return 0, errors.New("invalid account session pagination")
	}
	return (page - 1) * pageSize, nil
}

func canonicalAccountUUID(id string) bool {
	u, err := uuid.Parse(id)
	return err == nil && u != uuid.Nil && u.String() == id
}

func accountRequestID(id string) string {
	if canonicalAccountUUID(id) {
		return id
	}
	return ""
}

func cloneAccountTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	copy := *t
	return &copy
}
