package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

func (s *MockStore) humanUserIndex(userID string) int {
	return slices.IndexFunc(s.users, func(u User) bool { return u.ID == userID && u.PrincipalKind == PrincipalHuman })
}

func (s *MockStore) accountTokenIndex(tokenHash string) int {
	return slices.IndexFunc(s.tokens, func(t AuthToken) bool { return t.TokenHash == tokenHash })
}

func mockValidAccountToken(t AuthToken, now time.Time) bool {
	return t.ShareScope == nil && t.revokedAt == nil && t.ExpiresAt.After(now)
}

func (s *MockStore) currentAccountSession(tokenHash string, now time.Time) (userIndex, tokenIndex int, err error) {
	ti := s.accountTokenIndex(tokenHash)
	if ti >= 0 {
		t := s.tokens[ti]
		if mockValidAccountToken(t, now) && (t.SessionKind == AuthSessionBrowser || t.SessionKind == AuthSessionLegacyHuman || t.SessionKind == "") {
			if ui := s.humanUserIndex(t.UserID); ui >= 0 {
				return ui, ti, nil
			}
		}
	}
	return -1, -1, ErrAuthTokenNotFound
}

func mockNewAccountSession(t AuthToken, now time.Time) AuthToken {
	t.sessionID = uuid.NewString()
	t.CreatedAt, t.lastSeenAt, t.revokedAt = now, &now, nil
	return t
}

func (s *MockStore) CreateHumanLoginToken(ctx context.Context, token AuthToken, verifiedPasswordHash string) error {
	if err := validateHumanLoginToken(token); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	i := s.humanUserIndex(token.UserID)
	if i < 0 || verifiedPasswordHash == "" || s.users[i].PasswordHash != verifiedPasswordHash {
		return ErrPasswordStateChanged
	}
	if s.accountTokenIndex(token.TokenHash) >= 0 {
		return errors.New("account login token already exists")
	}
	s.tokens = append(s.tokens, mockNewAccountSession(token, time.Now()))
	return nil
}

func (s *MockStore) ReservePasswordChange(ctx context.Context, tokenHash string) (PasswordChangeSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return PasswordChangeSnapshot{}, err
	}
	now := time.Now()
	ui, _, err := s.currentAccountSession(tokenHash, now)
	if err != nil {
		return PasswordChangeSnapshot{}, err
	}
	user := s.users[ui]
	w := s.passwordAttempts[user.ID]
	if w.count == 0 || !now.Before(w.started.Add(passwordAttemptPeriod)) {
		w = passwordAttemptWindow{started: now}
	}
	if w.count >= passwordAttemptLimit {
		return PasswordChangeSnapshot{}, &PasswordRateLimitError{RetryAfter: w.started.Add(passwordAttemptPeriod).Sub(now)}
	}
	w.count++
	if s.passwordAttempts == nil {
		s.passwordAttempts = make(map[string]passwordAttemptWindow)
	}
	s.passwordAttempts[user.ID] = w
	return PasswordChangeSnapshot{UserID: user.ID, PasswordHash: user.PasswordHash}, nil
}

func (s *MockStore) RecordPasswordRejection(ctx context.Context, tokenHash string, snapshot PasswordChangeSnapshot, requestID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	ui, ti, err := s.currentAccountSession(tokenHash, time.Now())
	if err != nil {
		return err
	}
	if s.users[ui].ID != snapshot.UserID {
		return ErrAuthTokenNotFound
	}
	if s.users[ui].PasswordHash != snapshot.PasswordHash {
		return ErrPasswordStateChanged
	}
	s.securityAudit = append(s.securityAudit, accountSecurityAudit{
		userID: snapshot.UserID, action: "password_rejected", outcome: "rejected",
		sourceSessionID: s.tokens[ti].sessionID, requestID: accountRequestID(requestID),
	})
	return nil
}

func mockRevokeAccountToken(t *AuthToken, now time.Time) {
	t.revokedAt = &now
	if t.ExpiresAt.After(now) {
		t.ExpiresAt = now
	}
}

func (s *MockStore) ChangeOwnPassword(ctx context.Context, tokenHash string, snapshot PasswordChangeSnapshot, newPasswordHash string, replacement AuthToken, requestID string) (int, error) {
	if replacement.SessionKind != AuthSessionBrowser || replacement.UserID != snapshot.UserID ||
		replacement.TokenHash == tokenHash || newPasswordHash == "" {
		return 0, errors.New("invalid account password replacement")
	}
	if err := validateHumanLoginToken(replacement); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	now := time.Now()
	ui, ti, err := s.currentAccountSession(tokenHash, now)
	if err != nil {
		return 0, err
	}
	if s.users[ui].ID != snapshot.UserID {
		return 0, ErrAuthTokenNotFound
	}
	if s.users[ui].PasswordHash != snapshot.PasswordHash {
		return 0, ErrPasswordStateChanged
	}
	if s.accountTokenIndex(replacement.TokenHash) >= 0 {
		return 0, errors.New("account login token already exists")
	}
	currentID := s.tokens[ti].sessionID
	replacement = mockNewAccountSession(replacement, now)
	s.users[ui].PasswordHash = newPasswordHash
	revoked := 0
	kept := s.tokens[:0]
	for _, t := range s.tokens {
		if t.UserID == snapshot.UserID && mockValidAccountToken(t, now) {
			if t.TokenHash != tokenHash {
				revoked++
			}
			if t.sessionID == "" {
				continue
			}
			mockRevokeAccountToken(&t, now)
		}
		kept = append(kept, t)
	}
	s.tokens = append(kept, replacement)
	delete(s.passwordAttempts, snapshot.UserID)
	s.securityAudit = append(s.securityAudit, accountSecurityAudit{
		userID: snapshot.UserID, action: "password_changed", outcome: "succeeded",
		sourceSessionID: currentID, targetSessionID: replacement.sessionID,
		revokedCount: &revoked, requestID: accountRequestID(requestID),
	})
	return revoked, nil
}

func (s *MockStore) ListOwnSessions(ctx context.Context, tokenHash string, page, pageSize int) (AccountSessionPage, error) {
	offset, err := accountSessionOffset(page, pageSize)
	if err != nil {
		return AccountSessionPage{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return AccountSessionPage{}, err
	}
	now := time.Now()
	ui, ti, err := s.currentAccountSession(tokenHash, now)
	if err != nil {
		return AccountSessionPage{}, err
	}
	out := AccountSessionPage{Sessions: []AccountSession{}, Page: page, PageSize: pageSize, CurrentSessionID: s.tokens[ti].sessionID}
	var matches []AccountSession
	for _, t := range s.tokens {
		if t.UserID != s.users[ui].ID || t.sessionID == "" || !mockValidAccountToken(t, now) {
			continue
		}
		entry := AccountSession{SessionID: t.sessionID, Kind: t.SessionKind, CreatedAt: t.CreatedAt.UTC(),
			ExpiresAt: t.ExpiresAt.UTC(), Current: t.TokenHash == tokenHash}
		if t.ClientSummary != "" {
			entry.ClientSummary = &t.ClientSummary
		}
		if t.ClientIPPrefix != "" {
			entry.ClientIPPrefix = &t.ClientIPPrefix
		}
		if t.lastSeenAt != nil {
			seen := t.lastSeenAt.UTC()
			entry.LastSeenAt = &seen
		}
		matches = append(matches, entry)
	}
	out.Total = len(matches)
	if offset >= out.Total {
		return out, nil
	}
	slices.SortFunc(matches, func(a, b AccountSession) int {
		if a.Current != b.Current {
			if a.Current {
				return -1
			}
			return 1
		}
		if !a.CreatedAt.Equal(b.CreatedAt) {
			return b.CreatedAt.Compare(a.CreatedAt)
		}
		return strings.Compare(b.SessionID, a.SessionID)
	})
	out.Sessions = matches[offset : offset+min(pageSize, out.Total-offset)]
	return out, nil
}

func (s *MockStore) RevokeOwnSession(ctx context.Context, tokenHash, sessionID, requestID string) error {
	if !canonicalAccountUUID(sessionID) {
		return ErrSessionNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	ui, ti, err := s.currentAccountSession(tokenHash, now)
	if err != nil {
		return err
	}
	currentID := s.tokens[ti].sessionID
	if currentID == sessionID {
		return ErrCurrentSession
	}
	for i := range s.tokens {
		t := &s.tokens[i]
		if t.UserID == s.users[ui].ID && t.sessionID == sessionID && mockValidAccountToken(*t, now) {
			mockRevokeAccountToken(t, now)
			count := 1
			s.securityAudit = append(s.securityAudit, accountSecurityAudit{
				userID: t.UserID, action: "session_revoked", outcome: "succeeded",
				sourceSessionID: currentID, targetSessionID: sessionID, revokedCount: &count,
				requestID: accountRequestID(requestID),
			})
			return nil
		}
	}
	return ErrSessionNotFound
}

func (s *MockStore) TouchAccountSession(ctx context.Context, tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	now := time.Now()
	i := s.accountTokenIndex(tokenHash)
	if i >= 0 {
		t := &s.tokens[i]
		if t.sessionID != "" && s.humanUserIndex(t.UserID) >= 0 && mockValidAccountToken(*t, now) &&
			(t.lastSeenAt == nil || t.lastSeenAt.Before(now.Add(-accountSeenInterval))) {
			t.lastSeenAt = &now
		}
	}
	return nil
}
