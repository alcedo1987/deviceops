// ============================================================
// auth_mock.go - MockStore 的真实鉴权方法（内存实现）
// ============================================================

package store

import (
	"fmt"
	"time"

	"github.com/google/uuid"
)

func (s *MockStore) CreateUser(u User) error {
	u = normalizePrincipal(u)
	if err := validatePrincipal(u); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.users {
		if e.Username == u.Username {
			return fmt.Errorf("用户已存在: %s", u.Username)
		}
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = time.Now()
	}
	s.users = append(s.users, u)
	s.syncRegionLabelGrantsLocked(u.ID, u.Regions)
	return nil
}

func (s *MockStore) GetUserByUsername(username string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.users {
		if s.users[i].Username == username {
			u := s.users[i]
			u.LabelGrants = s.listUserLabelGrantsLocked(u.ID)
			return &u, nil
		}
	}
	return nil, fmt.Errorf("用户不存在: %s", username)
}

func (s *MockStore) GetUserByToken(tokenHash string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for _, t := range s.tokens {
		if t.TokenHash == tokenHash && t.revokedAt == nil && t.ExpiresAt.After(now) {
			for i := range s.users {
				if s.users[i].ID == t.UserID {
					u := s.users[i]
					u.ShareScope = t.ShareScope
					u.SessionLastSeenAt = cloneAccountTime(t.lastSeenAt)
					u.LabelGrants = s.listUserLabelGrantsLocked(u.ID)
					return &u, nil
				}
			}
		}
	}
	return nil, ErrAuthTokenNotFound
}

func (s *MockStore) CreateToken(t AuthToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now()
	}
	t.SessionKind, t.ClientSummary, t.ClientIPPrefix = "", "", ""
	if t.ShareScope == nil && t.ExpiresAt.After(time.Now()) && s.humanUserIndex(t.UserID) >= 0 {
		t.sessionID, t.SessionKind = uuid.NewString(), AuthSessionLegacyHuman
	}
	s.tokens = append(s.tokens, t)
	return nil
}

func (s *MockStore) DeleteToken(tokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.tokens[:0]
	for _, t := range s.tokens {
		if t.TokenHash != tokenHash {
			kept = append(kept, t)
		}
	}
	s.tokens = kept
	return nil
}

func (s *MockStore) CountUsers() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users), nil
}

func (s *MockStore) UpdateUser(u User) error {
	u = normalizePrincipal(u)
	if err := validatePrincipal(u); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.users {
		if s.users[i].ID == u.ID {
			s.users[i].Role = u.Role
			s.users[i].ScopeMode = u.ScopeMode
			s.users[i].Regions = u.Regions
			s.syncRegionLabelGrantsLocked(u.ID, u.Regions)
			return nil
		}
	}
	return fmt.Errorf("用户不存在: %s", u.ID)
}

func (s *MockStore) ListUsers() ([]User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]User, 0, len(s.users))
	for _, u := range s.users {
		u.PasswordHash = ""
		u.LabelGrants = s.listUserLabelGrantsLocked(u.ID)
		out = append(out, u)
	}
	return out, nil
}

func (s *MockStore) UpsertUserLabelGrant(g UserLabelGrant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if g.UserID == "" || g.Key == "" {
		return fmt.Errorf("user_id and key are required")
	}
	for _, existing := range s.userLabelGrants {
		if existing.UserID == g.UserID && existing.Key == g.Key && existing.Value == g.Value {
			return nil
		}
	}
	s.userLabelGrants = append(s.userLabelGrants, g)
	return nil
}

func (s *MockStore) DeleteUserLabelGrant(userID, key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.userLabelGrants[:0]
	for _, g := range s.userLabelGrants {
		if g.UserID == userID && g.Key == key && g.Value == value {
			continue
		}
		kept = append(kept, g)
	}
	s.userLabelGrants = kept
	return nil
}

func (s *MockStore) ListUserLabelGrants(userID string) ([]UserLabelGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listUserLabelGrantsLocked(userID), nil
}

func (s *MockStore) SyncRegionLabelGrants(userID string, regions []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.syncRegionLabelGrantsLocked(userID, regions)
	return nil
}

func (s *MockStore) syncRegionLabelGrantsLocked(userID string, regions []string) {
	kept := s.userLabelGrants[:0]
	for _, g := range s.userLabelGrants {
		if g.UserID == userID && g.Key == "region" {
			continue
		}
		kept = append(kept, g)
	}
	s.userLabelGrants = kept
	for _, region := range regions {
		if region == "" {
			continue
		}
		exists := false
		for _, g := range s.userLabelGrants {
			if g.UserID == userID && g.Key == "region" && g.Value == region {
				exists = true
				break
			}
		}
		if !exists {
			s.userLabelGrants = append(s.userLabelGrants, UserLabelGrant{UserID: userID, Key: "region", Value: region})
		}
	}
}

func (s *MockStore) listUserLabelGrantsLocked(userID string) []UserLabelGrant {
	out := make([]UserLabelGrant, 0)
	for _, g := range s.userLabelGrants {
		if g.UserID == userID {
			out = append(out, g)
		}
	}
	return out
}
