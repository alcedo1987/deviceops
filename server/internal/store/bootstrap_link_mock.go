package store

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"time"
)

func (s *MockStore) CreateBootstrapLink(ctx context.Context, link BootstrapLink) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if link.ID == "" {
		return fmt.Errorf("bootstrap link id required")
	}
	if link.TokenPlaintext == "" {
		return fmt.Errorf("bootstrap link token required")
	}
	if link.MaxUses < 0 {
		return fmt.Errorf("max_uses 不能小于 0")
	}
	key, ok := s.installerKeys[link.InstallerKeyID]
	if !ok || !key.isManual() {
		return fmt.Errorf("installer key 不存在: %s", link.InstallerKeyID)
	}
	if err := validateInstallerKeyActive(key, time.Now()); err != nil {
		return err
	}
	if s.files[link.FileID].SetupOnly {
		return ErrBootstrapLinkInvalid
	}
	if link.CreatedAt.IsZero() {
		link.CreatedAt = time.Now()
	}
	stored := link
	stored.TokenHash = HashBootstrapToken(link.TokenPlaintext)
	stored.TokenPlaintext = ""
	stored.UseCount = 0
	stored.Revoked = false
	s.bootstrapLinks[stored.TokenHash] = &stored
	s.appendBootstrapLinkEventLocked(stored.ID, "create", stored.CreatedBy, "", "")
	return nil
}

func (s *MockStore) ConsumeBootstrapLink(ctx context.Context, tokenHash, clientIP string) (BootstrapLinkRender, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	link, ok := s.bootstrapLinks[tokenHash]
	if !ok {
		return BootstrapLinkRender{}, ErrBootstrapLinkInvalid
	}
	now := time.Now()
	if link.Revoked {
		return BootstrapLinkRender{}, ErrBootstrapLinkInvalid
	}
	if !link.ExpiresAt.IsZero() && now.After(link.ExpiresAt) {
		return BootstrapLinkRender{}, ErrBootstrapLinkInvalid
	}
	if link.MaxUses > 0 && link.UseCount >= link.MaxUses {
		return BootstrapLinkRender{}, ErrBootstrapLinkInvalid
	}
	key, ok := s.installerKeys[link.InstallerKeyID]
	if !ok || !key.isManual() || s.files[link.FileID].SetupOnly {
		return BootstrapLinkRender{}, ErrBootstrapLinkInvalid
	}
	if err := validateInstallerKeyActive(key, now); err != nil {
		return BootstrapLinkRender{}, ErrBootstrapLinkInvalid
	}
	if key.SecretPlaintext == "" {
		return BootstrapLinkRender{}, ErrBootstrapLinkInvalid
	}
	link.UseCount++
	t := now
	link.LastUsedAt = &t
	s.appendBootstrapLinkEventLocked(link.ID, "consume", "", clientIP, "")
	return BootstrapLinkRender{
		LinkID:         link.ID,
		InstallerKeyID: link.InstallerKeyID,
		InstallerKey:   key.SecretPlaintext,
		ServerHost:     link.ServerHost,
		ServerPort:     link.ServerPort,
		UseTLS:         link.UseTLS,
		FileID:         link.FileID,
		BatchLabel:     key.BatchLabel,
	}, nil
}

func (s *MockStore) ListBootstrapLinks(ctx context.Context, filter BootstrapLinkFilter) ([]BootstrapLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []BootstrapLink
	for _, link := range s.bootstrapLinks {
		if !s.manualInstallerKeyLocked(link.InstallerKeyID) || filter.ID != "" && link.ID != filter.ID {
			continue
		}
		if filter.InstallerKeyID != "" && link.InstallerKeyID != filter.InstallerKeyID {
			continue
		}
		if filter.Revoked != nil && link.Revoked != *filter.Revoked {
			continue
		}
		item := *link
		item.TokenPlaintext = ""
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *MockStore) RevokeBootstrapLink(ctx context.Context, id, actor, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, link := range s.bootstrapLinks {
		if link.ID == id {
			if link.Revoked || !s.manualInstallerKeyLocked(link.InstallerKeyID) {
				return sql.ErrNoRows
			}
			link.Revoked = true
			s.appendBootstrapLinkEventLocked(id, "revoke", actor, "", reason)
			return nil
		}
	}
	return sql.ErrNoRows
}

func (s *MockStore) ListBootstrapLinkEvents(ctx context.Context, linkID string, limit int) ([]BootstrapLinkEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, link := range s.bootstrapLinks {
		if link.ID == linkID && s.manualInstallerKeyLocked(link.InstallerKeyID) {
			return s.bootstrapLinkEventsLocked(linkID, limit), nil
		}
	}
	return nil, nil
}

func (s *MockStore) bootstrapLinkEventsLocked(linkID string, limit int) []BootstrapLinkEvent {
	var out []BootstrapLinkEvent
	for _, ev := range s.bootstrapEvents {
		if ev.LinkID == linkID {
			out = append(out, ev)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *MockStore) appendBootstrapLinkEventLocked(linkID, action, actor, clientIP, reason string) {
	s.bootstrapEvents = append(s.bootstrapEvents, BootstrapLinkEvent{
		ID:        int64(len(s.bootstrapEvents) + 1),
		LinkID:    linkID,
		Action:    action,
		Actor:     actor,
		ClientIP:  clientIP,
		Reason:    reason,
		CreatedAt: time.Now(),
	})
}
