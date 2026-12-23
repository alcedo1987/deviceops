// ============================================================
// remote_desktop_mock.go - MockStore 的远程桌面会话审计（内存实现）
// ============================================================
// 语义与 PGStore 对齐（ADR-20260614-03 D5/D9）：append-only 留痕、单设备单活跃。
// 单活跃约束在内存里用 mutex + 扫描 active 行模拟 partial unique index。
// ============================================================

package store

import (
	"context"
	"database/sql"
	"sort"
	"time"
)

func (s *MockStore) CreateRemoteDesktopSession(ctx context.Context, sess RemoteDesktopSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.LabelScopeJSON == "" {
		sess.LabelScopeJSON = "[]"
	}
	if sess.StartedAt.IsZero() {
		sess.StartedAt = time.Now()
	}
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = time.Now()
	}
	s.rdSessions = append(s.rdSessions, sess)
	return nil
}

func (s *MockStore) GetRemoteDesktopSession(ctx context.Context, id string) (*RemoteDesktopSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rdSessions {
		if s.rdSessions[i].ID == id {
			cp := s.rdSessions[i]
			return &cp, nil
		}
	}
	return nil, sql.ErrNoRows
}

func (s *MockStore) ListRemoteDesktopAudit(ctx context.Context, deviceID string, page, pageSize int) ([]RemoteDesktopSession, int, error) {
	if !validRemoteDesktopAuditPage(page, pageSize) {
		return nil, 0, errRemoteDesktopAuditPagination
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var sessions []RemoteDesktopSession
	for _, session := range s.rdSessions {
		if session.DeviceID == deviceID {
			sessions = append(sessions, RemoteDesktopSession{
				ID: session.ID, Entry: session.Entry, Status: session.Status, StartedAt: session.StartedAt,
				ConfirmedAt: session.ConfirmedAt, EndedAt: session.EndedAt, DurationMs: session.DurationMs,
				EndReason: session.EndReason, CreatedAt: session.CreatedAt,
			})
		}
	}
	total := len(sessions)
	if total == 0 || page-1 > (total-1)/pageSize {
		return []RemoteDesktopSession{}, total, nil
	}
	sort.Slice(sessions, func(i, j int) bool {
		if sessions[i].CreatedAt.Equal(sessions[j].CreatedAt) {
			return sessions[i].ID > sessions[j].ID
		}
		return sessions[i].CreatedAt.After(sessions[j].CreatedAt)
	})
	start := (page - 1) * pageSize
	return sessions[start : start+min(pageSize, total-start)], total, nil
}

func (s *MockStore) GetActiveRemoteDesktopSessionForDevice(ctx context.Context, deviceID string) (*RemoteDesktopSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rdSessions {
		if s.rdSessions[i].DeviceID == deviceID && s.rdSessions[i].Status == RemoteDesktopStatusActive {
			cp := s.rdSessions[i]
			return &cp, nil
		}
	}
	return nil, nil
}

func (s *MockStore) ActivateRemoteDesktopSession(ctx context.Context, id string, confirmedAt, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i := range s.rdSessions {
		if s.rdSessions[i].ID == id {
			idx = i
		}
		// 单活跃约束：同一终端已有 active 行 → 忙（模拟 partial unique index）。
	}
	if idx < 0 || s.rdSessions[idx].Status != RemoteDesktopStatusPending {
		return sql.ErrNoRows
	}
	deviceID := s.rdSessions[idx].DeviceID
	for i := range s.rdSessions {
		if i != idx && s.rdSessions[i].DeviceID == deviceID && s.rdSessions[i].Status == RemoteDesktopStatusActive {
			return ErrRemoteDesktopBusy
		}
	}
	s.rdSessions[idx].Status = RemoteDesktopStatusActive
	s.rdSessions[idx].EndReason = RemoteDesktopReasonConfirm
	c := confirmedAt
	e := expiresAt
	s.rdSessions[idx].ConfirmedAt = &c
	s.rdSessions[idx].ExpiresAt = &e
	return nil
}

func (s *MockStore) EndRemoteDesktopSession(ctx context.Context, id, status, reason, takeoverBy string, endedAt time.Time, durationMs int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rdSessions {
		if s.rdSessions[i].ID != id {
			continue
		}
		if s.rdSessions[i].Status != RemoteDesktopStatusPending && s.rdSessions[i].Status != RemoteDesktopStatusActive {
			return nil // 幂等：已是终态
		}
		s.rdSessions[i].Status = status
		s.rdSessions[i].EndReason = reason
		s.rdSessions[i].TakeoverBySession = takeoverBy
		et := endedAt
		dm := durationMs
		s.rdSessions[i].EndedAt = &et
		s.rdSessions[i].DurationMs = &dm
		return nil
	}
	return nil
}

// AllRemoteDesktopSessionsForTest：测试用，返回审计行快照（验证 append-only 留痕）。
func (s *MockStore) AllRemoteDesktopSessionsForTest() []RemoteDesktopSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RemoteDesktopSession, len(s.rdSessions))
	copy(out, s.rdSessions)
	return out
}

// ForceExpireRemoteDesktopSessionForTest：测试用，把活跃会话的 expires_at 拨到过去（模拟 token 过期）。
func (s *MockStore) ForceExpireRemoteDesktopSessionForTest(id string, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rdSessions {
		if s.rdSessions[i].ID == id {
			e := at
			s.rdSessions[i].ExpiresAt = &e
		}
	}
}

func (s *MockStore) ExtendRemoteDesktopSession(ctx context.Context, id string, expiresAt, renewedAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rdSessions {
		if s.rdSessions[i].ID == id && s.rdSessions[i].Status == RemoteDesktopStatusActive {
			e := expiresAt
			r := renewedAt
			s.rdSessions[i].ExpiresAt = &e
			s.rdSessions[i].RenewCount++
			s.rdSessions[i].LastRenewedAt = &r
			return true, nil
		}
	}
	return false, nil
}
