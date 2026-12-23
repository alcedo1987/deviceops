// ============================================================
// remote_desktop_store.go - 远程桌面会话审计存储（S1 · ADR-20260614-03 D5/D9）
// ============================================================
// remote_desktop_sessions 表的 PGStore 实现。append-only 语义：
//   - 行只由系统在会话生命周期推进时写入/更新，不暴露改/删 API；
//   - 发起（pending）、越权拒绝（denied）也必须落库（失败留痕，D5）；
//   - confirm 激活（pending→active）、结束/过期/接管（→ended/expired）更新同一行；
//   - 单设备单活跃由表上的 partial unique index 兜底（D9）。
// ============================================================

package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// 会话状态取值（与 schema 注释 + ADR-20260614-03 D5 对齐）。
const (
	RemoteDesktopStatusPending = "pending" // 已发起，未 confirm（不可用会话）
	RemoteDesktopStatusActive  = "active"  // 已 confirm，会话生效
	RemoteDesktopStatusEnded   = "ended"   // 正常结束 / 被接管
	RemoteDesktopStatusExpired = "expired" // TTL 到期
	RemoteDesktopStatusDenied  = "denied"  // 越权 / 忙，发起即被拒（留痕）

	// 结束 / 拒绝原因（end_reason 列），用于审计回看。
	RemoteDesktopReasonConfirm      = "confirm"            // confirm 成功（active 起点占位，非结束）
	RemoteDesktopReasonManual       = "manual"             // 主动结束
	RemoteDesktopReasonDisconnect   = "disconnected"       // guacd 或设备数据通道断开
	RemoteDesktopReasonNoClient     = "connection_timeout" // 已签发连接，客户端未接入
	RemoteDesktopReasonExpire       = "expire"             // 过期断开
	RemoteDesktopReasonTakeover     = "takeover"           // 被 admin 强制接管（ended-by-takeover）
	RemoteDesktopReasonDenyViewer   = "denied:viewer"      // viewer 无写权限
	RemoteDesktopReasonDenyScope    = "denied:scope"       // 标签 scope 外
	RemoteDesktopReasonDenyBusy     = "denied:busy"        // 终端已有活跃会话，非 admin
	RemoteDesktopReasonDenyOffline  = "denied:offline"
	RemoteDesktopReasonDenyNotFound = "denied:not_found"
)

// ErrRemoteDesktopBusy：目标终端已有活跃会话（D9 单活跃约束）。
var ErrRemoteDesktopBusy = errors.New("remote desktop: 目标终端已有活跃会话")

var ErrRemoteDesktopSelectionUsed = errors.New("remote desktop: selection preflight already started")

var errRemoteDesktopAuditPagination = errors.New("remote desktop: invalid audit pagination")

func validRemoteDesktopAuditPage(page, pageSize int) bool {
	return page >= 1 && (pageSize == 10 || pageSize == 20 || pageSize == 50)
}

// RemoteDesktopSession：一次远程桌面会话的审计记录。
type RemoteDesktopSession struct {
	ID                string
	InitiatorUserID   string
	InitiatorUsername string
	DeviceID          string
	LabelScopeJSON    string // 标签 scope 快照（JSON 数组字符串）
	Entry             string // dashboard | chat
	ClientIP          string
	Status            string
	EndReason         string
	StartedAt         time.Time
	ConfirmedAt       *time.Time
	ExpiresAt         *time.Time
	EndedAt           *time.Time
	DurationMs        *int64
	RenewCount        int
	LastRenewedAt     *time.Time
	TakeoverBySession string
	CreatedAt         time.Time
}

// CreateRemoteDesktopSession：插入一条会话审计（发起 pending / 越权 denied 均经此落库）。
func (s *PGStore) CreateRemoteDesktopSession(ctx context.Context, sess RemoteDesktopSession) error {
	_, err := insertRemoteDesktopSession(ctx, s.db.ExecContext, remoteDesktopInsert, sess)
	return err
}

// CreateJarvisRemoteDesktopSession consumes the verified turn ID once, using
// the existing session primary key to persist that decision across restarts.
func (s *PGStore) CreateJarvisRemoteDesktopSession(ctx context.Context, turnID string, sess RemoteDesktopSession) (string, error) {
	sess.ID = uuid.NewSHA1(uuid.NameSpaceOID, []byte("deviceops-jarvis-remote-preflight:"+turnID)).String()
	exec := s.db.ExecContext
	if lease, ok := ctx.Value(scopeLeaseKey{}).(*scopeLease); ok && lease.db == s.db && lease.active.Load() {
		exec = lease.conn.ExecContext
	}
	result, err := insertRemoteDesktopSession(ctx, exec, remoteDesktopInsert+" ON CONFLICT (id) DO NOTHING", sess)
	if err != nil {
		return "", err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return "", err
	}
	if count == 0 {
		return "", ErrRemoteDesktopSelectionUsed
	}
	return sess.ID, nil
}

const remoteDesktopInsert = `
	INSERT INTO ops.remote_desktop_sessions
		(id, initiator_user_id, initiator_username, device_id, label_scope,
		 entry, client_ip, status, end_reason, started_at, expires_at)
	VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, $8, $9, NOW(), $10)
`

func insertRemoteDesktopSession(ctx context.Context, exec func(context.Context, string, ...any) (sql.Result, error),
	statement string, sess RemoteDesktopSession,
) (sql.Result, error) {
	scope := sess.LabelScopeJSON
	if scope == "" {
		scope = "[]"
	}
	return exec(ctx, statement, sess.ID, sess.InitiatorUserID, sess.InitiatorUsername, sess.DeviceID, scope,
		sess.Entry, sess.ClientIP, sess.Status, sess.EndReason, sess.ExpiresAt)
}

// GetRemoteDesktopSession：按 id 取会话。
func (s *PGStore) GetRemoteDesktopSession(ctx context.Context, id string) (*RemoteDesktopSession, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, initiator_user_id, initiator_username, device_id, label_scope::text,
		       entry, client_ip, status, end_reason, started_at, confirmed_at,
		       expires_at, ended_at, duration_ms, renew_count, last_renewed_at,
		       takeover_by_session, created_at
		FROM ops.remote_desktop_sessions WHERE id = $1
	`, id)
	return scanRemoteDesktopSession(row)
}

// ListRemoteDesktopAudit reads the public audit fields for one device. Count
// and page share a snapshot so concurrent sessions cannot skew pagination.
func (s *PGStore) ListRemoteDesktopAudit(ctx context.Context, deviceID string, page, pageSize int) ([]RemoteDesktopSession, int, error) {
	if !validRemoteDesktopAuditPage(page, pageSize) {
		return nil, 0, errRemoteDesktopAuditPagination
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM ops.remote_desktop_sessions WHERE device_id = $1`, deviceID).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 || page-1 > (total-1)/pageSize {
		return []RemoteDesktopSession{}, total, tx.Commit()
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT id, entry, status, started_at, confirmed_at, ended_at, duration_ms, end_reason, created_at
		FROM ops.remote_desktop_sessions
		WHERE device_id = $1
		ORDER BY created_at DESC, id DESC
		LIMIT $2 OFFSET $3
	`, deviceID, pageSize, (page-1)*pageSize)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	sessions := make([]RemoteDesktopSession, 0, pageSize)
	for rows.Next() {
		var session RemoteDesktopSession
		if err := rows.Scan(&session.ID, &session.Entry, &session.Status, &session.StartedAt, &session.ConfirmedAt,
			&session.EndedAt, &session.DurationMs, &session.EndReason, &session.CreatedAt); err != nil {
			return nil, 0, err
		}
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return sessions, total, tx.Commit()
}

// GetActiveRemoteDesktopSessionForDevice：取目标终端当前活跃会话（无则 nil, nil）。
func (s *PGStore) GetActiveRemoteDesktopSessionForDevice(ctx context.Context, deviceID string) (*RemoteDesktopSession, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, initiator_user_id, initiator_username, device_id, label_scope::text,
		       entry, client_ip, status, end_reason, started_at, confirmed_at,
		       expires_at, ended_at, duration_ms, renew_count, last_renewed_at,
		       takeover_by_session, created_at
		FROM ops.remote_desktop_sessions
		WHERE device_id = $1 AND status = 'active'
		LIMIT 1
	`, deviceID)
	sess, err := scanRemoteDesktopSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return sess, err
}

// ActivateRemoteDesktopSession：pending→active（confirm 第二步）。
// 设置 confirmed_at / expires_at。若该设备已有活跃会话（partial unique index 冲突）→ ErrRemoteDesktopBusy。
func (s *PGStore) ActivateRemoteDesktopSession(ctx context.Context, id string, confirmedAt, expiresAt time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE ops.remote_desktop_sessions
		SET status = 'active', end_reason = $2, confirmed_at = $3, expires_at = $4
		WHERE id = $1 AND status = 'pending'
	`, id, RemoteDesktopReasonConfirm, confirmedAt, expiresAt)
	if err != nil {
		if isUniqueViolation(err) {
			return ErrRemoteDesktopBusy
		}
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// EndRemoteDesktopSession：结束会话（→ended / expired），可选记录接管方会话 id（D9 接管）。
// 仅对当前 active 或 pending 的会话生效；幂等（已是终态则 RowsAffected=0，不报错）。
func (s *PGStore) EndRemoteDesktopSession(ctx context.Context, id, status, reason, takeoverBy string, endedAt time.Time, durationMs int64) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE ops.remote_desktop_sessions
		SET status = $2, end_reason = $3, ended_at = $4, duration_ms = $5, takeover_by_session = $6
		WHERE id = $1 AND status IN ('pending', 'active')
	`, id, status, reason, endedAt, durationMs, takeoverBy)
	return err
}

// ExtendRemoteDesktopSession：会话续期（D4 轻量再确认）。续期入审计：renew_count++ + last_renewed_at + 新 expires_at。
// 仅对 active 会话生效；返回是否命中。
func (s *PGStore) ExtendRemoteDesktopSession(ctx context.Context, id string, expiresAt, renewedAt time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE ops.remote_desktop_sessions
		SET expires_at = $2, renew_count = renew_count + 1, last_renewed_at = $3
		WHERE id = $1 AND status = 'active'
	`, id, expiresAt, renewedAt)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// scanRemoteDesktopSession：把一行扫进 RemoteDesktopSession。
func scanRemoteDesktopSession(row interface{ Scan(...interface{}) error }) (*RemoteDesktopSession, error) {
	var s RemoteDesktopSession
	err := row.Scan(
		&s.ID, &s.InitiatorUserID, &s.InitiatorUsername, &s.DeviceID, &s.LabelScopeJSON,
		&s.Entry, &s.ClientIP, &s.Status, &s.EndReason, &s.StartedAt, &s.ConfirmedAt,
		&s.ExpiresAt, &s.EndedAt, &s.DurationMs, &s.RenewCount, &s.LastRenewedAt,
		&s.TakeoverBySession, &s.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// isUniqueViolation：是否为 Postgres 唯一约束冲突（SQLSTATE 23505）。
// 不引入 lib/pq 类型断言依赖，按错误文本兜底匹配（足够区分 active 唯一索引冲突）。
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "23505") ||
		strings.Contains(msg, "duplicate key") ||
		strings.Contains(msg, "uniq_rd_active_per_device")
}
