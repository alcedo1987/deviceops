package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ErrBootstrapLinkInvalid：拉取端点统一对外错误(不区分不存在/过期/吊销/超限,避免 oracle)。
var ErrBootstrapLinkInvalid = errors.New("bootstrap link invalid")

// BootstrapLink：运维签发的短时引导链接元数据。TokenPlaintext 仅创建时存在,绝不落库/回显二次。
type BootstrapLink struct {
	ID             string
	TokenHash      string
	TokenPlaintext string
	InstallerKeyID string
	ServerHost     string
	ServerPort     int
	UseTLS         bool
	FileID         string
	MaxUses        int
	UseCount       int
	Revoked        bool
	CreatedBy      string
	CreatedAt      time.Time
	LastUsedAt     *time.Time
	ExpiresAt      time.Time
}

// BootstrapLinkFilter：list 过滤。
type BootstrapLinkFilter struct {
	ID             string
	InstallerKeyID string
	Revoked        *bool
	Limit          int
}

// BootstrapLinkRender：consume 成功后供拉取端点渲染装机配置用的明文集合。
// 含 installer_key 明文 —— 仅在内存中存在到响应写出为止,绝不写日志。
type BootstrapLinkRender struct {
	LinkID         string
	InstallerKeyID string
	InstallerKey   string
	ServerHost     string
	ServerPort     int
	UseTLS         bool
	FileID         string
	BatchLabel     string
}

// BootstrapLinkEvent：审计事件。
type BootstrapLinkEvent struct {
	ID        int64
	LinkID    string
	Action    string
	Actor     string
	ClientIP  string
	Reason    string
	CreatedAt time.Time
}

// GenerateBootstrapLinkID：生成公开标识(用于 list/revoke,非凭据)。
func GenerateBootstrapLinkID() (string, error) {
	b := make([]byte, 10)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return "bl_" + hex.EncodeToString(b), nil
}

// GenerateBootstrapToken：生成高熵 token 明文(32 字节 hex)。
func GenerateBootstrapToken() (string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// HashBootstrapToken：token 明文 → sha256 hex(库里只存 hash)。
func HashBootstrapToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

// CreateBootstrapLink：签发链接。要求引用的 installer key 存在且处于 active(未吊销/未过期)。
// 调用方负责把 token 明文(link.TokenPlaintext)拼成一次性 URL 回显,仅此一次。
func (s *PGStore) CreateBootstrapLink(ctx context.Context, link BootstrapLink) error {
	if link.ID == "" {
		return fmt.Errorf("bootstrap link id required")
	}
	if link.TokenPlaintext == "" {
		return fmt.Errorf("bootstrap link token required")
	}
	if link.InstallerKeyID == "" {
		return fmt.Errorf("installer_key_id required")
	}
	if link.MaxUses < 0 {
		return fmt.Errorf("max_uses 不能小于 0")
	}
	if link.CreatedAt.IsZero() {
		link.CreatedAt = time.Now()
	}
	tokenHash := HashBootstrapToken(link.TokenPlaintext)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	key, err := pgGetInstallerKeyForUpdateTx(ctx, tx, link.InstallerKeyID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("installer key 不存在: %s", link.InstallerKeyID)
		}
		return err
	}
	if err := validateInstallerKeyActive(key, time.Now()); err != nil {
		return err
	}
	setupOnly, err := bootstrapSetupOnlyFile(ctx, tx, link.FileID)
	if err != nil {
		return err
	}
	if setupOnly {
		return ErrBootstrapLinkInvalid
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO fleet.bootstrap_links (
			id, token_hash, installer_key_id, server_host, server_port, use_tls,
			file_id, max_uses, use_count, revoked, created_by, created_at, expires_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,0,false,$9,$10,$11)`,
		link.ID, tokenHash, link.InstallerKeyID, link.ServerHost, link.ServerPort, link.UseTLS,
		link.FileID, link.MaxUses, link.CreatedBy, link.CreatedAt, nullableTime(link.ExpiresAt)); err != nil {
		return err
	}
	if err := pgInsertBootstrapLinkEventTx(ctx, tx, link.ID, "create", link.CreatedBy, "", ""); err != nil {
		return err
	}
	return tx.Commit()
}

// ConsumeBootstrapLink：拉取端点核心。原子校验(存在/未吊销/未过期/未超限)+ use_count++ +
// 解出 installer_key 明文返回。任何失败统一返回 ErrBootstrapLinkInvalid(不泄露具体原因)。
func (s *PGStore) ConsumeBootstrapLink(ctx context.Context, tokenHash, clientIP string) (BootstrapLinkRender, error) {
	var out BootstrapLinkRender
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	var (
		link      BootstrapLink
		expiresAt sql.NullTime
	)
	row := tx.QueryRowContext(ctx, `
		SELECT id, installer_key_id, server_host, server_port, use_tls, file_id,
			max_uses, use_count, revoked, expires_at
		FROM fleet.bootstrap_links WHERE token_hash = $1 FOR UPDATE`, tokenHash)
	if err := row.Scan(&link.ID, &link.InstallerKeyID, &link.ServerHost, &link.ServerPort,
		&link.UseTLS, &link.FileID, &link.MaxUses, &link.UseCount, &link.Revoked, &expiresAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return out, ErrBootstrapLinkInvalid
		}
		return out, err
	}
	now := time.Now()
	if link.Revoked {
		return out, ErrBootstrapLinkInvalid
	}
	if expiresAt.Valid && now.After(expiresAt.Time) {
		return out, ErrBootstrapLinkInvalid
	}
	if link.MaxUses > 0 && link.UseCount >= link.MaxUses {
		return out, ErrBootstrapLinkInvalid
	}

	key, err := pgGetInstallerKeyForUpdateTx(ctx, tx, link.InstallerKeyID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return out, ErrBootstrapLinkInvalid
		}
		return out, err
	}
	if err := validateInstallerKeyActive(key, now); err != nil {
		return out, ErrBootstrapLinkInvalid
	}
	setupOnly, err := bootstrapSetupOnlyFile(ctx, tx, link.FileID)
	if err != nil {
		return out, err
	}
	if setupOnly {
		return out, ErrBootstrapLinkInvalid
	}
	secret, err := installerKeyPlaintext(key)
	if err != nil || secret == "" {
		// 密钥解密失败(env 缺/密文坏)属服务端配置问题,但对客户端仍统一回 invalid。
		return out, ErrBootstrapLinkInvalid
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE fleet.bootstrap_links SET use_count = use_count + 1, last_used_at = $2 WHERE id = $1`,
		link.ID, now); err != nil {
		return out, err
	}
	if err := pgInsertBootstrapLinkEventTx(ctx, tx, link.ID, "consume", "", clientIP, ""); err != nil {
		return out, err
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}

	out = BootstrapLinkRender{
		LinkID:         link.ID,
		InstallerKeyID: link.InstallerKeyID,
		InstallerKey:   secret,
		ServerHost:     link.ServerHost,
		ServerPort:     link.ServerPort,
		UseTLS:         link.UseTLS,
		FileID:         link.FileID,
		BatchLabel:     key.BatchLabel,
	}
	return out, nil
}

func bootstrapSetupOnlyFile(ctx context.Context, tx *sql.Tx, id string) (bool, error) {
	fileID, err := uuid.Parse(id)
	if err != nil {
		// Legacy links may omit a file; non-UUID values cannot name a file row.
		return false, nil
	}
	var setupOnly bool
	err = tx.QueryRowContext(ctx, `
		SELECT EXISTS(SELECT FROM delivery.files WHERE file_id=$1 AND setup_only)`, fileID).Scan(&setupOnly)
	return setupOnly, err
}

const manualBootstrapKeySQL = `EXISTS (SELECT FROM fleet.enrollment_installer_keys k
	WHERE k.id=bootstrap_links.installer_key_id AND k.key_origin='manual')`

// ListBootstrapLinks：列出元数据(绝不含 token 明文/hash 之外的凭据)。
func (s *PGStore) ListBootstrapLinks(ctx context.Context, filter BootstrapLinkFilter) ([]BootstrapLink, error) {
	where := []string{manualBootstrapKeySQL}
	args := []interface{}{}
	add := func(cond string, v interface{}) {
		args = append(args, v)
		where = append(where, fmt.Sprintf(cond, len(args)))
	}
	if filter.ID != "" {
		add("id = $%d", filter.ID)
	}
	if filter.InstallerKeyID != "" {
		add("installer_key_id = $%d", filter.InstallerKeyID)
	}
	if filter.Revoked != nil {
		add("revoked = $%d", *filter.Revoked)
	}
	limit := filter.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, token_hash, installer_key_id, server_host, server_port, use_tls, file_id,
			max_uses, use_count, revoked, created_by, created_at, last_used_at, expires_at
		FROM fleet.bootstrap_links
		WHERE `+strings.Join(where, " AND ")+`
		ORDER BY created_at DESC
		LIMIT $`+fmt.Sprint(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BootstrapLink
	for rows.Next() {
		var (
			link       BootstrapLink
			lastUsedAt sql.NullTime
			expiresAt  sql.NullTime
		)
		if err := rows.Scan(&link.ID, &link.TokenHash, &link.InstallerKeyID, &link.ServerHost,
			&link.ServerPort, &link.UseTLS, &link.FileID, &link.MaxUses, &link.UseCount,
			&link.Revoked, &link.CreatedBy, &link.CreatedAt, &lastUsedAt, &expiresAt); err != nil {
			return nil, err
		}
		if lastUsedAt.Valid {
			t := lastUsedAt.Time
			link.LastUsedAt = &t
		}
		if expiresAt.Valid {
			link.ExpiresAt = expiresAt.Time
		}
		out = append(out, link)
	}
	return out, rows.Err()
}

// RevokeBootstrapLink：按公开 id 立即吊销(幂等地仅吊销未吊销行,返回 sql.ErrNoRows 表示不存在)。
func (s *PGStore) RevokeBootstrapLink(ctx context.Context, id, actor, reason string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `
		UPDATE fleet.bootstrap_links SET revoked = true WHERE id = $1 AND revoked = false AND `+manualBootstrapKeySQL, id)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	if err := pgInsertBootstrapLinkEventTx(ctx, tx, id, "revoke", actor, "", reason); err != nil {
		return err
	}
	return tx.Commit()
}

// ListBootstrapLinkEvents：审计查询。
func (s *PGStore) ListBootstrapLinkEvents(ctx context.Context, linkID string, limit int) ([]BootstrapLinkEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT e.id, e.link_id, e.action, e.actor, e.client_ip, e.reason, e.created_at
		FROM fleet.bootstrap_link_events e JOIN fleet.bootstrap_links ON bootstrap_links.id=e.link_id
		WHERE e.link_id = $1 AND `+manualBootstrapKeySQL+`
		ORDER BY e.created_at DESC LIMIT $2`, linkID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BootstrapLinkEvent
	for rows.Next() {
		var ev BootstrapLinkEvent
		if err := rows.Scan(&ev.ID, &ev.LinkID, &ev.Action, &ev.Actor, &ev.ClientIP, &ev.Reason, &ev.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func pgInsertBootstrapLinkEventTx(ctx context.Context, tx *sql.Tx, linkID, action, actor, clientIP, reason string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO fleet.bootstrap_link_events (link_id, action, actor, client_ip, reason)
		VALUES ($1,$2,$3,$4,$5)`, linkID, action, actor, clientIP, reason)
	return err
}

// validateInstallerKeyActive：installer key 是否可用(未吊销/未过期)。供链接签发/拉取复用。
func validateInstallerKeyActive(key EnrollmentInstallerKey, now time.Time) error {
	if key.ID == "" || key.Revoked {
		return fmt.Errorf("installer key revoked")
	}
	if !key.ExpiresAt.IsZero() && now.After(key.ExpiresAt) {
		return fmt.Errorf("installer key expired")
	}
	return nil
}

func nullableTime(t time.Time) interface{} {
	if t.IsZero() {
		return nil
	}
	return t
}
