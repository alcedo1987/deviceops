// ============================================================
// auth_login_handler.go - 登录 + token 签发（真实鉴权 Slice 1）
// ============================================================
// ADR-20260604-01：POST /api/v1/auth/login 校验 bcrypt 口令 → 签发不透明 token。
// token 明文只在响应里返回一次；DB 存 sha256(token)。login 不受 AuthMiddleware 保护。
// ============================================================

package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/contracts/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

const tokenTTL = 24 * time.Hour
const dashboardShareTokenPrefix = "share1_"
const serviceTokenPrefix = labrecovery.IntelligenceTokenPrefix

func hashServiceToken(raw string) string { return labrecovery.IntelligenceTokenDigest(raw) }

func isIntelligenceRead(r *http.Request) bool {
	return r.Method == http.MethodGet && r.URL.RawPath == "" &&
		(r.URL.Path == intelligenceSummaryPath || r.URL.Path == intelligenceTimelinePath || r.URL.Path == multiEntryTS || eventCasePath(r.URL.Path, intelligenceCasesPrefix))
}

func hashBearerToken(raw string) string         { return hashToken("bearer-login-v1\x00" + raw) }
func hashDashboardShareToken(raw string) string { return hashToken("dashboard-share-v1\x00" + raw) }

// hashToken：token 明文 → sha256 hex（DB 与校验都用 hash，不落明文）。

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// generateRawToken：32 字节密码学随机 → hex（64 字符明文 token）。
func generateRawToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// bearerToken：从 Authorization: Bearer <token> 取明文 token。
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if strings.HasPrefix(h, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	}
	return ""
}

// POST /api/v1/auth/login  body {username, password}
func (srv *Server) handleLoginAPI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeBody(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", fmt.Sprintf("请求体解析失败: %v", err))
		return
	}
	if body.Username == "" || body.Password == "" {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "username 和 password 必填")
		return
	}

	// 统一返回 401，不区分"用户不存在"与"口令错误";verifyCredentials 对两种失败都执行
	// 一次 bcrypt compare,消除时序用户名枚举(RV-20260605-27)。
	u, ok := srv.verifyCredentials(body.Username, body.Password)
	if !ok {
		writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "用户名或口令错误")
		return
	}

	raw, err := generateRawToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", "生成 token 失败")
		return
	}
	expires := time.Now().Add(tokenTTL)
	if err := srv.issueHumanLoginToken(r.Context(), humanLoginToken(r, u.ID, raw, false, expires), u.PasswordHash); err != nil {
		if errors.Is(err, store.ErrPasswordStateChanged) {
			writeError(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "用户名或口令错误")
			return
		}
		if errors.Is(err, errAccountAuthority) {
			writeAccountSecurityError(w, err)
			return
		}
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "保存 token 失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"token":      raw,
		"expires_at": expires,
		"user": map[string]interface{}{
			"username":     u.Username,
			"role":         u.Role,
			"scope_mode":   u.ScopeMode,
			"regions":      u.Regions,
			"label_grants": u.LabelGrants,
		},
	})
}

// GET /api/v1/auth/whoami
// 严格 token 校验端点:本机白名单/Basic 只能通过 AuthMiddleware,但不会被视为已登录。
func (srv *Server) handleAuthWhoamiAPI(w http.ResponseWriter, r *http.Request) {
	u := UserFromContext(r)
	if u == nil {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "未携带有效 Bearer token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"user_id":      u.ID,
		"username":     u.Username,
		"role":         u.Role,
		"scope_mode":   u.ScopeMode,
		"regions":      u.Regions,
		"label_grants": u.LabelGrants,
	})
}

// POST /api/v1/auth/logout
func (srv *Server) handleLogoutAPI(w http.ResponseWriter, r *http.Request) {
	u := UserFromContext(r)
	raw := bearerToken(r)
	if u == nil || raw == "" {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "未携带有效 Bearer token")
		return
	}
	if err := srv.store.DeleteToken(hashBearerToken(raw)); err != nil {
		writeError(w, http.StatusInternalServerError, "DB_ERROR", fmt.Sprintf("吊销 token 失败: %v", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"logged_out": true})
}
