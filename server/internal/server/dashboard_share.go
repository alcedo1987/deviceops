package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	dashboardSharePath = "/api/v1/dashboard/share"
	// dashboardCookieName:大屏只读 token 的 cookie 名(HttpOnly,仅 /dashboard 路径)。
	dashboardCookieName = "dashboard_token"
	// dashboardAuthCookieName:浏览器真实登录 cookie，供 Dashboard 和已接入的操作 API 使用。
	// 与 dashboardCookieName 分离:真实 operator/admin 会话优先,share grant 仍只是 viewer 兜底。
	dashboardAuthCookieName       = "dashboard_auth_token_v1"
	legacyDashboardAuthCookieName = "dashboard_auth_token"
	// dashboardTokenTTL:派生 viewer token 有效期(Human ratify = 15min)。
	dashboardTokenTTL = 15 * time.Minute
	// dashboardNonceTTL:一次性 nonce 存活上限(短命;正常首访即被消费)。
	dashboardNonceTTL = 2 * time.Minute
)

// dashboardSharePages:允许分享的大屏页白名单(page 关键字 → 既有大屏路径)。
// 白名单式杜绝任意路径拼接 / open-redirect。
var dashboardSharePages = map[string]string{
	"tasks":           "/dashboard/",
	"p2p":             "/dashboard/p2p",
	"enrollments":     "/dashboard/enrollments",
	"enrollment-keys": "/dashboard/enrollment-keys",
}

// 未兑换的短期 nonce 只属于签发进程。已兑换的分享凭据可在共享数据库的节点验证。

type dashboardNonceEntry struct {
	rawToken  string
	expiresAt time.Time
}

// dashboardGrantHub 保存待兑换的一次性 nonce。
type dashboardGrantHub struct {
	mu     sync.Mutex
	nonces map[string]dashboardNonceEntry // nonce → 待交接的 token 明文
}

func newDashboardGrantHub() *dashboardGrantHub {
	return &dashboardGrantHub{
		nonces: make(map[string]dashboardNonceEntry),
	}
}

// dashboardGrants:包级单例(AuthMiddleware 是自由函数、share 端点是 Server 方法,二者共享此状态)。
var dashboardGrants = newDashboardGrantHub()

// issue 将一次性 nonce 映射到待兑换的 token。
func (h *dashboardGrantHub) issue(nonce, rawToken string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)
	h.nonces[nonce] = dashboardNonceEntry{rawToken: rawToken, expiresAt: now.Add(dashboardNonceTTL)}
}

// consumeNonce:一次性消费 nonce —— 命中且未过期则【立即作废】并返回 token 明文。
// 同一 nonce 第二次必失败(D7③ 防重放)。
func (h *dashboardGrantHub) consumeNonce(nonce string, now time.Time) (string, bool) {
	if nonce == "" {
		return "", false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)
	e, ok := h.nonces[nonce]
	if !ok {
		return "", false
	}
	delete(h.nonces, nonce) // 立即作废,无论是否过期都不再可用
	if now.After(e.expiresAt) {
		return "", false
	}
	return e.rawToken, true
}

// sweepLocked 清理过期 nonce，调用方持有锁。
func (h *dashboardGrantHub) sweepLocked(now time.Time) {
	for k, e := range h.nonces {
		if now.After(e.expiresAt) {
			delete(h.nonces, k)
		}
	}
}

// ─── HTTP 端点 ───────────────────────────────────────────

func (srv *Server) handleDashboardShare(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	caller := UserFromContext(r)
	if caller == nil || caller.PrincipalKind != store.PrincipalHuman || isShare(r) ||
		accountCookieDigest(r) == "" || len(r.Header.Values("Authorization")) != 0 {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "分享大屏需要浏览器登录")
		return
	}
	if !jarvisAgentSameOrigin(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "分享大屏需要同源请求")
		return
	}

	var body struct {
		Page string `json:"page"`
	}
	if r.ContentLength != 0 {
		if err := decodeJarvisAgentBrowser(r.Context(), w, r, 1024, &body); err != nil {
			writeJarvisAgentError(w, err)
			return
		}
	}

	page := strings.TrimSpace(body.Page)
	if page == "" {
		page = "tasks"
	}
	if page == "bandwidth" {
		writeError(w, http.StatusForbidden, "FORBIDDEN", "全局汇总仅供显式全范围人工账号登录查看")
		return
	}
	target, ok := dashboardSharePages[page]
	if page == "recovery" && srv.recovery != nil {
		target, ok = "/dashboard/recovery", true
	}
	if !ok {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "page 仅支持: tasks / p2p / enrollments / enrollment-keys / recovery（实验启用时）")
		return
	}

	pg, ok := srv.store.(*store.PGStore)
	if !ok {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "分享授权暂不可验证")
		return
	}
	raw, err := generateRawToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", "生成 token 失败")
		return
	}
	nonce, err := generateRawToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", "生成 nonce 失败")
		return
	}
	now := time.Now()
	expires := now.Add(dashboardTokenTTL)
	raw = dashboardShareTokenPrefix + raw
	err = pg.IssueDashboardShare(r.Context(), accountCookieDigest(r), target,
		store.AuthToken{TokenHash: hashDashboardShareToken(raw), UserID: caller.ID, ExpiresAt: expires})
	switch {
	case errors.Is(err, store.ErrAuthTokenNotFound):
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "请重新登录 Dashboard")
		return
	case errors.Is(err, store.ErrRBACEmergencyReadOnly):
		writeError(w, http.StatusForbidden, "EMERGENCY_READ_ONLY", "紧急只读状态下不可签发分享")
		return
	case errors.Is(err, store.ErrDashboardShareForbidden):
		writeError(w, http.StatusForbidden, "FORBIDDEN", "当前账号不能分享该页面")
		return
	case err != nil:
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "分享授权暂不可验证")
		return
	}
	dashboardGrants.issue(nonce, raw, now)

	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	// 返回一次性 nonce 深链;token 明文【不】出现在响应体(D7⑤)。
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"url":                target + sep + "grant=" + nonce,
		"page":               page,
		"expires_at":         expires,
		"expires_in_seconds": int(dashboardTokenTTL.Seconds()),
	})
}

// ─── AuthMiddleware 协作:nonce 交接 + cookie 降权读取 ───

// isDashboardPath:cookie 鉴权 / nonce 交接仅对 /dashboard 路径生效(D7⑥)。
func isDashboardPath(p string) bool {
	return p == "/dashboard" || strings.HasPrefix(p, "/dashboard/")
}

// tryDashboardNonceExchange:浏览器首访 /dashboard/...?grant=<nonce> 时的一次性交接(D3)。
// 命中则:校验并立即作废 nonce → Set-Cookie(HttpOnly/SameSite=Strict/Max-Age=900/Path=/dashboard)
// → 302 到去掉 nonce 的干净 URL,并返回 true(调用方应 return)。
// nonce 失效/重放则返回 false,交回常规鉴权(无凭据 ⇒ 401),不设 cookie。
func tryDashboardNonceExchange(w http.ResponseWriter, r *http.Request, st store.Store) bool {
	if r.Method != http.MethodGet || !isDashboardPath(r.URL.Path) || isRecoveryPreviewPath(r.URL.Path) {
		return false
	}
	nonce := r.URL.Query().Get("grant")
	if nonce == "" {
		return false
	}
	raw, ok := dashboardGrants.consumeNonce(nonce, time.Now())
	if !ok {
		return false
	}
	u, err := dashboardShareUser(r.Context(), st, raw)
	if err != nil || !sharePathAllowed(r, u) {
		return false
	}
	http.SetCookie(w, &http.Cookie{
		Name:     dashboardCookieName,
		Value:    raw,
		Path:     "/dashboard",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(dashboardTokenTTL.Seconds()),
		Secure:   dashboardRequestSecure(r),
	})
	q := r.URL.Query()
	q.Del("grant")
	w.Header().Set("Cache-Control", "no-store")
	clean := r.URL.Path
	if enc := q.Encode(); enc != "" {
		clean += "?" + enc
	}
	http.Redirect(w, r, clean, http.StatusFound)
	return true
}

func dashboardShareUser(ctx context.Context, st store.Store, raw string) (*store.User, error) {
	pg, ok := st.(*store.PGStore)
	if !ok || !strings.HasPrefix(raw, dashboardShareTokenPrefix) {
		return nil, store.ErrAuthTokenNotFound
	}
	return pg.ReadDashboardShareContext(ctx, hashDashboardShareToken(raw))
}

// The lease covers both authorization and the data projection consumed by
// the page. It prevents a committed scope change between them.
func serveDashboardShare(w http.ResponseWriter, r *http.Request, st store.Store, raw string, inner http.Handler) {
	w.Header().Set("Cache-Control", "no-store")
	if _, ok := st.(*store.PGStore); !ok {
		writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "分享会话无效或已过期")
		return
	}
	if err := withRequestScope(r.Context(), st, false, func(held context.Context) {
		u, err := dashboardShareUser(held, st, raw)
		switch {
		case errors.Is(err, store.ErrAuthTokenNotFound):
			writeError(w, http.StatusUnauthorized, "UNAUTHORIZED", "分享会话无效或已过期")
		case err != nil:
			writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "分享授权暂不可验证")
		case !sharePathAllowed(r, u):
			writeError(w, http.StatusForbidden, "FORBIDDEN", "该页面未授权分享")
		default:
			inner.ServeHTTP(w, r.WithContext(withShare(held, u)))
		}
	}); err != nil {
		writeError(w, http.StatusServiceUnavailable, "AUTHORITY_UNAVAILABLE", "分享授权暂不可验证")
	}
}

func serveDashboardShareCookie(w http.ResponseWriter, r *http.Request, st store.Store, inner http.Handler) bool {
	if !isDashboardPath(r.URL.Path) || len(r.Header.Values("Authorization")) != 0 {
		return false
	}
	c, err := r.Cookie(dashboardCookieName)
	if err != nil || !strings.HasPrefix(c.Value, dashboardShareTokenPrefix) {
		return false
	}
	serveDashboardShare(w, r, st, c.Value, inner)
	return true
}

// Only the issued page and its explicitly paired read projection are visible.
func sharePathAllowed(r *http.Request, u *store.User) bool {
	if u == nil || u.PrincipalKind != store.PrincipalHuman || u.ShareScope == nil || r.URL.RawPath != "" ||
		(r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return false
	}
	return r.URL.Path == u.ShareScope.Path
}

func downgradeToViewer(u *store.User) *store.User {
	viewer := *u
	viewer.Role = "viewer"
	viewer.LabelGrants = nil
	viewer.ScopeMode = store.ScopeRestricted
	if u.ShareScope != nil && u.ShareScope.Global {
		viewer.ScopeMode = store.ScopeGlobal
	}
	return &viewer
}
