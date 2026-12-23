// ============================================================
// login_page_handler.go - 浏览器登录页 + loopback 回调（真实鉴权 Slice 4）
// ============================================================
// ADR-20260604-01 D10:chat 弹浏览器到 GET /login?redirect=<loopback> → 用户在网页
// 输账号口令 → POST /login 校验 → 302 重定向回 loopback?token=<token>,chat 临时端口收下。
// 安全:redirect 仅允许 loopback(127.0.0.1/localhost/::1),防 open-redirect 泄露 token。
// 注意:/login 不在 /api/v1/ops 下,不受 AuthMiddleware 保护(否则无法登录)。
// ============================================================

package server

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/QF1987/terminal-agent-go/internal/webui"
)

// isLoopbackRedirect：只允许回调到本机环回地址，防 token 经 open-redirect 外泄。
func isLoopbackRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" {
		return false
	}
	switch u.Hostname() {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

// isDashboardRedirect：dashboard 页内登录只允许同源相对 /dashboard 路径。
// 成功后设置 HttpOnly dashboard_auth_token cookie,不把 token 放进 URL。
func isDashboardRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" {
		return false
	}
	return isDashboardPath(u.Path)
}

func isAllowedLoginRedirect(raw string) bool {
	return isLoopbackRedirect(raw) || isDashboardRedirect(raw)
}

func setDashboardAuthCookie(w http.ResponseWriter, r *http.Request, raw string) {
	for _, scope := range []string{"/dashboard", dashboardOpsCookiePath} {
		http.SetCookie(w, &http.Cookie{
			Name:     dashboardAuthCookieName,
			Value:    raw,
			Path:     scope,
			HttpOnly: true,
			SameSite: dashboardAuthCookieSameSite,
			MaxAge:   int(tokenTTL.Seconds()),
			Secure:   dashboardRequestSecure(r),
		})
	}
}

// GET /login defaults to the dashboard. An explicit redirect still requires validation.
func (srv *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	redirect := query.Get("redirect")
	if !query.Has("redirect") {
		redirect = dashboardHomePath
	}
	if err != nil || len(query["redirect"]) > 1 || !isAllowedLoginRedirect(redirect) {
		writeError(w, http.StatusBadRequest, "BAD_REDIRECT", "redirect 必须是本机环回地址或 /dashboard 路径")
		return
	}
	webui.Page(w, r, http.StatusOK, "login")
}

// POST /login (form: username, password, redirect)
func (srv *Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "BAD_REQUEST", "表单解析失败")
		return
	}
	redirect := r.FormValue("redirect")
	if !r.Form.Has("redirect") {
		redirect = dashboardHomePath
	}
	if len(r.Form["redirect"]) > 1 || !isAllowedLoginRedirect(redirect) {
		writeError(w, http.StatusBadRequest, "BAD_REDIRECT", "redirect 必须是本机环回地址或 /dashboard 路径")
		return
	}
	username := r.FormValue("username")
	password := r.FormValue("password")

	// verifyCredentials 对未知用户/错口令都执行一次 bcrypt compare,消除时序枚举(RV-20260605-27)。
	u, ok := srv.verifyCredentials(username, password)
	rejectLogin := func() { webui.Page(w, r, http.StatusUnauthorized, "login-error") }
	if !ok {
		rejectLogin()
		return
	}

	raw, err := generateRawToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TOKEN_ERROR", "生成 token 失败")
		return
	}
	dashboard := isDashboardRedirect(redirect)
	token := humanLoginToken(r, u.ID, raw, dashboard, time.Now().Add(tokenTTL))
	if err := srv.issueHumanLoginToken(r.Context(), token, u.PasswordHash); err != nil {
		if errors.Is(err, store.ErrPasswordStateChanged) {
			rejectLogin()
			return
		}
		if errors.Is(err, errAccountAuthority) {
			writeAccountSecurityError(w, err)
			return
		}
		writeError(w, http.StatusInternalServerError, "DB_ERROR", "保存 token 失败")
		return
	}
	if dashboard {
		setDashboardAuthCookie(w, r, raw)
		http.Redirect(w, r, redirect, http.StatusFound)
		return
	}
	sep := "?"
	if strings.Contains(redirect, "?") {
		sep = "&"
	}
	http.Redirect(w, r, redirect+sep+"token="+url.QueryEscape(raw), http.StatusFound)
}
