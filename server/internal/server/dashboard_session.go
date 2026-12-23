package server

import (
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/QF1987/terminal-agent-go/internal/webui"
)

const (
	dashboardLogoutPath         = "/dashboard/logout"
	dashboardHomePath           = "/dashboard/"
	dashboardAuthCookieSameSite = http.SameSiteLaxMode
)

func writeDashboardLoginRequired(w http.ResponseWriter, r *http.Request) {
	target := *r.URL
	q := target.Query()
	q.Del("grant")
	target.RawQuery = q.Encode()
	login := "/login?redirect=" + url.QueryEscape(target.RequestURI())
	w.Header().Set("Cache-Control", "no-store")
	if isDashboardDocumentNavigation(r) {
		http.Redirect(w, r, login, http.StatusFound)
		return
	}
	webui.Page(w, r, http.StatusUnauthorized, "expired")
}

func isDashboardDocumentNavigation(r *http.Request) bool {
	if r.Method != http.MethodGet || r.Header.Get("Sec-Fetch-Mode") != "navigate" ||
		r.Header.Get("Sec-Fetch-Dest") != "document" ||
		len(r.Header.Values("Authorization")) != 0 ||
		isRecoveryPreviewPath(r.URL.Path) || isMultiEntryPath(r.URL.Path) {
		return false
	}
	// An attempted Dashboard session or share link retains the existing 401 flow.
	if len(r.CookiesNamed(dashboardAuthCookieName)) != 0 ||
		len(r.CookiesNamed(dashboardCookieName)) != 0 || r.URL.Query().Has("grant") {
		return false
	}
	for _, entry := range strings.Split(r.Header.Get("Accept"), ",") {
		mediaType, params, err := mime.ParseMediaType(entry)
		if err != nil || mediaType != "text/html" {
			continue
		}
		if raw, ok := params["q"]; ok {
			quality, err := strconv.ParseFloat(raw, 64)
			if err != nil || !(quality > 0 && quality <= 1) {
				continue
			}
		}
		return true
	}
	return false
}

func hasDashboardSession(r *http.Request) bool {
	for _, name := range []string{dashboardAuthCookieName, dashboardCookieName} {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			return true
		}
	}
	return false
}

func (srv *Server) handleDashboardLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !sameOriginDashboardWrite(r) {
		writeError(w, http.StatusForbidden, "CROSS_ORIGIN", "Dashboard 操作需要同源请求")
		return
	}

	for _, c := range r.Cookies() {
		var digest string
		switch {
		case c.Name == dashboardAuthCookieName && c.Value != "":
			digest = hashDashboardAuthToken(c.Value)
		case c.Name == dashboardCookieName && strings.HasPrefix(c.Value, dashboardShareTokenPrefix):
			digest = hashDashboardShareToken(c.Value)
		default:
			continue
		}
		if err := srv.store.DeleteToken(digest); err != nil {
			writeError(w, http.StatusServiceUnavailable, "LOGOUT_FAILED", "无法吊销会话，请重试")
			return
		}
	}

	for _, c := range []struct {
		name, path string
		sameSite   http.SameSite
	}{
		{dashboardAuthCookieName, "/dashboard", dashboardAuthCookieSameSite},
		{dashboardAuthCookieName, dashboardOpsCookiePath, dashboardAuthCookieSameSite},
		{dashboardCookieName, "/dashboard", http.SameSiteStrictMode},
		{legacyDashboardAuthCookieName, "/dashboard", http.SameSiteStrictMode},
		{legacyDashboardAuthCookieName, dashboardOpsCookiePath, http.SameSiteStrictMode},
	} {
		http.SetCookie(w, &http.Cookie{Name: c.name, Path: c.path, MaxAge: -1,
			HttpOnly: true, SameSite: c.sameSite, Secure: dashboardRequestSecure(r)})
	}
	if r.Header.Get("Accept") == "application/json" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
