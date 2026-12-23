package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestDashboardSessionLifecycleAndProxy(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	st := store.NewMockStore()
	seedTestUser(t, st, "ops", "fixture-pass", "operator")
	const host = "dashboard.test:8443"
	const page = "/dashboard/enrollments"
	const old = "legacy-session"
	const share = dashboardShareTokenPrefix + "fixture"
	for _, digest := range []string{hashToken(old), hashDashboardShareToken(share)} {
		if err := st.CreateToken(store.AuthToken{TokenHash: digest, UserID: "user-ops", ShareScope: &store.ShareScope{Path: page, Global: true}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}

	newHandler := func() http.Handler { return AuthMiddleware(SetupRouter(NewServer(st, nil, "")), st) }
	direct := newHandler()
	proxy := DashboardTLSProxyHandler(host, newHandler())
	do := func(h http.Handler, method, path, body, origin, bearer string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+host+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Forwarded-Proto", "https")
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	assertStatus := func(w *httptest.ResponseRecorder, want int) {
		t.Helper()
		if w.Code != want || w.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("status %d, want %d without challenge", w.Code, want)
		}
	}
	oldShare := &http.Cookie{Name: dashboardCookieName, Value: old}
	assertStatus(do(proxy, "GET", page, "", "", "", oldShare), 401)
	assertStatus(do(proxy, "POST", "/api/v1/ops/enrollments/approve", "", "https://"+host, old), 401)
	shareCookie := &http.Cookie{Name: dashboardCookieName, Value: share}
	assertStatus(do(proxy, "GET", page, "", "", "", shareCookie), 401)
	assertStatus(do(proxy, "POST", "/api/v1/ops/grouping/batch-label", "", "", share), 401)

	form := "username=ops&password=fixture-pass&redirect=%2Fdashboard%2Fenrollments"
	login := do(proxy, "POST", "/login", form, "", "")
	assertStatus(login, 302)
	session := login.Result().Cookies()
	if len(session) != 2 || session[0].Value != session[1].Value {
		t.Fatal("expected both login cookie scopes")
	}
	for _, c := range session {
		if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
			t.Fatal("proxy session cookie is missing required attributes")
		}
	}
	assertStatus(do(direct, "POST", dashboardLogoutPath, "", "https://"+host, "", session[0]), 403)
	assertStatus(do(proxy, "GET", page, "", "", "", session[0]), 200)

	for _, tc := range []struct {
		name, method, path, mode, dest string
		cookie                         *http.Cookie
		status                         int
	}{
		{"top-level deep link", http.MethodGet, page + "?status=active", "navigate", "document", session[0], 200},
		{"logout form", http.MethodPost, dashboardLogoutPath, "navigate", "document", nil, 403},
		{"write fetch with session", http.MethodPost, "/api/v1/ops/enrollments/approve", "cors", "empty", session[1], 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://"+host+tc.path, nil)
			req.Header.Set("Accept", "text/html")
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			req.Header.Set("Sec-Fetch-Mode", tc.mode)
			req.Header.Set("Sec-Fetch-Dest", tc.dest)
			if tc.method == http.MethodPost {
				req.Header.Set("Origin", "https://external.test")
			}
			if tc.cookie != nil {
				req.AddCookie(tc.cookie)
			}
			w := httptest.NewRecorder()
			proxy.ServeHTTP(w, req)
			assertStatus(w, tc.status)
			if w.Header().Get("Location") != "" || (tc.status == 403 && !strings.Contains(w.Body.String(), "CROSS_ORIGIN")) {
				t.Fatalf("unexpected navigation or response: status=%d Location=%q body=%s", w.Code, w.Header().Get("Location"), w.Body.String())
			}
		})
	}

	logout := do(proxy, "POST", dashboardLogoutPath, "", "https://"+host, "", session[0], shareCookie)
	assertStatus(logout, 303)
	if got := logout.Header().Get("Location"); got != "/login" {
		t.Fatalf("logout Location = %q, want /login", got)
	}
	for _, c := range logout.Result().Cookies() {
		wantSameSite := http.SameSiteStrictMode
		if c.Name == dashboardAuthCookieName {
			wantSameSite = http.SameSiteLaxMode
		}
		if c.MaxAge != -1 || !c.Secure || !c.HttpOnly || c.SameSite != wantSameSite {
			t.Fatalf("logout cookie %s at %s is missing required attributes", c.Name, c.Path)
		}
	}
	if len(logout.Result().Cookies()) != 5 {
		t.Fatal("logout did not clear all cookie scopes")
	}
	afterRestart := DashboardTLSProxyHandler(host, newHandler())
	assertStatus(do(afterRestart, "GET", page, "", "", "", session[0], shareCookie), 401)
	assertStatus(do(afterRestart, "POST", "/api/v1/ops/enrollments/reject", "", "https://"+host, "", session[1]), 401)
	assertStatus(do(afterRestart, "POST", "/login", form, "", ""), 302)

	badHost := httptest.NewRequest("GET", "http://wrong.test"+page, nil)
	out := httptest.NewRecorder()
	proxy.ServeHTTP(out, badHost)
	assertStatus(out, 421)
}

func TestDashboardDocumentNavigationLogin(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	st := store.NewMockStore()
	seedTestUser(t, st, "ops", "fixture-pass", "operator")
	if err := st.CreateUser(store.User{ID: "unscoped", Username: "unscoped", Role: "viewer", ScopeMode: store.ScopeRestricted}); err != nil {
		t.Fatal(err)
	}
	const page = "/dashboard/enrollments"
	share := &store.ShareScope{Path: page, Global: true}
	for _, token := range []store.AuthToken{
		{TokenHash: hashDashboardShareToken(dashboardShareTokenPrefix + "active"), UserID: "user-ops", ShareScope: share, ExpiresAt: time.Now().Add(time.Hour)},
		{TokenHash: hashDashboardShareToken(dashboardShareTokenPrefix + "expired"), UserID: "user-ops", ShareScope: share, ExpiresAt: time.Now().Add(-time.Hour)},
		{TokenHash: hashDashboardAuthToken("scope-removed"), UserID: "unscoped", ExpiresAt: time.Now().Add(time.Hour)},
	} {
		if err := st.CreateToken(token); err != nil {
			t.Fatal(err)
		}
	}
	h := AuthMiddleware(SetupRouter(NewServer(st, nil, "")), st)

	for _, tc := range []struct {
		name, path, method string
		headers            map[string]string
		cookie             *http.Cookie
		status             int
	}{
		{name: "home", path: "/dashboard/", status: 302},
		{name: "deep link", path: page + "?batch_label=synth+lab&status=active", status: 302},
		{name: "expired human session", path: page, cookie: &http.Cookie{Name: dashboardAuthCookieName, Value: "expired"}, status: 401},
		{name: "without navigation metadata", path: page, headers: map[string]string{"Sec-Fetch-Mode": "", "Sec-Fetch-Dest": ""}, status: 401},
		{name: "board refresh", path: page, headers: map[string]string{"Accept": boardMedia}, status: 401},
		{name: "XHR", path: page, headers: map[string]string{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}, status: 401},
		{name: "iframe", path: page, headers: map[string]string{"Sec-Fetch-Dest": "iframe"}, status: 401},
		{name: "JSON", path: page, headers: map[string]string{"Accept": "application/json"}, status: 401},
		{name: "HTML refused", path: page, headers: map[string]string{"Accept": "text/html;q=0,*/*;q=1"}, status: 401},
		{name: "HEAD", path: page, method: http.MethodHead, status: 401},
		{name: "API", path: "/api/v1/ops/devices", status: 401},
		{name: "bad bearer", path: page, headers: map[string]string{"Authorization": "Bearer invalid"}, status: 401},
		{name: "replayed share nonce", path: page + "?grant=spent-fixture", status: 401},
		{name: "expired share cookie", path: page, cookie: &http.Cookie{Name: dashboardCookieName, Value: dashboardShareTokenPrefix + "expired"}, status: 401},
		{name: "share on wrong page", path: "/dashboard/", cookie: &http.Cookie{Name: dashboardCookieName, Value: dashboardShareTokenPrefix + "active"}, status: 401},
		{name: "untracked share cookie", path: page, cookie: &http.Cookie{Name: dashboardCookieName, Value: dashboardShareTokenPrefix + "active"}, status: 401},
		{name: "lost scope", path: page, cookie: &http.Cookie{Name: dashboardAuthCookieName, Value: "scope-removed"}, status: 403},
		{name: "experimental preview", path: recoveryPreviewPath, status: 401},
		{name: "multi entry", path: multiEntryPage, status: 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			method := tc.method
			if method == "" {
				method = http.MethodGet
			}
			req := httptest.NewRequest(method, tc.path, nil)
			req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
			req.Header.Set("Sec-Fetch-Mode", "navigate")
			req.Header.Set("Sec-Fetch-Dest", "document")
			for name, value := range tc.headers {
				req.Header.Set(name, value)
			}
			if tc.cookie != nil {
				req.AddCookie(tc.cookie)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d; body: %s", w.Code, tc.status, w.Body.String())
			}
			location := w.Header().Get("Location")
			if tc.status != http.StatusFound {
				if location != "" || strings.Contains(w.Body.String(), "spent-fixture") {
					t.Fatalf("unexpected redirect or share nonce in response: Location = %q", location)
				}
				return
			}
			want := "/login?redirect=" + url.QueryEscape(tc.path)
			if location != want || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("Location = %q, want %q with no-store", location, want)
			}
		})
	}
}
