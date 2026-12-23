package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestAccountSecurityRequestBoundary(t *testing.T) {
	st := store.NewMockStore()
	srv := NewServer(st, nil, "")
	srv.EnableUnifiedDashboard()
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
	const validShape = "abababababababababababababababababababababababababababababababab"
	for _, tc := range []struct {
		name, method, path, body string
		headers                  map[string]string
		status                   int
		code                     string
	}{
		{"missing cookie", "GET", accountSessionsPath, "", map[string]string{"Authorization": "Basic Zm9vOmJhcg=="}, 401, "UNAUTHORIZED"},
		{"well-formed missing row", "GET", accountSessionsPath, "", nil, 401, "UNAUTHORIZED"},
		{"authorization mixed", "GET", accountSessionsPath, "", map[string]string{"Authorization": "Bearer other"}, 401, "UNAUTHORIZED"},
		{"duplicate cookie", "GET", accountSessionsPath, "", map[string]string{"Cookie": dashboardAuthCookieName + "=; " + dashboardAuthCookieName + "=" + validShape}, 401, "UNAUTHORIZED"},
		{"share cookie mixed", "GET", accountSessionsPath, "", map[string]string{"Cookie": dashboardCookieName + "=mixed; " + dashboardAuthCookieName + "=" + validShape}, 401, "UNAUTHORIZED"},
		{"read cross-origin", "GET", accountSessionsPath, "", map[string]string{"Origin": "http://example.test"}, 403, "CROSS_ORIGIN"},
		{"write cross-site", "POST", accountPasswordPath, "", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403, "CROSS_ORIGIN"},
		{"write requires origin", "POST", accountPasswordPath, "", map[string]string{"Origin": ""}, 403, "CROSS_ORIGIN"},
		{"wrong method", "HEAD", accountSessionsPath, "", nil, 405, ""},
		{"encoded route", "GET", dashboardOpsCookiePath + "/auth/sess%69ons", "", nil, 404, ""},
		{"doubled slash", "GET", dashboardOpsCookiePath + "/auth//sessions", "", nil, 404, ""},
		{"extra segment", "DELETE", accountSessionsPath + "/one/two", "", nil, 404, ""},
		{"session id", "DELETE", accountSessionsPath + "/one", "", nil, 400, "INVALID_SESSION_ID"},
		{"pagination repeated", "GET", accountSessionsPath + "?page=1&page=2", "", nil, 400, "INVALID_PAGINATION"},
		{"pagination excessive", "GET", accountSessionsPath + "?page=1002", "", nil, 400, "INVALID_PAGINATION"},
		{"body limit", "POST", accountPasswordPath, strings.Repeat(" ", 4097), nil, 413, "BODY_TOO_LARGE"},
		{"media type", "POST", accountPasswordPath, "{}", map[string]string{"Content-Type": "text/plain"}, 415, "UNSUPPORTED_MEDIA_TYPE"},
		{"null password", "POST", accountPasswordPath, `{"current_password":null,"new_password":"12345678","confirm_password":"12345678"}`, nil, 400, "INVALID_BODY"},
		{"byte lower bound", "POST", accountPasswordPath, `{"current_password":"old","new_password":"密密a","confirm_password":"密密a"}`, nil, 400, "INVALID_PASSWORD"},
		{"byte upper bound", "POST", accountPasswordPath, `{"current_password":"old","new_password":"` + strings.Repeat("密", 24) + `a","confirm_password":"` + strings.Repeat("密", 24) + `a"}`, nil, 400, "INVALID_PASSWORD"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "http://deviceops.test"+tc.path, strings.NewReader(tc.body))
			if tc.name != "missing cookie" {
				r.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: validShape})
			}
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", "http://deviceops.test")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			for key, value := range tc.headers {
				r.Header.Set(key, value)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d cache=%q response=%s, want status=%d code=%q", w.Code, w.Header().Get("Cache-Control"), w.Body, tc.status, tc.code)
			}
		})
	}
}

func TestParseAccountPasswordsPreservesStrictUTF8(t *testing.T) {
	for _, tc := range []struct{ name, value, decoded string }{
		{"eight bytes including spaces", `" abcdef "`, " abcdef "},
		{"72 UTF-8 bytes", `"` + strings.Repeat("密", 24) + `"`, strings.Repeat("密", 24)},
		{"UTF-16 pair", `"\ud83d\ude00"`, "😀"},
		{"literal escape", `"\\ud800"`, `\ud800`},
		{"lone high surrogate", `"\ud800"`, ""},
		{"lone low surrogate", `"\udc00"`, ""},
		{"high followed by non-low", `"\ud800\u0041"`, ""},
		{"invalid UTF-8", "\"" + string([]byte{0xff}) + "\"", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(`{"current_password":"old","new_password":` + tc.value + `,"confirm_password":"ignored"}`)
			values, err := parseAccountPasswords(raw)
			if tc.decoded == "" {
				if err == nil {
					t.Fatal("accepted invalid string")
				}
				return
			}
			if err != nil || values["new_password"] != tc.decoded {
				t.Fatalf("strict decode failed: %v", err)
			}
			for _, invalid := range []string{
				string(raw[:len(raw)-1]) + `,"current_password":"duplicate"}`,
				string(raw[:len(raw)-1]) + `,"unexpected":"field"}`,
				string(raw) + ` {}`,
			} {
				if _, err := parseAccountPasswords([]byte(invalid)); err == nil {
					t.Fatal("accepted unexpected JSON structure")
				}
			}
		})
	}
}

func TestAccountLoginSessionMetadataMinimization(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("User-Agent", "Firefox/999 Android volatile-client-component")
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	t.Setenv(accountSessionIPEnv, "1")
	r.RemoteAddr = "[2001:db8:1234:5678::abcd]:8010"
	got := humanLoginToken(r, "fixture", "raw", true, time.Now())
	if got.SessionKind != store.AuthSessionBrowser || got.ClientSummary != "Firefox / Android" ||
		got.ClientIPPrefix != "2001:db8:1234::/48" || got.TokenHash != hashDashboardAuthToken("raw") {
		t.Fatal("browser session metadata was not minimized")
	}
	r.RemoteAddr = "unix-control"
	got = humanLoginToken(r, "fixture", "raw", false, time.Now())
	if got.SessionKind != store.AuthSessionCLI || got.ClientSummary != "CLI" || got.ClientIPPrefix != "" || got.TokenHash != hashBearerToken("raw") {
		t.Fatal("CLI session metadata or raw forwarded IP leaked")
	}
	r.RemoteAddr = "192.0.2.77:1234"
	got = humanLoginToken(r, "fixture", "raw", true, time.Now())
	if got.ClientIPPrefix != "192.0.2.0/24" {
		t.Fatal("IPv4 prefix was not masked")
	}
	t.Setenv(accountSessionIPEnv, "0")
	if got := humanLoginToken(r, "fixture", "raw", true, time.Now()); got.ClientIPPrefix != "" {
		t.Fatal("IP opt-out failed")
	}
}

type unavailableAccountSessions struct{ *store.MockStore }

func (st unavailableAccountSessions) ListOwnSessions(context.Context, string, int, int) (store.AccountSessionPage, error) {
	return store.AccountSessionPage{}, context.DeadlineExceeded
}

func TestAccountSecurityStorageFailureIsNotLogout(t *testing.T) {
	st := unavailableAccountSessions{store.NewMockStore()}
	srv := NewServer(st, nil, "")
	srv.EnableUnifiedDashboard()
	r := httptest.NewRequest(http.MethodGet, accountSessionsPath, nil)
	r.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: strings.Repeat("ab", 32)})
	w := httptest.NewRecorder()
	AuthMiddleware(SetupRouter(srv), st).ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "ACCOUNT_SECURITY_UNAVAILABLE") || strings.Contains(w.Body.String(), "deadline") {
		t.Fatalf("storage failure classification: %d %s", w.Code, w.Body)
	}
}

func TestHumanLoginAliasesDoNotReenterScope(t *testing.T) {
	st := store.NewMockStore()
	srv := NewServer(st, nil, "")
	h := AuthMiddleware(SetupRouter(srv), st)
	for _, target := range []string{"/%6cogin", "/login/", "/api/v1/auth//login", "/api/v1/auth/%6Cogin"} {
		r := httptest.NewRequest(http.MethodPost, target, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatalf("login alias %q got %d, want 404", target, w.Code)
		}
	}
}
