package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestDashboardOpsCookieAuthentication(t *testing.T) {
	mock := store.NewMockStore()
	token := makeUserToken(t, mock, "operator", "operator", nil)
	session, expired := "dashboard-session", "expired-dashboard-session"
	now := time.Now()
	for _, candidate := range []store.AuthToken{
		{TokenHash: hashDashboardAuthToken(session), UserID: "user-operator", ExpiresAt: now.Add(time.Hour)},
		{TokenHash: hashDashboardAuthToken(expired), UserID: "user-operator", ExpiresAt: now.Add(-time.Hour)},
	} {
		if err := mock.CreateToken(candidate); err != nil {
			t.Fatal(err)
		}
	}
	// A legacy share is outside both ordinary credential namespaces.
	shared := dashboardShareTokenPrefix + "legacy-fixture"
	if err := mock.CreateToken(store.AuthToken{
		TokenHash: hashDashboardShareToken(shared), UserID: "user-operator", ExpiresAt: now.Add(time.Hour),
		ShareScope: &store.ShareScope{Path: "/dashboard/enrollments", Global: true},
	}); err != nil {
		t.Fatal(err)
	}

	// Even the development trusted-channel override cannot make a cookie
	// failure execute a dashboard write as an anonymous admin.
	t.Setenv(authIPWhitelistEnv, "192.0.2.0/24")
	t.Setenv(authBasicCredentialsEnv, "test:secret")
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	handler := AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u := UserFromContext(r); u != nil {
			w.Header().Set("X-Test-Role", u.Role)
		}
		w.WriteHeader(http.StatusNoContent)
	}), mock)
	const target = "https://dashboard.example.test:8443"
	for _, tc := range []struct {
		name, origin, fetchSite, cookieName, credential, bearer string
		code                                                    int
		wantRole                                                string
	}{
		{"same-origin", target, "same-origin", dashboardAuthCookieName, session, "", 204, "operator"},
		{"origin-without-fetch-metadata", target, "", dashboardAuthCookieName, session, "", 204, "operator"},
		{"cross-origin", "https://other.example.test:8443", "cross-site", dashboardAuthCookieName, session, "", 403, ""},
		{"same-site-different-port", "https://dashboard.example.test:9443", "same-site", dashboardAuthCookieName, session, "", 403, ""},
		{"scheme-mismatch", "http://dashboard.example.test:8443", "same-origin", dashboardAuthCookieName, session, "", 403, ""},
		{"fetch-metadata-mismatch", target, "same-site", dashboardAuthCookieName, session, "", 403, ""},
		{"missing-origin", "", "same-origin", dashboardAuthCookieName, session, "", 403, ""},
		{"opaque-origin", "null", "", dashboardAuthCookieName, session, "", 403, ""},
		{"no-credentials", target, "same-origin", "", "", "", 401, ""},
		{"expired-session", target, "same-origin", dashboardAuthCookieName, expired, "", 401, ""},
		{"share-cookie", target, "same-origin", dashboardCookieName, shared, "", 401, ""},
		{"share-token-under-login-name", target, "same-origin", dashboardAuthCookieName, shared, "", 401, ""},
		{"bearer-under-login-name", target, "same-origin", dashboardAuthCookieName, token, "", 401, ""},
		{"dashboard-session-as-bearer", target, "same-origin", "", "", session, 401, ""},
		{"existing-bearer-client", "", "", "", "", token, 204, "operator"},
		{"share-bearer-cannot-write", "", "", "", "", shared, 401, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, target+"/api/v1/ops/enrollments/approve", nil)
			if tc.cookieName != "" {
				req.AddCookie(&http.Cookie{Name: tc.cookieName, Value: tc.credential})
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.fetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			if tc.bearer != "" {
				req.Header.Set("Authorization", "Bearer "+tc.bearer)
			}
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != tc.code || res.Header().Get("X-Test-Role") != tc.wantRole || res.Header().Get("WWW-Authenticate") != "" {
				t.Fatalf("status=%d role=%q challenge=%q; want status=%d role=%q with no challenge",
					res.Code, res.Header().Get("X-Test-Role"), res.Header().Get("WWW-Authenticate"), tc.code, tc.wantRole)
			}
		})
	}
}

func TestDashboardManagementCookieWriteFetchMetadata(t *testing.T) {
	f, h, _ := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	for _, tc := range []struct {
		site   []string
		status int
	}{
		{nil, 403},
		{[]string{"same-site"}, 403},
		{[]string{"same-origin", "same-origin"}, 403},
		{[]string{"same-origin"}, 400},
	} {
		req := dashboardReleaseRequest("POST", dashboardRemoteSessionsPath, "{}", cookies["operator"])
		req.Header.Del("Sec-Fetch-Site")
		for _, value := range tc.site {
			req.Header.Add("Sec-Fetch-Site", value)
		}
		w := fileACLSend(h, req)
		p001Status(t, w, tc.status)
	}
}
