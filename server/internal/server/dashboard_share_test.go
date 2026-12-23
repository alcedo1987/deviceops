package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestDashboardShareRequiresAuthoritativeBrowser(t *testing.T) {
	mock := store.NewMockStore()
	bearer := makeUserToken(t, mock, "share-issuer", "admin", nil)
	srv := NewServer(mock, NewConnectionManager(), "https://dashboard.example.test")
	srv.EnableUnifiedDashboard()
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), mock))
	expect := func(r *http.Request) {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s status=%d, want unauthorized", r.URL.Path, w.Code)
		}
	}
	signed := httptest.NewRequest(http.MethodPost, "https://dashboard.example.test"+dashboardSharePath, strings.NewReader(`{"page":"tasks"}`))
	signed.Header.Set("Authorization", "Bearer "+bearer)
	expect(signed)

	raw := dashboardShareTokenPrefix + "untracked"
	if err := mock.CreateToken(store.AuthToken{
		TokenHash: hashDashboardShareToken(raw), UserID: "user-share-issuer", ExpiresAt: time.Now().Add(time.Minute),
		ShareScope: &store.ShareScope{Global: true, Path: "/dashboard/"},
	}); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://dashboard.example.test/dashboard/", nil)
	req.AddCookie(&http.Cookie{Name: dashboardCookieName, Value: raw})
	expect(req)
}

func newShareTestServer(t *testing.T, mock *store.MockStore) *httptest.Server {
	t.Helper()
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock))
	t.Cleanup(ts.Close)
	return ts
}
