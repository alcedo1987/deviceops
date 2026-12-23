package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestTerminalFilePullManagementBoundary(t *testing.T) {
	st := store.NewMockStore()
	users := []store.User{
		{ID: "unit-c4-admin", Username: "unit-c4-admin", Role: "admin", ScopeMode: store.ScopeGlobal, PasswordHash: "test"},
		{ID: "unit-c4-viewer", Username: "unit-c4-viewer", Role: "viewer", ScopeMode: store.ScopeGlobal, PasswordHash: "test"},
		{ID: "unit-c4-profile", Username: "unit-c4-profile", Role: "operator", ScopeMode: store.ScopeRestricted, PasswordHash: "test"},
	}
	cookies := map[string]*http.Cookie{}
	for i, u := range users {
		if err := st.CreateUser(u); err != nil {
			t.Fatal(err)
		}
		value := strings.Repeat(string(rune('a'+i)), 64)
		if err := st.CreateToken(store.AuthToken{UserID: u.ID, TokenHash: hashDashboardAuthToken(value), ExpiresAt: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
		cookies[u.Role] = &http.Cookie{Name: dashboardAuthCookieName, Value: value}
	}
	srv := NewServer(st, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), st))
	id := "09080f08-1e7d-4b37-93df-80c23c4b63e5"
	resource := terminalFilePullManagementPath
	post := dashboardDevicesPath + "/device/" + terminalFileListingsResource
	for _, tc := range []struct {
		name, method, path, role string
		status                   int
		origin, bearer           bool
	}{
		{"feature-default-off", http.MethodGet, resource, "admin", 503, false, false},
		{"no-cookie", http.MethodGet, resource, "", 401, false, false},
		{"mixed-bearer-cookie", http.MethodGet, resource, "admin", 401, false, true},
		{"profile-no-scope", http.MethodGet, resource, "operator", 403, false, false},
		{"viewers-cannot-preview", http.MethodGet, resource + "/" + id + "/preview", "viewer", 403, false, false},
		{"viewers-cannot-download", http.MethodGet, resource + "/" + id + "/download", "viewer", 403, false, false},
		{"viewers-cannot-request-listing", http.MethodPost, post, "viewer", 403, true, false},
		{"missing-origin-precheck", http.MethodPost, post, "admin", 403, false, false},
		{"head-does-not-use-get-route", http.MethodHead, resource + "/" + id + "/download", "admin", 405, false, false},
		{"encoded-alias", http.MethodGet, resource + "/" + id + "/%64ownload", "admin", 404, false, false},
		{"trailing-slash", http.MethodGet, resource + "/" + id + "/download/", "admin", 404, false, false},
		{"nil-id", http.MethodGet, resource + "/00000000-0000-0000-0000-000000000000/download", "admin", 404, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"policy_id":"09080f08-1e7d-4b37-93df-80c23c4b63e5"}`))
			if tc.method == http.MethodPost {
				r.Header.Set("Content-Type", "application/json")
			}
			if tc.origin {
				r.Header.Set("Origin", "http://"+r.Host)
				r.Header.Set("Sec-Fetch-Site", "same-origin")
			}
			if c := cookies[tc.role]; c != nil {
				r.AddCookie(c)
			}
			if tc.bearer {
				r.Header.Set("Authorization", "Bearer fixture")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status %d, no-store %q, response %s", w.Code, w.Header().Get("Cache-Control"), w.Body.String())
			}
		})
	}
}
func TestTerminalFilePullQueryShape(t *testing.T) {
	for _, item := range []struct {
		query string
		ok    bool
	}{
		{"", true}, {"?stage=packing&page=20&page_size=50", true}, {"?q=", true}, {"?oops=1", false}, {"?page=%2B1", false}, {"?page=01", false},
		{"?page=1&page=1", false}, {"?page_size=100", false}, {"?org_node_id=abc", false}, {"?device_id=%2e%2e", false}, {"?stage=pending", false},
	} {
		_, ok := parseTerminalFilePullQuery(httptest.NewRequest(http.MethodGet, terminalFilePullManagementPath+item.query, nil), false)
		if ok != item.ok {
			t.Errorf("%q accepted=%v", item.query, ok)
		}
	}
}

func TestTerminalFilePullLimitedPreview(t *testing.T) {
	job := store.TerminalFilePullJob{Encoding: "raw", Manifest: []store.TerminalFileEntry{{Name: "hello.log"}}}
	for _, tc := range []struct {
		name, input, kind string
		truncated         bool
	}{
		{"ordinary", "plain <script> text", "text", false},
		{"UTF8 boundary", strings.Repeat("a", terminalFilePreviewLimit-1) + "日", "text", true},
		{"embedded NUL", "a\x00b", "binary", false},
		{"invalid UTF-8", "\xff", "binary", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := terminalFileLimitedPreview(strings.NewReader(tc.input), job)
			if err != nil || p.Kind != tc.kind || p.Truncated != tc.truncated || p.Kind == "binary" && p.HeaderSummary == "" {
				t.Fatalf("preview %s: %+v %v", tc.name, p, err)
			}
			body, err := json.Marshal(p)
			if err != nil || strings.Contains(string(body), "<script>") {
				t.Fatal("markup was not JSON-escaped")
			}
		})
	}
}
