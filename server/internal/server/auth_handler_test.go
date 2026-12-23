package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestAuthWhoamiAPI(t *testing.T) {
	ts := newDeviceAPITestServer(t)
	code, out := getJSON(t, ts, "/api/v1/ops/auth/whoami")
	if code != http.StatusOK {
		t.Fatalf("whoami status = %d", code)
	}
	if out["user_id"] == nil || out["role"] == nil {
		t.Fatalf("whoami 响应缺字段: %v", out)
	}
}

func TestAuthWhoamiDashboardCookie(t *testing.T) {
	f, h, cli := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	for _, tc := range []struct{ name, role, scope string }{
		{"admin", "admin", "global"},
		{"viewer", "viewer", "global"},
		{"scoped", "operator", "restricted"},
		{"empty", "operator", "restricted"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := fileACLSend(h, dashboardReleaseRequest("GET", dashboardWhoamiPath, "", cookies[tc.name]))
			p001Status(t, w, 200)
			var reply struct {
				UserID       string                              `json:"user_id"`
				Name         string                              `json:"username"`
				Role         string                              `json:"role"`
				Scope        string                              `json:"scope_mode"`
				Regions      []string                            `json:"regions"`
				Grants       []store.LabelValue                  `json:"label_grants"`
				Actions      []string                            `json:"actions"`
				ActionScopes map[string]store.RBACAuthorityScope `json:"scopes"`
			}
			var fields map[string]json.RawMessage
			if json.Unmarshal(w.Body.Bytes(), &reply) != nil || json.Unmarshal(w.Body.Bytes(), &fields) != nil ||
				reply.UserID != "stage3-"+tc.name || reply.Name != reply.UserID ||
				reply.Role != tc.role || reply.Scope != tc.scope || reply.Regions == nil || reply.Grants == nil ||
				!slices.Contains(reply.Actions, "account.session.read") || reply.ActionScopes == nil ||
				slices.Contains(reply.Actions, "device.read") != (tc.name != "empty") ||
				reply.ActionScopes["device.read"].Global != (tc.scope == "global") ||
				w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("incorrect identity projection: %s", w.Body)
			}
			var grants []map[string]string
			if err := json.Unmarshal(fields["label_grants"], &grants); err != nil {
				t.Fatal(err)
			}
			for _, grant := range grants {
				if _, ok := grant["user_id"]; ok {
					t.Fatal("Cookie identity leaked a grant owner property")
				}
			}
			if tc.name == "empty" && len(grants) != 0 || tc.name == "scoped" && len(grants) != 1 {
				t.Fatalf("incorrect identity grants: %+v", grants)
			}
		})
	}
	for _, tc := range []struct {
		name, origin, fetch string
		status              int
	}{
		{"expired", "", "", 401}, {"", "", "", 401},
		{"admin", "http://other.invalid", "", 403},
		{"admin", "", "cross-site", 403},
		{"admin", "http://dashboard.test", "same-origin", 200},
	} {
		req := dashboardReleaseRequest("GET", dashboardWhoamiPath, "", cookies[tc.name])
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.fetch != "" {
			req.Header.Set("Sec-Fetch-Site", tc.fetch)
		}
		p001Status(t, fileACLSend(h, req), tc.status)
	}

	req := dashboardReleaseRequest("GET", dashboardWhoamiPath, "", nil)
	req.Header.Set("Authorization", "Bearer "+cli)
	p001Status(t, fileACLSend(h, req), 200)
	fixture := p001New(t)
	serviceHandler := AuthMiddleware(SetupRouter(NewServer(fixture.st, nil, "")), fixture.st)
	p001Status(t, p001Request(serviceHandler, "GET", dashboardWhoamiPath, fixture.tokens["service"], "", nil), 403)
	for _, path := range []string{"/api/v1/ops/enrollments", "/api/v1/ops/devices"} {
		p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", path, "", cookies["empty"])), 403)
	}
}

func TestAuthLegacyGrantAliasesRetired(t *testing.T) {
	ts, mock := newActionTestServer(t)
	if err := mock.CreateUser(store.User{ID: "fixture-user", Username: "fixture-user", PasswordHash: "test", Role: "viewer"}); err != nil {
		t.Fatal(err)
	}
	for _, alias := range []string{"grant", "revoke"} {
		if code, _ := postJSON(t, ts, "/api/v1/ops/auth/"+alias, map[string]any{"user": "fixture-user", "role": "operator"}); code != http.StatusNotFound {
			t.Errorf("retired %s returned %d", alias, code)
		}
	}
	u, err := mock.GetUserByUsername("fixture-user")
	if err != nil || u.Role != "viewer" || len(u.LabelGrants) != 0 {
		t.Fatalf("retired endpoint changed the account: %+v, %v", u, err)
	}
}

func TestUserCreateAndList(t *testing.T) {
	ts, mock := newActionTestServer(t)
	_ = mock

	// 创建
	if code, out := postJSON(t, ts, "/api/v1/ops/auth/users", map[string]any{
		"username": "alice",
		"password": "pw123",
		"role":     "operator",
		"regions":  []string{"华北"},
		"label_grants": []map[string]any{
			{"key": "site", "value": "hospital-a"},
		},
	}); code != http.StatusCreated || out["created"] != true || out["label_grants"] == nil {
		t.Fatalf("create user = %d %v", code, out)
	}
	// 缺字段 → 400
	if code, _ := postJSON(t, ts, "/api/v1/ops/auth/users", map[string]any{"username": "x"}); code != http.StatusBadRequest {
		t.Fatalf("缺 password 应 400, got %d", code)
	}
	// 列出含 alice,且不含口令
	code, out := getJSON(t, ts, "/api/v1/ops/auth/users")
	if code != http.StatusOK {
		t.Fatalf("list users = %d", code)
	}
	users, _ := out["users"].([]interface{})
	found := false
	for _, x := range users {
		m, _ := x.(map[string]interface{})
		if m["username"] == "alice" {
			found = true
			if _, hasPw := m["password_hash"]; hasPw {
				t.Fatal("list users 泄露 password_hash")
			}
		}
	}
	if !found {
		t.Fatalf("list users 未含 alice: %v", out)
	}
}

// 用户管理 admin-only：viewer token → 403。
func TestUserMgmtAdminOnly(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	viewerTok := makeUserToken(t, mock, "vw", "viewer", nil)
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock))
	t.Cleanup(ts.Close)

	if code := postWithToken(t, ts, "/api/v1/ops/auth/users", viewerTok, map[string]any{"username": "x", "password": "y"}); code != http.StatusForbidden {
		t.Fatalf("viewer create user 应 403, got %d", code)
	}
}
