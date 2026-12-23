package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func seedTestUser(t *testing.T, mock *store.MockStore, username, pw, role string) {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost) // MinCost：测试加速
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	if err := mock.CreateUser(store.User{ScopeMode: store.ScopeGlobal, ID: "user-" + username, Username: username, PasswordHash: string(hash), Role: role, Regions: []string{}}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
}

func TestLoginSuccessAndFailure(t *testing.T) {
	mock := store.NewMockStore()
	seedTestUser(t, mock, "alice", "pw123", "operator")
	if err := mock.UpsertUserLabelGrant(store.UserLabelGrant{UserID: "user-alice", Key: "site", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertUserLabelGrant: %v", err)
	}
	ts := httptest.NewServer(SetupRouter(NewServer(mock, nil, "")))
	t.Cleanup(ts.Close)

	// 正确口令 → 200 + token
	code, out := postJSON(t, ts, "/api/v1/auth/login", map[string]any{"username": "alice", "password": "pw123"})
	if code != http.StatusOK {
		t.Fatalf("login status = %d, out=%v", code, out)
	}
	if tok, _ := out["token"].(string); tok == "" {
		t.Fatalf("login 未返回 token: %v", out)
	}
	user, _ := out["user"].(map[string]interface{})
	if user == nil || user["label_grants"] == nil {
		t.Fatalf("login 未返回 label_grants: %v", out)
	}

	// 错误口令 → 401
	code, out = postJSON(t, ts, "/api/v1/auth/login", map[string]any{"username": "alice", "password": "wrong"})
	if code != http.StatusUnauthorized || out["error"] != "INVALID_CREDENTIALS" {
		t.Fatalf("错误口令应 401 INVALID_CREDENTIALS, got %d %v", code, out)
	}

	// 未知用户 → 401
	code, _ = postJSON(t, ts, "/api/v1/auth/login", map[string]any{"username": "nobody", "password": "x"})
	if code != http.StatusUnauthorized {
		t.Fatalf("未知用户应 401, got %d", code)
	}

	// 缺字段 → 400
	code, _ = postJSON(t, ts, "/api/v1/auth/login", map[string]any{"username": "alice"})
	if code != http.StatusBadRequest {
		t.Fatalf("缺 password 应 400, got %d", code)
	}
}

// login 端点不受 AuthMiddleware 保护（否则无法登录）。
func TestLoginNotProtected(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "ops:secret")
	mock := store.NewMockStore()
	seedTestUser(t, mock, "alice", "pw123", "admin")
	handler := AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", strings.NewReader(`{"username":"alice","password":"pw123"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.168.1.10:12345" // 非白名单
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code == http.StatusUnauthorized {
		t.Fatalf("login 不应被鉴权拦截, got 401")
	}
}

func TestTokenAuthMiddleware(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	seedTestUser(t, mock, "bob", "pw", "admin")
	raw, _ := generateRawToken()
	if err := mock.CreateToken(store.AuthToken{TokenHash: hashBearerToken(raw), UserID: "user-bob", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	handler := AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock)

	// 有效 token + 非白名单 IP → 放行 + whoami 返回真实用户 bob
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ops/auth/whoami", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	req.Header.Set("Authorization", "Bearer "+raw)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("有效 token 应 200, got %d", rr.Code)
	}
	if body := rr.Body.String(); !strings.Contains(body, `"username":"bob"`) {
		t.Fatalf("whoami 应返回真实用户 bob, got %s", body)
	}

	// 无效 token + 非白名单 → 401
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ops/auth/whoami", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	req.Header.Set("Authorization", "Bearer deadbeef")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("无效 token 应 401, got %d", rr.Code)
	}

	// 无 token + 非白名单 → 401
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ops/auth/whoami", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("无 token 应 401, got %d", rr.Code)
	}
}

func TestAuthWhoamiStrictAndLogoutRevokesToken(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	seedTestUser(t, mock, "carol", "pw", "operator")
	raw, _ := generateRawToken()
	if err := mock.CreateToken(store.AuthToken{TokenHash: hashBearerToken(raw), UserID: "user-carol", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	handler := AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/whoami", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	req.Header.Set("Authorization", "Bearer "+raw)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("auth whoami 有效 token 应 200, got %d", rr.Code)
	}
	if body := rr.Body.String(); !strings.Contains(body, `"username":"carol"`) {
		t.Fatalf("auth whoami 应返回真实用户 carol, got %s", body)
	}
	if body := rr.Body.String(); !strings.Contains(body, `"label_grants"`) {
		t.Fatalf("auth whoami 应返回 label_grants, got %s", body)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	req.Header.Set("Authorization", "Bearer "+raw)
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("logout 有效 token 应 200, got %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/whoami", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	req.Header.Set("Authorization", "Bearer "+raw)
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("logout 后旧 token 应 401, got %d", rr.Code)
	}
}

func TestAuthWhoamiStrictRejectsWhitelistWithoutToken(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "127.0.0.1/32")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	handler := AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/whoami", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("auth whoami 不应把白名单无 token 当登录, got %d", rr.Code)
	}
}
