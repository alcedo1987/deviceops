package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestLoginPageRender(t *testing.T) {
	ts, _ := newActionTestServer(t)

	// 合法 loopback redirect → 200 + 表单
	resp, err := http.Get(ts.URL + "/login?redirect=" + url.QueryEscape("http://127.0.0.1:7777/cb"))
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login page status = %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "<form") || strings.Contains(string(body), "127.0.0.1:7777") || strings.Contains(string(body), "action=") {
		t.Fatalf("login form must submit to its validated URL without reflection:\n%s", body)
	}

	// dashboard 内部 redirect → 200 + 表单;用于浏览器 operator 会话。
	resp, err = http.Get(ts.URL + "/login?redirect=" + url.QueryEscape("/dashboard/enrollments"))
	if err != nil {
		t.Fatalf("GET /login dashboard: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "/dashboard/enrollments") || !strings.Contains(string(body), `<form method="POST"`) {
		t.Fatalf("dashboard redirect login page 异常: status=%d body=%s", resp.StatusCode, body)
	}

	// 缺 redirect → 带 Dashboard 默认路径的表单。
	resp, _ = http.Get(ts.URL + "/login")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `<form method="POST" class="login-form"`) ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("裸访登录页默认回到 Dashboard: status=%d body=%s", resp.StatusCode, body)
	}

	// 显式留空仍属于无效回跳。
	resp, _ = http.Get(ts.URL + "/login?redirect=")
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("显式空 redirect 应 400, got %d", resp.StatusCode)
	}

	// 非 loopback redirect → 400
	resp, _ = http.Get(ts.URL + "/login?redirect=" + url.QueryEscape("http://evil.com/cb"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非 loopback redirect 应 400, got %d", resp.StatusCode)
	}

	// 非 dashboard 的相对路径 → 400
	resp, _ = http.Get(ts.URL + "/login?redirect=" + url.QueryEscape("/admin"))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非 dashboard 相对 redirect 应 400, got %d", resp.StatusCode)
	}
}

func TestLoginSubmitFlow(t *testing.T) {
	ts, mock := newActionTestServer(t)
	seedTestUser(t, mock, "bob", "pw123", "admin")

	// 不跟随重定向，便于检查 302 + Location
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	cb := "http://127.0.0.1:7777/cb"

	// 正确口令 → 302,Location 带 token=
	resp, err := client.PostForm(ts.URL+"/login", url.Values{"username": {"bob"}, "password": {"pw123"}, "redirect": {cb}})
	if err != nil {
		t.Fatalf("POST /login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("登录成功应 302, got %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, cb) || !strings.Contains(loc, "token=") {
		t.Fatalf("Location 异常: %s", loc)
	}

	// dashboard redirect → 302 到 dashboard,设置 HttpOnly dashboard_auth_token,URL 不带 token。
	resp, err = client.PostForm(ts.URL+"/login", url.Values{"username": {"bob"}, "password": {"pw123"}, "redirect": {"/dashboard/enrollments"}})
	if err != nil {
		t.Fatalf("POST /login dashboard: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("dashboard 登录成功应 302, got %d", resp.StatusCode)
	}
	loc = resp.Header.Get("Location")
	if loc != "/dashboard/enrollments" || strings.Contains(loc, "token=") {
		t.Fatalf("dashboard Location 异常: %s", loc)
	}
	scopes := make(map[string]string)
	for _, c := range resp.Cookies() {
		if c.Name != dashboardAuthCookieName {
			continue
		}
		if c.Value == "" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
			t.Fatalf("dashboard auth cookie 属性异常: path=%q HttpOnly=%t SameSite=%d", c.Path, c.HttpOnly, c.SameSite)
		}
		scopes[c.Path] = c.Value
	}
	if len(scopes) != 2 || scopes["/dashboard"] == "" || scopes["/dashboard"] != scopes["/api/v1/ops"] {
		t.Fatal("dashboard 登录应为页面和操作 API 下发同一会话的两个限路径 Cookie")
	}

	// 错误口令 → 401 + 表单(含错误提示)
	resp, _ = client.PostForm(ts.URL+"/login", url.Values{"username": {"bob"}, "password": {"wrong"}, "redirect": {cb}})
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(b), "口令错误") {
		t.Fatalf("错误口令应 401+提示, got %d", resp.StatusCode)
	}

	// 非 loopback redirect → 400
	resp, _ = client.PostForm(ts.URL+"/login", url.Values{"username": {"bob"}, "password": {"pw123"}, "redirect": {"http://evil.com/cb"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("非 loopback 应 400, got %d", resp.StatusCode)
	}
}

// 确保 /login 不被 AuthMiddleware 保护(否则没法登录)。
func TestLoginPageNotProtected(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "ops:secret")
	mock := store.NewMockStore()
	handler := AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock)
	for _, path := range []string{"/login?redirect=http://127.0.0.1:7777/cb", "/favicon.ico", "/favicon.svg", "/apple-touch-icon.png"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "192.0.2.1:12345"
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK || rr.Header().Get("WWW-Authenticate") != "" || rr.Header().Get("Set-Cookie") != "" {
			t.Errorf("匿名访问 %s 应直接返回 200，无认证挑战或会话，实际状态 %d", path, rr.Code)
		}
	}
}

func TestLoginPageBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER") != "1" {
		t.Skip("opt in to local Chrome")
	}
	for _, width := range []string{"1440", "390"} {
		t.Run(width, func(t *testing.T) {
			_, handler, _ := stage3Fixture(t, false, false)
			server := httptest.NewServer(handler)
			defer server.Close()
			cmd := exec.CommandContext(t.Context(), "node", "../../../web/login-page-browser.mjs")
			cmd.Env = append(os.Environ(), "UI_FIXTURE_ORIGIN="+server.URL, "UI_FIXTURE_PASSWORD="+unifiedDemoPassword, "UI_WIDTH="+width)
			output, err := cmd.CombinedOutput()
			t.Logf("%s", output)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
