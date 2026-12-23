package server

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

// decodePSEncoded：还原 -EncodedCommand 的 UTF-16LE base64 → string(测试断言用)。
func decodePSEncoded(t *testing.T, encoded string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	if len(raw)%2 != 0 {
		t.Fatalf("encoded 长度非偶: %d", len(raw))
	}
	u16 := make([]uint16, len(raw)/2)
	for i := range u16 {
		u16[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(u16))
}

// getText：免鉴权 GET,返回状态码 + 原始文本(拉取端点返回 answer 文件,非 JSON)。
func getText(t *testing.T, ts *httptest.Server, path string) (int, string) {
	t.Helper()
	resp, err := http.Get(ts.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func createInstallerKeyForTest(t *testing.T, ts *httptest.Server, operatorToken string) (string, string) {
	t.Helper()
	code, out := requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/enrollment-keys", operatorToken, map[string]interface{}{
		"ttl_seconds":     3600,
		"max_enrollments": 0,
	})
	if code != http.StatusCreated {
		t.Fatalf("create installer key = %d out=%v", code, out)
	}
	key := out["key"].(map[string]interface{})
	return key["id"].(string), out["installer_key"].(string)
}

func tokenFromBootstrapURL(t *testing.T, url string) string {
	t.Helper()
	i := strings.LastIndex(url, "/bootstrap/")
	if i < 0 {
		t.Fatalf("bootstrap_url 缺少 /bootstrap/ 段: %q", url)
	}
	return url[i+len("/bootstrap/"):]
}

func TestBootstrapLinkCreatePullListRevoke(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")

	mock := store.NewMockStore()
	viewerToken := makeUserToken(t, mock, "bl-viewer", "viewer", nil)
	operatorToken := makeUserToken(t, mock, "bl-operator", "operator", nil)
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "https://deviceops.example.com")), mock))
	t.Cleanup(ts.Close)

	keyID, keySecret := createInstallerKeyForTest(t, ts, operatorToken)

	createBody := map[string]interface{}{
		"installer_key_id": keyID,
		"server_host":      "edge.example.com",
		"server_port":      9090,
		"use_tls":          true,
		"max_uses":         2,
		"ttl_seconds":      600,
	}
	// viewer 不可签发。
	if code, _ := requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/bootstrap-links", viewerToken, createBody); code != http.StatusForbidden {
		t.Fatalf("viewer create = %d, want 403", code)
	}
	code, out := requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/bootstrap-links", operatorToken, createBody)
	if code != http.StatusCreated {
		t.Fatalf("operator create = %d out=%v", code, out)
	}
	if out["one_time"] != true {
		t.Fatalf("create 应标记 one_time: %v", out)
	}
	bootstrapURL, _ := out["bootstrap_url"].(string)
	if !strings.HasPrefix(bootstrapURL, "https://deviceops.example.com/bootstrap/") {
		t.Fatalf("bootstrap_url 异常: %q", bootstrapURL)
	}
	link := out["link"].(map[string]interface{})
	linkID := link["id"].(string)
	token := tokenFromBootstrapURL(t, bootstrapURL)

	// 拉取(免鉴权)→ 200 + 预填 answer 含 installer_key 明文 + server_host。
	pullPath := "/bootstrap/" + token
	status, bodyText := getText(t, ts, pullPath)
	if status != http.StatusOK {
		t.Fatalf("pull = %d body=%q", status, bodyText)
	}
	if !strings.Contains(bodyText, "installer_key="+keySecret) {
		t.Fatalf("answer 未内嵌 installer_key 明文: %q", bodyText)
	}
	for _, want := range []string{"installer_key_id=" + keyID, "server_host=edge.example.com", "use_tls=true", "server_port=9090"} {
		if !strings.Contains(bodyText, want) {
			t.Fatalf("answer 缺字段 %q: %q", want, bodyText)
		}
	}

	// list 不得泄露 token 明文/hash 之外的凭据,且不含 installer_key。
	code, out = requestJSONWithToken(t, ts, http.MethodGet, "/api/v1/ops/bootstrap-links", operatorToken, nil)
	if code != http.StatusOK {
		t.Fatalf("list = %d out=%v", code, out)
	}
	listed := out["bootstrap_links"].([]interface{})
	if len(listed) != 1 {
		t.Fatalf("list total 异常: %v", out)
	}
	listedLink := listed[0].(map[string]interface{})
	for _, forbidden := range []string{"installer_key", "token", "token_hash", "token_plaintext"} {
		if _, ok := listedLink[forbidden]; ok {
			t.Fatalf("list 泄露敏感字段 %s: %v", forbidden, listedLink)
		}
	}
	if listedLink["use_count"].(float64) != 1 {
		t.Fatalf("use_count 应为 1: %v", listedLink)
	}

	// 第二次拉取 → 用尽 max_uses=2 后第三次 404。
	if status, _ := getText(t, ts, pullPath); status != http.StatusOK {
		t.Fatalf("second pull = %d, want 200", status)
	}
	if status, _ := getText(t, ts, pullPath); status != http.StatusNotFound {
		t.Fatalf("exhausted pull = %d, want 404", status)
	}

	// 吊销后即便未用尽也拒。先建一条新链接验证。
	code, out = requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/bootstrap-links", operatorToken, map[string]interface{}{
		"installer_key_id": keyID,
		"server_host":      "edge.example.com",
	})
	if code != http.StatusCreated {
		t.Fatalf("create#2 = %d out=%v", code, out)
	}
	link2 := out["link"].(map[string]interface{})
	token2 := tokenFromBootstrapURL(t, out["bootstrap_url"].(string))
	code, _ = requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/bootstrap-links/"+link2["id"].(string)+"/revoke", operatorToken, map[string]interface{}{"reason": "test"})
	if code != http.StatusOK {
		t.Fatalf("revoke = %d", code)
	}
	if status, _ := getText(t, ts, "/bootstrap/"+token2); status != http.StatusNotFound {
		t.Fatalf("revoked pull = %d, want 404", status)
	}

	// 审计应有 create + consume×2 + (link2) create + revoke 记录。
	code, out = requestJSONWithToken(t, ts, http.MethodGet, "/api/v1/ops/bootstrap-links/"+linkID+"/events", operatorToken, nil)
	if code != http.StatusOK {
		t.Fatalf("events = %d out=%v", code, out)
	}
	if len(out["events"].([]interface{})) < 3 {
		t.Fatalf("events too few: %v", out)
	}
}

func TestBootstrapLinkTurnkeyCmd(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")

	mock := store.NewMockStore()
	operatorToken := makeUserToken(t, mock, "bl-op-cmd", "operator", nil)
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "https://deviceops.example.com")), mock))
	t.Cleanup(ts.Close)

	keyID, keySecret := createInstallerKeyForTest(t, ts, operatorToken)

	if err := mock.CreateFile(&store.File{FileID: "kit-123", FileType: "system"}); err != nil {
		t.Fatal(err)
	}

	code, out := requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/bootstrap-links", operatorToken, map[string]interface{}{
		"installer_key_id": keyID,
		"server_host":      "edge.example.com",
		"server_port":      9090,
		"use_tls":          true,
		"file_id":          "kit-123",
	})
	if code != http.StatusCreated {
		t.Fatalf("create = %d out=%v", code, out)
	}
	token := tokenFromBootstrapURL(t, out["bootstrap_url"].(string))

	// 绑定 file_id ⇒ 默认渲染 turnkey cmd。
	resp, err := http.Get(ts.URL + "/bootstrap/" + token)
	if err != nil {
		t.Fatalf("pull: %v", err)
	}
	defer resp.Body.Close()
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "install-device-agent.cmd") {
		t.Fatalf("Content-Disposition 应为 cmd: %q", cd)
	}
	raw, _ := io.ReadAll(resp.Body)
	body := string(raw)
	if !strings.HasPrefix(body, "@echo off") {
		t.Fatalf("cmd 未以 @echo off 起头: %.40q", body)
	}
	if strings.HasPrefix(body, "\ufeff") {
		t.Fatalf("cmd 不应带 BOM")
	}
	if !strings.Contains(body, "installer_key="+keySecret) {
		t.Fatalf("cmd 未内嵌 installer_key echo: %q", body)
	}
	// 提取 EncodedCommand 并解码,确认内嵌套件下载 URL、无 secret。
	idx := strings.Index(body, "-EncodedCommand ")
	if idx < 0 {
		t.Fatalf("cmd 缺 -EncodedCommand: %q", body)
	}
	rest := body[idx+len("-EncodedCommand "):]
	encoded := strings.TrimSpace(strings.SplitN(rest, "\r\n", 2)[0])
	ps := decodePSEncoded(t, encoded)
	if !strings.Contains(ps, "https://deviceops.example.com/api/v1/files/kit-123/download") {
		t.Fatalf("EncodedCommand PS 未含套件 URL: %q", ps)
	}
	if strings.Contains(ps, keySecret) {
		t.Fatalf("EncodedCommand PS 不应含 installer_key 明文")
	}

	// ?format=answer 显式覆盖 → 回 answer 文本。
	status, ansBody := getText(t, ts, "/bootstrap/"+token+"?format=answer")
	if status != http.StatusOK || !strings.Contains(ansBody, "installer_key="+keySecret) {
		t.Fatalf("format=answer 覆盖失败: %d %q", status, ansBody)
	}
}

func TestBootstrapLinkRequireHTTPS(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")

	mock := store.NewMockStore()
	operatorToken := makeUserToken(t, mock, "bl-op-tls", "operator", nil)
	srv := NewServer(mock, nil, "https://deviceops.example.com")
	srv.SetBootstrapRequireHTTPS(true)
	handler := AuthMiddleware(SetupRouter(srv), mock)
	ts := httptest.NewServer(handler) // httptest = 明文 http
	t.Cleanup(ts.Close)
	tlsTS := httptest.NewTLSServer(handler)
	t.Cleanup(tlsTS.Close)

	keyID, _ := createInstallerKeyForTest(t, ts, operatorToken)
	code, out := requestJSONWithToken(t, ts, http.MethodPost, "/api/v1/ops/bootstrap-links", operatorToken, map[string]interface{}{
		"installer_key_id": keyID,
		"server_host":      "edge.example.com",
	})
	if code != http.StatusCreated {
		t.Fatalf("create = %d out=%v", code, out)
	}
	linkID := out["link"].(map[string]interface{})["id"].(string)
	token := tokenFromBootstrapURL(t, out["bootstrap_url"].(string))

	// http 拉取 → 403,且不应消费 use_count。
	if status, _ := getText(t, ts, "/bootstrap/"+token); status != http.StatusForbidden {
		t.Fatalf("http pull with require-https = %d, want 403", status)
	}
	code, out = requestJSONWithToken(t, ts, http.MethodGet, "/api/v1/ops/bootstrap-links?id="+linkID, operatorToken, nil)
	if code != http.StatusOK {
		t.Fatalf("list = %d", code)
	}
	listed := out["bootstrap_links"].([]interface{})
	if len(listed) != 1 || listed[0].(map[string]interface{})["use_count"].(float64) != 0 {
		t.Fatalf("403 不应消费 use_count: %v", out)
	}

	// 明文请求即使伪造 X-Forwarded-Proto=https 也不得绕过。
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/bootstrap/"+token, nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("xfp pull: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("forged X-Forwarded-Proto=https pull = %d, want 403", resp.StatusCode)
	}

	// 只有真实 TLS 连接才放行。
	tlsResp, err := tlsTS.Client().Get(tlsTS.URL + "/bootstrap/" + token)
	if err != nil {
		t.Fatalf("tls pull: %v", err)
	}
	defer tlsResp.Body.Close()
	if tlsResp.StatusCode != http.StatusOK {
		t.Fatalf("TLS pull = %d, want 200", tlsResp.StatusCode)
	}
}

func TestBootstrapLinkUnknownToken404(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "https://x")), mock))
	t.Cleanup(ts.Close)
	if status, _ := getText(t, ts, "/bootstrap/deadbeefdeadbeef"); status != http.StatusNotFound {
		t.Fatalf("unknown token pull = %d, want 404", status)
	}
}

func TestBootstrapPullException(t *testing.T) {
	cases := []struct {
		method string
		path   string
		want   bool
	}{
		{http.MethodGet, "/bootstrap/abc123", true},
		{http.MethodGet, "/bootstrap/AbC._-9", true},
		{http.MethodPost, "/bootstrap/abc123", false}, // 非 GET
		{http.MethodGet, "/bootstrap/", false},        // 空段
		{http.MethodGet, "/bootstrap/a/b", false},     // 多段
		{http.MethodGet, "/bootstrap/..", false},      // 穿越
		{http.MethodGet, "/bootstrap/a%2e%2e", false}, // 编码逃逸
		{http.MethodGet, "/bootstrap/a/../b", false},  // 内嵌穿越
	}
	for _, c := range cases {
		if got := isBootstrapPullException(c.method, c.path); got != c.want {
			t.Errorf("isBootstrapPullException(%s,%q)=%v want %v", c.method, c.path, got, c.want)
		}
	}
}

// 受保护性:非 GET 的 /bootstrap/... 与多段路径应被 AuthMiddleware 拦截(401),不落到 handler。
func TestBootstrapPullNonGetProtected(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "https://x")), mock))
	t.Cleanup(ts.Close)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/bootstrap/abc123", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /bootstrap/abc123 = %d, want 401", resp.StatusCode)
	}
}
