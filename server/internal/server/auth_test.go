package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAuthMiddlewareReportsWhitelistAllows(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "10.0.0.0/8")
	t.Setenv(authBasicCredentialsEnv, "")
	handler := AuthMiddleware(okHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports/tasks", nil)
	req.RemoteAddr = "10.2.3.4:12345"
	resp := httptest.NewRecorder()

	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.Code)
	}
}

func TestAuthMiddlewareReportsBasicAuthAllows(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "10.0.0.0/8")
	t.Setenv(authBasicCredentialsEnv, "ops:secret")
	handler := AuthMiddleware(okHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports/tasks", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	req.SetBasicAuth("ops", "secret")
	resp := httptest.NewRecorder()

	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.Code)
	}
}

func TestAuthMiddlewareReportsRejectsWithoutCredential(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "10.0.0.0/8")
	t.Setenv(authBasicCredentialsEnv, "ops:secret")
	handler := AuthMiddleware(okHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports/tasks", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	resp := httptest.NewRecorder()

	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.Code)
	}
	if resp.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("WWW-Authenticate header is empty, want Basic challenge")
	}
}

// 设备通道(poll/report/release_status)与升级包下载不受认证拦截;但文件/发布管理写接口受保护。
// (RV-20260605-26:旧测试曾断言 POST /api/v1/files/upload 无凭据可过 —— 那是漏洞,已收口。)
func TestAuthMiddlewareDeviceChannelVsManagement(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	handler := AuthMiddleware(okHandler())

	// 设备通道 + 升级包下载:非白名单无凭据仍放行(204),不得误锁。
	for _, p := range []struct {
		method, path string
	}{
		{http.MethodPost, "/api/v1/devices/DEV-001/report"},
		{http.MethodGet, "/api/v1/devices/DEV-001/poll"},
		{http.MethodPost, "/api/v1/devices/DEV-001/release_status"},
		{http.MethodGet, "/api/v1/files/file-1/download"},
	} {
		req := httptest.NewRequest(p.method, p.path, nil)
		req.RemoteAddr = "192.168.1.10:12345"
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != http.StatusNoContent {
			t.Fatalf("设备通道 %s %s 被误锁: status=%d, want 204", p.method, p.path, resp.Code)
		}
	}

	// 文件/发布管理写接口:非白名单无凭据应 401。
	for _, p := range []string{"/api/v1/files/upload", "/api/v1/files"} {
		req := httptest.NewRequest(http.MethodPost, p, nil)
		req.RemoteAddr = "192.168.1.10:12345"
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != http.StatusUnauthorized {
			t.Fatalf("管理接口 %s 未受保护: status=%d, want 401", p, resp.Code)
		}
	}
}

// RV-20260605-30:download 设备通道例外必须 method-aware —— 仅 GET 单段放行,
// 同路径写方法 + 多段路径均 401。
func TestAuthMiddlewareDownloadExceptionMethodAware(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	handler := AuthMiddleware(okHandler())

	check := func(method, path string, want int) {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = "192.168.1.10:12345" // 非白名单
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != want {
			t.Fatalf("%s %s = %d, want %d", method, path, resp.Code, want)
		}
	}

	// 仅 GET 单段 download 放行
	check(http.MethodGet, "/api/v1/files/file-1/download", http.StatusNoContent)
	// 同路径写方法 → 401
	check(http.MethodPost, "/api/v1/files/file-1/download", http.StatusUnauthorized)
	check(http.MethodPut, "/api/v1/files/file-1/download", http.StatusUnauthorized)
	check(http.MethodPatch, "/api/v1/files/file-1/download", http.StatusUnauthorized)
	check(http.MethodDelete, "/api/v1/files/file-1/download", http.StatusUnauthorized)
	// 多段路径后缀逃逸 → 401
	check(http.MethodGet, "/api/v1/files/a/b/download", http.StatusUnauthorized)
}

// RV-20260605-31:dot-segment(. / .. / %2e%2e 解码)不得作为单段 file_id 命中 download 例外。
func TestAuthMiddlewareDownloadExceptionDotSegment(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	handler := AuthMiddleware(okHandler())

	check := func(target string, want int) {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = "192.168.1.10:12345" // 非白名单
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != want {
			t.Fatalf("GET %s = %d (decoded path=%q), want %d", target, resp.Code, req.URL.Path, want)
		}
	}

	// 路径穿越 dot-segment → 401(不放行)
	check("/api/v1/files/%2e%2e/download", http.StatusUnauthorized)
	check("/api/v1/files/../download", http.StatusUnauthorized)
	check("/api/v1/files/./download", http.StatusUnauthorized)
	check("/api/v1/files/%2e/download", http.StatusUnauthorized)
	// 合法 file_id 仍放行
	check("/api/v1/files/file-1/download", http.StatusNoContent)
}

// RV-20260605-32:double-encoded dot-segment(%252e... 解一层后字面含 %)不得命中 download 例外。
func TestAuthMiddlewareDownloadExceptionDoubleEncoded(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	handler := AuthMiddleware(okHandler())

	check := func(target string, want int) {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.RemoteAddr = "192.168.1.10:12345" // 非白名单
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != want {
			t.Fatalf("GET %s = %d (decoded path=%q), want %d", target, resp.Code, req.URL.Path, want)
		}
	}

	check("/api/v1/files/%252e%252e/download", http.StatusUnauthorized)
	check("/api/v1/files/%252e/download", http.StatusUnauthorized)
	check("/api/v1/files/%252e%252e%252fdownload", http.StatusUnauthorized)
	// 合法 file_id(仅 [A-Za-z0-9._-])仍放行
	check("/api/v1/files/file-1/download", http.StatusNoContent)
	check("/api/v1/files/fw_v2.3.1/download", http.StatusNoContent)
}

func TestAuthMiddlewareTorrentExceptionHardened(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	handler := AuthMiddleware(okHandler())

	check := func(method, target string, want int) {
		req := httptest.NewRequest(method, target, nil)
		req.RemoteAddr = "192.168.1.10:12345" // 非白名单
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != want {
			t.Fatalf("%s %s = %d (decoded path=%q), want %d", method, target, resp.Code, req.URL.Path, want)
		}
	}

	check(http.MethodGet, "/api/v1/files/file-1/torrent", http.StatusNoContent)
	check(http.MethodGet, "/api/v1/files/fw_v2.3.1/torrent", http.StatusNoContent)

	check(http.MethodPost, "/api/v1/files/file-1/torrent", http.StatusUnauthorized)
	check(http.MethodPut, "/api/v1/files/file-1/torrent", http.StatusUnauthorized)
	check(http.MethodDelete, "/api/v1/files/file-1/torrent", http.StatusUnauthorized)
	check(http.MethodGet, "/api/v1/files/a/b/torrent", http.StatusUnauthorized)

	check(http.MethodGet, "/api/v1/files/%2e%2e/torrent", http.StatusUnauthorized)
	check(http.MethodGet, "/api/v1/files/../torrent", http.StatusUnauthorized)
	check(http.MethodGet, "/api/v1/files/./torrent", http.StatusUnauthorized)
	check(http.MethodGet, "/api/v1/files/%2e/torrent", http.StatusUnauthorized)
	check(http.MethodGet, "/api/v1/files/file%2fid/torrent", http.StatusUnauthorized)
	check(http.MethodGet, "/api/v1/files/%252e%252e/torrent", http.StatusUnauthorized)
	check(http.MethodGet, "/api/v1/files/%252e/torrent", http.StatusUnauthorized)
	check(http.MethodGet, "/api/v1/files/%252e%252e%252ftorrent", http.StatusUnauthorized)
}

func TestAuthMiddlewareDashboardPrefixProtected(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "ops:secret")
	handler := AuthMiddleware(okHandler())

	req := httptest.NewRequest(http.MethodGet, "/dashboard/", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	resp := httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", resp.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/dashboard/fleet", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	req.SetBasicAuth("ops", "secret")
	resp = httptest.NewRecorder()
	handler.ServeHTTP(resp, req)
	if resp.Code != http.StatusNoContent {
		t.Fatalf("authenticated status = %d, want 204", resp.Code)
	}
}

func TestAuthMiddlewareProtectsUncleanReportsPath(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	handler := AuthMiddleware(okHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports/../files/upload", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	resp := httptest.NewRecorder()

	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.Code)
	}
}

func TestAuthMiddlewareInvalidCIDRDoesNotAllow(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "not-a-cidr")
	t.Setenv(authBasicCredentialsEnv, "")
	handler := AuthMiddleware(okHandler())

	req := httptest.NewRequest(http.MethodGet, "/api/v1/reports/tasks", nil)
	req.RemoteAddr = "10.2.3.4:12345"
	resp := httptest.NewRecorder()

	handler.ServeHTTP(resp, req)

	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.Code)
	}
}

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
}

// 自建 tracker announce 例外(ADR-20260613-01 D5):仅 GET 精确路径无 token 放行;
// 其它方法 / 多段 / query 不影响 path → 越权矩阵。
func TestAuthMiddlewareTrackerAnnounceException(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	handler := AuthMiddleware(okHandler())

	check := func(method, path string, want int) {
		req := httptest.NewRequest(method, path, nil)
		req.RemoteAddr = "192.168.1.10:12345" // 非白名单,无 token
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != want {
			t.Fatalf("%s %s = %d, want %d", method, path, resp.Code, want)
		}
	}

	// GET 精确路径(带 query)放行
	check(http.MethodGet, "/api/v1/tracker/announce?info_hash=x&port=6881", http.StatusNoContent)
	// 写方法 → 401
	check(http.MethodPost, "/api/v1/tracker/announce", http.StatusUnauthorized)
	check(http.MethodPut, "/api/v1/tracker/announce", http.StatusUnauthorized)
	// 多段/前缀逃逸 → 401
	check(http.MethodGet, "/api/v1/tracker/announce/x", http.StatusUnauthorized)
	check(http.MethodGet, "/api/v1/tracker", http.StatusUnauthorized)
}
