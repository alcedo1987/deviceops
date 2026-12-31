package server

import (
	"bytes"
	"crypto/sha256"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/webui"
)

func TestSetupEmbedMatchesBuild(t *testing.T) {
	srv := NewServer(nil, nil, "")
	srv.setup = &setupHTTP{config: SetupHTTPConfig{Origin: "https://setup.test"}}
	handler := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), nil))
	dir := os.Getenv("DEVICEOPS_SETUP_BUILD_DIR")
	if dir == "" {
		dir = "../webui/dist/setup_static"
	}
	portalDir := os.Getenv("DEVICEOPS_PORTAL_BUILD_DIR")
	if portalDir == "" {
		portalDir = "../webui/dist/portal"
	}
	for _, item := range []struct{ dir, name, route, media string }{
		{dir, "setup_static/index.html", "/setup", "text/html; charset=utf-8"},
		{dir, "setup_static/setup.js", "/setup/assets/setup.js", "text/javascript; charset=utf-8"},
		{dir, "setup_static/setup.css", "/setup/assets/setup.css", "text/css; charset=utf-8"},
		{portalDir, "portal/favicon.svg", "/setup/assets/favicon.svg", "image/svg+xml"},
	} {
		t.Run(filepath.Base(item.name), func(t *testing.T) {
			built, err := os.ReadFile(filepath.Join(item.dir, filepath.Base(item.name)))
			if err != nil {
				t.Fatal(err)
			}
			embedded, err := webui.ReadFile(item.name)
			if err != nil {
				t.Fatal(err)
			}
			if len(built) == 0 || !bytes.Equal(built, embedded) {
				t.Fatal("setup build and embed differ")
			}
			if item.route == "/setup" {
				head, _, ok := strings.Cut(string(embedded), "</head>")
				if !ok || !strings.Contains(head, `href="/setup/assets/favicon.svg"`) ||
					strings.Count(head, `rel="icon"`) != 1 || strings.Contains(head, `href="/favicon`) ||
					strings.Contains(head, `href="/apple-touch-icon`) {
					t.Fatal("setup must load its icon only from the isolated assets namespace")
				}
			}
			t.Logf("%s: %x (%d bytes)", item.name, sha256.Sum256(built), len(built))
			req := httptest.NewRequest("GET", "https://setup.test"+item.route, nil)
			req.Header.Set("Cookie", dashboardAuthCookieName+"=ignored")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			h := w.Result().Header
			if w.Code != 200 || !bytes.Equal(embedded, w.Body.Bytes()) ||
				h.Get("Content-Type") != item.media || h.Get("Cache-Control") != "no-store" ||
				h.Get("X-Frame-Options") != "DENY" || h.Get("Referrer-Policy") != "no-referrer" ||
				h.Get("X-Content-Type-Options") != "nosniff" || len(h.Values("Set-Cookie")) != 0 {
				t.Fatal("public setup asset did not match the isolated delivery contract")
			}
			csp := h.Get("Content-Security-Policy")
			if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") ||
				!strings.Contains(csp, "img-src 'self';") || strings.Contains(csp, "unsafe-") || strings.Contains(csp, "data:") {
				t.Fatal("public setup CSP is not isolated")
			}
		})
	}
}

func TestSetupPublicNamespaceRejectsInsecureOrNoncanonicalRoutes(t *testing.T) {
	srv := NewServer(nil, nil, "")
	srv.setup = &setupHTTP{config: SetupHTTPConfig{Origin: "https://setup.test"}}
	handler := AuthMiddleware(SetupRouter(srv), nil)
	for _, item := range []struct {
		name, method, url string
		status            int
	}{
		{"plain", "GET", "http://setup.test/setup", 403},
		{"forged-proxy-header", "POST", "http://setup.test/setup/api/redeem", 403},
		{"wrong-host", "GET", "https://other.test/setup", 403},
		{"unknown-static", "GET", "https://setup.test/setup/app.js", 404},
		{"cleaned", "GET", "https://setup.test/setup/api/../", 404},
		{"escaped", "GET", "https://setup.test/%73etup", 404},
		{"wrong-method", "GET", "https://setup.test/setup/api/redeem", 405},
		{"query-credential", "GET", "https://setup.test/setup?token=forbidden", 404},
		{"icon-plain", "GET", "http://setup.test/setup/assets/favicon.svg", 403},
		{"icon-other-host", "GET", "https://other.test/setup/assets/favicon.svg", 403},
		{"icon-query", "GET", "https://setup.test/setup/assets/favicon.svg?v=1", 404},
		{"icon-escaped", "GET", "https://setup.test/setup/assets/%66avicon.svg", 404},
		{"icon-wrong-method", "POST", "https://setup.test/setup/assets/favicon.svg", 405},
		{"icon-not-listed", "GET", "https://setup.test/setup/assets/favicon.ico", 404},
	} {
		t.Run(item.name, func(t *testing.T) {
			req := httptest.NewRequest(item.method, item.url, nil)
			req.Header.Set("X-Forwarded-Proto", "https")
			req.Header.Set("X-Forwarded-For", "192.0.2.1")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, req)
			if w.Code != item.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Location") != "" {
				t.Fatalf("status %d, want %d with no redirect", w.Code, item.status)
			}
		})
	}
}

func TestSetupJSONStrict(t *testing.T) {
	for _, input := range []string{
		`{"valid":"a","valid":"b"}`, `{"wrong":"unknown"}`, `null`, `{"valid":[]}`, `{"valid":"\ud800"}`,
		`{"valid":"two"} {}`, `{"valid":"ok"}`,
	} {
		req := httptest.NewRequest("POST", "https://setup.test/setup", strings.NewReader(input))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		var out struct {
			Valid string `json:"valid"`
		}
		if accepted := setupJSON(w, req, &out); accepted != (input == `{"valid":"ok"}`) {
			t.Fatalf("unexpected parser result for fixture %s", input)
		}
	}
}
