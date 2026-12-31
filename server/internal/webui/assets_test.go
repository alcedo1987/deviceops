package webui

import (
	"bytes"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func portalBuildDir() string {
	dir := os.Getenv("DEVICEOPS_PORTAL_BUILD_DIR")
	if dir == "" {
		dir = "dist/portal"
	}
	return dir
}

const portalCSP = "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"

func TestPortalEmbedMatchesBuild(t *testing.T) {
	dir := portalBuildDir()
	mux := http.NewServeMux()
	Register(mux)
	for _, name := range strings.Fields("login.html login-error.html expired.html denied.html remote.html remote-expired.html share.html board.html portal.js portal.css board.js board.css") {
		t.Run(name, func(t *testing.T) {
			expected, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			got, err := ReadFile("portal/" + name)
			if err != nil || len(got) == 0 || !bytes.Equal(got, expected) {
				t.Fatal("portal embed mismatch", err)
			}
			t.Logf("%s sha256=%x", name, sha256.Sum256(got))
			req := httptest.NewRequest("GET", "/ui/"+name, nil)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if doc, ok := strings.CutSuffix(name, ".html"); ok {
				if w.Code != 404 {
					t.Fatal("document exposed outside its route")
				}
				w = httptest.NewRecorder()
				Page(w, req, 200, doc)
			}
			if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !bytes.Equal(w.Body.Bytes(), expected) {
				t.Fatal("served portal differs from build")
			}
			if got := w.Header().Get("Content-Security-Policy"); got != portalCSP {
				t.Fatalf("unexpected portal policy: %q", got)
			}
		})
	}
}

func TestBrowserIconLinks(t *testing.T) {
	for _, name := range []string{
		"recovery_preview/index.html", "portal/login.html", "portal/login-error.html", "portal/board.html",
		"portal/share.html", "portal/expired.html", "portal/denied.html", "portal/remote.html", "portal/remote-expired.html",
	} {
		body, err := ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		head, _, ok := strings.Cut(string(body), "</head>")
		if !ok || strings.Count(head, `rel="icon"`) != 2 || !strings.Contains(head, `rel="apple-touch-icon"`) {
			t.Errorf("%s: missing browser icon links", name)
		}
		for _, icon := range []string{"favicon.svg", "favicon.ico", "apple-touch-icon.png"} {
			if strings.Count(head, `href="/`+icon+`"`) != 1 {
				t.Errorf("%s: expected one link to /%s", name, icon)
			}
		}
	}
}

func TestPublicIconsMatchBuild(t *testing.T) {
	mux := http.NewServeMux()
	Register(mux)
	for name, media := range map[string]string{
		"favicon.svg": "image/svg+xml", "favicon.ico": "image/x-icon", "apple-touch-icon.png": "image/png",
	} {
		t.Run(name, func(t *testing.T) {
			built, err := os.ReadFile(filepath.Join(portalBuildDir(), name))
			if err != nil || len(built) == 0 {
				t.Fatal("missing icon build", err)
			}
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, httptest.NewRequest(method, "/"+name, nil))
				if w.Code != http.StatusOK {
					t.Fatalf("%s returned %d", method, w.Code)
				}
				for header, want := range map[string]string{
					"Content-Type": media, "Content-Security-Policy": portalCSP, "Cache-Control": "no-store",
					"Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
				} {
					if got := w.Header().Get(header); got != want {
						t.Errorf("%s %s = %q, want %q", method, header, got, want)
					}
				}
				if method == http.MethodGet && !bytes.Equal(w.Body.Bytes(), built) || method == http.MethodHead && w.Body.Len() != 0 {
					t.Errorf("%s returned an unexpected icon body", method)
				}
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/"+name, nil))
			if w.Code != http.StatusMethodNotAllowed {
				t.Errorf("POST returned %d", w.Code)
			}
		})
	}
}
