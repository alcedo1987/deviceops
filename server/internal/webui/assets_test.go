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

func TestPortalEmbedMatchesBuild(t *testing.T) {
	dir := os.Getenv("DEVICEOPS_PORTAL_BUILD_DIR")
	if dir == "" {
		dir = "dist/portal"
	}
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
		})
	}
}
