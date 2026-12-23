package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/webui"
)

// The focused browser harness exercises the production embedded shell and assets.
// The Playwright scenario supplies deterministic same-origin authority and stats
// responses. The HTTP and PostgreSQL tests cover the real authorization and scan.
func TestJarvisConsoleStatsBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_JARVIS_STATS_BROWSER") != "1" {
		t.Skip("opt in to local Chrome with DEVICEOPS_TEST_JARVIS_STATS_BROWSER=1")
	}
	modules := recoveryPreviewModules{administration: true, businessJarvis: true, agentChat: true}
	mux := http.NewServeMux()
	for _, asset := range []struct {
		path, name, contentType string
	}{
		{recoveryPreviewPath, "index.html", "text/html; charset=utf-8"},
		{recoveryPreviewPath + "/app.js", "app.js", "text/javascript; charset=utf-8"},
		{recoveryPreviewPath + "/app.css", "app.css", "text/css; charset=utf-8"},
	} {
		body, err := webui.ReadFile("recovery_preview/" + asset.name)
		if err != nil {
			t.Fatal(err)
		}
		if asset.name == "index.html" {
			body = modules.page(body)
		}
		mux.HandleFunc("GET "+asset.path, func(w http.ResponseWriter, r *http.Request) {
			setRecoveryPreviewHeaders(w)
			w.Header().Set("Content-Type", asset.contentType)
			_, _ = w.Write(body)
		})
	}
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	host := httptest.NewServer(mux)
	defer host.Close()
	if !strings.HasPrefix(host.URL, "http://127.0.0.1:") {
		t.Fatal("browser fixture must use IPv4 loopback")
	}

	cmd := exec.CommandContext(t.Context(), "node", "../../../web/e2e/agent-stats.spec.mjs")
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Env = append(cmd.Env, "UI_FIXTURE_ORIGIN="+host.URL)
	output, err := cmd.CombinedOutput()
	t.Logf("%s", output)
	if err != nil {
		t.Fatal(err)
	}
}
