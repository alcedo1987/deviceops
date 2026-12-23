package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/features"
)

func TestOptionalRegistry(t *testing.T) {
	srv := new(Server)
	seen := map[string]bool{}
	for _, m := range srv.modules() {
		if seen[m.name] || m.register == nil || m.enabled != (m.name == "remote-desktop" && features.Full) {
			t.Fatalf("unexpected startup module %s", m.name)
		}
		seen[m.name] = true
	}
	if len(seen) != 6 {
		t.Fatal(seen)
	}
	mux := http.NewServeMux()
	srv.registerModules(mux)
	for _, path := range []string{shadowOncallPrefix, multiEntryAPI, "/api/v1/ops/recovery", jarvisAgentRoot + "/threads"} {
		if _, pattern := mux.Handler(httptest.NewRequest("GET", path, nil)); pattern != "" {
			t.Fatalf("inactive route %s", pattern)
		}
	}
	_, pattern := mux.Handler(httptest.NewRequest("POST", "/api/v1/remote-desktop/sessions", nil))
	if (pattern != "") != features.Full {
		t.Fatal("remote desktop profile mismatch")
	}
}
