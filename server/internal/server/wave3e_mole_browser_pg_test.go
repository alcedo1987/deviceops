//go:build integration

package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestWave3eMoleBrowserScopeRevocationPG(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER") != "1" {
		t.Skip("opt in to isolated Chrome with DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER=1")
	}
	pg, db, cookie := wave3eMoleFixture(t)
	srv := NewServer(pg, NewConnectionManager(), "")
	srv.EnableUnifiedDashboard()
	srv.EnableMoleManagement(store.MolePolicy{})
	app := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), pg))
	scopePath := "/api/v1/ops/devices/" + wave3eMoleDevice + "/mole"
	reached := make(chan bool, 1)
	moleCanceled := make(chan struct{}, 1)
	var reads atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if r.Method == "POST" && r.URL.Path == "/__wave3e/revoke-fixture-scope" {
			select {
			case eligible := <-reached:
				if !eligible {
					http.Error(w, "eligible read was not captured", http.StatusConflict)
					return
				}
			case <-ctx.Done():
				return
			}
			if err := revokeWave3eMoleScope(ctx, pg); err != nil {
				http.Error(w, "failed to revoke fixture scope", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == scopePath && reads.Add(1) == 2 {
			// Hold a genuinely authorized response after the application has
			// finished, so no Scope lock or database transaction is parked.
			recorder := httptest.NewRecorder()
			app.ServeHTTP(recorder, r.WithContext(ctx))
			reached <- recorder.Code == http.StatusOK && recorder.Header().Get("Cache-Control") == "no-store" &&
				bytes.Contains(recorder.Body.Bytes(), []byte(`"score":77`))
			select {
			case <-ctx.Done():
				moleCanceled <- struct{}{}
			case <-time.After(12 * time.Second):
				http.Error(w, "fixture did not abort the old request", http.StatusGatewayTimeout)
			}
			return
		}
		app.ServeHTTP(w, r.WithContext(ctx))
	})
	server := httptest.NewServer(handler)
	defer server.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "node", "../../../web/e2e/wave3e_mole_revoke_pg.mjs")
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "CHROME_PATH", "LANG", "LC_ALL", "DISPLAY", "DEVICEOPS_RBAC_NODE_MODULES"} {
		if value, ok := os.LookupEnv(name); ok {
			command.Env = append(command.Env, name+"="+value)
		}
	}
	command.Env = append(command.Env, "DEVICEOPS_WAVE3E_BROWSER_ORIGIN="+server.URL, "DEVICEOPS_WAVE3E_BROWSER_DEVICE="+wave3eMoleDevice,
		"DEVICEOPS_WAVE3E_BROWSER_COOKIE_NAME="+cookie.Name, "DEVICEOPS_WAVE3E_BROWSER_PROJECT="+wave3eMoleProject,
		"DEVICEOPS_WAVE3E_BROWSER_EAST_NODE="+store.OrganizationNodeID(wave3eMoleProject, []store.LabelValue{{Key: "region", Value: "east"}}),
		"DEVICEOPS_WAVE3E_BROWSER_OTHER_NODE="+store.OrganizationNodeID(wave3eMoleProject, []store.LabelValue{{Key: "region", Value: "other"}}))
	command.Stdin = bytes.NewBufferString(cookie.Value)
	raw, err := command.CombinedOutput()
	t.Logf("%s", bytes.ReplaceAll(raw, []byte(cookie.Value), []byte("[redacted]")))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-moleCanceled:
	case <-ctx.Done():
		t.Fatal("Mole browser transport did not cancel the already-authorized pending read")
	}
	check := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, server.URL+scopePath, nil).WithContext(t.Context())
	r.AddCookie(cookie)
	app.ServeHTTP(check, r)
	reply, err := io.ReadAll(check.Result().Body)
	if err != nil || check.Code != http.StatusNotFound || bytes.Contains(reply, []byte("score")) {
		t.Fatalf("post-revoke HTTP projection: %d %v", check.Code, err)
	}
	w1aPGAssert(t, db, "loss of read scope keeps legitimate device samples and produces no new command", `SELECT
		(SELECT count(*) FROM telemetry.mole_latest WHERE device_id=$1)=4 AND NOT EXISTS (SELECT 1 FROM ops.commands)`, wave3eMoleDevice)
}
