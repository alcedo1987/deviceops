package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestBoardConfirmationRequiresHuman(t *testing.T) {
	f, h, bearer := stage3Fixture(t, false, false)
	value, err := generateRawToken()
	if err != nil {
		t.Fatal(err)
	}
	if err = f.store.CreateToken(store.AuthToken{TokenHash: hashDashboardAuthToken(value), UserID: "stage3-operator", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	cookie := &http.Cookie{Name: dashboardAuthCookieName, Value: value}
	for _, tc := range []struct {
		method, path string
		cookie       *http.Cookie
		auth, site   string
		want         int
	}{
		{"GET", boardRequest + "?page=p2p", nil, "", "", 401},
		{"GET", boardRequest + "?page=p2p", cookie, "", "", 200},
		{"GET", boardRequest + "?page=tasks&page=p2p", cookie, "", "", 404},
		{"GET", boardRequest + "?page=bandwidth", cookie, "", "", 404},
		{"POST", boardRequest, nil, "Bearer " + bearer, "same-origin", 401},
		{"POST", boardRequest, cookie, "", "cross-site", 403},
		// The mock has no PostgreSQL authority. Both paths must reach the same fail-closed check.
		{"POST", boardRequest, cookie, "", "same-origin", 503},
		{"POST", dashboardSharePath, cookie, "", "same-origin", 503},
	} {
		r := dashboardReleaseRequest(tc.method, tc.path, `{"page":"p2p"}`, tc.cookie)
		if tc.auth != "" {
			r.Header.Set("Authorization", tc.auth)
		}
		if tc.method == "POST" {
			r.Header.Set("Sec-Fetch-Site", tc.site)
			r.Header.Set("Content-Type", "application/json")
		}
		w := fileACLSend(h, r)
		if w.Code != tc.want || strings.Contains(w.Body.String(), value) {
			t.Fatalf("%s %s %s: %d want %d", tc.method, tc.path, tc.site, w.Code, tc.want)
		}
	}
}

func TestBoardReadProjection(t *testing.T) {
	f, _, _ := stage3Fixture(t, true, true)
	for _, path := range []string{"/dashboard/", "/dashboard/p2p", "/dashboard/enrollments", "/dashboard/enrollment-keys", "/dashboard/recovery"} {
		t.Run(path, func(t *testing.T) {
			viewer := &store.User{ID: "stage3-operator", PrincipalKind: store.PrincipalHuman, Role: "admin", ShareScope: &store.ShareScope{Path: path, Global: true}}
			req := httptest.NewRequest("GET", path, nil)
			if !sharePathAllowed(req, viewer) || sharePathAllowed(httptest.NewRequest("GET", "/dashboard/devices", nil), viewer) || sharePathAllowed(httptest.NewRequest("POST", path, nil), viewer) {
				t.Fatal("grant boundary")
			}
			req = req.WithContext(withShare(req.Context(), viewer))
			req.Header.Set("Accept", boardMedia)
			w := fileACLSend(SetupRouter(f.srv), req)
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"shared":true`) || strings.Contains(w.Body.String(), `"CanWrite":true`) {
				t.Fatalf("read-only %s returned %d", path, w.Code)
			}
		})
	}
	row := boardDevice(device.Device{ID: "device-a", Token: "private", DeviceSecret: "private"})
	if _, ok := row["token"]; ok || row["deviceSecret"] != nil || row["id"] != "device-a" {
		t.Fatal("device projection")
	}
}

func TestPortalBoardBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_CONSOLE_SHELL_BROWSER") != "1" {
		t.Skip("opt in to local Chrome")
	}
	f, h, _ := stage3Fixture(t, true, true)
	inner := SetupRouter(f.srv)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dashboard/p2p" && r.URL.Query().Get("sample") == "1" {
			viewer := &store.User{ID: "stage3-operator", PrincipalKind: store.PrincipalHuman, Role: "viewer", ShareScope: &store.ShareScope{Path: r.URL.Path, Global: true}}
			if !sharePathAllowed(r, viewer) {
				http.NotFound(w, r)
				return
			}
			inner.ServeHTTP(w, r.WithContext(withShare(r.Context(), viewer)))
			return
		}
		h.ServeHTTP(w, r)
	}))
	defer ts.Close()
	cmd := exec.CommandContext(t.Context(), "node", "../../../web/e2e/portal.spec.mjs")
	cmd.Env = append(os.Environ(), "UI_FIXTURE_ORIGIN="+ts.URL, "UI_FIXTURE_PASSWORD="+unifiedDemoPassword)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, output)
	}
	t.Logf("%s", output)
}
