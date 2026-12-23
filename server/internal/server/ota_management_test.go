package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const otaFixtureUUID = "558059c4-1c86-4fb0-9fc0-b8ae824ec512"

func TestOTAManagementExactRouteAndClosedQuery(t *testing.T) {
	for _, row := range []struct{ method, url, operation, allow string }{
		{"GET", "/jobs", "jobs", "GET, POST"},
		{"POST", "/jobs", "create", "GET, POST"},
		{"POST", "/jobs/preview", "preview", "POST"},
		{"GET", "/jobs/" + otaFixtureUUID, "job", "GET"},
		{"POST", "/jobs/" + otaFixtureUUID + "/stop", "stop", "POST"},
		{"POST", "/jobs/" + otaFixtureUUID + "/phase-requests", "request", "POST"},
		{"POST", "/jobs/" + otaFixtureUUID + "/phase-requests/" + otaFixtureUUID + "/approve", "approve", "POST"},
		{"GET", "/jobs/" + otaFixtureUUID + "/targets/fixture:linux", "target", "GET"},
		{"GET", "/jobs/" + otaFixtureUUID + "/targets/%E4%B8%AD%E6%96%87", "target", "GET"},
		{"GET", "/artifacts", "artifacts", "GET, POST"},
		{"POST", "/artifacts", "publish", "GET, POST"},
		{"GET", "/artifacts/" + otaFixtureUUID, "artifact", "GET"},
		{"POST", "/artifacts/" + otaFixtureUUID + "/revoke", "revoke", "POST"},
		{"POST", "/jobs/" + otaFixtureUUID + "/phase-requests/" + otaFixtureUUID + "/approve/", "", ""},
		{"POST", "/jobs/" + otaFixtureUUID + "/%73top", "", ""},
		{"GET", "/jobs/" + otaFixtureUUID + "/targets/a%2Fb", "", ""},
		{"GET", "/jobs//" + otaFixtureUUID, "", ""},
		{"GET", "/jobs/../artifacts/" + otaFixtureUUID, "", ""},
	} {
		r := httptest.NewRequest(row.method, otaManagementPath+row.url, nil)
		got, allowed := parseOTAManagementRoute(r)
		if got.operation != row.operation || allowed != row.allow {
			t.Errorf("%s %s: got %q %q, want %q %q", row.method, row.url, got.operation, allowed, row.operation, row.allow)
		}
	}
	for _, suffix := range []string{"?limit=21&after=" + otaFixtureUUID, "?limit=50", ""} {
		r := httptest.NewRequest(http.MethodGet, otaManagementPath+"/jobs"+suffix, nil)
		got, _ := parseOTAManagementRoute(r)
		if !otaPageInput(r, &got) {
			t.Errorf("legal query rejected %q", suffix)
		}
	}
	for _, suffix := range []string{"?limit=0", "?limit=020", "?limit=51", "?limit=20&limit=20", "?external_url=https%3A%2F%2Ffixture.invalid", "?"} {
		r := httptest.NewRequest(http.MethodGet, otaManagementPath+"/jobs"+suffix, nil)
		got, _ := parseOTAManagementRoute(r)
		if otaPageInput(r, &got) {
			t.Errorf("unexpected query accepted %q", suffix)
		}
	}
}

func TestOTAWindowRequiresExplicitMatchingOffset(t *testing.T) {
	wire := otaJobWire{FileID: otaFixtureUUID, BatchSize: 1, Zone: "America/New_York", Devices: []string{"fixture:linux"}}
	for _, row := range []struct{ start, stop, want string }{
		{"2026-11-01T01:15:00-04:00", "2026-11-01T01:15:00-05:00", "2026-11-01T05:15:00Z"},
		{"2026-11-01T01:15:00-05:00", "2026-11-01T02:15:00-05:00", "2026-11-01T06:15:00Z"},
		{"2026-11-01T01:15:00-05:00", "2026-11-01T01:15:00-04:00", ""},
		{"2026-03-08T02:15:00-05:00", "2026-03-08T04:15:00-04:00", ""},
		{"2026-11-01T01:15:00", "2026-11-01T01:15:00-05:00", ""},
		{"2026-11-01T01:15:00-06:00", "2026-11-01T03:15:00-05:00", ""},
	} {
		wire.WindowStart, wire.WindowEnd = row.start, row.stop
		got, err := wire.input()
		if row.want == "" {
			if err == nil {
				t.Errorf("unexpectedly accepted %s through %s", row.start, row.stop)
			}
			continue
		}
		if err != nil || got.WindowStart.UTC().Format(time.RFC3339) != row.want {
			t.Errorf("unexpected UTC for %s via %s: %v %v", row.start, row.stop, got.WindowStart, err)
		}
	}
}

func TestOTAClosedJSONAndProjection(t *testing.T) {
	for _, body := range []string{
		`{"expected_job_version":"1","reason_code":"OPERATOR_STOP","external_url":"https://fixture.invalid"}`,
		`{"expected_job_version":"1","expected_job_version":"2","reason_code":"OPERATOR_STOP"}`,
		`{"expected_job_version":1,"reason_code":"OPERATOR_STOP"}`,
		`{"expected_job_version":"1","reason_code":null}`,
		`{"expected_job_version":"1","reason_code":"OPERATOR_STOP"} {}`,
	} {
		request := httptest.NewRequest(http.MethodPost, "/ota", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		if _, err := readOTAJSON[otaMutationWire](httptest.NewRecorder(), request, "expected_job_version", "reason_code"); err == nil {
			t.Errorf("unexpectedly accepted %s", body)
		}
	}
	artifact := store.OTAArtifact{ID: otaFixtureUUID, RowVersion: 9_007_199_254_740_993,
		Manifest: []byte("private-manifest"), Signature: []byte("private-signature"), ObjectID: "private-object",
		KeyID: "private-key", CanUse: true, CanRevoke: true}
	raw, err := json.Marshal(otaViewArtifact(artifact, false))
	if err != nil || strings.Contains(string(raw), "private") || !strings.Contains(string(raw), `"can_use":false`) ||
		!strings.Contains(string(raw), `"can_revoke":true`) || !strings.Contains(string(raw), `"row_version":"9007199254740993"`) {
		t.Fatalf("unexpected management projection: %s \\ %v", raw, err)
	}
}

func TestOTAManagementRejectsNonCookieAndCrossOrigin(t *testing.T) {
	for _, row := range []struct {
		method, origin, site, bearer, suffix string
		cookie, idem, enabled                bool
		status                               int
	}{
		{"GET", "", "", "", "/jobs", false, false, false, 404},
		{"GET", "", "", "", "/jobs", false, false, true, 401},
		{"POST", "http://example.com", "same-origin", "Bearer fixture", "/jobs", true, true, true, 401},
		{"POST", "http://other.invalid", "same-origin", "", "/jobs", true, true, true, 403},
		{"POST", "http://example.com", "", "", "/jobs", true, true, true, 403},
		{"POST", "http://example.com", "cross-site", "", "/jobs", true, true, true, 403},
		{"POST", "http://example.com", "same-origin", "", "/jobs", true, false, true, 400},
		{"POST", "http://example.com", "same-origin", "", "/jobs?force=true", true, true, true, 400},
		{"POST", "http://example.com", "same-origin", "", "/jobs", true, true, true, 401},
	} {
		r := httptest.NewRequest(row.method, "http://example.com"+otaManagementPath+row.suffix, nil)
		if row.cookie {
			r.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: strings.Repeat("a", 64)})
		}
		if row.bearer != "" {
			r.Header.Set("Authorization", row.bearer)
		}
		if row.origin != "" {
			r.Header.Set("Origin", row.origin)
		}
		if row.site != "" {
			r.Header.Set("Sec-Fetch-Site", row.site)
		}
		if row.idem {
			r.Header.Set("Idempotency-Key", otaFixtureUUID)
		}
		if row.enabled {
			r = r.WithContext(context.WithValue(r.Context(), otaManagementKey{}, &otaFeature{read: true, accept: true}))
		}
		w := httptest.NewRecorder()
		dispatchOTAManagement(w, r, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Error("unverified request reached the management handler")
		}), nil)
		if w.Code != row.status || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s with %q and %q: got %d, want %d", row.method, row.suffix, row.origin, row.site, w.Code, row.status)
		}
	}
}

func TestOTAManagementAcceptanceCanStopWithoutCreating(t *testing.T) {
	st := store.NewMockStore()
	for _, row := range []struct{ role, raw string }{{"admin", strings.Repeat("a", 64)}, {"viewer", strings.Repeat("b", 64)}} {
		u := store.User{ID: "ota-" + row.role, Username: "ota-" + row.role, Role: row.role, ScopeMode: store.ScopeGlobal}
		if err := st.CreateUser(u); err != nil {
			t.Fatal(err)
		}
		if err := st.CreateToken(store.AuthToken{UserID: u.ID, TokenHash: hashDashboardAuthToken(row.raw), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, row := range []struct {
		method, suffix, operator, forwarded string
		status                              int
	}{
		{"GET", "/jobs", "a", "jobs", 204},
		{"POST", "/jobs", "a", "", 503},
		{"POST", "/jobs/" + otaFixtureUUID + "/stop", "a", "stop", 204},
		{"POST", "/artifacts/" + otaFixtureUUID + "/revoke", "a", "revoke", 204},
		// The dispatcher authenticates both callers. The PostgreSQL owner checks
		// the explicit action and target scope after the job is resolved.
		{"POST", "/jobs/" + otaFixtureUUID + "/stop", "b", "stop", 204},
	} {
		r := httptest.NewRequest(row.method, "http://fixture.invalid"+otaManagementPath+row.suffix, nil)
		r.AddCookie(&http.Cookie{Name: dashboardAuthCookieName, Value: strings.Repeat(row.operator, 64)})
		if row.method == http.MethodPost {
			r.Header.Set("Origin", "http://fixture.invalid")
			r.Header.Set("Sec-Fetch-Site", "same-origin")
			r.Header.Set("Idempotency-Key", otaFixtureUUID)
		}
		r = r.WithContext(context.WithValue(r.Context(), otaManagementKey{}, &otaFeature{read: true}))
		w := httptest.NewRecorder()
		dispatchOTAManagement(w, r, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			input, _ := r.Context().Value(otaManagementRequestKey{}).(otaManagementRequest)
			wantUser := "ota-admin"
			if row.operator == "b" {
				wantUser = "ota-viewer"
			}
			if input.operation != row.forwarded || input.userID != wantUser {
				t.Errorf("unexpected gate pass: %+v", input)
			}
			w.WriteHeader(204)
		}), st)
		if w.Code != row.status {
			t.Errorf("%s %s: %d, want %d", row.method, row.suffix, w.Code, row.status)
		}
	}
}
