package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"golang.org/x/crypto/bcrypt"
)

const unifiedDemoPassword = "DeviceOps-Review-Stage3"

type unifiedTestStore struct {
	*managementTestStore
	sampleAt time.Time
}

func (s *unifiedTestStore) GetP2PStats(ctx context.Context, q store.P2PStatsQuery) (store.P2PStats, error) {
	out, err := s.MockStore.GetP2PStats(ctx, q)
	if err != nil || s.sampleAt.Before(q.From) || !s.sampleAt.Before(q.To) {
		return out, err
	}
	visible, err := s.GetCellularUploadOffenders(ctx, q.LabelSelector, q.LabelGrants...)
	if err != nil || len(visible) == 0 {
		return out, err
	}
	out.TotalCompleted, out.P2PHitRate = 4, 0.75
	out.Paths = []store.P2PCompletionPathStat{
		{Path: "p2p", Count: 3, Ratio: 0.75, PeerBytes: 600},
		{Path: "unspecified", Count: 1, Ratio: 0.25, DownloadedBytes: 200},
	}
	out.SavedBytesExact = store.P2PSavedBytesExact{Bytes: 600, Basis: "synthetic-exact"}
	out.SavedBytesEstimate = store.P2PSavedBytesEstimate{Bytes: 200, Estimate: true, Basis: "synthetic-estimate"}
	return out, nil
}

func stage3Fixture(t *testing.T, recoveries, sample bool) (managementFixture, http.Handler, string) {
	t.Helper()
	t.Setenv("FILE_STORAGE_DIR", t.TempDir())
	base := newManagementFixture(t, true)
	srv := base.srv
	if !recoveries {
		srv.recovery, srv.recoveryPreview = nil, false
	}
	srv.EnableUnifiedDashboard()
	store := base.store
	now := time.Now()
	authHash, err := bcrypt.GenerateFromPassword([]byte(unifiedDemoPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []struct{ name, role, scope, grant string }{
		{"stage3-operator", "operator", "global", ""},
		{"stage3-admin", "admin", "global", ""},
		{"stage3-viewer", "viewer", "global", ""},
		{"stage3-scoped", "operator", "restricted", "A"},
		{"stage3-empty", "operator", "restricted", ""},
	} {
		dashboardReleaseTestUser(t, store, storeUser(a.name, a.role, a.scope, string(authHash)), a.grant)
	}
	token := stage3Bearer(t, store)
	seedStage3Enrollment(t, store, now)
	wrapped := &unifiedTestStore{managementTestStore: store, sampleAt: now.Add(-time.Minute)}
	if _, err := wrapped.AccumulateDeviceP2PUpload(t.Context(), dashboardReleaseDeviceA, 1500, 120); err != nil {
		t.Fatal(err)
	}
	if sample {
		if err := wrapped.InsertRateLimitSample(t.Context(), syntheticBandwidth(now)); err != nil {
			t.Fatal(err)
		}
	}
	srv.store = wrapped
	_, attachEnrollment := LabEnrollmentOptions(wrapped)
	attachEnrollment(srv)
	h := srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(srv), wrapped))
	return base, h, token
}

func storeUser(name, role, scope, hash string) store.User {
	return store.User{Username: name, Role: role, ScopeMode: scope, PasswordHash: hash}
}

func stage3Bearer(t *testing.T, st store.Store) string {
	t.Helper()
	const credential = "stage3-local-share-issuer"
	if err := st.CreateToken(store.AuthToken{TokenHash: hashBearerToken(credential),
		UserID: "stage3-operator", ExpiresAt: time.Now().Add(2 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return credential
}

func seedStage3Enrollment(t *testing.T, st store.Store, now time.Time) {
	t.Helper()
	const id, secret = "synthetic-stage3-key", "synthetic-stage3-seed"
	if err := st.CreateInstallerKey(t.Context(), store.EnrollmentInstallerKey{ID: id, SecretPlaintext: secret,
		RequireApproval: true, BatchLabel: "合成注册批次", ExpiresAt: now.Add(12 * time.Hour), CreatedBy: "fixture"}); err != nil {
		t.Fatal(err)
	}
	for i, row := range []struct{ id, short string }{
		{"SYNTHETIC-APPROVE", "7314"},
		{"SYNTHETIC-REJECT", "8425"},
		{dashboardReleaseDeviceA2, "9536"},
	} {
		nonce := fmt.Sprintf("stage3-synthetic-%d", i)
		result, err := st.EnrollDevice(t.Context(), store.EnrollmentRequest{DeviceID: row.id,
			HardwareFingerprintHash: "synthetic-fingerprint-" + row.id, InstallerKeyID: id, ShortCode: row.short,
			Nonce: nonce, Timestamp: now, InstallerKeyProof: store.InstallerKeyProof(secret, row.id, nonce, now),
			Hostname: "synthetic host", Platform: "windows", OSArch: "x64"})
		if err != nil || result.Status != store.EnrollmentStatusPending {
			t.Fatalf("prepare registration: %s, %v", result.Status, err)
		}
	}
	if count, err := st.ApproveEnrollments(t.Context(), store.EnrollmentSelector{
		DeviceIDs: []string{dashboardReleaseDeviceA2}, ShortCode: "9536"}, "fixture"); err != nil || count != 1 {
		t.Fatalf("prepare active registration: %d %v", count, err)
	}
}

func syntheticBandwidth(at time.Time) store.RateLimitSample {
	return store.RateLimitSample{SampleTime: at, BPSLimit: 2 * 1024 * 1024, CurrentRateBPS: 512 * 1024,
		ActiveConnections: 3, TokensAvailable: 2048}
}

func stage3Cookies(t *testing.T, st store.Store) map[string]*http.Cookie {
	t.Helper()
	cookies := make(map[string]*http.Cookie)
	for _, role := range []string{"operator", "admin", "viewer", "scoped", "empty", "expired"} {
		name := "stage3-" + role
		until := time.Now().Add(time.Hour)
		if role == "expired" {
			name, until = "stage3-operator", time.Now().Add(-time.Hour)
		}
		value := "stage3-mock-cookie-" + role
		if err := st.CreateToken(store.AuthToken{TokenHash: hashDashboardAuthToken(value), UserID: name, ExpiresAt: until}); err != nil {
			t.Fatal(err)
		}
		cookies[role] = &http.Cookie{Name: dashboardAuthCookieName, Value: value}
	}
	return cookies
}

func TestUnifiedDashboardRoutesAndShares(t *testing.T) {
	f, h, token := stage3Fixture(t, true, false)
	cookies := stage3Cookies(t, f.store)
	for _, tc := range []struct{ old, view string }{
		{"/dashboard/", ""},
		{"/dashboard/tasks/" + managementDemoTask, "tasks"},
		{"/dashboard/batches/" + managementDemoBatch, "tasks"},
		{"/dashboard/devices", "devices"},
		{"/dashboard/devices/" + dashboardReleaseDeviceA, "devices"},
		{"/dashboard/enrollments?status=active", "enrollments"},
		{"/dashboard/enrollment-keys?revoked=true", "enrollment-keys"},
		{"/dashboard/bandwidth", "bandwidth"},
		{"/dashboard/p2p", "p2p"},
		{"/dashboard/recovery?event_id=old-event", ""},
	} {
		req := dashboardReleaseRequest("GET", tc.old, "", cookies["operator"])
		w := fileACLSend(h, req)
		p001Status(t, w, 302)
		target, err := url.Parse(w.Header().Get("Location"))
		if err != nil || target.Path != recoveryPreviewPath || target.Query().Get("view") != tc.view ||
			w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("bad transition for %s: %s", tc.old, w.Header().Get("Location"))
		}
		if tc.old == "/dashboard/" && target.RawQuery != "" {
			t.Fatalf("root should redirect to the empty shell entry: %s", target)
		}
		if strings.Contains(tc.old, "/batches/") && (target.Query().Get("batch_id") != managementDemoBatch ||
			target.Query().Get("task_id") != managementDemoTask) {
			t.Fatal("batch link lost its parent")
		}
		if strings.HasPrefix(tc.old, "/dashboard/recovery?") && target.Query().Get("event_id") != "old-event" {
			t.Fatal("isolated recovery link lost its event reference")
		}
	}
	p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", "/dashboard/recovery?event_id=old-event&event_id=other-event", "", cookies["operator"])), 404)
	for _, path := range []string{
		"/dashboard/p2p?from=2026-11-01T00:00:00Z&from=2026-11-02T00:00:00Z&to=2026-11-03T00:00:00Z",
		"/dashboard/p2p?from=2026-11-01T00:00:00Z&to=2026-11-02T00:00:00Z&to=2026-11-03T00:00:00Z",
		"/dashboard/enrollment-keys?revoked=true&revoked=false",
	} {
		p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", path, "", cookies["operator"])), 404)
	}
	p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", "/dashboard/enrollments", "", cookies["scoped"])), 302)
	for _, query := range []string{"view=enrollments", "view=enrollment&tab=register&q=lab", "view=profile", "view=organization&tab=tree", "view=devices&tab=running&q=terminal"} {
		p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", recoveryPreviewPath+"?"+query, "", cookies["scoped"])), 200)
	}
	for _, path := range []string{"/dashboard/enrollment-keys", "/dashboard/bandwidth",
		recoveryPreviewPath + "?view=enrollment&tab=credentials", recoveryPreviewPath + "?view=organization&tab=dimensions"} {
		p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", path, "", cookies["scoped"])), 403)
	}
	profile := fileACLSend(h, dashboardReleaseRequest("GET", recoveryPreviewPath+"?view=profile", "", cookies["empty"]))
	p001Status(t, profile, 200)
	if strings.Contains(profile.Body.String(), `meta name="deviceops-management"`) {
		t.Fatal("scope-free profile advertised a business module")
	}
	p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", recoveryPreviewPath+"/app.js", "", cookies["empty"])), 200)
	p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", recoveryPreviewPath+"?view=devices", "", cookies["empty"])), 403)
	p001Status(t, fileACLSend(h, dashboardReleaseRequest("GET", recoveryPreviewPath+"?view=enrollment&tab=invalid", "", cookies["scoped"])), 404)
	const p2p = "/dashboard/p2p"
	nav := dashboardReleaseRequest("GET", p2p, "", cookies["operator"])
	if w := fileACLSend(h, nav); w.Code != 302 || w.Header().Get("Location") != recoveryPreviewPath+"?view=p2p" {
		t.Fatal("browser lost P2P navigation")
	}

	req := dashboardReleaseRequest("POST", dashboardSharePath, `{"page":"p2p"}`, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := fileACLSend(h, req)
	p001Status(t, w, http.StatusUnauthorized)
	p001Status(t, fileACLSend(h, dashboardReleaseRequest("POST", dashboardSharePath, `{"page":"p2p"}`, cookies["operator"])), http.StatusUnauthorized)

	f.srv.unifiedDashboard = false
	fallback := f.srv.WithRecoveryNavigation(AuthMiddleware(SetupRouter(f.srv), f.srv.store))
	w = fileACLSend(fallback, dashboardReleaseRequest("GET", "/dashboard/", "", cookies["operator"]))
	p001Status(t, w, 200)
	if !strings.Contains(w.Body.String(), `id="board"`) {
		t.Fatal("standalone gateway missed read-only board")
	}
}

func TestUnifiedDashboardRootQueryRedirect(t *testing.T) {
	f, h, _ := stage3Fixture(t, true, false)
	cookie := stage3Cookies(t, f.store)["admin"]
	const id = "a1a20000-2401-4700-9100-000000000001"
	for _, tc := range []struct{ query, encoded string }{
		{"", ""},
		{"?view=people", "?view=people"},
		{"?view=operations&tab=policy", "?tab=policy&view=operations"},
		{"?view=operations&tab=approvals", "?tab=approvals&view=operations"},
		{"?view=operations&tab=approvals&id=" + id, "?id=" + id + "&tab=approvals&view=operations"},
		{"?view=tasks", "?view=tasks"},
		{"?view=devices&tab=running&q=synthetic%20device", "?q=synthetic+device&tab=running&view=devices"},
	} {
		t.Run("redirect "+tc.query, func(t *testing.T) {
			w := fileACLSend(h, dashboardReleaseRequest(http.MethodGet, dashboardHomePath+tc.query, "", cookie))
			p001Status(t, w, http.StatusFound)
			if got, want := w.Header().Get("Location"), recoveryPreviewPath+tc.encoded; got != want {
				t.Fatalf("Location = %q, want %q", got, want)
			}
			if got := w.Header().Get("Cache-Control"); got != "no-store" {
				t.Fatalf("Cache-Control = %q, want no-store", got)
			}
		})
	}
	for _, query := range []string{
		"view=invalid", "view=operations&tab=bogus", "foo=bar", "view=people&view=devices",
		"view=operations&tab=policy&tab=approvals", "view=people&foo=bar", "view=operations&tab=approvals&id=invalid",
		"event_id=old-event", "view=recovery&event_id=old-event", "view=devices&q=%ZZ",
	} {
		t.Run("reject "+query, func(t *testing.T) {
			w := fileACLSend(h, dashboardReleaseRequest(http.MethodGet, dashboardHomePath+"?"+query, "", cookie))
			p001Status(t, w, http.StatusNotFound)
			if w.Header().Get("Location") != "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("invalid query got redirect or cacheable response: %v", w.Header())
			}
		})
	}
}

func TestUnifiedDashboardRootQueryLogin(t *testing.T) {
	_, h, _ := stage3Fixture(t, true, false)
	get := func(path string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := dashboardReleaseRequest(http.MethodGet, path, "", cookie)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Dest", "document")
		return fileACLSend(h, r)
	}
	redirect := func(w *httptest.ResponseRecorder, want string) string {
		t.Helper()
		p001Status(t, w, http.StatusFound)
		got := w.Header().Get("Location")
		if got != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("Location = %q, want %q with no-store", got, want)
		}
		return got
	}
	const home = dashboardHomePath + "?tab=policy&view=operations"
	login := redirect(get(dashboardHomePath+"?view=operations&tab=policy", nil), "/login?redirect="+url.QueryEscape(home))
	loginURL, err := url.Parse(login)
	if err != nil {
		t.Fatal(err)
	}
	loginPage := get(login, nil)
	p001Status(t, loginPage, http.StatusOK)
	if !strings.Contains(loginPage.Body.String(), `<form method="POST" class="login-form"`) {
		t.Fatal("missing self-submitting login form")
	}
	form := url.Values{
		"username": {"stage3-admin"}, "password": {unifiedDemoPassword}, "redirect": {loginURL.Query().Get("redirect")},
	}
	r := dashboardReleaseRequest(http.MethodPost, loginURL.Path, form.Encode(), nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginResult := fileACLSend(h, r)
	postLogin := redirect(loginResult, home)
	var cookie *http.Cookie
	for _, candidate := range loginResult.Result().Cookies() {
		if candidate.Name == dashboardAuthCookieName && candidate.Path == "/dashboard" {
			cookie = candidate
			break
		}
	}
	if cookie == nil {
		t.Fatal("successful dashboard login did not issue a dashboard session")
	}
	policy := get(redirect(get(postLogin, cookie), recoveryPreviewPath+"?tab=policy&view=operations"), cookie)
	p001Status(t, policy, http.StatusOK)
	if !strings.Contains(policy.Body.String(), `<meta name="deviceops-unified" content="1">`) {
		t.Fatal("policy request did not reach the unified dashboard shell")
	}
	approvals := get(redirect(get(dashboardHomePath+"?view=operations&tab=approvals", cookie),
		recoveryPreviewPath+"?tab=approvals&view=operations"), cookie)
	p001Status(t, approvals, http.StatusForbidden)
	if !strings.Contains(approvals.Body.String(), "无权访问") || approvals.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("missing denial document")
	}
	api := fileACLSend(h, dashboardReleaseRequest("GET", recoveryPreviewPath+"?tab=approvals&view=operations", "", cookie))
	p001Status(t, api, http.StatusForbidden)
	var result struct{ Error string }
	if err := json.Unmarshal(api.Body.Bytes(), &result); err != nil || result.Error != "FORBIDDEN" {
		t.Fatal("lost structured denial for non-navigation requests")
	}
}

func TestUnifiedDashboardRootQueryFallbacks(t *testing.T) {
	for _, tc := range []struct {
		name, extraQuery, header, value string
		enabled                         bool
	}{
		{name: "grant", extraQuery: "&grant=synthetic", enabled: true},

		{name: "Bearer", header: "Authorization", value: "Bearer synthetic", enabled: true},
		{name: "unified dashboard disabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := &Server{unifiedDashboard: tc.enabled}
			h := srv.dashboardEntry(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
			r := httptest.NewRequest(http.MethodGet, dashboardHomePath+"?view=invalid"+tc.extraQuery, nil)
			r = r.WithContext(withUser(r.Context(), &store.User{PrincipalKind: store.PrincipalHuman}))
			if tc.header != "" {
				r.Header.Set(tc.header, tc.value)
			}
			p001Status(t, fileACLSend(h, r), http.StatusNoContent)
		})
	}
}

func TestJarvisAgentConsoleDeepLink(t *testing.T) {
	f, h, _ := stage3Fixture(t, true, false)
	cookies := stage3Cookies(t, f.store)
	const id = "a1a20000-2401-4700-9100-000000000001"
	for _, query := range []string{"view=agent", "view=agent&id=" + id} {
		route, ok := parseConsolePageRoute(query)
		if !ok || route.view != "agent" || route.tab != "" || route.standalone {
			t.Fatalf("Agent query %q parsed as %+v, valid=%v", query, route, ok)
		}
		for _, role := range []string{"admin", "scoped", "viewer"} {
			p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodGet, recoveryPreviewPath+"?"+query, "", cookies[role])), 200)
		}
	}
	p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodGet, recoveryPreviewPath+"?view=agent&id="+id, "", cookies["empty"])), 403)
	for _, bad := range []string{"id=", "id=00000000-0000-0000-0000-000000000000", "id=" + strings.ToUpper(id),
		"id=" + id + "&id=" + id, "id=" + id + "&tab=history", "id=" + id + "&action=incidents",
		"id=" + id + "&href=%2F%2Fexample.invalid", "id=" + id + "&selector=%23proof", "id=%2F%2Fexample.invalid"} {
		query := "view=agent&" + bad
		if _, ok := parseConsolePageRoute(query); ok {
			t.Fatalf("invalid Agent query reached the shell: %q", query)
		}
		p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodGet, recoveryPreviewPath+"?"+query, "", cookies["admin"])), 404)
	}
}

func TestPhase1ConsoleRouteWhitelist(t *testing.T) {
	f, h, _ := stage3Fixture(t, true, false)
	cookies := stage3Cookies(t, f.store)
	get := func(role, path string, status int) *httptest.ResponseRecorder {
		t.Helper()
		w := fileACLSend(h, dashboardReleaseRequest(http.MethodGet, path, "", cookies[role]))
		p001Status(t, w, status)
		return w
	}
	page := func(role, query string, status int) *httptest.ResponseRecorder {
		t.Helper()
		return get(role, recoveryPreviewPath+"?"+query, status)
	}
	const standalone = `<meta name="deviceops-recovery-standalone" content="1">`
	const unified = `<meta name="deviceops-unified" content="1">`
	for _, tc := range []struct{ legacy, view, tab string }{
		{"tasks", "release", "software"},
		{"devices", "devices", ""},
		{"files", "files", "published"},
		{"enrollments", "enrollment", "register"},
		{"enrollment-keys", "enrollment", "credentials"},
		{"bootstrap-links", "enrollment", "credentials"},
		{"status", "overview", ""},
		{"alerts", "alerts", "alerts"},
		{"logs", "alerts", "logs"},
		{"bandwidth", "p2p", "bandwidth"},
		{"p2p", "p2p", "monitor"},
		{"projects", "organization", "dimensions"},
		{"label-keys", "organization", "labels"},
		{"p2p-policies", "p2p", "policy"},
		{"users", "people", "members"},
		{"recovery", "recovery", ""},
		{"shadow", "shadow", "events"},
		{"canary", "canary", ""},
		{"catalog", "signing", "entries"},
		{"incidents", "events", ""},
	} {
		t.Run(tc.legacy, func(t *testing.T) {
			query := "view=" + tc.legacy
			route, ok := parseConsolePageRoute(query)
			if !ok || route.view != tc.view || route.tab != tc.tab || route.standalone {
				t.Fatalf("legacy route %q decoded to %+v (valid=%v)", query, route, ok)
			}
			w := fileACLSend(h, dashboardReleaseRequest(http.MethodGet, recoveryPreviewPath+"?"+query, "", cookies["admin"]))
			p001Status(t, w, 200)
			if !strings.Contains(w.Body.String(), unified) || strings.Contains(w.Body.String(), standalone) {
				t.Fatal("legacy URL did not load the ordinary console shell")
			}
		})
	}
	for _, view := range []string{
		"overview", "agent", "events", "recovery", "canary", "terminal-policy",
		"terminal-policy&tab=pull", "terminal-policy&tab=apps", "terminal-policy&tab=params",
		"devices&tab=running", "devices&tab=batches", "devices&tab=activity", "devices&tab=capabilities", "devices&tab=terminal-files",
		"release&tab=software", "release&tab=config",
		"files&tab=published", "files&tab=pulls",
		"enrollment&tab=register", "enrollment&tab=credentials", "enrollment&tab=fast",
		"alerts&tab=alerts", "alerts&tab=logs", "shadow&tab=events", "shadow&tab=rules",
		"signing&tab=entries", "signing&tab=signers",
		"organization&tab=tree", "organization&tab=dimensions", "organization&tab=labels",
		"people&tab=members", "people&tab=roles", "people&tab=policies", "people&tab=audit",
		"p2p&tab=monitor", "p2p&tab=bandwidth", "p2p&tab=policy",
		"profile&tab=account", "profile&tab=permissions", "profile&tab=preferences", "profile&tab=sessions", "profile&tab=security",
	} {
		page("admin", "view="+view, 200)
	}
	page("admin", "view=release&tab=ota", http.StatusForbidden)

	const id = "33333333-3333-4333-8333-333333333333"
	digest := strings.Repeat("a", 64)
	for _, query := range []string{
		"view=tasks&task_id=fixture&batch_id=batch-1",
		"view=tasks&task_id=fixture&batch_id=batch-1&attendance=attending",
		"view=release&tab=software&task_id=fixture&batch_id=batch-1&attendance=needs_attended",
		"view=release&tab=software&task_id=fixture",
		"view=files&file_type=apk",
		"view=files&tab=published&file_type=system",
		"view=files&tab=published&file_type=windows_app&scope_mode=global_shared&q=fixture",
		"view=devices&device_id=%E7%BB%88%E7%AB%AF%3A55&platform=linux&q=lab",
		"view=enrollments&status=active&batch_label=fixture",
		"view=enrollments&org_node_id=" + digest + "&q=lab",
		"view=enrollment&tab=register&org_node_id=" + digest + "&q=lab",
		"view=enrollment&tab=credentials&include_revoked=true",
		"view=bootstrap-links&include_revoked=true",
		"view=p2p&from=2026-11-01T00%3A00%3A00Z&to=2026-11-02T00%3A00%3A00Z&label.site=A",
		"view=events&q=lab&offset=100&id=" + id,
		"view=incidents&id=" + id,
		"view=signing&track=fixture&sequence=2",
	} {
		page("admin", query, 200)
	}
	page("admin", "view=enrollment&tab=register&org_node_id=invalid&q=lab", 404)
	page("admin", "view=files&tab=published&file_type=zip", 404)
	page("admin", "view=files&tab=pulls&file_type=apk", 404)
	page("admin", "view=release&task_id=fixture&attendance=attending", 404)
	page("admin", "view=release&task_id=fixture&batch_id=batch-1&attendance=running", 404)
	page("admin", "view=release&tab=config&attendance=attending", 404)
	for _, view := range []string{"canary", "catalog"} {
		query := "view=" + view + "&id=fixture&revision=1&sha256=" + digest
		route, ok := parseConsolePageRoute(query)
		if !ok || !route.legacyReviewLink {
			t.Fatalf("isolated review link was not recognized: %s", view)
		}
		page("admin", query, 404) // This fixture has no isolated ledger.
	}

	for _, query := range []string{
		"view=catalog", "view=signing", "view=signing&tab=signers",
		"view=enrollment&tab=credentials", "view=enrollment-keys", "view=bootstrap-links",
		"view=organization&tab=dimensions", "view=organization&tab=labels", "view=projects", "view=label-keys",
		"view=p2p&tab=bandwidth", "view=p2p&tab=policy", "view=bandwidth", "view=p2p-policies",
	} {
		page("operator", query, 200)
		page("viewer", query, 200)
		page("scoped", query, 403)
	}
	for _, role := range []string{"operator", "viewer", "scoped"} {
		page(role, "view=people&tab=roles", 403)
		page(role, "view=users", 403)
	}
	for _, query := range []string{
		"view=unknown", "view=", "view=tasks&view=tasks", "view=release&tab=ota&tab=ota",
		"view=terminal-policy&tab=bad", "view=p2p&tab=not-a-tab", "view=profile&tab=invalid", "view=profile&tab=",
		"view=bootstrap-links&tab=register", "view=devices&device_id=a%2Fb", "view=devices&device_id=.", "view=devices&q=%zz",
		"view=tasks&batch_id=orphan", "view=tasks&task_id=fixture&extra=1",
		"view=organization&org_node_id=malformed", "view=people&tab=bad&unexpected=1",
		"view=signing&sequence=2", "view=recovery&id=malformed", "view=catalog&id=fixture&revision=1",
		"view=p2p&from=2026-11-01T00%3A00%3A00Z", "event_id=scoped-event&version=bad", "version=" + digest,
		"state=UNKNOWN", "q=unexpected",
	} {
		for _, role := range []string{"admin", "scoped", "empty"} {
			page(role, query, 404)
		}
	}

	root := get("scoped", recoveryPreviewPath, 200)
	if !strings.Contains(root.Body.String(), unified) || strings.Contains(root.Body.String(), standalone) {
		t.Fatal("empty entry started isolated recovery instead of the unified shell")
	}
	for _, query := range []string{
		"event_id=scoped-event&version=" + digest + "&state=PROPOSED",
		"view=recovery&event_id=scoped-event", "state=APPROVED",
	} {
		w := page("scoped", query, 200)
		if !strings.Contains(w.Body.String(), standalone) {
			t.Fatalf("isolated recovery entry lost its mode for %s", query)
		}
		page("empty", query, 403)
	}

	for _, tab := range []string{"", "account", "permissions", "preferences", "sessions", "security"} {
		query := "view=profile"
		if tab != "" {
			query += "&tab=" + tab
		}
		w := page("empty", query, 200)
		assertRecoveryPreviewMetaOnly(t, w.Body.Bytes(), "deviceops-unified", "deviceops-profile-only", "deviceops-account-security")
	}
	for _, endpoint := range []string{recoveryPreviewPath + "/app.js", recoveryPreviewPath + "/app.css", dashboardWhoamiPath} {
		get("empty", endpoint, 200)
	}
	for _, suffix := range []string{"/index.html", "/%61pp.js", "/%61pp.css"} {
		get("scoped", recoveryPreviewPath+suffix, 404)
	}
	for _, suffix := range []string{"/app.js?bundle=1", "/app.css?bundle=1"} {
		get("empty", recoveryPreviewPath+suffix, 403)
	}
	for _, endpoint := range []string{recoveryPreviewPath, recoveryPreviewPath + "?view=agent", recoveryPreviewPath + "?view=events",
		"/api/v1/ops/devices"} {
		get("empty", endpoint, 403)
	}
	// The isolated recovery console does not expose the business capability API.
	get("empty", "/api/v1/ops/jarvis/capabilities", 404)
}

func TestUnifiedDashboardAdministration(t *testing.T) {
	f, h, cli := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	send := func(role, method, path, body string, change ...func(*http.Request)) *httptest.ResponseRecorder {
		req := dashboardReleaseRequest(method, path, body, cookies[role])
		for _, modify := range change {
			modify(req)
		}
		w := fileACLSend(h, req)
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("incorrect headers for %s %s: %v", method, path, w.Header())
		}
		return w
	}
	const enroll = "/api/v1/ops/enrollments"
	const keys = "/api/v1/ops/enrollment-keys"
	const links = "/api/v1/ops/bootstrap-links"
	for _, endpoint := range []string{enroll, keys, links, "/api/v1/ops/reports/bandwidth"} {
		p001Status(t, send("empty", "GET", endpoint, ""), 403)
		if endpoint == enroll {
			w := send("scoped", "GET", endpoint, "")
			p001Status(t, w, 200)
			if w.Header().Get(managementWriteHeader) != "1" {
				t.Fatal("scoped operator approval hint missing")
			}
		} else {
			w := send("scoped", "GET", endpoint, "")
			p001Status(t, w, 403)
			if w.Header().Get(managementWriteHeader) != "" {
				t.Fatalf("restricted account received write capability for %s", endpoint)
			}
		}
		for _, role := range []string{"", "expired"} {
			p001Status(t, send(role, "GET", endpoint, ""), 401)
		}
		p001Status(t, send("viewer", "GET", endpoint, ""), 200)
	}
	p001Status(t, send("operator", "POST", keys+"/synthetic-stage3-key/extra", "{}"), 401)
	p001Status(t, send("operator", "POST", keys, "{}", func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") }), 403)
	p001Status(t, send("operator", "POST", keys, "{}", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }), 403)
	p001Status(t, send("operator", "POST", keys, "{}", func(r *http.Request) { r.Header.Set("Origin", "http://other.invalid") }), 403)
	p001Status(t, send("viewer", "POST", keys, "{}"), 403)

	list := send("operator", "GET", enroll, "")
	if !strings.Contains(list.Body.String(), `"require_short_code":true`) ||
		!strings.Contains(list.Body.String(), `"counts":{"active":1,"pending":2,"rejected":0,"revoked":0}`) ||
		strings.Contains(list.Body.String(), "DeviceToken") {
		t.Fatal("incorrect enrollment projection")
	}
	cliRead := send("", "GET", enroll+"?status=active", "", func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+cli) })
	p001Status(t, cliRead, 200)
	if strings.Contains(cliRead.Body.String(), "require_short_code") {
		t.Fatal("browser fields affected CLI contract")
	}
	const approve = enroll + "/approve"
	p001Status(t, send("operator", "POST", approve, `{"device_ids":["SYNTHETIC-APPROVE","SYNTHETIC-REJECT"],"short_code":"7314"}`), 400)
	p001Status(t, send("operator", "POST", approve, `{"device_ids":["SYNTHETIC-APPROVE"],"short_code":"wrong"}`), 409)
	p001Status(t, send("operator", "POST", approve, `{"device_ids":["SYNTHETIC-APPROVE"],"short_code":"7314"}`), 200)
	active := send("viewer", "GET", enroll+"?status=active&device_id=SYNTHETIC-APPROVE", "")
	if !strings.Contains(active.Body.String(), `"can_link_device":true`) || !strings.Contains(active.Body.String(), `"ApprovedBy":"stage3-operator"`) {
		t.Fatal("approval audit or device-link grant missing")
	}
	p001Status(t, send("operator", "POST", enroll+"/reject", `{"device_ids":["SYNTHETIC-REJECT"],"reason":"synthetic refusal"}`), 200)
	p001Status(t, send("operator", "POST", enroll+"/"+dashboardReleaseDeviceA2+"/revoke", `{"reason":"synthetic revoke"}`), 200)
	p001Status(t, send("operator", "POST", enroll+"/"+dashboardReleaseDeviceA2+"/revoke", `{"reason":"duplicate"}`), 409)

	created := send("operator", "POST", keys, `{"id":"test-key-create"}`)
	p001Status(t, created, 201)
	raw := fileACLResponseID(t, created, "installer_key")
	before := send("operator", "GET", keys, "")
	if strings.Contains(before.Body.String(), raw) {
		t.Fatal("list disclosed installer key")
	}
	rotated := send("operator", "POST", keys+"/test-key-create/rotate", `{"id":"test-key-rotated","reason":"synthetic rotation"}`)
	p001Status(t, rotated, 200)
	if fileACLResponseID(t, rotated, "installer_key") == raw {
		t.Fatal("rotation reused device credential")
	}
	if strings.Contains(send("operator", "GET", keys, "").Body.String(), "test-key-create") ||
		!strings.Contains(send("operator", "GET", keys+"?include_revoked=true", "").Body.String(), "test-key-create") {
		t.Fatal("revoked-filter behavior changed")
	}
	p001Status(t, send("viewer", "GET", keys+"/test-key-create/events", ""), 200)

	upload := func(origin, site string) *httptest.ResponseRecorder {
		req := fileACLUpload(t, "synthetic-kit.zip", "system", "legacy_global", "", "", "")
		req.URL.Path, req.Host = dashboardPackageUploadPath, "dashboard.test"
		req.Header.Set("Origin", origin)
		req.Header.Set("Sec-Fetch-Site", site)
		req.AddCookie(cookies["operator"])
		return fileACLSend(h, req)
	}
	p001Status(t, upload("http://other.invalid", "same-origin"), 403)
	p001Status(t, upload("http://dashboard.test", "cross-site"), 403)
	blob := upload("http://dashboard.test", "same-origin")
	p001Status(t, blob, 201)
	if blob.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("package receipt is cacheable")
	}
	issued := send("operator", "POST", links, fmt.Sprintf(`{"installer_key_id":"test-key-rotated","file_id":%q}`, fileACLResponseID(t, blob, "file_id")))
	p001Status(t, issued, 201)
	bootstrapURL := fileACLResponseID(t, issued, "bootstrap_url")
	if strings.Contains(send("operator", "GET", links, "").Body.String(), bootstrapURL) {
		t.Fatal("link list disclosed one-time URL")
	}
	var item struct{ Link bootstrapLinkResponse }
	if err := json.Unmarshal(issued.Body.Bytes(), &item); err != nil || item.Link.ID == "" {
		t.Fatal("missing link receipt identity")
	}
	p001Status(t, send("viewer", "GET", links+"/"+item.Link.ID+"/events", ""), 200)
	p001Status(t, send("operator", "POST", links+"/"+item.Link.ID+"/revoke", `{"reason":"synthetic"}`), 200)
	if strings.Contains(send("viewer", "GET", links, "").Body.String(), item.Link.ID) ||
		!strings.Contains(send("viewer", "GET", links+"?include_revoked=true", "").Body.String(), item.Link.ID) {
		t.Fatal("revoked link visibility is incorrect")
	}
}

func TestUnifiedDashboardInstallerKeyIDs(t *testing.T) {
	f, h, _ := stage3Fixture(t, false, false)
	operator := stage3Cookies(t, f.store)["operator"]
	const keys = "/api/v1/ops/enrollment-keys"
	send := func(method, path, body string) *httptest.ResponseRecorder {
		return fileACLSend(h, dashboardReleaseRequest(method, path, body, operator))
	}
	list := func() string {
		t.Helper()
		w := send("GET", keys+"?include_revoked=true", "")
		p001Status(t, w, 200)
		return w.Body.String()
	}
	keyID := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		var result struct{ Key installerKeyResponse }
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result.Key.ID
	}

	before := list()
	for _, tc := range []struct{ name, id string }{
		{"chinese", "临时密钥"}, {"space", "key name"}, {"colon", "key:name"},
		{"slash", "key/name"}, {"dot", "."}, {"dot-dot", " .. "},
		{"too-long", strings.Repeat("x", 129)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := send("POST", keys, fmt.Sprintf(`{"id":%q}`, tc.id))
			p001Status(t, w, 400)
			if !strings.Contains(w.Body.String(), "密钥 ID 最多 128 个字符") || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing validation feedback or no-store header")
			}
		})
	}
	if list() != before {
		t.Fatal("invalid creation changed the key list")
	}

	const id = "ik-stage3_01.a"
	created := send("POST", keys, `{"id":"  ik-stage3_01.a  "}`)
	p001Status(t, created, 201)
	if keyID(created) != id {
		t.Fatal("explicit ID was not trimmed")
	}
	auditPath := keys + "/" + id + "/events"
	audit := send("GET", auditPath, "")
	p001Status(t, audit, 200)
	if !strings.Contains(audit.Body.String(), `"Action":"create"`) {
		t.Fatal("missing creation audit")
	}

	before = list()
	rotatePath := keys + "/" + id + "/rotate"
	p001Status(t, send("POST", rotatePath, `{"id":"key:name"}`), 400)
	if list() != before {
		t.Fatal("invalid rotation changed the key list")
	}
	const replacement = "ik-stage3_02.a"
	rotated := send("POST", rotatePath, `{"id":"ik-stage3_02.a","reason":"test rotation"}`)
	p001Status(t, rotated, 200)
	if keyID(rotated) != replacement {
		t.Fatal("rotation did not use the replacement ID")
	}
	p001Status(t, send("POST", keys+"/"+replacement+"/revoke", `{"reason":"test revocation"}`), 200)
	audit = send("GET", keys+"/"+replacement+"/events", "")
	p001Status(t, audit, 200)
	if !strings.Contains(audit.Body.String(), `"Action":"revoke"`) {
		t.Fatal("missing revocation audit")
	}

	maxID := strings.Repeat("x", 128)
	maxKey := send("POST", keys, fmt.Sprintf(`{"id":%q}`, maxID))
	p001Status(t, maxKey, 201)
	if keyID(maxKey) != maxID {
		t.Fatal("maximum-length ID was not preserved")
	}
	p001Status(t, send("GET", keys+"/"+maxID+"/events", ""), 200)
	generated := send("POST", keys, `{"id":"   "}`)
	p001Status(t, generated, 201)
	if id := keyID(generated); !strings.HasPrefix(id, "ik_") || !validManagementID(id) {
		t.Fatal("blank ID did not generate a routable key ID")
	}
}

func TestUnifiedDashboardReports(t *testing.T) {
	f, h, _ := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	get := func(role, path string) *httptest.ResponseRecorder {
		return fileACLSend(h, dashboardReleaseRequest("GET", path, "", cookies[role]))
	}
	const bandwidth = "/api/v1/ops/reports/bandwidth"
	empty := get("viewer", bandwidth)
	p001Status(t, empty, 200)
	if !strings.Contains(empty.Body.String(), `"current":null,"samples":[]`) {
		t.Fatal("missing bandwidth empty state")
	}
	now := time.Now()
	for i := range 65 {
		if err := f.store.InsertRateLimitSample(t.Context(), syntheticBandwidth(now.Add(-time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.store.InsertRateLimitSample(t.Context(), syntheticBandwidth(now.Add(-time.Hour-time.Minute))); err != nil {
		t.Fatal(err)
	}
	var report reportBandwidthResponse
	if err := json.Unmarshal(get("viewer", bandwidth).Body.Bytes(), &report); err != nil || report.Current == nil || len(report.Samples) != 60 {
		t.Fatal("bandwidth projection missed current/limited samples")
	}

	const p2p = "/api/v1/ops/reports/p2p"
	parse := func(w *httptest.ResponseRecorder) reportP2PResponse {
		t.Helper()
		p001Status(t, w, 200)
		var view reportP2PResponse
		if err := json.Unmarshal(w.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		return view
	}
	filterA := "?label." + fileACLKey + "=A"
	filterB := "?label." + fileACLKey + "=B"
	one := get("scoped", p2p+filterA)
	rolling := parse(one)
	again := parse(get("scoped", p2p+filterA))
	if rolling.To.Sub(rolling.From) != 7*24*time.Hour || !again.To.After(rolling.To) ||
		!strings.Contains(one.Body.String(), `"unspecified_ratio":0.25`) || rolling.CellularUploadGuard.DeviceCount != 1 {
		t.Fatal("rolling P2P window, partition or rollup is incorrect")
	}
	p001Status(t, get("scoped", p2p+filterB), 403)
	q := url.Values{"from": {"2026-01-01T00:00:00Z"}, "to": {"2026-01-07T00:00:00Z"}}
	q.Set("label."+fileACLKey, "A")
	fixed := parse(get("scoped", p2p+"?"+q.Encode()))
	fixedAgain := parse(get("scoped", p2p+"?"+q.Encode()))
	if !fixed.From.Equal(fixedAgain.From) || !fixed.To.Equal(fixedAgain.To) || fixed.To.Sub(fixed.From) != 6*24*time.Hour {
		t.Fatal("P2P explicit window drifted")
	}
	p001Status(t, get("operator", p2p+"?from=2026-01-01T00:00:00Z"), 400)
	p001Status(t, get("operator", p2p+"?from=%zz&to=%zz"), 400)
	p001Status(t, get("operator", "/api/v1/ops/p2p/policies"), 401)
}

func TestUnifiedDashboardBulkApproval(t *testing.T) {
	f, h, _ := stage3Fixture(t, false, false)
	f.srv.labEnrollment = nil
	cookies := stage3Cookies(t, f.store)
	const endpoint = "/api/v1/ops/enrollments"
	body := `{"device_ids":["SYNTHETIC-APPROVE","SYNTHETIC-REJECT"]}`
	for _, role := range []string{"viewer", "scoped", "empty"} {
		p001Status(t, fileACLSend(h, dashboardReleaseRequest("POST", endpoint+"/approve", body, cookies[role])), 403)
	}
	pending := fileACLSend(h, dashboardReleaseRequest("GET", endpoint, "", cookies["admin"]))
	p001Status(t, pending, 200)
	if !strings.Contains(pending.Body.String(), `"pending":2`) || !strings.Contains(pending.Body.String(), `"require_short_code":false`) {
		t.Fatal("forbidden bulk approval affected pending enrollment")
	}
	saved := fileACLSend(h, dashboardReleaseRequest("POST", endpoint+"/approve", body, cookies["admin"]))
	p001Status(t, saved, 200)
	if !strings.Contains(saved.Body.String(), `"approved":2`) {
		t.Fatal("global administrator could not approve both pending enrollments")
	}
}

func TestUnifiedDashboardBrowser(t *testing.T) {
	if os.Getenv("DEVICEOPS_TEST_RECOVERY_PREVIEW_BROWSER") != "1" {
		t.Skip("opt in to local Chrome")
	}
	for _, width := range []string{"1440", "390"} {
		t.Run(width, func(t *testing.T) {
			_, h, token := stage3Fixture(t, true, true)
			server := httptest.NewServer(h)
			defer server.Close()
			cmd := exec.CommandContext(t.Context(), "node", "../../../web/administration-browser.mjs")
			cmd.Env = append(os.Environ(), "UI_FIXTURE_ORIGIN="+server.URL, "UI_FIXTURE_PASSWORD="+unifiedDemoPassword,
				"UI_WIDTH="+width, "UI_SHARE_ISSUER="+token)
			output, err := cmd.CombinedOutput()
			t.Logf("%s", output)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestUnifiedDashboardManual(t *testing.T) {
	port := os.Getenv("DEVICEOPS_UNIFIED_DEMO_PORT")
	if port == "" {
		t.Skip("set DEVICEOPS_UNIFIED_DEMO_PORT to run the loopback acceptance fixture")
	}
	if value, err := strconv.Atoi(port); err != nil || value < 0 || value > 65535 {
		t.Fatal("invalid preview port")
	}
	f, h, _ := stage3Fixture(t, true, true)
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan struct{})
	ctx := t.Context()
	go func() {
		defer close(done)
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, id := range []string{dashboardReleaseDeviceA, dashboardReleaseDeviceA2} {
					if err := f.store.TouchLastHeartbeat(id); err != nil {
						t.Errorf("fixture heartbeat: %v", err)
						return
					}
				}
				if err := f.store.InsertRateLimitSample(ctx, syntheticBandwidth(time.Now())); err != nil {
					t.Errorf("fixture bandwidth: %v", err)
					return
				}
			}
		}
	}()
	t.Cleanup(func() { <-done })
	t.Logf("Synthetic unified preview at http://%s/dashboard/", listener.Addr())
	server := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	t.Fatal(server.Serve(listener))
}
