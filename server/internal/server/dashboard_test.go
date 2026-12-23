package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func newDashboardTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	fake := newFakeReportStore(time.Date(2026, 5, 22, 14, 0, 0, 0, time.UTC))
	srv := NewServer(fake, nil, "")
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(srv)))
	t.Cleanup(ts.Close)
	return ts
}

func TestDashboardEnrollmentsRendersShortCodeAndActions(t *testing.T) {
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	mock := store.NewMockStore()
	seedEnrollmentDashboardData(t, mock)
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(mock, nil, ""))))
	t.Cleanup(ts.Close)

	resp, body := getBoardData(t, ts, "/dashboard/enrollments")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body=%s", resp.StatusCode, body)
	}
	for _, want := range []string{
		"注册审批", "ABCD-1234", "win-pending-1", "ik-dashboard", "e2e-manual", `"label_key":"site"`, `"label_value":"lab"`, `"CanWrite":true`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body missing %q:\n%s", want, body)
		}
	}

	resp, body = getBoardData(t, ts, "/dashboard/enrollments?status=active")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("active status = %d, body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "win-active-1") || !strings.Contains(body, `"CanWrite":true`) {
		t.Fatal("missing active approval capability")
	}
	if !strings.Contains(body, `"can_link_device":true`) {
		t.Fatal("active enrollment should link to its device")
	}
}

type dashboardEnrollmentLinkStore struct {
	*store.MockStore
	enrollments []store.EnrollmentRecord
	devices     map[string]device.Device
}

func (s *dashboardEnrollmentLinkStore) ListEnrollments(_ context.Context, f store.EnrollmentFilter) ([]store.EnrollmentRecord, error) {
	var rows []store.EnrollmentRecord
	for _, row := range s.enrollments {
		if row.Status == f.Status {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func (s *dashboardEnrollmentLinkStore) GetDevice(id string) (*device.Device, error) {
	if id == "device-lookup-unavailable" {
		return nil, errors.New("device lookup unavailable")
	}
	d, found := s.devices[id]
	if !found {
		return nil, sql.ErrNoRows
	}
	return &d, nil
}

func (s *dashboardEnrollmentLinkStore) ListDeviceLabels(ctx context.Context, id string) ([]store.DeviceLabel, error) {
	if id == "device-labels-unavailable" {
		return nil, errors.New("device labels unavailable")
	}
	return s.MockStore.ListDeviceLabels(ctx, id)
}

func TestDashboardEnrollmentDeviceLinks(t *testing.T) {
	const id = "win/active?#1"
	st := &dashboardEnrollmentLinkStore{
		MockStore: store.NewMockStore(),
		enrollments: []store.EnrollmentRecord{
			{DeviceID: id, Status: store.EnrollmentStatusActive},
			{DeviceID: "no-device-record", Status: store.EnrollmentStatusActive},
			{DeviceID: "device-lookup-unavailable", Status: store.EnrollmentStatusActive},
			{DeviceID: "rejected-with-device", Status: store.EnrollmentStatusRejected},
			{DeviceID: "pending-with-device", Status: store.EnrollmentStatusPending},
		},
		devices: map[string]device.Device{
			id:                          {ID: id, Region: "lab-a"},
			"other-scope":               {ID: "other-scope", Region: "lab-b"},
			"device-labels-unavailable": {ID: "device-labels-unavailable", Region: "lab-a"},
			"rejected-with-device":      {ID: "rejected-with-device", Region: "lab-a"},
			"pending-with-device":       {ID: "pending-with-device", Region: "lab-a"},
		},
	}
	srv := NewServer(st, nil, "")
	h := asGlobalAdmin(SetupRouter(srv))
	activePath := "/dashboard/enrollments?status=active"
	full := p001Request(h, "GET", activePath, "", "", nil)
	p001Status(t, full, 200)
	if !strings.Contains(full.Body.String(), "/ui/board.js") || strings.Contains(full.Body.String(), id) {
		t.Fatal("static document leaked enrollment data")
	}
	read := func(path string) map[string]bool {
		w := p001Request(h, "GET", path, "", "", map[string]string{"Accept": boardMedia})
		p001Status(t, w, 200)
		var result struct {
			Data struct {
				Records []struct {
					ID      string `json:"device_id"`
					Allowed bool   `json:"can_link_device"`
				}
			}
		}
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("enrollment projection")
		}
		links := map[string]bool{}
		for _, row := range result.Data.Records {
			links[row.ID] = row.Allowed
		}
		return links
	}
	links := read(activePath)
	if !links[id] {
		t.Fatal("active device missing")
	}
	for _, key := range []string{"no-device-record", "device-lookup-unavailable"} {
		if ok, found := links[key]; !found || ok {
			t.Fatal("invalid device link", key)
		}
	}
	p001Status(t, p001Request(h, "GET", "/dashboard/devices/"+url.PathEscape(id), "", "", nil), 200)
	for _, state := range []string{store.EnrollmentStatusPending, store.EnrollmentStatusRejected} {
		if ok, found := read("/dashboard/enrollments?status=" + state)[state+"-with-device"]; !found || ok {
			t.Fatal("inactive device link", state)
		}
	}

	r := httptest.NewRequest("GET", activePath, nil)
	r = r.WithContext(withUser(r.Context(), &store.User{PrincipalKind: store.PrincipalHuman, Role: "viewer",
		LabelGrants: []store.UserLabelGrant{{Key: "region", Value: "lab-a"}}}))
	for deviceID, want := range map[string]bool{id: true, "other-scope": false, "device-labels-unavailable": false} {
		row := store.EnrollmentRecord{DeviceID: deviceID, Status: store.EnrollmentStatusActive}
		if got := srv.enrollmentDeviceLinkAllowed(r, row); got != want {
			t.Errorf("link allowed for %q = %t, want %t", deviceID, got, want)
		}
	}
}

func TestDashboardEnrollmentApproveUsesOpsAPI(t *testing.T) {
	for _, tc := range []struct {
		role, action, wantState string
		wantCode                int
	}{
		{"admin", "approve", store.EnrollmentStatusActive, http.StatusOK},
		{"operator", "approve", store.EnrollmentStatusActive, http.StatusOK},
		{"operator", "reject", store.EnrollmentStatusRejected, http.StatusOK},
		{"viewer", "approve", store.EnrollmentStatusPending, http.StatusForbidden},
	} {
		t.Run(tc.role+"/"+tc.action, func(t *testing.T) {
			mock := store.NewMockStore()
			seedEnrollmentDashboardData(t, mock)
			seedTestUser(t, mock, "dashboard-user", "test-password", tc.role)
			ts := newShareTestServer(t, mock)
			jar, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			client := ts.Client()
			client.Jar = jar
			resp, err := client.PostForm(ts.URL+"/login", url.Values{
				"username": {"dashboard-user"}, "password": {"test-password"},
				"redirect": {"/dashboard/enrollments"},
			})
			if err != nil {
				t.Fatal(err)
			}
			page, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || resp.Request.URL.Path != "/dashboard/enrollments" {
				t.Fatalf("dashboard login: status=%d path=%s err=%v", resp.StatusCode, resp.Request.URL.Path, err)
			}
			if !strings.Contains(string(page), "/ui/board.js") {
				t.Fatal("static board missing")
			}
			read, _ := http.NewRequest("GET", resp.Request.URL.String(), nil)
			read.Header.Set("Accept", boardMedia)
			res, err := client.Do(read)
			if err != nil {
				t.Fatal(err)
			}
			var projection struct{ Data struct{ CanWrite bool } }
			err = json.NewDecoder(res.Body).Decode(&projection)
			res.Body.Close()
			if err != nil || res.StatusCode != 200 || projection.Data.CanWrite != (tc.wantCode == 200) {
				t.Fatalf("approval capability for %s", tc.role)
			}

			req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ops/enrollments/"+tc.action,
				strings.NewReader(`{"device_ids":["win-pending-1"],"reason":"test approval flow"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", ts.URL)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			resp, err = client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != tc.wantCode || resp.Header.Get("WWW-Authenticate") != "" {
				t.Fatalf("%s: status=%d, want %d, challenge=%q, body=%s, err=%v",
					tc.action, resp.StatusCode, tc.wantCode, resp.Header.Get("WWW-Authenticate"), raw, err)
			}

			records, err := mock.ListEnrollments(context.Background(), store.EnrollmentFilter{DeviceID: "win-pending-1"})
			if err != nil || len(records) != 1 {
				t.Fatalf("ListEnrollments = %d,%v", len(records), err)
			}
			record := records[0]
			if record.Status != tc.wantState || (record.DeviceToken != "") != (tc.wantState == store.EnrollmentStatusActive) {
				t.Fatalf("enrollment status=%q, want %q with token only when active", record.Status, tc.wantState)
			}
		})
	}
}

func TestDashboardEnrollmentKeysNoSecretInPageAndCreateReturnsOnce(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	mock := store.NewMockStore()
	if err := mock.CreateInstallerKey(context.Background(), store.EnrollmentInstallerKey{
		ID:              "ik-visible",
		SecretPlaintext: "super-secret-dashboard-key",
		BatchLabel:      "batch-ui",
		LabelKey:        "site",
		LabelValue:      "lab",
		MaxEnrollments:  3,
		ExpiresAt:       time.Now().Add(time.Hour),
		CreatedBy:       "tester",
	}); err != nil {
		t.Fatalf("CreateInstallerKey: %v", err)
	}
	adminTok := makeUserToken(t, mock, "key-admin", "admin", nil)
	ts := httptest.NewServer(AuthMiddleware(SetupRouter(NewServer(mock, nil, "")), mock))
	t.Cleanup(ts.Close)

	resp, body := getBoardWithBearer(t, ts, "/dashboard/enrollment-keys", adminTok)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("keys status = %d body=%s", resp.StatusCode, body)
	}
	for _, want := range []string{"装机密钥", "ik-visible", "batch-ui", `"label_key":"site"`, `"label_value":"lab"`, `"CanWrite":true`} {
		if !strings.Contains(body, want) {
			t.Fatalf("key page missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "super-secret-dashboard-key") {
		t.Fatalf("key page leaked plaintext secret:\n%s", body)
	}

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/ops/enrollment-keys", strings.NewReader(`{"id":"ik-created-ui","ttl_seconds":3600,"max_enrollments":2,"batch_label":"batch-new"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+adminTok)
	createResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("create key request: %v", err)
	}
	defer createResp.Body.Close()
	raw, _ := io.ReadAll(createResp.Body)
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create status = %d body=%s", createResp.StatusCode, raw)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode create response: %v body=%s", err, raw)
	}
	if out["installer_key"] == "" || out["one_time"] != true {
		t.Fatalf("create response should return one-time plaintext: %v", out)
	}
}

type dashboardKeyListStore struct {
	*store.MockStore
	listUnavailable bool
}

func (s *dashboardKeyListStore) ListInstallerKeys(ctx context.Context, f store.EnrollmentInstallerKeyFilter) ([]store.EnrollmentInstallerKey, error) {
	if s.listUnavailable {
		return nil, errors.New("fixture list unavailable")
	}
	return s.MockStore.ListInstallerKeys(ctx, f)
}

func TestDashboardInstallerKeyListRefresh(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	st := &dashboardKeyListStore{MockStore: store.NewMockStore()}
	for _, role := range []string{"operator", "viewer"} {
		seedTestUser(t, st.MockStore, role, "fixture-pass", role)
		if err := st.CreateToken(store.AuthToken{TokenHash: hashDashboardAuthToken("fixture-" + role),
			UserID: "user-" + role, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	h := AuthMiddleware(SetupRouter(NewServer(st, nil, "")), st)
	const page = "/dashboard/enrollment-keys"
	const api = "/api/v1/ops/enrollment-keys"
	const filters = "?batch_label=lab&label_key=site&label_value=demo-a"
	const keyBody = `{"batch_label":"lab","label_key":"site","label_value":"demo-a"}`

	list := func(query, role string) *httptest.ResponseRecorder {
		t.Helper()
		w := p001Request(h, "GET", page+query, "", "", map[string]string{
			"Cookie": dashboardAuthCookieName + "=fixture-" + role, "Accept": boardMedia,
		})
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("list refresh missing no-store: %v", w.Header())
		}
		return w
	}
	issue := func(path, body string, wantStatus int) (installerKeyResponse, string) {
		t.Helper()
		w := p001Request(h, "POST", path, "", body, map[string]string{
			"Cookie": dashboardAuthCookieName + "=fixture-operator", "Content-Type": "application/json",
			"Origin": "http://dashboard.test", "Sec-Fetch-Site": "same-origin",
		})
		p001Status(t, w, wantStatus)
		var out struct {
			Key     installerKeyResponse `json:"key"`
			Secret  string               `json:"installer_key"`
			OneTime bool                 `json:"one_time"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if !out.OneTime || !strings.HasPrefix(out.Key.ID, "ik_") || out.Secret == "" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("expected an automatically generated ID and an uncacheable one-time result")
		}
		return out.Key, out.Secret
	}
	created, secret := issue(api, keyBody, http.StatusCreated)
	w := list(filters, "operator")
	p001Status(t, w, http.StatusOK)
	body := w.Body.String()
	if !strings.Contains(body, `"Total":1`) ||
		!strings.Contains(body, `"id":"`+created.ID+`"`) {
		t.Fatal("partial should include the new key and count")
	}
	for _, excluded := range []string{secret, "installer-key-result", "bootstrap-link-result", "package-upload-result", "<html"} {
		if strings.Contains(body, excluded) {
			t.Fatal("partial includes content outside the list")
		}
	}
	full := p001Request(h, "GET", page+filters, "", "", map[string]string{"Cookie": dashboardAuthCookieName + "=fixture-operator"})
	p001Status(t, full, http.StatusOK)
	if strings.Contains(full.Body.String(), body) || !strings.Contains(full.Body.String(), "/ui/board.js") ||
		full.Header().Get("Cache-Control") != "no-store" || strings.Contains(full.Body.String(), secret) {
		t.Fatal("static page must exclude key data and prevent caching")
	}

	rotated, newSecret := issue(api+"/"+created.ID+"/rotate", keyBody, http.StatusOK)
	w = list(filters+"&revoked=true", "operator")
	p001Status(t, w, http.StatusOK)
	body = w.Body.String()
	if rotated.ID == created.ID || !strings.Contains(body, `"Total":2`) ||
		!strings.Contains(body, `"id":"`+created.ID+`"`) ||
		!strings.Contains(body, `"id":"`+rotated.ID+`"`) ||
		!strings.Contains(body, `"status":"revoked"`) || strings.Contains(body, newSecret) {
		t.Fatal("include-revoked refresh should show the replacement and the revoked key without the secret")
	}
	outside, _ := issue(api, `{"batch_label":"other","label_key":"site","label_value":"demo-a"}`, http.StatusCreated)
	w = list(filters, "viewer")
	p001Status(t, w, http.StatusOK)
	body = w.Body.String()
	if !strings.Contains(body, `"Total":1`) || !strings.Contains(body, rotated.ID) ||
		strings.Contains(body, created.ID) || strings.Contains(body, outside.ID) || strings.Contains(body, `"CanWrite":true`) {
		t.Fatal("viewer should see only the matching active key and no write controls")
	}
	p001Status(t, p001Request(h, "POST", api, "", keyBody, map[string]string{
		"Cookie": dashboardAuthCookieName + "=fixture-viewer", "Origin": "http://dashboard.test",
	}), http.StatusForbidden)
	p001Status(t, p001Request(h, "POST", api+"/"+rotated.ID+"/rotate", "", keyBody, map[string]string{
		"Cookie": dashboardAuthCookieName + "=fixture-operator", "Origin": "http://other.test", "Sec-Fetch-Site": "cross-site",
	}), http.StatusForbidden)
	st.listUnavailable = true
	p001Status(t, list(filters, "operator"), http.StatusInternalServerError)
}

func seedEnrollmentDashboardData(t *testing.T, mock *store.MockStore) {
	t.Helper()
	ctx := context.Background()
	pendingSecret := "pending-secret"
	if err := mock.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{
		ID:              "ik-dashboard",
		SecretPlaintext: pendingSecret,
		BatchLabel:      "e2e-manual",
		LabelKey:        "site",
		LabelValue:      "lab",
		RequireApproval: true,
		MaxEnrollments:  5,
		ExpiresAt:       time.Now().Add(time.Hour),
		CreatedBy:       "tester",
	}); err != nil {
		t.Fatalf("CreateInstallerKey pending: %v", err)
	}
	enrollAt := time.Now()
	if _, err := mock.EnrollDevice(ctx, store.EnrollmentRequest{
		DeviceID:                "win-pending-1",
		HardwareFingerprintHash: "fp-pending-hash-1234567890",
		InstallerKeyID:          "ik-dashboard",
		InstallerKeyProof:       store.InstallerKeyProof(pendingSecret, "win-pending-1", "nonce-pending", enrollAt),
		Nonce:                   "nonce-pending",
		Timestamp:               enrollAt,
		ShortCode:               "ABCD-1234",
		Hostname:                "WIN-PENDING",
		Platform:                "windows",
		OSArch:                  "amd64",
		AgentVersion:            "test",
		ClientIP:                "192.0.2.3",
	}); err != nil {
		t.Fatalf("EnrollDevice pending: %v", err)
	}

	activeSecret := "active-secret"
	if err := mock.CreateInstallerKey(ctx, store.EnrollmentInstallerKey{
		ID:              "ik-auto",
		SecretPlaintext: activeSecret,
		BatchLabel:      "e2e-auto",
		MaxEnrollments:  5,
		ExpiresAt:       time.Now().Add(time.Hour),
		CreatedBy:       "tester",
	}); err != nil {
		t.Fatalf("CreateInstallerKey active: %v", err)
	}
	activeAt := time.Now()
	if _, err := mock.EnrollDevice(ctx, store.EnrollmentRequest{
		DeviceID:                "win-active-1",
		HardwareFingerprintHash: "fp-active-hash",
		InstallerKeyID:          "ik-auto",
		InstallerKeyProof:       store.InstallerKeyProof(activeSecret, "win-active-1", "nonce-active", activeAt),
		Nonce:                   "nonce-active",
		Timestamp:               activeAt,
		ShortCode:               "EFGH-5678",
		Hostname:                "WIN-ACTIVE",
		Platform:                "windows",
		OSArch:                  "amd64",
		AgentVersion:            "test",
		ClientIP:                "192.0.2.4",
	}); err != nil {
		t.Fatalf("EnrollDevice active: %v", err)
	}
}

func TestDashboardTaskAndBatchProjection(t *testing.T) {
	ts := newDashboardTestServer(t)

	resp, body := getBoardData(t, ts, "/dashboard/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("full status = %d, body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, "<!doctype html>") || !strings.Contains(body, "任务列表") || !strings.Contains(body, "Release 1") {
		t.Fatalf("full page body missing layout or task table:\n%s", body)
	}

	resp, body = getBoardData(t, ts, "/dashboard/batches/batch-1")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fragment status = %d, body=%s", resp.StatusCode, body)
	}
	if strings.Contains(body, "<!doctype html>") {
		t.Fatalf("fragment contains full layout:\n%s", body)
	}
	if !strings.Contains(body, `"batch_number":1`) || !strings.Contains(body, "dev-2") {
		t.Fatalf("fragment body missing batch details:\n%s", body)
	}
}

func TestDashboardP2PRendersStatsAndParsesWindow(t *testing.T) {
	fake := newFakeReportStore(time.Date(2026, 6, 12, 12, 0, 0, 0, time.UTC))
	fake.p2pStats.TotalCompleted = 4
	fake.p2pStats.P2PHitRate = 0.25
	fake.p2pStats.Paths = []store.P2PCompletionPathStat{
		{Path: "http_fallback_stall", Count: 1, DownloadedBytes: 3000, PeerBytes: 100, WebSeedBytes: 500, Ratio: 0.25},
		{Path: "p2p_primary", Count: 1, DownloadedBytes: 1000, PeerBytes: 700, WebSeedBytes: 300, Ratio: 0.25},
		{Path: "unspecified", Count: 2, DownloadedBytes: 1500, PeerBytes: 0, WebSeedBytes: 0, Ratio: 0.5},
	}
	fake.p2pStats.SavedBytesExact = store.P2PSavedBytesExact{Bytes: 800, Estimate: false, Basis: "sum(peer_bytes) reported by device ReleaseStatusRequest"}
	fake.p2pStats.SavedBytesEstimate = store.P2PSavedBytesEstimate{Bytes: 1000, Estimate: true, Basis: "sum(downloaded_bytes) where completion_path=p2p_primary"}
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(fake, nil, ""))))
	t.Cleanup(ts.Close)

	from := time.Date(2026, 6, 5, 8, 30, 0, 0, time.UTC)
	to := time.Date(2026, 6, 12, 8, 30, 0, 0, time.UTC)
	resp, body := getBoardData(t, ts, "/dashboard/p2p?from="+from.Format(time.RFC3339)+"&to="+to.Format(time.RFC3339))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body=%s", resp.StatusCode, body)
	}
	for _, want := range []string{
		"P2P 监控", `"P2PHitRate":0.25`, `"bytes":800`, `"estimate":false`, "sum(peer_bytes) reported by device ReleaseStatusRequest",
		`"bytes":1000`, `"estimate":true`, "sum(downloaded_bytes) where completion_path=p2p_primary", "http_fallback_stall", "p2p_primary", "unspecified", `"ratio":0.5`, `"peer_bytes":700`, `"web_seed_bytes":300`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("body missing %q:\n%s", want, body)
		}
	}
	if !fake.p2pQuery.From.Equal(from) || !fake.p2pQuery.To.Equal(to) {
		t.Fatalf("p2p query window = %s..%s, want %s..%s", fake.p2pQuery.From, fake.p2pQuery.To, from, to)
	}
}

func TestDashboardP2PDefaultWindowAndEmptyState(t *testing.T) {
	fake := newFakeReportStore(time.Now())
	fake.p2pStats = store.P2PStats{
		SavedBytesExact:    store.P2PSavedBytesExact{Estimate: false, Basis: "sum(peer_bytes) reported by device ReleaseStatusRequest"},
		SavedBytesEstimate: store.P2PSavedBytesEstimate{Estimate: true, Basis: "sum(downloaded_bytes) where completion_path=p2p_primary"},
	}
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(fake, nil, ""))))
	t.Cleanup(ts.Close)

	resp, body := getBoardData(t, ts, "/dashboard/p2p")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, `"TotalCompleted":0`) {
		t.Fatalf("empty state missing:\n%s", body)
	}
	if got := fake.p2pQuery.To.Sub(fake.p2pQuery.From); got != 7*24*time.Hour {
		t.Fatalf("default window = %s, want 168h", got)
	}
}

func TestDashboardStaticAndAuthProtection(t *testing.T) {
	ts := newDashboardTestServer(t)

	resp, body := getBoardData(t, ts, "/ui/board.js")
	if resp.StatusCode != 200 || !strings.Contains(body, boardMedia) || !strings.Contains(resp.Header.Get("Content-Type"), "javascript") {
		t.Fatal("board script missing")
	}
	for _, path := range []string{"/ui/login.html", "/ui/board.html", "/ui/../portal.js", "/ui/board.js.map"} {
		r, _ := getBoardData(t, ts, path)
		if r.StatusCode != 404 {
			t.Errorf("unexpected public asset %s: %d", path, r.StatusCode)
		}
	}

	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "ops:secret")
	handler := AuthMiddleware(SetupRouter(NewServer(newFakeReportStore(time.Now()), nil, "")))
	req := httptest.NewRequest(http.MethodGet, "/dashboard/", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated dashboard status = %d, want 401", rr.Code)
	}
}

func getBoardData(t *testing.T, ts *httptest.Server, path string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Accept", boardMedia)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(body)
}

func getBoardWithBearer(t *testing.T, ts *httptest.Server, path, token string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", boardMedia)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, string(body)
}

// 蜂窝上传守门行(ADR-20260612-01):无违例显示绿色正常;有违例显示红色台数/字节 + 违例表。
func TestDashboardP2PCellularUploadGuardRow(t *testing.T) {
	now := time.Date(2026, 6, 12, 12, 0, 0, 0, time.UTC)

	// 绿色:无违例
	clean := newFakeReportStore(now)
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(clean, nil, ""))))
	t.Cleanup(ts.Close)
	resp, body := getBoardData(t, ts, "/dashboard/p2p")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if !strings.Contains(body, "CellularUploadGuard") || !strings.Contains(body, `"device_count":0`) {
		t.Fatalf("无违例时应显示绿色正常,body 摘要: %.300s", body)
	}

	// 红色:有违例
	dirty := newFakeReportStore(now)
	if _, err := dirty.AccumulateDeviceP2PUpload(context.Background(), "DEV-BUS-9", 999, 999); err != nil {
		t.Fatalf("accumulate err = %v", err)
	}
	ts2 := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(dirty, nil, ""))))
	t.Cleanup(ts2.Close)
	resp2, body2 := getBoardData(t, ts2, "/dashboard/p2p")
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp2.StatusCode)
	}
	for _, want := range []string{`"device_count":1`, `"total_bytes":999`, "DEV-BUS-9", `"bytes":999`} {
		if !strings.Contains(body2, want) {
			t.Fatalf("有违例时 body 缺 %q", want)
		}
	}
}
