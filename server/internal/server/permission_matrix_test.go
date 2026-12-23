package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/labrecovery"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type p001Fixture struct {
	st               *store.MockStore
	idA, idB, region string
	tokens           map[string]string
}

func p001New(t *testing.T) p001Fixture {
	t.Helper()
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "")
	st := store.NewMockStore()
	a, region := forceFirstOnline(t, st)
	var b string
	rows, _ := st.ListDevices(device.DeviceFilters{})
	for _, d := range rows {
		if d.Region != region {
			b = d.ID
			break
		}
	}
	if b == "" {
		t.Fatal("fixture has no device in another region")
	}
	if err := st.UpsertLabelKey(t.Context(), store.LabelKey{Key: "region", Kind: "dimension"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: a, Key: "region", Value: region, Source: store.LabelSourceManual}); err != nil {
		t.Fatal(err)
	}
	f := p001Fixture{st: st, idA: a, idB: b, region: region, tokens: make(map[string]string)}
	for _, u := range []store.User{
		{ID: "admin", Role: "admin", ScopeMode: store.ScopeGlobal},
		{ID: "viewer", Role: "viewer", Regions: []string{region}},
		{ID: "operator", Role: "operator", Regions: []string{region}},
		{ID: "empty", Role: "operator"}, {ID: "admin-empty", Role: "admin"},
		{ID: "full-op", Role: "operator", ScopeMode: store.ScopeGlobal},
		{ID: "service", Role: "viewer", PrincipalKind: store.PrincipalService, ServiceTarget: a, Regions: []string{region}},
		{ID: "service-empty", Role: "viewer", PrincipalKind: store.PrincipalService, ServiceTarget: a},
		{ID: "service-other", Role: "viewer", PrincipalKind: store.PrincipalService, ServiceTarget: b, Regions: []string{region}},
	} {
		u.Username = u.ID
		if err := st.CreateUser(u); err != nil {
			t.Fatal(err)
		}
		raw := "fixture-" + u.ID
		digest := hashBearerToken(raw)
		if u.PrincipalKind == store.PrincipalService {
			raw = serviceTokenPrefix + strings.Repeat("a", 63) + string(rune('a'+len(f.tokens)))
			digest = hashServiceToken(raw)
		}
		if err := st.CreateToken(store.AuthToken{TokenHash: digest, UserID: u.ID, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		f.tokens[u.ID] = raw
	}
	return f
}

func p001Request(h http.Handler, method, path, token, body string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://dashboard.test"+path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func p001Status(t *testing.T, w *httptest.ResponseRecorder, want int) {
	t.Helper()
	if w.Code != want {
		t.Fatalf("status=%d want=%d, body=%s", w.Code, want, w.Body.String())
	}
}

func TestP001PrincipalMatrix(t *testing.T) {
	f := p001New(t)
	backend := &p001ReleaseStore{MockStore: f.st}
	h := AuthMiddleware(SetupRouter(NewServer(backend, nil, "")), backend)
	for _, c := range []struct {
		name, role, path string
		want             int
	}{
		{"anonymous", "", "/api/v1/files", 401},
		{"viewer", "viewer", "/api/v1/files", 200},
		{"operator", "operator", "/api/v1/files", 200},
		{"global-user", "full-op", "/api/v1/files", 200},
		{"empty-admin", "admin-empty", "/api/v1/ops/auth/users", 403},
		{"global-admin", "admin", "/api/v1/ops/auth/users", 200},
		{"service", "service", "/api/v1/ops/devices", 403},
		{"empty-service-off", "service-empty", intelligenceSummaryPath, 403},
		{"service-compatible-policy", "service", "/api/v1/ops/p2p/policies", 403},
		{"inactive", "expired", "/api/v1/ops/devices", 401},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw := f.tokens[c.role]
			if c.role == "expired" {
				raw = "expired-fixture"
			}
			p001Status(t, p001Request(h, "GET", c.path, raw, "", nil), c.want)
		})
	}
}

func TestP001Revocation(t *testing.T) {
	f := p001New(t)
	h := AuthMiddleware(SetupRouter(NewServer(f.st, nil, "")), f.st)
	path := "/api/v1/ops/devices/" + f.idA + "/reboot"
	p001Status(t, p001Request(h, "POST", path, f.tokens["operator"], "{}", nil), 401)
	before, _ := f.st.ListCommands(device.CommandFilters{DeviceID: f.idA})
	if _, err := f.st.ChangePrincipalAccess("operator", store.PrincipalAccessChange{
		Remove: &store.UserLabelGrant{Key: "region", Value: f.region},
	}); err != nil {
		t.Fatal(err)
	}
	p001Status(t, p001Request(h, "POST", path, f.tokens["operator"], "{}", nil), 401)
	p001Status(t, p001Request(h, "GET", "/api/v1/ops/devices/"+f.idA, f.tokens["operator"], "", nil), 403)
	p001Status(t, p001Request(h, "GET", "/api/v1/ops/devices", f.tokens["operator"], "", nil), 403)
	after, _ := f.st.ListCommands(device.CommandFilters{DeviceID: f.idA})
	if len(before) != 0 || len(after) != len(before) {
		t.Fatalf("unexpected enqueue counts %d to %d", len(before), len(after))
	}
}

func TestP001DeviceScope(t *testing.T) {
	f := p001New(t)
	h := AuthMiddleware(SetupRouter(NewServer(f.st, nil, "")), f.st)
	for _, path := range []string{"", "/stats", "/terminal", "/terminal/network"} {
		t.Run("device"+path, func(t *testing.T) {
			p001Status(t, p001Request(h, "GET", "/api/v1/ops/devices/"+f.idA+path, f.tokens["viewer"], "", nil), 200)
			p001Status(t, p001Request(h, "GET", "/api/v1/ops/devices/"+f.idB+path, f.tokens["viewer"], "", nil), 404)
		})
	}
	for _, d := range []string{f.idB, f.idA} {
		if err := f.st.CreateFaultLog(device.FaultLog{DeviceID: d, Timestamp: time.Now(), Severity: device.SeverityHigh, Message: "synthetic-" + d}); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"/api/v1/ops/logs?limit=1", "/api/v1/ops/monitor/alerts?limit=1"} {
		w := p001Request(h, "GET", path, f.tokens["viewer"], "", nil)
		p001Status(t, w, 200)
		if !strings.Contains(w.Body.String(), "synthetic-"+f.idA) || strings.Contains(w.Body.String(), "synthetic-"+f.idB) {
			t.Fatal(w.Body.String())
		}
	}
	w := p001Request(h, "GET", "/api/v1/ops/devices?keyword="+f.idB, f.tokens["viewer"], "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"total":0`) {
		t.Fatal(w.Body.String())
	}
}

func TestP001GroupingScope(t *testing.T) {
	f := p001New(t)
	h := AuthMiddleware(SetupRouter(NewServer(f.st, nil, "")), f.st)
	for _, route := range []string{
		"/api/v1/ops/grouping/label-keys", "/api/v1/ops/grouping/label-keys/region/values",
		"/api/v1/ops/grouping/projects", "/api/v1/ops/grouping/batch-label",
		"/api/v1/ops/grouping/import-region", "/api/v1/ops/grouping/cluster-lan",
		"/api/v1/ops/grouping/devices/" + f.idA + "/labels", "/api/v1/ops/p2p/policies",
		"/api/v1/ops/p2p/policies/import",
	} {
		t.Run(route, func(t *testing.T) { p001Status(t, p001Request(h, "POST", route, f.tokens["operator"], "{}", nil), 403) })
	}
	p001Status(t, p001Request(h, "POST", "/api/v1/ops/grouping/label-keys", f.tokens["admin"], `{"key":"p001","kind":"dimension"}`, nil), 200)
	p001Status(t, p001Request(h, "GET", "/api/v1/ops/grouping/devices/"+f.idB, f.tokens["viewer"], "", nil), 404)
	p001Status(t, p001Request(h, "GET", "/api/v1/ops/p2p/resolve/"+f.idB, f.tokens["operator"], "", nil), 404)
	p001Status(t, p001Request(h, "POST", "/api/v1/ops/grouping/devices/"+f.idA+"/tags", f.tokens["operator"], `{"tag":"reviewed"}`, nil), 200)
	tags, _ := f.st.ListDeviceTags(t.Context(), f.idB)
	p001Status(t, p001Request(h, "POST", "/api/v1/ops/grouping/devices/"+f.idB+"/tags", f.tokens["operator"], `{"tag":"out-of-scope"}`, nil), 404)
	after, _ := f.st.ListDeviceTags(t.Context(), f.idB)
	if len(tags) != len(after) {
		t.Fatal("cross-scope mutation")
	}
}

func TestP001DashboardScope(t *testing.T) {
	f := p001New(t)
	h := AuthMiddleware(SetupRouter(NewServer(f.st, nil, "")), f.st)
	for _, media := range []string{"text/html", boardMedia} {
		p001Status(t, p001Request(h, "GET", "/dashboard/devices/"+f.idA, f.tokens["viewer"], "", map[string]string{"Accept": media}), 200)
		p001Status(t, p001Request(h, "GET", "/dashboard/devices/"+f.idB, f.tokens["viewer"], "", map[string]string{"Accept": media}), 404)
	}
	for _, path := range []string{"/dashboard/bandwidth", "/api/v1/reports/bandwidth"} {
		p001Status(t, p001Request(h, "GET", path, f.tokens["viewer"], "", nil), 403)
	}
	p001Status(t, p001Request(h, "GET", "/dashboard/enrollments?status=active", f.tokens["viewer"], "", nil), 403)
	for _, path := range []string{"/dashboard/p2p", "/api/v1/reports/p2p"} {
		p001Status(t, p001Request(h, "GET", path, f.tokens["viewer"], "", nil), 200)
	}
	p001Status(t, p001Request(h, "POST", "/api/v1/dashboard/share", f.tokens["admin"], `{"page":"bandwidth"}`, nil), 401)
	if err := f.st.CreateToken(store.AuthToken{TokenHash: hashDashboardShareToken("share1_fixture"), UserID: "admin",
		ExpiresAt: time.Now().Add(time.Hour), ShareScope: &store.ShareScope{Path: "/dashboard/devices/" + f.idA, Grants: []store.UserLabelGrant{{Key: "region", Value: f.region}}}}); err != nil {
		t.Fatal(err)
	}
	p001Status(t, p001Request(h, "GET", "/dashboard/devices/"+f.idA, "share1_fixture", "", nil), 401)
	p001Status(t, p001Request(h, "GET", "/dashboard/devices/"+f.idB, "share1_fixture", "", nil), 401)
	p001Status(t, p001Request(h, "GET", "/dashboard/devices", "share1_fixture", "", nil), 401)
	shareHeaders := map[string]string{"Cookie": dashboardCookieName + "=share1_fixture"}
	p001Status(t, p001Request(h, "GET", "/dashboard/devices", "", "", shareHeaders), 401)
	p001Status(t, p001Request(h, "POST", "/api/v1/dashboard/share", "share1_fixture", "{}", nil), 401)
}

func TestDashboardDevicesList(t *testing.T) {
	f := p001New(t)
	h := AuthMiddleware(SetupRouter(NewServer(f.st, nil, "")), f.st)
	const list = "/dashboard/devices"
	full := p001Request(h, "GET", list, f.tokens["viewer"], "", nil)
	read := map[string]string{"Accept": boardMedia}
	projection := p001Request(h, "GET", list, f.tokens["viewer"], "", read)
	for _, w := range []*httptest.ResponseRecorder{full, projection} {
		p001Status(t, w, 200)
		if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), f.idB) {
			t.Fatal("scope or cache violation")
		}
	}
	if !strings.Contains(full.Body.String(), "/ui/board.js") || strings.Contains(full.Body.String(), f.idA) || !strings.Contains(projection.Body.String(), f.idA) {
		t.Fatal("board must project only authorized rows via API")
	}
	detail := p001Request(h, "GET", list+"/"+f.idA, f.tokens["viewer"], "", read)
	p001Status(t, detail, http.StatusOK)
	if !strings.Contains(detail.Body.String(), `"Batches":[]`) && !strings.Contains(detail.Body.String(), `"Batches":null`) {
		t.Fatal("fixture device should be readable without any release batches")
	}
	p001Status(t, p001Request(h, "GET", list+"/"+f.idB, f.tokens["viewer"], "", nil), http.StatusNotFound)

	topLevel := map[string]string{"Accept": "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}
	anonymous := p001Request(h, "GET", list, "", "", topLevel)
	p001Status(t, anonymous, http.StatusFound)
	if got := anonymous.Header().Get("Location"); got != "/login?redirect=%2Fdashboard%2Fdevices" {
		t.Fatalf("login redirect = %q", got)
	}
	topLevel["Accept"] = boardMedia
	p001Status(t, p001Request(h, "GET", list, "", "", topLevel), http.StatusUnauthorized)
	p001Status(t, p001Request(h, "GET", list, f.tokens["empty"], "", topLevel), http.StatusForbidden)
}

type p001ReleaseStore struct {
	*store.MockStore
	a, b    string
	created int
}

func (s *p001ReleaseStore) ListReleaseTasks(_ string, p, size int) ([]*store.ReleaseTask, int, error) {
	if s.a == "" {
		return nil, 0, nil
	}
	return []*store.ReleaseTask{{TaskID: "all-a"}, {TaskID: "mixed"}}, 2, nil
}
func (s *p001ReleaseStore) GetReleaseTask(id string) (*store.ReleaseTask, error) {
	return &store.ReleaseTask{TaskID: id}, nil
}
func (s *p001ReleaseStore) GetReleaseBatchByID(id string) (*store.ReleaseBatch, error) {
	return &store.ReleaseBatch{BatchID: id, TaskID: strings.TrimSuffix(id, "-batch")}, nil
}
func (s *p001ReleaseStore) GetReleaseBatches(id string) ([]*store.ReleaseBatch, error) {
	b, _ := s.GetReleaseBatchByID(id + "-batch")
	return []*store.ReleaseBatch{b}, nil
}
func (s *p001ReleaseStore) GetReleaseBatchDevices(id, _ string, _, _ int) ([]*store.ReleaseBatchDevice, int, error) {
	rows := []*store.ReleaseBatchDevice{{DeviceID: s.a}}
	if id == "mixed-batch" {
		rows = append(rows, &store.ReleaseBatchDevice{DeviceID: s.b})
	}
	return rows, len(rows), nil
}
func (s *p001ReleaseStore) GetFileByID(id string) (*store.File, error) {
	return &store.File{FileID: id, FileType: "apk", ScopeMode: store.FileGlobalShared}, nil
}
func (s *p001ReleaseStore) CreateReleaseTask(*store.ReleaseTask) error { s.created++; return nil }

func TestP001ReleaseScope(t *testing.T) {
	f := p001New(t)
	s := &p001ReleaseStore{MockStore: f.st, a: f.idA, b: f.idB}
	h := AuthMiddleware(SetupRouter(NewServer(s, nil, "")), s)
	w := p001Request(h, "GET", "/api/v1/releases?page_size=1", f.tokens["viewer"], "", nil)
	p001Status(t, w, 200)
	if !strings.Contains(w.Body.String(), `"total":1`) || !strings.Contains(w.Body.String(), "all-a") || strings.Contains(w.Body.String(), "mixed") {
		t.Fatal(w.Body.String())
	}
	p001Status(t, p001Request(h, "GET", "/api/v1/releases/all-a/batches/mixed-batch/devices", f.tokens["full-op"], "", nil), 404)
	p001Status(t, p001Request(h, "POST", "/api/v1/releases/mixed/start", f.tokens["operator"], "{}", nil), 403)
	body, _ := json.Marshal(map[string]any{"name": "P001", "file_id": "fixture", "file_type": "apk", "target": map[string]string{"type": "ids", "value": f.idA + "," + f.idB}})
	p001Status(t, p001Request(h, "POST", "/api/v1/releases", f.tokens["operator"], string(body), nil), 403)
	if s.created != 0 {
		t.Fatal("out-of-scope release was stored")
	}
}

type p001Recovery struct{ calls int }

func (j *p001Recovery) List(context.Context, labrecovery.Scope, string) ([]labrecovery.Job, error) {
	j.calls++
	return nil, nil
}
func (j *p001Recovery) Get(context.Context, labrecovery.Scope, string) (labrecovery.Job, error) {
	j.calls++
	return labrecovery.Job{}, labrecovery.ErrNotFound
}
func (j *p001Recovery) Approve(_ context.Context, a labrecovery.Approval) (labrecovery.Job, error) {
	j.calls++
	if !a.RequireOriginal || a.CredentialDigest == "" {
		return labrecovery.Job{}, labrecovery.ErrDenied
	}
	return labrecovery.Job{State: "APPROVED"}, nil
}

func TestP001RecoveryClosed(t *testing.T) {
	f := p001New(t)
	srv := NewServer(f.st, nil, "")
	h := AuthMiddleware(SetupRouter(srv), f.st)
	srv.recovery = &p001Recovery{}
	for _, path := range []string{"/dashboard/recovery", "/dashboard/recovery/unknown", "/api/v1/ops/recovery", "/api/v1/ops/recovery/event-1", intelligenceSummaryPath} {
		p001Status(t, p001Request(h, "GET", path, f.tokens["admin"], "", nil), 404)
	}
	p001Status(t, p001Request(h, "POST", recoveryApprovalPath, f.tokens["admin"], "{}", nil), 404)
	if srv.recovery.(*p001Recovery).calls != 0 {
		t.Fatal("OFF reached the ledger")
	}
}

func TestP001RecoveryApproval(t *testing.T) {
	f := p001New(t)
	srv := NewServer(f.st, nil, "")
	j := &p001Recovery{}
	srv.recovery = j
	h := AuthMiddleware(SetupRouter(srv), f.st)
	body := `{"event_id":"event-1","proposal_sha":"` + strings.Repeat("a", 64) + `"}`
	for _, role := range []string{"viewer", "empty", "admin-empty", "service"} {
		p001Status(t, p001Request(h, "POST", recoveryApprovalPath, f.tokens[role], body, nil), 403)
	}
	if j.calls != 0 {
		t.Fatal("unauthorized approval reached the ledger")
	}
	p001Status(t, p001Request(h, "POST", recoveryApprovalPath, f.tokens["operator"], body, nil), 200)
	if j.calls != 1 {
		t.Fatal(j.calls)
	}
}

func TestP001ServiceBoundary(t *testing.T) {
	f := p001New(t)
	srv := NewServer(f.st, nil, "")
	srv.recovery = &p001Recovery{}
	h := AuthMiddleware(SetupRouter(srv), f.st)
	w := p001Request(h, "GET", intelligenceSummaryPath, f.tokens["service"], "", nil)
	p001Status(t, w, 200)
	var summary map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &summary); err != nil || len(summary) != 1 || summary["state"] != "online" {
		t.Fatal(w.Body.String())
	}
	p001Status(t, p001Request(h, "GET", intelligenceSummaryPath+"?device_id="+f.idB, f.tokens["service"], "", nil), 400)
	p001Status(t, p001Request(h, "GET", intelligenceSummaryPath, f.tokens["service-other"], "", nil), 404)
	p001Status(t, p001Request(h, "GET", intelligenceSummaryPath, f.tokens["service-empty"], "", nil), 403)
	p001Status(t, p001Request(h, "GET", intelligenceSummaryPath, f.tokens["admin"], "", nil), 403)
	p001Status(t, p001Request(h, "GET", "/api/v1/files/fixture/download", f.tokens["service"], "", nil), 403)
	if err := f.st.DeleteDeviceLabel(t.Context(), f.idA, "region"); err != nil {
		t.Fatal(err)
	}
	p001Status(t, p001Request(h, "GET", intelligenceSummaryPath, f.tokens["service"], "", nil), 404)
	p001Status(t, p001Request(h, "GET", "/api/v1/ops/devices/"+f.idA, f.tokens["viewer"], "", nil), 200)
}

func TestP001StrictCompatibility(t *testing.T) {
	f := p001New(t)
	gateway := func(strict bool) http.Handler {
		srv := NewServer(f.st, nil, "")
		if strict {
			_, install := LabEnrollmentOptions(f.st)
			install(srv)
		}
		return AuthMiddleware(SetupRouter(srv), f.st)
	}
	path := "/api/v1/devices/" + f.idA + "/poll"
	p001Status(t, p001Request(gateway(false), "GET", path, "", "", nil), 200)
	w := p001Request(gateway(true), "GET", path, "", "", nil)
	p001Status(t, w, 403)
	if !strings.Contains(w.Body.String(), "STRICT_GRPC_REQUIRED") {
		t.Fatal(w.Body.String())
	}
}

func TestP001DeviceExceptionCompatibility(t *testing.T) {
	for _, c := range []struct {
		method, path string
		protected    bool
	}{
		{"GET", "/api/v1/files/fixture/download", false}, {"GET", "/api/v1/files/fixture/torrent", false},
		{"HEAD", "/api/v1/files/fixture/download", true}, {"POST", "/api/v1/files/fixture/download", true},
		{"GET", "/api/v1/files/multi/fixture/download", true}, {"GET", "/api/v1/tracker/announce", false},
		{"GET", "/bootstrap/fixture", false}, {"GET", "/api/v1/files/fixture", true},
	} {
		if isProtectedAuthRequest(httptest.NewRequest(c.method, c.path, nil)) != c.protected {
			t.Fatalf("%+v", c)
		}
	}
	f := p001New(t)
	srv := NewServer(f.st, nil, "")
	srv.recovery = &p001Recovery{}
	h := AuthMiddleware(SetupRouter(srv), f.st)
	for _, path := range []string{"/api/v1/files/fixture/download", "/api/v1/files/fixture/torrent", "/api/v1/tracker/announce", "/bootstrap/fixture"} {
		p001Status(t, p001Request(h, "GET", path, "", "", nil), 404)
	}
}

func TestP001RouteServiceIsolation(t *testing.T) {
	f := p001New(t)
	srv := NewServer(f.st, nil, "")
	srv.recovery = &p001Recovery{}
	mux := SetupRouter(srv)
	h := AuthMiddleware(mux, f.st)
	for _, route := range []struct{ method, path string }{
		{"POST", "/api/v1/files/upload"},
		{"GET", "/api/v1/files"},
		{"GET", "/api/v1/files/fixture"},
		{"GET", "/api/v1/files/fixture/download"},
		{"GET", "/api/v1/files/fixture/torrent"},
		{"GET", "/api/v1/tracker/announce"},
		{"POST", "/api/v1/releases"},
		{"GET", "/api/v1/releases"},
		{"GET", "/api/v1/releases/fixture"},
		{"POST", "/api/v1/releases/fixture/start"},
		{"POST", "/api/v1/releases/fixture/pause"},
		{"POST", "/api/v1/releases/fixture/resume"},
		{"GET", "/api/v1/releases/fixture/batches"},
		{"POST", "/api/v1/releases/fixture/batches/fixture/push"},
		{"POST", "/api/v1/releases/fixture/batches/fixture/devices/fixture/attend-install"},
		{"GET", "/api/v1/releases/fixture/batches/fixture/devices"},
		{"POST", "/api/v1/releases/fixture/batches/fixture/complete-batch"},
		{"GET", "/api/v1/reports/tasks"},
		{"GET", "/api/v1/reports/tasks/fixture/batches/fixture"},
		{"GET", "/api/v1/reports/devices/fixture"},
		{"GET", "/api/v1/reports/bandwidth"},
		{"GET", "/api/v1/reports/p2p"},
		{"GET", "/dashboard/"},
		{"GET", "/dashboard/tasks/fixture"},
		{"GET", "/dashboard/batches/fixture"},
		{"GET", "/dashboard/devices/fixture"},
		{"GET", "/dashboard/bandwidth"},
		{"GET", "/dashboard/p2p"},
		{"GET", "/dashboard/enrollments"},
		{"GET", "/dashboard/enrollment-keys"},
		{"GET", "/dashboard/recovery"},
		{"GET", "/api/v1/ops/recovery"},
		{"GET", "/api/v1/ops/recovery/fixture"},
		{"GET", "/dashboard/recovery/"},
		{"POST", "/api/v1/dashboard/share"},
		{"GET", "/api/v1/ops/devices"},
		{"GET", "/api/v1/ops/devices/fixture"},
		{"GET", "/api/v1/ops/devices/fixture/stats"},
		{"GET", "/api/v1/ops/devices/fixture/terminal"},
		{"GET", "/api/v1/ops/devices/fixture/terminal/network"},
		{"GET", "/api/v1/ops/logs"},
		{"GET", "/api/v1/ops/monitor/status"},
		{"GET", "/api/v1/ops/monitor/alerts"},
		{"GET", "/api/v1/ops/firmware/check"},
		{"POST", "/api/v1/ops/devices/fixture/reboot"},
		{"GET", "/api/v1/ops/grouping/label-keys"},
		{"POST", "/api/v1/ops/grouping/label-keys"},
		{"DELETE", "/api/v1/ops/grouping/label-keys/fixture"},
		{"GET", "/api/v1/ops/grouping/label-keys/fixture/values"},
		{"POST", "/api/v1/ops/grouping/label-keys/fixture/values"},
		{"DELETE", "/api/v1/ops/grouping/label-keys/fixture/values/fixture"},
		{"GET", "/api/v1/ops/grouping/devices/fixture"},
		{"POST", "/api/v1/ops/grouping/devices/fixture/labels"},
		{"DELETE", "/api/v1/ops/grouping/devices/fixture/labels/fixture"},
		{"POST", "/api/v1/ops/grouping/devices/fixture/tags"},
		{"DELETE", "/api/v1/ops/grouping/devices/fixture/tags/fixture"},
		{"GET", "/api/v1/ops/grouping/projects"},
		{"POST", "/api/v1/ops/grouping/projects"},
		{"GET", "/api/v1/ops/grouping/projects/fixture"},
		{"DELETE", "/api/v1/ops/grouping/projects/fixture"},
		{"POST", "/api/v1/ops/grouping/batch-label"},
		{"POST", "/api/v1/ops/grouping/import-region"},
		{"POST", "/api/v1/ops/grouping/cluster-lan"},
		{"GET", "/api/v1/ops/p2p/policies"},
		{"POST", "/api/v1/ops/p2p/policies"},
		{"POST", "/api/v1/ops/p2p/policies/import"},
		{"GET", "/api/v1/ops/p2p/selector-options"},
		{"GET", "/api/v1/ops/p2p/policies/fixture"},
		{"PUT", "/api/v1/ops/p2p/policies/fixture"},
		{"DELETE", "/api/v1/ops/p2p/policies/fixture"},
		{"GET", "/api/v1/ops/p2p/resolve/fixture"},
		{"GET", "/api/v1/ops/enrollments"},
		{"POST", "/api/v1/ops/enrollments/approve"},
		{"POST", "/api/v1/ops/enrollments/reject"},
		{"POST", "/api/v1/ops/enrollments/fixture/revoke"},
		{"GET", "/api/v1/ops/enrollment-keys"},
		{"POST", "/api/v1/ops/enrollment-keys"},
		{"POST", "/api/v1/ops/enrollment-keys/fixture/rotate"},
		{"POST", "/api/v1/ops/enrollment-keys/fixture/revoke"},
		{"GET", "/api/v1/ops/enrollment-keys/fixture/events"},
		{"POST", "/api/v1/ops/bootstrap-links"},
		{"GET", "/api/v1/ops/bootstrap-links"},
		{"POST", "/api/v1/ops/bootstrap-links/fixture/revoke"},
		{"GET", "/api/v1/ops/bootstrap-links/fixture/events"},
		{"GET", "/api/v1/auth/whoami"},
		{"POST", "/api/v1/auth/logout"},
		{"GET", "/api/v1/ops/auth/whoami"},
		{"GET", "/api/v1/ops/auth/users"},
		{"POST", "/api/v1/ops/auth/users"},
		{"POST", "/api/v1/remote-desktop/sessions"},
		{"POST", "/api/v1/remote-desktop/sessions/fixture/confirm"},
		{"POST", "/api/v1/remote-desktop/sessions/fixture/end"},
		{"POST", "/api/v1/remote-desktop/sessions/fixture/extend"},
		{"POST", "/api/v1/devices/fixture/release_status"},
		{"GET", "/api/v1/devices/fixture/poll"},
		{"POST", "/api/v1/devices/fixture/report"},
		{"GET", "/api/v1/ops/intelligence/summary"},
		{"POST", "/api/v1/ops/recovery/approve"},
	} {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			request := httptest.NewRequest(route.method, route.path, nil)
			if disabledReleaseForwardRequest(request) {
				p001Status(t, p001Request(h, route.method, route.path, f.tokens["service"], "", nil), 403)
				return
			}
			if _, pattern := mux.Handler(httptest.NewRequest(route.method, route.path, nil)); pattern == "" {
				t.Fatal("test route is not registered")
			}
			want := http.StatusForbidden
			if nativeRebootOperationRequest(request) {
				want = http.StatusUnauthorized
			}
			if route.path == intelligenceSummaryPath {
				want = http.StatusOK
			}
			p001Status(t, p001Request(h, route.method, route.path, f.tokens["service"], "", nil), want)
		})
	}
	if srv.recovery.(*p001Recovery).calls != 0 {
		t.Fatal("service requests reached the recovery ledger")
	}
}
