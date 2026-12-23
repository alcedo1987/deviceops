package server

import (
	"encoding/json"

	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	p2pReportPath    = "/api/v1/reports/p2p"
	p2pDashboardPath = "/dashboard/p2p"
)

func TestReportP2PScopeMatrix(t *testing.T) {
	f := p001New(t)
	h := AuthMiddleware(SetupRouter(NewServer(f.st, nil, "")), f.st)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for id, size := range map[string]int64{f.idA: 17, f.idB: 319} {
		_, err := f.st.AccumulateDeviceP2PUpload(t.Context(), id, size, size)
		must(err)
	}
	must(f.st.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: f.idB, Key: "region", Value: "other", Source: store.LabelSourceManual}))
	must(f.st.CreateToken(store.AuthToken{TokenHash: hashBearerToken("expired"), UserID: "viewer", ExpiresAt: time.Now().Add(-time.Minute)}))
	must(f.st.CreateToken(store.AuthToken{TokenHash: hashDashboardAuthToken("human-cookie"), UserID: "viewer", ExpiresAt: time.Now().Add(time.Hour)}))
	type identity struct {
		name   string
		token  string
		status int
		bytes  int64
	}
	for _, tc := range []identity{
		{"anonymous", "", 401, 0}, {"expired", "expired", 401, 0},
		{"viewer", f.tokens["viewer"], 200, 17}, {"operator", f.tokens["operator"], 200, 17},
		{"global-operator", f.tokens["full-op"], 200, 336}, {"global-admin", f.tokens["admin"], 200, 336},
		{"empty", f.tokens["empty"], 403, 0}, {"empty-admin", f.tokens["admin-empty"], 403, 0},
		{"service", f.tokens["service"], 403, 0}, {"empty-service", f.tokens["service-empty"], 403, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, path := range []string{p2pReportPath, p2pDashboardPath} {
				r := p001Request(h, "GET", path, tc.token, "", map[string]string{"Accept": boardMedia})
				p001Status(t, r, tc.status)
				switch {
				case tc.status != 200:
					assertNoP2PData(t, r, f.idA, f.idB)
				case path == p2pReportPath:
					got := decodeP2PReport(t, r)
					if got.CellularUploadGuard.TotalBytes != tc.bytes {
						t.Fatalf("scoped guard total = %+v, want %d", got.CellularUploadGuard, tc.bytes)
					}
				default:
					requireScopedP2PDashboard(t, r, f.idA, f.idB, tc.bytes == 336)
				}
			}
		})
	}
	for _, path := range []string{p2pDashboardPath, p2pReportPath} {
		t.Run(path+"/filters", func(t *testing.T) {
			for _, query := range []string{"?label.region=other", "?label.ungranted=anything"} {
				r := p001Request(h, "GET", path+query, f.tokens["operator"], "", nil)
				p001Status(t, r, 403)
				assertNoP2PData(t, r, f.idA, f.idB, "other", "ungranted")
			}
			for _, query := range []string{"?label.region=", "?label.=x", "?label.region=a&label.region=b", "?label.region=%ZZ"} {
				r := p001Request(h, "GET", path+query, f.tokens["operator"], "", nil)
				p001Status(t, r, 400)
				assertNoP2PData(t, r, f.idA, f.idB)
			}
		})
	}
	window := "?from=2026-06-01T00:00:00Z&to=2026-06-30T00:00:00Z&label.region=" + url.QueryEscape(f.region)
	for range 2 {
		r := p001Request(h, "GET", p2pDashboardPath+window, "", "", map[string]string{"Cookie": dashboardAuthCookieName + "=human-cookie", "Accept": boardMedia})
		requireScopedP2PDashboard(t, r, f.idA, f.idB, false)
		body := r.Body.String()
		if !strings.Contains(body, `"region":"`+f.region+`"`) || !strings.Contains(body, "2026-06-01T00:00:00Z") || !strings.Contains(body, "2026-06-30T00:00:00Z") {
			t.Fatal("time/label filters missing")
		}
	}
}

func TestDashboardP2PShareCurrentScopeAndBandwidthClosed(t *testing.T) {
	f := p001New(t)
	h := AuthMiddleware(SetupRouter(NewServer(f.st, nil, "")), f.st)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(f.st.UpsertDeviceLabel(t.Context(), store.DeviceLabel{DeviceID: f.idB, Key: "region", Value: "other", Source: store.LabelSourceManual}))
	for id, size := range map[string]int64{f.idA: 17, f.idB: 319} {
		_, err := f.st.AccumulateDeviceP2PUpload(t.Context(), id, size, size)
		must(err)
	}
	must(f.st.CreateToken(store.AuthToken{TokenHash: hashBearerToken("expired"), UserID: "admin", ExpiresAt: time.Now().Add(-time.Minute)}))
	for _, subject := range []string{"operator", "full-op"} {
		p001Status(t, p001Request(h, http.MethodPost, dashboardSharePath, f.tokens[subject], `{"page":"p2p"}`, nil), 401)
	}
	raw := dashboardShareTokenPrefix + "untracked-p2p"
	must(f.st.CreateToken(store.AuthToken{TokenHash: hashDashboardShareToken(raw), UserID: "operator",
		ExpiresAt: time.Now().Add(time.Minute), ShareScope: &store.ShareScope{Path: p2pDashboardPath, Global: true}}))
	for _, r := range []*httptest.ResponseRecorder{
		p001Request(h, http.MethodGet, p2pDashboardPath, raw, "", nil),
		p001Request(h, http.MethodGet, p2pDashboardPath, "", "", map[string]string{"Cookie": dashboardCookieName + "=" + raw}),
	} {
		p001Status(t, r, http.StatusUnauthorized)
		assertNoP2PData(t, r, f.idA, f.idB)
	}
	for _, path := range []string{"/api/v1/reports/bandwidth", "/dashboard/bandwidth"} {
		for _, subject := range []string{"", "expired", "viewer", "operator", "empty", "service", "service-empty", "admin"} {
			raw, status := f.tokens[subject], 403
			switch subject {
			case "", "expired":
				raw, status = subject, 401
			case "admin":
				status = 200
			}
			r := p001Request(h, "GET", path, raw, "", nil)
			p001Status(t, r, status)
			if status != 200 {
				assertNoP2PData(t, r, "bps_limit", "current_rate_bps", "带宽状态")
			}
		}
	}
	p001Status(t, p001Request(h, "POST", dashboardSharePath, f.tokens["admin"], `{"page":"bandwidth"}`, nil), 401)
}

func decodeP2PReport(t *testing.T, r *httptest.ResponseRecorder) reportP2PResponse {
	t.Helper()
	p001Status(t, r, 200)
	var out reportP2PResponse
	if r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("scope-sensitive response must not be cached")
	}
	if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func assertNoP2PData(t *testing.T, r *httptest.ResponseRecorder, markers ...string) {
	t.Helper()
	for _, marker := range append([]string{"total_completed", "cellular_upload_guard", "P2P 命中率", "违例设备"}, markers...) {
		if strings.Contains(r.Body.String(), marker) {
			t.Fatalf("denied response (%d) contains %q", r.Code, marker)
		}
	}
}

func requireScopedP2PDashboard(t *testing.T, r *httptest.ResponseRecorder, a, b string, global bool) {
	t.Helper()
	p001Status(t, r, 200)
	body := r.Body.String()
	total := `"total_bytes":17`
	if global {
		total = `"total_bytes":336`
	}
	for _, marker := range []string{a, total, `"page":"p2p"`, "P2PHitRate"} {
		if !strings.Contains(body, marker) {
			t.Fatalf("dashboard missing %q", marker)
		}
	}
	if strings.Contains(body, b) != global || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("dashboard scope or cache guard mismatch")
	}
}
