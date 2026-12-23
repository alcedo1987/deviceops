package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func newDeviceAPITestServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := NewServer(store.NewMockStore(), nil, "")
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(srv)))
	t.Cleanup(ts.Close)
	return ts
}

func getJSON(t *testing.T, ts *httptest.Server, path string) (int, map[string]interface{}) {
	t.Helper()
	resp, err := http.Get(ts.URL + path)
	if err != nil {
		t.Fatalf("GET %s error: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var out map[string]interface{}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("GET %s: invalid JSON: %v\nbody=%s", path, err, body)
		}
	}
	return resp.StatusCode, out
}

// 取一个 mock 库里真实存在的 device id
func firstDeviceID(t *testing.T, ts *httptest.Server) string {
	t.Helper()
	code, out := getJSON(t, ts, "/api/v1/ops/devices")
	if code != http.StatusOK {
		t.Fatalf("list devices status = %d", code)
	}
	devices, _ := out["devices"].([]interface{})
	if len(devices) == 0 {
		t.Fatal("mock store 无设备，无法测试")
	}
	first, _ := devices[0].(map[string]interface{})
	id, _ := first["id"].(string)
	if id == "" {
		t.Fatal("device 缺少 id 字段")
	}
	return id
}

func TestDeviceAPIListAndTotal(t *testing.T) {
	ts := newDeviceAPITestServer(t)
	code, out := getJSON(t, ts, "/api/v1/ops/devices")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	total, _ := out["total"].(float64)
	if total <= 0 {
		t.Fatalf("total = %v, want > 0", out["total"])
	}
	devices, _ := out["devices"].([]interface{})
	if len(devices) != int(total) {
		t.Fatalf("len(devices)=%d != total=%v", len(devices), total)
	}
}

func TestDeviceAPIListStatusFilter(t *testing.T) {
	ts := newDeviceAPITestServer(t)
	code, out := getJSON(t, ts, "/api/v1/ops/devices?status=online")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	devices, _ := out["devices"].([]interface{})
	for _, d := range devices {
		m, _ := d.(map[string]interface{})
		if m["status"] != "online" {
			t.Fatalf("filter status=online 返回了非 online 设备: %v", m["status"])
		}
	}
}

func TestDeviceAPIGetAndNotFound(t *testing.T) {
	ts := newDeviceAPITestServer(t)
	id := firstDeviceID(t, ts)

	code, out := getJSON(t, ts, "/api/v1/ops/devices/"+id)
	if code != http.StatusOK {
		t.Fatalf("get %s status = %d", id, code)
	}
	if out["id"] != id {
		t.Fatalf("id = %v, want %s", out["id"], id)
	}
	if _, ok := out["config"]; !ok {
		t.Fatal("detail 缺少 config")
	}

	code, out = getJSON(t, ts, "/api/v1/ops/devices/NOPE-9999")
	if code != http.StatusNotFound {
		t.Fatalf("unknown device status = %d, want 404", code)
	}
	if out["error"] != "DEVICE_NOT_FOUND" {
		t.Fatalf("error code = %v, want DEVICE_NOT_FOUND", out["error"])
	}
}

func TestLegacyAgentFirmwareIsNotExposedAsRealFirmware(t *testing.T) {
	if got := firmwareForAPI("device-agent"); got != nil {
		t.Fatalf("firmwareForAPI(device-agent)=%v, want nil", got)
	}
	if got := firmwareForAPI("2.1.5"); got != "2.1.5" {
		t.Fatalf("real firmware=%v", got)
	}
}

func TestDeviceAPIStatsTerminal(t *testing.T) {
	ts := newDeviceAPITestServer(t)
	id := firstDeviceID(t, ts)

	for _, p := range []string{
		"/api/v1/ops/devices/" + id + "/stats",
		"/api/v1/ops/devices/" + id + "/terminal",
		"/api/v1/ops/devices/" + id + "/terminal/network",
	} {
		code, _ := getJSON(t, ts, p)
		if code != http.StatusOK {
			t.Fatalf("GET %s status = %d", p, code)
		}
	}

	// 不存在设备 → 404
	code, _ := getJSON(t, ts, "/api/v1/ops/devices/NOPE-9999/stats")
	if code != http.StatusNotFound {
		t.Fatalf("stats unknown status = %d, want 404", code)
	}
}

func TestObservabilityAPIsUnavailableStaleAndRealSamples(t *testing.T) {
	mock := store.NewMockStore()
	srv := NewServer(mock, nil, "")
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(srv)))
	defer ts.Close()
	id := firstDeviceID(t, ts)

	code, detail := getJSON(t, ts, "/api/v1/ops/devices/"+id)
	if code != http.StatusOK {
		t.Fatalf("detail status=%d", code)
	}
	obs := detail["observability"].(map[string]interface{})
	if obs["inventory"].(map[string]interface{})["availability"] != "unavailable" ||
		obs["telemetry"].(map[string]interface{})["availability"] != "unavailable" {
		t.Fatalf("old client must be unavailable: %+v", obs)
	}
	code, stats := getJSON(t, ts, "/api/v1/ops/devices/"+id+"/stats?days=1")
	if code != http.StatusOK || stats["availability"] != "unavailable" || len(stats["samples"].([]interface{})) != 0 {
		t.Fatalf("empty stats window=%+v", stats)
	}

	old := time.Now().Add(-11 * time.Minute)
	zero := float32(0)
	zero64 := int64(0)
	zero32 := int32(0)
	host := "real-host"
	_, err := mock.PersistDeviceObservability(context.Background(), store.DeviceObservabilityReport{
		DeviceID: id, Inventory: &store.DeviceInventory{Hostname: &host},
		Metrics: &store.DeviceTelemetrySample{CPUPercent: &zero, MemoryPercent: &zero, DiskPercent: &zero,
			NetworkRxBytes: &zero64, NetworkTxBytes: &zero64, UptimeSeconds: &zero32},
		Network:    &store.DeviceNetworkInfo{NetType: "ETHERNET", LANIP: "192.0.2.10"},
		ReportedAt: &old, ReceivedAt: old,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, terminal := getJSON(t, ts, "/api/v1/ops/devices/"+id+"/terminal")
	if terminal["availability"] != "stale" {
		t.Fatalf("terminal=%+v, want stale", terminal)
	}
	if strings.Contains(fmt.Sprint(terminal), "ARM Cortex-A53") || strings.Contains(fmt.Sprint(terminal), "Linux 5.4.0") {
		t.Fatalf("terminal leaked simulated hardware: %+v", terminal)
	}
	_, network := getJSON(t, ts, "/api/v1/ops/devices/"+id+"/terminal/network")
	n := network["network"].(map[string]interface{})
	if n["availability"] != "stale" || n["connection"] != "ETHERNET" || n["vpn"] != nil {
		// vpn must be absent; indexing an absent key yields nil.
		t.Fatalf("network=%+v", n)
	}
}

func TestPartialTelemetryAPIPreservesNullAndMeasuredZero(t *testing.T) {
	const id = "DEV-001"
	mock := store.NewMockStore()
	if err := mock.UpdateDeviceCapabilities(id, device.DeviceCapability{SupportedFeatures: []string{"heartbeat_metrics"}}); err != nil {
		t.Fatal(err)
	}
	resp, err := NewDeviceGRPCServer(mock, nil).ReportStatus(t.Context(), &v1.StatusReport{
		DeviceId: id, Metrics: &v1.DeviceMetrics{
			MemoryPercent: 31.5, DiskPercent: 22, NetworkTxBytes: 960,
			TelemetryPresence: &v1.DeviceMetricsPresence{
				MemoryPercent: true, DiskPercent: true, NetworkRxBytes: true, NetworkTxBytes: true, UptimeSeconds: true,
			},
		},
	})
	if err != nil || !resp.GetAccepted() {
		t.Fatalf("ReportStatus = %v, %v", resp, err)
	}

	w := httptest.NewRecorder()
	asGlobalAdmin(SetupRouter(NewServer(mock, nil, ""))).ServeHTTP(
		w, httptest.NewRequest(http.MethodGet, "/api/v1/ops/devices/"+id, nil))
	var payload struct {
		Observability struct {
			Telemetry struct {
				Availability string         `json:"availability"`
				Metrics      map[string]any `json:"metrics"`
			} `json:"telemetry"`
		} `json:"observability"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); w.Code != http.StatusOK || err != nil {
		t.Fatalf("device detail = %d, %s, %v", w.Code, w.Body, err)
	}
	telemetry := payload.Observability.Telemetry
	if telemetry.Availability != "partial" {
		t.Fatalf("availability = %q, want partial", telemetry.Availability)
	}
	for field, want := range map[string]any{
		"cpu_percent": nil, "memory_percent": 31.5, "disk_percent": 22.0,
		"network_rx_bytes": 0.0, "network_tx_bytes": 960.0, "uptime_seconds": 0.0,
	} {
		if got, ok := telemetry.Metrics[field]; !ok || got != want {
			t.Errorf("%s = %v (present %v), want %v", field, got, ok, want)
		}
	}
}

func TestInventoryAvailabilityRequiresEveryInventoryField(t *testing.T) {
	now := time.Now().UTC()
	str := "value"
	count := int32(8)
	bytes := int64(1024)
	complete := func() *store.DeviceInventory {
		return &store.DeviceInventory{
			Hostname: &str, OSName: &str, OSVersion: &str, CPUModel: &str,
			CPULogicalCount: &count, MemoryTotalBytes: &bytes, SystemDiskTotalBytes: &bytes,
			ReceivedAt: now,
		}
	}
	missing := []struct {
		name  string
		clear func(*store.DeviceInventory)
	}{
		{"hostname", func(v *store.DeviceInventory) { v.Hostname = nil }},
		{"os_name", func(v *store.DeviceInventory) { v.OSName = nil }},
		{"os_version", func(v *store.DeviceInventory) { v.OSVersion = nil }},
		{"cpu_model", func(v *store.DeviceInventory) { v.CPUModel = nil }},
		{"cpu_logical_count", func(v *store.DeviceInventory) { v.CPULogicalCount = nil }},
		{"memory_total_bytes", func(v *store.DeviceInventory) { v.MemoryTotalBytes = nil }},
		{"system_disk_total_bytes", func(v *store.DeviceInventory) { v.SystemDiskTotalBytes = nil }},
	}
	for _, tc := range missing {
		t.Run(tc.name, func(t *testing.T) {
			v := complete()
			tc.clear(v)
			if got := inventoryAvailability(v, now); got != "partial" {
				t.Fatalf("availability=%q, want partial", got)
			}
		})
	}
	if got := inventoryAvailability(complete(), now); got != "available" {
		t.Fatalf("complete availability=%q, want available", got)
	}
	if got := inventoryAvailability(nil, now); got != "unavailable" {
		t.Fatalf("nil availability=%q, want unavailable", got)
	}
	stale := complete()
	stale.ReceivedAt = now.Add(-observabilityStaleAfter - time.Second)
	if got := inventoryAvailability(stale, now); got != "stale" {
		t.Fatalf("stale availability=%q, want stale", got)
	}
}

func TestCounterOnlyNetworkRowDoesNotExposeDefaultObservations(t *testing.T) {
	now := time.Now()
	info := &store.DeviceNetworkInfo{
		DeviceID: "DEV-001", NetType: "NET_UNKNOWN", IsMetered: false, IsRoaming: false,
		ReportedAt: &now, ReceivedAt: nil,
	}
	if got := networkReportedAt(info); got != nil {
		t.Fatalf("reported_at=%v, want nil for counter-only row", got)
	}
	if got := networkValue(info, func(v *store.DeviceNetworkInfo) string { return v.NetType }); got != nil {
		t.Fatalf("connection=%v, want nil for counter-only row", got)
	}
	if got := networkBool(info, func(v *store.DeviceNetworkInfo) bool { return v.IsMetered }); got != nil {
		t.Fatalf("is_metered=%v, want nil for counter-only row", got)
	}
	if got := networkBool(info, func(v *store.DeviceNetworkInfo) bool { return v.IsRoaming }); got != nil {
		t.Fatalf("is_roaming=%v, want nil for counter-only row", got)
	}
}

type counterOnlyNetworkStore struct {
	*store.MockStore
}

func (s *counterOnlyNetworkStore) GetDeviceNetworkInfo(
	context.Context, string,
) (*store.DeviceNetworkInfo, error) {
	return &store.DeviceNetworkInfo{DeviceID: "DEV-001", NetType: "NET_UNKNOWN"}, nil
}

func TestCounterOnlyNetworkAPIIsUnavailableAndNull(t *testing.T) {
	s := &counterOnlyNetworkStore{MockStore: store.NewMockStore()}
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(s, nil, ""))))
	defer ts.Close()
	id := firstDeviceID(t, ts)

	code, payload := getJSON(t, ts, "/api/v1/ops/devices/"+id+"/terminal/network")
	if code != http.StatusOK {
		t.Fatalf("network status=%d", code)
	}
	network := payload["network"].(map[string]interface{})
	for _, field := range []string{"source", "reported_at", "received_at", "connection", "is_metered", "is_roaming"} {
		if network[field] != nil {
			t.Fatalf("counter-only network %s=%v, want null", field, network[field])
		}
	}
	if network["availability"] != "unavailable" {
		t.Fatalf("counter-only availability=%v, want unavailable", network["availability"])
	}
}

func TestLogsAndMonitorAPI(t *testing.T) {
	ts := newDeviceAPITestServer(t)

	code, out := getJSON(t, ts, "/api/v1/ops/logs")
	if code != http.StatusOK {
		t.Fatalf("logs status = %d", code)
	}
	if _, ok := out["logs"]; !ok {
		t.Fatal("logs 响应缺少 logs 字段")
	}

	code, out = getJSON(t, ts, "/api/v1/ops/monitor/status")
	if code != http.StatusOK {
		t.Fatalf("monitor status = %d", code)
	}
	if _, ok := out["total"]; !ok {
		t.Fatal("monitor status 缺少 total")
	}

	code, out = getJSON(t, ts, "/api/v1/ops/monitor/alerts")
	if code != http.StatusOK {
		t.Fatalf("alerts status = %d", code)
	}
	if _, ok := out["alerts"]; !ok {
		t.Fatal("alerts 响应缺少 alerts 字段")
	}
}

// ops 前缀受鉴权保护，但设备侧 /api/v1/devices/{id}/... 不受影响。
func TestOpsAuthProtectedButDeviceAPIUntouched(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "ops:secret")
	handler := AuthMiddleware(SetupRouter(NewServer(store.NewMockStore(), nil, "")))

	// 运维端点：非白名单 IP + 无 Basic → 401
	req := httptest.NewRequest(http.MethodGet, "/api/v1/ops/devices", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("ops 端点应 401, got %d", rr.Code)
	}

	// 设备侧端点：不在保护前缀内 → 不应被 401 拦截（证明 device API 未被误锁）
	req = httptest.NewRequest(http.MethodGet, "/api/v1/devices/DEV-001/poll", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code == http.StatusUnauthorized {
		t.Fatal("设备侧 poll 不应被鉴权拦截")
	}

	// 带正确 Basic auth → 运维端点放行
	req = httptest.NewRequest(http.MethodGet, "/api/v1/ops/devices", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	req.SetBasicAuth("ops", "secret")
	rr = httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("带 Basic auth 应 200, got %d", rr.Code)
	}
}

func TestPhase1DeviceTelemetryCookieRoutes(t *testing.T) {
	f, h, cli := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	devicePath := "/api/v1/ops/devices/" + dashboardReleaseDeviceA
	otherPath := "/api/v1/ops/devices/" + dashboardReleaseDeviceB
	old := time.Now().Add(-observabilityStaleAfter - time.Minute)
	zero := float32(0)
	host := "phase1-telemetry-fixture"
	if _, err := f.store.PersistDeviceObservability(t.Context(), store.DeviceObservabilityReport{
		DeviceID:   dashboardReleaseDeviceA,
		Inventory:  &store.DeviceInventory{Hostname: &host},
		Metrics:    &store.DeviceTelemetrySample{CPUPercent: &zero},
		Network:    &store.DeviceNetworkInfo{NetType: "ETHERNET"},
		ReportedAt: &old, ReceivedAt: old,
	}); err != nil {
		t.Fatal(err)
	}

	for _, suffix := range []string{"/stats", "/terminal", "/terminal/network"} {
		for _, role := range []string{"admin", "scoped", "viewer"} {
			w := fileACLSend(h, dashboardReleaseRequest(http.MethodGet, devicePath+suffix, "", cookies[role]))
			p001Status(t, w, http.StatusOK)
			if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"availability":"stale"`) {
				t.Fatalf("%s %s: %s, cache=%q", role, suffix, w.Body, w.Header().Get("Cache-Control"))
			}
		}
		p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodGet, otherPath+suffix, "", cookies["scoped"])), http.StatusNotFound)
		p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodGet, devicePath+suffix, "", cookies["empty"])), http.StatusForbidden)
		p001Status(t, fileACLSend(h, dashboardReleaseRequest(http.MethodGet, devicePath+suffix, "", nil)), http.StatusUnauthorized)
		r := dashboardReleaseRequest(http.MethodGet, devicePath+suffix, "", cookies["admin"])
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		p001Status(t, fileACLSend(h, r), http.StatusForbidden)
		r = dashboardReleaseRequest(http.MethodGet, devicePath+suffix, "", nil)
		r.Header.Set("Authorization", "Bearer "+cli)
		p001Status(t, fileACLSend(h, r), http.StatusOK)
	}

	w := fileACLSend(h, dashboardReleaseRequest(http.MethodGet, devicePath+"/stats?days=1", "", cookies["scoped"]))
	p001Status(t, w, http.StatusOK)
	var stats struct {
		Days    int `json:"days"`
		Samples []struct {
			CPU    *float32 `json:"cpu_percent"`
			Memory *float32 `json:"memory_percent"`
		} `json:"samples"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &stats); err != nil || stats.Days != 1 ||
		len(stats.Samples) != 1 || stats.Samples[0].CPU == nil || *stats.Samples[0].CPU != 0 ||
		stats.Samples[0].Memory != nil {
		t.Fatalf("reported zero vs missing data: %s, %v", w.Body, err)
	}

	for _, query := range []string{"?days=0", "?days=-1", "?days=31", "?days=", "?days=days", "?days=1&days=2", "?days=%zz"} {
		w := fileACLSend(h, dashboardReleaseRequest(http.MethodGet, devicePath+"/stats"+query, "", cookies["admin"]))
		p001Status(t, w, http.StatusBadRequest)
		if !strings.Contains(w.Body.String(), `"error":"INVALID_DAYS"`) {
			t.Fatalf("invalid query %q: %s", query, w.Body)
		}
	}
	for _, tc := range []struct {
		query string
		days  int
	}{
		{"", 7}, {"?days=30", 30},
	} {
		w := fileACLSend(h, dashboardReleaseRequest(http.MethodGet, devicePath+"/stats"+tc.query, "", cookies["admin"]))
		p001Status(t, w, http.StatusOK)
		if !strings.Contains(w.Body.String(), fmt.Sprintf(`"days":%d`, tc.days)) {
			t.Fatalf("cookie query %q: %s", tc.query, w.Body)
		}
	}

	for _, tc := range []struct {
		query string
		days  int
	}{
		{"?days=-1", 7}, {"?days=31", 31}, {"?days=1&days=2", 1},
	} {
		r := dashboardReleaseRequest(http.MethodGet, devicePath+"/stats"+tc.query, "", nil)
		r.Header.Set("Authorization", "Bearer "+cli)
		w := fileACLSend(h, r)
		p001Status(t, w, http.StatusOK)
		if !strings.Contains(w.Body.String(), fmt.Sprintf(`"days":%d`, tc.days)) {
			t.Fatalf("legacy query %q: %s", tc.query, w.Body)
		}
	}
	w = fileACLSend(h, dashboardReleaseRequest(http.MethodGet, otherPath+"/stats", "", cookies["admin"]))
	p001Status(t, w, http.StatusOK)
	if !strings.Contains(w.Body.String(), `"availability":"unavailable"`) {
		t.Fatalf("unreported telemetry: %s", w.Body)
	}
}
