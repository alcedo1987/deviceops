package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type firmwareDeviceStore struct {
	*store.MockStore
	dev device.Device
}

func (s *firmwareDeviceStore) GetDevice(id string) (*device.Device, error) {
	if id != s.dev.ID {
		return nil, fmt.Errorf("设备不存在: %s", id)
	}
	dev := s.dev
	return &dev, nil
}

func (s *firmwareDeviceStore) ListDevices(device.DeviceFilters) ([]device.Device, error) {
	return []device.Device{s.dev}, nil
}

func postJSON(t *testing.T, ts *httptest.Server, path string, body interface{}) (int, map[string]interface{}) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	resp, err := http.Post(ts.URL+path, "application/json", &buf)
	if err != nil {
		t.Fatalf("POST %s error: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]interface{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return resp.StatusCode, out
}

// 确定性测试服务器：返回 ts + 底层 MockStore，便于强制设备在线（避免 mock 随机状态导致 flaky）。
func newActionTestServer(t *testing.T) (*httptest.Server, *store.MockStore) {
	t.Helper()
	// 这些直连测试(无 AuthMiddleware、无 token)模拟"受信 admin 操作",显式开信任开关,
	// 使 principalFromRequest 无 token 时按 admin 解析(RV-20260605-28 后默认是 viewer)。
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	mock := store.NewMockStore()
	srv := NewServer(mock, nil, "")
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(srv)))
	t.Cleanup(ts.Close)
	return ts, mock
}

// 取第一台设备并强制置为在线（UpdateDeviceStatus 同时刷新 last_heartbeat → 派生为 online）。
func forceFirstOnline(t *testing.T, mock *store.MockStore) (id, region string) {
	t.Helper()
	// 这些旧测试只验证 RBAC/在线语义，MockStore demo 设备没有可信 platform。
	// 显式使用 audit 保留原测试意图；enforce 行为由 S2 专用 fixture 覆盖。
	t.Setenv(capability.EnvEnforcement, string(capability.EnforcementAudit))
	devs, err := mock.ListDevices(device.DeviceFilters{})
	if err != nil || len(devs) == 0 {
		t.Fatalf("mock 无设备: %v", err)
	}
	id, region = devs[0].ID, devs[0].Region
	if err := mock.UpdateDeviceStatus(id, device.StatusOnline); err != nil {
		t.Fatalf("置在线失败: %v", err)
	}
	return id, region
}

func TestRebootAPIRejectsFormerBearerAndWritesNothing(t *testing.T) {
	ts, mock := newActionTestServer(t)
	id, _ := forceFirstOnline(t, mock)
	code, out := postJSON(t, ts, "/api/v1/ops/devices/"+id+"/reboot", map[string]any{"force": true})
	if code != http.StatusUnauthorized {
		t.Fatalf("disabled legacy reboot = %d %v", code, out)
	}
	pending, err := mock.GetPendingCommands(id)
	if err != nil || len(pending) != 0 {
		t.Fatalf("legacy reboot queued %d commands: %v", len(pending), err)
	}
}

func TestFirmwareUpgradeAndCheckAPI(t *testing.T) {
	originalSupport := configuredFirmwareSupport
	t.Cleanup(func() { configuredFirmwareSupport = originalSupport })

	adapterAndTarget := firmwareSupport{
		adapters: map[string]struct{}{"windows": {}},
		targets:  map[string]string{"windows": "2.0.0"},
	}
	adapterOnly := firmwareSupport{
		adapters: map[string]struct{}{"windows": {}},
		targets:  map[string]string{},
	}
	cases := []struct {
		name    string
		dev     device.Device
		support firmwareSupport
		reason  string
		version string
	}{
		{name: "win alias", dev: firmwareTestDevice("win", "1.0.0", true), support: configuredFirmwareSupport, reason: firmwareReasonAdapterMissing},
		{name: "windows alias", dev: firmwareTestDevice("windows", "1.0.0", true), support: configuredFirmwareSupport, reason: firmwareReasonAdapterMissing},
		{name: "linux simulated", dev: firmwareTestDevice("linux", "1.0.0", true), support: configuredFirmwareSupport, reason: firmwareReasonAdapterMissing},
		{name: "android simulated", dev: firmwareTestDevice("android", "1.0.0", true), support: configuredFirmwareSupport, reason: firmwareReasonAdapterMissing},
		{name: "unknown platform", dev: firmwareTestDevice("plan9", "1.0.0", true), support: configuredFirmwareSupport, reason: firmwareReasonAdapterMissing},
		{name: "missing capability", dev: firmwareTestDevice("windows", "1.0.0", false), support: adapterAndTarget, reason: firmwareReasonCapabilityMissing},
		{name: "missing current", dev: firmwareTestDevice("windows", "", true), support: adapterAndTarget, reason: firmwareReasonCurrentUnavailable},
		{name: "legacy agent marker", dev: firmwareTestDevice("windows", "device-agent", true), support: adapterAndTarget, reason: firmwareReasonCurrentUnavailable},
		{name: "missing target", dev: firmwareTestDevice("windows", "1.0.0", true), support: adapterOnly, reason: firmwareReasonTargetUnconfigured},
		{name: "forged request cannot bypass", dev: firmwareTestDevice("win", "1.0.0", true), support: configuredFirmwareSupport, reason: firmwareReasonAdapterMissing, version: "999.0-forged"},
	}
	offlineUnsupported := firmwareTestDevice("windows", "1.0.0", true)
	offlineUnsupported.Status = device.StatusOffline
	cases = append(cases, struct {
		name    string
		dev     device.Device
		support firmwareSupport
		reason  string
		version string
	}{name: "offline unsupported remains firmware unsupported", dev: offlineUnsupported, support: configuredFirmwareSupport, reason: firmwareReasonAdapterMissing})

	for i, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			configuredFirmwareSupport = tt.support
			dev := tt.dev
			dev.ID = fmt.Sprintf("FIRMWARE-UNSUPPORTED-%d", i)
			mock := &firmwareDeviceStore{MockStore: store.NewMockStore(), dev: dev}
			t.Setenv(authTrustChannelsAsAdminEnv, "true")
			ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(mock, nil, ""))))
			defer ts.Close()

			before, _ := mock.ListCommands(device.CommandFilters{DeviceID: dev.ID})
			code, out := postJSON(t, ts, "/api/v1/ops/devices/"+dev.ID+"/firmware/upgrade", map[string]any{"version": tt.version})
			if code != http.StatusNotFound {
				t.Fatalf("unsupported upgrade got %d %v", code, out)
			}
			after, _ := mock.ListCommands(device.CommandFilters{DeviceID: dev.ID})
			if len(after) != len(before) {
				t.Fatalf("unsupported firmware 请求创建了 command: before=%d after=%d", len(before), len(after))
			}
		})
	}

	// 当前生产 registry 为空：只读 check 不得再返回全局 2.3.1 或可升级设备。
	configuredFirmwareSupport = firmwareSupport{adapters: map[string]struct{}{}, targets: map[string]string{}}
	dev := firmwareTestDevice("windows", "device-agent", false)
	dev.ID = "FIRMWARE-CHECK-WINDOWS"
	mock := &firmwareDeviceStore{MockStore: store.NewMockStore(), dev: dev}
	t.Setenv(authTrustChannelsAsAdminEnv, "true")
	ts := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(mock, nil, ""))))
	defer ts.Close()
	code, out := getJSON(t, ts, "/api/v1/ops/firmware/check")
	if code != http.StatusOK || out["total"] != float64(0) || len(out["upgradable"].([]interface{})) != 0 {
		t.Fatalf("当前空 registry 不应有可升级设备: code=%d out=%v", code, out)
	}
	unsupported := out["unsupported"].([]interface{})
	if len(unsupported) != 1 || out["unsupported_total"] != float64(1) || unsupported[0].(map[string]interface{})["reason"] != firmwareReasonAdapterMissing {
		t.Fatalf("firmware check unsupported 异常: %v", out)
	}
	if _, exists := out["latest_version"]; exists {
		t.Fatalf("不应继续返回全平台 latest_version: %v", out)
	}

	// Even a device eligible for the old catalog has no firmware write route.
	configuredFirmwareSupport = adapterAndTarget
	eligible := firmwareTestDevice("win", "1.0.0", true)
	eligible.ID = "FIRMWARE-FUTURE-ELIGIBLE"
	eligibleStore := &firmwareDeviceStore{MockStore: store.NewMockStore(), dev: eligible}
	eligibleServer := httptest.NewServer(asGlobalAdmin(SetupRouter(NewServer(eligibleStore, nil, ""))))
	defer eligibleServer.Close()
	beforeEligible, _ := eligibleStore.ListCommands(device.CommandFilters{DeviceID: eligible.ID})
	code, out = postJSON(t, eligibleServer, "/api/v1/ops/devices/"+eligible.ID+"/firmware/upgrade", map[string]any{"version": "999.0-forged"})
	if code != http.StatusNotFound {
		t.Fatalf("retired firmware route returned %d: %v", code, out)
	}
	commands, _ := eligibleStore.ListCommands(device.CommandFilters{DeviceID: eligible.ID})
	if len(commands) != len(beforeEligible) {
		t.Fatalf("retired firmware route wrote a command: before=%d after=%d", len(beforeEligible), len(commands))
	}
}

func firmwareTestDevice(platform, firmware string, capable bool) device.Device {
	features := []string{}
	if capable {
		features = append(features, firmwareCapabilityCommand)
	}
	return device.Device{
		Name:          "firmware-test",
		Status:        device.StatusOnline,
		LastHeartbeat: time.Now(),
		Platform:      platform,
		Firmware:      firmware,
		Capabilities:  device.DeviceCapability{SupportedFeatures: features},
	}
}

func TestBatchRebootAPI(t *testing.T) {
	ts, mock := newActionTestServer(t)
	id, region := forceFirstOnline(t, mock)
	before, err := mock.ListCommands(device.CommandFilters{DeviceID: id})
	if err != nil {
		t.Fatal(err)
	}
	code, out := postJSON(t, ts, "/api/v1/ops/batch/reboot", map[string]any{"region": region, "confirm": true})
	if code != http.StatusNotFound {
		t.Fatalf("retired batch reboot returned %d: %v", code, out)
	}
	after, err := mock.ListCommands(device.CommandFilters{DeviceID: id})
	if err != nil || len(after) != len(before) {
		t.Fatalf("retired batch reboot wrote commands: before=%d after=%d, %v", len(before), len(after), err)
	}
}

func TestOpsActionAuthProtected(t *testing.T) {
	t.Setenv(authIPWhitelistEnv, "")
	t.Setenv(authBasicCredentialsEnv, "ops:secret")
	handler := AuthMiddleware(SetupRouter(NewServer(store.NewMockStore(), nil, "")))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/ops/devices/DEV-001/reboot", nil)
	req.RemoteAddr = "192.168.1.10:12345"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("未授权操作端点应 401, got %d", rr.Code)
	}
}
