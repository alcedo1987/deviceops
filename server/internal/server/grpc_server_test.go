package server

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
	"google.golang.org/protobuf/proto"
)

func TestReportStatusPersistsObservabilityAndCapabilityControlsZero(t *testing.T) {
	ctx := context.Background()
	mock := store.NewMockStore()
	srv := NewDeviceGRPCServer(mock, nil)

	// 老 client 没有 heartbeat_metrics capability：0 是 unavailable，而非真实 0%。
	resp, err := srv.ReportStatus(ctx, &v1.StatusReport{DeviceId: "DEV-001", Timestamp: time.Now().UnixMilli(), Metrics: &v1.DeviceMetrics{}})
	if err != nil || !resp.Accepted {
		t.Fatalf("old client report: resp=%+v err=%v", resp, err)
	}
	latest, err := mock.GetLatestDeviceTelemetry(ctx, "DEV-001")
	if !errors.Is(err, sql.ErrNoRows) || latest != nil {
		t.Fatalf("old client metrics must not create telemetry: latest=%+v err=%v", latest, err)
	}

	if err := mock.UpdateDeviceCapabilities("DEV-001", device.DeviceCapability{SupportedFeatures: []string{
		"heartbeat_metrics", "inventory_basic", "network_info",
	}}); err != nil {
		t.Fatal(err)
	}
	reported := time.Now().Add(-time.Second).Truncate(time.Millisecond)
	resp, err = srv.ReportStatus(ctx, &v1.StatusReport{
		DeviceId: "DEV-001", Timestamp: reported.UnixMilli(), Status: "online",
		Metrics:     &v1.DeviceMetrics{},
		Inventory:   &v1.DeviceInventory{AgentVersion: "1.2.3", Platform: "win", OsArch: "amd64", Hostname: "win10-host"},
		NetworkInfo: &v1.NetworkInfo{NetType: v1.NetworkType_ETHERNET, LanIp: "192.0.2.10"},
	})
	if err != nil || !resp.Accepted {
		t.Fatalf("real report: resp=%+v err=%v", resp, err)
	}
	latest, _ = mock.GetLatestDeviceTelemetry(ctx, "DEV-001")
	if latest.CPUPercent == nil || *latest.CPUPercent != 0 || latest.UptimeSeconds == nil {
		t.Fatalf("capability-backed zero must be preserved: %+v", latest)
	}
	inv, err := mock.GetDeviceInventory(ctx, "DEV-001")
	if err != nil || inv.Hostname == nil || *inv.Hostname != "win10-host" {
		t.Fatalf("inventory=%+v err=%v", inv, err)
	}
	dev, _ := mock.GetDevice("DEV-001")
	if dev.AgentVersion != "1.2.3" || dev.Firmware == "device-agent" {
		t.Fatalf("version separation failed: %+v", dev)
	}
}

func TestObservabilityReportRequiresGroupCapabilityAndMessagePresence(t *testing.T) {
	now := time.Now()
	req := &v1.StatusReport{
		DeviceId: "DEV-001",
		Inventory: &v1.DeviceInventory{
			AgentVersion: "1.2.3", Platform: "linux", OsArch: "amd64", Hostname: "host",
		},
		Metrics: &v1.DeviceMetrics{
			CpuPercent: 0, P2PUploadBytes: 100, P2PUploadBytesCellular: 40,
		},
		NetworkInfo: &v1.NetworkInfo{NetType: v1.NetworkType_ETHERNET, LanIp: "192.0.2.10"},
	}

	without := observabilityReportFromProto(&device.Device{}, req, now)
	if without.Inventory != nil || without.Metrics != nil || without.Network != nil {
		t.Fatalf("unsupported groups must be absent: %+v", without)
	}
	if !without.P2PCountersPresent || without.P2PUpload != 100 || without.P2PCellular != 40 {
		t.Fatalf("legacy counter-only ingest must remain available: %+v", without)
	}

	dev := &device.Device{Capabilities: device.DeviceCapability{SupportedFeatures: []string{
		"inventory_basic", "heartbeat_metrics", "network_info",
	}}}
	with := observabilityReportFromProto(dev, req, now)
	if with.Inventory == nil || with.Metrics == nil || with.Network == nil {
		t.Fatalf("capability-backed messages must be preserved: %+v", with)
	}
	if with.Metrics.CPUPercent == nil || *with.Metrics.CPUPercent != 0 {
		t.Fatalf("capability-backed real zero must be preserved: %+v", with.Metrics)
	}

	empty := observabilityReportFromProto(dev, &v1.StatusReport{DeviceId: "DEV-001"}, now)
	if empty.Inventory != nil || empty.Metrics != nil || empty.Network != nil || empty.P2PCountersPresent {
		t.Fatalf("capability without message presence must not synthesize data: %+v", empty)
	}
}

func TestReportStatusCounterOnlyDoesNotCreateTelemetry(t *testing.T) {
	ctx := context.Background()
	mock := store.NewMockStore()
	srv := NewDeviceGRPCServer(mock, nil)

	for _, metrics := range []*v1.DeviceMetrics{
		{P2PUploadBytes: 100, P2PUploadBytesCellular: 100},
		nil,
		{P2PUploadBytes: 120, P2PUploadBytesCellular: 120},
	} {
		resp, err := srv.ReportStatus(ctx, &v1.StatusReport{DeviceId: "DEV-001", Metrics: metrics})
		if err != nil || !resp.GetAccepted() {
			t.Fatalf("counter report: resp=%+v err=%v", resp, err)
		}
	}
	if latest, err := mock.GetLatestDeviceTelemetry(ctx, "DEV-001"); !errors.Is(err, sql.ErrNoRows) || latest != nil {
		t.Fatalf("counter-only messages must not create telemetry: latest=%+v err=%v", latest, err)
	}
	offenders, err := mock.GetCellularUploadOffenders(ctx, nil)
	if err != nil || len(offenders) != 1 || offenders[0].Bytes != 120 {
		t.Fatalf("counter accumulation regressed: offenders=%+v err=%v", offenders, err)
	}
}

func TestReportStatusTelemetryPresenceWireRoundTrip(t *testing.T) {
	dev := &device.Device{Capabilities: device.DeviceCapability{SupportedFeatures: []string{"heartbeat_metrics"}}}
	for _, tt := range []struct {
		name     string
		presence *v1.DeviceMetricsPresence
		want     *store.DeviceTelemetrySample
	}{
		{"legacy", nil, &store.DeviceTelemetrySample{
			CPUPercent: float32Pointer(0), MemoryPercent: float32Pointer(31.5), DiskPercent: float32Pointer(22),
			NetworkRxBytes: int64Pointer(0), NetworkTxBytes: int64Pointer(960), UptimeSeconds: int32Pointer(0),
		}},
		{"android-without-cpu", &v1.DeviceMetricsPresence{
			MemoryPercent: true, DiskPercent: true, NetworkRxBytes: true, NetworkTxBytes: true, UptimeSeconds: true,
		}, &store.DeviceTelemetrySample{
			MemoryPercent: float32Pointer(31.5), DiskPercent: float32Pointer(22), NetworkRxBytes: int64Pointer(0),
			NetworkTxBytes: int64Pointer(960), UptimeSeconds: int32Pointer(0),
		}},
		{"only-measured-zero-cpu", &v1.DeviceMetricsPresence{CpuPercent: true}, &store.DeviceTelemetrySample{
			CPUPercent: float32Pointer(0),
		}},
		{"explicitly-empty", &v1.DeviceMetricsPresence{}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wire, err := proto.Marshal(&v1.StatusReport{DeviceId: "DEV-001", Metrics: &v1.DeviceMetrics{
				MemoryPercent: 31.5, DiskPercent: 22, NetworkTxBytes: 960,
				P2PUploadBytes: 100, P2PUploadBytesCellular: 7, TelemetryPresence: tt.presence,
			}})
			if err != nil {
				t.Fatal(err)
			}
			req := new(v1.StatusReport)
			if err := proto.Unmarshal(wire, req); err != nil {
				t.Fatal(err)
			}
			got := observabilityReportFromProto(dev, req, time.Now())
			if !reflect.DeepEqual(got.Metrics, tt.want) {
				t.Fatalf("metrics = %+v, want %+v", got.Metrics, tt.want)
			}
			if !got.P2PCountersPresent || got.P2PUpload != 100 || got.P2PCellular != 7 {
				t.Fatalf("P2P counters changed: %+v", got)
			}
		})
	}
}

func TestReportReleaseStatusCountsUnspecifiedCompletionPath(t *testing.T) {
	s := NewDeviceGRPCServer(store.NewMockStore(), NewConnectionManager())
	before := releaseCompletionPathUnspecifiedReports.Load()

	resp, err := s.ReportReleaseStatus(context.Background(), &v1.ReleaseStatusRequest{
		DeviceId:       "",
		BatchId:        "batch-1",
		Status:         v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADED,
		CompletionPath: v1.CompletionPath_COMPLETION_PATH_UNSPECIFIED,
	})
	if err != nil {
		t.Fatalf("invalid ReportReleaseStatus error = %v", err)
	}
	if resp == nil || resp.Accepted {
		t.Fatalf("invalid ReportReleaseStatus response = %#v, want rejected", resp)
	}
	if got := releaseCompletionPathUnspecifiedReports.Load() - before; got != 0 {
		t.Fatalf("invalid UNSPECIFIED counter delta = %d, want 0", got)
	}

	resp, err = s.ReportReleaseStatus(context.Background(), &v1.ReleaseStatusRequest{
		DeviceId:        "device-1",
		BatchId:         "batch-1",
		Status:          v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADED,
		CompletionPath:  v1.CompletionPath_COMPLETION_PATH_UNSPECIFIED,
		DownloadedBytes: 1024,
	})
	if err != nil {
		t.Fatalf("ReportReleaseStatus error = %v", err)
	}
	if resp == nil {
		t.Fatal("ReportReleaseStatus response is nil")
	}
	if got := releaseCompletionPathUnspecifiedReports.Load() - before; got != 1 {
		t.Fatalf("UNSPECIFIED counter delta = %d, want 1", got)
	}
}

func TestReportReleaseStatusPersistsP2PExactBytes(t *testing.T) {
	fake := &releaseStatusCaptureStore{
		MockStore: store.NewMockStore(),
		batch: &store.ReleaseBatch{
			BatchID: "batch-p2p",
			TaskID:  "task-p2p",
		},
	}
	s := NewDeviceGRPCServer(fake, NewConnectionManager())

	resp, err := s.ReportReleaseStatus(context.Background(), &v1.ReleaseStatusRequest{
		DeviceId:        "device-p2p",
		BatchId:         "batch-p2p",
		Status:          v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADED,
		DownloadedBytes: 1024,
		CompletionPath:  v1.CompletionPath_P2P_PRIMARY,
		PeerBytes:       700,
		WebSeedBytes:    324,
	})
	if err != nil {
		t.Fatalf("ReportReleaseStatus() error = %v", err)
	}
	if resp == nil || !resp.Accepted {
		t.Fatalf("ReportReleaseStatus() response = %#v, want accepted", resp)
	}
	if fake.updated == nil {
		t.Fatal("UpdateReleaseBatchDevice() was not called")
	}
	if fake.updated.PeerBytes != 700 {
		t.Fatalf("PeerBytes = %d, want 700", fake.updated.PeerBytes)
	}
	if fake.updated.WebSeedBytes != 324 {
		t.Fatalf("WebSeedBytes = %d, want 324", fake.updated.WebSeedBytes)
	}
}

func TestReportReleaseStatusMaterializesNeedsAttended(t *testing.T) {
	fake := &releaseStatusCaptureStore{
		MockStore: store.NewMockStore(),
		batch:     &store.ReleaseBatch{BatchID: "batch-na", TaskID: "task-na"},
	}
	s := NewDeviceGRPCServer(fake, NewConnectionManager())

	resp, err := s.ReportReleaseStatus(context.Background(), &v1.ReleaseStatusRequest{
		DeviceId:     "device-na",
		BatchId:      "batch-na",
		Status:       v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALL_FAILED,
		ErrorCode:    v1.ReleaseErrorCode_RELEASE_ERROR_CODE_BUSINESS_ERROR,
		ErrorMessage: "NEEDS_ATTENDED: silent install timed out after 120s package=C:\\DeviceAgent\\downloads\\file-1",
	})
	if err != nil {
		t.Fatalf("ReportReleaseStatus() error = %v", err)
	}
	if resp == nil || !resp.Accepted {
		t.Fatalf("ReportReleaseStatus() response = %#v, want accepted", resp)
	}
	if fake.updated == nil {
		t.Fatal("UpdateReleaseBatchDevice() was not called")
	}
	// 物化为独立子态 needs_attended,而非 install_failed —— 灰度/重试都不会把它当已装或失败。
	if fake.updated.Status != store.ReleaseDeviceStatusNeedsAttended {
		t.Fatalf("Status = %q, want %q", fake.updated.Status, store.ReleaseDeviceStatusNeedsAttended)
	}
	// 净化后的 reason 落 error_message(去掉 sentinel 前缀)。
	if fake.updated.ErrorMessage != "silent install timed out after 120s package=C:\\DeviceAgent\\downloads\\file-1" {
		t.Fatalf("ErrorMessage = %q, want cleaned reason", fake.updated.ErrorMessage)
	}
	// 非终态失败:不打 failed_at。
	if fake.updated.FailedAt != nil {
		t.Fatalf("FailedAt = %v, want nil for needs_attended", fake.updated.FailedAt)
	}
}

func TestReportReleaseStatusInstallFailedNotMaterialized(t *testing.T) {
	fake := &releaseStatusCaptureStore{
		MockStore: store.NewMockStore(),
		batch:     &store.ReleaseBatch{BatchID: "batch-fail", TaskID: "task-fail"},
	}
	s := NewDeviceGRPCServer(fake, NewConnectionManager())

	resp, err := s.ReportReleaseStatus(context.Background(), &v1.ReleaseStatusRequest{
		DeviceId:     "device-fail",
		BatchId:      "batch-fail",
		Status:       v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALL_FAILED,
		ErrorCode:    v1.ReleaseErrorCode_RELEASE_ERROR_CODE_INSTALL_ERROR,
		ErrorMessage: "installer exit code 5 not in success codes: 0,3010",
	})
	if err != nil {
		t.Fatalf("ReportReleaseStatus() error = %v", err)
	}
	if resp == nil || !resp.Accepted {
		t.Fatalf("ReportReleaseStatus() response = %#v, want accepted", resp)
	}
	if fake.updated == nil {
		t.Fatal("UpdateReleaseBatchDevice() was not called")
	}
	// 普通 INSTALL_FAILED 不受 sentinel 逻辑影响:仍是 install_failed + 原 error_message + failed_at。
	if fake.updated.Status != "install_failed" {
		t.Fatalf("Status = %q, want install_failed", fake.updated.Status)
	}
	if fake.updated.ErrorMessage != "installer exit code 5 not in success codes: 0,3010" {
		t.Fatalf("ErrorMessage = %q, want unchanged", fake.updated.ErrorMessage)
	}
	if fake.updated.FailedAt == nil {
		t.Fatal("FailedAt = nil, want set for normal install_failed")
	}
}

func TestRV20260602HeartbeatRefreshesLastHeartbeatOnly(t *testing.T) {
	initialHeartbeat := time.Now().Add(-2 * time.Hour)
	fake := &heartbeatTouchStore{
		MockStore: store.NewMockStore(),
		dev: device.Device{
			ID:            "heartbeat-device",
			Name:          "Heartbeat Device",
			Status:        device.StatusMaintenance,
			LastHeartbeat: initialHeartbeat,
		},
	}
	s := NewDeviceGRPCServer(fake, NewConnectionManager())

	resp, err := s.Heartbeat(context.Background(), &v1.HeartbeatRequest{DeviceId: fake.dev.ID})
	if err != nil {
		t.Fatalf("Heartbeat() error = %v", err)
	}
	if resp == nil {
		t.Fatal("Heartbeat() response is nil")
	}

	got, err := fake.GetDevice(fake.dev.ID)
	if err != nil {
		t.Fatalf("GetDevice() after Heartbeat error = %v", err)
	}
	if !got.LastHeartbeat.After(initialHeartbeat) {
		t.Fatalf("LastHeartbeat = %v, want after %v", got.LastHeartbeat, initialHeartbeat)
	}
	if time.Since(got.LastHeartbeat) > 2*time.Second {
		t.Fatalf("LastHeartbeat = %v, want close to now", got.LastHeartbeat)
	}
	if got.Status != device.StatusMaintenance {
		t.Fatalf("Status = %q, want unchanged %q", got.Status, device.StatusMaintenance)
	}
}

func TestReportStatusPersistsNetworkInfo(t *testing.T) {
	mock := store.NewMockStore()
	if err := mock.UpdateDeviceCapabilities("DEV-001", device.DeviceCapability{SupportedFeatures: []string{"network_info"}}); err != nil {
		t.Fatal(err)
	}
	s := NewDeviceGRPCServer(mock, NewConnectionManager())

	resp, err := s.ReportStatus(context.Background(), &v1.StatusReport{
		DeviceId:        "DEV-001",
		Status:          device.StatusOnline,
		FirmwareVersion: "v1.0.0",
		NetworkInfo: &v1.NetworkInfo{
			GatewayMac: "aa:bb:cc:dd:ee:ff",
			Bssid:      "11:22:33:44:55:66",
			LanIp:      "192.168.1.23",
			LanCidr:    "192.168.1.0/24",
			PublicIp:   "203.0.113.7",
			NetType:    v1.NetworkType_WIFI,
			IsMetered:  false,
			IsRoaming:  false,
		},
	})
	if err != nil {
		t.Fatalf("ReportStatus() error = %v", err)
	}
	if resp == nil || !resp.Accepted {
		t.Fatalf("ReportStatus() response = %#v, want accepted", resp)
	}
	info, err := s.store.GetDeviceNetworkInfo(context.Background(), "DEV-001")
	if err != nil {
		t.Fatalf("GetDeviceNetworkInfo() error = %v", err)
	}
	if info.GatewayMAC != "aa:bb:cc:dd:ee:ff" || info.BSSID != "11:22:33:44:55:66" ||
		info.LANIP != "192.168.1.23" || info.LANCIDR != "192.168.1.0/24" ||
		info.PublicIP != "203.0.113.7" || info.NetType != "WIFI" {
		t.Fatalf("unexpected network info: %+v", info)
	}
}

type heartbeatTouchStore struct {
	*store.MockStore
	dev device.Device
}

type releaseStatusCaptureStore struct {
	*store.MockStore
	batch   *store.ReleaseBatch
	updated *store.ReleaseBatchDevice
}

func (s *releaseStatusCaptureStore) UpdateReleaseBatchDevice(d *store.ReleaseBatchDevice) error {
	cp := *d
	s.updated = &cp
	return nil
}

func (s *releaseStatusCaptureStore) ApplyReleaseStatusReport(_ context.Context, d *store.ReleaseBatchDevice, _ store.ReleaseAttendanceEvidence) (bool, error) {
	err := s.UpdateReleaseBatchDevice(d)
	return err == nil, err
}

func (s *releaseStatusCaptureStore) GetReleaseBatchByID(batchID string) (*store.ReleaseBatch, error) {
	if s.batch != nil && s.batch.BatchID == batchID {
		return s.batch, nil
	}
	return s.MockStore.GetReleaseBatchByID(batchID)
}

func (s *releaseStatusCaptureStore) RecalcReleaseBatchStats(batchID string) error {
	return nil
}

func (s *releaseStatusCaptureStore) RecalcReleaseTaskStats(taskID string) error {
	return nil
}

func (s *heartbeatTouchStore) GetDevice(id string) (*device.Device, error) {
	if id == s.dev.ID {
		d := s.dev
		return &d, nil
	}
	return s.MockStore.GetDevice(id)
}

func (s *heartbeatTouchStore) TouchLastHeartbeat(id string) error {
	if id == s.dev.ID {
		s.dev.LastHeartbeat = time.Now()
		return nil
	}
	return s.MockStore.TouchLastHeartbeat(id)
}

// 蜂窝上传守门(ADR-20260612-01):StatusReport.Metrics 的 P2P 上传分桶必须落库,
// 且按增量法累计(重启回卷安全)。
func TestReportStatusAccumulatesP2PUpload(t *testing.T) {
	ms := store.NewMockStore()
	s := NewDeviceGRPCServer(ms, NewConnectionManager())

	report := func(total, cell int64) {
		t.Helper()
		resp, err := s.ReportStatus(context.Background(), &v1.StatusReport{
			DeviceId: "DEV-001",
			Status:   device.StatusOnline,
			Metrics:  &v1.DeviceMetrics{P2PUploadBytes: total, P2PUploadBytesCellular: cell},
		})
		if err != nil || !resp.Accepted {
			t.Fatalf("ReportStatus err=%v accepted=%v", err, resp.GetAccepted())
		}
	}

	report(1000, 0)  // WiFi 期上传:蜂窝桶不动
	report(1500, 40) // 蜂窝期出现 40 字节上传(违例)
	report(100, 10)  // 设备重启回卷:增量 = 上报值

	offenders, err := ms.GetCellularUploadOffenders(context.Background(), nil)
	if err != nil {
		t.Fatalf("offenders err = %v", err)
	}
	if len(offenders) != 1 || offenders[0].DeviceID != "DEV-001" || offenders[0].Bytes != 50 {
		t.Fatalf("offenders = %+v, want DEV-001/50(40+10)", offenders)
	}
}

func TestReportStatusMissingMetricsPreservesP2PBaseline(t *testing.T) {
	ms := store.NewMockStore()
	s := NewDeviceGRPCServer(ms, NewConnectionManager())
	report := func(metrics *v1.DeviceMetrics) {
		t.Helper()
		resp, err := s.ReportStatus(context.Background(), &v1.StatusReport{
			DeviceId: "DEV-001", Status: device.StatusOnline, Metrics: metrics,
		})
		if err != nil || !resp.GetAccepted() {
			t.Fatalf("ReportStatus err=%v accepted=%v", err, resp.GetAccepted())
		}
	}

	report(&v1.DeviceMetrics{P2PUploadBytes: 100, P2PUploadBytesCellular: 100})
	report(nil)
	report(&v1.DeviceMetrics{P2PUploadBytes: 120, P2PUploadBytesCellular: 120})
	offenders, err := ms.GetCellularUploadOffenders(context.Background(), nil)
	if err != nil || len(offenders) != 1 || offenders[0].Bytes != 120 {
		t.Fatalf("offenders=%+v err=%v, want accumulated 120", offenders, err)
	}
}
