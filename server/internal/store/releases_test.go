package store

import (
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/device"
)

func TestGetDeviceBatchesPGStore(t *testing.T) {
	db, fake := openFakeRateLimitDB(t)
	defer db.Close()
	store := NewPGStore(db)
	now := time.Date(2026, 5, 22, 13, 0, 0, 0, time.UTC)
	fake.batchDevices = []ReleaseBatchDevice{
		{ID: 1, BatchID: "batch-old", DeviceID: "device-1", FileID: "file-1", Status: "installed", CreatedAt: now.Add(-4 * time.Hour), UpdatedAt: now.Add(-3 * time.Hour)},
		{ID: 2, BatchID: "batch-other", DeviceID: "device-2", FileID: "file-2", Status: "downloaded", CreatedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-2 * time.Hour)},
		{ID: 3, BatchID: "batch-new", DeviceID: "device-1", FileID: "file-3", Status: "downloading", CreatedAt: now.Add(-1 * time.Hour), UpdatedAt: now.Add(-1 * time.Hour)},
	}

	got, err := store.GetDeviceBatches("device-1")
	if err != nil {
		t.Fatalf("GetDeviceBatches() error = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("GetDeviceBatches() len = %d, want 2", len(got))
	}
	if got[0].BatchID != "batch-new" || got[1].BatchID != "batch-old" {
		t.Fatalf("GetDeviceBatches() order = [%s,%s], want [batch-new,batch-old]",
			got[0].BatchID, got[1].BatchID)
	}
}

func TestGetDeviceBatchesMockStore(t *testing.T) {
	store := NewMockStore()
	now := time.Date(2026, 5, 22, 13, 0, 0, 0, time.UTC)
	store.batchDevices = []ReleaseBatchDevice{
		{BatchID: "batch-old", DeviceID: "device-1", UpdatedAt: now.Add(-3 * time.Hour)},
		{BatchID: "batch-other", DeviceID: "device-2", UpdatedAt: now.Add(-2 * time.Hour)},
		{BatchID: "batch-new", DeviceID: "device-1", UpdatedAt: now.Add(-1 * time.Hour)},
	}

	got, err := store.GetDeviceBatches("device-1")
	if err != nil {
		t.Fatalf("MockStore.GetDeviceBatches() error = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("MockStore.GetDeviceBatches() len = %d, want 2", len(got))
	}
	if got[0].BatchID != "batch-new" || got[1].BatchID != "batch-old" {
		t.Fatalf("MockStore.GetDeviceBatches() order = [%s,%s], want [batch-new,batch-old]",
			got[0].BatchID, got[1].BatchID)
	}
}

func TestUpdateReleaseBatchDevice_CompletionPathSticky(t *testing.T) {
	db, fake := openFakeRateLimitDB(t)
	defer db.Close()
	store := NewPGStore(db)

	now := time.Date(2026, 5, 27, 12, 0, 0, 0, time.UTC)
	batchID := "batch-sticky"
	deviceID := "test-lifecycle"
	fake.devices = []device.Device{{ID: deviceID}}
	fake.batchDevices = []ReleaseBatchDevice{{
		ID:        1,
		BatchID:   batchID,
		DeviceID:  deviceID,
		FileID:    "file-sticky",
		Status:    "pending",
		CreatedAt: now,
		UpdatedAt: now,
	}}

	steps := []ReleaseBatchDevice{
		{BatchID: batchID, DeviceID: deviceID, Status: "downloading", DownloadedBytes: 128},
		{BatchID: batchID, DeviceID: deviceID, Status: "downloaded", DownloadedBytes: 1024, CompletionPath: "P2P_PRIMARY", PeerBytes: 700, WebSeedBytes: 324},
		{BatchID: batchID, DeviceID: deviceID, Status: "installing", DownloadedBytes: 1024},
		{BatchID: batchID, DeviceID: deviceID, Status: "installed", DownloadedBytes: 1024},
	}

	for _, step := range steps {
		if err := store.UpdateReleaseBatchDevice(&step); err != nil {
			t.Fatalf("UpdateReleaseBatchDevice(%s) error = %v", step.Status, err)
		}
	}

	if got := fake.batchDevices[0].CompletionPath; got != "P2P_PRIMARY" {
		t.Fatalf("completion path after lifecycle = %q, want P2P_PRIMARY", got)
	}
	if got := fake.batchDevices[0].PeerBytes; got != 700 {
		t.Fatalf("peer bytes after lifecycle = %d, want 700", got)
	}
	if got := fake.batchDevices[0].WebSeedBytes; got != 324 {
		t.Fatalf("web seed bytes after lifecycle = %d, want 324", got)
	}
}

func TestUpdateReleaseBatchDevice_MilestoneTimestampsSticky(t *testing.T) {
	db, fake := openFakeRateLimitDB(t)
	defer db.Close()
	store := NewPGStore(db)

	now := time.Date(2026, 5, 30, 12, 0, 0, 0, time.UTC)
	batchID := "batch-milestones"
	deviceID := "device-milestones"
	fake.devices = []device.Device{{ID: deviceID}}
	fake.batchDevices = []ReleaseBatchDevice{{
		ID:        1,
		BatchID:   batchID,
		DeviceID:  deviceID,
		FileID:    "file-milestones",
		Status:    "pending",
		CreatedAt: now,
		UpdatedAt: now,
	}}

	readyAt := now.Add(time.Minute)
	downloadingAt := now.Add(2 * time.Minute)
	downloadedAt := now.Add(3 * time.Minute)
	installingAt := now.Add(4 * time.Minute)
	installedAt := now.Add(5 * time.Minute)
	laterDownloadingAt := now.Add(time.Hour)
	firstFailedAt := now.Add(6 * time.Minute)
	latestFailedAt := now.Add(7 * time.Minute)

	steps := []ReleaseBatchDevice{
		{BatchID: batchID, DeviceID: deviceID, Status: "ready", ReadyAt: &readyAt},
		{BatchID: batchID, DeviceID: deviceID, Status: "downloading", DownloadingAt: &downloadingAt},
		{BatchID: batchID, DeviceID: deviceID, Status: "downloaded", DownloadedAt: &downloadedAt, CompletionPath: "P2P_PRIMARY"},
		{BatchID: batchID, DeviceID: deviceID, Status: "installing", InstallingAt: &installingAt},
		{BatchID: batchID, DeviceID: deviceID, Status: "installed", InstalledAt: &installedAt},
		{BatchID: batchID, DeviceID: deviceID, Status: "downloading", DownloadingAt: &laterDownloadingAt},
		{BatchID: batchID, DeviceID: deviceID, Status: "download_failed", FailedAt: &firstFailedAt},
		{BatchID: batchID, DeviceID: deviceID, Status: "retrying", FailedAt: &latestFailedAt},
	}

	for _, step := range steps {
		if err := store.UpdateReleaseBatchDevice(&step); err != nil {
			t.Fatalf("UpdateReleaseBatchDevice(%s) error = %v", step.Status, err)
		}
	}

	got := fake.batchDevices[0]
	requireTimeEqual(t, "ready_at", got.ReadyAt, readyAt)
	requireTimeEqual(t, "downloading_at", got.DownloadingAt, downloadingAt)
	requireTimeEqual(t, "downloaded_at", got.DownloadedAt, downloadedAt)
	requireTimeEqual(t, "installing_at", got.InstallingAt, installingAt)
	requireTimeEqual(t, "installed_at", got.InstalledAt, installedAt)
	requireTimeEqual(t, "failed_at", got.FailedAt, latestFailedAt)
	if got.CompletionPath != "P2P_PRIMARY" {
		t.Fatalf("completion path = %q, want P2P_PRIMARY", got.CompletionPath)
	}
}

func TestUpdateReleaseBatchDeviceStatus_MilestoneTimestampsSticky(t *testing.T) {
	db, fake := openFakeRateLimitDB(t)
	defer db.Close()
	store := NewPGStore(db)

	now := time.Date(2026, 5, 30, 12, 0, 0, 0, time.UTC)
	batchID := "batch-status-milestones"
	deviceID := "device-status-milestones"
	fake.devices = []device.Device{{ID: deviceID}}
	fake.batchDevices = []ReleaseBatchDevice{{
		ID:        1,
		BatchID:   batchID,
		DeviceID:  deviceID,
		FileID:    "file-status-milestones",
		Status:    "pending",
		CreatedAt: now,
		UpdatedAt: now,
	}}

	if err := store.UpdateReleaseBatchDeviceStatus(deviceID, batchID, v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_READY); err != nil {
		t.Fatalf("ready status update error = %v", err)
	}
	firstReady := *fake.batchDevices[0].ReadyAt
	time.Sleep(time.Millisecond)
	if err := store.UpdateReleaseBatchDeviceStatus(deviceID, batchID, v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_READY); err != nil {
		t.Fatalf("repeat ready status update error = %v", err)
	}
	requireTimeEqual(t, "ready_at", fake.batchDevices[0].ReadyAt, firstReady)

	if err := store.UpdateReleaseBatchDeviceStatus(deviceID, batchID, v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADING); err != nil {
		t.Fatalf("downloading status update error = %v", err)
	}
	firstDownloading := *fake.batchDevices[0].DownloadingAt
	time.Sleep(time.Millisecond)
	if err := store.UpdateReleaseBatchDeviceStatus(deviceID, batchID, v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADING); err != nil {
		t.Fatalf("repeat downloading status update error = %v", err)
	}
	requireTimeEqual(t, "downloading_at", fake.batchDevices[0].DownloadingAt, firstDownloading)

	if err := store.UpdateReleaseBatchDeviceStatus(deviceID, batchID, v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOAD_FAILED); err != nil {
		t.Fatalf("download failed status update error = %v", err)
	}
	firstFailed := *fake.batchDevices[0].FailedAt
	time.Sleep(time.Millisecond)
	if err := store.UpdateReleaseBatchDeviceStatus(deviceID, batchID, v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_RETRYING); err != nil {
		t.Fatalf("retrying status update error = %v", err)
	}
	if !fake.batchDevices[0].FailedAt.After(firstFailed) {
		t.Fatalf("failed_at = %v, want after %v", fake.batchDevices[0].FailedAt, firstFailed)
	}
}

func requireTimeEqual(t *testing.T, name string, got *time.Time, want time.Time) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s = nil, want %v", name, want)
	}
	if !got.Equal(want) {
		t.Fatalf("%s = %v, want %v", name, *got, want)
	}
}

func TestGetDeviceErrorRatePGStoreUsesRecentActivityWindow(t *testing.T) {
	db, fake := openFakeRateLimitDB(t)
	defer db.Close()
	store := NewPGStore(db)
	now := time.Now()
	oldFailure := now.Add(-24 * time.Hour)
	recentFailure := now.Add(-time.Minute)
	fake.batchDevices = []ReleaseBatchDevice{
		{BatchID: "batch-old-1", DeviceID: "device-1", Status: "download_failed", FailedAt: &oldFailure, UpdatedAt: oldFailure},
		{BatchID: "batch-old-2", DeviceID: "device-1", Status: "installed", UpdatedAt: now.Add(-23 * time.Hour)},
		{BatchID: "batch-new-1", DeviceID: "device-1", Status: "download_failed", FailedAt: &recentFailure, UpdatedAt: recentFailure},
		{BatchID: "batch-new-2", DeviceID: "device-1", Status: "installed", UpdatedAt: now.Add(-30 * time.Second)},
	}

	got, err := store.GetDeviceErrorRate("device-1", 5*time.Minute)
	if err != nil {
		t.Fatalf("GetDeviceErrorRate() error = %v", err)
	}
	if got != 0.5 {
		t.Fatalf("GetDeviceErrorRate() = %.2f, want 0.50", got)
	}
}
