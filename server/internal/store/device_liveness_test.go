package store

import (
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

func TestRV20260602DeviceLivenessDerivationPGStore(t *testing.T) {
	db, fake := openFakeRateLimitDB(t)
	defer db.Close()

	now := time.Now()
	fake.devices = []device.Device{
		{
			ID:            "stale-online",
			Name:          "Stale Online",
			Type:          device.DeviceTypes[0],
			Region:        "华东",
			Address:       "addr-1",
			Status:        device.StatusOnline,
			LastHeartbeat: now.Add(-2 * time.Hour),
			Firmware:      "1.0.0",
			InstalledAt:   now.AddDate(-1, 0, 0),
		},
		{
			ID:            "fresh-online",
			Name:          "Fresh Online",
			Type:          device.DeviceTypes[0],
			Region:        "华东",
			Address:       "addr-2",
			Status:        device.StatusOnline,
			LastHeartbeat: now.Add(-10 * time.Second),
			Firmware:      "1.0.0",
			InstalledAt:   now.AddDate(-1, 0, 0),
		},
		{
			ID:            "stale-maintenance",
			Name:          "Stale Maintenance",
			Type:          device.DeviceTypes[0],
			Region:        "华东",
			Address:       "addr-3",
			Status:        device.StatusMaintenance,
			LastHeartbeat: now.Add(-2 * time.Hour),
			Firmware:      "1.0.0",
			InstalledAt:   now.AddDate(-1, 0, 0),
		},
		{
			ID:            "stale-error",
			Name:          "Stale Error",
			Type:          device.DeviceTypes[0],
			Region:        "华东",
			Address:       "addr-4",
			Status:        device.StatusError,
			LastHeartbeat: now.Add(-2 * time.Hour),
			Firmware:      "1.0.0",
			InstalledAt:   now.AddDate(-1, 0, 0),
		},
	}

	pg := NewPGStore(db)
	cases := []struct {
		id   string
		want string
	}{
		{id: "stale-online", want: device.StatusOffline},
		{id: "fresh-online", want: device.StatusOnline},
		{id: "stale-maintenance", want: device.StatusMaintenance},
		{id: "stale-error", want: device.StatusError},
	}
	for _, tc := range cases {
		t.Run("GetDevice_"+tc.id, func(t *testing.T) {
			got, err := pg.GetDevice(tc.id)
			if err != nil {
				t.Fatalf("GetDevice(%q) error = %v", tc.id, err)
			}
			if got.Status != tc.want {
				t.Fatalf("GetDevice(%q).Status = %q, want %q", tc.id, got.Status, tc.want)
			}
		})
	}

	devices, err := pg.ListDevices(device.DeviceFilters{})
	if err != nil {
		t.Fatalf("ListDevices() error = %v", err)
	}
	statusByID := map[string]string{}
	for _, d := range devices {
		statusByID[d.ID] = d.Status
	}
	for _, tc := range cases {
		if got := statusByID[tc.id]; got != tc.want {
			t.Fatalf("ListDevices()[%s].Status = %q, want %q", tc.id, got, tc.want)
		}
	}

	offlineDevices, err := pg.ListDevices(device.DeviceFilters{Status: device.StatusOffline})
	if err != nil {
		t.Fatalf("ListDevices(StatusOffline) error = %v", err)
	}
	if len(offlineDevices) != 1 || offlineDevices[0].ID != "stale-online" {
		t.Fatalf("ListDevices(StatusOffline) = %+v, want only stale-online", offlineDevices)
	}
}

func TestRV20260829TouchHeartbeatRevivesOfflineOnly(t *testing.T) {
	db, fake := openFakeRateLimitDB(t)
	defer db.Close()

	stale := time.Now().Add(-2 * time.Hour)
	fake.devices = []device.Device{
		{ID: "enrolled-offline", Status: device.StatusOffline, LastHeartbeat: stale},
		{ID: "maintenance", Status: device.StatusMaintenance, LastHeartbeat: stale},
		{ID: "error", Status: device.StatusError, LastHeartbeat: stale},
	}

	pg := NewPGStore(db)
	cases := []struct {
		id   string
		want string
	}{
		{id: "enrolled-offline", want: device.StatusOnline},
		{id: "maintenance", want: device.StatusMaintenance},
		{id: "error", want: device.StatusError},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			if err := pg.TouchLastHeartbeat(tc.id); err != nil {
				t.Fatalf("TouchLastHeartbeat(%q) error = %v", tc.id, err)
			}
			got, err := pg.GetDevice(tc.id)
			if err != nil {
				t.Fatalf("GetDevice(%q) error = %v", tc.id, err)
			}
			if got.Status != tc.want {
				t.Fatalf("GetDevice(%q).Status = %q, want %q", tc.id, got.Status, tc.want)
			}
			if time.Since(got.LastHeartbeat) > 2*time.Second {
				t.Fatalf("GetDevice(%q).LastHeartbeat = %v, want close to now", tc.id, got.LastHeartbeat)
			}
		})
	}
}

// RV-20260602-22：last_heartbeat 迁 TIMESTAMPTZ 后，判活按绝对 instant 比较，与双方 location 无关。
// 本测同时充当回归护栏：若有人重新引入 wall-clock 重建（按 now.Location() 重贴时区），
// 下面"新鲜但 db 用 UTC location 表达"的用例会被误判 offline → 失败。
func TestRV20260602DeviceLivenessUsesAbsoluteInstant(t *testing.T) {
	now := time.Date(2026, 6, 2, 22, 51, 32, 0, time.FixedZone("CST", 8*60*60))

	// 同一绝对时刻往前 10s，用 UTC location 表达（模拟 lib/pq 对 TIMESTAMPTZ 的返回）：仍应在线。
	freshUTC := now.Add(-10 * time.Second).UTC()
	fresh := device.Device{ID: "fresh-utc", Status: device.StatusOnline, LastHeartbeat: freshUTC}
	applyEffectiveDeviceStatus(&fresh, now)
	if fresh.Status != device.StatusOnline {
		t.Fatalf("fresh Status = %q, want online (绝对时刻仅差 10s)", fresh.Status)
	}

	// 绝对时刻往前 2 分钟（>90s），用 UTC location 表达：应离线。
	staleUTC := now.Add(-2 * time.Minute).UTC()
	stale := device.Device{ID: "stale-utc", Status: device.StatusOnline, LastHeartbeat: staleUTC}
	applyEffectiveDeviceStatus(&stale, now)
	if stale.Status != device.StatusOffline {
		t.Fatalf("stale Status = %q, want offline (绝对时刻差 2min)", stale.Status)
	}
}
