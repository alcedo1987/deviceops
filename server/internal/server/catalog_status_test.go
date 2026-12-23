package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

type platformStatusStore struct {
	store.Store
	devices []device.Device
	reads   int
}

func (s *platformStatusStore) ListDevices(device.DeviceFilters) ([]device.Device, error) {
	s.reads++
	return s.devices, nil
}

func TestCatalogOnlineStatusGroupedByPlatform(t *testing.T) {
	f, handler, token := stage3Fixture(t, false, false)
	cookies := stage3Cookies(t, f.store)
	snapshot := &platformStatusStore{Store: f.srv.store, devices: []device.Device{
		{ID: dashboardReleaseDeviceA, Status: device.StatusOnline, Platform: " WIN "},
		{ID: dashboardReleaseDeviceB, Status: device.StatusOnline, Platform: "And"},
		{ID: "online-linux", Status: device.StatusOnline, Platform: "LINUX"},
		{ID: "online-mac", Status: device.StatusOnline, Platform: "Darwin"},
		{ID: "online-unreported", Status: device.StatusOnline},
		{ID: "online-unsupported", Status: device.StatusOnline, Platform: "ios"},
		{ID: "offline-android", Status: device.StatusOffline, Platform: "android"},
		{ID: "error-linux", Status: device.StatusError, Platform: "linux"},
		{ID: "maintenance-mac", Status: device.StatusMaintenance, Platform: "macos"},
	}}
	f.srv.store = snapshot
	catalog := consoleCatalogPrefix + "status"
	for _, tc := range []struct {
		name, path, role                           string
		want                                       int
		total, online, offline, fault, maintenance int
		byPlatform                                 map[string]int
	}{
		{
			name: "global viewer grouping", path: catalog + "?group_by=platform", role: "viewer", want: 200,
			total: 9, online: 6, offline: 1, fault: 1, maintenance: 1,
			byPlatform: map[string]int{"windows": 1, "android": 1, "linux": 1, "macos": 1, "unknown": 2},
		},
		{
			name: "scoped grouping", path: catalog + "?group_by=platform", role: "scoped", want: 200,
			total: 1, online: 1,
			byPlatform: map[string]int{"windows": 1, "android": 0, "linux": 0, "macos": 0, "unknown": 0},
		},
		{name: "ungrouped catalog", path: catalog, role: "scoped", want: 200, total: 1, online: 1},
		{name: "unsupported grouping", path: catalog + "?group_by=other", role: "scoped", want: 200, total: 1, online: 1},
		{
			name: "legacy monitor", path: "/api/v1/ops/monitor/status?group_by=platform", want: 200,
			total: 9, online: 6, offline: 1, fault: 1, maintenance: 1,
		},
		{name: "no scope", path: catalog + "?group_by=platform", role: "empty", want: 403},
		{name: "expired", path: catalog + "?group_by=platform", role: "expired", want: 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := dashboardReleaseRequest(http.MethodGet, tc.path, "", cookies[tc.role])
			if tc.role == "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			before := snapshot.reads
			w := fileACLSend(handler, req)
			p001Status(t, w, tc.want)
			if strings.HasPrefix(tc.path, catalog) && w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("cacheable catalog status: %v", w.Header())
			}
			if tc.want != 200 {
				if snapshot.reads != before || strings.Contains(w.Body.String(), `"online_by_platform"`) {
					t.Fatalf("denied request reached device statistics: %s", w.Body)
				}
				return
			}
			if snapshot.reads != before+1 {
				t.Fatalf("expected one device snapshot, read %d", snapshot.reads-before)
			}
			var result struct {
				Total, Online, Offline, Error, Maintenance int
				OnlineByPlatform                           map[string]int `json:"online_by_platform"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatalf("decode catalog status: %v", err)
			}
			if result.Total != tc.total || result.Online != tc.online || result.Offline != tc.offline ||
				result.Error != tc.fault || result.Maintenance != tc.maintenance || !maps.Equal(result.OnlineByPlatform, tc.byPlatform) {
				t.Fatalf("unexpected catalog status: %s", w.Body)
			}
			if tc.byPlatform == nil && strings.Contains(w.Body.String(), `"online_by_platform"`) {
				t.Fatalf("ungrouped response included a platform field: %s", w.Body)
			}
		})
	}
}
