package store

import (
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

func TestMockStoreDeviceSnapshotIsolation(t *testing.T) {
	const id = "mock-device"
	st := &MockStore{devices: []device.Device{{ID: id}}}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	initial, err := st.GetDevice(id)
	check(err)
	if initial.Capabilities.SupportedFeatures != nil || initial.CapabilitiesReceivedAt != nil {
		t.Fatal("unreported capabilities must remain unknown")
	}
	check(st.UpdateDeviceCapabilities(id, device.DeviceCapability{SupportedFeatures: []string{}}))
	empty, err := st.GetDevice(id)
	check(err)
	if empty.Capabilities.SupportedFeatures == nil || len(empty.Capabilities.SupportedFeatures) != 0 {
		t.Fatal("an explicitly empty feature list must be preserved")
	}

	features := []string{"inventory_basic"}
	check(st.UpdateDeviceCapabilities(id, device.DeviceCapability{SupportedFeatures: features}))
	features[0] = "mutated input"
	first, err := st.GetDevice(id)
	check(err)
	if first.CapabilitiesReceivedAt == nil || first.Capabilities.SupportedFeatures[0] != "inventory_basic" {
		t.Fatalf("input slice changed stored capabilities: %+v", first.Capabilities)
	}
	stamp := *first.CapabilitiesReceivedAt
	first.Capabilities.SupportedFeatures[0] = "mutated GetDevice result"
	*first.CapabilitiesReceivedAt = time.Time{}
	first.Status = device.StatusMaintenance

	list, err := st.ListDevices(device.DeviceFilters{})
	check(err)
	if len(list) != 1 || list[0].Capabilities.SupportedFeatures[0] != "inventory_basic" ||
		list[0].CapabilitiesReceivedAt == nil || !list[0].CapabilitiesReceivedAt.Equal(stamp) || list[0].Status != "" {
		t.Fatal("GetDevice result changed the stored device")
	}
	list[0].Capabilities.SupportedFeatures[0] = "mutated ListDevices result"
	*list[0].CapabilitiesReceivedAt = time.Time{}

	saved, err := st.GetDevice(id)
	check(err)
	if saved.Capabilities.SupportedFeatures[0] != "inventory_basic" ||
		saved.CapabilitiesReceivedAt == nil || !saved.CapabilitiesReceivedAt.Equal(stamp) {
		t.Fatal("ListDevices result changed the stored device")
	}
	check(st.UpdateDeviceCapabilities(id, device.DeviceCapability{SupportedFeatures: []string{"new"}}))
	if saved.Capabilities.SupportedFeatures[0] != "inventory_basic" || !saved.CapabilitiesReceivedAt.Equal(stamp) {
		t.Fatal("later capability update changed an earlier snapshot")
	}
}

func TestMockStoreDeviceHeartbeatStatus(t *testing.T) {
	for _, tc := range []struct{ name, status, before, after string }{
		{"stale-online", device.StatusOnline, device.StatusOffline, device.StatusOnline},
		{"offline", device.StatusOffline, device.StatusOffline, device.StatusOnline},
		{"maintenance", device.StatusMaintenance, device.StatusMaintenance, device.StatusMaintenance},
		{"error", device.StatusError, device.StatusError, device.StatusError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			last := time.Now().Add(-2 * DeviceLivenessTimeout)
			st := &MockStore{devices: []device.Device{{ID: "mock-device", Status: tc.status, LastHeartbeat: last}}}
			before, err := st.GetDevice("mock-device")
			if err != nil || before.Status != tc.before || !before.LastHeartbeat.Equal(last) {
				t.Fatalf("before heartbeat: device=%+v error=%v", before, err)
			}
			if err := st.TouchLastHeartbeat("mock-device"); err != nil {
				t.Fatal(err)
			}
			after, err := st.GetDevice("mock-device")
			if err != nil || after.Status != tc.after || !after.LastHeartbeat.After(last) {
				t.Fatalf("after heartbeat: device=%+v error=%v", after, err)
			}
			if before.Status != tc.before || !before.LastHeartbeat.Equal(last) {
				t.Fatal("heartbeat changed an earlier snapshot")
			}
		})
	}
}
