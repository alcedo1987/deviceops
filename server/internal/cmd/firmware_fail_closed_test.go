package cmd

import (
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestFirmwareCLIWritePathsFailClosedWithoutCommands(t *testing.T) {
	oldStore := Store
	oldUpgradeVersion := firmwareUpgradeVersion
	oldBatchRegion := batchFirmwareRegion
	oldBatchVersion := batchFirmwareVersion
	oldBatchConfirm := batchFirmwareConfirm
	t.Cleanup(func() {
		Store = oldStore
		firmwareUpgradeVersion = oldUpgradeVersion
		batchFirmwareRegion = oldBatchRegion
		batchFirmwareVersion = oldBatchVersion
		batchFirmwareConfirm = oldBatchConfirm
	})

	mock := store.NewMockStore()
	Store = mock
	devices, err := mock.ListDevices(device.DeviceFilters{})
	if err != nil || len(devices) == 0 {
		t.Fatalf("mock devices: %v", err)
	}
	dev := devices[0]
	if err := mock.UpdateDeviceStatus(dev.ID, device.StatusOnline); err != nil {
		t.Fatalf("UpdateDeviceStatus: %v", err)
	}

	beforeSingle := commandCountForDevice(t, mock, dev.ID)
	firmwareUpgradeVersion = "999.0-forged"
	if err := firmwareUpgradeCmd.RunE(firmwareUpgradeCmd, []string{dev.ID}); err == nil {
		t.Fatal("retired firmware command accepted")
	}
	if after := commandCountForDevice(t, mock, dev.ID); after != beforeSingle {
		t.Fatalf("firmware upgrade CLI created command: before=%d after=%d", beforeSingle, after)
	}

	regionDevices, err := mock.ListDevices(device.DeviceFilters{Region: dev.Region})
	if err != nil || len(regionDevices) == 0 {
		t.Fatalf("region devices: %v", err)
	}
	beforeBatch := make(map[string]int, len(regionDevices))
	for _, candidate := range regionDevices {
		beforeBatch[candidate.ID] = commandCountForDevice(t, mock, candidate.ID)
	}
	batchFirmwareRegion = dev.Region
	batchFirmwareVersion = "999.0-forged"
	batchFirmwareConfirm = true
	if err := batchFirmwareCmd.RunE(batchFirmwareCmd, nil); err == nil {
		t.Fatal("retired batch firmware command accepted")
	}
	for _, candidate := range regionDevices {
		if after := commandCountForDevice(t, mock, candidate.ID); after != beforeBatch[candidate.ID] {
			t.Fatalf("batch firmware CLI created command for %s: before=%d after=%d", candidate.ID, beforeBatch[candidate.ID], after)
		}
	}
}

func commandCountForDevice(t *testing.T, mock *store.MockStore, deviceID string) int {
	t.Helper()
	commands, err := mock.ListCommands(device.CommandFilters{DeviceID: deviceID})
	if err != nil {
		t.Fatalf("ListCommands(%s): %v", deviceID, err)
	}
	return len(commands)
}
