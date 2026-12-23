package store

import "testing"

func TestMockFailReleaseBatchDeviceIfDeliverablePreservesTerminalStates(t *testing.T) {
	st := NewMockStore()
	statuses := []string{"pending", "ready", "retrying", ReleaseDeviceStatusNeedsAttended, "downloaded", "installed", "download_failed", "cancelled"}
	for i, status := range statuses {
		st.batchDevices = append(st.batchDevices, ReleaseBatchDevice{ID: int64(i + 1), BatchID: "batch", DeviceID: "dev-" + status, Status: status})
	}
	for _, status := range statuses {
		transitioned, err := st.FailReleaseBatchDeviceIfDeliverable("dev-"+status, "batch", "download_failed", "BUSINESS_ERROR", "CAPABILITY_FEATURE_MISSING")
		if err != nil {
			t.Fatal(err)
		}
		want := releaseDeviceDeliverable(status)
		if transitioned != want {
			t.Fatalf("status=%s transitioned=%v, want %v", status, transitioned, want)
		}
	}
	for _, d := range st.batchDevices {
		if releaseDeviceDeliverable(statuses[int(d.ID)-1]) {
			if d.Status != "download_failed" || d.ErrorCode != "BUSINESS_ERROR" || d.ErrorMessage != "CAPABILITY_FEATURE_MISSING" || d.FailedAt == nil {
				t.Fatalf("deliverable row not terminalized: %+v", d)
			}
		} else if d.Status != statuses[int(d.ID)-1] {
			t.Fatalf("terminal row overwritten: %+v", d)
		}
	}
}

func TestMockFailReleaseBatchDeviceRejectsInvalidStatus(t *testing.T) {
	st := NewMockStore()
	if _, err := st.FailReleaseBatchDeviceIfDeliverable("dev", "batch", "failed", "", ""); err == nil {
		t.Fatal("invalid status accepted")
	}
}
