package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardProjectsNeedsAttended(t *testing.T) {
	row := &reportBatchDevice{DeviceID: "handoff", Status: "needs_attended", ErrorCode: "BUSINESS_ERROR"}
	for _, tc := range []struct {
		name    string
		data    any
		markers []string
	}{
		{"batch-operator", dashboardBatchData{CanRemoteDesktop: true, Devices: []*reportBatchDevice{row}, StatusCounts: map[string]int{"needs_attended": 1}}, []string{`"CanRemoteDesktop":true`, "BUSINESS_ERROR", `"needs_attended":1`}},
		{"batch-viewer", dashboardBatchData{Devices: []*reportBatchDevice{row}}, []string{`"CanRemoteDesktop":false`, "needs_attended"}},
		{"task", dashboardTaskData{Task: &reportTask{NeedsAttendedDevices: 2}}, []string{`"needs_attended_devices":2`}},
		{"device", map[string]any{"Batches": []*reportBatchDevice{row}}, []string{"needs_attended", "handoff"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/dashboard/", nil)
			r.Header.Set("Accept", boardMedia)
			w := httptest.NewRecorder()
			serveBoard(w, r, "", tc.name, tc.data)
			for _, marker := range tc.markers {
				if !strings.Contains(w.Body.String(), marker) {
					t.Errorf("missing %s", marker)
				}
			}
		})
	}
}
