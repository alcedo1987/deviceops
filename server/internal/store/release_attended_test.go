package store

import (
	"errors"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
)

func TestPhase1AttendanceMockTransitions(t *testing.T) {
	st := NewMockStore()
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	task := ReleaseTask{TaskID: "task", Status: "running", FileID: "file"}
	batch := ReleaseBatch{TaskID: "task", BatchID: "batch", Status: "pushing"}
	row := ReleaseBatchDevice{BatchID: "batch", DeviceID: "device", FileID: "file",
		Status: ReleaseDeviceStatusNeedsAttended, DownloadedBytes: 500, UpdatedAt: now}
	enrollment := EnrollmentRecord{DeviceID: "device", Status: EnrollmentStatusActive, DeviceToken: "synthetic-active-credential"}
	st.SeedReleaseAttendanceForTest(task, batch, row, &enrollment)
	r := ReleaseAttendanceReservation{TaskID: task.TaskID, BatchID: batch.BatchID, DeviceID: row.DeviceID, FileID: row.FileID,
		CommandID: "attend-install-synthetic", ActorID: "operator", ActorName: "Synthetic Operator", Revision: &row.UpdatedAt,
		RequestedAt: now, ExpiresAt: now.Add(time.Hour)}
	first, err := st.ReserveReleaseAttendance(ctx, r)
	if err != nil || first.State != ReleaseAttendanceDispatching {
		t.Fatalf("reserve = %v, %v", first, err)
	}
	blocked, err := st.ReserveReleaseAttendance(ctx, r)
	if !errors.Is(err, ErrReleaseAttendanceBusy) || blocked.AttemptID != first.AttemptID {
		t.Fatalf("duplicate = %v, %v", blocked, err)
	}
	closed, err := st.FinalizeReleaseAttendance(ctx, first.AttemptID, ReleaseAttendanceDispatchFailed, "DEVICE_OFFLINE")
	if err != nil || closed.InFlight() || closed.ResolvedAt == nil {
		t.Fatalf("known delivery failure = %v, %v", closed, err)
	}
	r.CommandID = "attend-install-synthetic-retry"
	attempt, err := st.ReserveReleaseAttendance(ctx, r)
	if err != nil || attempt.AttemptID == first.AttemptID {
		t.Fatalf("retry = %v, %v", attempt, err)
	}
	ordinaryStatus := v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLED
	if err := st.UpdateReleaseBatchDeviceStatus(row.DeviceID, row.BatchID, ordinaryStatus); !errors.Is(err, ErrReleaseAttendanceEvidence) {
		t.Fatalf("unverified status write = %v", err)
	}
	report := &ReleaseBatchDevice{BatchID: row.BatchID, DeviceID: row.DeviceID, Status: "installed"}
	if updated, err := st.ApplyReleaseStatusReport(ctx, report, ReleaseAttendanceEvidence{}); updated || !errors.Is(err, ErrReleaseAttendanceEvidence) {
		t.Fatalf("unverified report = %v, %v", updated, err)
	}
	valid := ReleaseAttendanceEvidence{FileID: row.FileID, DeviceIDs: []string{row.DeviceID}, Tokens: []string{enrollment.DeviceToken}}
	if updated, err := st.ApplyReleaseStatusReport(ctx, report, valid); !updated || err != nil {
		t.Fatalf("verified report = %v, %v", updated, err)
	}
	preserved, err := st.FinalizeReleaseAttendance(ctx, attempt.AttemptID, ReleaseAttendanceAttending, "")
	if err != nil || preserved.State != ReleaseAttendanceSucceeded || preserved.ResolvedAt == nil {
		t.Fatalf("fast terminal report = %v, %v", preserved, err)
	}
	rows, err := st.GetDeviceBatches(row.DeviceID)
	if err != nil || len(rows) != 1 || rows[0].Status != "installed" || rows[0].DownloadedBytes != row.DownloadedBytes {
		t.Fatalf("release status = %v, %v", rows, err)
	}
}
