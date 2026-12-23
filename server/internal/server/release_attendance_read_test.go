package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestPhase1AttendanceReadContract(t *testing.T) {
	f := newManagementFixture(t, false)
	cookies := dashboardReleaseTestSessions(t, f.store)
	task, batch := f.store.tasks[managementDemoTask], f.store.batches[managementDemoTask][0]
	task.TotalBatches = 1
	older, newer := f.store.members[managementDemoBatch][0], f.store.members[managementDemoBatch][1]
	newer.UpdatedAt = older.UpdatedAt.Add(time.Minute)
	newer.Status = store.ReleaseDeviceStatusNeedsAttended
	f.store.MockStore.SeedReleaseAttendanceForTest(*task, *batch, *newer, nil)

	makeAttempt := func(commandID string, requestedAt time.Time, state string) *store.ReleaseAttendedAttempt {
		t.Helper()
		attempt, err := f.store.MockStore.ReserveReleaseAttendance(t.Context(), store.ReleaseAttendanceReservation{
			TaskID: task.TaskID, BatchID: batch.BatchID, DeviceID: older.DeviceID, FileID: older.FileID,
			CommandID: commandID, ActorID: "internal-actor-fixture", ActorName: "operator-fixture",
			Revision: &older.UpdatedAt, RequestedAt: requestedAt, ExpiresAt: requestedAt.Add(time.Hour),
		})
		if err != nil {
			t.Fatal(err)
		}
		if state == "" {
			return attempt
		}
		attempt, err = f.store.MockStore.FinalizeReleaseAttendance(t.Context(), attempt.AttemptID, state, "")
		if err != nil {
			t.Fatal(err)
		}
		return attempt
	}
	oldAttempt := makeAttempt("fixture-history-command", time.Now().Add(-3*time.Hour), store.ReleaseAttendanceDispatchFailed)
	current := makeAttempt("fixture-current-command", time.Now().Add(-2*time.Hour), store.ReleaseAttendanceAttending)

	get := func(role, path string) *httptest.ResponseRecorder {
		r := dashboardReleaseRequest(http.MethodGet, path, "", cookies[role])
		return fileACLSend(f.router, r)
	}
	batchPath := dashboardReleaseCreatePath + "/" + task.TaskID + "/batches/" + batch.BatchID
	attending := get("viewer", batchPath+"?attendance=attending&page=1&page_size=1")
	p001Status(t, attending, http.StatusOK)
	var detail reportManagementBatchDetail
	if err := json.Unmarshal(attending.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Total != 1 || len(detail.Devices) != 1 || detail.Devices[0].DeviceID != older.DeviceID ||
		detail.StatusCounts["attending"] != 1 || detail.StatusCounts["needs_attended"] != 1 {
		t.Fatalf("attendance filter must run before paging and keep the status counts disjoint: %s", attending.Body)
	}
	active := detail.Devices[0].Attendance
	if active == nil || active.AttemptID != current.AttemptID || active.State != store.ReleaseAttendanceAttending ||
		!active.NeedsReconciliation || active.FinishedAt != nil || active.ResultCode != nil {
		t.Fatalf("expired in-flight attempt: %+v", active)
	}

	waiting := get("viewer", batchPath+"?status=needs_attended&attendance=needs_attended&page_size=1")
	p001Status(t, waiting, http.StatusOK)
	if err := json.Unmarshal(waiting.Body.Bytes(), &detail); err != nil || detail.Total != 1 ||
		len(detail.Devices) != 1 || detail.Devices[0].DeviceID != newer.DeviceID ||
		detail.Devices[0].Attendance != nil || !strings.Contains(waiting.Body.String(), `"attendance":null`) {
		t.Fatalf("waiting without an attempt: %s, %v", waiting.Body, err)
	}
	intersection := get("viewer", batchPath+"?status=cancelled&attendance=attending")
	p001Status(t, intersection, http.StatusOK)
	if err := json.Unmarshal(intersection.Body.Bytes(), &detail); err != nil || detail.Total != 0 ||
		len(detail.Devices) != 0 || detail.StatusCounts["attending"] != 1 {
		t.Fatalf("status and attendance filter intersection: %s, %v", intersection.Body, err)
	}
	for _, query := range []string{"?attendance=expired", "?attendance=", "?attendance=attending&attendance=needs_attended"} {
		p001Status(t, get("viewer", batchPath+query), http.StatusBadRequest)
	}

	deviceBatches := get("viewer", dashboardDevicesPath+"/"+older.DeviceID+"/release-batches")
	p001Status(t, deviceBatches, http.StatusOK)
	var deviceView struct {
		Batches []struct {
			reportManagementBatchDevice
			TaskName     string `json:"task_name"`
			TaskStatus   string `json:"task_status"`
			BatchNumber  int    `json:"batch_number"`
			TotalBatches int    `json:"total_batches"`
			IsSeedBatch  bool   `json:"is_seed_batch"`
		} `json:"batches"`
	}
	if err := json.Unmarshal(deviceBatches.Body.Bytes(), &deviceView); err != nil || len(deviceView.Batches) != 1 ||
		deviceView.Batches[0].BatchID != batch.BatchID || deviceView.Batches[0].Attendance == nil ||
		deviceView.Batches[0].Attendance.AttemptID != current.AttemptID {
		t.Fatalf("device batch attendance: %s, %v", deviceBatches.Body, err)
	}
	row := deviceView.Batches[0]
	if row.TaskName != task.Name || row.TaskStatus != task.Status ||
		row.BatchNumber != batch.BatchNumber || row.TotalBatches != task.TotalBatches || row.IsSeedBatch {
		t.Fatalf("visible device batch display metadata: %+v", row)
	}
	if strings.Contains(deviceBatches.Body.String(), f.store.tasks[managementMixedTask].Name) {
		t.Fatalf("device batch exposed a task with an out-of-scope seed member: %s", deviceBatches.Body)
	}

	auditPath := batchPath + "/attendance"
	audit := get("viewer", auditPath+"?page=1&page_size=1")
	p001Status(t, audit, http.StatusOK)
	var auditPage struct {
		Attempts []struct {
			reportAttendance
			DeviceID  string `json:"device_id"`
			ActorName string `json:"actor_name"`
		} `json:"attempts"`
		Total    int `json:"total"`
		PageSize int `json:"page_size"`
	}
	if err := json.Unmarshal(audit.Body.Bytes(), &auditPage); err != nil || auditPage.Total != 2 ||
		len(auditPage.Attempts) != 1 || auditPage.Attempts[0].AttemptID != current.AttemptID ||
		auditPage.Attempts[0].DeviceID != older.DeviceID || auditPage.Attempts[0].ActorName != "operator-fixture" ||
		audit.Header().Get(managementWriteHeader) != "" {
		t.Fatalf("viewer audit first page: %s, %v", audit.Body, err)
	}
	for _, field := range []string{"challenge", "token", "fixture-current-command", "internal-actor-fixture", "fixture-history-command"} {
		if strings.Contains(audit.Body.String(), field) {
			t.Fatalf("audit leaked %q: %s", field, audit.Body)
		}
	}
	audit = get("viewer", auditPath+"?page=2&page_size=1")
	p001Status(t, audit, http.StatusOK)
	if err := json.Unmarshal(audit.Body.Bytes(), &auditPage); err != nil || len(auditPage.Attempts) != 1 ||
		auditPage.Attempts[0].AttemptID != oldAttempt.AttemptID || auditPage.Attempts[0].FinishedAt == nil {
		t.Fatalf("audit history ordering: %s, %v", audit.Body, err)
	}
	audit = get("admin", auditPath)
	p001Status(t, audit, http.StatusOK)
	if err := json.Unmarshal(audit.Body.Bytes(), &auditPage); err != nil || auditPage.PageSize != 10 {
		t.Fatalf("audit page size: %s, %v", audit.Body, err)
	}
	hidden := get("viewer", dashboardReleaseCreatePath+"/"+managementOtherTask+"/batches/"+managementOtherBatch+"/attendance")
	p001Status(t, hidden, http.StatusNotFound)
	// Use a canonical missing batch so the comparison tests scope concealment.
	missing := get("viewer", dashboardReleaseCreatePath+"/"+task.TaskID+"/batches/absent/attendance")
	p001Status(t, missing, http.StatusNotFound)
	if hidden.Body.String() != missing.Body.String() || strings.Contains(hidden.Body.String(), managementOtherBatch) {
		t.Fatalf("audit scope concealment: outside=%s absent=%s", hidden.Body, missing.Body)
	}
	p001Status(t, get("", auditPath), http.StatusUnauthorized)
	p001Status(t, get("share", auditPath), http.StatusUnauthorized)
	p001Status(t, get("viewer", auditPath+"/extra"), http.StatusUnauthorized)

	const legacyBearer = "phase1-attendance-legacy-read"
	if err := f.store.CreateToken(store.AuthToken{
		UserID: "review-viewer", TokenHash: hashBearerToken(legacyBearer), ExpiresAt: time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
	legacy := dashboardReleaseRequest(http.MethodGet, "/api/v1/reports/tasks/"+task.TaskID+"/batches/"+batch.BatchID+"?status=needs_attended&attendance=unknown", "", nil)
	legacy.Header.Set("Authorization", "Bearer "+legacyBearer)
	w := fileACLSend(f.router, legacy)
	p001Status(t, w, http.StatusOK)
	if body := w.Body.String(); strings.Contains(body, `"attendance"`) || strings.Contains(body, `"attending"`) ||
		!strings.Contains(body, `"total":2`) {
		t.Fatalf("legacy report changed: %s", body)
	}
}

func TestPhase1AttendanceProjectionDispatchingUncertainty(t *testing.T) {
	now := time.Now()
	a := &store.ReleaseAttendedAttempt{
		AttemptID: "fixture-committed-reservation", State: store.ReleaseAttendanceDispatching,
		RequestedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	projection := attendanceProjection(a, now)
	if projection.State != store.ReleaseAttendanceDeliveryUnknown || !projection.NeedsReconciliation ||
		a.State != store.ReleaseAttendanceDispatching {
		t.Fatalf("committed dispatching row: %+v", projection)
	}
}
