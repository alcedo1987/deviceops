//go:build integration

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
	"github.com/QF1987/terminal-agent-go/internal/pgtest"
	"github.com/google/uuid"
	"github.com/lib/pq"
)

var attendanceTestSocket = regexp.MustCompile(`^/private/tmp/deviceops-m1c-check\.[A-Za-z0-9]+/socket$`)

func openAttendancePG(t *testing.T, app string) *sql.DB {
	t.Helper()
	socket := os.Getenv("DEVICEOPS_ATTENDANCE_TEST_SOCKET")
	if socket == "" {
		t.Skip("private Unix-only Phase 1 attendance PostgreSQL fixture required")
	}
	port, err := strconv.Atoi(os.Getenv("DEVICEOPS_ATTENDANCE_TEST_PORT"))
	if err != nil || port < 1 || port > 65535 || !attendanceTestSocket.MatchString(socket) {
		t.Fatal("invalid attendance test database fixture")
	}
	for _, path := range []string{filepath.Dir(socket), socket} {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
			t.Fatal("attendance fixture directories must be private")
		}
	}
	db, err := sql.Open("postgres", fmt.Sprintf("host=%s port=%d dbname=deviceops_attendance_test user=deviceops_attendance_app sslmode=disable connect_timeout=3 application_name=%s", socket, port, app))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	var safe bool
	err = db.QueryRowContext(t.Context(), `SELECT current_database()='deviceops_attendance_test'
		AND current_user='deviceops_attendance_app' AND inet_server_addr() IS NULL
		AND current_setting('listen_addresses')='' AND current_setting('server_version_num')::int/10000=18
		AND NOT (rolsuper OR rolcreatedb OR rolcreaterole)
		FROM pg_roles WHERE rolname=current_user`).Scan(&safe)
	if err != nil || !safe {
		t.Fatalf("unsafe attendance test database identity: %v", err)
	}
	return db
}

func reserveHistoricalReleaseAttendance(s *PGStore, ctx context.Context, req ReleaseAttendanceReservation) (*ReleaseAttendedAttempt, error) {
	if !req.valid() {
		return nil, ErrReleaseAttendanceIneligible
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := lockDeviceEffectRows(ctx, tx, []string{req.DeviceID}, false); err != nil {
		return nil, err
	}
	if err := deviceEffectConflict(ctx, tx, req.DeviceID, deviceEffectLegacy); err != nil {
		return nil, err
	}
	var taskStatus, taskFileID, batchStatus string
	var seed bool
	err = tx.QueryRowContext(ctx, `SELECT status, COALESCE(file_id::text, '') FROM delivery.release_tasks WHERE task_id = $1 FOR SHARE`,
		req.TaskID).Scan(&taskStatus, &taskFileID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrReleaseAttendanceIneligible
	}
	if err != nil {
		return nil, err
	}
	err = tx.QueryRowContext(ctx, `SELECT status, is_seed_batch FROM delivery.release_batches
		WHERE batch_id = $1 AND task_id = $2 FOR SHARE`, req.BatchID, req.TaskID).Scan(&batchStatus, &seed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrReleaseAttendanceIneligible
	}
	if err != nil {
		return nil, err
	}
	if taskFileID != req.FileID || seed {
		return nil, ErrReleaseAttendanceIneligible
	}
	d, err := lockReleaseAttendanceDevice(ctx, tx, req.BatchID, req.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrReleaseAttendanceIneligible
	}
	if err != nil {
		return nil, err
	}
	if d.fileID != req.FileID {
		return nil, ErrReleaseAttendanceIneligible
	}
	current, err := activeReleaseAttendance(ctx, tx, req.BatchID, req.DeviceID)
	if err != nil {
		return nil, err
	}
	if current != nil {
		return current, attendanceConflict(current, req.RequestedAt)
	}
	if taskStatus != "running" || batchStatus != "pushing" {
		return nil, ErrReleaseAttendanceIneligible
	}
	if req.Revision != nil && (!d.updatedAt.Equal(*req.Revision) || d.status != ReleaseDeviceStatusNeedsAttended) {
		return nil, ErrReleaseAttendanceRevision
	}
	if d.status != ReleaseDeviceStatusNeedsAttended {
		return nil, ErrReleaseAttendanceIneligible
	}
	a := req.newAttempt(d.updatedAt)
	created, err := scanReleaseAttendedAttempt(tx.QueryRowContext(ctx, `INSERT INTO delivery.release_attended_attempts
		(attempt_id, batch_id, device_id, command_id, revision, actor_id, actor_name, state, requested_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING `+releaseAttendedColumns,
		a.AttemptID, a.BatchID, a.DeviceID, a.CommandID, a.Revision, a.ActorID, a.ActorName, a.State, a.RequestedAt, a.ExpiresAt))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return created, nil
}

func TestPhase1AttendancePostgres(t *testing.T) {
	sharedLab := os.Getenv("DEVICEOPS_BATCH0_FIXTURE_DSN") != ""
	var db, primary, peer *sql.DB
	if sharedLab {
		db = pgtest.OpenUnmigrated(t)
	} else {
		db = openAttendancePG(t, "phase1_attendance_primary")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()
	var empty bool
	if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM pg_tables WHERE schemaname <> 'information_schema' AND left(schemaname, 3) <> 'pg_')`).Scan(&empty); err != nil || !empty {
		t.Fatalf("empty attendance PostgreSQL fixture required: %v", err)
	}
	for range 2 {
		if err := InitSchema(db); err != nil {
			t.Fatal(err)
		}
	}
	if sharedLab {
		dsn := pgtest.RoleDSN(t, db, "deviceops_app")
		for index, name := range []string{"phase1_attendance_primary", "phase1_attendance_peer"} {
			runtime, err := sql.Open("postgres", dsn+" application_name="+name)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = runtime.Close() })
			migrationAssert(t, runtime, "private PostgreSQL 18.3 app pool", `SELECT current_setting('server_version_num')='180003'
				AND current_user='deviceops_app' AND inet_server_addr() IS NULL AND current_setting('listen_addresses')=''
				AND NOT (rolsuper OR rolcreatedb OR rolcreaterole) FROM pg_roles WHERE rolname=current_user`)
			if index == 0 {
				primary = runtime
			} else {
				peer = runtime
			}
		}
	} else {
		primary, peer = db, openAttendancePG(t, "phase1_attendance_peer")
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	s, other := NewPGStore(primary), NewPGStore(peer)
	fileID, taskID, batchID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	now := time.Now().UTC().Truncate(time.Microsecond)
	const key = "fixture-key"
	const secret = "fixture-valid-enrollment-credential"
	exec(`INSERT INTO delivery.files(file_id,file_name,file_size,file_type,sha256,storage_path) VALUES($1,'installer.exe',500,'windows_app',repeat('a',64),'')`, fileID)
	exec(`INSERT INTO delivery.release_tasks(task_id,name,file_id,file_type,status,install_args) VALUES($1,'synthetic task',$2,'windows_app','running','/S')`, taskID, fileID)
	exec(`INSERT INTO delivery.release_batches(batch_id,task_id,batch_number,status) VALUES($1,$2,1,'pushing')`, batchID, taskID)
	exec(`INSERT INTO fleet.enrollment_installer_keys(id,secret_hash) VALUES($1,'synthetic-digest')`, key)
	for _, id := range []string{"attended", "legacy", "guard", "unknown", "policy"} {
		exec(`INSERT INTO fleet.devices(id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
			VALUES($1,'synthetic','fixture','','online',now(),'','{}',now(),'{}')`, id)
		exec(`INSERT INTO delivery.release_batch_devices(batch_id,device_id,file_id,status,downloaded_bytes,updated_at)
			VALUES($1,$2,$3,'needs_attended',500,$4)`, batchID, id, fileID, now)
		if id != "legacy" {
			exec(`INSERT INTO fleet.device_enrollments(device_id,hardware_fingerprint_hash,installer_key_id,status,short_code,device_token)
				VALUES($1,'synthetic-fingerprint',$2,'active','fixture',$3)`, id, key, secret)
		}
	}
	newRequest := func(id string) ReleaseAttendanceReservation {
		return ReleaseAttendanceReservation{
			TaskID: taskID, BatchID: batchID, DeviceID: id, FileID: fileID, CommandID: "attend-install-" + uuid.NewString(),
			ActorID: "fixture-operator", ActorName: "Fixture Operator", Revision: &now,
			RequestedAt: now, ExpiresAt: now.Add(time.Hour),
		}
	}
	evidence := func(id string) ReleaseAttendanceEvidence {
		return ReleaseAttendanceEvidence{FileID: fileID, DeviceIDs: []string{id}, Tokens: []string{secret}}
	}
	assertStatus := func(id, want string, bytes int64) {
		t.Helper()
		row, err := s.GetReleaseBatchDevice(batchID, id)
		if err != nil || row.Status != want || row.DownloadedBytes != bytes {
			t.Fatalf("device %s = %v, %v", id, row, err)
		}
	}
	type reservationResult struct {
		attempt *ReleaseAttendedAttempt
		err     error
	}
	start := make(chan struct{})
	results := make(chan reservationResult, 2)
	for _, candidate := range []*PGStore{s, other} {
		go func(st *PGStore) {
			<-start
			a, err := reserveHistoricalReleaseAttendance(st, ctx, newRequest("attended"))
			results <- reservationResult{a, err}
		}(candidate)
	}
	close(start)
	one, two := <-results, <-results
	if one.err != nil {
		one, two = two, one
	}
	if one.err != nil || !errors.Is(two.err, ErrReleaseAttendanceBusy) || one.attempt.AttemptID != two.attempt.AttemptID {
		t.Fatalf("concurrent reservation = %+v and %+v", one, two)
	}
	attempt := one.attempt
	_, err := db.ExecContext(ctx, `INSERT INTO delivery.release_attended_attempts
		(attempt_id,batch_id,device_id,command_id,revision,actor_id,actor_name,state,requested_at,expires_at)
		SELECT $1,batch_id,device_id,$2,revision,actor_id,actor_name,'attending',requested_at,expires_at
		FROM delivery.release_attended_attempts WHERE attempt_id=$3`, uuid.NewString(), "synthetic-conflicting-command", attempt.AttemptID)
	var unique *pq.Error
	if !errors.As(err, &unique) || unique.Code != "23505" || unique.Constraint != "release_attended_one_inflight" {
		t.Fatalf("partial unique index did not reject second live attempt: %v", err)
	}
	activePage, err := s.ReadReleaseAttendanceBatch(ctx, batchID, "", "attending", 1, 1)
	if err != nil || activePage.Total != 1 || activePage.Attending != 1 || activePage.NeedsAttended != 4 ||
		len(activePage.Devices) != 1 || activePage.Devices[0].DeviceID != "attended" {
		t.Fatalf("active page = %+v, %v", activePage, err)
	}
	needsPage, err := s.ReadReleaseAttendanceBatch(ctx, batchID, "needs_attended", "needs_attended", 2, 2)
	if err != nil || needsPage.Total != 4 || len(needsPage.Devices) != 2 {
		t.Fatalf("needs attended page = %+v, %v", needsPage, err)
	}
	report := &ReleaseBatchDevice{BatchID: batchID, DeviceID: "attended", Status: "installed"}
	for _, bad := range []ReleaseAttendanceEvidence{
		{}, {FileID: fileID, DeviceIDs: []string{"attended"}, Tokens: []string{"wrong fixture credential"}},
		{FileID: fileID, DeviceIDs: []string{"attended", "attended"}, Tokens: []string{secret}},
		{FileID: fileID, DeviceIDs: []string{"legacy"}, Tokens: []string{secret}},
		{FileID: uuid.NewString(), DeviceIDs: []string{"attended"}, Tokens: []string{secret}},
	} {
		if updates, err := s.ApplyReleaseStatusReport(ctx, report, bad); updates || !errors.Is(err, ErrReleaseAttendanceEvidence) {
			t.Fatalf("invalid evidence was not rejected: updated=%v, err=%v", updates, err)
		}
	}
	exec(`UPDATE fleet.device_enrollments SET status='revoked' WHERE device_id='attended'`)
	if updated, err := s.ApplyReleaseStatusReport(ctx, report, evidence("attended")); updated || !errors.Is(err, ErrReleaseAttendanceEvidence) {
		t.Fatalf("revoked credential = %v, %v", updated, err)
	}
	exec(`UPDATE fleet.device_enrollments SET status='active' WHERE device_id='attended'`)
	if err := s.UpdateReleaseBatchDeviceStatus("attended", batchID, v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLED); !errors.Is(err, ErrReleaseAttendanceEvidence) {
		t.Fatalf("legacy terminal report bypassed active attempt: %v", err)
	}
	report.Status = ReleaseDeviceStatusNeedsAttended
	if updated, err := s.ApplyReleaseStatusReport(ctx, report, evidence("attended")); updated || err != nil {
		t.Fatalf("repeated sentinel = %v, %v", updated, err)
	}
	assertStatus("attended", ReleaseDeviceStatusNeedsAttended, 500)
	_, err = s.GetReleaseAttendance(ctx, batchID, "attended")
	if err != nil {
		t.Fatal(err)
	}
	report.Status = "installed"
	if updated, err := s.ApplyReleaseStatusReport(ctx, report, evidence("attended")); !updated || err != nil {
		t.Fatalf("valid evidence = %v, %v", updated, err)
	}
	closed, err := s.FinalizeReleaseAttendance(ctx, attempt.AttemptID, ReleaseAttendanceAttending, "")
	if err != nil || closed.State != ReleaseAttendanceSucceeded || closed.ResolvedAt == nil {
		t.Fatalf("late dispatch CAS overwrote report = %v, %v", closed, err)
	}
	assertStatus("attended", "installed", 500)
	if updated, err := s.ApplyReleaseStatusReport(ctx, &ReleaseBatchDevice{BatchID: batchID, DeviceID: "legacy",
		Status: "downloaded", DownloadedBytes: 0}, ReleaseAttendanceEvidence{}); !updated || err != nil {
		t.Fatalf("legacy gRPC without attempt = %v, %v", updated, err)
	}
	assertStatus("legacy", "downloaded", 0)
	if err := s.UpdateReleaseBatchDeviceStatus("legacy", batchID, v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLED); err != nil {
		t.Fatalf("legacy HTTP without attempt = %v", err)
	}
	assertStatus("legacy", "installed", 0)

	t.Run("legacy-writer-waits-for-reservation", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		r := newRequest("guard")
		if _, err := lockReleaseAttendanceDevice(ctx, tx, r.BatchID, r.DeviceID); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			done <- other.UpdateReleaseBatchDeviceStatus("guard", batchID, v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLED)
		}()
		waitForAttendancePeerLock(t, ctx, db, done)
		a := r.newAttempt(now)
		_, err = tx.ExecContext(ctx, `INSERT INTO delivery.release_attended_attempts
			(attempt_id,batch_id,device_id,command_id,revision,actor_id,actor_name,state,requested_at,expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, a.AttemptID, a.BatchID, a.DeviceID, a.CommandID,
			a.Revision, a.ActorID, a.ActorName, a.State, a.RequestedAt, a.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrReleaseAttendanceEvidence) {
			t.Fatalf("old write did not observe newly committed attendance: %v", err)
		}
		assertStatus("guard", ReleaseDeviceStatusNeedsAttended, 500)
		failed, err := s.FinalizeReleaseAttendance(ctx, a.AttemptID, ReleaseAttendanceDispatchFailed, "DEVICE_OFFLINE")
		if err != nil || failed.InFlight() {
			t.Fatalf("delivery not attempted = %v, %v", failed, err)
		}
		retryRequest := newRequest("guard")
		retryRequest.RequestedAt = a.RequestedAt.Add(time.Millisecond)
		retryRequest.ExpiresAt = retryRequest.RequestedAt.Add(time.Hour)
		retry, err := reserveHistoricalReleaseAttendance(s, ctx, retryRequest)
		if err != nil || retry.AttemptID == a.AttemptID {
			t.Fatalf("eligible retry = %v, %v", retry, err)
		}
		if ok, err := s.ApplyReleaseStatusReport(ctx, &ReleaseBatchDevice{BatchID: batchID, DeviceID: "guard",
			Status: "install_failed", ErrorCode: "INSTALL_ERROR"}, evidence("guard")); !ok || err != nil {
			t.Fatalf("authorized failure = %v, %v", ok, err)
		}
		failed, err = s.GetReleaseAttendance(ctx, batchID, "guard")
		if err != nil || failed.AttemptID != retry.AttemptID || failed.State != ReleaseAttendanceFailed || failed.ResultCode != "INSTALL_ERROR" {
			t.Fatalf("reported failure attempt = %v, %v", failed, err)
		}
	})
	t.Run("delivery-uncertainty-survives-timeout", func(t *testing.T) {
		r := newRequest("unknown")
		r.RequestedAt, r.ExpiresAt = now.Add(-2*time.Hour), now.Add(-time.Hour)
		a, err := reserveHistoricalReleaseAttendance(s, ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.FinalizeReleaseAttendance(ctx, a.AttemptID, ReleaseAttendanceDeliveryUnknown, "TRANSPORT_ERROR")
		if err != nil || !out.InFlight() || out.ResolvedAt != nil {
			t.Fatalf("ambiguous delivery = %v, %v", out, err)
		}
		blocked, err := reserveHistoricalReleaseAttendance(other, ctx, newRequest("unknown"))
		if !errors.Is(err, ErrReleaseAttendanceDeliveryUnknown) || blocked.AttemptID != out.AttemptID {
			t.Fatalf("ambiguous retry was allowed: %v, %v", blocked, err)
		}
	})
	t.Run("capability-denial-is-attempt-owned", func(t *testing.T) {
		a, err := reserveHistoricalReleaseAttendance(s, ctx, newRequest("policy"))
		if err != nil {
			t.Fatal(err)
		}
		deny := ReleaseCapabilityDenyRequest{DeviceID: "policy", BatchID: batchID,
			FailureStatus: "install_failed", ErrorCode: "BUSINESS_ERROR", ErrorMessage: "synthetic rejection"}
		if result, err := other.ApplyReleaseCapabilityDeny(deny); err != nil || result.ReleaseTransitioned {
			t.Fatalf("unrelated denial consumed attendance: %+v, %v", result, err)
		}
		deny.CommandUUID = a.CommandID
		if result, err := other.ApplyReleaseCapabilityDeny(deny); err != nil || !result.ReleaseTransitioned {
			t.Fatalf("owned deny did not settle attendance: %+v, %v", result, err)
		}
		ended, err := s.GetReleaseAttendance(ctx, batchID, "policy")
		if err != nil || ended.State != ReleaseAttendanceDispatchFailed || ended.ResolvedAt == nil {
			t.Fatalf("owned denial attempt = %v, %v", ended, err)
		}
		assertStatus("policy", "install_failed", 500)
	})
	page, total, err := s.ListReleaseAttendanceAudit(ctx, batchID, 1, 2)
	if err != nil || total != 5 || len(page) != 2 ||
		page[0].RequestedAt.Before(page[1].RequestedAt) ||
		page[0].RequestedAt.Equal(page[1].RequestedAt) && page[0].AttemptID < page[1].AttemptID {
		t.Fatalf("audit pagination/order = %v total=%d, %v", page, total, err)
	}
}

func waitForAttendancePeerLock(t *testing.T, ctx context.Context, db *sql.DB, done <-chan error) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity
			WHERE application_name='phase1_attendance_peer' AND wait_event_type='Lock')`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("legacy writer completed before row lock release: %v", err)
		case <-ctx.Done():
			t.Fatal("legacy writer did not acquire the row lock")
		case <-ticker.C:
		}
	}
}
