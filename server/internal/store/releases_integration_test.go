//go:build integration

package store

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"testing"
	"time"
)

func TestGetErrorCodeStatsPGStoreIntegration(t *testing.T) {
	db := openIntegrationPG(t)
	store := NewPGStore(db)
	ctx := context.Background()

	deviceID := "int-dev-" + testUUID(t)
	fileID := testUUID(t)
	taskID := testUUID(t)
	batchID := testUUID(t)
	now := time.Now().UTC()

	t.Cleanup(func() {
		if _, err := db.ExecContext(ctx, "DELETE FROM delivery.release_tasks WHERE task_id = $1", taskID); err != nil {
			t.Fatalf("cleanup release_tasks error = %v", err)
		}
		if _, err := db.ExecContext(ctx, "DELETE FROM delivery.files WHERE file_id = $1", fileID); err != nil {
			t.Fatalf("cleanup files error = %v", err)
		}
		if _, err := db.ExecContext(ctx, "DELETE FROM fleet.devices WHERE id LIKE $1", deviceID+"%"); err != nil {
			t.Fatalf("cleanup devices error = %v", err)
		}
	})

	if _, err := db.ExecContext(ctx, `
		INSERT INTO fleet.devices (id, name, type, address, status, last_heartbeat,
			firmware, config, installed_at, stats)
		VALUES ($1, 'Integration Device', 'test', 'integration',
			'online', $2, '1.0.0', '{}'::jsonb, $2, '{}'::jsonb)
	`, deviceID, now); err != nil {
		t.Fatalf("insert device error = %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO delivery.files (file_id, file_name, file_size, file_type, sha256,
			storage_path, storage_mode, upload_mode)
		VALUES ($1, 'integration.apk', 1, 'apk', $2, '/tmp/integration.apk', 'local', 'http')
	`, fileID, fmt.Sprintf("%064x", 1)); err != nil {
		t.Fatalf("insert file error = %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO delivery.release_tasks (task_id, name, description, file_id, file_type, strategy,
			total_batches, batch_size, status, created_by, total_devices)
		VALUES ($1, 'Integration Task', '', $2, 'apk', 'manual', 1, 3, 'running', 'integration', 3)
	`, taskID, fileID); err != nil {
		t.Fatalf("insert release_task error = %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO delivery.release_batches (task_id, batch_id, batch_number, status,
			strategy, total_devices)
		VALUES ($1, $2, 1, 'pushing', 'manual', 3)
	`, taskID, batchID); err != nil {
		t.Fatalf("insert release_batch error = %v", err)
	}

	rows := []struct {
		deviceID string
		code     sql.NullString
	}{
		{deviceID, sql.NullString{String: "NETWORK_ERROR", Valid: true}},
		{deviceID + "-2", sql.NullString{String: "NETWORK_ERROR", Valid: true}},
		{deviceID + "-3", sql.NullString{}},
	}
	for _, row := range rows[1:] {
		if _, err := db.ExecContext(ctx, `
			INSERT INTO fleet.devices (id, name, type, address, status, last_heartbeat,
				firmware, config, installed_at, stats)
			VALUES ($1, 'Integration Device', 'test', 'integration',
				'online', $2, '1.0.0', '{}'::jsonb, $2, '{}'::jsonb)
		`, row.deviceID, now); err != nil {
			t.Fatalf("insert extra device %s error = %v", row.deviceID, err)
		}
	}
	for _, row := range rows {
		if _, err := db.ExecContext(ctx, `
			INSERT INTO delivery.release_batch_devices (batch_id, device_id, file_id, status, error_code)
			VALUES ($1, $2, $3, 'download_failed', $4)
		`, batchID, row.deviceID, fileID, row.code); err != nil {
			t.Fatalf("insert release_batch_device %s error = %v", row.deviceID, err)
		}
	}

	stats, err := store.GetErrorCodeStats(batchID)
	if err != nil {
		t.Fatalf("GetErrorCodeStats() error = %v", err)
	}
	if stats["NETWORK_ERROR"] != 2 || stats[""] != 1 {
		t.Fatalf("GetErrorCodeStats() = %v, want NETWORK_ERROR=2 and blank=1", stats)
	}
}

// E2.1:RecalcReleaseTaskStats 把 needs_attended 设备独立 rollup 到
// release_tasks.needs_attended_devices,且不计入 succeeded/failed。
func TestRecalcReleaseTaskStatsNeedsAttendedIntegration(t *testing.T) {
	db := openIntegrationPG(t)
	store := NewPGStore(db)
	ctx := context.Background()

	fileID := testUUID(t)
	taskID := testUUID(t)
	batchID := testUUID(t)
	devPrefix := "int-na-" + testUUID(t)
	now := time.Now().UTC()

	t.Cleanup(func() {
		_, _ = db.ExecContext(ctx, "DELETE FROM delivery.release_tasks WHERE task_id = $1", taskID)
		_, _ = db.ExecContext(ctx, "DELETE FROM delivery.files WHERE file_id = $1", fileID)
		_, _ = db.ExecContext(ctx, "DELETE FROM fleet.devices WHERE id LIKE $1", devPrefix+"%")
	})

	if _, err := db.ExecContext(ctx, `
		INSERT INTO delivery.files (file_id, file_name, file_size, file_type, sha256,
			storage_path, storage_mode, upload_mode)
		VALUES ($1, 'winkit.exe', 1, 'windows_app', $2, '/tmp/winkit.exe', 'local', 'http')
	`, fileID, fmt.Sprintf("%064x", 2)); err != nil {
		t.Fatalf("insert file error = %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO delivery.release_tasks (task_id, name, description, file_id, file_type, strategy,
			total_batches, batch_size, status, created_by, total_devices)
		VALUES ($1, 'NA Task', '', $2, 'windows_app', 'manual', 1, 4, 'running', 'integration', 4)
	`, taskID, fileID); err != nil {
		t.Fatalf("insert release_task error = %v", err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO delivery.release_batches (task_id, batch_id, batch_number, status,
			strategy, total_devices)
		VALUES ($1, $2, 1, 'pushing', 'manual', 4)
	`, taskID, batchID); err != nil {
		t.Fatalf("insert release_batch error = %v", err)
	}

	// 4 台:installed / needs_attended / needs_attended / install_failed
	devs := []struct {
		id     string
		status string
	}{
		{devPrefix + "-1", "installed"},
		{devPrefix + "-2", "needs_attended"},
		{devPrefix + "-3", "needs_attended"},
		{devPrefix + "-4", "install_failed"},
	}
	for _, d := range devs {
		if _, err := db.ExecContext(ctx, `
			INSERT INTO fleet.devices (id, name, type, address, status, last_heartbeat,
				firmware, config, installed_at, stats)
			VALUES ($1, 'NA Device', 'test', 'integration',
				'online', $2, '1.0.0', '{}'::jsonb, $2, '{}'::jsonb)
		`, d.id, now); err != nil {
			t.Fatalf("insert device %s error = %v", d.id, err)
		}
		if _, err := db.ExecContext(ctx, `
			INSERT INTO delivery.release_batch_devices (batch_id, device_id, file_id, status)
			VALUES ($1, $2, $3, $4)
		`, batchID, d.id, fileID, d.status); err != nil {
			t.Fatalf("insert release_batch_device %s error = %v", d.id, err)
		}
	}

	if err := store.RecalcReleaseTaskStats(taskID); err != nil {
		t.Fatalf("RecalcReleaseTaskStats() error = %v", err)
	}
	task, err := store.GetReleaseTask(taskID)
	if err != nil {
		t.Fatalf("GetReleaseTask() error = %v", err)
	}
	if task.NeedsAttendedDevices != 2 {
		t.Fatalf("NeedsAttendedDevices = %d, want 2", task.NeedsAttendedDevices)
	}
	if task.SucceededDevices != 1 {
		t.Fatalf("SucceededDevices = %d, want 1 (needs_attended must not count as succeeded)", task.SucceededDevices)
	}
	if task.FailedDevices != 1 {
		t.Fatalf("FailedDevices = %d, want 1 (needs_attended must not count as failed)", task.FailedDevices)
	}
}

func releaseReportTestArtifact(t *testing.T, db *sql.DB) string {
	t.Helper()
	id := testUUID(t)
	if _, err := db.Exec(`INSERT INTO delivery.files
		(file_id, file_name, file_size, file_type, sha256, storage_path)
		VALUES ($1, 'release-report-test.apk', 1, 'apk', $2, '/fixture/release-report-test.apk')`, id, fmt.Sprintf("%064x", 7)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM delivery.release_tasks WHERE file_id=$1`, id); err != nil {
			t.Error(err)
		}
		if _, err := db.Exec(`DELETE FROM delivery.files WHERE file_id=$1`, id); err != nil {
			t.Error(err)
		}
	})
	return id
}

func TestPGReleaseInstallReportsPreserveDownloadedBytes(t *testing.T) {
	db := openIntegrationPG(t)
	deviceID := "release-progress-" + testUUID(t)
	if _, err := db.Exec(`INSERT INTO fleet.devices (id,name,type,address,status,last_heartbeat,firmware,config,installed_at,stats)
		VALUES ($1,'Release progress fixture','test','','online',clock_timestamp(),'fixture','{}',clock_timestamp(),'{}')`, deviceID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := db.Exec(`DELETE FROM fleet.devices WHERE id=$1`, deviceID); err != nil {
			t.Error(err)
		}
	})
	fileID := releaseReportTestArtifact(t, db)
	taskID, batchID := testUUID(t), testUUID(t)
	if _, err := db.Exec(`INSERT INTO delivery.release_tasks (task_id,name,file_id,file_type,status,created_by)
		VALUES ($1,'Release progress fixture',$2,'apk','running','integration')`, taskID, fileID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO delivery.release_batches (task_id,batch_id,batch_number,status)
		VALUES ($1,$2,1,'pushing')`, taskID, batchID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO delivery.release_batch_devices (batch_id,device_id,file_id)
		VALUES ($1,$2,$3)`, batchID, deviceID, fileID); err != nil {
		t.Fatal(err)
	}

	store := NewPGStore(db)
	for _, step := range []struct {
		status string
		bytes  int64
		want   int64
	}{
		{"downloaded", 162304, 162304},
		{"installing", 0, 162304},
		{ReleaseDeviceStatusNeedsAttended, 0, 162304},
		{"installed", 0, 162304},
		{"installed", 0, 162304},
		{"install_failed", 0, 162304},
		{"installing", 200000, 200000},
		{"downloading", 0, 0},
		{"download_failed", 0, 0},
		{"downloaded", 1 << 33, 1 << 33},
		{"installed", 0, 1 << 33},
	} {
		if err := store.UpdateReleaseBatchDevice(&ReleaseBatchDevice{
			BatchID: batchID, DeviceID: deviceID, Status: step.status, DownloadedBytes: step.bytes,
		}); err != nil {
			t.Fatal(err)
		}
		var status string
		var bytes int64
		if err := db.QueryRow(`SELECT status, downloaded_bytes
			FROM delivery.release_batch_devices WHERE batch_id = $1 AND device_id = $2`, batchID, deviceID).Scan(&status, &bytes); err != nil {
			t.Fatal(err)
		}
		if status != step.status || bytes != step.want {
			t.Fatalf("%s report with %d bytes wrote (%s, %d), want (%s, %d)",
				step.status, step.bytes, status, bytes, step.status, step.want)
		}
	}
}

func TestPGReleaseTaskReadsNullDescription(t *testing.T) {
	db := openIntegrationPG(t)
	nullID, describedID, fileID := testUUID(t), testUUID(t), releaseReportTestArtifact(t, db)
	const description = "Existing task description"
	if _, err := db.Exec(`INSERT INTO delivery.release_tasks
		(task_id, name, description, file_id, file_type, status, created_by)
		VALUES ($1, 'Legacy task', NULL, $3, 'apk', 'draft', 'integration'),
		       ($2, 'Described task', $4, $3, 'apk', 'running', 'integration')`,
		nullID, describedID, fileID, description); err != nil {
		t.Fatal(err)
	}

	store := NewPGStore(db)
	t.Run("detail", func(t *testing.T) {
		task, err := store.GetReleaseTask(nullID)
		if err != nil {
			t.Fatal(err)
		}
		if task.Description != "" {
			t.Fatalf("legacy description = %q, want empty string", task.Description)
		}
	})
	assertList := func(t *testing.T, status string, want map[string]string) {
		t.Helper()
		got := make(map[string]string)
		const pageSize = 100
		for page := 1; ; page++ {
			tasks, total, err := store.ListReleaseTasks(status, page, pageSize)
			if err != nil {
				t.Fatal(err)
			}
			for _, task := range tasks {
				if task.TaskID == nullID || task.TaskID == describedID {
					got[task.TaskID] = task.Description
				}
			}
			if page*pageSize >= total {
				break
			}
		}
		if !maps.Equal(got, want) {
			t.Fatalf("fixture tasks for %q = %v, want %v", status, got, want)
		}
	}
	t.Run("unfiltered list", func(t *testing.T) {
		assertList(t, "", map[string]string{nullID: "", describedID: description})
	})
	t.Run("filtered list", func(t *testing.T) {
		assertList(t, "draft", map[string]string{nullID: ""})
	})
}

func TestPGReleaseDraftInitialPendingDevices(t *testing.T) {
	db := openIntegrationPG(t)
	st := NewPGStore(db)
	ctx := context.Background()
	fileID := testUUID(t)
	if _, err := db.ExecContext(ctx, `
		INSERT INTO delivery.files (file_id, file_name, file_size, file_type, sha256, storage_path, storage_mode, upload_mode)
		VALUES ($1, 'release-draft.apk', 1, 'apk', $2, '/tmp/release-draft.apk', 'local', 'http')
	`, fileID, fmt.Sprintf("%064x", 5)); err != nil {
		t.Fatal(err)
	}
	devices := []string{"draft-" + testUUID(t), "draft-" + testUUID(t), "draft-" + testUUID(t)}
	t.Cleanup(func() {
		if _, err := db.ExecContext(ctx, "DELETE FROM delivery.files WHERE file_id = $1", fileID); err != nil {
			t.Error(err)
		}
		for _, id := range devices {
			if _, err := db.ExecContext(ctx, "DELETE FROM fleet.devices WHERE id = $1", id); err != nil {
				t.Error(err)
			}
		}
	})
	for _, id := range devices {
		if _, err := db.ExecContext(ctx, `
			INSERT INTO fleet.devices (id, name, type, address, status, last_heartbeat, firmware, config, installed_at, stats)
			VALUES ($1, 'Synthetic draft target', 'test', 'local', 'online', NOW(), '1.0.0', '{}', NOW(), '{}')
		`, id); err != nil {
			t.Fatal(err)
		}
	}

	for _, path := range []string{"atomic draft", "separate inserts"} {
		t.Run(path, func(t *testing.T) {
			task := &ReleaseTask{
				TaskID: testUUID(t), Name: "Synthetic draft", FileID: fileID, FileType: "apk",
				Status: "draft", Strategy: "manual", CreatedBy: "integration",
				TotalBatches: 2, BatchSize: 2, TotalDevices: len(devices), PendingDevices: len(devices),
			}
			t.Cleanup(func() {
				if _, err := db.ExecContext(ctx, "DELETE FROM delivery.release_tasks WHERE task_id = $1", task.TaskID); err != nil {
					t.Error(err)
				}
			})
			batches := []*ReleaseBatch{
				{TaskID: task.TaskID, BatchID: testUUID(t), BatchNumber: 1, Status: "pending", Strategy: "manual", TotalDevices: 2, PendingDevices: 2},
				{TaskID: task.TaskID, BatchID: testUUID(t), BatchNumber: 2, Status: "pending", Strategy: "manual", TotalDevices: 1, PendingDevices: 1},
			}
			members := map[string][]string{batches[0].BatchID: devices[:2], batches[1].BatchID: devices[2:]}
			switch path {
			case "atomic draft":
				if err := st.CreateReleaseDraft(ctx, task, batches, members); err != nil {
					t.Fatal(err)
				}
			case "separate inserts":
				if err := st.CreateReleaseTask(task); err != nil {
					t.Fatal(err)
				}
				if err := st.CreateReleaseBatches(task.TaskID, batches); err != nil {
					t.Fatal(err)
				}
				for _, batch := range batches {
					if err := st.CreateReleaseBatchDevices(batch.BatchID, members[batch.BatchID], fileID); err != nil {
						t.Fatal(err)
					}
				}
			}
			savedTask, err := st.GetReleaseTask(task.TaskID)
			if err != nil {
				t.Fatal(err)
			}
			if savedTask.PendingDevices != len(devices) || savedTask.TotalDevices != len(devices) {
				t.Fatalf("task counters before any rollup = pending %d, total %d, want %d each",
					savedTask.PendingDevices, savedTask.TotalDevices, len(devices))
			}
			savedBatches, err := st.GetReleaseBatches(task.TaskID)
			if err != nil || len(savedBatches) != len(batches) {
				t.Fatalf("GetReleaseBatches() = %v, %v", savedBatches, err)
			}
			for _, batch := range savedBatches {
				want := len(members[batch.BatchID])
				rows, total, err := st.GetReleaseBatchDevices(batch.BatchID, "pending", 1, 10)
				if err != nil || total != want || len(rows) != want || batch.PendingDevices != want || batch.TotalDevices != want {
					t.Fatalf("batch %d before any rollup = pending %d, total %d, %d/%d pending rows, err=%v, want %d each",
						batch.BatchNumber, batch.PendingDevices, batch.TotalDevices, len(rows), total, err, want)
				}
			}
		})
	}
}
