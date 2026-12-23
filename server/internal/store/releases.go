// ============================================================
// releases.go - 升级任务存储操作
// ============================================================

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	v1 "github.com/QF1987/terminal-agent-go/gen/terminal_agent/v1"
)

func nullableString(value string) sql.NullString {
	return sql.NullString{String: value, Valid: value != ""}
}

// CreateReleaseTask - 创建升级任务
func (s *PGStore) CreateReleaseTask(t *ReleaseTask) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := insertReleaseTask(ctx, tx, t); err != nil {
		return err
	}
	return tx.Commit()
}

func insertReleaseTask(ctx context.Context, tx *sql.Tx, t *ReleaseTask) error {
	// Conflicts with metadata updates until both the task and its memberships
	// commit. A pending update will then see this binding and preserve it.
	file, err := scanFile(tx.QueryRowContext(ctx, `SELECT `+fileColumns+` FROM delivery.files WHERE file_id = $1 FOR SHARE`, t.FileID))
	if errors.Is(err, sql.ErrNoRows) {
		return ErrInvalidReleaseFileBinding
	}
	if err != nil {
		return err
	}
	if file.FileType != t.FileType {
		return ErrInvalidReleaseFileBinding
	}
	if err := ValidateReleaseFileBinding(file, t.UpgradeKind); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO delivery.release_tasks (task_id, name, description, file_id, file_type,
			strategy, batch_interval_minutes, total_batches, batch_size, status,
			created_by, total_devices, pending_devices, install_args, install_success_codes,
			pre_uninstall_command, pre_uninstall_wait_registry_key_gone, pre_uninstall_timeout_seconds, upgrade_kind)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
	`, t.TaskID, t.Name, t.Description, t.FileID, t.FileType,
		t.Strategy, t.BatchIntervalMinutes, t.TotalBatches, t.BatchSize,
		t.Status, t.CreatedBy, t.TotalDevices, t.PendingDevices, t.InstallArgs, t.InstallSuccessCodes,
		t.PreUninstallCommand, t.PreUninstallWaitRegistryKeyGone, t.PreUninstallTimeoutSeconds, nullableString(t.UpgradeKind))
	return err
}

// GetReleaseTask - 获取升级任务
func (s *PGStore) GetReleaseTask(taskID string) (*ReleaseTask, error) {
	row := s.db.QueryRow(`
		SELECT id, task_id, name, COALESCE(description, '') AS description, file_id, file_type, strategy,
			batch_interval_minutes, total_batches, batch_size, status, created_by,
			created_at, started_at, completed_at, paused_at,
			total_devices, pending_devices, downloading_devices, installing_devices,
			succeeded_devices, failed_devices, cancelled_devices, updated_at,
			install_args, install_success_codes, needs_attended_devices,
			pre_uninstall_command, pre_uninstall_wait_registry_key_gone, pre_uninstall_timeout_seconds, COALESCE(upgrade_kind,'')
		FROM delivery.release_tasks WHERE task_id = $1`, taskID)

	var t ReleaseTask
	var startedAt, completedAt, pausedAt sql.NullTime

	err := row.Scan(
		&t.ID, &t.TaskID, &t.Name, &t.Description, &t.FileID, &t.FileType,
		&t.Strategy, &t.BatchIntervalMinutes, &t.TotalBatches, &t.BatchSize,
		&t.Status, &t.CreatedBy, &t.CreatedAt, &startedAt, &completedAt, &pausedAt,
		&t.TotalDevices, &t.PendingDevices, &t.DownloadingDevices, &t.InstallingDevices,
		&t.SucceededDevices, &t.FailedDevices, &t.CancelledDevices, &t.UpdatedAt,
		&t.InstallArgs, &t.InstallSuccessCodes, &t.NeedsAttendedDevices,
		&t.PreUninstallCommand, &t.PreUninstallWaitRegistryKeyGone, &t.PreUninstallTimeoutSeconds, &t.UpgradeKind,
	)
	if err != nil {
		return nil, err
	}
	if startedAt.Valid {
		t.StartedAt = &startedAt.Time
	}
	if completedAt.Valid {
		t.CompletedAt = &completedAt.Time
	}
	if pausedAt.Valid {
		t.PausedAt = &pausedAt.Time
	}
	return &t, nil
}

// UpdateReleaseTask retains only the existing terminal bookkeeping. Release
// start, resume and pause use the transactional operation owner.
func (s *PGStore) UpdateReleaseTask(t *ReleaseTask) error {
	if t == nil || t.Status != "completed" {
		return ErrOperationDenied
	}
	_, err := s.db.Exec(`UPDATE delivery.release_tasks SET status='completed',
		completed_at=COALESCE(completed_at,$2),updated_at=clock_timestamp()
		WHERE task_id=$1 AND status IN ('running','paused','completed')
		AND NOT EXISTS (SELECT FROM delivery.release_batches b WHERE b.task_id=$1
			AND NOT b.is_seed_batch AND b.status<>'completed')`, t.TaskID, t.CompletedAt)
	return err
}

// ListReleaseTasks - 列出升级任务
func (s *PGStore) ListReleaseTasks(status string, page, pageSize int) ([]*ReleaseTask, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	offset := (page - 1) * pageSize

	return listReleaseTaskPage(context.Background(), s.db, "($1='' OR status=$1)", []any{status}, pageSize, offset)
}

func (s *PGStore) ListReleaseTasksInRBACScope(ctx context.Context, status string, page, size int, scope RBACNodeProjection) ([]*ReleaseTask, int, error) {
	nodes, err := marshalRBACSelectors(scope.Nodes)
	if err != nil {
		return nil, 0, err
	}
	var tasks []*ReleaseTask
	var total int
	err = s.readScopeAuthorization(ctx, func(held context.Context, tx *sql.Tx) error {
		const predicate = "($1='' OR status=$1) AND reporting.jarvis_release_task_visible_v2(task_id,$2,$3)"
		var err error
		tasks, total, err = listReleaseTaskPage(held, tx, predicate, []any{status, scope.Global, nodes}, size, (page-1)*size)
		return err
	})
	return tasks, total, err
}

func listReleaseTaskPage(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, predicate string, args []any, limit, offset int) ([]*ReleaseTask, int, error) {
	const columns = `id,task_id,name,COALESCE(description,''),file_id,file_type,strategy,
		batch_interval_minutes,total_batches,batch_size,status,created_by,
		created_at,started_at,completed_at,paused_at,
		total_devices,pending_devices,downloading_devices,installing_devices,
		succeeded_devices,failed_devices,updated_at,install_args,install_success_codes,needs_attended_devices,
		pre_uninstall_command,pre_uninstall_wait_registry_key_gone,pre_uninstall_timeout_seconds,COALESCE(upgrade_kind,'')`
	from := " FROM delivery.release_tasks WHERE " + predicate
	var total int
	if err := q.QueryRowContext(ctx, "SELECT count(*)"+from, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	paging := fmt.Sprintf(" ORDER BY created_at DESC,task_id DESC LIMIT $%d OFFSET $%d", len(args)+1, len(args)+2)
	rows, err := q.QueryContext(ctx, "SELECT "+columns+from+paging, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	tasks, err := scanReleaseTaskPage(rows)
	return tasks, total, err
}

func scanReleaseTaskPage(rows *sql.Rows) ([]*ReleaseTask, error) {
	var tasks []*ReleaseTask
	for rows.Next() {
		var t ReleaseTask
		var startedAt, completedAt, pausedAt sql.NullTime

		err := rows.Scan(
			&t.ID, &t.TaskID, &t.Name, &t.Description, &t.FileID, &t.FileType,
			&t.Strategy, &t.BatchIntervalMinutes, &t.TotalBatches, &t.BatchSize,
			&t.Status, &t.CreatedBy, &t.CreatedAt, &startedAt, &completedAt, &pausedAt,
			&t.TotalDevices, &t.PendingDevices, &t.DownloadingDevices, &t.InstallingDevices,
			&t.SucceededDevices, &t.FailedDevices, &t.UpdatedAt,
			&t.InstallArgs, &t.InstallSuccessCodes, &t.NeedsAttendedDevices,
			&t.PreUninstallCommand, &t.PreUninstallWaitRegistryKeyGone, &t.PreUninstallTimeoutSeconds, &t.UpgradeKind,
		)
		if err != nil {
			return nil, err
		}
		if startedAt.Valid {
			t.StartedAt = &startedAt.Time
		}
		if completedAt.Valid {
			t.CompletedAt = &completedAt.Time
		}
		if pausedAt.Valid {
			t.PausedAt = &pausedAt.Time
		}
		tasks = append(tasks, &t)
	}
	return tasks, rows.Err()
}

// CreateReleaseBatches - 创建批次
func (s *PGStore) CreateReleaseBatches(taskID string, batches []*ReleaseBatch) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := insertReleaseBatches(tx, batches); err != nil {
		return err
	}
	return tx.Commit()
}

// ReleaseDraftStore commits the task and its formal memberships together.
// The management caller must hold the scope authority through this commit.
type ReleaseDraftStore interface {
	CreateReleaseDraft(context.Context, *ReleaseTask, []*ReleaseBatch, map[string][]string) error
}

func (s *PGStore) CreateReleaseDraft(ctx context.Context, task *ReleaseTask, batches []*ReleaseBatch, members map[string][]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := insertReleaseTask(ctx, tx, task); err != nil {
		return err
	}
	if err := insertReleaseBatches(tx, batches); err != nil {
		return err
	}
	for _, batch := range batches {
		if err := createReleaseBatchDevicesTx(tx, batch.BatchID, members[batch.BatchID], task.FileID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func insertReleaseBatches(tx *sql.Tx, batches []*ReleaseBatch) error {
	stmt, err := tx.Prepare(`
		INSERT INTO delivery.release_batches (task_id, batch_id, batch_number, status,
			strategy, batch_interval_minutes, total_devices, pending_devices, is_seed_batch)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, b := range batches {
		_, err = stmt.Exec(b.TaskID, b.BatchID, b.BatchNumber, b.Status,
			b.Strategy, b.BatchIntervalMinutes, b.TotalDevices, b.PendingDevices, b.IsSeedBatch)
		if err != nil {
			return err
		}
	}
	return nil
}

// CreateSeedReleaseBatch creates the dedicated, idempotent Super Seed prefetch batch.
func (s *PGStore) CreateSeedReleaseBatch(taskID string, batch *ReleaseBatch, devices []string, fileID string) error {
	if len(devices) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var batchID string
	err = tx.QueryRow(`
		INSERT INTO delivery.release_batches (task_id, batch_id, batch_number, status,
			strategy, batch_interval_minutes, total_devices, pending_devices, is_seed_batch)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $7, true)
		ON CONFLICT (task_id, batch_number) DO UPDATE SET
			total_devices = EXCLUDED.total_devices,
			pending_devices = EXCLUDED.pending_devices,
			is_seed_batch = true,
			updated_at = NOW()
		RETURNING batch_id
	`, taskID, batch.BatchID, SeedBatchNumber, batch.Status, SeedBatchStrategy, SeedBatchIntervalMinutes, len(devices)).Scan(&batchID)
	if err != nil {
		return err
	}
	batch.BatchID = batchID

	if err := createReleaseBatchDevicesTx(tx, batch.BatchID, devices, fileID); err != nil {
		return err
	}
	return tx.Commit()
}

// GetReleaseBatches - 获取任务的所有批次
func (s *PGStore) GetReleaseBatches(taskID string) ([]*ReleaseBatch, error) {
	rows, err := s.db.Query(`
		SELECT id, task_id, batch_id, batch_number, status, strategy,
			batch_interval_minutes, started_at, completed_at,
			total_devices, pending_devices, downloading_devices, installing_devices,
			succeeded_devices, failed_devices, cancelled_devices, is_seed_batch, created_at, updated_at
		FROM delivery.release_batches WHERE task_id = $1 ORDER BY batch_number`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var batches []*ReleaseBatch
	for rows.Next() {
		var b ReleaseBatch
		var startedAt, completedAt sql.NullTime

		err := rows.Scan(
			&b.ID, &b.TaskID, &b.BatchID, &b.BatchNumber, &b.Status, &b.Strategy,
			&b.BatchIntervalMinutes, &startedAt, &completedAt,
			&b.TotalDevices, &b.PendingDevices, &b.DownloadingDevices, &b.InstallingDevices,
			&b.SucceededDevices, &b.FailedDevices, &b.CancelledDevices, &b.IsSeedBatch, &b.CreatedAt, &b.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		if startedAt.Valid {
			b.StartedAt = &startedAt.Time
		}
		if completedAt.Valid {
			b.CompletedAt = &completedAt.Time
		}
		batches = append(batches, &b)
	}
	return batches, rows.Err()
}

// UpdateReleaseBatch - 更新批次
func (s *PGStore) UpdateReleaseBatch(b *ReleaseBatch) error {
	_, err := s.db.Exec(`
		UPDATE delivery.release_batches SET
			status = $1, started_at = $2, completed_at = $3,
			pending_devices = $4, downloading_devices = $5,
			installing_devices = $6, succeeded_devices = $7,
			failed_devices = $8, updated_at = NOW()
		WHERE batch_id = $9
	`, b.Status, b.StartedAt, b.CompletedAt,
		b.PendingDevices, b.DownloadingDevices, b.InstallingDevices,
		b.SucceededDevices, b.FailedDevices, b.BatchID)
	return err
}

// GetPendingBatches - 获取任务中待推送的批次
func (s *PGStore) GetPendingBatches(taskID string) ([]*ReleaseBatch, error) {
	rows, err := s.db.Query(`
		SELECT id, task_id, batch_id, batch_number, status, strategy,
			batch_interval_minutes, started_at, completed_at,
			total_devices, pending_devices, downloading_devices, installing_devices,
			succeeded_devices, failed_devices, cancelled_devices, is_seed_batch, created_at, updated_at
		FROM delivery.release_batches
		WHERE task_id = $1 AND status IN ('pending', 'pushing') AND is_seed_batch = false
		ORDER BY batch_number`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var batches []*ReleaseBatch
	for rows.Next() {
		var b ReleaseBatch
		var startedAt, completedAt sql.NullTime

		err := rows.Scan(
			&b.ID, &b.TaskID, &b.BatchID, &b.BatchNumber, &b.Status, &b.Strategy,
			&b.BatchIntervalMinutes, &startedAt, &completedAt,
			&b.TotalDevices, &b.PendingDevices, &b.DownloadingDevices, &b.InstallingDevices,
			&b.SucceededDevices, &b.FailedDevices, &b.CancelledDevices, &b.IsSeedBatch, &b.CreatedAt, &b.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		if startedAt.Valid {
			b.StartedAt = &startedAt.Time
		}
		if completedAt.Valid {
			b.CompletedAt = &completedAt.Time
		}
		batches = append(batches, &b)
	}
	return batches, rows.Err()
}

// CreateReleaseBatchDevices - 为批次创建设备记录
func (s *PGStore) CreateReleaseBatchDevices(batchID string, devices []string, fileID string) error {
	if len(devices) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := createReleaseBatchDevicesTx(tx, batchID, devices, fileID); err != nil {
		return err
	}
	return tx.Commit()
}

func createReleaseBatchDevicesTx(tx *sql.Tx, batchID string, devices []string, fileID string) error {
	stmt, err := tx.Prepare(`
		INSERT INTO delivery.release_batch_devices (batch_id, device_id, file_id, status)
		VALUES ($1, $2, $3, 'pending')
		ON CONFLICT (batch_id, device_id) DO NOTHING
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, deviceID := range devices {
		_, err = stmt.Exec(batchID, deviceID, fileID)
		if err != nil {
			return err
		}
	}
	return nil
}

// GetDeviceBatches - 获取设备参与的所有批次记录
func (s *PGStore) GetDeviceBatches(deviceID string) ([]*ReleaseBatchDevice, error) {
	rows, err := s.db.Query(`
		SELECT id, batch_id, device_id, file_id, status, downloaded_bytes,
			retry_count, max_retries, error_code, error_message,
			completion_path, peer_bytes, web_seed_bytes,
			ready_at, downloading_at, downloaded_at, installing_at,
			installed_at, failed_at, created_at, updated_at
		FROM delivery.release_batch_devices
		WHERE device_id = $1
		ORDER BY updated_at DESC`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var batches []*ReleaseBatchDevice
	for rows.Next() {
		var d ReleaseBatchDevice
		var readyAt, downloadingAt, downloadedAt, installingAt, installedAt, failedAt sql.NullTime
		var errorCode, errorMessage, completionPath sql.NullString

		err := rows.Scan(
			&d.ID, &d.BatchID, &d.DeviceID, &d.FileID, &d.Status, &d.DownloadedBytes,
			&d.RetryCount, &d.MaxRetries, &errorCode, &errorMessage,
			&completionPath, &d.PeerBytes, &d.WebSeedBytes,
			&readyAt, &downloadingAt, &downloadedAt, &installingAt,
			&installedAt, &failedAt, &d.CreatedAt, &d.UpdatedAt,
		)
		if err != nil {
			return nil, err
		}
		if errorCode.Valid {
			d.ErrorCode = errorCode.String
		}
		if errorMessage.Valid {
			d.ErrorMessage = errorMessage.String
		}
		if completionPath.Valid {
			d.CompletionPath = completionPath.String
		}
		if readyAt.Valid {
			d.ReadyAt = &readyAt.Time
		}
		if downloadingAt.Valid {
			d.DownloadingAt = &downloadingAt.Time
		}
		if downloadedAt.Valid {
			d.DownloadedAt = &downloadedAt.Time
		}
		if installingAt.Valid {
			d.InstallingAt = &installingAt.Time
		}
		if installedAt.Valid {
			d.InstalledAt = &installedAt.Time
		}
		if failedAt.Valid {
			d.FailedAt = &failedAt.Time
		}
		batches = append(batches, &d)
	}
	return batches, rows.Err()
}

// GetReleaseBatchDevices - 获取批次内设备列表
func (s *PGStore) GetReleaseBatchDevices(batchID string, status string, page, pageSize int) ([]*ReleaseBatchDevice, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 50
	}
	offset := (page - 1) * pageSize

	var total int
	var countQuery string
	var listQuery string
	var args []interface{}

	if status != "" {
		countQuery = "SELECT COUNT(*) FROM delivery.release_batch_devices WHERE batch_id = $1 AND status = $2"
		listQuery = `
			SELECT id, batch_id, device_id, file_id, status, downloaded_bytes,
				retry_count, max_retries, error_code, error_message,
				completion_path, peer_bytes, web_seed_bytes,
				ready_at, downloading_at, downloaded_at, installing_at,
				installed_at, failed_at, created_at, updated_at
			FROM delivery.release_batch_devices
			WHERE batch_id = $1 AND status = $2
			ORDER BY updated_at DESC LIMIT $3 OFFSET $4`
		args = []interface{}{batchID, status, pageSize, offset}
	} else {
		countQuery = "SELECT COUNT(*) FROM delivery.release_batch_devices WHERE batch_id = $1"
		listQuery = `
			SELECT id, batch_id, device_id, file_id, status, downloaded_bytes,
				retry_count, max_retries, error_code, error_message,
				completion_path, peer_bytes, web_seed_bytes,
				ready_at, downloading_at, downloaded_at, installing_at,
				installed_at, failed_at, created_at, updated_at
			FROM delivery.release_batch_devices
			WHERE batch_id = $1
			ORDER BY updated_at DESC LIMIT $2 OFFSET $3`
		args = []interface{}{batchID, pageSize, offset}
	}

	err := s.db.QueryRow(countQuery, args[:len(args)-2]...).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	rows, err := s.db.Query(listQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var devs []*ReleaseBatchDevice
	for rows.Next() {
		var d ReleaseBatchDevice
		var readyAt, downloadingAt, downloadedAt, installingAt, installedAt, failedAt sql.NullTime
		var errorCode, errorMessage, completionPath sql.NullString

		err := rows.Scan(
			&d.ID, &d.BatchID, &d.DeviceID, &d.FileID, &d.Status, &d.DownloadedBytes,
			&d.RetryCount, &d.MaxRetries, &errorCode, &errorMessage,
			&completionPath, &d.PeerBytes, &d.WebSeedBytes,
			&readyAt, &downloadingAt, &downloadedAt, &installingAt,
			&installedAt, &failedAt, &d.CreatedAt, &d.UpdatedAt,
		)
		if err != nil {
			return nil, 0, err
		}
		if errorCode.Valid {
			d.ErrorCode = errorCode.String
		}
		if errorMessage.Valid {
			d.ErrorMessage = errorMessage.String
		}
		if completionPath.Valid {
			d.CompletionPath = completionPath.String
		}
		if readyAt.Valid {
			d.ReadyAt = &readyAt.Time
		}
		if downloadingAt.Valid {
			d.DownloadingAt = &downloadingAt.Time
		}
		if downloadedAt.Valid {
			d.DownloadedAt = &downloadedAt.Time
		}
		if installingAt.Valid {
			d.InstallingAt = &installingAt.Time
		}
		if installedAt.Valid {
			d.InstalledAt = &installedAt.Time
		}
		if failedAt.Valid {
			d.FailedAt = &failedAt.Time
		}
		devs = append(devs, &d)
	}
	return devs, total, rows.Err()
}

// UpdateReleaseBatchDevice - 更新批次设备记录
func (s *PGStore) UpdateReleaseBatchDevice(d *ReleaseBatchDevice) error {
	_, err := s.ApplyReleaseStatusReport(context.Background(), d, ReleaseAttendanceEvidence{})
	return err
}

func updateReleaseBatchDeviceTx(ctx context.Context, tx *sql.Tx, d *ReleaseBatchDevice) error {
	// Installation-only reports from existing agents use zero when they have no new download count.
	result, err := tx.ExecContext(ctx, `
		UPDATE delivery.release_batch_devices SET
			status = $1,
			downloaded_bytes = CASE
				WHEN $2::bigint = 0 AND $1::varchar IN ('installing', 'installed', 'install_failed', 'needs_attended')
				THEN COALESCE(downloaded_bytes, 0)
				ELSE $2
			END,
			retry_count = $3,
			error_code = $4, error_message = $5,
			completion_path = COALESCE(NULLIF($6, ''), completion_path),
			peer_bytes = GREATEST(peer_bytes, $7),
			web_seed_bytes = GREATEST(web_seed_bytes, $8),
			ready_at = COALESCE(ready_at, $9),
			downloading_at = COALESCE(downloading_at, $10),
			downloaded_at = COALESCE(downloaded_at, $11),
			installing_at = COALESCE(installing_at, $12),
			installed_at = COALESCE(installed_at, $13),
			failed_at = $14,
			updated_at = NOW()
		WHERE batch_id = $15 AND device_id = $16
	`, d.Status, d.DownloadedBytes, d.RetryCount,
		d.ErrorCode, d.ErrorMessage, nullableString(d.CompletionPath),
		d.PeerBytes, d.WebSeedBytes,
		d.ReadyAt, d.DownloadingAt, d.DownloadedAt,
		d.InstallingAt, d.InstalledAt, d.FailedAt,
		d.BatchID, d.DeviceID)
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if rows == 0 {
		return fmt.Errorf("release batch device not found: batch_id=%s device_id=%s", d.BatchID, d.DeviceID)
	}
	return nil
}

// UpdateReleaseBatchDeviceStatus - 更新设备状态
func (s *PGStore) UpdateReleaseBatchDeviceStatus(deviceID, batchID string, releaseStatus v1.ReleaseDeviceStatus) error {
	now := time.Now()
	status := ReleaseDeviceStatusString(releaseStatus)
	if status == "" {
		return fmt.Errorf("unknown release device status: %s", releaseStatus.String())
	}
	ctx := context.Background()
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockReleaseOperationTaskForBatch(ctx, tx, batchID); err != nil {
		return err
	}
	var gate bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM delivery.release_batches b
		JOIN ops.operation_domain_bindings binding ON binding.release_task_id=b.task_id
		WHERE b.batch_id=$1)`, batchID).Scan(&gate); err != nil {
		return err
	}
	if gate {
		return ErrReleaseAttendanceEvidence
	}
	if err := lockDeviceEffectRows(ctx, tx, []string{deviceID}, false); err != nil {
		return err
	}
	switch status {
	case "ready", "installing":
		if err := deviceEffectConflict(ctx, tx, deviceID, deviceEffectLegacy); err != nil {
			return err
		}
	}
	if err := lockUnattendedReleaseDevice(ctx, tx, batchID, deviceID); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	switch releaseStatus {
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_PENDING:
		_, err = tx.Exec(
			"UPDATE delivery.release_batch_devices SET status = $1, updated_at = $2 WHERE batch_id = $3 AND device_id = $4",
			status, now, batchID, deviceID)
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_READY:
		_, err = tx.Exec(
			"UPDATE delivery.release_batch_devices SET status = $1, ready_at = COALESCE(ready_at, $2), updated_at = $2 WHERE batch_id = $3 AND device_id = $4",
			status, now, batchID, deviceID)
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADING:
		_, err = tx.Exec(
			"UPDATE delivery.release_batch_devices SET status = $1, downloading_at = COALESCE(downloading_at, $2), updated_at = $2 WHERE batch_id = $3 AND device_id = $4",
			status, now, batchID, deviceID)
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOADED:
		_, err = tx.Exec(
			"UPDATE delivery.release_batch_devices SET status = $1, downloaded_at = COALESCE(downloaded_at, $2), updated_at = $2 WHERE batch_id = $3 AND device_id = $4",
			status, now, batchID, deviceID)
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLING:
		_, err = tx.Exec(
			"UPDATE delivery.release_batch_devices SET status = $1, installing_at = COALESCE(installing_at, $2), updated_at = $2 WHERE batch_id = $3 AND device_id = $4",
			status, now, batchID, deviceID)
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALLED:
		_, err = tx.Exec(
			"UPDATE delivery.release_batch_devices SET status = $1, installed_at = COALESCE(installed_at, $2), updated_at = $2 WHERE batch_id = $3 AND device_id = $4",
			status, now, batchID, deviceID)
	case v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_DOWNLOAD_FAILED,
		v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_INSTALL_FAILED,
		v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_CANCELLED,
		v1.ReleaseDeviceStatus_RELEASE_DEVICE_STATUS_RETRYING:
		_, err = tx.Exec(
			"UPDATE delivery.release_batch_devices SET status = $1, failed_at = $2, updated_at = $2 WHERE batch_id = $3 AND device_id = $4",
			status, now, batchID, deviceID)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// FailReleaseBatchDeviceIfDeliverable atomically closes a release row after a
// deterministic capability denial. Terminal/device-executing states are never
// overwritten by a stale delivery attempt.
func (s *PGStore) FailReleaseBatchDeviceIfDeliverable(deviceID, batchID, status, errorCode, errorMessage string) (bool, error) {
	if status != "download_failed" && status != "install_failed" {
		return false, fmt.Errorf("invalid release capability failure status: %s", status)
	}
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := lockUnattendedReleaseDevice(ctx, tx, batchID, deviceID); errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrReleaseAttendanceEvidence) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	result, err := tx.Exec(`
		UPDATE delivery.release_batch_devices SET
			status = $1, error_code = $2, error_message = $3,
			failed_at = NOW(), updated_at = NOW()
		WHERE batch_id = $4 AND device_id = $5
		  AND status IN ('pending', 'ready', 'retrying', 'needs_attended')
	`, status, errorCode, errorMessage, batchID, deviceID)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows > 0, tx.Commit()
}

func releaseDeviceDeliverable(status string) bool {
	switch status {
	case "pending", "ready", "retrying", ReleaseDeviceStatusNeedsAttended:
		return true
	default:
		return false
	}
}

// CountReleaseBatchDevicesByStatus - 统计批次内各状态设备数量
func (s *PGStore) CountReleaseBatchDevicesByStatus(batchID string) (pending, downloading, installing, succeeded, failed int, err error) {
	rows, err := s.db.Query(`
		SELECT status, COUNT(*) FROM delivery.release_batch_devices
		WHERE batch_id = $1 GROUP BY status`, batchID)
	if err != nil {
		return 0, 0, 0, 0, 0, err
	}
	defer rows.Close()

	for rows.Next() {
		var s, count string
		if err := rows.Scan(&s, &count); err != nil {
			return 0, 0, 0, 0, 0, err
		}
		var n int
		fmt.Sscanf(count, "%d", &n)
		switch s {
		case "pending", "ready":
			pending += n
		case "downloading":
			downloading += n
		case "installing":
			installing += n
		case "downloaded":
			succeeded += n
		case "installed":
			succeeded += n
		case "download_failed", "install_failed":
			failed += n
		}
	}
	return pending, downloading, installing, succeeded, failed, rows.Err()
}

// GetDevicesByTarget - 根据 target 查询设备列表
func (s *PGStore) GetDevicesByTarget(targetType, targetValue string) ([]string, error) {
	var query string
	var args []interface{}

	switch targetType {
	case "region":
		query = `SELECT devices.id FROM fleet.devices
			WHERE status = 'online'
			  AND EXISTS (SELECT 1 FROM fleet.device_labels dl WHERE dl.device_id = devices.id AND dl.key = 'region' AND dl.value = $1)
			ORDER BY devices.id`
		args = []interface{}{targetValue}
	case "ids":
		query = "SELECT id FROM fleet.devices WHERE id = ANY(string_to_array($1, ',')) ORDER BY id"
		args = []interface{}{targetValue}
	case "label":
		labels, err := parseTargetLabels(targetValue)
		if err != nil {
			return nil, err
		}
		where := []string{"status = 'online'"}
		keys := make([]string, 0, len(labels))
		for key := range labels {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		idx := 1
		for i, key := range keys {
			value := labels[key]
			alias := fmt.Sprintf("dl_target_%d", i)
			where = append(where, fmt.Sprintf(
				"EXISTS (SELECT 1 FROM fleet.device_labels %s WHERE %s.device_id = devices.id AND %s.key = $%d AND %s.value = $%d)",
				alias, alias, alias, idx, alias, idx+1,
			))
			args = append(args, key, value)
			idx += 2
		}
		query = "SELECT id FROM fleet.devices WHERE " + strings.Join(where, " AND ") + " ORDER BY id"
	case "tags":
		tags := parseTargetCSV(targetValue)
		if len(tags) == 0 {
			return nil, fmt.Errorf("tags target value 不能为空")
		}
		where := []string{"status = 'online'"}
		for i, tag := range tags {
			alias := fmt.Sprintf("dt_target_%d", i)
			where = append(where, fmt.Sprintf(
				"EXISTS (SELECT 1 FROM fleet.device_tags %s WHERE %s.device_id = devices.id AND %s.tag = $%d)",
				alias, alias, alias, i+1,
			))
			args = append(args, tag)
		}
		query = "SELECT id FROM fleet.devices WHERE " + strings.Join(where, " AND ") + " ORDER BY id"
	case "all":
		query = "SELECT id FROM fleet.devices WHERE status = 'online' ORDER BY id"
	default:
		query = "SELECT id FROM fleet.devices WHERE status = 'online' ORDER BY id"
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func parseTargetLabels(raw string) (map[string]string, error) {
	labels := map[string]string{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key, value, ok := strings.Cut(part, "=")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !ok || key == "" || value == "" {
			return nil, fmt.Errorf("label target value 必须是 key=value[,key=value...]")
		}
		labels[key] = value
	}
	if len(labels) == 0 {
		return nil, fmt.Errorf("label target value 不能为空")
	}
	return labels, nil
}

func parseTargetCSV(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" || seen[part] {
			continue
		}
		seen[part] = true
		out = append(out, part)
	}
	return out
}

// GetDevicesByRegion - 根据区域获取在线设备ID
func (s *PGStore) GetDevicesByRegion(region string) ([]string, error) {
	return s.GetDevicesByTarget("region", region)
}

// GetOnlineDeviceIDs - 获取所有在线设备ID
func (s *PGStore) GetOnlineDeviceIDs() ([]string, error) {
	return s.GetDevicesByTarget("all", "")
}
