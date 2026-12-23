// ============================================================
// release_stats.go - 升级统计重算
// ============================================================

package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// RecalcReleaseTaskStats - 重新计算任务统计数据
func (s *PGStore) RecalcReleaseTaskStats(taskID string) error {
	rows, err := s.db.Query(`
		SELECT rbd.status, COUNT(*)
		FROM delivery.release_batch_devices rbd
		JOIN delivery.release_batches rb ON rbd.batch_id = rb.batch_id
		WHERE rb.task_id = $1 AND rb.is_seed_batch = false
		GROUP BY rbd.status`, taskID)
	if err != nil {
		return err
	}
	defer rows.Close()

	var pending, downloading, installing, succeeded, failed, cancelled, needsAttended int
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return err
		}
		switch status {
		case "pending", "ready":
			pending += count
		case "downloading":
			downloading += count
		case "installing":
			installing += count
		case "downloaded", "installed":
			succeeded += count
		case "download_failed", "install_failed", "retrying":
			failed += count
		case "needs_attended":
			// 需人工接管:独立子态,不计 succeeded/failed,单独 rollup(E2.1)。
			needsAttended += count
		case "cancelled":
			cancelled += count
		}
	}

	_, err = s.db.Exec(`
		UPDATE delivery.release_tasks SET
			pending_devices = $1,
			downloading_devices = $2,
			installing_devices = $3,
			succeeded_devices = $4,
			failed_devices = $5,
			cancelled_devices = $6,
			needs_attended_devices = $7,
			updated_at = NOW()
		WHERE task_id = $8
	`, pending, downloading, installing, succeeded, failed, cancelled, needsAttended, taskID)
	return err
}

// RecalcReleaseBatchStats - 重新计算批次统计数据
func (s *PGStore) RecalcReleaseBatchStats(batchID string) error {
	rows, err := s.db.Query(`
		SELECT status, COUNT(*) FROM delivery.release_batch_devices
		WHERE batch_id = $1 GROUP BY status`, batchID)
	if err != nil {
		return err
	}
	defer rows.Close()

	var pending, downloading, installing, succeeded, failed, cancelled int
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return err
		}
		switch status {
		case "pending", "ready":
			pending += count
		case "downloading":
			downloading += count
		case "installing":
			installing += count
		case "downloaded", "installed":
			succeeded += count
		case "download_failed", "install_failed", "retrying":
			failed += count
		case "needs_attended":
			// 需人工接管:显式排除于 succeeded/failed。批次级独立计数由看板从设备列表
			// 即时统计(E2),release_batches 不持久化该列;任务级 rollup 见 release_tasks。
		case "cancelled":
			cancelled += count
		}
	}

	_, err = s.db.Exec(`
		UPDATE delivery.release_batches SET
			pending_devices = $1,
			downloading_devices = $2,
			installing_devices = $3,
			succeeded_devices = $4,
			failed_devices = $5,
			cancelled_devices = $6,
			updated_at = NOW()
		WHERE batch_id = $7
	`, pending, downloading, installing, succeeded, failed, cancelled, batchID)
	return err
}

// GetErrorCodeStats returns error-code distribution for a release batch.
func (s *PGStore) GetErrorCodeStats(batchID string) (map[string]int, error) {
	rows, err := s.db.Query(`
		SELECT COALESCE(error_code, ''), COUNT(*)
		FROM delivery.release_batch_devices
		WHERE batch_id = $1
		GROUP BY COALESCE(error_code, '')
	`, batchID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stats := make(map[string]int)
	for rows.Next() {
		var code string
		var count int
		if err := rows.Scan(&code, &count); err != nil {
			return nil, err
		}
		stats[code] = count
	}
	return stats, rows.Err()
}

// GetDeviceErrorRate returns the ratio of failed release records in the recent window.
func (s *PGStore) GetDeviceErrorRate(deviceID string, window time.Duration) (float64, error) {
	if window <= 0 {
		window = 5 * time.Minute
	}
	var failed, total int
	err := s.db.QueryRow(`
		SELECT
			COUNT(*) FILTER (WHERE failed_at > NOW() - ($2 * INTERVAL '1 second')),
			COUNT(*) FILTER (WHERE updated_at > NOW() - ($2 * INTERVAL '1 second'))
		FROM delivery.release_batch_devices
		WHERE device_id = $1
	`, deviceID, int64(window.Seconds())).Scan(&failed, &total)
	if err != nil {
		return 0, err
	}
	if total == 0 {
		return 0, nil
	}
	return float64(failed) / float64(total), nil
}

// CheckBatchComplete - 检查批次是否所有设备都有终态
func (s *PGStore) CheckBatchComplete(batchID string) (bool, error) {
	var pendingCount int
	err := s.db.QueryRow(`
		SELECT COUNT(*) FROM delivery.release_batch_devices
		WHERE batch_id = $1
		  AND status NOT IN ('downloaded', 'installed', 'download_failed', 'install_failed', 'cancelled')
	`, batchID).Scan(&pendingCount)
	if err != nil {
		return false, err
	}
	return pendingCount == 0, nil
}

// UpdateBatchDeviceDownloadedBytes - 更新设备下载进度
func (s *PGStore) UpdateBatchDeviceDownloadedBytes(deviceID, batchID string, bytes int64) error {
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockUnattendedReleaseDevice(ctx, tx, batchID, deviceID); errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	_, err = tx.Exec(`
		UPDATE delivery.release_batch_devices SET downloaded_bytes = $1, updated_at = NOW()
		WHERE batch_id = $2 AND device_id = $3
	`, bytes, batchID, deviceID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// GetReleaseBatchDevice - 获取批次设备记录
func (s *PGStore) GetReleaseBatchDevice(batchID, deviceID string) (*ReleaseBatchDevice, error) {
	row := s.db.QueryRow(`
		SELECT id, batch_id, device_id, file_id, status, downloaded_bytes,
			retry_count, max_retries, error_code, error_message,
			completion_path, peer_bytes, web_seed_bytes,
			ready_at, downloading_at, downloaded_at, installing_at,
			installed_at, failed_at, created_at, updated_at
		FROM delivery.release_batch_devices
		WHERE batch_id = $1 AND device_id = $2`, batchID, deviceID)

	var d ReleaseBatchDevice
	var readyAt, downloadingAt, downloadedAt, installingAt, installedAt, failedAt sql.NullTime
	var errorCode, errorMessage, completionPath sql.NullString

	err := row.Scan(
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
	return &d, nil
}
