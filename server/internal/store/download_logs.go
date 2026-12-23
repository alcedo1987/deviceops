// ============================================================
// download_logs.go - 下载日志
// ============================================================

package store

// CreateFileDownloadLog - 创建下载日志
func (s *PGStore) CreateFileDownloadLog(l *FileDownloadLog) error {
	_, err := s.db.Exec(`
		INSERT INTO delivery.file_download_logs (file_id, device_id, batch_id,
			bytes_downloaded, total_bytes, duration_ms, source, error_code, error_message)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
	`, l.FileID, l.DeviceID, l.BatchID, l.BytesDownloaded, l.TotalBytes,
		l.DurationMs, l.Source, l.ErrorCode, l.ErrorMessage)
	return err
}
