package store

import (
	"context"
	"database/sql"
	"sort"

	"github.com/lib/pq"
)

// ReleaseAttendanceReader provides the latest attempt for a single batch
// member. An unresolved attempt always takes precedence over attempt history.
type ReleaseAttendanceReader interface {
	GetReleaseAttendance(context.Context, string, string) (*ReleaseAttendedAttempt, error)
}

// ReleaseAttendanceReports provides management-only projections.
// Callers must establish release membership visibility before requesting data.
type ReleaseAttendanceReports interface {
	ListReleaseAttendanceAudit(context.Context, string, int, int) ([]*ReleaseAttendedAttempt, int, error)
	ListDeviceReleaseAttendances(context.Context, string, []string) (map[string]*ReleaseAttendedAttempt, error)
}

type ReleaseAttendanceBatchReader interface {
	ReadReleaseAttendanceBatch(context.Context, string, string, string, int, int) (ReleaseAttendanceBatchPage, error)
}

type ReleaseAttendanceBatchPage struct {
	Devices       []*ReleaseBatchDevice
	Attempts      map[string]*ReleaseAttendedAttempt
	Total         int
	NeedsAttended int
	Attending     int
}

const latestAttendanceOrder = `(state IN (` + activeReleaseAttendanceSQL + `)) DESC, requested_at DESC, attempt_id DESC`

func (s *PGStore) GetReleaseAttendance(ctx context.Context, batchID, deviceID string) (*ReleaseAttendedAttempt, error) {
	return scanReleaseAttendedAttempt(s.db.QueryRowContext(ctx, `SELECT `+releaseAttendedColumns+`
		FROM delivery.release_attended_attempts WHERE batch_id=$1 AND device_id=$2
		ORDER BY `+latestAttendanceOrder+` LIMIT 1`, batchID, deviceID))
}

const batchAttendanceFrom = `FROM delivery.release_batch_devices d
	LEFT JOIN delivery.release_attended_attempts live ON live.batch_id=d.batch_id AND live.device_id=d.device_id
		AND live.state IN (` + activeReleaseAttendanceSQL + `)
	WHERE d.batch_id=$1`

const batchAttendanceFilter = `($2='' OR d.status=$2) AND
	($3='' OR $3='attending' AND live.attempt_id IS NOT NULL OR
	 $3='needs_attended' AND live.attempt_id IS NULL AND d.status='needs_attended')`

// ReadReleaseAttendanceBatch applies both filters before pagination. The
// counts and latest visible attempts come from the same database snapshot.
func (s *PGStore) ReadReleaseAttendanceBatch(ctx context.Context, batchID, status, attendance string, page, pageSize int) (ReleaseAttendanceBatchPage, error) {
	var result ReleaseAttendanceBatchPage
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `SELECT
		COUNT(*) FILTER (WHERE `+batchAttendanceFilter+`),
		COUNT(*) FILTER (WHERE d.status='needs_attended' AND live.attempt_id IS NULL),
		COUNT(live.attempt_id) `+batchAttendanceFrom, batchID, status, attendance).
		Scan(&result.Total, &result.NeedsAttended, &result.Attending)
	if err != nil {
		return result, err
	}
	limit, offset := filePage(page, pageSize)
	if offset >= int64(result.Total) {
		return result, tx.Commit()
	}
	result.Devices, err = readAttendanceBatchDevices(ctx, tx, batchID, status, attendance, limit, offset)
	if err != nil {
		return result, err
	}

	deviceIDs := make([]string, 0, len(result.Devices))
	for _, d := range result.Devices {
		deviceIDs = append(deviceIDs, d.DeviceID)
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT ON (device_id) `+releaseAttendedColumns+`
		FROM delivery.release_attended_attempts WHERE batch_id=$1 AND device_id=ANY($2)
		ORDER BY device_id, `+latestAttendanceOrder, batchID, pq.Array(deviceIDs))
	if err != nil {
		return result, err
	}
	attempts, err := readReleaseAttendanceRows(rows)
	if err != nil {
		return result, err
	}
	result.Attempts = make(map[string]*ReleaseAttendedAttempt, len(attempts))
	for _, attempt := range attempts {
		result.Attempts[attempt.DeviceID] = attempt
	}
	return result, tx.Commit()
}

func readAttendanceBatchDevices(ctx context.Context, tx *sql.Tx, batchID, status, attendance string, limit int, offset int64) ([]*ReleaseBatchDevice, error) {
	rows, err := tx.QueryContext(ctx, `SELECT d.id, d.batch_id, d.device_id, d.file_id, d.status, d.downloaded_bytes,
		d.retry_count, d.max_retries, COALESCE(d.error_code, ''), COALESCE(d.error_message, ''), COALESCE(d.completion_path, ''),
		d.peer_bytes, d.web_seed_bytes, d.ready_at, d.downloading_at, d.downloaded_at, d.installing_at, d.installed_at,
		d.failed_at, d.created_at, d.updated_at `+batchAttendanceFrom+
		` AND (`+batchAttendanceFilter+`) ORDER BY d.updated_at DESC, d.id DESC LIMIT $4 OFFSET $5`,
		batchID, status, attendance, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var devices []*ReleaseBatchDevice
	for rows.Next() {
		var d ReleaseBatchDevice
		if err := rows.Scan(&d.ID, &d.BatchID, &d.DeviceID, &d.FileID, &d.Status, &d.DownloadedBytes, &d.RetryCount, &d.MaxRetries,
			&d.ErrorCode, &d.ErrorMessage, &d.CompletionPath, &d.PeerBytes, &d.WebSeedBytes, &d.ReadyAt, &d.DownloadingAt,
			&d.DownloadedAt, &d.InstallingAt, &d.InstalledAt, &d.FailedAt, &d.CreatedAt, &d.UpdatedAt); err != nil {
			return nil, err
		}
		devices = append(devices, &d)
	}
	return devices, rows.Err()
}

func readReleaseAttendanceRows(rows *sql.Rows) ([]*ReleaseAttendedAttempt, error) {
	defer rows.Close()
	attempts := []*ReleaseAttendedAttempt{}
	for rows.Next() {
		attempt, err := scanReleaseAttendedAttempt(rows)
		if err != nil {
			return nil, err
		}
		attempts = append(attempts, attempt)
	}
	return attempts, rows.Err()
}

func (s *PGStore) ListDeviceReleaseAttendances(ctx context.Context, deviceID string, batchIDs []string) (map[string]*ReleaseAttendedAttempt, error) {
	result := make(map[string]*ReleaseAttendedAttempt)
	if len(batchIDs) == 0 {
		return result, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT ON (batch_id) `+releaseAttendedColumns+`
		FROM delivery.release_attended_attempts WHERE device_id=$1 AND batch_id=ANY($2)
		ORDER BY batch_id, `+latestAttendanceOrder, deviceID, pq.Array(batchIDs))
	if err != nil {
		return nil, err
	}
	attempts, err := readReleaseAttendanceRows(rows)
	if err != nil {
		return nil, err
	}
	for _, attempt := range attempts {
		result[attempt.BatchID] = attempt
	}
	return result, nil
}

func (s *PGStore) ListReleaseAttendanceAudit(ctx context.Context, batchID string, page, pageSize int) ([]*ReleaseAttendedAttempt, int, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var total int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM delivery.release_attended_attempts WHERE batch_id=$1`, batchID).
		Scan(&total); err != nil {
		return nil, 0, err
	}
	limit, offset := filePage(page, pageSize)
	if offset >= int64(total) {
		return []*ReleaseAttendedAttempt{}, total, tx.Commit()
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+releaseAttendedColumns+` FROM delivery.release_attended_attempts
		WHERE batch_id=$1 ORDER BY requested_at DESC, attempt_id DESC LIMIT $2 OFFSET $3`, batchID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	attempts, err := readReleaseAttendanceRows(rows)
	if err != nil {
		return nil, 0, err
	}
	return attempts, total, tx.Commit()
}

func releaseAttendanceNewer(a, b ReleaseAttendedAttempt) bool {
	if !a.RequestedAt.Equal(b.RequestedAt) {
		return a.RequestedAt.After(b.RequestedAt)
	}
	return a.AttemptID > b.AttemptID
}

func releaseAttendancePreferred(a ReleaseAttendedAttempt, b *ReleaseAttendedAttempt) bool {
	if b == nil || a.InFlight() != b.InFlight() {
		return b == nil || a.InFlight()
	}
	return releaseAttendanceNewer(a, *b)
}

func (s *MockStore) latestReleaseAttendanceLocked(batchID, deviceID string) *ReleaseAttendedAttempt {
	var latest *ReleaseAttendedAttempt
	for i := range s.releaseAttendedAttempts {
		a := &s.releaseAttendedAttempts[i]
		if a.BatchID == batchID && a.DeviceID == deviceID && releaseAttendancePreferred(*a, latest) {
			latest = a
		}
	}
	if latest == nil {
		return nil
	}
	copy := copyReleaseAttendedAttempt(*latest)
	return &copy
}

func (s *MockStore) GetReleaseAttendance(ctx context.Context, batchID, deviceID string) (*ReleaseAttendedAttempt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	attempt := s.latestReleaseAttendanceLocked(batchID, deviceID)
	if attempt == nil {
		return nil, sql.ErrNoRows
	}
	return attempt, nil
}

func (s *MockStore) ReadReleaseAttendanceBatch(ctx context.Context, batchID, status, attendance string, page, pageSize int) (ReleaseAttendanceBatchPage, error) {
	if err := ctx.Err(); err != nil {
		return ReleaseAttendanceBatchPage{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	result := ReleaseAttendanceBatchPage{Attempts: make(map[string]*ReleaseAttendedAttempt)}
	for _, device := range s.batchDevices {
		if device.BatchID != batchID {
			continue
		}
		attempt := s.latestReleaseAttendanceLocked(batchID, device.DeviceID)
		active := attempt != nil && attempt.InFlight()
		needsAttended := device.Status == ReleaseDeviceStatusNeedsAttended && !active
		if active {
			result.Attending++
		}
		if needsAttended {
			result.NeedsAttended++
		}
		if status != "" && status != device.Status || attendance == "attending" && !active ||
			attendance == "needs_attended" && !needsAttended {
			continue
		}
		result.Devices = append(result.Devices, &device)
		if attempt != nil {
			result.Attempts[device.DeviceID] = attempt
		}
	}
	sort.Slice(result.Devices, func(i, j int) bool {
		a, b := result.Devices[i], result.Devices[j]
		if !a.UpdatedAt.Equal(b.UpdatedAt) {
			return a.UpdatedAt.After(b.UpdatedAt)
		}
		return a.ID > b.ID
	})
	result.Total = len(result.Devices)
	limit, offset := filePage(page, pageSize)
	start := int(min(offset, int64(result.Total)))
	result.Devices = result.Devices[start : start+min(limit, result.Total-start)]
	return result, nil
}

func (s *MockStore) ListDeviceReleaseAttendances(ctx context.Context, deviceID string, batchIDs []string) (map[string]*ReleaseAttendedAttempt, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	result := make(map[string]*ReleaseAttendedAttempt)
	for _, batchID := range batchIDs {
		if attempt := s.latestReleaseAttendanceLocked(batchID, deviceID); attempt != nil {
			result[batchID] = attempt
		}
	}
	return result, nil
}

func (s *MockStore) ListReleaseAttendanceAudit(ctx context.Context, batchID string, page, pageSize int) ([]*ReleaseAttendedAttempt, int, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	attempts := []*ReleaseAttendedAttempt{}
	for _, a := range s.releaseAttendedAttempts {
		if a.BatchID == batchID {
			copy := copyReleaseAttendedAttempt(a)
			attempts = append(attempts, &copy)
		}
	}
	sort.Slice(attempts, func(i, j int) bool { return releaseAttendanceNewer(*attempts[i], *attempts[j]) })
	total := len(attempts)
	limit, offset := filePage(page, pageSize)
	start := int(min(offset, int64(total)))
	return attempts[start : start+min(limit, total-start)], total, nil
}
