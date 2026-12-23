package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

const (
	ReleaseAttendanceDispatching     = "dispatching"
	ReleaseAttendanceAttending       = "attending"
	ReleaseAttendanceSucceeded       = "succeeded"
	ReleaseAttendanceFailed          = "failed"
	ReleaseAttendanceDispatchFailed  = "dispatch_failed"
	ReleaseAttendanceDeliveryUnknown = "delivery_unknown"

	activeReleaseAttendanceSQL = "'dispatching', 'attending', 'delivery_unknown'"
	releaseAttendedColumns     = `attempt_id, batch_id, device_id, command_id, revision,
		actor_id, actor_name, state, requested_at, dispatched_at, expires_at, resolved_at, COALESCE(result_code, '')`
)

var (
	ErrReleaseAttendanceBusy            = errors.New("installation attendance is already in progress")
	ErrReleaseAttendanceDeliveryUnknown = errors.New("installation attendance delivery is unresolved")
	ErrReleaseAttendanceRevision        = errors.New("release device revision changed")
	ErrReleaseAttendanceIneligible      = errors.New("release device is not eligible for installation attendance")
	ErrReleaseAttendanceEvidence        = errors.New("installation attendance report evidence is invalid")
)

type ReleaseAttendanceReservation struct {
	TaskID      string
	BatchID     string
	DeviceID    string
	FileID      string
	CommandID   string
	ActorID     string
	ActorName   string
	Revision    *time.Time
	RequestedAt time.Time
	ExpiresAt   time.Time
}

type ReleaseAttendanceEvidence struct {
	FileID    string
	DeviceIDs []string
	Tokens    []string
}

type ReleaseAttendanceWriter interface {
	ReserveReleaseAttendance(ctx context.Context, req ReleaseAttendanceReservation) (*ReleaseAttendedAttempt, error)
	FinalizeReleaseAttendance(ctx context.Context, attemptID, state, resultCode string) (*ReleaseAttendedAttempt, error)
}

type ReleaseStatusReportWriter interface {
	// ApplyReleaseStatusReport returns false without error for a verified but
	// irrelevant report that did not change the release row.
	ApplyReleaseStatusReport(context.Context, *ReleaseBatchDevice, ReleaseAttendanceEvidence) (bool, error)
}

func (a ReleaseAttendedAttempt) InFlight() bool {
	switch a.State {
	case ReleaseAttendanceDispatching, ReleaseAttendanceAttending, ReleaseAttendanceDeliveryUnknown:
		return true
	}
	return false
}

func scanReleaseAttendedAttempt(row rowScanner) (*ReleaseAttendedAttempt, error) {
	var a ReleaseAttendedAttempt
	err := row.Scan(&a.AttemptID, &a.BatchID, &a.DeviceID, &a.CommandID, &a.Revision,
		&a.ActorID, &a.ActorName, &a.State, &a.RequestedAt, &a.DispatchedAt, &a.ExpiresAt, &a.ResolvedAt, &a.ResultCode)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func copyReleaseAttendedAttempt(a ReleaseAttendedAttempt) ReleaseAttendedAttempt {
	if a.DispatchedAt != nil {
		at := *a.DispatchedAt
		a.DispatchedAt = &at
	}
	if a.ResolvedAt != nil {
		at := *a.ResolvedAt
		a.ResolvedAt = &at
	}
	return a
}

func (r ReleaseAttendanceReservation) valid() bool {
	return r.TaskID != "" && r.BatchID != "" && r.DeviceID != "" && r.FileID != "" && r.ActorID != "" &&
		r.CommandID != "" && !r.RequestedAt.IsZero() && r.ExpiresAt.After(r.RequestedAt)
}

func (r ReleaseAttendanceReservation) newAttempt(revision time.Time) ReleaseAttendedAttempt {
	return ReleaseAttendedAttempt{
		AttemptID: uuid.NewString(), BatchID: r.BatchID, DeviceID: r.DeviceID, CommandID: r.CommandID, Revision: revision,
		ActorID: r.ActorID, ActorName: r.ActorName, State: ReleaseAttendanceDispatching,
		RequestedAt: r.RequestedAt, ExpiresAt: r.ExpiresAt,
	}
}

func attendanceConflict(a *ReleaseAttendedAttempt, now time.Time) error {
	if a.State == ReleaseAttendanceDeliveryUnknown || !now.Before(a.ExpiresAt) {
		return ErrReleaseAttendanceDeliveryUnknown
	}
	return ErrReleaseAttendanceBusy
}

type lockedReleaseAttendanceDevice struct {
	fileID    string
	status    string
	updatedAt time.Time
}

// The release device row serializes reservation and every progress write that
// can affect an attendance attempt. Callers looking up a batch also lock the
// task and batch before entering this section.
func lockReleaseAttendanceDevice(ctx context.Context, tx *sql.Tx, batchID, deviceID string) (lockedReleaseAttendanceDevice, error) {
	var d lockedReleaseAttendanceDevice
	err := tx.QueryRowContext(ctx, `SELECT file_id, status, updated_at FROM delivery.release_batch_devices
		WHERE batch_id = $1 AND device_id = $2 FOR UPDATE`, batchID, deviceID).Scan(&d.fileID, &d.status, &d.updatedAt)
	return d, err
}

func activeReleaseAttendance(ctx context.Context, tx *sql.Tx, batchID, deviceID string) (*ReleaseAttendedAttempt, error) {
	a, err := scanReleaseAttendedAttempt(tx.QueryRowContext(ctx, `SELECT `+releaseAttendedColumns+
		` FROM delivery.release_attended_attempts WHERE batch_id = $1 AND device_id = $2
		AND state IN (`+activeReleaseAttendanceSQL+`) FOR UPDATE`, batchID, deviceID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return a, err
}

func lockUnattendedReleaseDevice(ctx context.Context, tx *sql.Tx, batchID, deviceID string) error {
	if _, err := lockReleaseAttendanceDevice(ctx, tx, batchID, deviceID); err != nil {
		return err
	}
	a, err := activeReleaseAttendance(ctx, tx, batchID, deviceID)
	if err != nil {
		return err
	}
	if a != nil {
		return ErrReleaseAttendanceEvidence
	}
	return nil
}

// ReserveReleaseAttendance no longer creates forward effects on PostgreSQL.
// The shared operation transaction owns creation of an attendance reservation.
func (s *PGStore) ReserveReleaseAttendance(context.Context, ReleaseAttendanceReservation) (*ReleaseAttendedAttempt, error) {
	return nil, ErrOperationDenied
}

func validAttendanceDispatchState(state string) bool {
	return state == ReleaseAttendanceAttending || state == ReleaseAttendanceDispatchFailed || state == ReleaseAttendanceDeliveryUnknown
}

func (s *PGStore) FinalizeReleaseAttendance(ctx context.Context, attemptID, state, resultCode string) (*ReleaseAttendedAttempt, error) {
	if !validAttendanceDispatchState(state) {
		return nil, ErrReleaseAttendanceIneligible
	}
	a, err := scanReleaseAttendedAttempt(s.db.QueryRowContext(ctx, `UPDATE delivery.release_attended_attempts SET state = $2,
		dispatched_at = CASE WHEN $2 = 'attending' THEN clock_timestamp() ELSE dispatched_at END,
		resolved_at = CASE WHEN $2 = 'dispatch_failed' THEN clock_timestamp() ELSE resolved_at END,
		result_code = $3 WHERE attempt_id = $1 AND state = 'dispatching' RETURNING `+releaseAttendedColumns,
		attemptID, state, nullableString(resultCode)))
	if errors.Is(err, sql.ErrNoRows) {
		// A fast authorized device result or deterministic capability denial
		// can settle this attempt before the dispatch result reaches the API.
		return scanReleaseAttendedAttempt(s.db.QueryRowContext(ctx, `SELECT `+releaseAttendedColumns+
			` FROM delivery.release_attended_attempts WHERE attempt_id = $1`, attemptID))
	}
	return a, err
}

func (e ReleaseAttendanceEvidence) targets(d *ReleaseBatchDevice, fileID string) bool {
	return e.FileID != "" && e.FileID == fileID &&
		len(e.DeviceIDs) == 1 && e.DeviceIDs[0] == d.DeviceID && len(e.Tokens) == 1 && e.Tokens[0] != ""
}

func (e ReleaseAttendanceEvidence) matchesToken(token string) bool {
	return token != "" && len(e.Tokens) == 1 && subtle.ConstantTimeCompare([]byte(token), []byte(e.Tokens[0])) == 1
}

func attendanceReportState(d *ReleaseBatchDevice) (allowed bool, state, code string) {
	switch d.Status {
	case "installing":
		return true, "", ""
	case "installed":
		return true, ReleaseAttendanceSucceeded, "INSTALLED"
	case "install_failed":
		code := d.ErrorCode
		if code == "" {
			code = "INSTALL_FAILED"
		}
		return true, ReleaseAttendanceFailed, code
	default:
		// In particular, a repeated needs_attended sentinel or a late
		// download report cannot reopen or complete an active attempt.
		return false, "", ""
	}
}

func (s *PGStore) ApplyReleaseStatusReport(ctx context.Context, d *ReleaseBatchDevice, evidence ReleaseAttendanceEvidence) (bool, error) {
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := lockReleaseOperationTaskForBatch(ctx, tx, d.BatchID); err != nil {
		return false, err
	}
	if err := lockDeviceEffectRows(ctx, tx, []string{d.DeviceID}, false); err != nil {
		return false, err
	}
	if d.Status == "ready" || d.Status == "installing" {
		if err := deviceEffectConflict(ctx, tx, d.DeviceID, deviceEffectLegacy); err != nil {
			return false, err
		}
	}
	// A release owned by the authenticated download carrier cannot be settled
	// through an ordinary status RPC, even after restarting in another mode.
	var dedicated bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.commands c
        WHERE c.device_id=$1 AND c.command_type=$2 AND CASE WHEN pg_input_is_valid(c.payload_json,'jsonb')
        THEN c.payload_json::jsonb->>'batch_id'=$3 END)`, d.DeviceID, StrictDownload, d.BatchID).Scan(&dedicated); err != nil {
		return false, err
	}
	if dedicated {
		return false, ErrStrictCommandNotDeliverable
	}
	current, err := lockReleaseAttendanceDevice(ctx, tx, d.BatchID, d.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("release batch device not found: batch_id=%s device_id=%s", d.BatchID, d.DeviceID)
	}
	if err != nil {
		return false, err
	}
	a, err := activeReleaseAttendance(ctx, tx, d.BatchID, d.DeviceID)
	if err != nil {
		return false, err
	}
	requestID, permit, requireOperation, historicalClaim, downloadOnly, err := releaseBoundReport(ctx, tx, d.DeviceID, d.BatchID, current.fileID)
	if err != nil {
		return false, err
	}
	var operationAttendance bool
	var state, code string
	if a != nil {
		if !evidence.targets(d, current.fileID) {
			return false, ErrReleaseAttendanceEvidence
		}
		var token sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT device_token FROM fleet.device_enrollments
			WHERE device_id = $1 AND status = $2 FOR SHARE`, d.DeviceID, EnrollmentStatusActive).Scan(&token)
		if errors.Is(err, sql.ErrNoRows) {
			return false, ErrReleaseAttendanceEvidence
		}
		if err != nil {
			return false, err
		}
		if !evidence.matchesToken(token.String) {
			return false, ErrReleaseAttendanceEvidence
		}
		var slotState string
		err = tx.QueryRowContext(ctx, `SELECT state FROM ops.operation_permits
			WHERE request_id=$1 AND verb='release.attend_install' AND device_id=$2 AND effect_slot=$3`,
			a.AttemptID, d.DeviceID, releaseAttendanceSlot(d.BatchID)).Scan(&slotState)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
		operationAttendance = err == nil
		if operationAttendance && slotState != "claimed" && slotState != "unknown" {
			return false, ErrReleaseAttendanceEvidence
		}
		var allowed bool
		allowed, state, code = attendanceReportState(d)
		if !allowed {
			return false, nil
		}
	}
	if requireOperation && !operationAttendance {
		if requestID == "" && !historicalClaim || !evidence.targets(d, current.fileID) {
			return false, ErrReleaseAttendanceEvidence
		}
		enrollment, err := readCommandEnrollment(ctx, tx, d.DeviceID)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !evidence.matchesToken(enrollment.token) {
			return false, ErrReleaseAttendanceEvidence
		}
		if err != nil {
			return false, err
		}
		if permit == "succeeded" || permit == "failed" {
			return false, nil
		}
	}
	if err := updateReleaseBatchDeviceTx(ctx, tx, d); err != nil {
		return false, err
	}
	if state != "" {
		if err := resolveReleaseAttendanceTx(ctx, tx, a.AttemptID, state, code); err != nil {
			return false, err
		}
	}
	var operationChanged bool
	if operationAttendance && state != "" {
		outcome := "failed"
		if state == ReleaseAttendanceSucceeded {
			outcome = "succeeded"
		}
		operationChanged, err = settleReleaseOperationSlotTx(ctx, tx, a.AttemptID, d.DeviceID, releaseAttendanceSlot(d.BatchID), outcome)
		if err != nil {
			return false, err
		}
	}
	if requestID != "" && permit != "succeeded" && permit != "failed" {
		if outcome := releaseStatusOperationOutcome(d.Status, downloadOnly); outcome != "" {
			changed, err := settleReleaseOperationSlotTx(ctx, tx, requestID, d.DeviceID, releaseBatchSlot(d.BatchID), outcome)
			if err != nil {
				return false, err
			}
			operationChanged = operationChanged || changed
		}
	}
	if operationChanged {
		if err := advanceOperationEvents(ctx, tx); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func resolveReleaseAttendanceTx(ctx context.Context, tx *sql.Tx, attemptID, state, code string) error {
	_, err := tx.ExecContext(ctx, `UPDATE delivery.release_attended_attempts
		SET state = $2, result_code = $3, resolved_at = clock_timestamp() WHERE attempt_id = $1`,
		attemptID, state, nullableString(code))
	return err
}

func (s *MockStore) activeReleaseAttendanceLocked(batchID, deviceID string) *ReleaseAttendedAttempt {
	for i := range s.releaseAttendedAttempts {
		a := &s.releaseAttendedAttempts[i]
		if a.BatchID == batchID && a.DeviceID == deviceID && a.InFlight() {
			return a
		}
	}
	return nil
}

func (s *MockStore) ReserveReleaseAttendance(ctx context.Context, req ReleaseAttendanceReservation) (*ReleaseAttendedAttempt, error) {
	if !req.valid() {
		return nil, ErrReleaseAttendanceIneligible
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var task *ReleaseTask
	for i := range s.releaseTasks {
		if s.releaseTasks[i].TaskID == req.TaskID {
			task = &s.releaseTasks[i]
			break
		}
	}
	var batch *ReleaseBatch
	for i := range s.releaseBatches {
		if s.releaseBatches[i].TaskID == req.TaskID && s.releaseBatches[i].BatchID == req.BatchID {
			batch = &s.releaseBatches[i]
			break
		}
	}
	if task == nil || task.FileID != req.FileID || batch == nil || batch.IsSeedBatch {
		return nil, ErrReleaseAttendanceIneligible
	}
	for i := range s.batchDevices {
		d := &s.batchDevices[i]
		if d.BatchID != req.BatchID || d.DeviceID != req.DeviceID || d.FileID != req.FileID {
			continue
		}
		if current := s.activeReleaseAttendanceLocked(d.BatchID, d.DeviceID); current != nil {
			out := copyReleaseAttendedAttempt(*current)
			return &out, attendanceConflict(current, req.RequestedAt)
		}
		if task.Status != "running" || batch.Status != "pushing" {
			return nil, ErrReleaseAttendanceIneligible
		}
		if req.Revision != nil && (!d.UpdatedAt.Equal(*req.Revision) || d.Status != ReleaseDeviceStatusNeedsAttended) {
			return nil, ErrReleaseAttendanceRevision
		}
		if d.Status != ReleaseDeviceStatusNeedsAttended {
			return nil, ErrReleaseAttendanceIneligible
		}
		for _, attempt := range s.releaseAttendedAttempts {
			if attempt.CommandID == req.CommandID {
				return nil, ErrReleaseAttendanceIneligible
			}
		}
		a := req.newAttempt(d.UpdatedAt)
		s.releaseAttendedAttempts = append(s.releaseAttendedAttempts, a)
		return &a, nil
	}
	return nil, ErrReleaseAttendanceIneligible
}

func (s *MockStore) FinalizeReleaseAttendance(ctx context.Context, attemptID, state, resultCode string) (*ReleaseAttendedAttempt, error) {
	if !validAttendanceDispatchState(state) {
		return nil, ErrReleaseAttendanceIneligible
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for i := range s.releaseAttendedAttempts {
		a := &s.releaseAttendedAttempts[i]
		if a.AttemptID != attemptID {
			continue
		}
		if a.State == ReleaseAttendanceDispatching {
			a.State, a.ResultCode = state, resultCode
			now := time.Now()
			switch state {
			case ReleaseAttendanceAttending:
				a.DispatchedAt = &now
			case ReleaseAttendanceDispatchFailed:
				a.ResolvedAt = &now
			}
		}
		out := copyReleaseAttendedAttempt(*a)
		return &out, nil
	}
	return nil, sql.ErrNoRows
}

func (s *MockStore) ApplyReleaseStatusReport(ctx context.Context, d *ReleaseBatchDevice, evidence ReleaseAttendanceEvidence) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	for i := range s.batchDevices {
		current := &s.batchDevices[i]
		if current.BatchID != d.BatchID || current.DeviceID != d.DeviceID {
			continue
		}
		if a := s.activeReleaseAttendanceLocked(d.BatchID, d.DeviceID); a != nil {
			enrollment := s.enrollments[d.DeviceID]
			if !evidence.targets(d, current.FileID) || enrollment.Status != EnrollmentStatusActive ||
				!evidence.matchesToken(enrollment.DeviceToken) {
				return false, ErrReleaseAttendanceEvidence
			}
			allowed, state, code := attendanceReportState(d)
			if !allowed {
				return false, nil
			}
			if state != "" {
				now := time.Now()
				a.State, a.ResultCode, a.ResolvedAt = state, code, &now
			}
		}
		updateMockReleaseBatchDevice(current, d)
		return true, nil
	}
	return false, fmt.Errorf("release operations not supported in mock store")
}

func updateMockReleaseBatchDevice(current, d *ReleaseBatchDevice) {
	current.Status, current.RetryCount = d.Status, d.RetryCount
	current.ErrorCode, current.ErrorMessage = d.ErrorCode, d.ErrorMessage
	if d.DownloadedBytes != 0 {
		current.DownloadedBytes = d.DownloadedBytes
	} else {
		switch d.Status {
		case "installing", "installed", "install_failed", ReleaseDeviceStatusNeedsAttended:
		default:
			current.DownloadedBytes = 0
		}
	}
	if d.CompletionPath != "" {
		current.CompletionPath = d.CompletionPath
	}
	current.PeerBytes = max(current.PeerBytes, d.PeerBytes)
	current.WebSeedBytes = max(current.WebSeedBytes, d.WebSeedBytes)
	for _, p := range []struct {
		dst **time.Time
		src *time.Time
	}{
		{&current.ReadyAt, d.ReadyAt}, {&current.DownloadingAt, d.DownloadingAt},
		{&current.DownloadedAt, d.DownloadedAt}, {&current.InstallingAt, d.InstallingAt},
		{&current.InstalledAt, d.InstalledAt},
	} {
		if *p.dst == nil && p.src != nil {
			*p.dst = p.src
		}
	}
	current.FailedAt, current.UpdatedAt = d.FailedAt, time.Now()
}

// SeedReleaseAttendanceForTest places synthetic rows into the mock without
// introducing a second release creation contract.
func (s *MockStore) SeedReleaseAttendanceForTest(task ReleaseTask, batch ReleaseBatch, d ReleaseBatchDevice, enrollment *EnrollmentRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.releaseTasks = upsertFixture(s.releaseTasks, task, func(t ReleaseTask) bool { return t.TaskID == task.TaskID })
	s.releaseBatches = upsertFixture(s.releaseBatches, batch, func(b ReleaseBatch) bool { return b.BatchID == batch.BatchID })
	s.batchDevices = upsertFixture(s.batchDevices, d, func(r ReleaseBatchDevice) bool {
		return r.BatchID == d.BatchID && r.DeviceID == d.DeviceID
	})
	if enrollment != nil {
		s.enrollments[d.DeviceID] = *enrollment
	}
}

func upsertFixture[T any](rows []T, item T, same func(T) bool) []T {
	for i, row := range rows {
		if same(row) {
			rows[i] = item
			return rows
		}
	}
	return append(rows, item)
}
