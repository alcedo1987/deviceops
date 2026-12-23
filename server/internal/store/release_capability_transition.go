package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

// ReleaseCapabilityDenyRequest describes one deterministic specialized-policy
// denial. CommandID/CommandUUID are optional because preflight and attended
// delivery do not necessarily have a persisted command row.
type ReleaseCapabilityDenyRequest struct {
	DeviceID      string
	BatchID       string
	FailureStatus string
	ErrorCode     string
	ErrorMessage  string
	CommandID     string
	CommandUUID   string
}

type ReleaseCapabilityDenyResult struct {
	ReleaseTransitioned bool
	ReleaseTerminal     bool
	CommandRejected     bool
}

func validateReleaseCapabilityDeny(req ReleaseCapabilityDenyRequest) error {
	if req.DeviceID == "" || req.BatchID == "" {
		return fmt.Errorf("release capability deny requires device_id and batch_id")
	}
	if req.FailureStatus != "download_failed" && req.FailureStatus != "install_failed" {
		return fmt.Errorf("invalid release capability failure status: %s", req.FailureStatus)
	}
	return nil
}

// ApplyReleaseCapabilityDeny atomically closes a deterministic release deny,
// recomputes rollups/completion, and only then consumes the optional command
// retry carrier. The task row is locked first so concurrent denies for the
// final devices of one task serialize in a stable order.
func (s *PGStore) ApplyReleaseCapabilityDeny(req ReleaseCapabilityDenyRequest) (result ReleaseCapabilityDenyResult, err error) {
	if err := validateReleaseCapabilityDeny(req); err != nil {
		return result, err
	}

	var taskID string
	if err := s.db.QueryRow(`SELECT task_id FROM delivery.release_batches WHERE batch_id = $1`, req.BatchID).Scan(&taskID); err != nil {
		return result, fmt.Errorf("resolve release task: %w", err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return result, err
	}
	defer func() { _ = tx.Rollback() }()

	var taskStatus, installArgs string
	if err := tx.QueryRow(`
		SELECT status, install_args FROM delivery.release_tasks
		WHERE task_id = $1 FOR UPDATE
	`, taskID).Scan(&taskStatus, &installArgs); err != nil {
		return result, fmt.Errorf("lock release task: %w", err)
	}
	var batchTaskID, batchStatus string
	if err := tx.QueryRow(`
		SELECT task_id, status FROM delivery.release_batches
		WHERE batch_id = $1 FOR UPDATE
	`, req.BatchID).Scan(&batchTaskID, &batchStatus); err != nil {
		return result, fmt.Errorf("lock release batch: %w", err)
	}
	if batchTaskID != taskID {
		return result, fmt.Errorf("release batch task changed during deny: batch=%s", req.BatchID)
	}

	var releaseStatus string
	if err := tx.QueryRow(`
		SELECT status FROM delivery.release_batch_devices
		WHERE batch_id = $1 AND device_id = $2 FOR UPDATE
	`, req.BatchID, req.DeviceID).Scan(&releaseStatus); err != nil {
		return result, fmt.Errorf("lock release device: %w", err)
	}
	deliverable := releaseDeviceDeliverable(releaseStatus) && taskStatus != "cancelled" && batchStatus != "cancelled"
	var attempt *ReleaseAttendedAttempt
	if deliverable {
		var err error
		attempt, err = activeReleaseAttendance(context.Background(), tx, req.BatchID, req.DeviceID)
		if err != nil {
			return result, fmt.Errorf("lock release attendance: %w", err)
		}
		deliverable = capabilityDenyCanChangeRelease(attempt, req)
	}
	if deliverable {
		if _, err := tx.Exec(`
			UPDATE delivery.release_batch_devices SET
				status = $1, error_code = $2, error_message = $3,
				failed_at = NOW(), updated_at = NOW()
			WHERE batch_id = $4 AND device_id = $5
		`, req.FailureStatus, req.ErrorCode, req.ErrorMessage, req.BatchID, req.DeviceID); err != nil {
			return result, fmt.Errorf("fail release device: %w", err)
		}
		if attempt != nil {
			if err := resolveReleaseAttendanceTx(context.Background(), tx, attempt.AttemptID,
				ReleaseAttendanceDispatchFailed, "COMMAND_UNSUPPORTED"); err != nil {
				return result, fmt.Errorf("settle release attendance: %w", err)
			}
		}
		releaseStatus = req.FailureStatus
		result.ReleaseTransitioned = true
	}
	installTask := strings.TrimSpace(installArgs) != ""
	result.ReleaseTerminal = releaseDeviceStatusTerminalForStore(releaseStatus, installTask)

	if err := refreshReleaseCounts(tx, taskID, req.BatchID, taskStatus, batchStatus, installTask); err != nil {
		return result, err
	}

	// The direct attended command has a text ID and no row in the UUID
	// command queue. Its durable carrier was settled above.
	directAttendance := req.CommandID == "" && strings.HasPrefix(req.CommandUUID, "attend-install-")
	if !directAttendance && (req.CommandID != "" || req.CommandUUID != "") {
		var commandResult sql.Result
		if req.CommandID != "" {
			commandResult, err = tx.Exec(`
				UPDATE ops.commands SET status = $1, executed_at = NOW(), result_message = $2, updated_at = NOW()
				WHERE id = $3 AND device_id = $4 AND status IN ($5, $6)
			`, device.CommandStatusRejected, req.ErrorMessage, req.CommandID, req.DeviceID,
				device.CommandStatusPending, device.CommandStatusSent)
		} else {
			commandResult, err = tx.Exec(`
				UPDATE ops.commands SET status = $1, executed_at = NOW(), result_message = $2, updated_at = NOW()
				WHERE command_id = $3 AND device_id = $4 AND status IN ($5, $6)
			`, device.CommandStatusRejected, req.ErrorMessage, req.CommandUUID, req.DeviceID,
				device.CommandStatusPending, device.CommandStatusSent)
		}
		if err != nil {
			return result, fmt.Errorf("reject release command: %w", err)
		}
		rows, err := commandResult.RowsAffected()
		if err != nil {
			return result, fmt.Errorf("read rejected command count: %w", err)
		}
		result.CommandRejected = rows > 0
	}

	if err := tx.Commit(); err != nil {
		return ReleaseCapabilityDenyResult{}, fmt.Errorf("commit release capability deny: %w", err)
	}
	return result, nil
}

func capabilityDenyCanChangeRelease(attempt *ReleaseAttendedAttempt, req ReleaseCapabilityDenyRequest) bool {
	// A delayed denial for another command must never terminate the release
	// row owned by a current or unresolved attended installation.
	return attempt == nil || (attempt.State == ReleaseAttendanceDispatching && req.CommandID == "" &&
		attempt.CommandID == req.CommandUUID && req.FailureStatus == "install_failed")
}

func (s *PGStore) MarkReleaseBatchDeviceReadyIfDeliverable(deviceID, batchID string) (bool, error) {
	result, err := s.db.Exec(`
		UPDATE delivery.release_batch_devices SET
			status = 'ready', ready_at = COALESCE(ready_at, NOW()), updated_at = NOW()
		WHERE batch_id = $1 AND device_id = $2 AND status IN ('pending', 'retrying')
	`, batchID, deviceID)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows > 0, err
}

type releaseStatusCounts struct {
	total, pending, downloading, installing, succeeded, failed, cancelled, needsAttended int
	byStatus                                                                             map[string]int
}

func releaseStatusCountsTx(tx *sql.Tx, query string, arg string) (releaseStatusCounts, error) {
	rows, err := tx.Query(query, arg)
	if err != nil {
		return releaseStatusCounts{}, err
	}
	defer rows.Close()
	counts := releaseStatusCounts{byStatus: make(map[string]int)}
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return releaseStatusCounts{}, err
		}
		counts.total += count
		counts.byStatus[status] += count
		switch status {
		case "pending", "ready":
			counts.pending += count
		case "downloading":
			counts.downloading += count
		case "installing":
			counts.installing += count
		case "downloaded", "installed":
			counts.succeeded += count
		case "download_failed", "install_failed", "retrying":
			counts.failed += count
		case "cancelled":
			counts.cancelled += count
		case ReleaseDeviceStatusNeedsAttended:
			counts.needsAttended += count
		}
	}
	return counts, rows.Err()
}

func releaseCountsTerminal(counts releaseStatusCounts, installTask bool) bool {
	if counts.total == 0 {
		return false
	}
	terminal := counts.byStatus["download_failed"] + counts.byStatus["install_failed"] +
		counts.byStatus["cancelled"] + counts.byStatus["installed"]
	if !installTask {
		terminal += counts.byStatus["downloaded"]
	}
	return terminal == counts.total
}

func releaseDeviceStatusTerminalForStore(status string, installTask bool) bool {
	switch status {
	case "download_failed", "install_failed", "cancelled", "installed":
		return true
	case "downloaded":
		return !installTask
	default:
		return false
	}
}

// MockStore uses a staged copy and one instance lock so a failed validation or
// injected wrapper error cannot partially consume command/release state.
func (s *MockStore) ApplyReleaseCapabilityDeny(req ReleaseCapabilityDenyRequest) (ReleaseCapabilityDenyResult, error) {
	if err := validateReleaseCapabilityDeny(req); err != nil {
		return ReleaseCapabilityDenyResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tasks := append([]ReleaseTask(nil), s.releaseTasks...)
	batches := append([]ReleaseBatch(nil), s.releaseBatches...)
	devices := append([]ReleaseBatchDevice(nil), s.batchDevices...)
	commands := append([]device.Command(nil), s.commands...)

	batchIndex := -1
	for i := range batches {
		if batches[i].BatchID == req.BatchID {
			batchIndex = i
			break
		}
	}
	if batchIndex < 0 {
		return ReleaseCapabilityDenyResult{}, fmt.Errorf("release batch not found: %s", req.BatchID)
	}
	taskIndex := -1
	for i := range tasks {
		if tasks[i].TaskID == batches[batchIndex].TaskID {
			taskIndex = i
			break
		}
	}
	if taskIndex < 0 {
		return ReleaseCapabilityDenyResult{}, fmt.Errorf("release task not found: %s", batches[batchIndex].TaskID)
	}
	deviceIndex := -1
	for i := range devices {
		if devices[i].BatchID == req.BatchID && devices[i].DeviceID == req.DeviceID {
			deviceIndex = i
			break
		}
	}
	if deviceIndex < 0 {
		return ReleaseCapabilityDenyResult{}, fmt.Errorf("release device not found: batch=%s device=%s", req.BatchID, req.DeviceID)
	}

	result := ReleaseCapabilityDenyResult{}
	attempt := s.activeReleaseAttendanceLocked(req.BatchID, req.DeviceID)
	if releaseDeviceDeliverable(devices[deviceIndex].Status) && tasks[taskIndex].Status != "cancelled" &&
		batches[batchIndex].Status != "cancelled" && capabilityDenyCanChangeRelease(attempt, req) {
		now := time.Now()
		devices[deviceIndex].Status = req.FailureStatus
		devices[deviceIndex].ErrorCode = req.ErrorCode
		devices[deviceIndex].ErrorMessage = req.ErrorMessage
		devices[deviceIndex].FailedAt = &now
		devices[deviceIndex].UpdatedAt = now
		result.ReleaseTransitioned = true
		if attempt != nil {
			attempt.State, attempt.ResultCode, attempt.ResolvedAt = ReleaseAttendanceDispatchFailed, "COMMAND_UNSUPPORTED", &now
		}
	}
	result.ReleaseTerminal = releaseDeviceStatusTerminalForStore(devices[deviceIndex].Status, tasks[taskIndex].InstallArgs != "")

	batchCounts := countMockReleaseStatuses(devices, func(d ReleaseBatchDevice) bool { return d.BatchID == req.BatchID })
	applyBatchCounts(&batches[batchIndex], batchCounts)
	if batches[batchIndex].Status != "cancelled" && releaseCountsTerminal(batchCounts, tasks[taskIndex].InstallArgs != "") {
		now := time.Now()
		batches[batchIndex].Status = "completed"
		if batches[batchIndex].CompletedAt == nil {
			batches[batchIndex].CompletedAt = &now
		}
	}
	taskCounts := countMockReleaseStatuses(devices, func(d ReleaseBatchDevice) bool {
		for _, b := range batches {
			if b.BatchID == d.BatchID {
				return b.TaskID == tasks[taskIndex].TaskID && !b.IsSeedBatch
			}
		}
		return false
	})
	applyTaskCounts(&tasks[taskIndex], taskCounts)
	if tasks[taskIndex].Status != "cancelled" {
		allComplete := true
		for _, b := range batches {
			if b.TaskID == tasks[taskIndex].TaskID && !b.IsSeedBatch && b.Status != "completed" {
				allComplete = false
				break
			}
		}
		if allComplete {
			now := time.Now()
			tasks[taskIndex].Status = "completed"
			if tasks[taskIndex].CompletedAt == nil {
				tasks[taskIndex].CompletedAt = &now
			}
		}
	}
	for i := range commands {
		matches := req.CommandID != "" && commands[i].ID == req.CommandID
		if req.CommandID == "" && req.CommandUUID != "" {
			matches = commands[i].CommandID == req.CommandUUID
		}
		if !matches || commands[i].DeviceID != req.DeviceID ||
			(commands[i].Status != device.CommandStatusPending && commands[i].Status != device.CommandStatusSent) {
			continue
		}
		now := time.Now()
		commands[i].Status = device.CommandStatusRejected
		commands[i].ResultMessage = req.ErrorMessage
		commands[i].ExecutedAt = &now
		commands[i].UpdatedAt = now
		result.CommandRejected = true
		break
	}

	s.releaseTasks, s.releaseBatches, s.batchDevices, s.commands = tasks, batches, devices, commands
	return result, nil
}

func (s *MockStore) MarkReleaseBatchDeviceReadyIfDeliverable(deviceID, batchID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.batchDevices {
		d := &s.batchDevices[i]
		if d.DeviceID != deviceID || d.BatchID != batchID || (d.Status != "pending" && d.Status != "retrying") {
			continue
		}
		now := time.Now()
		d.Status = "ready"
		if d.ReadyAt == nil {
			d.ReadyAt = &now
		}
		d.UpdatedAt = now
		return true, nil
	}
	return false, nil
}

func countMockReleaseStatuses(devices []ReleaseBatchDevice, include func(ReleaseBatchDevice) bool) releaseStatusCounts {
	counts := releaseStatusCounts{byStatus: make(map[string]int)}
	for _, d := range devices {
		if !include(d) {
			continue
		}
		counts.total++
		counts.byStatus[d.Status]++
		switch d.Status {
		case "pending", "ready":
			counts.pending++
		case "downloading":
			counts.downloading++
		case "installing":
			counts.installing++
		case "downloaded", "installed":
			counts.succeeded++
		case "download_failed", "install_failed", "retrying":
			counts.failed++
		case "cancelled":
			counts.cancelled++
		case ReleaseDeviceStatusNeedsAttended:
			counts.needsAttended++
		}
	}
	return counts
}

func applyBatchCounts(batch *ReleaseBatch, counts releaseStatusCounts) {
	batch.PendingDevices = counts.pending
	batch.DownloadingDevices = counts.downloading
	batch.InstallingDevices = counts.installing
	batch.SucceededDevices = counts.succeeded
	batch.FailedDevices = counts.failed
	batch.CancelledDevices = counts.cancelled
	batch.UpdatedAt = time.Now()
}

func applyTaskCounts(task *ReleaseTask, counts releaseStatusCounts) {
	task.PendingDevices = counts.pending
	task.DownloadingDevices = counts.downloading
	task.InstallingDevices = counts.installing
	task.SucceededDevices = counts.succeeded
	task.FailedDevices = counts.failed
	task.CancelledDevices = counts.cancelled
	task.NeedsAttendedDevices = counts.needsAttended
	task.UpdatedAt = time.Now()
}

func refreshReleaseCounts(tx *sql.Tx, taskID, batchID, taskStatus, batchStatus string, installTask bool) error {
	batchCounts, err := releaseStatusCountsTx(tx, `
		SELECT status, COUNT(*) FROM delivery.release_batch_devices
		WHERE batch_id = $1 GROUP BY status
	`, batchID)
	if err != nil {
		return fmt.Errorf("recalculate release batch stats: %w", err)
	}
	if _, err := tx.Exec(`
		UPDATE delivery.release_batches SET
			pending_devices = $1, downloading_devices = $2, installing_devices = $3,
			succeeded_devices = $4, failed_devices = $5, cancelled_devices = $6,
			updated_at = NOW()
		WHERE batch_id = $7
	`, batchCounts.pending, batchCounts.downloading, batchCounts.installing,
		batchCounts.succeeded, batchCounts.failed, batchCounts.cancelled, batchID); err != nil {
		return fmt.Errorf("update release batch stats: %w", err)
	}

	taskCounts, err := releaseStatusCountsTx(tx, `
		SELECT rbd.status, COUNT(*)
		FROM delivery.release_batch_devices rbd
		JOIN delivery.release_batches rb ON rbd.batch_id = rb.batch_id
		WHERE rb.task_id = $1 AND rb.is_seed_batch = false
		GROUP BY rbd.status
	`, taskID)
	if err != nil {
		return fmt.Errorf("recalculate release task stats: %w", err)
	}
	if _, err := tx.Exec(`
		UPDATE delivery.release_tasks SET
			pending_devices = $1, downloading_devices = $2, installing_devices = $3,
			succeeded_devices = $4, failed_devices = $5, cancelled_devices = $6,
			needs_attended_devices = $7, updated_at = NOW()
		WHERE task_id = $8
	`, taskCounts.pending, taskCounts.downloading, taskCounts.installing,
		taskCounts.succeeded, taskCounts.failed, taskCounts.cancelled,
		taskCounts.needsAttended, taskID); err != nil {
		return fmt.Errorf("update release task stats: %w", err)
	}

	if batchStatus != "cancelled" && releaseCountsTerminal(batchCounts, installTask) {
		if _, err := tx.Exec(`
			UPDATE delivery.release_batches SET status = 'completed', completed_at = COALESCE(completed_at, NOW()), updated_at = NOW()
			WHERE batch_id = $1 AND status <> 'cancelled'
		`, batchID); err != nil {
			return fmt.Errorf("complete release batch: %w", err)
		}
	}
	if taskStatus != "cancelled" {
		var incomplete int
		if err := tx.QueryRow(`
			SELECT COUNT(*) FROM delivery.release_batches
			WHERE task_id = $1 AND is_seed_batch = false AND status <> 'completed'
		`, taskID).Scan(&incomplete); err != nil {
			return fmt.Errorf("read release task completion: %w", err)
		}
		if incomplete == 0 {
			if _, err := tx.Exec(`
				UPDATE delivery.release_tasks SET status = 'completed', completed_at = COALESCE(completed_at, NOW()), updated_at = NOW()
				WHERE task_id = $1 AND status <> 'cancelled'
			`, taskID); err != nil {
				return fmt.Errorf("complete release task: %w", err)
			}
		}
	}

	return nil
}
