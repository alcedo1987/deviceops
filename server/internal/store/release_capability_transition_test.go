package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

var releaseDenyDriverSequence atomic.Int64

type releaseDenyDriverState struct {
	mu sync.Mutex

	failAt string

	releaseStatus string
	commandStatus string
	batchStatus   string
	taskStatus    string
	batchFailed   int64
	taskFailed    int64

	committed  bool
	rolledBack bool
}

type releaseDenySnapshot struct {
	releaseStatus string
	commandStatus string
	batchStatus   string
	taskStatus    string
	batchFailed   int64
	taskFailed    int64
}

func (s *releaseDenyDriverState) snapshot() releaseDenySnapshot {
	return releaseDenySnapshot{
		releaseStatus: s.releaseStatus,
		commandStatus: s.commandStatus,
		batchStatus:   s.batchStatus,
		taskStatus:    s.taskStatus,
		batchFailed:   s.batchFailed,
		taskFailed:    s.taskFailed,
	}
}

type releaseDenyDriver struct{ state *releaseDenyDriverState }

func (d releaseDenyDriver) Open(string) (driver.Conn, error) {
	return &releaseDenyConn{state: d.state}, nil
}

type releaseDenyConn struct {
	state *releaseDenyDriverState
	tx    *releaseDenyTx
}

func (c *releaseDenyConn) Prepare(string) (driver.Stmt, error) {
	return nil, errors.New("prepare not supported")
}
func (c *releaseDenyConn) Close() error { return nil }
func (c *releaseDenyConn) Begin() (driver.Tx, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	tx := &releaseDenyTx{conn: c, staged: c.state.snapshot()}
	c.tx = tx
	return tx, nil
}

func (c *releaseDenyConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	step := releaseDenyQueryStep(query)
	if step == "resolve_task" {
		return newReleaseDenyRows([]string{"task_id"}, []driver.Value{"task-1"}), nil
	}
	if c.tx == nil {
		return nil, fmt.Errorf("query outside transaction: %s", step)
	}
	if err := c.tx.maybeFail(step); err != nil {
		return nil, err
	}
	switch step {
	case "lock_task":
		return newReleaseDenyRows([]string{"status", "install_args"}, []driver.Value{c.tx.staged.taskStatus, ""}), nil
	case "lock_batch":
		return newReleaseDenyRows([]string{"task_id", "status"}, []driver.Value{"task-1", c.tx.staged.batchStatus}), nil
	case "lock_device":
		return newReleaseDenyRows([]string{"status"}, []driver.Value{c.tx.staged.releaseStatus}), nil
	case "lock_attendance":
		return newReleaseDenyRows([]string{"attempt_id", "batch_id", "device_id", "command_id", "revision", "actor_id",
			"actor_name", "state", "requested_at", "dispatched_at", "expires_at", "resolved_at", "result_code"}), nil
	case "batch_stats_read", "task_stats_read":
		return newReleaseDenyRows([]string{"status", "count"}, []driver.Value{c.tx.staged.releaseStatus, int64(1)}), nil
	case "task_completion_read":
		incomplete := int64(1)
		if c.tx.staged.batchStatus == "completed" {
			incomplete = 0
		}
		return newReleaseDenyRows([]string{"count"}, []driver.Value{incomplete}), nil
	default:
		return nil, fmt.Errorf("unexpected query step: %s", step)
	}
}

func (c *releaseDenyConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	if c.tx == nil {
		return nil, errors.New("exec outside transaction")
	}
	step := releaseDenyExecStep(query)
	if err := c.tx.maybeFail(step); err != nil {
		return nil, err
	}
	switch step {
	case "device_transition":
		c.tx.staged.releaseStatus = "download_failed"
	case "batch_stats_write":
		c.tx.staged.batchFailed = 1
	case "task_stats_write":
		c.tx.staged.taskFailed = 1
	case "batch_completion":
		c.tx.staged.batchStatus = "completed"
	case "task_completion":
		c.tx.staged.taskStatus = "completed"
	case "command_reject":
		c.tx.staged.commandStatus = "rejected"
	default:
		return nil, fmt.Errorf("unexpected exec step: %s", step)
	}
	return driver.RowsAffected(1), nil
}

type releaseDenyTx struct {
	conn   *releaseDenyConn
	staged releaseDenySnapshot
}

func (tx *releaseDenyTx) maybeFail(step string) error {
	if tx.conn.state.failAt == step {
		return fmt.Errorf("injected %s failure", step)
	}
	return nil
}

func (tx *releaseDenyTx) Commit() error {
	s := tx.conn.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failAt == "commit" {
		tx.conn.tx = nil
		return errors.New("injected commit failure")
	}
	s.releaseStatus = tx.staged.releaseStatus
	s.commandStatus = tx.staged.commandStatus
	s.batchStatus = tx.staged.batchStatus
	s.taskStatus = tx.staged.taskStatus
	s.batchFailed = tx.staged.batchFailed
	s.taskFailed = tx.staged.taskFailed
	s.committed = true
	tx.conn.tx = nil
	return nil
}

func (tx *releaseDenyTx) Rollback() error {
	tx.conn.state.mu.Lock()
	defer tx.conn.state.mu.Unlock()
	tx.conn.state.rolledBack = true
	tx.conn.tx = nil
	return nil
}

func releaseDenyQueryStep(query string) string {
	q := strings.Join(strings.Fields(query), " ")
	switch {
	case strings.HasPrefix(q, "SELECT task_id FROM delivery.release_batches"):
		return "resolve_task"
	case strings.Contains(q, "SELECT status, install_args FROM delivery.release_tasks"):
		return "lock_task"
	case strings.Contains(q, "SELECT task_id, status FROM delivery.release_batches"):
		return "lock_batch"
	case strings.Contains(q, "SELECT status FROM delivery.release_batch_devices"):
		return "lock_device"
	case strings.Contains(q, "FROM delivery.release_attended_attempts"):
		return "lock_attendance"
	case strings.Contains(q, "FROM delivery.release_batch_devices rbd"):
		return "task_stats_read"
	case strings.Contains(q, "SELECT status, COUNT(*) FROM delivery.release_batch_devices"):
		return "batch_stats_read"
	case strings.Contains(q, "SELECT COUNT(*) FROM delivery.release_batches"):
		return "task_completion_read"
	default:
		return "unknown"
	}
}

func releaseDenyExecStep(query string) string {
	q := strings.Join(strings.Fields(query), " ")
	switch {
	case strings.Contains(q, "UPDATE delivery.release_batch_devices SET"):
		return "device_transition"
	case strings.Contains(q, "UPDATE delivery.release_batches SET pending_devices"):
		return "batch_stats_write"
	case strings.Contains(q, "UPDATE delivery.release_tasks SET pending_devices"):
		return "task_stats_write"
	case strings.Contains(q, "UPDATE delivery.release_batches SET status = 'completed'"):
		return "batch_completion"
	case strings.Contains(q, "UPDATE delivery.release_tasks SET status = 'completed'"):
		return "task_completion"
	case strings.Contains(q, "UPDATE ops.commands SET status"):
		return "command_reject"
	default:
		return "unknown"
	}
}

type releaseDenyRows struct {
	columns []string
	values  [][]driver.Value
	index   int
}

func newReleaseDenyRows(columns []string, values ...[]driver.Value) *releaseDenyRows {
	return &releaseDenyRows{columns: columns, values: values}
}
func (r *releaseDenyRows) Columns() []string { return r.columns }
func (r *releaseDenyRows) Close() error      { return nil }
func (r *releaseDenyRows) Next(dest []driver.Value) error {
	if r.index >= len(r.values) {
		return io.EOF
	}
	copy(dest, r.values[r.index])
	r.index++
	return nil
}

func newReleaseDenyPGStore(t *testing.T, failAt string) (*PGStore, *releaseDenyDriverState) {
	t.Helper()
	state := &releaseDenyDriverState{
		failAt: failAt, releaseStatus: "pending", commandStatus: "pending",
		batchStatus: "pending", taskStatus: "running",
	}
	name := fmt.Sprintf("release_deny_%d", releaseDenyDriverSequence.Add(1))
	sql.Register(name, releaseDenyDriver{state: state})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewPGStore(db), state
}

func TestPGApplyReleaseCapabilityDenyRollsBackEveryFailurePoint(t *testing.T) {
	steps := []string{
		"lock_task", "lock_batch", "lock_device", "lock_attendance", "device_transition",
		"batch_stats_read", "batch_stats_write", "task_stats_read", "task_stats_write",
		"batch_completion", "task_completion_read", "task_completion", "command_reject", "commit",
	}
	request := ReleaseCapabilityDenyRequest{
		DeviceID: "dev-1", BatchID: "batch-1", FailureStatus: "download_failed",
		ErrorCode: "BUSINESS_ERROR", ErrorMessage: "CAPABILITY_FEATURE_MISSING",
		CommandID: "cmd-1", CommandUUID: "uuid-1",
	}
	for _, step := range steps {
		t.Run(step, func(t *testing.T) {
			st, state := newReleaseDenyPGStore(t, step)
			if _, err := st.ApplyReleaseCapabilityDeny(request); err == nil {
				t.Fatalf("%s failure was not propagated", step)
			}
			state.mu.Lock()
			defer state.mu.Unlock()
			if state.releaseStatus != "pending" || state.commandStatus != "pending" ||
				state.batchStatus != "pending" || state.taskStatus != "running" ||
				state.batchFailed != 0 || state.taskFailed != 0 || state.committed {
				t.Fatalf("%s leaked partial state: %+v", step, state.snapshot())
			}
		})
	}
}

func TestPGApplyReleaseCapabilityDenyCommitsClosureAndCommandLast(t *testing.T) {
	st, state := newReleaseDenyPGStore(t, "")
	result, err := st.ApplyReleaseCapabilityDeny(ReleaseCapabilityDenyRequest{
		DeviceID: "dev-1", BatchID: "batch-1", FailureStatus: "download_failed",
		ErrorCode: "BUSINESS_ERROR", ErrorMessage: "CAPABILITY_FEATURE_MISSING", CommandID: "cmd-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.ReleaseTransitioned || !result.ReleaseTerminal || !result.CommandRejected {
		t.Fatalf("result = %+v", result)
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.releaseStatus != "download_failed" || state.commandStatus != "rejected" ||
		state.batchStatus != "completed" || state.taskStatus != "completed" ||
		state.batchFailed != 1 || state.taskFailed != 1 || !state.committed {
		t.Fatalf("committed state = %+v", state.snapshot())
	}
}

func TestMockApplyReleaseCapabilityDenyIsAtomicAndPreservesTerminalState(t *testing.T) {
	st := NewMockStore()
	st.releaseTasks = []ReleaseTask{{TaskID: "task-1", Status: "running"}}
	st.releaseBatches = []ReleaseBatch{{TaskID: "task-1", BatchID: "batch-1", Status: "pending"}}
	st.batchDevices = []ReleaseBatchDevice{{BatchID: "batch-1", DeviceID: "dev-1", Status: "pending"}}
	st.commands = []device.Command{{ID: "cmd-1", CommandID: "uuid-1", DeviceID: "dev-1", Status: device.CommandStatusPending}}

	result, err := st.ApplyReleaseCapabilityDeny(ReleaseCapabilityDenyRequest{
		DeviceID: "dev-1", BatchID: "batch-1", FailureStatus: "download_failed",
		ErrorCode: "BUSINESS_ERROR", ErrorMessage: "CAPABILITY_FEATURE_MISSING", CommandID: "cmd-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !result.ReleaseTransitioned || !result.ReleaseTerminal || !result.CommandRejected {
		t.Fatalf("result = %+v", result)
	}
	if st.batchDevices[0].Status != "download_failed" || st.commands[0].Status != device.CommandStatusRejected ||
		st.releaseBatches[0].Status != "completed" || st.releaseTasks[0].Status != "completed" {
		t.Fatalf("mock closure incomplete: device=%s command=%s batch=%s task=%s",
			st.batchDevices[0].Status, st.commands[0].Status, st.releaseBatches[0].Status, st.releaseTasks[0].Status)
	}

	st.releaseTasks[0].Status = "running"
	st.releaseBatches[0].Status = "pending"
	st.batchDevices[0].Status = "installed"
	if _, err := st.ApplyReleaseCapabilityDeny(ReleaseCapabilityDenyRequest{
		DeviceID: "dev-1", BatchID: "batch-1", FailureStatus: "install_failed",
		ErrorCode: "BUSINESS_ERROR", ErrorMessage: "CAPABILITY_FEATURE_MISSING",
	}); err != nil {
		t.Fatal(err)
	}
	if st.batchDevices[0].Status != "installed" {
		t.Fatalf("terminal release overwritten: %s", st.batchDevices[0].Status)
	}
}

func TestMockMarkReleaseBatchDeviceReadyUsesDeliverableCAS(t *testing.T) {
	st := NewMockStore()
	st.batchDevices = []ReleaseBatchDevice{
		{BatchID: "batch-1", DeviceID: "pending", Status: "pending"},
		{BatchID: "batch-1", DeviceID: "terminal", Status: "download_failed", ErrorMessage: "keep"},
	}
	changed, err := st.MarkReleaseBatchDeviceReadyIfDeliverable("pending", "batch-1")
	if err != nil || !changed || st.batchDevices[0].Status != "ready" {
		t.Fatalf("pending CAS: changed=%v err=%v status=%s", changed, err, st.batchDevices[0].Status)
	}
	changed, err = st.MarkReleaseBatchDeviceReadyIfDeliverable("terminal", "batch-1")
	if err != nil || changed || st.batchDevices[1].Status != "download_failed" || st.batchDevices[1].ErrorMessage != "keep" {
		t.Fatalf("terminal CAS: changed=%v err=%v device=%+v", changed, err, st.batchDevices[1])
	}
}
