package server

import (
	"os"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type releaseCompletionStore struct {
	store.MockStore
	task    *store.ReleaseTask
	batches []*store.ReleaseBatch
	devices []*store.ReleaseBatchDevice
}

func (s *releaseCompletionStore) GetReleaseBatchByID(batchID string) (*store.ReleaseBatch, error) {
	for _, b := range s.batches {
		if b.BatchID == batchID {
			return b, nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *releaseCompletionStore) GetReleaseBatches(taskID string) ([]*store.ReleaseBatch, error) {
	return s.batches, nil
}

func (s *releaseCompletionStore) GetReleaseTask(taskID string) (*store.ReleaseTask, error) {
	if s.task != nil && s.task.TaskID == taskID {
		return s.task, nil
	}
	return nil, os.ErrNotExist
}

func (s *releaseCompletionStore) UpdateReleaseBatch(b *store.ReleaseBatch) error {
	for i := range s.batches {
		if s.batches[i].BatchID == b.BatchID {
			s.batches[i] = b
		}
	}
	return nil
}

func (s *releaseCompletionStore) UpdateReleaseTask(t *store.ReleaseTask) error {
	s.task = t
	return nil
}

func (s *releaseCompletionStore) GetReleaseBatchDevices(batchID string, status string, page, pageSize int) ([]*store.ReleaseBatchDevice, int, error) {
	var filtered []*store.ReleaseBatchDevice
	for _, d := range s.devices {
		if d.BatchID != batchID {
			continue
		}
		if status != "" && d.Status != status {
			continue
		}
		filtered = append(filtered, d)
	}
	total := len(filtered)
	start := (page - 1) * pageSize
	if start >= total {
		return nil, total, nil
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return filtered[start:end], total, nil
}

func TestCompleteReleaseBatchIfTerminalCompletesSingleBatchTask(t *testing.T) {
	st := &releaseCompletionStore{
		task: &store.ReleaseTask{TaskID: "task-1", Status: "running", InstallArgs: "/VERYSILENT"},
		batches: []*store.ReleaseBatch{
			{TaskID: "task-1", BatchID: "batch-1", Status: "pushing"},
		},
		devices: []*store.ReleaseBatchDevice{
			{BatchID: "batch-1", DeviceID: "dev-1", Status: "installed"},
		},
	}

	if err := completeReleaseBatchIfTerminal(st, "batch-1"); err != nil {
		t.Fatalf("completeReleaseBatchIfTerminal() error = %v", err)
	}
	if got := st.batches[0].Status; got != "completed" {
		t.Fatalf("batch status = %q, want completed", got)
	}
	if st.batches[0].CompletedAt == nil {
		t.Fatal("batch CompletedAt is nil")
	}
	if got := st.task.Status; got != "completed" {
		t.Fatalf("task status = %q, want completed", got)
	}
	if st.task.CompletedAt == nil {
		t.Fatal("task CompletedAt is nil")
	}
}

func TestCompleteReleaseBatchIfTerminalWaitsForOtherNonSeedBatches(t *testing.T) {
	st := &releaseCompletionStore{
		task: &store.ReleaseTask{TaskID: "task-1", Status: "running", InstallArgs: "/VERYSILENT"},
		batches: []*store.ReleaseBatch{
			{TaskID: "task-1", BatchID: "batch-1", Status: "pushing"},
			{TaskID: "task-1", BatchID: "batch-2", Status: "pushing"},
			{TaskID: "task-1", BatchID: "seed-1", Status: "pushing", IsSeedBatch: true},
		},
		devices: []*store.ReleaseBatchDevice{
			{BatchID: "batch-1", DeviceID: "dev-1", Status: "installed"},
		},
	}

	if err := completeReleaseBatchIfTerminal(st, "batch-1"); err != nil {
		t.Fatalf("completeReleaseBatchIfTerminal() error = %v", err)
	}
	if got := st.batches[0].Status; got != "completed" {
		t.Fatalf("batch-1 status = %q, want completed", got)
	}
	if got := st.task.Status; got != "running" {
		t.Fatalf("task status = %q, want running while batch-2 is incomplete", got)
	}
}

func TestCompleteReleaseBatchIfTerminalLeavesNeedsAttendedOpen(t *testing.T) {
	st := &releaseCompletionStore{
		task: &store.ReleaseTask{TaskID: "task-1", Status: "running", InstallArgs: "/VERYSILENT"},
		batches: []*store.ReleaseBatch{
			{TaskID: "task-1", BatchID: "batch-1", Status: "pushing"},
		},
		devices: []*store.ReleaseBatchDevice{
			{BatchID: "batch-1", DeviceID: "dev-1", Status: "needs_attended"},
		},
	}

	if err := completeReleaseBatchIfTerminal(st, "batch-1"); err != nil {
		t.Fatalf("completeReleaseBatchIfTerminal() error = %v", err)
	}
	if got := st.batches[0].Status; got != "pushing" {
		t.Fatalf("batch status = %q, want pushing", got)
	}
	if got := st.task.Status; got != "running" {
		t.Fatalf("task status = %q, want running", got)
	}
}

func TestCompleteReleaseBatchIfTerminalDoesNotCompleteInstallTaskAtDownloaded(t *testing.T) {
	st := &releaseCompletionStore{
		task: &store.ReleaseTask{TaskID: "task-1", Status: "running", InstallArgs: "/VERYSILENT"},
		batches: []*store.ReleaseBatch{
			{TaskID: "task-1", BatchID: "batch-1", Status: "pushing"},
		},
		devices: []*store.ReleaseBatchDevice{
			{BatchID: "batch-1", DeviceID: "dev-1", Status: "downloaded"},
		},
	}

	if err := completeReleaseBatchIfTerminal(st, "batch-1"); err != nil {
		t.Fatalf("completeReleaseBatchIfTerminal() error = %v", err)
	}
	if got := st.batches[0].Status; got != "pushing" {
		t.Fatalf("batch status = %q, want pushing", got)
	}
	if got := st.task.Status; got != "running" {
		t.Fatalf("task status = %q, want running", got)
	}
}

func TestCompleteReleaseBatchIfTerminalCompletesDownloadOnlyTaskAtDownloaded(t *testing.T) {
	st := &releaseCompletionStore{
		task: &store.ReleaseTask{TaskID: "task-1", Status: "running"},
		batches: []*store.ReleaseBatch{
			{TaskID: "task-1", BatchID: "batch-1", Status: "pushing"},
		},
		devices: []*store.ReleaseBatchDevice{
			{BatchID: "batch-1", DeviceID: "dev-1", Status: "downloaded"},
		},
	}

	if err := completeReleaseBatchIfTerminal(st, "batch-1"); err != nil {
		t.Fatalf("completeReleaseBatchIfTerminal() error = %v", err)
	}
	if got := st.batches[0].Status; got != "completed" {
		t.Fatalf("batch status = %q, want completed", got)
	}
	if got := st.task.Status; got != "completed" {
		t.Fatalf("task status = %q, want completed", got)
	}
}
