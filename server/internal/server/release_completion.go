package server

import (
	"log"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func completeReleaseBatchIfTerminal(st store.Store, batchID string) error {
	batch, err := st.GetReleaseBatchByID(batchID)
	if err != nil {
		return err
	}
	task, err := st.GetReleaseTask(batch.TaskID)
	if err != nil {
		return err
	}
	complete, err := releaseBatchDevicesTerminal(st, batchID, strings.TrimSpace(task.InstallArgs) != "")
	if err != nil {
		return err
	}
	if !complete {
		return nil
	}

	now := time.Now()
	if batch.Status != "completed" {
		batch.Status = "completed"
		batch.CompletedAt = &now
		if err := st.UpdateReleaseBatch(batch); err != nil {
			return err
		}
		log.Printf("[ReleaseCompletion] batch completed: batch_id=%s", batchID)
	}

	batches, err := st.GetReleaseBatches(batch.TaskID)
	if err != nil {
		return err
	}
	allComplete := true
	for _, b := range batches {
		if b.IsSeedBatch {
			continue
		}
		if b.BatchID == batchID {
			continue
		}
		if b.Status != "completed" {
			allComplete = false
			break
		}
	}
	if !allComplete {
		return nil
	}

	if task.Status == "completed" {
		return nil
	}
	task.Status = "completed"
	task.CompletedAt = &now
	if err := st.UpdateReleaseTask(task); err != nil {
		return err
	}
	log.Printf("[ReleaseCompletion] task completed: task_id=%s", batch.TaskID)
	return nil
}

func releaseBatchDevicesTerminal(st store.Store, batchID string, installTask bool) (bool, error) {
	const pageSize = 500
	seen := 0
	for page := 1; ; page++ {
		devices, total, err := st.GetReleaseBatchDevices(batchID, "", page, pageSize)
		if err != nil {
			return false, err
		}
		for _, d := range devices {
			if !releaseDeviceStatusTerminal(d.Status, installTask) {
				return false, nil
			}
		}
		seen += len(devices)
		if seen >= total || len(devices) == 0 {
			return total > 0, nil
		}
	}
}

func releaseDeviceStatusTerminal(status string, installTask bool) bool {
	switch status {
	case "download_failed", "install_failed", "cancelled":
		return true
	case "installed":
		return true
	case "downloaded":
		return !installTask
	default:
		return false
	}
}
