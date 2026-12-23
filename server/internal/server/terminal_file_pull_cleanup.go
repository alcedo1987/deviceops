package server

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

const (
	terminalFileCleanupBatch    = 16
	terminalFileCleanupInterval = time.Minute
	terminalFileCleanupLease    = 45 * time.Second
)

type TerminalFileCleanupBackend interface {
	ExpireTerminalFiles(context.Context, int) error
	LeaseTerminalFileGC(context.Context, int, time.Duration) ([]store.TerminalFileGCItem, error)
	FinishTerminalFileGC(context.Context, store.TerminalFileGCItem, bool) error
}

// RunTerminalFilePullCleanup expires bounded batches on startup and follows
// the process context. The store owns lease exclusion and the audit ledger.
func RunTerminalFilePullCleanup(ctx context.Context, storage *TerminalFilePullStorage, backend TerminalFileCleanupBackend) {
	if storage == nil || backend == nil {
		return
	}
	cycle := func() {
		if err := terminalFileCleanupOnce(ctx, storage, backend); err != nil && ctx.Err() == nil {
			// No object, filename or underlying host/database error can
			// enter logs from the garbage-collection path.
			log.Print("terminal file cleanup batch incomplete")
		}
	}
	cycle()
	ticker := time.NewTicker(terminalFileCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cycle()
		}
	}
}

func terminalFileCleanupOnce(ctx context.Context, storage *TerminalFilePullStorage, backend TerminalFileCleanupBackend) error {
	short, cancel := context.WithTimeout(ctx, terminalFileIOTimeout)
	expiryErr := backend.ExpireTerminalFiles(short, terminalFileCleanupBatch)
	cancel()
	short, cancel = context.WithTimeout(ctx, terminalFileIOTimeout)
	items, err := backend.LeaseTerminalFileGC(short, terminalFileCleanupBatch, terminalFileCleanupLease)
	cancel()
	if err != nil {
		return errors.Join(expiryErr, err)
	}
	var batchErr error
	for _, item := range items {
		if ctx.Err() != nil {
			return errors.Join(expiryErr, batchErr, ctx.Err())
		}
		if !time.Now().Before(item.LeaseUntil) {
			continue // a current worker may have picked up this object
		}
		// The committed worker lease covers unlink. No SQL transaction is
		// open while the descriptor-relative file operation runs.
		unlinkErr := storage.remove(item.ObjectKey)
		finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), terminalFileIOTimeout)
		finishErr := backend.FinishTerminalFileGC(finish, item, unlinkErr == nil)
		cancel()
		batchErr = errors.Join(batchErr, unlinkErr, finishErr)
	}
	return errors.Join(expiryErr, batchErr)
}
