package server

import (
	"context"
	"log"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

// StartJarvisActionDraftMaintenance runs bounded passes until ctx is canceled.
// Maintenance can finish existing drafts even while the runtime gate is closed.
func (srv *Server) StartJarvisActionDraftMaintenance(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	pg, ok := srv.store.(*store.PGStore)
	if srv.jarvisActionDraft == nil || !ok || pg == nil {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		tasks := []struct {
			run  func(context.Context, int) (int, error)
			code string
		}{
			{pg.ExpireJarvisActionDrafts, "JARVIS_DRAFT_EXPIRATION_DEFERRED"},
			{pg.ReconcileJarvisActionDrafts, "JARVIS_DRAFT_RECONCILIATION_DEFERRED"},
		}
		for {
			for _, task := range tasks {
				if ctx.Err() != nil {
					return
				}
				work, cancel := context.WithTimeout(ctx, 2*time.Second)
				_, err := task.run(work, 50)
				cancel()
				if err != nil && ctx.Err() == nil {
					log.Print(task.code)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return done
}
