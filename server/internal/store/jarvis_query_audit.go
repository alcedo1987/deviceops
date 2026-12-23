package store

import (
	"context"
	"database/sql"
	"time"
)

type jarvisQueryAuditExecutor interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func appendJarvisQueryAudit(ctx context.Context, db jarvisQueryAuditExecutor, entry, userID, queryID, datasetID, action, status string, elapsed time.Duration) error {
	_, err := db.ExecContext(ctx, `INSERT INTO jarvis.query_audit
		(entry, user_id, query_id, dataset_id, action, result_status, elapsed_ms)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, entry, userID, queryID, datasetID, action, status, elapsed.Milliseconds())
	return err
}

func (s *PGStore) AppendJarvisBuddyQueryAudit(ctx context.Context, userID, queryID, datasetID, action, status string, elapsed time.Duration) error {
	return appendJarvisQueryAudit(ctx, s.db, "buddy", userID, queryID, datasetID, action, status, elapsed)
}
