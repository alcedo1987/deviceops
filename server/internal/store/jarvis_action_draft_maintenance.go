package store

import (
	"context"
	"database/sql"
)

func lockJarvisDraftMaintenanceThreads(ctx context.Context, tx *sql.Tx, candidates string, limit int) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT t.id::text FROM jarvis.threads t
		WHERE EXISTS(SELECT `+candidates+`)
		ORDER BY t.id LIMIT $1 FOR UPDATE OF t SKIP LOCKED`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var threadIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		threadIDs = append(threadIDs, id)
	}
	return threadIDs, rows.Err()
}

const jarvisDraftReconcileDispatch = `FROM jarvis.action_drafts d
	JOIN jarvis.action_draft_receipts r ON r.draft_id=d.id AND r.operation='confirm'
	JOIN jarvis.recovery_dispatches q ON q.job_id=r.recovery_job_id AND q.command_id=r.command_id`

// Leave queued and already-unknown work out of the batch so it cannot hide a
// later transition. Only an authoritative domain state can settle a draft.
const jarvisDraftNeedsReconcile = `((d.state='DISPATCHED' AND q.state IN ('EFFECT_UNKNOWN','SCHEDULED'))
	OR (d.state IN ('DISPATCHED','UNKNOWN_NEEDS_RECONCILE') AND q.state IN ('VERIFIED','UNHEALTHY','FAILED','EXPIRED')))`

type jarvisDraftReconcileItem struct {
	id, prior, dispatch, jobID, commandID string
	revision                              int64
}

// ReconcileJarvisActionDrafts records domain observations without touching the
// recovery ledgers, drafts' source ordinals, or their frozen originals.
func (s *PGStore) ReconcileJarvisActionDrafts(ctx context.Context, limit int) (int, error) {
	if limit < 1 || limit > 100 {
		return 0, ErrJarvisAgentInvalid
	}
	tx, err := beginJarvisActionDraftTx(ctx, s.db)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	threads, err := lockJarvisDraftMaintenanceThreads(ctx, tx,
		jarvisDraftReconcileDispatch+` WHERE d.thread_id=t.id AND `+jarvisDraftNeedsReconcile, limit)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, threadID := range threads {
		items, err := lockJarvisDraftReconcileItems(ctx, tx, threadID, limit-count)
		if err != nil {
			return 0, err
		}
		for _, item := range items {
			if err := reconcileJarvisDraftItem(ctx, tx, item); err != nil {
				return 0, err
			}
			count++
		}
		if count == limit {
			break
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

func lockJarvisDraftReconcileItems(ctx context.Context, tx *sql.Tx, threadID string, limit int) ([]jarvisDraftReconcileItem, error) {
	// Lock each draft after its thread. The shared domain lock keeps the
	// observed state current through the audit insert without changing it.
	rows, err := tx.QueryContext(ctx, `SELECT d.id::text,d.revision,d.state,q.state,q.job_id::text,q.command_id::text `+
		jarvisDraftReconcileDispatch+` WHERE d.thread_id=$1 AND `+jarvisDraftNeedsReconcile+
		` ORDER BY d.id LIMIT $2 FOR UPDATE OF d SKIP LOCKED FOR SHARE OF q SKIP LOCKED`, threadID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []jarvisDraftReconcileItem
	for rows.Next() {
		var item jarvisDraftReconcileItem
		if err := rows.Scan(&item.id, &item.revision, &item.prior, &item.dispatch, &item.jobID, &item.commandID); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func reconcileJarvisDraftItem(ctx context.Context, tx *sql.Tx, item jarvisDraftReconcileItem) error {
	next := jarvisDraftStateFromDispatch(item.prior, item.dispatch)
	if next == item.prior {
		return ErrJarvisDraftStale
	}
	res, err := tx.ExecContext(ctx, `WITH changed AS (
		UPDATE jarvis.action_drafts SET state=$4,revision=revision+1,reason_code=$5
		WHERE id=$1 AND revision=$2 AND state=$3
		RETURNING thread_id,id,source_ordinal,snapshot_sha256,authority_sha256
	)
	INSERT INTO jarvis.action_draft_events(thread_id,draft_id,source_ordinal,snapshot_sha256,authority_sha256,
		from_state,to_state,reason_code,recovery_job_id,command_id,reconciled_at)
	SELECT thread_id,id,source_ordinal,snapshot_sha256,authority_sha256,$3,$4,$5,$6::uuid,$7::uuid,clock_timestamp()
	FROM changed`, item.id, item.revision, item.prior, next, "DISPATCH_"+item.dispatch, item.jobID, item.commandID)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrJarvisDraftStale
	}
	return nil
}
