package store

import (
	"context"
	"database/sql"
	"errors"
)

func lockReleaseOperationTaskForBatch(ctx context.Context, tx *sql.Tx, batchID string) error {
	if !operationUUID(batchID) {
		return nil
	}
	var taskID string
	err := tx.QueryRowContext(ctx, `SELECT task_id::text FROM delivery.release_batches WHERE batch_id=$1`, batchID).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return lockReleaseOperationTaskFence(ctx, tx, taskID)
}

func (a releaseOperationAdapter) closed(ctx context.Context, tx *sql.Tx, r operationRecord) error {
	_, err := tx.ExecContext(ctx, `UPDATE delivery.release_attended_attempts a
		SET state='dispatch_failed',resolved_at=clock_timestamp(),result_code='OPERATION_CANCELLED'
		WHERE a.attempt_id=$1 AND a.state='dispatching' AND EXISTS (SELECT FROM ops.operation_permits
		WHERE request_id=a.attempt_id AND verb='release.attend_install' AND state='cancelled')`, r.ID)
	if err != nil {
		return err
	}
	ids, err := operationRows(ctx, tx, `SELECT c.command_id::text FROM ops.commands c
		JOIN ops.command_authority ca USING(command_id) JOIN ops.operation_domain_bindings cb USING(command_id)
		WHERE cb.request_id=$1 AND c.status='pending' AND c.sent_at IS NULL AND ca.settlement_state='pending'`,
		func(rows *sql.Rows, id *string) error { return rows.Scan(id) }, r.ID)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := rejectUnauthorizedCommand(ctx, tx, id, "OPERATION_CANCELLED"); err != nil {
			return err
		}
	}
	return nil
}

func settleReleaseOperationSlotTx(ctx context.Context, tx *sql.Tx, requestID, deviceID, slot, outcome string) (bool, error) {
	record, err := lockOperationRecord(ctx, tx, requestID)
	if err != nil {
		return false, err
	}
	return settleOperationPermitTx(ctx, tx, &record, deviceID, slot, outcome)
}

func releaseBoundReport(ctx context.Context, tx *sql.Tx, deviceID, batchID, taskFileID string) (requestID, state string, required, historicalClaim, downloadOnly bool, err error) {
	// A 5B release must have a concrete command and claimed slot for this
	// device before it can accept forward progress. Pre-5B settlements retain
	// their prior treatment while still outside the unified dispatch path.
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.operation_domain_bindings b
		JOIN ops.operation_requests r ON r.id=b.request_id AND r.verb IN ('release.start','release.resume')
		WHERE b.release_task_id=t.task_id), b.is_seed_batch OR btrim(t.install_args)=''
		FROM delivery.release_batches b JOIN delivery.release_tasks t USING(task_id)
		WHERE b.batch_id=$1 AND t.file_id=$2`, batchID, taskFileID).Scan(&required, &downloadOnly)
	if err != nil || !required {
		return
	}
	err = tx.QueryRowContext(ctx, `SELECT p.request_id::text,p.state FROM ops.operation_permits p
		JOIN ops.operation_domain_bindings b ON b.request_id=p.request_id AND b.command_id IS NOT NULL
		JOIN ops.commands c ON c.command_id=b.command_id AND c.device_id=p.device_id
		  AND c.payload_json::jsonb->>'batch_id'=$2 AND c.payload_json::jsonb->>'file_id'=$3
		WHERE p.verb IN ('release.start','release.resume') AND p.device_id=$1 AND p.effect_slot=$4
		  AND p.state IN ('claimed','unknown','succeeded','failed') LIMIT 1`, deviceID, batchID, taskFileID, releaseBatchSlot(batchID)).
		Scan(&requestID, &state)
	if errors.Is(err, sql.ErrNoRows) {
		// An already reserved 4C command remains reconcilable across the
		// cutover. It never supplies another queue or claim right.
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.commands c
			JOIN ops.command_authority ca USING(command_id)
			WHERE c.device_id=$1 AND c.command_type='download_ready' AND ca.settlement_state<>'pending'
			AND (c.sent_at IS NOT NULL OR c.status IN ('effect_unknown','sent','executing','completed'))
			AND CASE WHEN pg_input_is_valid(c.payload_json,'jsonb') THEN
				c.payload_json::jsonb->>'batch_id'=$2 AND c.payload_json::jsonb->>'file_id'=$3 ELSE false END
			AND NOT EXISTS (SELECT FROM ops.operation_domain_bindings b WHERE b.command_id=c.command_id))`,
			deviceID, batchID, taskFileID).Scan(&historicalClaim)
	}
	return
}

func releaseStatusOperationOutcome(status string, downloadOnly bool) string {
	switch status {
	case "installed", "succeeded":
		return "succeeded"
	case "downloaded":
		if downloadOnly {
			return "succeeded"
		}
	case "download_failed", "install_failed", "cancelled":
		return "failed"
	}
	return ""
}
