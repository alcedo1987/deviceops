package store

import (
	"context"
	"database/sql"
	"errors"
)

// A fresh read-only reconciliation may arrive after the maintenance window.
// Use the receipt's server-side clock to keep the independent proof window
// available without extending authorization for any change on the device.
const otaVerificationBaseSQL = `GREATEST(x.last_effect_at, (SELECT max(r.received_at)
	FROM delivery.terminal_ota_outbox o JOIN delivery.terminal_ota_receipts r ON r.command_id=o.command_id
	WHERE o.attempt_id=x.attempt_id AND o.action='RECONCILE' AND r.outcome='OBSERVED'))`

// ExpireOTAFixtureAttempts closes elapsed deliveries even if the device
// disconnected. The same device locks used for claim and stop determine
// whether no effect began or the device must remain fenced as UNKNOWN.
func (s *PGStore) ExpireOTAFixtureAttempts(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT x.job_id::text,x.attempt_id::text
		FROM delivery.terminal_ota_attempts x JOIN delivery.terminal_ota_jobs j ON j.job_id=x.job_id
		WHERE x.status IN ('STAGING','STAGED','READY','APPLY_MAY_HAVE_STARTED',
		     'APPLIED_PENDING_REBOOT','REBOOT_MAY_HAVE_STARTED','VERIFYING','RECOVERY_PENDING')
		AND ((x.status<>'VERIFYING' AND j.window_end<=clock_timestamp())
		     OR (x.status='VERIFYING' AND `+otaVerificationBaseSQL+`<=clock_timestamp()-interval '2 minutes')
		     OR EXISTS(SELECT FROM delivery.terminal_ota_outbox o WHERE o.attempt_id=x.attempt_id
		               AND o.closed_at IS NULL AND o.receipt_due_at<=clock_timestamp()))
		ORDER BY j.window_end,x.attempt_id LIMIT 50`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type candidate struct{ jobID, attemptID string }
	var work []candidate
	for rows.Next() {
		var item candidate
		if err = rows.Scan(&item.jobID, &item.attemptID); err != nil {
			return err
		}
		work = append(work, item)
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for _, item := range work {
		_, err = otaTx(ctx, s, false, func(ctx context.Context, tx *sql.Tx) (struct{}, error) {
			var out struct{}
			job, _, _, attempt, err := otaPhaseContext(ctx, tx, item.jobID, item.attemptID)
			if err != nil {
				return out, err
			}
			switch attempt.Status {
			case "STAGING", "STAGED", "READY", "APPLY_MAY_HAVE_STARTED", "APPLIED_PENDING_REBOOT",
				"REBOOT_MAY_HAVE_STARTED", "VERIFYING", "RECOVERY_PENDING":
			default:
				return out, nil
			}
			now, err := otaNow(ctx, tx)
			if err != nil {
				return out, err
			}
			command, err := otaPendingOutbox(ctx, tx, attempt)
			if err != nil {
				return out, err
			}
			receiptElapsed := command.ReceiptDue != nil && !now.Before(*command.ReceiptDue)
			expired := !now.Before(job.WindowEnd)
			if attempt.Status == "VERIFYING" {
				err = tx.QueryRowContext(ctx, `SELECT COALESCE(`+otaVerificationBaseSQL+`<=$2::timestamptz-interval '2 minutes',false)
					FROM delivery.terminal_ota_attempts x WHERE x.attempt_id=$1`, attempt.ID, now).Scan(&expired)
				if err != nil {
					return out, err
				}
			}
			if !expired && !receiptElapsed {
				return out, nil
			}
			if command.CommandID != "" && (command.Action != OTAReconcile || receiptElapsed) {
				if err := otaCloseCommand(ctx, tx, command.CommandID, now); err != nil {
					return out, err
				}
			}
			state, reason := OTAUnknown, "DELIVERY_UNCERTAIN"
			if attempt.Status == "STAGING" || attempt.Status == "STAGED" || attempt.Status == "READY" {
				state, reason = "EXPIRED", "LEASE_OR_WINDOW_ELAPSED"
			}
			return out, otaSetState(ctx, tx, job, attempt, state, "window.expire", reason, "")
		})
		if err != nil && !errors.Is(err, ErrOTANotFound) && !errors.Is(err, ErrOTAConflict) {
			return err
		}
	}
	return nil
}
