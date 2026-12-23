package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/capability"
	"github.com/QF1987/terminal-agent-go/internal/device"
)

const releaseAttendedWindow = time.Hour

func validateReleaseAttendancePlan(ctx context.Context, tx *sql.Tx, in ReleaseOperationInput, members []releasePlanMember) error {
	member := slices.IndexFunc(members, func(m releasePlanMember) bool { return m.batchID == in.BatchID && m.deviceID == in.DeviceID })
	if member < 0 || members[member].seed || members[member].batchStatus != "pushing" {
		return ErrOperationTarget
	}
	d, err := lockReleaseAttendanceDevice(ctx, tx, in.BatchID, in.DeviceID)
	if err != nil {
		return err
	}
	if d.status != ReleaseDeviceStatusNeedsAttended || in.Revision == nil || !d.updatedAt.Equal(*in.Revision) {
		return ErrOperationTarget
	}
	return nil
}

func queueReleaseOperationAttendance(ctx context.Context, tx *sql.Tx, r operationRecord, in ReleaseOperationInput,
	row releasePlanRow, members []releasePlanMember) error {
	if err := validateReleaseAttendancePlan(ctx, tx, in, members); err != nil {
		return err
	}
	if err := deviceEffectConflict(ctx, tx, in.DeviceID, deviceEffectLegacy); err != nil {
		return err
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return err
	}
	current, err := activeReleaseAttendance(ctx, tx, in.BatchID, in.DeviceID)
	if err != nil {
		return err
	}
	if current != nil {
		// A cancelled review can leave an unclaimed attempt after withdrawal.
		// Close only a request whose slot was atomically cancelled.
		res, err := tx.ExecContext(ctx, `UPDATE delivery.release_attended_attempts a
			SET state='dispatch_failed',resolved_at=clock_timestamp(),result_code='OPERATION_CANCELLED'
			WHERE a.attempt_id=$1 AND a.state='dispatching' AND EXISTS (SELECT FROM ops.operation_permits p
			WHERE p.request_id=a.attempt_id AND p.verb='release.attend_install' AND p.state='cancelled')`, current.AttemptID)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return attendanceConflict(current, now)
		}
	}
	var username string
	if err := tx.QueryRowContext(ctx, `SELECT username FROM iam.users WHERE id=$1`, r.initiator.user).Scan(&username); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO delivery.release_attended_attempts
		(attempt_id,batch_id,device_id,command_id,revision,actor_id,actor_name,state,requested_at,expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,'dispatching',$8,$9)`, r.ID, in.BatchID, in.DeviceID,
		"attend-install-"+r.ID, *in.Revision, r.initiator.user, username, now, minReleaseTime(now.Add(releaseAttendedWindow), r.DispatchExpiresAt)); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO ops.operation_domain_bindings(request_id,kind,release_batch_id)
		VALUES($1,'software_release',$2)`, r.ID, in.BatchID)
	return err
}

func minReleaseTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

// ReleaseAttendanceDelivery is read only after a single authenticated command
// stream claims the frozen one-device permit. It never enters the poll table.
type ReleaseAttendanceDelivery struct {
	AttemptID string
	Command   device.Command
}

func (s *PGStore) ClaimReleaseAttendanceForStream(ctx context.Context, deviceID, token string) (*ReleaseAttendanceDelivery, error) {
	if device.IsTaskLabDevice(deviceID) {
		return nil, ErrOperationDenied
	}
	tx, err := beginDeviceEffectTx(ctx, s.db)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var requestID string
	err = tx.QueryRowContext(ctx, `SELECT a.attempt_id::text FROM delivery.release_attended_attempts a
		JOIN ops.operation_requests r ON r.id=a.attempt_id AND r.verb='release.attend_install'
		JOIN ops.operation_permits p ON p.request_id=r.id AND p.device_id=a.device_id AND p.state='queued'
		WHERE a.device_id=$1 AND a.state='dispatching' ORDER BY a.requested_at,a.attempt_id LIMIT 1`, deviceID).Scan(&requestID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := lockReleaseOperationTaskForRequest(ctx, tx, requestID); err != nil {
		return nil, err
	}
	record, err := lockOperationRecord(ctx, tx, requestID)
	if err != nil {
		return nil, err
	}
	enrollment, err := readCommandEnrollment(ctx, tx, deviceID)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !strictTokenMatches(enrollment.token, token) {
		return nil, ErrStrictEnrollmentInactive
	}
	if err != nil {
		return nil, err
	}
	spec := record.snapshot.Spec
	in, err := decodeReleaseOperationInput(spec)
	if err != nil {
		return nil, err
	}
	var bound bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM ops.operation_domain_bindings
		WHERE request_id=$1 AND kind='software_release' AND release_batch_id=$2)`, requestID, in.BatchID).Scan(&bound)
	if err != nil {
		return nil, err
	}
	if spec.Verb != OperationReleaseAttend || in.DeviceID != deviceID || !bound {
		return nil, ErrOperationDenied
	}
	attempt, err := scanReleaseAttendedAttempt(tx.QueryRowContext(ctx, `SELECT `+releaseAttendedColumns+
		` FROM delivery.release_attended_attempts WHERE attempt_id=$1 FOR UPDATE`, requestID))
	if err != nil {
		return nil, err
	}
	if attempt.DeviceID != deviceID || attempt.BatchID != in.BatchID || attempt.State != ReleaseAttendanceDispatching || !attempt.Revision.Equal(*in.Revision) {
		return nil, nil
	}
	now, err := operationClock(ctx, tx)
	if err != nil {
		return nil, err
	}
	owner := productionOperationReview(s)
	slot := releaseAttendanceSlot(in.BatchID)
	if !now.Before(attempt.ExpiresAt) {
		var queued bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM ops.operation_permits
			WHERE request_id=$1 AND verb='release.attend_install' AND device_id=$2 AND effect_slot=$3 AND state='queued')`,
			requestID, deviceID, slot).Scan(&queued)
		if err != nil || !queued {
			return nil, err
		}
		// The attendance reservation has its own shorter dispatch window.
		// Expiry of a prior claim is left to receipt reconciliation.
		if err := invalidateOperation(ctx, tx, &record, record.snapshot.Policy.PolicyVersion, "", operationExpired, "ATTEND_DISPATCH_EXPIRED"); err != nil {
			return nil, err
		}
		if err := owner.closeDomain(ctx, tx, record); err != nil {
			return nil, err
		}
		if err := advanceOperationEvents(ctx, tx); err != nil {
			return nil, err
		}
		return nil, tx.Commit()
	}
	allowed, changed, err := owner.claimPermitTx(ctx, tx, &record, deviceID, slot, true)
	if err != nil {
		return nil, err
	}
	if !allowed {
		if changed {
			if err := advanceOperationEvents(ctx, tx); err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE delivery.release_attended_attempts SET state='dispatch_failed',
				resolved_at=clock_timestamp(),result_code='OPERATION_INVALIDATED' WHERE attempt_id=$1 AND state='dispatching'`, requestID); err != nil {
				return nil, err
			}
		}
		return nil, tx.Commit()
	}
	if err := deviceEffectConflict(ctx, tx, deviceID, deviceEffectLegacy); err != nil {
		return nil, err
	}
	row, _, err := readReleasePlan(ctx, tx, spec.ObjectID, in)
	if err != nil {
		return nil, err
	}
	// The report timeout belongs to the existing attendance protocol. The
	// unified dispatch deadline is checked before sending, not used to make
	// a started install impossible to reconcile.
	payload := map[string]any{"batch_id": in.BatchID, "file_id": row.plan.FileID, "file_type": row.plan.FileType,
		"install_success_codes": strings.TrimSpace(row.plan.InstallSuccessCodes), "attended_timeout_seconds": int64(releaseAttendedWindow / time.Second)}
	if ext := releasePlanPackageExt(row.plan.FileType, row.file.FileName); ext != "" {
		payload["package_ext"] = ext
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	cmd := device.Command{CommandID: attempt.CommandID, DeviceID: deviceID, CommandType: "install_attended", PayloadJSON: string(raw),
		IssuedAt: now.UnixMilli(), TimeoutSeconds: int64(releaseAttendedWindow / time.Second)}
	dev, err := s.getDeviceForQuery(ctx, tx, deviceID)
	if err != nil {
		return nil, err
	}
	if err := evaluateReleasePlanCommand(dev, cmd); err != nil {
		var denied *capability.CommandDeniedError
		if !errors.As(err, &denied) {
			return nil, err
		}
		if err := denyReviewedReleaseAttendanceTx(ctx, tx, &record, in, denied.Decision.Reason); err != nil {
			return nil, err
		}
		if err := advanceOperationEvents(ctx, tx); err != nil {
			return nil, err
		}
		return nil, tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, `UPDATE delivery.release_attended_attempts SET expires_at=$2
		WHERE attempt_id=$1 AND state='dispatching'`, record.ID, now.Add(releaseAttendedWindow)); err != nil {
		return nil, err
	}
	if err := advanceOperationEvents(ctx, tx); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &ReleaseAttendanceDelivery{requestID, cmd}, nil
}

func denyReviewedReleaseAttendanceTx(ctx context.Context, tx *sql.Tx, record *operationRecord, in ReleaseOperationInput, reason string) error {
	if err := updateOperationRow(ctx, tx, `UPDATE delivery.release_batch_devices SET status='install_failed',
		error_code='CAPABILITY_UNSUPPORTED',error_message=$3,failed_at=clock_timestamp(),updated_at=clock_timestamp()
		WHERE batch_id=$1 AND device_id=$2 AND status='needs_attended'`, in.BatchID, in.DeviceID, reason); err != nil {
		return err
	}
	if err := resolveReleaseAttendanceTx(ctx, tx, record.ID, ReleaseAttendanceDispatchFailed, "COMMAND_UNSUPPORTED"); err != nil {
		return err
	}
	_, err := settleOperationPermitTx(ctx, tx, record, in.DeviceID, releaseAttendanceSlot(in.BatchID), "failed")
	return err
}
