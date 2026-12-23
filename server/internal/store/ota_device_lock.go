package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"

	"github.com/lib/pq"
)

type deviceEffectLane uint8

const (
	deviceEffectOTA deviceEffectLane = iota
	deviceEffectConfig
	deviceEffectJarvis
	deviceEffectLegacy
)

// lockDeviceEffectRows implements the shared device-side-effect lock order.
// No caller may hold a job, target, or attempt row before calling it. The
// caller uses READ COMMITTED and checks each competing lane in a new statement
// after these rows are locked.
func lockDeviceEffectRows(ctx context.Context, tx *sql.Tx, ids []string, requireEnrollment bool) error {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) == 0 {
		return nil
	}
	for i, query := range [...]string{
		`SELECT device_id FROM fleet.device_enrollments WHERE device_id=ANY($1) ORDER BY device_id COLLATE "C" FOR UPDATE`,
		`SELECT id FROM fleet.devices WHERE id=ANY($1) ORDER BY id COLLATE "C" FOR UPDATE`,
	} {
		rows, err := tx.QueryContext(ctx, query, pq.Array(ids))
		if err != nil {
			return err
		}
		found, err := otaReadIDs(rows)
		if err != nil {
			return err
		}
		if (i != 0 || requireEnrollment) && !slices.Equal(found, ids) {
			return ErrOTANotFound
		}
	}
	return nil
}

const otaLiveAttempts = `('STAGING','STAGED','READY','APPLY_MAY_HAVE_STARTED','APPLIED_PENDING_REBOOT',
	'REBOOT_MAY_HAVE_STARTED','VERIFYING','UNKNOWN','RECOVERY_PENDING')`

func deviceEffectConflict(ctx context.Context, tx *sql.Tx, deviceID string, lane deviceEffectLane) error {
	var blocked bool
	err := tx.QueryRowContext(ctx, `SELECT
		($2<>0 AND EXISTS(SELECT FROM delivery.terminal_ota_attempts WHERE device_id=$1 AND status IN `+otaLiveAttempts+`))
		OR ($2<>1 AND EXISTS(SELECT FROM ops.terminal_config_attempts WHERE device_id=$1 AND
		   (state IN ('RESERVED','SENT','VALIDATED','BACKED_UP','REPLACED','ROLLBACK_VALIDATED','RESTORED','UNKNOWN','ROLLBACK_UNKNOWN')
		    OR (state='QUEUED' AND deadline_at>clock_timestamp()))))
		OR ($2<>2 AND EXISTS(SELECT FROM jarvis.recovery_dispatches WHERE device_id=$1 AND
		   (state IN ('EFFECT_UNKNOWN','SCHEDULED') OR (state='QUEUED' AND expires_at>clock_timestamp()))))
		OR ($2<>3 AND (EXISTS(SELECT FROM delivery.release_batch_devices WHERE device_id=$1 AND status IN ('installing','ready','download_ready'))
		   OR EXISTS(SELECT FROM delivery.release_attended_attempts WHERE device_id=$1 AND state IN ('dispatching','attending','delivery_unknown'))
		   OR EXISTS(SELECT FROM ops.commands WHERE device_id=$1 AND command_type IN ('reboot','upgrade_firmware','upgrade_app','install_software','download_ready','release_download_v1')
				AND status IN ('pending','sent','executing','effect_unknown'))))`, deviceID, int(lane)).Scan(&blocked)
	if err == nil && blocked {
		return ErrOTADeviceBusy
	}
	return err
}

func beginDeviceEffectTx(ctx context.Context, db *sql.DB, isolation ...sql.IsolationLevel) (*sql.Tx, error) {
	var options *sql.TxOptions
	if len(isolation) > 0 {
		options = &sql.TxOptions{Isolation: isolation[0]}
	}
	tx, err := beginDomainScopeTx(ctx, db, options)
	if err != nil {
		return nil, err
	}
	if lease, ok := ctx.Value(scopeLeaseKey{}).(*scopeLease); ok && lease.db == db && lease.active.Load() {
		return tx, nil
	}
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, int64(scopeAuthorityLock)); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}

func configDeviceEffectLock(ctx context.Context, tx *sql.Tx, ids []string) error {
	if err := lockDeviceEffectRows(ctx, tx, ids, false); err != nil {
		if errors.Is(err, ErrOTANotFound) {
			return ErrTerminalConfigNotFound
		}
		return err
	}
	return nil
}

func configDeviceEffectAvailable(ctx context.Context, tx *sql.Tx, id string) error {
	err := deviceEffectConflict(ctx, tx, id, deviceEffectConfig)
	if errors.Is(err, ErrOTADeviceBusy) {
		return ErrTerminalConfigConflict
	}
	return err
}

func jarvisDeviceEffectLock(ctx context.Context, tx *sql.Tx, id string) error {
	err := lockDeviceEffectRows(ctx, tx, []string{id}, true)
	if errors.Is(err, ErrOTANotFound) {
		return ErrJarvisConflict
	}
	return err
}

func jarvisDeviceEffectAvailable(ctx context.Context, tx *sql.Tx, id string) error {
	err := deviceEffectConflict(ctx, tx, id, deviceEffectJarvis)
	if errors.Is(err, ErrOTADeviceBusy) {
		return ErrJarvisConflict
	}
	return err
}
