package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type moleEnrollment struct {
	id       int64
	approved time.Time
	digest   [sha256.Size]byte
	valid    bool
}

type moleProfile struct {
	MoleProcessProfile
	storedMode uint8
	required   uint8
}

func moleTx[T any](ctx context.Context, db *sql.DB, exclusive, readOnly bool, run func(context.Context, *sql.Tx) (T, error)) (T, error) {
	var out T
	var txErr error
	err := withPGScopeAuthorityContext(ctx, db, exclusive, func(held context.Context, conn *sql.Conn) {
		options := &sql.TxOptions{ReadOnly: readOnly}
		if readOnly {
			options.Isolation = sql.LevelRepeatableRead
		}
		tx, err := conn.BeginTx(held, options)
		if err != nil {
			txErr = err
			return
		}
		defer tx.Rollback()
		out, txErr = run(held, tx)
		if txErr == nil {
			txErr = tx.Commit()
		}
	})
	if err != nil {
		txErr = err
	}
	if txErr != nil {
		var empty T
		return empty, txErr
	}
	return out, nil
}

func moleNow(ctx context.Context, tx *sql.Tx) (time.Time, error) {
	var now time.Time
	err := tx.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now)
	return now.UTC(), err
}

func moleValidDeviceID(id string) bool {
	return id != "" && len(id) <= 400 && utf8.ValidString(id) && utf8.RuneCountInString(id) <= 100 && strings.IndexFunc(id, unicode.IsControl) < 0
}

func moleReadEnrollment(ctx context.Context, tx *sql.Tx, deviceID string, lock bool) (moleEnrollment, error) {
	var epoch moleEnrollment
	var approved sql.NullTime
	var status, enrollmentToken, origin, deviceToken string
	var setupLinked bool
	query := `SELECT e.id,e.approved_at,e.status,coalesce(e.device_token,''),k.key_origin,
		EXISTS(SELECT 1 FROM fleet.setup_install_sessions ses WHERE ses.enrollment_id=e.id AND ses.device_id=e.device_id
			AND ses.installer_key_id=e.installer_key_id AND ses.approved_at IS NOT NULL)
		FROM fleet.device_enrollments e JOIN fleet.enrollment_installer_keys k ON k.id=e.installer_key_id WHERE e.device_id=$1`
	if lock {
		query += " FOR SHARE OF e"
	}
	err := tx.QueryRowContext(ctx, query, deviceID).Scan(&epoch.id, &approved, &status, &enrollmentToken, &origin, &setupLinked)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return epoch, err
	}

	query = `SELECT coalesce(token,'') FROM fleet.devices WHERE id=$1`
	if lock {
		query += " FOR NO KEY UPDATE"
	}
	if err = tx.QueryRowContext(ctx, query, deviceID).Scan(&deviceToken); err != nil {
		return epoch, err
	}
	epoch.approved = approved.Time
	epoch.digest = sha256.Sum256([]byte(enrollmentToken))
	deviceDigest := sha256.Sum256([]byte(deviceToken))
	matches := subtle.ConstantTimeCompare(epoch.digest[:], deviceDigest[:]) == 1
	epoch.valid = epoch.id > 0 && approved.Valid && status == EnrollmentStatusActive &&
		(origin == InstallerKeyOriginManual || origin == InstallerKeyOriginSetupSession && setupLinked) &&
		matches && setupHex(enrollmentToken, 64) && setupHex(deviceToken, 64)
	return epoch, nil
}

func moleUnavailableProfile() MoleProcessProfile {
	return MoleProcessProfile{Mode: MoleProcessOff, AliasIDs: []uint16{}}
}

func moleReadProfile(ctx context.Context, tx *sql.Tx, deviceID string, epoch moleEnrollment, policy MolePolicy, lock bool) (moleProfile, error) {
	out := moleProfile{MoleProcessProfile: moleUnavailableProfile()}
	query := `SELECT profile_revision,enrollment_id,enrollment_approved_at,process_mode,required_peripheral_mask
		FROM telemetry.mole_device_profiles WHERE device_id=$1`
	if lock {
		query += " FOR UPDATE"
	}
	var enrolled int64
	var approved time.Time
	var required uint8
	err := tx.QueryRowContext(ctx, query, deviceID).Scan(&out.Revision, &enrolled, &approved, &out.storedMode, &required)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	if err != nil || !epoch.valid || epoch.id != enrolled || !epoch.approved.Equal(approved) {
		return out, err
	}
	out.required = required
	if !policy.ProcessEnabled {
		return out, nil
	}
	switch out.storedMode {
	case 0:
		return out, nil
	case 1:
		out.Mode = MoleProcessCountsOnly
	case 2:
		rows, err := tx.QueryContext(ctx, `SELECT app_alias_id FROM telemetry.mole_profile_aliases
			WHERE device_id=$1 ORDER BY app_alias_id`, deviceID)
		if err != nil {
			return out, err
		}
		defer rows.Close()
		for rows.Next() {
			var id uint16
			if err := rows.Scan(&id); err != nil {
				return out, err
			}
			out.AliasIDs = append(out.AliasIDs, id)
		}
		if err := rows.Err(); err != nil {
			return out, err
		}
		if !moleAliasesAllowed(out.AliasIDs, policy) {
			out.AliasIDs = []uint16{}
			return out, nil
		}
		out.Mode = MoleProcessAliases
	}
	return out, nil
}

func moleAliasesAllowed(ids []uint16, policy MolePolicy) bool {
	if len(ids) < 1 || len(ids) > 20 {
		return false
	}
	for _, id := range ids {
		name := policy.AliasCatalog[id]
		if id == 0 || id > 32767 || name == "" || len(name) > 128 || !utf8.ValidString(name) ||
			strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return false
		}
	}
	return true
}

func moleAuthorizedProcess(in *MoleProcesses, profile MoleProcessProfile) bool {
	if profile.Mode == MoleProcessOff || in.ProfileRevision != profile.Revision {
		return false
	}
	if profile.Mode == MoleProcessCountsOnly {
		return len(in.Rows) == 0
	}
	for _, row := range in.Rows {
		if _, ok := slices.BinarySearch(profile.AliasIDs, row.AppAliasID); !ok {
			return false
		}
	}
	return true
}

// IngestMoleTelemetry repeats current enrollment authorization inside the write
// transaction. Its caller is the trusted TLS listener's dedicated RPC gate.
func (s *PGStore) IngestMoleTelemetry(ctx context.Context, deviceID string, tokenDigest [sha256.Size]byte, in MoleTelemetryInput, policy MolePolicy) (MoleTelemetryReceipt, error) {
	if !moleValidDeviceID(deviceID) {
		return MoleTelemetryReceipt{}, ErrMoleInvalid
	}
	groups, err := moleNormalize(in, policy)
	if err != nil {
		return MoleTelemetryReceipt{}, err
	}
	return moleTx(ctx, s.db, false, false, func(held context.Context, tx *sql.Tx) (MoleTelemetryReceipt, error) {
		var result MoleTelemetryReceipt
		epoch, err := moleReadEnrollment(held, tx, deviceID, true)
		if errors.Is(err, sql.ErrNoRows) {
			return result, ErrMoleUnauthenticated
		}
		if err != nil {
			return result, err
		}
		if !epoch.valid || subtle.ConstantTimeCompare(epoch.digest[:], tokenDigest[:]) != 1 {
			return result, ErrMoleUnauthenticated
		}
		profile, err := moleReadProfile(held, tx, deviceID, epoch, policy, true)
		if err != nil {
			return result, err
		}
		if in.Processes != nil && !moleAuthorizedProcess(in.Processes, profile.MoleProcessProfile) {
			return result, ErrMoleForbidden
		}

		current, err := moleLockLatest(held, tx, deviceID)
		if err != nil {
			return result, err
		}
		now, err := moleNow(held, tx)
		if err != nil {
			return result, err
		}
		var writes []moleGroup
		for _, group := range groups {
			if group.timestamp.Before(now.Add(-120*time.Second)) || group.timestamp.After(now.Add(moleFutureLimit)) {
				return result, ErrMoleInvalid
			}
			old := current[group.kind]
			if old.enrollmentID == epoch.id && old.approved.Equal(epoch.approved) {
				switch {
				case group.timestamp.Before(old.timestamp):
					return result, ErrMoleConflict
				case group.timestamp.Equal(old.timestamp):
					if !bytes.Equal(group.digest[:], old.digest) {
						return result, ErrMoleConflict
					}
					continue
				case now.Sub(old.received) < moleMinimumInterval[group.kind]:
					return result, ErrMoleRateLimited
				}
			}
			writes = append(writes, group)
		}
		if _, err := tx.ExecContext(held, `DELETE FROM telemetry.mole_latest WHERE device_id=$1
			AND (enrollment_id<>$2 OR enrollment_approved_at<>$3)`, deviceID, epoch.id, epoch.approved); err != nil {
			return result, err
		}
		for _, group := range writes {
			if err := moleWriteGroup(held, tx, deviceID, epoch, profile.Revision, group, now); err != nil {
				return result, err
			}
		}
		return MoleTelemetryReceipt{Duplicate: len(writes) == 0, ProcessProfile: profile.MoleProcessProfile}, nil
	})
}

var moleMinimumInterval = [5]time.Duration{0, 45 * time.Second, 240 * time.Second, 20 * time.Second, 45 * time.Second}

type molePrevious struct {
	enrollmentID                  int64
	approved, timestamp, received time.Time
	digest                        []byte
}

func moleLockLatest(ctx context.Context, tx *sql.Tx, id string) ([5]molePrevious, error) {
	var out [5]molePrevious
	rows, err := tx.QueryContext(ctx, `SELECT group_kind,enrollment_id,enrollment_approved_at,sampled_at,received_at,content_sha256
		FROM telemetry.mole_latest WHERE device_id=$1 ORDER BY group_kind FOR UPDATE`, id)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind uint8
		var prev molePrevious
		if err := rows.Scan(&kind, &prev.enrollmentID, &prev.approved, &prev.timestamp, &prev.received, &prev.digest); err != nil {
			return out, err
		}
		if kind < moleResourceGroup || kind > moleProcessGroup {
			return out, ErrMoleInvalid
		}
		out[kind] = prev
	}
	return out, rows.Err()
}

func moleWriteGroup(ctx context.Context, tx *sql.Tx, deviceID string, epoch moleEnrollment, revision uint32, g moleGroup, now time.Time) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM telemetry.mole_latest WHERE device_id=$1 AND group_kind=$2", deviceID, g.kind); err != nil {
		return err
	}
	var peripheral, source, battery, batteryHealth, lock, assist *uint8
	var cpu, memory, disk, count *uint16
	switch g.kind {
	case moleResourceGroup:
		cpu, memory, disk = g.resource.CPUBP, g.resource.MemoryBP, g.resource.DiskBP
	case molePowerGroup:
		p := g.power
		peripheral, source, battery, batteryHealth = &p.PeripheralAvailability, p.PowerSource, p.BatteryBucket, p.BatteryHealth
	case moleDesktopGroup:
		lock, assist = g.desktop.LockState, g.desktop.AssistState
	case moleProcessGroup:
		count = g.process.ManagedCount
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO telemetry.mole_latest (
		device_id,group_kind,enrollment_id,enrollment_approved_at,profile_revision,
		sampled_at,received_at,purge_after,expires_at,content_sha256,availability,
		peripheral_availability,cpu_bp,memory_bp,disk_bp,managed_count,power_source,
		battery_bucket,battery_health,lock_state,assist_state)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$7::timestamptz+interval '23 hours',$7::timestamptz+interval '24 hours',
		$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)`,
		deviceID, g.kind, epoch.id, epoch.approved, revision, g.timestamp, now, g.digest[:],
		g.availability, peripheral, cpu, memory, disk, count, source, battery, batteryHealth, lock, assist); err != nil {
		return err
	}
	if g.power != nil {
		for _, row := range g.power.PeripheralChecks {
			if _, err := tx.ExecContext(ctx, `INSERT INTO telemetry.mole_latest_peripherals (device_id,class_code,count,check_result)
				VALUES ($1,$2,$3,$4)`, deviceID, row.ClassCode, row.Count, row.Result); err != nil {
				return err
			}
		}
	}
	if g.process != nil {
		for i, row := range g.process.Rows {
			if _, err := tx.ExecContext(ctx, `INSERT INTO telemetry.mole_latest_processes (device_id,app_alias_id,rank,process_state,cpu_bucket,rss_bucket)
				VALUES ($1,$2,$3,$4,$5,$6)`, deviceID, row.AppAliasID, i+1, row.State, row.CPU, row.RSS); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *PGStore) PurgeMoleTelemetry(ctx context.Context, limit int) (int64, error) {
	if limit < 1 || limit > 500 {
		return 0, ErrMoleInvalid
	}
	result, err := s.db.ExecContext(ctx, `WITH cutoff AS MATERIALIZED (SELECT clock_timestamp() AS now), candidates AS (
		SELECT q.device_id,q.group_kind FROM telemetry.mole_latest q, cutoff WHERE q.purge_after<=cutoff.now
		ORDER BY q.purge_after,q.device_id,q.group_kind LIMIT $1 FOR UPDATE OF q SKIP LOCKED)
		DELETE FROM telemetry.mole_latest q USING candidates c WHERE q.device_id=c.device_id AND q.group_kind=c.group_kind`, limit)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}
