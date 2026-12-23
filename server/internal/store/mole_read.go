package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var (
	moleAvailabilityNames = []string{"", "available", "unsupported", "permission_denied", "temporarily_unavailable"}
	molePowerSources      = []string{"", "external", "battery", "unknown"}
	moleBatteryBuckets    = []string{"", "0-19", "20-49", "50-79", "80-100", "not_applicable", "unknown"}
	moleBatteryHealth     = []string{"", "normal", "degraded", "unknown"}
	molePeripheralClasses = []string{"", "printer", "scanner", "card_reader"}
	molePeripheralResults = []string{"", "pass", "degraded", "fail", "not_applicable", "unknown"}
	moleLockStates        = []string{"", "locked", "unlocked", "unknown"}
	moleProcessStates     = []string{"", "running", "not_running", "unknown"}
	moleCPUBuckets        = []string{"", "0-24", "25-49", "50-79", "80-100"}
	moleRSSBuckets        = []string{"", "0-63", "64-255", "256-1023", "1024+"}
)

type moleLatest struct {
	times                                 moleSampleTime
	profileRevision                       uint32
	availability                          uint8
	peripheral                            *uint8
	cpu, ram, disk                        *uint16
	managed                               *uint16
	source, bucket, battery, lock, assist *uint8
}

const moleLatestColumns = `sampled_at,received_at,profile_revision,availability,
	peripheral_availability,cpu_bp,memory_bp,disk_bp,managed_count,power_source,battery_bucket,
	battery_health,lock_state,assist_state`

func (r *moleLatest) scanFields() []any {
	return []any{&r.times.sampled, &r.times.received, &r.profileRevision, &r.availability, &r.peripheral,
		&r.cpu, &r.ram, &r.disk, &r.managed, &r.source, &r.bucket, &r.battery, &r.lock, &r.assist}
}

func moleName(names []string, number uint8) string {
	if int(number) >= len(names) {
		return ""
	}
	return names[number]
}

func moleOptionalName(names []string, number *uint8) string {
	if number == nil {
		return ""
	}
	return moleName(names, *number)
}

func moleLatestLowSensitivity(ctx context.Context, tx *sql.Tx, deviceID string, epoch moleEnrollment, now time.Time) ([4]moleLatest, error) {
	var out [4]moleLatest
	if !epoch.valid {
		return out, nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT group_kind,`+moleLatestColumns+`
		FROM telemetry.mole_latest WHERE device_id=$1 AND enrollment_id=$2 AND enrollment_approved_at=$3
			AND expires_at>$4 AND group_kind<4 ORDER BY group_kind`, deviceID, epoch.id, epoch.approved, now)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind uint8
		var row moleLatest
		if err := rows.Scan(append([]any{&kind}, row.scanFields()...)...); err != nil {
			return out, err
		}
		if kind < moleResourceGroup || kind > moleDesktopGroup {
			return out, ErrMoleInvalid
		}
		out[kind] = row
	}
	return out, rows.Err()
}

func moleReadPeripherals(ctx context.Context, tx *sql.Tx, deviceID string, allowedMask uint8) ([]MolePeripheralCheck, error) {
	rows, err := tx.QueryContext(ctx, `SELECT class_code,count,check_result
		FROM telemetry.mole_latest_peripherals WHERE device_id=$1 ORDER BY class_code`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MolePeripheralCheck{}
	for rows.Next() {
		var item MolePeripheralCheck
		if err := rows.Scan(&item.ClassCode, &item.Count, &item.Result); err != nil {
			return nil, err
		}
		if item.ClassCode >= 1 && item.ClassCode <= 3 && allowedMask&(1<<(item.ClassCode-1)) != 0 {
			out = append(out, item)
		}
	}
	return out, rows.Err()
}

func moleStatus(availability uint8, sample moleSampleTime, now time.Time, ttl time.Duration) (string, *time.Time, *time.Time) {
	if !moleValidAvailability(availability) {
		return "unknown", nil, nil
	}
	sampled, received := sample.sampled.UTC(), sample.received.UTC()
	if !sample.fresh(now, ttl) {
		return "stale", &sampled, &received
	}
	return moleName(moleAvailabilityNames, availability), &sampled, &received
}

func moleView[T any](availability uint8, sample moleSampleTime, now time.Time, ttl time.Duration, values T) MoleGroupView[T] {
	status, sampled, received := moleStatus(availability, sample, now, ttl)
	out := MoleGroupView[T]{Availability: status, SampledAt: sampled, ReceivedAt: received}
	if status == "available" {
		out.Values = values
	}
	return out
}

func moleReadSnapshot(ctx context.Context, tx *sql.Tx, deviceID string, policy MolePolicy, lockEpoch bool) (MoleSnapshot, error) {
	out := MoleSnapshot{DeviceID: deviceID}
	epoch, err := moleReadEnrollment(ctx, tx, deviceID, lockEpoch)
	if err != nil {
		return out, err
	}
	profile, err := moleReadProfile(ctx, tx, deviceID, epoch, MolePolicy{}, false)
	if err != nil {
		return out, err
	}
	now, err := moleNow(ctx, tx)
	if err != nil {
		return out, err
	}
	latest, err := moleLatestLowSensitivity(ctx, tx, deviceID, epoch, now)
	if err != nil {
		return out, err
	}
	r, p, d := latest[moleResourceGroup], latest[molePowerGroup], latest[moleDesktopGroup]
	var peripheralAvailability uint8
	var checks []MolePeripheralCheck
	var peripheralValues MolePeripheralValues
	if p.peripheral != nil {
		peripheralAvailability = *p.peripheral
		if peripheralAvailability == MoleAvailable {
			checks, err = moleReadPeripherals(ctx, tx, deviceID, policy.AllowedPeripheralMask)
			if err != nil {
				return out, err
			}
			viewChecks := make([]MolePeripheralView, 0, len(checks))
			for _, check := range checks {
				viewChecks = append(viewChecks, MolePeripheralView{
					ClassCode: moleName(molePeripheralClasses, check.ClassCode), Count: check.Count,
					Result: moleName(molePeripheralResults, check.Result),
				})
			}
			peripheralValues.Checks = &viewChecks
		}
	}
	desktop := MoleDesktopValues{LockState: moleOptionalName(moleLockStates, d.lock)}
	if d.assist != nil {
		// The current adapters cannot prove an authorized viewer joined.
		desktop.AssistState = "unknown"
	}
	out.Resources = moleView(r.availability, r.times, now, moleResourceTTL, MoleResourceValues{CPUBP: r.cpu, MemoryBP: r.ram, DiskBP: r.disk})
	out.PowerPeripherals.Power = moleView(p.availability, p.times, now, moleResourceTTL, MolePowerValues{
		PowerSource: moleOptionalName(molePowerSources, p.source), BatteryBucket: moleOptionalName(moleBatteryBuckets, p.bucket),
		BatteryHealth: moleOptionalName(moleBatteryHealth, p.battery),
	})
	out.PowerPeripherals.Peripherals = moleView(peripheralAvailability, p.times, now, moleResourceTTL, peripheralValues)
	out.Desktop = moleView(d.availability, d.times, now, moleDesktopTTL, desktop)
	out.Health = scoreMole(now, moleScoreInputs{
		resources:      &MoleResources{Availability: r.availability, CPUBP: r.cpu, MemoryBP: r.ram, DiskBP: r.disk},
		resourceTime:   r.times,
		peripherals:    &MolePowerPeripherals{PeripheralAvailability: peripheralAvailability, PeripheralChecks: checks},
		peripheralTime: p.times,
		requiredMask:   profile.required,
	})
	return out, nil
}

func (s *PGStore) ReadMole(ctx context.Context, userID, deviceID string, policy MolePolicy) (MoleSnapshot, error) {
	return moleTx(ctx, s.db, false, true, func(held context.Context, tx *sql.Tx) (MoleSnapshot, error) {
		if err := moleAuthorize(held, tx, userID, deviceID, moleReadAction); err != nil {
			return MoleSnapshot{}, err
		}
		return moleReadSnapshot(held, tx, deviceID, policy, false)
	})
}

// ReadMoleSummaryTx is called only by the already-authorized device_status
// tool. It rechecks Mole read in that tool's scope lease and transaction.
func ReadMoleSummaryTx(ctx context.Context, tx *sql.Tx, userID, deviceID string, policy MolePolicy) (*MoleSummary, error) {
	if err := moleAuthorize(ctx, tx, userID, deviceID, moleReadAction); err != nil {
		if errors.Is(err, ErrMoleForbidden) || errors.Is(err, ErrMoleNotFound) {
			return nil, nil
		}
		return nil, err
	}
	snapshot, err := moleReadSnapshot(ctx, tx, deviceID, policy, true)
	if err != nil {
		return nil, err
	}
	return &MoleSummary{HealthGrade: snapshot.Health.HealthGrade, Freshness: snapshot.Health.Freshness, ReasonCodes: snapshot.Health.ReasonCodes}, nil
}

func (s *PGStore) ReadMoleProcesses(ctx context.Context, userID, deviceID string, policy MolePolicy) (MoleProcessSnapshot, error) {
	return moleTx(ctx, s.db, false, true, func(held context.Context, tx *sql.Tx) (MoleProcessSnapshot, error) {
		out := MoleProcessSnapshot{DeviceID: deviceID, Availability: "unknown", Rows: []MoleProcessRowView{}}
		if err := moleAuthorize(held, tx, userID, deviceID, moleProcessesReadAction); err != nil {
			return out, err
		}
		epoch, err := moleReadEnrollment(held, tx, deviceID, false)
		if err != nil {
			return out, err
		}
		profile, err := moleReadProfile(held, tx, deviceID, epoch, policy, false)
		if err != nil || profile.Mode == MoleProcessOff {
			return out, err
		}
		now, err := moleNow(held, tx)
		if err != nil {
			return out, err
		}
		var latest moleLatest
		err = tx.QueryRowContext(held, `SELECT `+moleLatestColumns+` FROM telemetry.mole_latest
			WHERE device_id=$1 AND group_kind=4 AND enrollment_id=$2 AND enrollment_approved_at=$3
				AND expires_at>$4 AND profile_revision=$5`, deviceID, epoch.id, epoch.approved, now, profile.Revision).Scan(latest.scanFields()...)
		if errors.Is(err, sql.ErrNoRows) {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		out.Availability, out.SampledAt, out.ReceivedAt = moleStatus(latest.availability, latest.times, now, moleProcessTTL)
		if out.Availability != "available" {
			return out, nil
		}
		out.ManagedCount = latest.managed
		if profile.Mode == MoleProcessCountsOnly {
			return out, nil
		}
		rows, err := tx.QueryContext(held, `SELECT app_alias_id,process_state,cpu_bucket,rss_bucket
			FROM telemetry.mole_latest_processes WHERE device_id=$1 ORDER BY rank`, deviceID)
		if err != nil {
			return out, err
		}
		defer rows.Close()
		for rows.Next() {
			var row MoleProcessRow
			if err := rows.Scan(&row.AppAliasID, &row.State, &row.CPU, &row.RSS); err != nil {
				return out, err
			}
			if !moleAuthorizedProcess(&MoleProcesses{ProfileRevision: profile.Revision, Rows: []MoleProcessRow{row}}, profile.MoleProcessProfile) {
				return MoleProcessSnapshot{}, ErrMoleConflict
			}
			out.Rows = append(out.Rows, MoleProcessRowView{
				AppAliasID: row.AppAliasID, Alias: policy.AliasCatalog[row.AppAliasID], State: moleName(moleProcessStates, row.State),
				CPU: moleOptionalName(moleCPUBuckets, row.CPU), RSS: moleOptionalName(moleRSSBuckets, row.RSS),
			})
		}
		return out, rows.Err()
	})
}
