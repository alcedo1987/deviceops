package store

import (
	"crypto/sha256"
	"encoding/json"
	"slices"
	"time"
)

const (
	moleResourceGroup uint8 = iota + 1
	molePowerGroup
	moleDesktopGroup
	moleProcessGroup
)

type moleGroup struct {
	kind         uint8
	timestamp    time.Time
	availability uint8
	resource     *MoleResources
	power        *MolePowerPeripherals
	desktop      *MoleDesktop
	process      *MoleProcesses
	digest       [sha256.Size]byte
}

func moleSampleTimestamp(t time.Time) bool {
	return !t.IsZero() && t.Nanosecond()%int(time.Millisecond) == 0
}

func moleValidAvailability(value uint8) bool {
	return value >= MoleAvailable && value <= MoleTemporarilyUnavailable
}

func moleValidOptional[T uint8 | uint16](value *T, min, max T) bool {
	return value == nil || *value >= min && *value <= max
}

func moleValidSample(t time.Time, availability uint8, present bool) bool {
	return moleSampleTimestamp(t) && moleValidAvailability(availability) && (availability == MoleAvailable) == present
}

func moleValidPower(p MolePowerPeripherals, allowedPeripheralMask uint8) bool {
	if !moleValidSample(p.SampledAt, p.PowerAvailability, p.PowerSource != nil || p.BatteryBucket != nil || p.BatteryHealth != nil) ||
		!moleValidOptional(p.PowerSource, 1, 3) || !moleValidOptional(p.BatteryBucket, 1, 6) ||
		!moleValidOptional(p.BatteryHealth, 1, 3) || !moleValidAvailability(p.PeripheralAvailability) ||
		len(p.PeripheralChecks) > 3 || p.PeripheralAvailability != MoleAvailable && len(p.PeripheralChecks) != 0 {
		return false
	}
	if p.BatteryBucket != nil && *p.BatteryBucket == 5 &&
		(p.BatteryHealth != nil || p.PowerSource != nil && *p.PowerSource == 2) {
		return false
	}

	var seen uint8
	for _, check := range p.PeripheralChecks {
		if check.ClassCode < 1 || check.ClassCode > 3 || !moleValidOptional(check.Count, 0, 20) ||
			check.Result < 1 || check.Result > 5 {
			return false
		}
		bit := uint8(1 << (check.ClassCode - 1))
		if seen&bit != 0 || allowedPeripheralMask&bit == 0 {
			return false
		}
		seen |= bit
	}
	return true
}

func moleValidProcesses(p MoleProcesses) bool {
	if !moleValidSample(p.SampledAt, p.Availability, p.ManagedCount != nil) ||
		p.ProfileRevision == 0 || p.ProfileRevision > moleMaxRevision || !moleValidOptional(p.ManagedCount, 0, 20) ||
		len(p.Rows) > 20 || p.Availability != MoleAvailable && len(p.Rows) != 0 {
		return false
	}
	seen := make(map[uint16]bool, len(p.Rows))
	for _, row := range p.Rows {
		if row.AppAliasID < 1 || row.AppAliasID > 32767 || seen[row.AppAliasID] || row.State < 1 || row.State > 3 ||
			!moleValidOptional(row.CPU, 1, 4) || !moleValidOptional(row.RSS, 1, 4) {
			return false
		}
		seen[row.AppAliasID] = true
	}
	return true
}

func moleOptionalBucket(value *uint8) int {
	if value == nil {
		return 0
	}
	return int(*value)
}

func moleNormalize(in MoleTelemetryInput, policy MolePolicy) ([]moleGroup, error) {
	if in.SchemaVersion != MoleSchemaVersion {
		return nil, ErrMoleInvalid
	}
	groups := make([]moleGroup, 0, 4)
	if r := in.Resources; r != nil {
		if !moleValidSample(r.SampledAt, r.Availability, r.CPUBP != nil || r.MemoryBP != nil || r.DiskBP != nil) ||
			!moleValidOptional(r.CPUBP, 0, 10000) || !moleValidOptional(r.MemoryBP, 0, 10000) || !moleValidOptional(r.DiskBP, 0, 10000) {
			return nil, ErrMoleInvalid
		}
		group := *r
		group.SampledAt = group.SampledAt.UTC()
		groups = append(groups, moleGroup{kind: moleResourceGroup, timestamp: group.SampledAt, availability: group.Availability, resource: &group})
	}
	if p := in.PowerPeripherals; p != nil {
		if !moleValidPower(*p, policy.AllowedPeripheralMask) {
			return nil, ErrMoleInvalid
		}
		group := *p
		group.SampledAt = group.SampledAt.UTC()
		group.PeripheralChecks = append([]MolePeripheralCheck(nil), p.PeripheralChecks...)
		slices.SortFunc(group.PeripheralChecks, func(a, b MolePeripheralCheck) int { return int(a.ClassCode) - int(b.ClassCode) })
		groups = append(groups, moleGroup{kind: molePowerGroup, timestamp: group.SampledAt, availability: group.PowerAvailability, power: &group})
	}
	if d := in.Desktop; d != nil {
		if !moleValidSample(d.SampledAt, d.Availability, d.LockState != nil || d.AssistState != nil) ||
			!moleValidOptional(d.LockState, 1, 3) || !moleValidOptional(d.AssistState, 1, 3) {
			return nil, ErrMoleInvalid
		}
		group := *d
		group.SampledAt = group.SampledAt.UTC()
		groups = append(groups, moleGroup{kind: moleDesktopGroup, timestamp: group.SampledAt, availability: group.Availability, desktop: &group})
	}
	if p := in.Processes; p != nil {
		if !policy.ProcessEnabled || !moleValidProcesses(*p) {
			return nil, ErrMoleInvalid
		}
		group := *p
		group.SampledAt = group.SampledAt.UTC()
		group.Rows = append([]MoleProcessRow(nil), p.Rows...)
		slices.SortFunc(group.Rows, func(a, b MoleProcessRow) int {
			if cpu := moleOptionalBucket(b.CPU) - moleOptionalBucket(a.CPU); cpu != 0 {
				return cpu
			}
			if rss := moleOptionalBucket(b.RSS) - moleOptionalBucket(a.RSS); rss != 0 {
				return rss
			}
			return int(a.AppAliasID) - int(b.AppAliasID)
		})
		groups = append(groups, moleGroup{kind: moleProcessGroup, timestamp: group.SampledAt, availability: group.Availability, process: &group})
	}
	if len(groups) == 0 {
		return nil, ErrMoleInvalid
	}
	for i := range groups {
		g := &groups[i]
		// The canonical digest covers just one fixed-order typed group.
		// JSON distinguishes absent optional values from measured zero.
		canonical, err := json.Marshal([6]any{MoleSchemaVersion, g.kind, g.resource, g.power, g.desktop, g.process})
		if err != nil {
			return nil, ErrMoleInvalid
		}
		g.digest = sha256.Sum256(canonical)
	}
	return groups, nil
}
