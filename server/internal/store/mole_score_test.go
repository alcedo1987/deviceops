package store

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

func moleTestValue[T any](value T) *T { return &value }

func TestMoleScoreFixedVectors(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	bp := func(value uint16) *uint16 { return &value }
	tests := []struct {
		name                 string
		cpu, memory, disk    *uint16
		required, peripheral uint8
		age                  time.Duration
		score                *int
		grade, freshness     string
		coverage             int
		reasons              []string
	}{
		{"real_zero", bp(0), bp(0), bp(0), 0, 0, 0, moleTestValue(100), "healthy", "fresh", 100, nil},
		{"upper_thresholds", bp(7000), bp(8500), bp(9500), 0, 0, 0, moleTestValue(77), "watch", "fresh", 100, []string{"memory_pressure", "disk_pressure"}},
		{"lower_thresholds", bp(7001), bp(8501), bp(9501), 0, 0, 0, moleTestValue(50), "degraded", "fresh", 100, []string{"cpu_pressure", "memory_pressure", "disk_pressure"}},
		{"disk_pressure", bp(0), bp(0), bp(7001), 0, 0, 0, moleTestValue(93), "healthy", "fresh", 100, []string{"disk_pressure"}},
		{"peripheral_degraded", bp(8000), bp(0), bp(0), 1, 2, 0, moleTestValue(89), "watch", "fresh", 100, []string{"cpu_pressure", "peripheral_degraded"}},
		{"peripheral_fail", bp(0), bp(0), bp(0), 1, 3, 0, moleTestValue(69), "degraded", "fresh", 100, []string{"peripheral_failed"}},
		{"partial_coverage", bp(0), bp(0), nil, 0, 0, 0, moleTestValue(89), "watch", "partial", 66, []string{"coverage_partial"}},
		{"insufficient_resources", bp(0), nil, nil, 1, 1, 0, nil, "insufficient_data", "partial", 40, []string{"coverage_low"}},
		{"exact_ttl", bp(0), bp(0), bp(0), 0, 0, 600000 * time.Millisecond, moleTestValue(100), "healthy", "fresh", 100, nil},
		{"over_ttl", bp(0), bp(0), bp(0), 0, 0, 600001 * time.Millisecond, nil, "stale", "stale", 0, []string{"coverage_low", "sample_stale"}},
		{"missing", nil, nil, nil, 0, 0, 0, nil, "insufficient_data", "unknown", 0, []string{"coverage_low"}},
		{"required_missing", bp(0), bp(0), bp(0), 1, 0, 0, moleTestValue(89), "watch", "partial", 90, []string{"coverage_partial"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			timeSample := now.Add(-tc.age)
			resources := &MoleResources{Availability: MoleAvailable, CPUBP: tc.cpu, MemoryBP: tc.memory, DiskBP: tc.disk}
			var peripherals *MolePowerPeripherals
			if tc.peripheral != 0 {
				peripherals = &MolePowerPeripherals{PeripheralAvailability: MoleAvailable, PeripheralChecks: []MolePeripheralCheck{{ClassCode: 1, Result: tc.peripheral}}}
			}
			received := timeSample
			if tc.name == "over_ttl" {
				received = now
			}
			health := scoreMole(now, moleScoreInputs{resources: resources, resourceTime: moleSampleTime{timeSample, received},
				peripherals: peripherals, peripheralTime: moleSampleTime{timeSample, timeSample}, requiredMask: tc.required})
			if health.ScoreVersion != 1 || health.HealthGrade != tc.grade || health.Freshness != tc.freshness ||
				health.CoveragePercent != tc.coverage || !slices.Equal(health.ReasonCodes, tc.reasons) {
				t.Fatalf("unexpected health %+v", health)
			}
			if tc.score == nil {
				if health.Score != nil || health.ObservedAt != nil {
					t.Fatalf("unknown result needs null score and observed time: %+v", health)
				}
			} else if health.Score == nil || *health.Score != *tc.score || health.ObservedAt == nil || !health.ObservedAt.Equal(timeSample) {
				t.Fatalf("score/time = %v / %v, want %d / %v", health.Score, health.ObservedAt, *tc.score, timeSample)
			}
		})
	}
}

func TestMoleScoreObservedAtUsesUTC(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 1, 0, 0, time.UTC)
	local := time.FixedZone("fixture UTC+08", 8*60*60)
	resourceTime := now.Add(-15 * time.Second).In(local)
	peripheralTime := time.Date(2026, 11, 29, 20, 0, 0, 125000000, local)
	zero := moleTestValue(uint16(0))
	health := scoreMole(now, moleScoreInputs{
		resources:    &MoleResources{Availability: MoleAvailable, CPUBP: zero, MemoryBP: zero, DiskBP: zero},
		resourceTime: moleSampleTime{sampled: resourceTime, received: now},
		peripherals: &MolePowerPeripherals{PeripheralAvailability: MoleAvailable,
			PeripheralChecks: []MolePeripheralCheck{{ClassCode: 1, Result: 1}}},
		peripheralTime: moleSampleTime{sampled: peripheralTime, received: now},
		requiredMask:   1,
	})
	if health.Score == nil || *health.Score != 100 || health.ObservedAt == nil || !health.ObservedAt.Equal(peripheralTime) {
		t.Fatalf("expected the oldest contributing sample at full score, got %+v", health)
	}
	wire, err := json.Marshal(health)
	if err != nil {
		t.Fatal(err)
	}
	var projected struct {
		ObservedAt string `json:"observed_at"`
	}
	if err := json.Unmarshal(wire, &projected); err != nil {
		t.Fatal(err)
	}
	if projected.ObservedAt != "2026-11-29T12:00:00.125Z" {
		t.Fatalf("observed_at = %q, expected the same instant with a canonical UTC suffix", projected.ObservedAt)
	}
}

func TestMolePresenceAndCanonicalDigest(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	zero, one, battery, noBattery := moleTestValue(uint16(0)), moleTestValue(uint8(1)), moleTestValue(uint8(2)), moleTestValue(uint8(5))
	policy := MolePolicy{AllowedPeripheralMask: 7, ProcessEnabled: true}
	resources := MoleResources{SampledAt: now, Availability: MoleAvailable, CPUBP: zero}
	power := MolePowerPeripherals{SampledAt: now, PowerAvailability: MoleUnsupported, PeripheralAvailability: MoleAvailable,
		PeripheralChecks: []MolePeripheralCheck{{ClassCode: 2, Count: zero, Result: 1}, {ClassCode: 1, Result: 2}}}
	desktop := MoleDesktop{SampledAt: now, Availability: MoleAvailable, AssistState: moleTestValue(uint8(3))}
	process := MoleProcesses{SampledAt: now, Availability: MoleAvailable, ProfileRevision: 1, ManagedCount: zero,
		Rows: []MoleProcessRow{{AppAliasID: 3, State: 1, CPU: one}, {AppAliasID: 1, State: 2}, {AppAliasID: 2, State: 1, CPU: one}}}
	input := MoleTelemetryInput{SchemaVersion: 1, Resources: &resources, PowerPeripherals: &power, Desktop: &desktop, Processes: &process}
	first, err := moleNormalize(input, policy)
	if err != nil {
		t.Fatal(err)
	}
	if *first[0].resource.CPUBP != 0 || first[0].resource.MemoryBP != nil || first[1].power.PeripheralChecks[0].ClassCode != 1 ||
		first[3].process.Rows[0].AppAliasID != 2 || first[3].process.Rows[1].AppAliasID != 3 ||
		first[3].process.Rows[2].AppAliasID != 1 || *first[3].process.ManagedCount != 0 {
		t.Fatalf("bad normalization: %+v", first)
	}
	slices.Reverse(power.PeripheralChecks)
	slices.Reverse(process.Rows)
	again, err := moleNormalize(input, policy)
	if err != nil {
		t.Fatal(err)
	}
	for i := range first {
		if first[i].digest != again[i].digest {
			t.Fatalf("reorder changed digest for group %d", i)
		}
	}
	for _, tc := range []struct {
		name string
		in   MoleTelemetryInput
	}{
		{"available_missing", MoleTelemetryInput{SchemaVersion: 1, Resources: &MoleResources{SampledAt: now, Availability: MoleAvailable}}},
		{"unavailable_with_zero", MoleTelemetryInput{SchemaVersion: 1, Resources: &MoleResources{SampledAt: now, Availability: MolePermissionDenied, CPUBP: zero}}},
		{"unavailable_peripheral_with_check", MoleTelemetryInput{SchemaVersion: 1, PowerPeripherals: &MolePowerPeripherals{
			SampledAt: now, PowerAvailability: MoleUnsupported, PeripheralAvailability: MolePermissionDenied, PeripheralChecks: power.PeripheralChecks}}},
		{"no_battery_reports_battery", MoleTelemetryInput{SchemaVersion: 1, PowerPeripherals: &MolePowerPeripherals{
			SampledAt: now, PowerAvailability: MoleAvailable, PowerSource: battery, BatteryBucket: noBattery, PeripheralAvailability: MoleUnsupported}}},
		{"no_battery_reports_health", MoleTelemetryInput{SchemaVersion: 1, PowerPeripherals: &MolePowerPeripherals{
			SampledAt: now, PowerAvailability: MoleAvailable, BatteryBucket: noBattery, BatteryHealth: one, PeripheralAvailability: MoleUnsupported}}},
		{"unspecified_optional", MoleTelemetryInput{SchemaVersion: 1, Desktop: &MoleDesktop{SampledAt: now, Availability: MoleAvailable, LockState: moleTestValue(uint8(0))}}},
		{"process_revision_overflow", MoleTelemetryInput{SchemaVersion: 1, Processes: &MoleProcesses{SampledAt: now, Availability: MoleAvailable, ProfileRevision: 1 << 31, ManagedCount: zero}}},
		{"no_groups", MoleTelemetryInput{SchemaVersion: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := moleNormalize(tc.in, policy); err != ErrMoleInvalid {
				t.Fatalf("expected invalid input, got %v", err)
			}
		})
	}
}
