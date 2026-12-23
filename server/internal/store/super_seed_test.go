package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

func TestSuperSeedRoleSeedAndControlledValues(t *testing.T) {
	ddl := readVersionedDDL(t, "003_fleet.sql", "005_delivery.sql")
	for _, want := range []string{
		"VALUES ('role', 'system', true, 'Device release/P2P role')",
		"VALUES ('role', 'super_seed'), ('role', 'download_only')",
		"is_seed_batch BOOLEAN NOT NULL DEFAULT false",
	} {
		if !stringsContains(ddl, want) {
			t.Fatalf("versioned DDL missing %q", want)
		}
	}

	ctx := context.Background()
	s := NewMockStore()
	if err := seedRoleLabels(ctx, s); err != nil {
		t.Fatalf("seedRoleLabels: %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-001", Key: SuperSeedRoleKey, Value: SuperSeedRoleValue}); err != nil {
		t.Fatalf("super_seed label rejected: %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-002", Key: SuperSeedRoleKey, Value: DownloadOnlyRoleValue}); err != nil {
		t.Fatalf("download_only label rejected: %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-003", Key: SuperSeedRoleKey, Value: "seedish"}); !errors.Is(err, ErrControlledLabelValue) {
		t.Fatalf("invalid role err = %v, want ErrControlledLabelValue", err)
	}
}

func TestFindSuperSeedsMatchesTargetRules(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := seedRoleLabels(ctx, s); err != nil {
		t.Fatalf("seedRoleLabels: %v", err)
	}
	for _, id := range []string{"DEV-001", "DEV-002", "DEV-003", "DEV-004"} {
		if err := s.UpdateDeviceStatus(id, device.StatusOnline); err != nil {
			t.Fatalf("UpdateDeviceStatus(%s): %v", id, err)
		}
	}
	for _, key := range []string{"region", "site", "env"} {
		if _, err := s.GetLabelKey(ctx, key); err != nil {
			_ = s.UpsertLabelKey(ctx, LabelKey{Key: key, Kind: LabelKindDimension})
		}
	}
	labels := []DeviceLabel{
		{DeviceID: "DEV-001", Key: SuperSeedRoleKey, Value: SuperSeedRoleValue},
		{DeviceID: "DEV-001", Key: "region", Value: "east"},
		{DeviceID: "DEV-001", Key: "site", Value: "a"},
		{DeviceID: "DEV-001", Key: "env", Value: "prod"},
		{DeviceID: "DEV-002", Key: SuperSeedRoleKey, Value: SuperSeedRoleValue},
		{DeviceID: "DEV-002", Key: "region", Value: "west"},
		{DeviceID: "DEV-002", Key: "site", Value: "a"},
		{DeviceID: "DEV-002", Key: "env", Value: "staging"},
		{DeviceID: "DEV-003", Key: SuperSeedRoleKey, Value: SuperSeedRoleValue},
		{DeviceID: "DEV-003", Key: "region", Value: "east"},
		{DeviceID: "DEV-004", Key: "region", Value: "east"},
	}
	for _, label := range labels {
		if err := s.UpsertDeviceLabel(ctx, label); err != nil {
			t.Fatalf("UpsertDeviceLabel(%+v): %v", label, err)
		}
	}

	cases := []struct {
		name   string
		target ReleaseTarget
		want   []string
	}{
		{"label all labels", ReleaseTarget{Type: "label", Value: "site=a,env=prod"}, []string{"DEV-001"}},
		{"region", ReleaseTarget{Type: "region", Value: "east"}, []string{"DEV-001", "DEV-003"}},
		{"ids all seeds", ReleaseTarget{Type: "ids", Value: "DEV-004"}, []string{"DEV-001", "DEV-002", "DEV-003"}},
		{"all seeds", ReleaseTarget{Type: "all"}, []string{"DEV-001", "DEV-002", "DEV-003"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.FindSuperSeeds(tc.target)
			if err != nil {
				t.Fatalf("FindSuperSeeds: %v", err)
			}
			assertStringSliceEqual(t, got, tc.want)
		})
	}
}

func seedRoleLabels(ctx context.Context, s *MockStore) error {
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: SuperSeedRoleKey, Kind: LabelKindSystem, Controlled: true}); err != nil {
		return err
	}
	for _, value := range []string{SuperSeedRoleValue, DownloadOnlyRoleValue} {
		if err := s.UpsertLabelValue(ctx, LabelValue{Key: SuperSeedRoleKey, Value: value}); err != nil {
			return err
		}
	}
	return nil
}

func assertStringSliceEqual(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func stringsJoinFields(s string) string     { return strings.Join(strings.Fields(s), " ") }
func stringsContains(s, substr string) bool { return strings.Contains(s, substr) }
