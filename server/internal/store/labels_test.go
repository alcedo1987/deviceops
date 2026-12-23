package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/QF1987/terminal-agent-go/internal/device"
)

func TestGroupingSchemaIncludesS1Tables(t *testing.T) {
	ddl := readVersionedDDL(t, "002_iam.sql", "003_fleet.sql")
	for _, want := range []string{
		"CREATE TABLE fleet.label_keys",
		"CREATE TABLE fleet.label_values",
		"CREATE TABLE fleet.device_labels",
		"CREATE TABLE fleet.device_tags",
		"CREATE TABLE fleet.projects",
		"CREATE TABLE fleet.device_network",
		"CREATE TABLE iam.user_label_grants",
		"updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()",
		"created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()",
		"CREATE INDEX idx_device_labels_kv",
		"CREATE INDEX idx_device_tags_tag",
	} {
		if !strings.Contains(ddl, want) {
			t.Fatalf("versioned DDL missing %q", want)
		}
	}
}

func TestMockStoreDeviceNetworkInfoCRUD(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	want := DeviceNetworkInfo{
		DeviceID:   "DEV-001",
		GatewayMAC: "aa:bb:cc:dd:ee:ff",
		BSSID:      "11:22:33:44:55:66",
		LANIP:      "192.168.1.23",
		LANCIDR:    "192.168.1.0/24",
		PublicIP:   "203.0.113.7",
		NetType:    "WIFI",
		IsMetered:  true,
	}
	if err := s.UpsertDeviceNetworkInfo(ctx, want); err != nil {
		t.Fatalf("UpsertDeviceNetworkInfo: %v", err)
	}
	got, err := s.GetDeviceNetworkInfo(ctx, "DEV-001")
	if err != nil {
		t.Fatalf("GetDeviceNetworkInfo: %v", err)
	}
	if got.GatewayMAC != want.GatewayMAC || got.BSSID != want.BSSID ||
		got.LANIP != want.LANIP || got.LANCIDR != want.LANCIDR ||
		got.PublicIP != want.PublicIP || got.NetType != want.NetType ||
		!got.IsMetered || got.IsRoaming {
		t.Fatalf("network info = %+v, want %+v", got, want)
	}
}

func TestMockStoreGroupingCRUD(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()

	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "site", Kind: LabelKindDimension, Controlled: true}); err != nil {
		t.Fatalf("UpsertLabelKey: %v", err)
	}
	if err := s.UpsertLabelValue(ctx, LabelValue{Key: "site", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertLabelValue: %v", err)
	}
	key, err := s.GetLabelKey(ctx, "site")
	if err != nil {
		t.Fatalf("GetLabelKey: %v", err)
	}
	if !key.Controlled || len(key.Values) != 1 || key.Values[0] != "hospital-a" {
		t.Fatalf("unexpected key: %+v", key)
	}

	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-001", Key: "site", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertDeviceLabel: %v", err)
	}
	labels, err := s.ListDeviceLabels(ctx, "DEV-001")
	if err != nil {
		t.Fatalf("ListDeviceLabels: %v", err)
	}
	if len(labels) != 1 || labels[0].Key != "site" || labels[0].Value != "hospital-a" {
		t.Fatalf("unexpected labels: %+v", labels)
	}

	if err := s.AddDeviceTag(ctx, DeviceTag{DeviceID: "DEV-001", Tag: "vip"}); err != nil {
		t.Fatalf("AddDeviceTag: %v", err)
	}
	tags, err := s.ListDeviceTags(ctx, "DEV-001")
	if err != nil {
		t.Fatalf("ListDeviceTags: %v", err)
	}
	if len(tags) != 1 || tags[0].Tag != "vip" {
		t.Fatalf("unexpected tags: %+v", tags)
	}

	if err := s.UpsertProject(ctx, Project{ID: "proj-a", DisplayName: "项目A", Dimensions: []string{"customer", "site"}}); err != nil {
		t.Fatalf("UpsertProject: %v", err)
	}
	project, err := s.GetProject(ctx, "proj-a")
	if err != nil {
		t.Fatalf("GetProject: %v", err)
	}
	if project.DisplayName != "项目A" || strings.Join(project.Dimensions, ",") != "customer,site" {
		t.Fatalf("unexpected project: %+v", project)
	}
}

func TestControlledLabelRejectsUnknownValue(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "customer", Kind: LabelKindDimension, Controlled: true}); err != nil {
		t.Fatalf("UpsertLabelKey: %v", err)
	}
	if err := s.UpsertLabelValue(ctx, LabelValue{Key: "customer", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertLabelValue: %v", err)
	}
	err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-001", Key: "customer", Value: "hospital-b"})
	if !errors.Is(err, ErrControlledLabelValue) {
		t.Fatalf("UpsertDeviceLabel err = %v, want ErrControlledLabelValue", err)
	}
}

func TestBatchUpsertDeviceLabelByIDsAndFilter(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "site", Kind: LabelKindDimension}); err != nil {
		t.Fatalf("UpsertLabelKey: %v", err)
	}
	result, err := s.BatchUpsertDeviceLabel(ctx, []string{"DEV-001", "DEV-002"}, device.DeviceFilters{}, DeviceLabel{Key: "site", Value: "site-a"})
	if err != nil {
		t.Fatalf("BatchUpsertDeviceLabel ids: %v", err)
	}
	if result.Matched != 2 || result.Updated != 2 {
		t.Fatalf("ids result = %+v, want 2/2", result)
	}
	result, err = s.BatchUpsertDeviceLabel(ctx, nil, device.DeviceFilters{Region: "华南"}, DeviceLabel{Key: "site", Value: "south"})
	if err != nil {
		t.Fatalf("BatchUpsertDeviceLabel filter: %v", err)
	}
	if result.Matched == 0 || result.Updated != result.Matched {
		t.Fatalf("filter result = %+v, want matched devices", result)
	}
	labels, err := s.ListDeviceLabels(ctx, "DEV-011")
	if err != nil {
		t.Fatalf("ListDeviceLabels: %v", err)
	}
	if len(labels) != 1 || labels[0].Value != "south" {
		t.Fatalf("DEV-011 labels = %+v, want south", labels)
	}
}

func TestDeviceFiltersMatchLabelsAndTags(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	for _, key := range []string{"site", "env"} {
		if err := s.UpsertLabelKey(ctx, LabelKey{Key: key, Kind: LabelKindDimension}); err != nil {
			t.Fatalf("UpsertLabelKey(%s): %v", key, err)
		}
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-001", Key: "site", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertDeviceLabel site: %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-001", Key: "env", Value: "prod"}); err != nil {
		t.Fatalf("UpsertDeviceLabel env prod: %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-002", Key: "site", Value: "hospital-a"}); err != nil {
		t.Fatalf("UpsertDeviceLabel site dev2: %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-002", Key: "env", Value: "staging"}); err != nil {
		t.Fatalf("UpsertDeviceLabel env staging: %v", err)
	}
	if err := s.AddDeviceTag(ctx, DeviceTag{DeviceID: "DEV-001", Tag: "canary"}); err != nil {
		t.Fatalf("AddDeviceTag canary: %v", err)
	}
	if err := s.AddDeviceTag(ctx, DeviceTag{DeviceID: "DEV-001", Tag: "vip"}); err != nil {
		t.Fatalf("AddDeviceTag vip: %v", err)
	}
	if err := s.AddDeviceTag(ctx, DeviceTag{DeviceID: "DEV-002", Tag: "canary"}); err != nil {
		t.Fatalf("AddDeviceTag dev2 canary: %v", err)
	}

	devices, err := s.ListDevices(device.DeviceFilters{
		LabelFilters: map[string]string{"site": "hospital-a", "env": "prod"},
		Tags:         []string{"canary", "vip"},
	})
	if err != nil {
		t.Fatalf("ListDevices label/tag: %v", err)
	}
	if len(devices) != 1 || devices[0].ID != "DEV-001" {
		t.Fatalf("ListDevices label/tag = %+v, want DEV-001", devices)
	}
}

func TestImportRegionLabelsIsIdempotent(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	n, err := s.ImportRegionLabels(ctx)
	if err != nil {
		t.Fatalf("ImportRegionLabels first: %v", err)
	}
	if n == 0 {
		t.Fatal("first ImportRegionLabels imported 0 labels")
	}
	labels, err := s.ListDeviceLabels(ctx, "DEV-001")
	if err != nil {
		t.Fatalf("ListDeviceLabels first: %v", err)
	}
	if len(labels) != 1 || labels[0].Key != "region" || labels[0].Source != LabelSourceImport {
		t.Fatalf("unexpected region labels: %+v", labels)
	}
	n, err = s.ImportRegionLabels(ctx)
	if err != nil {
		t.Fatalf("ImportRegionLabels second: %v", err)
	}
	if n != 0 {
		t.Fatalf("second ImportRegionLabels imported %d labels, want 0 changed", n)
	}
	again, err := s.ListDeviceLabels(ctx, "DEV-001")
	if err != nil {
		t.Fatalf("ListDeviceLabels second: %v", err)
	}
	if len(again) != len(labels) {
		t.Fatalf("region import duplicated labels: before=%d after=%d", len(labels), len(again))
	}
}

func TestRegionColumnsRetiredFromSchema(t *testing.T) {
	ddl := readVersionedDDL(t, "002_iam.sql", "003_fleet.sql")
	for _, forbidden := range []string{
		"region VARCHAR(50) NOT NULL",
		"regions TEXT[] NOT NULL",
		"idx_devices_region",
	} {
		if strings.Contains(ddl, forbidden) {
			t.Fatalf("versioned DDL recreates retired column/index: %q", forbidden)
		}
	}
}
