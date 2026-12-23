package store

import (
	"context"
	"errors"
	"testing"
)

func lanLabelValue(t *testing.T, s *MockStore, deviceID string) DeviceLabel {
	t.Helper()
	labels, err := s.ListDeviceLabels(context.Background(), deviceID)
	if err != nil {
		t.Fatalf("ListDeviceLabels(%s): %v", deviceID, err)
	}
	for _, label := range labels {
		if label.Key == lanLabelKey {
			return label
		}
	}
	t.Fatalf("device %s has no lan label: %+v", deviceID, labels)
	return DeviceLabel{}
}

func TestClusterLANLabelsSameGatewaySameLAN(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	gateway := "AA:BB:CC:DD:EE:FF"

	for _, id := range []string{"DEV-001", "DEV-002"} {
		if err := s.UpsertDeviceNetworkInfo(ctx, DeviceNetworkInfo{
			DeviceID:   id,
			GatewayMAC: gateway,
			BSSID:      "11:22:33:44:55:" + id[len(id)-2:],
			PublicIP:   "203.0.113.7",
			LANCIDR:    "192.168.1.0/24",
			NetType:    "WIFI",
		}); err != nil {
			t.Fatalf("UpsertDeviceNetworkInfo(%s): %v", id, err)
		}
	}

	result, err := s.ClusterLANLabels(ctx)
	if err != nil {
		t.Fatalf("ClusterLANLabels: %v", err)
	}
	if result.Matched != 2 || result.Updated != 2 || result.SkippedLocked != 0 || result.SkippedEmpty != 0 {
		t.Fatalf("result = %+v, want matched=2 updated=2", result)
	}

	first := lanLabelValue(t, s, "DEV-001")
	second := lanLabelValue(t, s, "DEV-002")
	want := requireLANID(DeviceNetworkInfo{GatewayMAC: gateway})
	if first.Value != want || second.Value != want || first.Value != second.Value {
		t.Fatalf("lan labels = %q/%q, want same %q", first.Value, second.Value, want)
	}
	if first.Source != LabelSourceAuto || first.Locked {
		t.Fatalf("first lan label = %+v, want auto unlocked", first)
	}
	key, err := s.GetLabelKey(ctx, lanLabelKey)
	if err != nil {
		t.Fatalf("GetLabelKey(lan): %v", err)
	}
	if key.Kind != LabelKindSystem {
		t.Fatalf("lan key kind = %q, want system", key.Kind)
	}
}

func TestClusterLANLabelsSkipsLockedManualLAN(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: lanLabelKey, Kind: LabelKindSystem}); err != nil {
		t.Fatalf("UpsertLabelKey(lan): %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{
		DeviceID: "DEV-001",
		Key:      lanLabelKey,
		Value:    "lan_manual",
		Source:   LabelSourceManual,
		Locked:   true,
	}); err != nil {
		t.Fatalf("UpsertDeviceLabel(lan): %v", err)
	}
	if err := s.UpsertDeviceNetworkInfo(ctx, DeviceNetworkInfo{
		DeviceID:   "DEV-001",
		GatewayMAC: "aa:bb:cc:dd:ee:ff",
		NetType:    "WIFI",
	}); err != nil {
		t.Fatalf("UpsertDeviceNetworkInfo: %v", err)
	}

	result, err := s.ClusterLANLabels(ctx)
	if err != nil {
		t.Fatalf("ClusterLANLabels: %v", err)
	}
	if result.Matched != 1 || result.Updated != 0 || result.SkippedLocked != 1 {
		t.Fatalf("result = %+v, want matched=1 updated=0 skipped_locked=1", result)
	}
	label := lanLabelValue(t, s, "DEV-001")
	if label.Value != "lan_manual" || !label.Locked || label.Source != LabelSourceManual {
		t.Fatalf("locked lan label overwritten: %+v", label)
	}
}

func TestClusterLANLabelsFallsBackFromBSSIDToPublicCIDR(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	bssid := "11:22:33:44:55:66"

	cases := []DeviceNetworkInfo{
		{DeviceID: "DEV-001", BSSID: bssid, PublicIP: "203.0.113.7", LANCIDR: "192.168.1.0/24", NetType: "WIFI"},
		{DeviceID: "DEV-002", BSSID: bssid, PublicIP: "203.0.113.8", LANCIDR: "10.0.0.0/24", NetType: "WIFI"},
		{DeviceID: "DEV-003", PublicIP: "198.51.100.9", LANCIDR: "172.16.4.0/24", NetType: "ETHERNET"},
		{DeviceID: "DEV-004", PublicIP: "198.51.100.9", LANCIDR: "172.16.4.0/24", NetType: "ETHERNET"},
		{DeviceID: "DEV-005", NetType: "NET_UNKNOWN"},
	}
	for _, info := range cases {
		if err := s.UpsertDeviceNetworkInfo(ctx, info); err != nil {
			t.Fatalf("UpsertDeviceNetworkInfo(%s): %v", info.DeviceID, err)
		}
	}

	result, err := s.ClusterLANLabels(ctx)
	if err != nil {
		t.Fatalf("ClusterLANLabels: %v", err)
	}
	if result.Matched != 4 || result.Updated != 4 || result.SkippedEmpty != 1 {
		t.Fatalf("result = %+v, want matched=4 updated=4 skipped_empty=1", result)
	}

	one := lanLabelValue(t, s, "DEV-001")
	two := lanLabelValue(t, s, "DEV-002")
	three := lanLabelValue(t, s, "DEV-003")
	four := lanLabelValue(t, s, "DEV-004")
	if one.Value != two.Value {
		t.Fatalf("same BSSID labels differ: %q vs %q", one.Value, two.Value)
	}
	if three.Value != four.Value {
		t.Fatalf("same public_ip+lan_cidr labels differ: %q vs %q", three.Value, four.Value)
	}
	if one.Value == three.Value {
		t.Fatalf("BSSID fallback and public CIDR fallback unexpectedly matched: %q", one.Value)
	}

	labels, err := s.ListDeviceLabels(ctx, "DEV-005")
	if err != nil {
		t.Fatalf("ListDeviceLabels(DEV-005): %v", err)
	}
	for _, label := range labels {
		if label.Key == lanLabelKey {
			t.Fatalf("empty fingerprint got lan label: %+v", label)
		}
	}
}

func TestClusterLANLabelsRejectsControlledUnknownLANValue(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: lanLabelKey, Kind: LabelKindSystem, Controlled: true}); err != nil {
		t.Fatalf("UpsertLabelKey(lan controlled): %v", err)
	}
	if err := s.UpsertDeviceNetworkInfo(ctx, DeviceNetworkInfo{
		DeviceID:   "DEV-001",
		GatewayMAC: "aa:bb:cc:dd:ee:ff",
		NetType:    "WIFI",
	}); err != nil {
		t.Fatalf("UpsertDeviceNetworkInfo: %v", err)
	}

	err := func() error {
		_, err := s.ClusterLANLabels(ctx)
		return err
	}()
	if err == nil || !errors.Is(err, ErrControlledLabelValue) {
		t.Fatalf("ClusterLANLabels err = %v, want ErrControlledLabelValue", err)
	}
}
