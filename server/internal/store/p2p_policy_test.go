package store

import (
	"context"
	"errors"
	"testing"
)

func TestResolveP2PPolicyAppliesSelectorsNetworkPriorityAndNullOverrides(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "site", Kind: LabelKindDimension}); err != nil {
		t.Fatalf("UpsertLabelKey(site): %v", err)
	}
	for _, pair := range []struct {
		deviceID string
		value    string
	}{
		{"DEV-001", "A"},
		{"DEV-002", "B"},
		{"DEV-003", "A"},
	} {
		if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: pair.deviceID, Key: "site", Value: pair.value}); err != nil {
			t.Fatalf("UpsertDeviceLabel(%s): %v", pair.deviceID, err)
		}
	}
	if err := s.UpsertDeviceNetworkInfo(ctx, DeviceNetworkInfo{DeviceID: "DEV-001", NetType: "NET_WIFI"}); err != nil {
		t.Fatalf("UpsertDeviceNetworkInfo(DEV-001): %v", err)
	}
	if err := s.UpsertDeviceNetworkInfo(ctx, DeviceNetworkInfo{DeviceID: "DEV-002", NetType: "NET_CELLULAR"}); err != nil {
		t.Fatalf("UpsertDeviceNetworkInfo(DEV-002): %v", err)
	}

	if _, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:     "global",
		Priority: 0,
		Network:  "any",
		Enabled:  true,
		Config: NullableP2PConfig{
			SeedingTTLSeconds:       intPtr(100),
			MaxShareRatio:           floatPtr(1.0),
			CellularSeedingEnabled:  boolPtr(false),
			MaxUploadKbps:           intPtr(10),
			P2PEnabled:              boolPtr(true),
			SeedingEnabled:          boolPtr(true),
			MaxUploadPeers:          intPtr(4),
			LANUploadEnabled:        boolPtr(true),
			WANUploadEnabled:        boolPtr(false),
			CellularDownloadEnabled: boolPtr(true),
			MinFileSizeMBForP2P:     intPtr(10),
		},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy(global): %v", err)
	}
	if _, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:     "site-a",
		Priority: 5,
		Network:  "any",
		Enabled:  true,
		Config:   NullableP2PConfig{SeedingTTLSeconds: intPtr(200)},
		Selectors: []P2PPolicySelector{
			{Key: "site", Value: "A"},
		},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy(site-a): %v", err)
	}
	if _, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:     "cellular",
		Priority: 7,
		Network:  "cellular",
		Enabled:  true,
		Config:   NullableP2PConfig{MaxUploadKbps: intPtr(55)},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy(cellular): %v", err)
	}
	if _, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:     "wifi",
		Priority: 10,
		Network:  "wifi",
		Enabled:  true,
		Config: NullableP2PConfig{
			MaxUploadKbps:    intPtr(99),
			WANUploadEnabled: boolPtr(true),
			MaxUploadPeers:   intPtr(8),
		},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy(wifi): %v", err)
	}
	if _, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:     "ratio",
		Priority: 10,
		Network:  "any",
		Enabled:  true,
		Config:   NullableP2PConfig{MaxShareRatio: floatPtr(2.5)},
		Selectors: []P2PPolicySelector{
			{Key: "site", Value: "A"},
		},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy(ratio): %v", err)
	}

	gotA, err := s.ResolveP2PPolicy(ctx, "DEV-001")
	if err != nil {
		t.Fatalf("ResolveP2PPolicy(DEV-001): %v", err)
	}
	if gotA.SeedingTTLSeconds != 200 || gotA.MaxShareRatio != 2.5 ||
		gotA.CellularSeedingEnabled || gotA.MaxUploadKbps != 99 ||
		!gotA.P2PEnabled || !gotA.SeedingEnabled || gotA.MaxUploadPeers != 8 ||
		!gotA.LANUploadEnabled || !gotA.WANUploadEnabled ||
		!gotA.CellularDownloadEnabled || gotA.MinFileSizeMBForP2P != 10 {
		t.Fatalf("DEV-001 effective config = %+v", gotA)
	}

	gotB, err := s.ResolveP2PPolicy(ctx, "DEV-002")
	if err != nil {
		t.Fatalf("ResolveP2PPolicy(DEV-002): %v", err)
	}
	if gotB.SeedingTTLSeconds != 100 || gotB.MaxShareRatio != 1.0 ||
		gotB.CellularSeedingEnabled || gotB.MaxUploadKbps != 55 ||
		!gotB.P2PEnabled || !gotB.SeedingEnabled || gotB.MaxUploadPeers != 4 ||
		!gotB.LANUploadEnabled || gotB.WANUploadEnabled ||
		!gotB.CellularDownloadEnabled || gotB.MinFileSizeMBForP2P != 10 {
		t.Fatalf("DEV-002 effective config = %+v", gotB)
	}

	gotMissingNetwork, err := s.ResolveP2PPolicy(ctx, "DEV-003")
	if err != nil {
		t.Fatalf("ResolveP2PPolicy(DEV-003): %v", err)
	}
	if gotMissingNetwork.SeedingTTLSeconds != 200 || gotMissingNetwork.MaxUploadKbps != 10 {
		t.Fatalf("DEV-003 effective config = %+v", gotMissingNetwork)
	}
}

func TestResolveP2PPolicyAppliesS2NullableFields(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "site", Kind: LabelKindDimension}); err != nil {
		t.Fatalf("UpsertLabelKey(site): %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-001", Key: "site", Value: "A"}); err != nil {
		t.Fatalf("UpsertDeviceLabel: %v", err)
	}
	if _, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:     "global",
		Priority: 0,
		Network:  "any",
		Enabled:  true,
		Config: NullableP2PConfig{
			P2PEnabled:              boolPtr(true),
			SeedingEnabled:          boolPtr(true),
			MaxUploadPeers:          intPtr(4),
			LANUploadEnabled:        boolPtr(true),
			WANUploadEnabled:        boolPtr(false),
			CellularDownloadEnabled: boolPtr(true),
			MinFileSizeMBForP2P:     intPtr(10),
		},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy(global): %v", err)
	}
	if _, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:     "site-a",
		Priority: 10,
		Network:  "any",
		Enabled:  true,
		Config: NullableP2PConfig{
			P2PEnabled:              boolPtr(false),
			SeedingEnabled:          boolPtr(false),
			MaxUploadPeers:          intPtr(2),
			LANUploadEnabled:        boolPtr(false),
			WANUploadEnabled:        boolPtr(true),
			CellularDownloadEnabled: boolPtr(false),
			MinFileSizeMBForP2P:     intPtr(64),
		},
		Selectors: []P2PPolicySelector{{Key: "site", Value: "A"}},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy(site-a): %v", err)
	}
	got, err := s.ResolveP2PPolicy(ctx, "DEV-001")
	if err != nil {
		t.Fatalf("ResolveP2PPolicy: %v", err)
	}
	if got.P2PEnabled || got.SeedingEnabled || got.MaxUploadPeers != 2 ||
		got.LANUploadEnabled || !got.WANUploadEnabled || got.CellularDownloadEnabled ||
		got.MinFileSizeMBForP2P != 64 {
		t.Fatalf("S2 effective config = %+v", got)
	}
}

func TestP2PPolicySelectorAuthoringUsesControlledLabelValues(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "site", Kind: LabelKindDimension, Controlled: true}); err != nil {
		t.Fatalf("UpsertLabelKey: %v", err)
	}
	if err := s.UpsertLabelValue(ctx, LabelValue{Key: "site", Value: "A"}); err != nil {
		t.Fatalf("UpsertLabelValue: %v", err)
	}
	_, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:      "bad-site",
		Priority:  1,
		Network:   "any",
		Enabled:   true,
		Selectors: []P2PPolicySelector{{Key: "site", Value: "B"}},
	})
	if !errors.Is(err, ErrControlledLabelValue) {
		t.Fatalf("CreateP2PPolicy err = %v, want ErrControlledLabelValue", err)
	}
	if _, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:      "site-a",
		Priority:  1,
		Network:   "any",
		Enabled:   true,
		Selectors: []P2PPolicySelector{{Key: "site", Value: "A"}},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy(site-a): %v", err)
	}
}

func TestPreviewP2PPolicyExplainsSelectorMatches(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	if err := s.UpsertLabelKey(ctx, LabelKey{Key: "site", Kind: LabelKindDimension, Controlled: true}); err != nil {
		t.Fatalf("UpsertLabelKey(site): %v", err)
	}
	if err := s.UpsertLabelValue(ctx, LabelValue{Key: "site", Value: "A"}); err != nil {
		t.Fatalf("UpsertLabelValue(A): %v", err)
	}
	if err := s.UpsertLabelValue(ctx, LabelValue{Key: "site", Value: "B"}); err != nil {
		t.Fatalf("UpsertLabelValue(B): %v", err)
	}
	if err := s.UpsertDeviceLabel(ctx, DeviceLabel{DeviceID: "DEV-001", Key: "site", Value: "A"}); err != nil {
		t.Fatalf("UpsertDeviceLabel: %v", err)
	}
	if err := s.UpsertDeviceNetworkInfo(ctx, DeviceNetworkInfo{DeviceID: "DEV-001", NetType: "NET_WIFI"}); err != nil {
		t.Fatalf("UpsertDeviceNetworkInfo: %v", err)
	}
	if _, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:     "site-a",
		Priority: 1,
		Network:  "wifi",
		Enabled:  true,
		Config:   NullableP2PConfig{MaxUploadKbps: intPtr(123)},
		Selectors: []P2PPolicySelector{
			{Key: "site", Value: "A"},
		},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy(site-a): %v", err)
	}
	if _, err := s.CreateP2PPolicy(ctx, P2PPolicy{
		Name:      "site-b",
		Priority:  2,
		Network:   "wifi",
		Enabled:   true,
		Selectors: []P2PPolicySelector{{Key: "site", Value: "B"}},
	}); err != nil {
		t.Fatalf("CreateP2PPolicy(site-b): %v", err)
	}

	preview, err := s.PreviewP2PPolicy(ctx, "DEV-001")
	if err != nil {
		t.Fatalf("PreviewP2PPolicy: %v", err)
	}
	if preview.Network != P2PPolicyNetworkWiFi || preview.Config.MaxUploadKbps != 123 {
		t.Fatalf("preview config/network = %+v/%s", preview.Config, preview.Network)
	}
	if len(preview.SelectorOptions) != 1 || !preview.SelectorOptions[0].Controlled || len(preview.SelectorOptions[0].Values) != 2 {
		t.Fatalf("selector options = %+v", preview.SelectorOptions)
	}
	if len(preview.Policies) != 2 {
		t.Fatalf("preview policies = %+v", preview.Policies)
	}
	if !preview.Policies[0].Applied || !preview.Policies[0].SelectorMatches[0].Matched {
		t.Fatalf("first policy preview = %+v", preview.Policies[0])
	}
	if preview.Policies[1].Applied || preview.Policies[1].SelectorMatches[0].Matched ||
		preview.Policies[1].SelectorMatches[0].DeviceValue != "A" {
		t.Fatalf("second policy preview = %+v", preview.Policies[1])
	}
}

func TestImportP2PPoliciesFromYAML(t *testing.T) {
	ctx := context.Background()
	s := NewMockStore()
	req, err := DecodeP2PPolicyImport([]byte(`
replace: true
policies:
  - name: site-a
    priority: 5
    network: wifi
    enabled: true
    selectors:
      - key: site
        value: A
    config:
      max_upload_kbps: 256
`), "application/x-yaml")
	if err != nil {
		t.Fatalf("DecodeP2PPolicyImport: %v", err)
	}
	result, err := ImportP2PPolicies(ctx, s, req)
	if err != nil {
		t.Fatalf("ImportP2PPolicies: %v", err)
	}
	if result.Created != 1 || result.Updated != 0 || result.Deleted != 0 || len(result.Policies) != 1 {
		t.Fatalf("import result = %+v", result)
	}
	if result.Policies[0].Config.MaxUploadKbps == nil || *result.Policies[0].Config.MaxUploadKbps != 256 {
		t.Fatalf("imported policy = %+v", result.Policies[0])
	}
}
