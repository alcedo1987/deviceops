package store

import (
	"context"
	"testing"
	"time"
)

func TestP2PConfigPGStoreSeedAndSet(t *testing.T) {
	db, fake := openFakeRateLimitDB(t)
	defer db.Close()

	if err := initPreBatch0Schema(db); err != nil {
		t.Fatalf("InitSchema() error = %v", err)
	}
	if !fake.schemaHasP2PConfig {
		t.Fatal("InitSchema() did not include p2p_config")
	}
	if !fake.schemaHasP2PPolicies {
		t.Fatal("InitSchema() did not include p2p_policies/p2p_policy_selectors")
	}
	if err := seedOperationalDefaults(t.Context(), db); err != nil {
		t.Fatalf("seedOperationalDefaults() error = %v", err)
	}

	pg := NewPGStore(db)
	cfg, err := pg.GetP2PConfig(context.Background())
	if err != nil {
		t.Fatalf("GetP2PConfig() after SeedData error = %v", err)
	}
	if cfg.SeedingTTLSeconds != defaultP2PSeedingTTLSeconds ||
		cfg.MaxShareRatio != defaultP2PMaxShareRatio ||
		cfg.CellularSeedingEnabled != defaultP2PCellularSeedingEnabled ||
		cfg.MaxUploadKbps != defaultP2PMaxUploadKbps {
		t.Fatalf("seeded P2P config = %+v, want defaults", cfg)
	}

	next := P2PConfig{
		SeedingTTLSeconds:      7200,
		MaxShareRatio:          1.5,
		CellularSeedingEnabled: true,
		MaxUploadKbps:          128,
		UpdatedAt:              time.Now().UTC(),
	}
	if err := pg.SetP2PConfig(context.Background(), next); err != nil {
		t.Fatalf("SetP2PConfig() error = %v", err)
	}
	got, err := pg.GetP2PConfig(context.Background())
	if err != nil {
		t.Fatalf("GetP2PConfig() after Set error = %v", err)
	}
	if got.SeedingTTLSeconds != next.SeedingTTLSeconds ||
		got.MaxShareRatio != next.MaxShareRatio ||
		got.CellularSeedingEnabled != next.CellularSeedingEnabled ||
		got.MaxUploadKbps != next.MaxUploadKbps {
		t.Fatalf("GetP2PConfig() = %+v, want %+v", got, next)
	}
}

func TestP2PConfigSeedsGlobalPolicyIdempotently(t *testing.T) {
	db, fake := openFakeRateLimitDB(t)
	defer db.Close()

	if err := initPreBatch0Schema(db); err != nil {
		t.Fatalf("InitSchema() error = %v", err)
	}
	if err := seedOperationalDefaults(t.Context(), db); err != nil {
		t.Fatalf("seedOperationalDefaults() first error = %v", err)
	}
	if err := seedOperationalDefaults(t.Context(), db); err != nil {
		t.Fatalf("seedOperationalDefaults() second error = %v", err)
	}
	if len(fake.p2pPolicies) != 1 {
		t.Fatalf("seeded policies = %d, want 1", len(fake.p2pPolicies))
	}
	policy := fake.p2pPolicies[0]
	if policy.Name != "global" || policy.Priority != 0 || policy.Network != "any" || !policy.Enabled || len(policy.Selectors) != 0 {
		t.Fatalf("global policy = %+v", policy)
	}
	if policy.Config.SeedingTTLSeconds == nil || *policy.Config.SeedingTTLSeconds != defaultP2PSeedingTTLSeconds ||
		policy.Config.MaxShareRatio == nil || *policy.Config.MaxShareRatio != defaultP2PMaxShareRatio ||
		policy.Config.CellularSeedingEnabled == nil || *policy.Config.CellularSeedingEnabled != defaultP2PCellularSeedingEnabled ||
		policy.Config.MaxUploadKbps == nil || *policy.Config.MaxUploadKbps != defaultP2PMaxUploadKbps {
		t.Fatalf("global policy config = %+v", policy.Config)
	}
}

func TestMockStoreP2PConfigDefaults(t *testing.T) {
	mock := NewMockStore()
	cfg, err := mock.GetP2PConfig(context.Background())
	if err != nil {
		t.Fatalf("MockStore.GetP2PConfig() error = %v", err)
	}
	if cfg.SeedingTTLSeconds != defaultP2PSeedingTTLSeconds || cfg.MaxShareRatio != defaultP2PMaxShareRatio {
		t.Fatalf("MockStore.GetP2PConfig() = %+v, want defaults", cfg)
	}

	if err := mock.SetP2PConfig(context.Background(), P2PConfig{MaxUploadKbps: -1}); err != nil {
		t.Fatalf("MockStore.SetP2PConfig() error = %v", err)
	}
	got, err := mock.GetP2PConfig(context.Background())
	if err != nil {
		t.Fatalf("MockStore.GetP2PConfig() after set error = %v", err)
	}
	if got.SeedingTTLSeconds != defaultP2PSeedingTTLSeconds ||
		got.MaxShareRatio != defaultP2PMaxShareRatio ||
		got.MaxUploadKbps != defaultP2PMaxUploadKbps {
		t.Fatalf("MockStore.SetP2PConfig() defaults = %+v", got)
	}
}
