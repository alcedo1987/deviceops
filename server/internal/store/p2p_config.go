package store

import (
	"context"
	"time"
)

func (s *PGStore) GetP2PConfig(ctx context.Context) (P2PConfig, error) {
	var cfg P2PConfig
	err := s.db.QueryRowContext(ctx, `
		SELECT seeding_ttl_seconds, max_share_ratio,
			cellular_seeding_enabled, max_upload_kbps, updated_at
		FROM delivery.p2p_config
		WHERE id = 1
	`).Scan(
		&cfg.SeedingTTLSeconds, &cfg.MaxShareRatio,
		&cfg.CellularSeedingEnabled, &cfg.MaxUploadKbps, &cfg.UpdatedAt,
	)
	if err != nil {
		return P2PConfig{}, err
	}
	return cfg, nil
}

func (s *PGStore) SetP2PConfig(ctx context.Context, cfg P2PConfig) error {
	cfg = withP2PConfigDefaults(cfg)
	updatedAt := cfg.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO delivery.p2p_config (
			id, seeding_ttl_seconds, max_share_ratio,
			cellular_seeding_enabled, max_upload_kbps, updated_at
		)
		VALUES (1, $1, $2, $3, $4, $5)
		ON CONFLICT (id) DO UPDATE SET
			seeding_ttl_seconds = EXCLUDED.seeding_ttl_seconds,
			max_share_ratio = EXCLUDED.max_share_ratio,
			cellular_seeding_enabled = EXCLUDED.cellular_seeding_enabled,
			max_upload_kbps = EXCLUDED.max_upload_kbps,
			updated_at = EXCLUDED.updated_at
	`, cfg.SeedingTTLSeconds, cfg.MaxShareRatio, cfg.CellularSeedingEnabled,
		cfg.MaxUploadKbps, updatedAt)
	if err != nil {
		return err
	}
	return s.syncGlobalP2PPolicy(ctx, cfg)
}

func withP2PConfigDefaults(cfg P2PConfig) P2PConfig {
	if cfg.SeedingTTLSeconds <= 0 {
		cfg.SeedingTTLSeconds = defaultP2PSeedingTTLSeconds
	}
	if cfg.MaxShareRatio <= 0 {
		cfg.MaxShareRatio = defaultP2PMaxShareRatio
	}
	if cfg.MaxUploadKbps < 0 {
		cfg.MaxUploadKbps = defaultP2PMaxUploadKbps
	}
	cfg.P2PEnabled = true
	cfg.SeedingEnabled = true
	if cfg.MaxUploadPeers <= 0 {
		cfg.MaxUploadPeers = defaultP2PMaxUploadPeers
	}
	cfg.LANUploadEnabled = true
	cfg.CellularDownloadEnabled = true
	if cfg.MinFileSizeMBForP2P <= 0 {
		cfg.MinFileSizeMBForP2P = defaultP2PMinFileSizeMBForP2P
	}
	return cfg
}

func (s *PGStore) syncGlobalP2PPolicy(ctx context.Context, cfg P2PConfig) error {
	_, err := s.db.ExecContext(ctx, `
		WITH global_policy AS (
			SELECT p.id
			FROM delivery.p2p_policies p
			WHERE p.name = 'global'
			  AND p.priority = 0
			  AND p.network = 'any'
			  AND NOT EXISTS (
			      SELECT 1 FROM delivery.p2p_policy_selectors s WHERE s.policy_id = p.id
			  )
			ORDER BY p.id
			LIMIT 1
		), updated AS (
			UPDATE delivery.p2p_policies SET
				enabled = true,
				seeding_ttl_seconds = $1,
				max_share_ratio = $2,
				cellular_seeding_enabled = $3,
				max_upload_kbps = $4,
				updated_at = NOW()
			WHERE id IN (SELECT id FROM global_policy)
			RETURNING id
		)
		INSERT INTO delivery.p2p_policies (
			name, priority, network, enabled,
			seeding_ttl_seconds, max_share_ratio,
			cellular_seeding_enabled, max_upload_kbps, updated_at
		)
		SELECT 'global', 0, 'any', true, $1, $2, $3, $4, NOW()
		WHERE NOT EXISTS (SELECT 1 FROM updated)
		  AND NOT EXISTS (SELECT 1 FROM delivery.p2p_policies)
	`, cfg.SeedingTTLSeconds, cfg.MaxShareRatio, cfg.CellularSeedingEnabled, cfg.MaxUploadKbps)
	return err
}
