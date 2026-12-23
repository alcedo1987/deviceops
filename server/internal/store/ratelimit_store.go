package store

import (
	"context"
	"time"
)

func (s *PGStore) GetRateLimitConfig(ctx context.Context) (RateLimitConfig, error) {
	var cfg RateLimitConfig
	err := s.db.QueryRowContext(ctx, `
		SELECT bps_limit, max_concurrent_pushes, device_error_threshold,
			bandwidth_full_threshold, throttle_after_n_samples, throttle_ratio, updated_at
		FROM delivery.rate_limit_config
		WHERE id = 1
	`).Scan(
		&cfg.BPSLimit, &cfg.MaxConcurrentPushes, &cfg.DeviceErrorThreshold,
		&cfg.BandwidthFullThreshold, &cfg.ThrottleAfterNSamples,
		&cfg.ThrottleRatio, &cfg.UpdatedAt,
	)
	if err != nil {
		return RateLimitConfig{}, err
	}
	return cfg, nil
}

func (s *PGStore) SetRateLimitConfig(ctx context.Context, cfg RateLimitConfig) error {
	cfg = withRateLimitConfigDefaults(cfg)
	updatedAt := cfg.UpdatedAt
	if updatedAt.IsZero() {
		updatedAt = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO delivery.rate_limit_config (
			id, bps_limit, max_concurrent_pushes, device_error_threshold,
			bandwidth_full_threshold, throttle_after_n_samples, throttle_ratio, updated_at
		)
		VALUES (1, $1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (id) DO UPDATE SET
			bps_limit = EXCLUDED.bps_limit,
			max_concurrent_pushes = EXCLUDED.max_concurrent_pushes,
			device_error_threshold = EXCLUDED.device_error_threshold,
			bandwidth_full_threshold = EXCLUDED.bandwidth_full_threshold,
			throttle_after_n_samples = EXCLUDED.throttle_after_n_samples,
			throttle_ratio = EXCLUDED.throttle_ratio,
			updated_at = EXCLUDED.updated_at
	`, cfg.BPSLimit, cfg.MaxConcurrentPushes, cfg.DeviceErrorThreshold,
		cfg.BandwidthFullThreshold, cfg.ThrottleAfterNSamples, cfg.ThrottleRatio, updatedAt)
	return err
}

func withRateLimitConfigDefaults(cfg RateLimitConfig) RateLimitConfig {
	if cfg.DeviceErrorThreshold <= 0 {
		cfg.DeviceErrorThreshold = defaultDeviceErrorThreshold
	}
	if cfg.BandwidthFullThreshold <= 0 {
		cfg.BandwidthFullThreshold = defaultBandwidthFullThreshold
	}
	if cfg.ThrottleAfterNSamples <= 0 {
		cfg.ThrottleAfterNSamples = defaultThrottleAfterNSamples
	}
	if cfg.ThrottleRatio <= 0 {
		cfg.ThrottleRatio = defaultThrottleRatio
	}
	return cfg
}

func (s *PGStore) InsertRateLimitSample(ctx context.Context, sample RateLimitSample) error {
	sampleTime := sample.SampleTime
	if sampleTime.IsZero() {
		sampleTime = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO delivery.rate_limit_samples (
			sample_time, bps_limit, current_rate_bps, active_connections,
			token_wait_count, token_wait_total_ms, tokens_available
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
	`, sampleTime, sample.BPSLimit, sample.CurrentRateBPS, sample.ActiveConnections,
		sample.TokenWaitCount, sample.TokenWaitTotalMs, sample.TokensAvailable)
	return err
}

func (s *PGStore) PruneRateLimitSamples(ctx context.Context, before time.Time) (int64, error) {
	result, err := s.db.ExecContext(ctx, `
		DELETE FROM delivery.rate_limit_samples
		WHERE sample_time < $1
	`, before)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (s *PGStore) GetLatestRateLimitSample(ctx context.Context) (*RateLimitSample, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, sample_time, bps_limit, current_rate_bps, active_connections,
			token_wait_count, token_wait_total_ms, tokens_available
		FROM delivery.rate_limit_samples
		ORDER BY sample_time DESC
		LIMIT 1
	`)
	var sample RateLimitSample
	if err := row.Scan(
		&sample.ID, &sample.SampleTime, &sample.BPSLimit, &sample.CurrentRateBPS,
		&sample.ActiveConnections, &sample.TokenWaitCount, &sample.TokenWaitTotalMs,
		&sample.TokensAvailable,
	); err != nil {
		return nil, err
	}
	return &sample, nil
}

func (s *PGStore) GetRateLimitSamples(ctx context.Context, since time.Time, limit int) ([]*RateLimitSample, error) {
	if limit <= 0 {
		return []*RateLimitSample{}, nil
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, sample_time, bps_limit, current_rate_bps, active_connections,
			token_wait_count, token_wait_total_ms, tokens_available
		FROM delivery.rate_limit_samples
		WHERE sample_time > $1
		ORDER BY sample_time DESC
		LIMIT $2
	`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var samples []*RateLimitSample
	for rows.Next() {
		var sample RateLimitSample
		if err := rows.Scan(
			&sample.ID, &sample.SampleTime, &sample.BPSLimit, &sample.CurrentRateBPS,
			&sample.ActiveConnections, &sample.TokenWaitCount, &sample.TokenWaitTotalMs,
			&sample.TokensAvailable,
		); err != nil {
			return nil, err
		}
		samples = append(samples, &sample)
	}
	return samples, rows.Err()
}
