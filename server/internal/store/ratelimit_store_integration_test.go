//go:build integration

package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"os"
	"testing"
	"time"
)

func openIntegrationPG(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("PG_TEST_DSN")
	if dsn == "" {
		t.Skip("PG_TEST_DSN not set; skipping PostgreSQL integration test")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatalf("sql.Open(postgres) error = %v", err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Fatalf("db.Close() error = %v", err)
		}
	})
	if err := db.Ping(); err != nil {
		t.Fatalf("db.Ping() error = %v", err)
	}
	if err := InitSchema(db); err != nil {
		t.Fatalf("InitSchema() error = %v", err)
	}
	return db
}

func testUUID(t *testing.T) string {
	t.Helper()
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand.Read() error = %v", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" +
		hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" +
		hex.EncodeToString(b[8:10]) + "-" +
		hex.EncodeToString(b[10:16])
}

func TestRateLimitPGStoreIntegration(t *testing.T) {
	db := openIntegrationPG(t)
	store := NewPGStore(db)
	ctx := context.Background()

	var oldCfg RateLimitConfig
	err := db.QueryRowContext(ctx, `
		SELECT bps_limit, max_concurrent_pushes, updated_at
		FROM delivery.rate_limit_config WHERE id = 1
	`).Scan(&oldCfg.BPSLimit, &oldCfg.MaxConcurrentPushes, &oldCfg.UpdatedAt)
	hadCfg := err == nil
	if err != nil && err != sql.ErrNoRows {
		t.Fatalf("read existing rate_limit_config error = %v", err)
	}
	t.Cleanup(func() {
		if hadCfg {
			_, err = db.ExecContext(ctx, `
				INSERT INTO delivery.rate_limit_config (id, bps_limit, max_concurrent_pushes, updated_at)
				VALUES (1, $1, $2, $3)
				ON CONFLICT (id) DO UPDATE SET
					bps_limit = EXCLUDED.bps_limit,
					max_concurrent_pushes = EXCLUDED.max_concurrent_pushes,
					updated_at = EXCLUDED.updated_at
			`, oldCfg.BPSLimit, oldCfg.MaxConcurrentPushes, oldCfg.UpdatedAt)
		} else {
			_, err = db.ExecContext(ctx, "DELETE FROM delivery.rate_limit_config WHERE id = 1")
		}
		if err != nil {
			t.Fatalf("restore rate_limit_config error = %v", err)
		}
	})

	cfg := RateLimitConfig{
		BPSLimit:            123456,
		MaxConcurrentPushes: 9,
		UpdatedAt:           time.Date(2126, 5, 22, 10, 0, 0, 0, time.UTC),
	}
	if err := store.SetRateLimitConfig(ctx, cfg); err != nil {
		t.Fatalf("SetRateLimitConfig() error = %v", err)
	}
	got, err := store.GetRateLimitConfig(ctx)
	if err != nil {
		t.Fatalf("GetRateLimitConfig() error = %v", err)
	}
	if got.BPSLimit != cfg.BPSLimit || got.MaxConcurrentPushes != cfg.MaxConcurrentPushes {
		t.Fatalf("GetRateLimitConfig() = %+v, want %+v", got, cfg)
	}

	base := time.Date(2126, 5, 22, 11, 0, 0, 0, time.UTC)
	samples := []RateLimitSample{
		{SampleTime: base.Add(time.Minute), BPSLimit: 1000, CurrentRateBPS: 900, ActiveConnections: 1, TokenWaitCount: 2, TokenWaitTotalMs: 3, TokensAvailable: 4},
		{SampleTime: base.Add(2 * time.Minute), BPSLimit: 2000, CurrentRateBPS: 1800, ActiveConnections: 2, TokenWaitCount: 3, TokenWaitTotalMs: 4, TokensAvailable: 5},
	}
	t.Cleanup(func() {
		if _, err := db.ExecContext(ctx, `
			DELETE FROM delivery.rate_limit_samples
			WHERE sample_time >= $1 AND sample_time <= $2
		`, base, base.Add(3*time.Minute)); err != nil {
			t.Fatalf("cleanup rate_limit_samples error = %v", err)
		}
	})
	for _, sample := range samples {
		if err := store.InsertRateLimitSample(ctx, sample); err != nil {
			t.Fatalf("InsertRateLimitSample() error = %v", err)
		}
	}

	latest, err := store.GetLatestRateLimitSample(ctx)
	if err != nil {
		t.Fatalf("GetLatestRateLimitSample() error = %v", err)
	}
	if !latest.SampleTime.Equal(samples[1].SampleTime) || latest.BPSLimit != samples[1].BPSLimit {
		t.Fatalf("latest sample = %+v, want newest sample %+v", latest, samples[1])
	}
	gotSamples, err := store.GetRateLimitSamples(ctx, base, 2)
	if err != nil {
		t.Fatalf("GetRateLimitSamples() error = %v", err)
	}
	if len(gotSamples) != 2 || gotSamples[0].BPSLimit != 2000 || gotSamples[1].BPSLimit != 1000 {
		t.Fatalf("GetRateLimitSamples() = %+v, want newest-first two samples", gotSamples)
	}
}
