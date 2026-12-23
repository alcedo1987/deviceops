package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/device"
	"github.com/lib/pq"
)

var fakeRateLimitDriverSeq int64

func TestRateLimitSeedAndConfigPGStore(t *testing.T) {
	t.Setenv("RATE_LIMIT_BPS", "")
	t.Setenv("MAX_CONCURRENT_PUSHES", "")
	t.Setenv("DEVICE_ERROR_THRESHOLD", "")
	t.Setenv("BANDWIDTH_FULL_THRESHOLD", "")
	t.Setenv("THROTTLE_AFTER_N_SAMPLES", "")
	t.Setenv("THROTTLE_RATIO", "")

	db, fake := openFakeRateLimitDB(t)
	defer db.Close()

	if err := initPreBatch0Schema(db); err != nil {
		t.Fatalf("InitSchema() error = %v", err)
	}
	if !fake.schemaHasConfig || !fake.schemaHasSamples || !fake.schemaHasSampleIndex {
		t.Fatalf("schemaSQL missing rate limit DDL: config=%v samples=%v index=%v",
			fake.schemaHasConfig, fake.schemaHasSamples, fake.schemaHasSampleIndex)
	}

	if err := seedOperationalDefaults(t.Context(), db); err != nil {
		t.Fatalf("seedOperationalDefaults() error = %v", err)
	}

	store := NewPGStore(db)
	cfg, err := store.GetRateLimitConfig(context.Background())
	if err != nil {
		t.Fatalf("GetRateLimitConfig() after SeedData error = %v", err)
	}
	if cfg.BPSLimit != defaultRateLimitBPS ||
		cfg.MaxConcurrentPushes != defaultMaxConcurrentPushes ||
		cfg.DeviceErrorThreshold != defaultDeviceErrorThreshold ||
		cfg.BandwidthFullThreshold != defaultBandwidthFullThreshold ||
		cfg.ThrottleAfterNSamples != defaultThrottleAfterNSamples ||
		cfg.ThrottleRatio != defaultThrottleRatio {
		t.Fatalf("seed config = %+v, want defaults", cfg)
	}

	next := RateLimitConfig{
		BPSLimit:               4096,
		MaxConcurrentPushes:    7,
		DeviceErrorThreshold:   0.4,
		BandwidthFullThreshold: 0.8,
		ThrottleAfterNSamples:  2,
		ThrottleRatio:          0.6,
		UpdatedAt:              time.Date(2026, 5, 22, 10, 0, 0, 0, time.UTC),
	}
	if err := store.SetRateLimitConfig(context.Background(), next); err != nil {
		t.Fatalf("SetRateLimitConfig() first error = %v", err)
	}
	if err := store.SetRateLimitConfig(context.Background(), next); err != nil {
		t.Fatalf("SetRateLimitConfig() idempotent error = %v", err)
	}

	got, err := store.GetRateLimitConfig(context.Background())
	if err != nil {
		t.Fatalf("GetRateLimitConfig() after Set error = %v", err)
	}
	if got.BPSLimit != next.BPSLimit ||
		got.MaxConcurrentPushes != next.MaxConcurrentPushes ||
		got.DeviceErrorThreshold != next.DeviceErrorThreshold ||
		got.BandwidthFullThreshold != next.BandwidthFullThreshold ||
		got.ThrottleAfterNSamples != next.ThrottleAfterNSamples ||
		got.ThrottleRatio != next.ThrottleRatio ||
		!got.UpdatedAt.Equal(next.UpdatedAt) {
		t.Fatalf("config after upsert = %+v, want %+v", got, next)
	}
}

func TestRateLimitSamplesPGStore(t *testing.T) {
	db, _ := openFakeRateLimitDB(t)
	defer db.Close()
	store := NewPGStore(db)
	now := time.Date(2026, 5, 22, 12, 0, 0, 0, time.UTC)

	samples := []RateLimitSample{
		{SampleTime: now.Add(-31 * 24 * time.Hour), BPSLimit: 1024, CurrentRateBPS: 512, ActiveConnections: 1, TokenWaitCount: 2, TokenWaitTotalMs: 30, TokensAvailable: 4},
		{SampleTime: now.Add(-29 * 24 * time.Hour), BPSLimit: 2048, CurrentRateBPS: 1024, ActiveConnections: 2, TokenWaitCount: 3, TokenWaitTotalMs: 40, TokensAvailable: 5},
	}
	for _, sample := range samples {
		if err := store.InsertRateLimitSample(context.Background(), sample); err != nil {
			t.Fatalf("InsertRateLimitSample() error = %v", err)
		}
	}

	deleted, err := store.PruneRateLimitSamples(context.Background(), now.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("PruneRateLimitSamples() error = %v", err)
	}
	if deleted != 1 {
		t.Fatalf("PruneRateLimitSamples() deleted = %d, want 1", deleted)
	}

	latest, err := store.GetLatestRateLimitSample(context.Background())
	if err != nil {
		t.Fatalf("GetLatestRateLimitSample() error = %v", err)
	}
	if !latest.SampleTime.Equal(samples[1].SampleTime) || latest.BPSLimit != samples[1].BPSLimit {
		t.Fatalf("latest sample = %+v, want %+v", latest, samples[1])
	}

	for _, sample := range []RateLimitSample{
		{SampleTime: now.Add(-1 * time.Hour), BPSLimit: 4096},
		{SampleTime: now.Add(-2 * time.Hour), BPSLimit: 3072},
		{SampleTime: now.Add(-3 * time.Hour), BPSLimit: 2560},
	} {
		if err := store.InsertRateLimitSample(context.Background(), sample); err != nil {
			t.Fatalf("InsertRateLimitSample(extra) error = %v", err)
		}
	}
	got, err := store.GetRateLimitSamples(context.Background(), now.Add(-4*time.Hour), 2)
	if err != nil {
		t.Fatalf("GetRateLimitSamples() error = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("GetRateLimitSamples() len = %d, want 2", len(got))
	}
	if got[0].BPSLimit != 4096 || got[1].BPSLimit != 3072 {
		t.Fatalf("GetRateLimitSamples() order = [%d,%d], want [4096,3072]",
			got[0].BPSLimit, got[1].BPSLimit)
	}
}

func TestRateLimitSamplesPGStoreEmptyLatest(t *testing.T) {
	db, _ := openFakeRateLimitDB(t)
	defer db.Close()
	store := NewPGStore(db)

	got, err := store.GetLatestRateLimitSample(context.Background())
	if err != sql.ErrNoRows {
		t.Fatalf("GetLatestRateLimitSample() err = %v, want sql.ErrNoRows", err)
	}
	if got != nil {
		t.Fatalf("GetLatestRateLimitSample() got = %+v, want nil", got)
	}
}

func TestRateLimitMockStore(t *testing.T) {
	store := NewMockStore()
	ctx := context.Background()
	cfg := RateLimitConfig{BPSLimit: 8192, MaxConcurrentPushes: 3, DeviceErrorThreshold: 0.3, BandwidthFullThreshold: 0.7, ThrottleAfterNSamples: 4, ThrottleRatio: 0.4}

	if err := store.SetRateLimitConfig(ctx, cfg); err != nil {
		t.Fatalf("MockStore.SetRateLimitConfig() error = %v", err)
	}
	got, err := store.GetRateLimitConfig(ctx)
	if err != nil {
		t.Fatalf("MockStore.GetRateLimitConfig() error = %v", err)
	}
	if got.BPSLimit != cfg.BPSLimit ||
		got.MaxConcurrentPushes != cfg.MaxConcurrentPushes ||
		got.DeviceErrorThreshold != cfg.DeviceErrorThreshold ||
		got.BandwidthFullThreshold != cfg.BandwidthFullThreshold ||
		got.ThrottleAfterNSamples != cfg.ThrottleAfterNSamples ||
		got.ThrottleRatio != cfg.ThrottleRatio ||
		got.UpdatedAt.IsZero() {
		t.Fatalf("MockStore config = %+v, want %+v with updated_at", got, cfg)
	}

	now := time.Now()
	if err := store.InsertRateLimitSample(ctx, RateLimitSample{SampleTime: now.Add(-31 * 24 * time.Hour)}); err != nil {
		t.Fatalf("MockStore.InsertRateLimitSample(old) error = %v", err)
	}
	if err := store.InsertRateLimitSample(ctx, RateLimitSample{SampleTime: now}); err != nil {
		t.Fatalf("MockStore.InsertRateLimitSample(current) error = %v", err)
	}
	deleted, err := store.PruneRateLimitSamples(ctx, now.Add(-30*24*time.Hour))
	if err != nil {
		t.Fatalf("MockStore.PruneRateLimitSamples() error = %v", err)
	}
	if deleted != 1 || len(store.rateLimitSamples) != 1 {
		t.Fatalf("MockStore prune deleted=%d remaining=%d, want deleted=1 remaining=1",
			deleted, len(store.rateLimitSamples))
	}

	latest, err := store.GetLatestRateLimitSample(ctx)
	if err != nil {
		t.Fatalf("MockStore.GetLatestRateLimitSample() error = %v", err)
	}
	if !latest.SampleTime.Equal(now) {
		t.Fatalf("MockStore latest time = %v, want %v", latest.SampleTime, now)
	}
	if err := store.InsertRateLimitSample(ctx, RateLimitSample{SampleTime: now.Add(2 * time.Hour), BPSLimit: 1234}); err != nil {
		t.Fatalf("MockStore.InsertRateLimitSample(newest) error = %v", err)
	}
	samples, err := store.GetRateLimitSamples(ctx, now.Add(-time.Minute), 1)
	if err != nil {
		t.Fatalf("MockStore.GetRateLimitSamples() error = %v", err)
	}
	if len(samples) != 1 || samples[0].BPSLimit != 1234 {
		t.Fatalf("MockStore.GetRateLimitSamples() = %+v, want newest only", samples)
	}
}

type fakeRateLimitDB struct {
	mu                   sync.Mutex
	config               *RateLimitConfig
	p2pConfig            *P2PConfig
	p2pPolicies          []P2PPolicy
	samples              []RateLimitSample
	batchDevices         []ReleaseBatchDevice
	devices              []device.Device
	nextSampleID         int64
	schemaHasConfig      bool
	schemaHasP2PConfig   bool
	schemaHasP2PPolicies bool
	schemaHasSamples     bool
	schemaHasSampleIndex bool
	devicesCount         int64
}

func openFakeRateLimitDB(t *testing.T) (*sql.DB, *fakeRateLimitDB) {
	t.Helper()
	name := fmt.Sprintf("ratelimit_fake_%d", atomic.AddInt64(&fakeRateLimitDriverSeq, 1))
	fake := &fakeRateLimitDB{devicesCount: 1, nextSampleID: 1}
	sql.Register(name, fakeRateLimitDriver{db: fake})
	db, err := sql.Open(name, "")
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	return db, fake
}

type fakeRateLimitDriver struct {
	db *fakeRateLimitDB
}

func (d fakeRateLimitDriver) Open(name string) (driver.Conn, error) {
	return &fakeRateLimitConn{db: d.db}, nil
}

type fakeRateLimitConn struct {
	db *fakeRateLimitDB
}

func (c *fakeRateLimitConn) Prepare(query string) (driver.Stmt, error) {
	return nil, fmt.Errorf("prepare not supported by fake rate limit driver")
}
func (c *fakeRateLimitConn) Close() error { return nil }
func (c *fakeRateLimitConn) Begin() (driver.Tx, error) {
	c.db.mu.Lock()
	defer c.db.mu.Unlock()
	return &fakeReleaseProgressTx{db: c.db, original: append([]ReleaseBatchDevice(nil), c.db.batchDevices...)}, nil
}
func (c *fakeRateLimitConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	return c.db.exec(query, args)
}
func (c *fakeRateLimitConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	return c.db.query(query, args)
}

// Release progress fixtures model an empty attendance ledger. Lock
// contention and guarded rollback are covered by the PostgreSQL fixture.
type fakeReleaseProgressTx struct {
	db       *fakeRateLimitDB
	original []ReleaseBatchDevice
}

func (tx *fakeReleaseProgressTx) Commit() error { return nil }
func (tx *fakeReleaseProgressTx) Rollback() error {
	tx.db.mu.Lock()
	defer tx.db.mu.Unlock()
	tx.db.batchDevices = tx.original
	return nil
}

var fakeRateLimitNamespaces = strings.NewReplacer("fleet.", "", "delivery.", "", "ops.", "", "iam.", "")

func (db *fakeRateLimitDB) exec(query string, args []driver.NamedValue) (driver.Result, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	normalized := fakeRateLimitNamespaces.Replace(strings.Join(strings.Fields(query), " "))

	switch {
	case normalized == "SELECT pg_advisory_lock($1)" || normalized == "SELECT pg_advisory_unlock($1)":
		return driver.RowsAffected(0), nil
	case normalized == "SELECT pg_advisory_xact_lock_shared($1)":
		if len(args) != 1 || args[0].Value != int64(scopeAuthorityLock) {
			return nil, fmt.Errorf("unexpected advisory authority key")
		}
		return driver.RowsAffected(0), nil
	case strings.Contains(normalized, "CREATE TABLE IF NOT EXISTS rate_limit_config"):
		db.schemaHasConfig = true
		db.schemaHasP2PConfig = strings.Contains(normalized, "CREATE TABLE IF NOT EXISTS p2p_config")
		db.schemaHasP2PPolicies = strings.Contains(normalized, "CREATE TABLE IF NOT EXISTS p2p_policies") &&
			strings.Contains(normalized, "CREATE TABLE IF NOT EXISTS p2p_policy_selectors")
		db.schemaHasSamples = strings.Contains(normalized, "CREATE TABLE IF NOT EXISTS rate_limit_samples")
		db.schemaHasSampleIndex = strings.Contains(normalized, "CREATE INDEX IF NOT EXISTS idx_rate_limit_samples_time")
		return driver.RowsAffected(0), nil
	case strings.Contains(normalized, "INSERT INTO p2p_config") &&
		strings.Contains(normalized, "ON CONFLICT (id) DO NOTHING"):
		if db.p2pConfig == nil {
			db.p2pConfig = &P2PConfig{
				SeedingTTLSeconds:      int(asInt64(args[0].Value)),
				MaxShareRatio:          args[1].Value.(float64),
				CellularSeedingEnabled: args[2].Value.(bool),
				MaxUploadKbps:          int(asInt64(args[3].Value)),
				UpdatedAt:              time.Now(),
			}
		}
		return driver.RowsAffected(1), nil
	case strings.Contains(normalized, "INSERT INTO p2p_config") &&
		strings.Contains(normalized, "ON CONFLICT (id) DO UPDATE SET"):
		db.p2pConfig = &P2PConfig{
			SeedingTTLSeconds:      int(asInt64(args[0].Value)),
			MaxShareRatio:          args[1].Value.(float64),
			CellularSeedingEnabled: args[2].Value.(bool),
			MaxUploadKbps:          int(asInt64(args[3].Value)),
			UpdatedAt:              args[4].Value.(time.Time),
		}
		return driver.RowsAffected(1), nil
	case strings.Contains(normalized, "INSERT INTO p2p_policies") &&
		strings.Contains(normalized, "SELECT 'global', 0, 'any', true"):
		if len(db.p2pPolicies) == 0 && db.p2pConfig != nil {
			policy := P2PPolicy{
				ID:       1,
				Name:     "global",
				Priority: 0,
				Network:  "any",
				Enabled:  true,
				Config: NullableP2PConfig{
					SeedingTTLSeconds:      intPtr(db.p2pConfig.SeedingTTLSeconds),
					MaxShareRatio:          floatPtr(db.p2pConfig.MaxShareRatio),
					CellularSeedingEnabled: boolPtr(db.p2pConfig.CellularSeedingEnabled),
					MaxUploadKbps:          intPtr(db.p2pConfig.MaxUploadKbps),
				},
				UpdatedAt: time.Now(),
			}
			db.p2pPolicies = append(db.p2pPolicies, policy)
			return driver.RowsAffected(1), nil
		}
		return driver.RowsAffected(0), nil
	case strings.Contains(normalized, "WITH global_policy AS") &&
		strings.Contains(normalized, "INSERT INTO p2p_policies"):
		if len(db.p2pPolicies) == 0 && db.p2pConfig != nil {
			db.p2pPolicies = append(db.p2pPolicies, P2PPolicy{ID: 1, Name: "global", Priority: 0, Network: "any", Enabled: true})
		}
		for i := range db.p2pPolicies {
			p := &db.p2pPolicies[i]
			if p.Name == "global" && p.Priority == 0 && p.Network == "any" && len(p.Selectors) == 0 {
				p.Enabled = true
				p.Config.SeedingTTLSeconds = intPtr(int(asInt64(args[0].Value)))
				p.Config.MaxShareRatio = floatPtr(args[1].Value.(float64))
				p.Config.CellularSeedingEnabled = boolPtr(args[2].Value.(bool))
				p.Config.MaxUploadKbps = intPtr(int(asInt64(args[3].Value)))
				p.UpdatedAt = time.Now()
				return driver.RowsAffected(1), nil
			}
		}
		return driver.RowsAffected(0), nil
	case strings.Contains(normalized, "INSERT INTO rate_limit_config") &&
		strings.Contains(normalized, "ON CONFLICT (id) DO NOTHING"):
		if db.config == nil {
			db.config = &RateLimitConfig{
				BPSLimit:               asInt64(args[0].Value),
				MaxConcurrentPushes:    int(asInt64(args[1].Value)),
				DeviceErrorThreshold:   args[2].Value.(float64),
				BandwidthFullThreshold: args[3].Value.(float64),
				ThrottleAfterNSamples:  int(asInt64(args[4].Value)),
				ThrottleRatio:          args[5].Value.(float64),
				UpdatedAt:              time.Now(),
			}
		}
		return driver.RowsAffected(1), nil
	case strings.Contains(normalized, "INSERT INTO rate_limit_config") &&
		strings.Contains(normalized, "ON CONFLICT (id) DO UPDATE SET"):
		db.config = &RateLimitConfig{
			BPSLimit:               asInt64(args[0].Value),
			MaxConcurrentPushes:    int(asInt64(args[1].Value)),
			DeviceErrorThreshold:   args[2].Value.(float64),
			BandwidthFullThreshold: args[3].Value.(float64),
			ThrottleAfterNSamples:  int(asInt64(args[4].Value)),
			ThrottleRatio:          args[5].Value.(float64),
			UpdatedAt:              args[6].Value.(time.Time),
		}
		return driver.RowsAffected(1), nil
	case strings.Contains(normalized, "INSERT INTO rate_limit_samples"):
		sample := RateLimitSample{
			ID:                db.nextSampleID,
			SampleTime:        args[0].Value.(time.Time),
			BPSLimit:          asInt64(args[1].Value),
			CurrentRateBPS:    args[2].Value.(float64),
			ActiveConnections: int(asInt64(args[3].Value)),
			TokenWaitCount:    asInt64(args[4].Value),
			TokenWaitTotalMs:  asInt64(args[5].Value),
			TokensAvailable:   asInt64(args[6].Value),
		}
		db.nextSampleID++
		db.samples = append(db.samples, sample)
		return driver.RowsAffected(1), nil
	case strings.Contains(normalized, "INSERT INTO label_keys"):
		return driver.RowsAffected(1), nil
	case strings.Contains(normalized, "INSERT INTO device_labels") &&
		strings.Contains(normalized, "SELECT id, 'region', region"):
		return driver.RowsAffected(db.devicesCount), nil
	case strings.Contains(normalized, "DELETE FROM rate_limit_samples"):
		before := args[0].Value.(time.Time)
		kept := db.samples[:0]
		var deleted int64
		for _, sample := range db.samples {
			if sample.SampleTime.Before(before) {
				deleted++
				continue
			}
			kept = append(kept, sample)
		}
		db.samples = kept
		return driver.RowsAffected(deleted), nil
	case strings.Contains(normalized, "UPDATE devices SET last_heartbeat = NOW(),") &&
		strings.Contains(normalized, "status = CASE WHEN status = $2 THEN $3 ELSE status END"):
		id := args[0].Value.(string)
		offline := args[1].Value.(string)
		online := args[2].Value.(string)
		for i := range db.devices {
			if db.devices[i].ID == id {
				db.devices[i].LastHeartbeat = time.Now()
				if db.devices[i].Status == offline {
					db.devices[i].Status = online
				}
				return driver.RowsAffected(1), nil
			}
		}
		return driver.RowsAffected(0), nil
	case strings.Contains(normalized, "UPDATE release_batch_devices SET"):
		if len(args) == 4 {
			batchID := args[2].Value.(string)
			deviceID := args[3].Value.(string)
			now := args[1].Value.(time.Time)
			for i := range db.batchDevices {
				if db.batchDevices[i].BatchID != batchID || db.batchDevices[i].DeviceID != deviceID {
					continue
				}
				db.batchDevices[i].Status = args[0].Value.(string)
				if strings.Contains(normalized, "ready_at") {
					setTimeOnce(&db.batchDevices[i].ReadyAt, now)
				}
				if strings.Contains(normalized, "downloading_at") {
					setTimeOnce(&db.batchDevices[i].DownloadingAt, now)
				}
				if strings.Contains(normalized, "downloaded_at") {
					setTimeOnce(&db.batchDevices[i].DownloadedAt, now)
				}
				if strings.Contains(normalized, "installing_at") {
					setTimeOnce(&db.batchDevices[i].InstallingAt, now)
				}
				if strings.Contains(normalized, "installed_at") {
					setTimeOnce(&db.batchDevices[i].InstalledAt, now)
				}
				if strings.Contains(normalized, "failed_at") {
					setTimeValue(&db.batchDevices[i].FailedAt, now)
				}
				db.batchDevices[i].UpdatedAt = now
				return driver.RowsAffected(1), nil
			}
			return driver.RowsAffected(0), nil
		}
		batchID := args[14].Value.(string)
		deviceID := args[15].Value.(string)
		for i := range db.batchDevices {
			if db.batchDevices[i].BatchID != batchID || db.batchDevices[i].DeviceID != deviceID {
				continue
			}
			db.batchDevices[i].Status = args[0].Value.(string)
			db.batchDevices[i].DownloadedBytes = asInt64(args[1].Value)
			db.batchDevices[i].RetryCount = int(asInt64(args[2].Value))
			db.batchDevices[i].ErrorCode = stringValue(args[3].Value)
			db.batchDevices[i].ErrorMessage = stringValue(args[4].Value)
			if completionPath := stringValue(args[5].Value); completionPath != "" {
				db.batchDevices[i].CompletionPath = completionPath
			}
			db.batchDevices[i].PeerBytes = maxInt64(db.batchDevices[i].PeerBytes, asInt64(args[6].Value))
			db.batchDevices[i].WebSeedBytes = maxInt64(db.batchDevices[i].WebSeedBytes, asInt64(args[7].Value))
			setTimeOncePtr(&db.batchDevices[i].ReadyAt, timePtrValue(args[8].Value))
			setTimeOncePtr(&db.batchDevices[i].DownloadingAt, timePtrValue(args[9].Value))
			setTimeOncePtr(&db.batchDevices[i].DownloadedAt, timePtrValue(args[10].Value))
			setTimeOncePtr(&db.batchDevices[i].InstallingAt, timePtrValue(args[11].Value))
			setTimeOncePtr(&db.batchDevices[i].InstalledAt, timePtrValue(args[12].Value))
			db.batchDevices[i].FailedAt = timePtrValue(args[13].Value)
			db.batchDevices[i].UpdatedAt = time.Now()
			return driver.RowsAffected(1), nil
		}
		return driver.RowsAffected(0), nil
	default:
		return nil, fmt.Errorf("unexpected exec query: %s", normalized)
	}
}

func (db *fakeRateLimitDB) query(query string, args []driver.NamedValue) (driver.Rows, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	normalized := fakeRateLimitNamespaces.Replace(strings.Join(strings.Fields(query), " "))

	switch {
	case normalized == "SELECT pg_advisory_unlock($1)":
		return &fakeRows{columns: []string{"unlocked"}, values: [][]driver.Value{{true}}}, nil
	case strings.HasPrefix(normalized, "SELECT ($2<>0 AND EXISTS(SELECT FROM terminal_ota_attempts"):
		return &fakeRows{columns: []string{"blocked"}, values: [][]driver.Value{{false}}}, nil
	case normalized == `SELECT device_id FROM device_enrollments WHERE device_id=ANY($1) ORDER BY device_id COLLATE "C" FOR UPDATE`:
		return &fakeRows{columns: []string{"device_id"}}, nil
	case normalized == `SELECT id FROM devices WHERE id=ANY($1) ORDER BY id COLLATE "C" FOR UPDATE`:
		var ids []string
		if err := pq.Array(&ids).Scan(args[0].Value); err != nil {
			return nil, err
		}
		found := []string{}
		for _, d := range db.devices {
			if slices.Contains(ids, d.ID) {
				found = append(found, d.ID)
			}
		}
		slices.Sort(found)
		rows := &fakeRows{columns: []string{"id"}}
		for _, id := range found {
			rows.values = append(rows.values, []driver.Value{id})
		}
		return rows, nil
	case strings.HasPrefix(normalized, "SELECT file_id, status, updated_at FROM release_batch_devices"):
		rows := &fakeRows{columns: []string{"file_id", "status", "updated_at"}}
		for _, d := range db.batchDevices {
			if d.BatchID == args[0].Value && d.DeviceID == args[1].Value {
				rows.values = [][]driver.Value{{d.FileID, d.Status, d.UpdatedAt}}
				break
			}
		}
		return rows, nil
	case strings.Contains(normalized, "FROM release_attended_attempts"):
		return &fakeRows{columns: []string{"attempt_id"}}, nil
	case strings.Contains(normalized, "SELECT COUNT(*) FROM devices"):
		return &fakeRows{columns: []string{"count"}, values: [][]driver.Value{{db.devicesCount}}}, nil
	case strings.Contains(normalized, "FROM devices"):
		devices := append([]device.Device(nil), db.devices...)
		if strings.Contains(normalized, "WHERE id = $1") || strings.Contains(normalized, "WHERE devices.id = $1") {
			id := args[0].Value.(string)
			devices = devices[:0]
			for _, d := range db.devices {
				if d.ID == id {
					devices = append(devices, d)
				}
			}
		}
		sort.Slice(devices, func(i, j int) bool {
			return devices[i].ID < devices[j].ID
		})
		values := make([][]driver.Value, 0, len(devices))
		for _, d := range devices {
			values = append(values, deviceRowValues(d))
		}
		return &fakeRows{columns: deviceColumns(), values: values}, nil
	case strings.Contains(normalized, "FROM rate_limit_config"):
		if db.config == nil {
			return &fakeRows{columns: rateLimitConfigColumns()}, nil
		}
		return &fakeRows{
			columns: rateLimitConfigColumns(),
			values: [][]driver.Value{{
				db.config.BPSLimit,
				int64(db.config.MaxConcurrentPushes),
				db.config.DeviceErrorThreshold,
				db.config.BandwidthFullThreshold,
				int64(db.config.ThrottleAfterNSamples),
				db.config.ThrottleRatio,
				db.config.UpdatedAt,
			}},
		}, nil
	case strings.Contains(normalized, "FROM p2p_config"):
		if db.p2pConfig == nil {
			return &fakeRows{columns: p2pConfigColumns()}, nil
		}
		return &fakeRows{
			columns: p2pConfigColumns(),
			values: [][]driver.Value{{
				int64(db.p2pConfig.SeedingTTLSeconds),
				db.p2pConfig.MaxShareRatio,
				db.p2pConfig.CellularSeedingEnabled,
				int64(db.p2pConfig.MaxUploadKbps),
				db.p2pConfig.UpdatedAt,
			}},
		}, nil
	case strings.Contains(normalized, "FROM p2p_policies"):
		values := make([][]driver.Value, 0, len(db.p2pPolicies))
		for _, p := range db.p2pPolicies {
			values = append(values, []driver.Value{
				p.ID,
				p.Name,
				int64(p.Priority),
				p.Network,
				p.Enabled,
				driverValueFromIntPtr(p.Config.SeedingTTLSeconds),
				driverValueFromFloatPtr(p.Config.MaxShareRatio),
				driverValueFromBoolPtr(p.Config.CellularSeedingEnabled),
				driverValueFromIntPtr(p.Config.MaxUploadKbps),
				driverValueFromBoolPtr(p.Config.P2PEnabled),
				driverValueFromBoolPtr(p.Config.SeedingEnabled),
				driverValueFromIntPtr(p.Config.MaxUploadPeers),
				driverValueFromBoolPtr(p.Config.LANUploadEnabled),
				driverValueFromBoolPtr(p.Config.WANUploadEnabled),
				driverValueFromBoolPtr(p.Config.CellularDownloadEnabled),
				driverValueFromIntPtr(p.Config.MinFileSizeMBForP2P),
				p.UpdatedAt,
			})
		}
		return &fakeRows{
			columns: []string{
				"id", "name", "priority", "network", "enabled",
				"seeding_ttl_seconds", "max_share_ratio", "cellular_seeding_enabled", "max_upload_kbps",
				"p2p_enabled", "seeding_enabled", "max_upload_peers",
				"lan_upload_enabled", "wan_upload_enabled", "cellular_download_enabled",
				"min_file_size_mb_for_p2p", "updated_at",
			},
			values: values,
		}, nil
	case strings.Contains(normalized, "FROM rate_limit_samples") &&
		strings.Contains(normalized, "ORDER BY sample_time DESC LIMIT 1"):
		samples := append([]RateLimitSample(nil), db.samples...)
		sort.Slice(samples, func(i, j int) bool {
			return samples[i].SampleTime.After(samples[j].SampleTime)
		})
		values := [][]driver.Value{}
		if len(samples) > 0 {
			values = append(values, rateLimitSampleValues(samples[0]))
		}
		return &fakeRows{
			columns: []string{"id", "sample_time", "bps_limit", "current_rate_bps", "active_connections", "token_wait_count", "token_wait_total_ms", "tokens_available"},
			values:  values,
		}, nil
	case strings.Contains(normalized, "FROM rate_limit_samples") &&
		strings.Contains(normalized, "WHERE sample_time > $1"):
		since := args[0].Value.(time.Time)
		limit := int(asInt64(args[1].Value))
		samples := make([]RateLimitSample, 0, len(db.samples))
		for _, sample := range db.samples {
			if sample.SampleTime.After(since) {
				samples = append(samples, sample)
			}
		}
		sort.Slice(samples, func(i, j int) bool {
			return samples[i].SampleTime.After(samples[j].SampleTime)
		})
		if len(samples) > limit {
			samples = samples[:limit]
		}
		values := make([][]driver.Value, 0, len(samples))
		for _, sample := range samples {
			values = append(values, rateLimitSampleValues(sample))
		}
		return &fakeRows{
			columns: []string{"id", "sample_time", "bps_limit", "current_rate_bps", "active_connections", "token_wait_count", "token_wait_total_ms", "tokens_available"},
			values:  values,
		}, nil
	case strings.Contains(normalized, "FROM release_batch_devices") &&
		strings.Contains(normalized, "COUNT(*) FILTER"):
		deviceID := args[0].Value.(string)
		cutoff := time.Now().Add(-time.Duration(asInt64(args[1].Value)) * time.Second)
		var failed, total int64
		for _, d := range db.batchDevices {
			if d.DeviceID != deviceID {
				continue
			}
			if !d.UpdatedAt.After(cutoff) {
				continue
			}
			total++
			if d.FailedAt != nil && d.FailedAt.After(cutoff) {
				failed++
			}
		}
		return &fakeRows{columns: []string{"failed", "total"}, values: [][]driver.Value{{failed, total}}}, nil
	case strings.Contains(normalized, "FROM release_batch_devices") &&
		strings.Contains(normalized, "WHERE device_id = $1"):
		deviceID := args[0].Value.(string)
		devices := make([]ReleaseBatchDevice, 0, len(db.batchDevices))
		for _, d := range db.batchDevices {
			if d.DeviceID == deviceID {
				devices = append(devices, d)
			}
		}
		sort.Slice(devices, func(i, j int) bool {
			return devices[i].UpdatedAt.After(devices[j].UpdatedAt)
		})
		values := make([][]driver.Value, 0, len(devices))
		for _, d := range devices {
			values = append(values, releaseBatchDeviceValues(d))
		}
		return &fakeRows{
			columns: []string{"id", "batch_id", "device_id", "file_id", "status", "downloaded_bytes", "retry_count", "max_retries", "error_code", "error_message", "completion_path", "peer_bytes", "web_seed_bytes", "ready_at", "downloading_at", "downloaded_at", "installing_at", "installed_at", "failed_at", "created_at", "updated_at"},
			values:  values,
		}, nil
	case strings.HasPrefix(normalized, "SELECT EXISTS(SELECT FROM commands c WHERE c.device_id=$1 AND c.command_type=$2 AND CASE WHEN pg_input_is_valid"):
		// The legacy lifecycle fixture has no dedicated download command.
		return &fakeRows{columns: []string{"dedicated"}, values: [][]driver.Value{{false}}}, nil
	case strings.Contains(normalized, "SELECT EXISTS(SELECT FROM operation_domain_bindings b JOIN operation_requests"):
		// The fake release rows predate the unified operation bindings.
		return &fakeRows{columns: []string{"required", "download_only"}, values: [][]driver.Value{{false, false}}}, nil
	case strings.Contains(normalized, "SELECT EXISTS(SELECT FROM release_batches b JOIN operation_domain_bindings binding"):
		return &fakeRows{columns: []string{"has_operation"}, values: [][]driver.Value{{false}}}, nil
	default:
		return nil, fmt.Errorf("unexpected query: %s", normalized)
	}
}

func rateLimitConfigColumns() []string {
	return []string{
		"bps_limit",
		"max_concurrent_pushes",
		"device_error_threshold",
		"bandwidth_full_threshold",
		"throttle_after_n_samples",
		"throttle_ratio",
		"updated_at",
	}
}

func p2pConfigColumns() []string {
	return []string{
		"seeding_ttl_seconds",
		"max_share_ratio",
		"cellular_seeding_enabled",
		"max_upload_kbps",
		"updated_at",
	}
}

func deviceColumns() []string {
	return []string{
		"id", "name", "type", "region", "address", "status", "last_heartbeat",
		"firmware", "config", "installed_at", "stats", "token", "device_secret", "capabilities",
		"platform", "os_arch", "agent_version", "capabilities_received_at",
	}
}

func deviceRowValues(d device.Device) []driver.Value {
	if d.InstalledAt.IsZero() {
		d.InstalledAt = time.Now()
	}
	return []driver.Value{
		d.ID,
		d.Name,
		d.Type,
		d.Region,
		d.Address,
		d.Status,
		d.LastHeartbeat,
		d.Firmware,
		`{"screenBrightness":80,"volumeLevel":60,"autoRebootEnabled":false,"autoRebootTime":"03:00","customConfigJson":"{}"}`,
		d.InstalledAt,
		`{"uptime":1,"faultCount":0,"customStatsJson":"{}"}`,
		nullStringValue(d.Token),
		nullStringValue(d.DeviceSecret),
		nil,
		nullStringValue(d.Platform),
		nullStringValue(d.OSArch),
		nullStringValue(d.AgentVersion),
		timePtrDriverValue(d.CapabilitiesReceivedAt),
	}
}

func timePtrDriverValue(value *time.Time) driver.Value {
	if value == nil {
		return nil
	}
	return *value
}

func rateLimitSampleValues(sample RateLimitSample) []driver.Value {
	return []driver.Value{
		sample.ID,
		sample.SampleTime,
		sample.BPSLimit,
		sample.CurrentRateBPS,
		int64(sample.ActiveConnections),
		sample.TokenWaitCount,
		sample.TokenWaitTotalMs,
		sample.TokensAvailable,
	}
}

func releaseBatchDeviceValues(d ReleaseBatchDevice) []driver.Value {
	return []driver.Value{
		d.ID,
		d.BatchID,
		d.DeviceID,
		d.FileID,
		d.Status,
		d.DownloadedBytes,
		int64(d.RetryCount),
		int64(d.MaxRetries),
		nullStringValue(d.ErrorCode),
		nullStringValue(d.ErrorMessage),
		nullStringValue(d.CompletionPath),
		d.PeerBytes,
		d.WebSeedBytes,
		nullTimeValue(d.ReadyAt),
		nullTimeValue(d.DownloadingAt),
		nullTimeValue(d.DownloadedAt),
		nullTimeValue(d.InstallingAt),
		nullTimeValue(d.InstalledAt),
		nullTimeValue(d.FailedAt),
		d.CreatedAt,
		d.UpdatedAt,
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func nullStringValue(v string) driver.Value {
	if v == "" {
		return nil
	}
	return v
}

func stringValue(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func timePtrValue(v any) *time.Time {
	if v == nil {
		return nil
	}
	if t, ok := v.(time.Time); ok {
		return &t
	}
	return nil
}

func setTimeValue(dst **time.Time, value time.Time) {
	t := value
	*dst = &t
}

func setTimeOnce(dst **time.Time, value time.Time) {
	if *dst == nil {
		setTimeValue(dst, value)
	}
}

func setTimeOncePtr(dst **time.Time, value *time.Time) {
	if *dst == nil && value != nil {
		t := *value
		*dst = &t
	}
}

func nullTimeValue(v *time.Time) driver.Value {
	if v == nil {
		return nil
	}
	return *v
}

func intPtr(v int) *int { return &v }

func floatPtr(v float64) *float64 { return &v }

func boolPtr(v bool) *bool { return &v }

func driverValueFromIntPtr(v *int) driver.Value {
	if v == nil {
		return nil
	}
	return int64(*v)
}

func driverValueFromFloatPtr(v *float64) driver.Value {
	if v == nil {
		return nil
	}
	return *v
}

func driverValueFromBoolPtr(v *bool) driver.Value {
	if v == nil {
		return nil
	}
	return *v
}

type fakeRows struct {
	columns []string
	values  [][]driver.Value
	idx     int
}

func (r *fakeRows) Columns() []string { return r.columns }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.values) {
		return io.EOF
	}
	copy(dest, r.values[r.idx])
	r.idx++
	return nil
}

func asInt64(v driver.Value) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case int32:
		return int64(n)
	default:
		panic(fmt.Sprintf("unexpected int value type %T", v))
	}
}
