package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func TestRateLimiterSetBPSAndSnapshot(t *testing.T) {
	limiter := NewRateLimiter(1024, 2048)

	limiter.SetBPS(4096)
	snapshot := limiter.Snapshot()
	if snapshot.BPS != 4096 {
		t.Fatalf("Snapshot().BPS = %d, want 4096", snapshot.BPS)
	}
	if snapshot.Burst != 8192 {
		t.Fatalf("Snapshot().Burst = %d, want 8192", snapshot.Burst)
	}
	if snapshot.Tokens < 0 || snapshot.Tokens > snapshot.Burst {
		t.Fatalf("Snapshot().Tokens = %d, want within [0,%d]", snapshot.Tokens, snapshot.Burst)
	}
}

func TestRateLimiterWaitForTracksWaitStats(t *testing.T) {
	limiter := NewRateLimiter(1024*1024, 2*1024*1024)
	before := limiter.Snapshot()

	limiter.WaitFor(1)

	after := limiter.Snapshot()
	if after.WaitCount != before.WaitCount+1 {
		t.Fatalf("WaitCount = %d, want %d", after.WaitCount, before.WaitCount+1)
	}
	if after.WaitTotalMs < before.WaitTotalMs {
		t.Fatalf("WaitTotalMs = %d, want >= %d", after.WaitTotalMs, before.WaitTotalMs)
	}
}

func TestMetricsSamplerInsertsSampleAndAppliesConfig(t *testing.T) {
	fakeStore := &fakeMetricsStore{
		MockStore: *store.NewMockStore(),
		config: store.RateLimitConfig{
			BPSLimit:            2048,
			MaxConcurrentPushes: 50,
			UpdatedAt:           time.Now(),
		},
	}
	limiter := NewRateLimiter(1024, 2048)
	sampler := NewMetricsSampler(fakeStore, limiter, 10*time.Millisecond)

	sampler.sample(context.Background(), time.Now().Add(10*time.Millisecond))

	if got := fakeStore.sampleCount(); got != 1 {
		t.Fatalf("InsertRateLimitSample calls = %d, want 1", got)
	}
	if limiter.Snapshot().BPS != 2048 {
		t.Fatalf("limiter BPS after config reload = %d, want 2048", limiter.Snapshot().BPS)
	}
}

func TestMetricsSamplerCircuitBreakerThrottleAndRestore(t *testing.T) {
	fakeStore := &fakeMetricsStore{
		MockStore: *store.NewMockStore(),
		config: store.RateLimitConfig{
			BPSLimit:               1000,
			MaxConcurrentPushes:    50,
			DeviceErrorThreshold:   0.5,
			BandwidthFullThreshold: 0.8,
			ThrottleAfterNSamples:  2,
			ThrottleRatio:          0.5,
			UpdatedAt:              time.Now(),
		},
	}
	limiter := NewRateLimiter(1000, 2000)
	cb := NewCircuitBreaker(fakeStore, limiter)
	sampler := NewMetricsSampler(fakeStore, limiter, time.Second, cb)
	start := sampler.lastSampleAt
	oldBytes := bytesServed.Swap(0)
	defer bytesServed.Store(oldBytes)

	bytesServed.Store(900)
	sampler.sample(context.Background(), start.Add(time.Second))
	waitForEvaluateIdle(t, sampler)
	bytesServed.Store(1800)
	sampler.sample(context.Background(), start.Add(2*time.Second))
	waitForBPS(t, limiter, 500)

	bytesServed.Store(2700)
	sampler.sample(context.Background(), start.Add(3*time.Second))
	waitForEvaluateIdle(t, sampler)
	if got := limiter.Snapshot().BPS; got != 500 {
		t.Fatalf("BPS after config reload tick = %d, want throttled 500", got)
	}

	bytesServed.Store(2800)
	sampler.sample(context.Background(), start.Add(4*time.Second))
	waitForEvaluateIdle(t, sampler)
	bytesServed.Store(2900)
	sampler.sample(context.Background(), start.Add(5*time.Second))
	waitForBPS(t, limiter, 1000)
}

func TestMetricsSamplerSkipsOverlappingCircuitBreakerEvaluate(t *testing.T) {
	fakeStore := &blockingEvalStore{
		MockStore: store.NewMockStore(),
		config: store.RateLimitConfig{
			BPSLimit:               1000,
			DeviceErrorThreshold:   0.5,
			BandwidthFullThreshold: 0.8,
			ThrottleAfterNSamples:  2,
			ThrottleRatio:          0.5,
			UpdatedAt:              time.Now(),
		},
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	limiter := NewRateLimiter(1000, 2000)
	cb := NewCircuitBreaker(fakeStore, limiter)
	sampler := NewMetricsSampler(fakeStore, limiter, time.Second, cb)
	start := sampler.lastSampleAt

	sampler.sample(context.Background(), start.Add(time.Second))
	select {
	case <-fakeStore.started:
	case <-time.After(time.Second):
		t.Fatal("first Evaluate did not start")
	}
	sampler.sample(context.Background(), start.Add(2*time.Second))
	if got := fakeStore.calls.Load(); got != 1 {
		t.Fatalf("GetOnlineDeviceIDs calls while first Evaluate is running = %d, want 1", got)
	}

	close(fakeStore.release)
	waitForEvaluateIdle(t, sampler)
}

func TestMetricsSamplerRunStopsOnContextCancel(t *testing.T) {
	fakeStore := &fakeMetricsStore{MockStore: *store.NewMockStore()}
	limiter := NewRateLimiter(1024, 2048)
	sampler := NewMetricsSampler(fakeStore, limiter, time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		defer close(done)
		sampler.Run(ctx)
	}()
	cancel()

	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("MetricsSampler.Run did not stop after context cancel")
	}
}

func TestMetricsEndpointExportsExpectedMetrics(t *testing.T) {
	fakeStore := &fakeMetricsStore{MockStore: *store.NewMockStore()}
	limiter := NewRateLimiter(1024, 2048)
	sampler := NewMetricsSampler(fakeStore, limiter, time.Millisecond)
	sampler.sample(context.Background(), time.Now().Add(time.Millisecond))

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rr := httptest.NewRecorder()
	promhttp.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", rr.Code)
	}

	body := rr.Body.Bytes()
	for _, metric := range []string{
		"ratelimit_bps_limit",
		"ratelimit_current_rate_bps",
		"ratelimit_active_connections",
		"ratelimit_tokens_available",
		"ratelimit_token_wait_total",
		"ratelimit_token_wait_duration_ms_total",
		"download_active_devices",
	} {
		if !bytes.Contains(body, []byte(metric)) {
			t.Fatalf("metrics body missing %s:\n%s", metric, string(body))
		}
	}
}

func waitForBPS(t *testing.T, limiter *RateLimiter, want int64) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if got := limiter.Snapshot().BPS; got == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("limiter BPS = %d, want %d", limiter.Snapshot().BPS, want)
}

func waitForEvaluateIdle(t *testing.T, sampler *MetricsSampler) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if !sampler.evaluateRunning.Load() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("CircuitBreaker Evaluate did not finish")
}

type fakeMetricsStore struct {
	store.MockStore
	mu      sync.Mutex
	samples []store.RateLimitSample
	config  store.RateLimitConfig
}

type blockingEvalStore struct {
	*store.MockStore
	config  store.RateLimitConfig
	calls   atomic.Int32
	once    sync.Once
	started chan struct{}
	release chan struct{}
}

func (f *blockingEvalStore) InsertRateLimitSample(ctx context.Context, sample store.RateLimitSample) error {
	return nil
}

func (f *blockingEvalStore) GetRateLimitConfig(ctx context.Context) (store.RateLimitConfig, error) {
	return f.config, nil
}

func (f *blockingEvalStore) PruneRateLimitSamples(ctx context.Context, before time.Time) (int64, error) {
	return 0, nil
}

func (f *blockingEvalStore) GetOnlineDeviceIDs() ([]string, error) {
	f.calls.Add(1)
	f.once.Do(func() { close(f.started) })
	<-f.release
	return nil, nil
}

func (f *fakeMetricsStore) InsertRateLimitSample(ctx context.Context, sample store.RateLimitSample) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.samples = append(f.samples, sample)
	return nil
}

func (f *fakeMetricsStore) GetRateLimitConfig(ctx context.Context) (store.RateLimitConfig, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.config.BPSLimit == 0 {
		return f.MockStore.GetRateLimitConfig(ctx)
	}
	return f.config, nil
}

func (f *fakeMetricsStore) PruneRateLimitSamples(ctx context.Context, before time.Time) (int64, error) {
	return 0, nil
}

func (f *fakeMetricsStore) sampleCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.samples)
}
