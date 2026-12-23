package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

func TestCircuitBreakerStateTransitions(t *testing.T) {
	cb := NewCircuitBreaker(store.NewMockStore(), NewRateLimiter(1000, 2000))
	cb.openDuration = 10 * time.Millisecond

	if !cb.AllowDevice("dev-1") {
		t.Fatal("closed circuit should allow device")
	}
	cb.RecordFailure("dev-1")
	if cb.DeviceState("dev-1") != CircuitOpen {
		t.Fatalf("state after failure = %s, want open", cb.DeviceState("dev-1"))
	}
	if cb.AllowDevice("dev-1") {
		t.Fatal("open circuit should reject before timeout")
	}

	time.Sleep(15 * time.Millisecond)
	if !cb.AllowDevice("dev-1") {
		t.Fatal("open circuit should allow half-open probe after timeout")
	}
	if cb.DeviceState("dev-1") != CircuitHalfOpen {
		t.Fatalf("state after timeout = %s, want half_open", cb.DeviceState("dev-1"))
	}

	cb.RecordFailure("dev-1")
	if cb.DeviceState("dev-1") != CircuitOpen {
		t.Fatalf("state after half-open failure = %s, want open", cb.DeviceState("dev-1"))
	}

	time.Sleep(15 * time.Millisecond)
	if !cb.AllowDevice("dev-1") {
		t.Fatal("re-opened circuit should allow another half-open probe after timeout")
	}
	cb.RecordSuccess("dev-1")
	if cb.DeviceState("dev-1") != CircuitClosed {
		t.Fatalf("state after half-open success = %s, want closed", cb.DeviceState("dev-1"))
	}
}

func TestCircuitBreakerEvaluateDeviceErrorRate(t *testing.T) {
	fake := &fakeCircuitStore{
		MockStore: *store.NewMockStore(),
		deviceIDs: []string{"dev-1", "dev-2"},
		errorRates: map[string]float64{
			"dev-1": 0.75,
			"dev-2": 0.10,
		},
	}
	cb := NewCircuitBreaker(fake, NewRateLimiter(1000, 2000))
	cb.Evaluate(context.Background(), store.RateLimitConfig{
		DeviceErrorThreshold:   0.5,
		BandwidthFullThreshold: 0.9,
		ThrottleAfterNSamples:  3,
		ThrottleRatio:          0.5,
		BPSLimit:               1000,
	}, RateLimiterSnapshot{BPS: 1000}, 100)

	if cb.DeviceState("dev-1") != CircuitOpen {
		t.Fatalf("dev-1 state = %s, want open", cb.DeviceState("dev-1"))
	}
	if cb.DeviceState("dev-2") != CircuitClosed {
		t.Fatalf("dev-2 state = %s, want closed", cb.DeviceState("dev-2"))
	}
}

func TestCircuitBreakerBandwidthAutoThrottle(t *testing.T) {
	limiter := NewRateLimiter(1000, 2000)
	cb := NewCircuitBreaker(&fakeCircuitStore{MockStore: *store.NewMockStore()}, limiter)
	cfg := store.RateLimitConfig{
		BPSLimit:               1000,
		DeviceErrorThreshold:   0.5,
		BandwidthFullThreshold: 0.8,
		ThrottleAfterNSamples:  2,
		ThrottleRatio:          0.5,
	}

	cb.Evaluate(context.Background(), cfg, RateLimiterSnapshot{BPS: 1000}, 900)
	if got := limiter.Snapshot().BPS; got != 1000 {
		t.Fatalf("BPS after first overloaded sample = %d, want 1000", got)
	}

	cb.Evaluate(context.Background(), cfg, RateLimiterSnapshot{BPS: 1000}, 900)
	if got := limiter.Snapshot().BPS; got != 500 {
		t.Fatalf("BPS after sustained overload = %d, want 500", got)
	}
}

func TestCircuitBreakerConcurrentAccess(t *testing.T) {
	cb := NewCircuitBreaker(store.NewMockStore(), NewRateLimiter(1000, 2000))
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cb.RecordFailure("dev-1")
			_ = cb.AllowDevice("dev-1")
			cb.RecordSuccess("dev-1")
		}()
	}
	wg.Wait()
}

type fakeCircuitStore struct {
	store.MockStore
	deviceIDs  []string
	errorRates map[string]float64
}

func (f *fakeCircuitStore) GetOnlineDeviceIDs() ([]string, error) {
	return append([]string(nil), f.deviceIDs...), nil
}

func (f *fakeCircuitStore) GetDeviceErrorRate(deviceID string, window time.Duration) (float64, error) {
	return f.errorRates[deviceID], nil
}
