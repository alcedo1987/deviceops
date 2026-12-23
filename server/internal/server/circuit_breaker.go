package server

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
)

type CircuitState string

const (
	CircuitClosed   CircuitState = "closed"
	CircuitOpen     CircuitState = "open"
	CircuitHalfOpen CircuitState = "half_open"

	defaultCircuitOpenDuration = time.Minute
	defaultDeviceErrorWindow   = 5 * time.Minute
)

type circuitDeviceState struct {
	state     CircuitState
	openedAt  time.Time
	updatedAt time.Time
}

type CircuitBreaker struct {
	mu                         sync.Mutex
	store                      store.Store
	limiter                    *RateLimiter
	deviceStates               map[string]circuitDeviceState
	openDuration               time.Duration
	deviceErrorWindow          time.Duration
	bandwidthOverLimitSamples  int
	bandwidthUnderLimitSamples int
}

func NewCircuitBreaker(s store.Store, limiter *RateLimiter) *CircuitBreaker {
	return &CircuitBreaker{
		store:             s,
		limiter:           limiter,
		deviceStates:      make(map[string]circuitDeviceState),
		openDuration:      defaultCircuitOpenDuration,
		deviceErrorWindow: defaultDeviceErrorWindow,
	}
}

func (cb *CircuitBreaker) Evaluate(ctx context.Context, cfg store.RateLimitConfig, snapshot RateLimiterSnapshot, currentRateBPS float64) {
	if cb == nil {
		return
	}
	cfg = normalizeCircuitConfig(cfg)
	cb.evaluateDeviceErrors(ctx, cfg)
	cb.evaluateBandwidth(cfg, snapshot, currentRateBPS)
}

func (cb *CircuitBreaker) AllowDevice(deviceID string) bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	state := cb.deviceStates[deviceID]
	if state.state == "" || state.state == CircuitClosed {
		return true
	}
	if state.state == CircuitOpen && time.Since(state.openedAt) >= cb.openDuration {
		state.state = CircuitHalfOpen
		state.updatedAt = time.Now()
		cb.deviceStates[deviceID] = state
		return true
	}
	return state.state == CircuitHalfOpen
}

func (cb *CircuitBreaker) RecordSuccess(deviceID string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.deviceStates[deviceID] = circuitDeviceState{state: CircuitClosed, updatedAt: time.Now()}
}

func (cb *CircuitBreaker) RecordFailure(deviceID string) {
	cb.openDevice(deviceID)
}

func (cb *CircuitBreaker) DeviceState(deviceID string) CircuitState {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	state := cb.deviceStates[deviceID]
	if state.state == "" {
		return CircuitClosed
	}
	return state.state
}

func (cb *CircuitBreaker) openDevice(deviceID string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	now := time.Now()
	cb.deviceStates[deviceID] = circuitDeviceState{state: CircuitOpen, openedAt: now, updatedAt: now}
}

func (cb *CircuitBreaker) closeDevice(deviceID string) {
	cb.mu.Lock()
	defer cb.mu.Unlock()
	cb.deviceStates[deviceID] = circuitDeviceState{state: CircuitClosed, updatedAt: time.Now()}
}

func (cb *CircuitBreaker) evaluateDeviceErrors(ctx context.Context, cfg store.RateLimitConfig) {
	if cfg.DeviceErrorThreshold <= 0 {
		return
	}
	deviceIDs, err := cb.store.GetOnlineDeviceIDs()
	if err != nil {
		log.Printf("[CircuitBreaker] 获取在线设备失败: %v", err)
		return
	}
	for _, deviceID := range deviceIDs {
		select {
		case <-ctx.Done():
			return
		default:
		}
		rate, err := cb.store.GetDeviceErrorRate(deviceID, cb.deviceErrorWindow)
		if err != nil {
			log.Printf("[CircuitBreaker] 获取设备错误率失败 device=%s: %v", deviceID, err)
			continue
		}
		if rate > cfg.DeviceErrorThreshold {
			cb.openDevice(deviceID)
			continue
		}
		if cb.AllowDevice(deviceID) && cb.DeviceState(deviceID) == CircuitHalfOpen {
			cb.closeDevice(deviceID)
		}
	}
}

func (cb *CircuitBreaker) evaluateBandwidth(cfg store.RateLimitConfig, snapshot RateLimiterSnapshot, currentRateBPS float64) {
	limit := cfg.BPSLimit
	if limit <= 0 {
		limit = snapshot.BPS
	}
	if limit <= 0 || cfg.BandwidthFullThreshold <= 0 {
		return
	}

	ratio := currentRateBPS / float64(limit)
	cb.mu.Lock()
	defer cb.mu.Unlock()
	if ratio < cfg.BandwidthFullThreshold {
		cb.bandwidthOverLimitSamples = 0
		if cb.limiter != nil && snapshot.BPS < limit {
			cb.bandwidthUnderLimitSamples++
			if cb.bandwidthUnderLimitSamples >= cfg.ThrottleAfterNSamples {
				cb.bandwidthUnderLimitSamples = 0
				cb.limiter.SetBPS(limit)
			}
		}
		return
	}
	cb.bandwidthUnderLimitSamples = 0
	cb.bandwidthOverLimitSamples++
	if cb.bandwidthOverLimitSamples < cfg.ThrottleAfterNSamples {
		return
	}
	cb.bandwidthOverLimitSamples = 0
	nextLimit := int64(float64(limit) * cfg.ThrottleRatio)
	if nextLimit > 0 && cb.limiter != nil {
		cb.limiter.SetBPS(nextLimit)
	}
}

func normalizeCircuitConfig(cfg store.RateLimitConfig) store.RateLimitConfig {
	if cfg.DeviceErrorThreshold <= 0 {
		cfg.DeviceErrorThreshold = 0.5
	}
	if cfg.BandwidthFullThreshold <= 0 {
		cfg.BandwidthFullThreshold = 0.9
	}
	if cfg.ThrottleAfterNSamples <= 0 {
		cfg.ThrottleAfterNSamples = 3
	}
	if cfg.ThrottleRatio <= 0 || cfg.ThrottleRatio >= 1 {
		cfg.ThrottleRatio = 0.5
	}
	return cfg
}
