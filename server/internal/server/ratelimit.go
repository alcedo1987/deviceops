// ============================================================
// ratelimit.go - 令牌桶限流
// ============================================================

package server

import (
	"sync"
	"sync/atomic"
	"time"
)

// RateLimiterSnapshot - 限流器当前观测快照
type RateLimiterSnapshot struct {
	BPS         int64
	Burst       int64
	Tokens      int64
	WaitCount   int64
	WaitTotalMs int64
}

// RateLimiter - 令牌桶限流器（全局 15Mbps）
type RateLimiter struct {
	mu          sync.Mutex
	bps         int64 // 字节每秒
	burst       int64 // 令牌桶容量（字节）
	tokens      int64 // 当前令牌数
	lastTick    time.Time
	waitCount   atomic.Int64
	waitTotalMs atomic.Int64
}

var (
	globalLimiter *RateLimiter
	limiterOnce   sync.Once
)

// NewRateLimiter - 创建限流器
// bps: 字节每秒（例如 15Mbps = 15*1024*1024/8 ≈ 1966080 bytes/s）
// burst: 令牌桶容量（字节）
func NewRateLimiter(bps int64, burst int64) *RateLimiter {
	if burst <= 0 {
		burst = bps * 2
	}
	return &RateLimiter{
		bps:      bps,
		burst:    burst,
		tokens:   burst,
		lastTick: time.Now(),
	}
}

// GetGlobalLimiter - 获取全局限流器（15Mbps）
func GetGlobalLimiter() *RateLimiter {
	limiterOnce.Do(func() {
		// 15 Mbps = 15 * 1024 * 1024 / 8 = 1,966,080 bytes/s
		// burst = 2秒流量作为突发容量
		bps := int64(15 * 1024 * 1024 / 8)
		burst := bps * 2
		globalLimiter = NewRateLimiter(bps, burst)
	})
	return globalLimiter
}

// SetBPS - 更新限速值，并按 2 秒流量重建 burst
func (r *RateLimiter) SetBPS(bps int64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if bps <= 0 {
		return
	}
	r.bps = bps
	r.burst = bps * 2
	if r.tokens > r.burst {
		r.tokens = r.burst
	}
}

// Snapshot - 返回限流器当前观测快照
func (r *RateLimiter) Snapshot() RateLimiterSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.refillLocked(time.Now())
	return RateLimiterSnapshot{
		BPS:         r.bps,
		Burst:       r.burst,
		Tokens:      r.tokens,
		WaitCount:   r.waitCount.Load(),
		WaitTotalMs: r.waitTotalMs.Load(),
	}
}

// Allow - 检查是否允许 n 字节通过
func (r *RateLimiter) Allow(n int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.refillLocked(time.Now())

	if r.tokens >= n {
		r.tokens -= n
		return true
	}
	return false
}

func (r *RateLimiter) refillLocked(now time.Time) {
	elapsed := now.Sub(r.lastTick).Seconds()
	r.lastTick = now

	// 补充令牌
	r.tokens += int64(float64(r.bps) * elapsed)
	if r.tokens > r.burst {
		r.tokens = r.burst
	}
}

// WaitFor - 等待直到允许 n 字节通过
func (r *RateLimiter) WaitFor(n int64) {
	start := time.Now()
	defer func() {
		r.waitCount.Add(1)
		r.waitTotalMs.Add(time.Since(start).Milliseconds())
	}()

	for !r.Allow(n) {
		time.Sleep(10 * time.Millisecond)
	}
}
