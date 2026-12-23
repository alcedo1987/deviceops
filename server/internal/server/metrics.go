package server

import (
	"context"
	"log"
	"sync/atomic"
	"time"

	"github.com/QF1987/terminal-agent-go/internal/store"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const (
	defaultMetricsSampleInterval = 5 * time.Second
	rateLimitSampleRetention     = 30 * 24 * time.Hour
	rateLimitPruneEvery          = 720
)

var (
	ratelimitBPSLimit = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ratelimit_bps_limit",
		Help: "Current effective rate limit in bytes per second.",
	})
	ratelimitCurrentRateBPS = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ratelimit_current_rate_bps",
		Help: "Measured outbound file download rate in bytes per second.",
	})
	ratelimitActiveConnections = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ratelimit_active_connections",
		Help: "Active HTTP file download connections.",
	})
	ratelimitTokensAvailable = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "ratelimit_tokens_available",
		Help: "Current available tokens in the rate limiter bucket.",
	})
	ratelimitTokenWaitTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ratelimit_token_wait_total",
		Help: "Total number of rate limiter WaitFor calls.",
	})
	ratelimitTokenWaitDurationMsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "ratelimit_token_wait_duration_ms_total",
		Help: "Total milliseconds spent waiting for rate limiter tokens.",
	})
	downloadActiveDevices = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "download_active_devices",
		Help: "Active downloading devices grouped by task and batch.",
	}, []string{"task_id", "batch_id"})
	releaseCompletionPathUnspecifiedTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "release_completion_path_unspecified_total",
		Help: "Total release status reports with COMPLETION_PATH_UNSPECIFIED.",
	})
	p2pCompletionsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "p2p_completions_total",
		Help: "Total completed release downloads grouped by completion path. Seed prefetch batches are excluded by caller.",
	}, []string{"path"})
	p2pSavedBytesEstimateTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "p2p_saved_bytes_estimate_total",
		Help: "Estimated bytes saved by P2P_PRIMARY completions. This is an upper-bound estimate until peer_bytes is reported.",
	})

	// 蜂窝守门(ADR-20260612-01 D3):蜂窝期间 P2P 上传字节(server 启动以来累计;应恒 0)。
	// ADR 原文写 gauge,实现取 counter:增量天然单调,counter 是 Prometheus 习惯用法(偏差已记 handoff)。
	p2pCellularUploadBytesTotal = promauto.NewCounter(prometheus.CounterOpts{
		Name: "p2p_cellular_upload_bytes_total",
		Help: "蜂窝期间 P2P 做种上传字节累计(守门指标,正常应恒为 0)",
	})
	releaseCompletionPathUnspecifiedReports atomic.Int64
)

// MetricsSampler 周期采样限流器状态，并双写 Prometheus 与 Store。
type MetricsSampler struct {
	store           store.Store
	limiter         *RateLimiter
	interval        time.Duration
	lastBytesServed int64
	lastSampleAt    time.Time
	lastWaitCount   int64
	lastWaitTotalMs int64
	lastConfigBPS   int64
	evaluateRunning atomic.Bool
	round           int64
	cb              *CircuitBreaker
}

func NewMetricsSampler(s store.Store, limiter *RateLimiter, interval time.Duration, breakers ...*CircuitBreaker) *MetricsSampler {
	if interval <= 0 {
		interval = defaultMetricsSampleInterval
	}
	var cb *CircuitBreaker
	if len(breakers) > 0 {
		cb = breakers[0]
	}
	return &MetricsSampler{
		store:        s,
		limiter:      limiter,
		interval:     interval,
		lastSampleAt: time.Now(),
		cb:           cb,
	}
}

func (s *MetricsSampler) Run(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.sample(ctx, now)
		}
	}
}

func (s *MetricsSampler) sample(ctx context.Context, now time.Time) {
	snapshot := s.limiter.Snapshot()
	currentBytes := bytesServed.Load()
	elapsed := now.Sub(s.lastSampleAt).Seconds()
	if elapsed <= 0 {
		elapsed = s.interval.Seconds()
	}
	currentRate := float64(currentBytes-s.lastBytesServed) / elapsed
	active := int(activeDownloads.Load())

	s.updatePrometheus(snapshot, currentRate, active)

	if err := s.store.InsertRateLimitSample(ctx, store.RateLimitSample{
		SampleTime:        now,
		BPSLimit:          snapshot.BPS,
		CurrentRateBPS:    currentRate,
		ActiveConnections: active,
		TokenWaitCount:    snapshot.WaitCount,
		TokenWaitTotalMs:  snapshot.WaitTotalMs,
		TokensAvailable:   snapshot.Tokens,
	}); err != nil {
		log.Printf("[MetricsSampler] 写入限流采样失败: %v", err)
	}

	if cfg, err := s.store.GetRateLimitConfig(ctx); err == nil {
		if cfg.BPSLimit > 0 && cfg.BPSLimit != s.lastConfigBPS {
			s.limiter.SetBPS(cfg.BPSLimit)
			ratelimitBPSLimit.Set(float64(cfg.BPSLimit))
			s.lastConfigBPS = cfg.BPSLimit
		}
		if s.cb != nil && s.evaluateRunning.CompareAndSwap(false, true) {
			go func() {
				defer s.evaluateRunning.Store(false)
				s.cb.Evaluate(ctx, cfg, snapshot, currentRate)
			}()
		}
	} else {
		log.Printf("[MetricsSampler] 读取限流配置失败: %v", err)
	}

	s.round++
	if s.round%rateLimitPruneEvery == 0 {
		before := now.Add(-rateLimitSampleRetention)
		if _, err := s.store.PruneRateLimitSamples(ctx, before); err != nil {
			log.Printf("[MetricsSampler] 清理限流采样失败: %v", err)
		}
	}

	s.lastBytesServed = currentBytes
	s.lastSampleAt = now
}

func (s *MetricsSampler) updatePrometheus(snapshot RateLimiterSnapshot, currentRate float64, active int) {
	ratelimitBPSLimit.Set(float64(snapshot.BPS))
	ratelimitCurrentRateBPS.Set(currentRate)
	ratelimitActiveConnections.Set(float64(active))
	ratelimitTokensAvailable.Set(float64(snapshot.Tokens))
	addCounterDelta(ratelimitTokenWaitTotal, &s.lastWaitCount, snapshot.WaitCount)
	addCounterDelta(ratelimitTokenWaitDurationMsTotal, &s.lastWaitTotalMs, snapshot.WaitTotalMs)
}

func addCounterDelta(counter prometheus.Counter, previous *int64, current int64) {
	delta := current - atomic.LoadInt64(previous)
	if delta > 0 {
		counter.Add(float64(delta))
		atomic.StoreInt64(previous, current)
	}
}

func recordUnspecifiedCompletionPath(deviceID, batchID, status string) {
	total := releaseCompletionPathUnspecifiedReports.Add(1)
	releaseCompletionPathUnspecifiedTotal.Inc()
	log.Printf("[ReleaseStatus] completion_path UNSPECIFIED observed: device=%s batch=%s status=%s total=%d",
		deviceID, batchID, status, total)
}

// recordCellularUploadDelta:蜂窝桶增量计入守门 counter(<=0 忽略)。
func recordCellularUploadDelta(delta int64) {
	if delta > 0 {
		p2pCellularUploadBytesTotal.Add(float64(delta))
	}
}

func recordP2PCompletion(path string, downloadedBytes int64, isSeedBatch bool) {
	if isSeedBatch {
		return
	}
	normalized := store.NormalizeP2PCompletionPathLabel(path)
	if normalized == "" {
		return
	}
	p2pCompletionsTotal.WithLabelValues(normalized).Inc()
	if normalized == "p2p_primary" && downloadedBytes > 0 {
		p2pSavedBytesEstimateTotal.Add(float64(downloadedBytes))
	}
}
