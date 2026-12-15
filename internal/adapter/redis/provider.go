package redis

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/metrics"
	"github.com/chinwe/risk-platform/internal/service"
)

type Config struct {
	Runner        ScriptRunner
	Degrade       *degrade.StateMachine
	SourceTimeout time.Duration
	CacheTTL      time.Duration
	HealthWindow  int
	NowFunc       func() time.Time
}

type windowQuery struct {
	featureKey string
	bucketSec  int
	windowSec  int
}

var eventWindowQueries = map[string]windowQuery{
	"auth.login":      {featureKey: "login_fail_cnt_uid", bucketSec: 10, windowSec: 300},
	"sms.send":        {featureKey: "sms_send_cnt_phone", bucketSec: 10, windowSec: 3600},
	"video.play":      {featureKey: "ticket_issue_cnt_uid", bucketSec: 10, windowSec: 3600},
	"agent.tool_call": {featureKey: "agent_tool_call_cnt_1m", bucketSec: 10, windowSec: 60},
}

var defaultWindowQuery = windowQuery{
	featureKey: "deny_cnt_uid",
	bucketSec:  10,
	windowSec:  300,
}

type cacheEntry struct {
	values    map[string]any
	expiresAt time.Time
}

type healthSample struct {
	failed    bool
	latencyMs int64
}

type FeatureProvider struct {
	runner        ScriptRunner
	degrade       *degrade.StateMachine
	sourceTimeout time.Duration
	cacheTTL      time.Duration
	nowFunc       func() time.Time

	cacheMu sync.RWMutex
	cache   map[string]cacheEntry

	healthMu    sync.Mutex
	samples     []healthSample
	sampleHead  int
	sampleCount int

	fetchLatency  *metrics.Histogram
	hitCount      atomic.Int64
	cacheHitCount atomic.Int64
	errCount      atomic.Int64
}

func NewFeatureProvider(cfg Config) *FeatureProvider {
	timeout := cfg.SourceTimeout
	if timeout <= 0 {
		timeout = 15 * time.Millisecond
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL == 0 {
		cacheTTL = 2 * time.Second
	}
	healthWindow := cfg.HealthWindow
	if healthWindow <= 0 {
		healthWindow = 32
	}
	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &FeatureProvider{
		runner:        cfg.Runner,
		degrade:       cfg.Degrade,
		sourceTimeout: timeout,
		cacheTTL:      cacheTTL,
		nowFunc:       nowFunc,
		cache:         make(map[string]cacheEntry),
		samples:       make([]healthSample, healthWindow),
		fetchLatency:  metrics.NewHistogram(metrics.DefaultLatencyBuckets),
	}
}

func (p *FeatureProvider) Fetch(ctx context.Context, req service.DecideRequest) (map[string]any, error) {
	if p.runner == nil {
		return nil, errors.New("redis script runner not configured")
	}
	now := p.nowFunc()
	eventType := req.EventType
	if eventType == "" {
		eventType = req.Action
	}
	cacheKey := req.TenantID + "|" + req.SubjectID + "|" + eventType

	if p.cacheTTL > 0 {
		p.cacheMu.RLock()
		entry, ok := p.cache[cacheKey]
		p.cacheMu.RUnlock()
		if ok && now.Before(entry.expiresAt) {
			p.cacheHitCount.Add(1)
			return mergeFeatures(entry.values, req.Features), nil
		}
	}

	q, ok := eventWindowQueries[eventType]
	if !ok {
		q = defaultWindowQuery
	}
	redisKey := fmt.Sprintf("risk:win:%s:%s:%s", req.TenantID, req.SubjectID, q.featureKey)

	fetchCtx, cancel := context.WithTimeout(ctx, p.sourceTimeout)
	defer cancel()

	start := p.nowFunc()
	val, err := p.runner.EvalInt(fetchCtx, feature.RedisBucketedHashIncrLua, []string{redisKey}, now.Unix(), q.bucketSec, q.windowSec, 0)
	elapsed := p.nowFunc().Sub(start)
	if elapsed < 0 {
		elapsed = 0
	}
	p.fetchLatency.Observe(elapsed)
	elapsedMs := elapsed.Milliseconds()

	p.recordHealth(err != nil, elapsedMs, p.nowFunc().UnixMilli())
	if err != nil {
		p.errCount.Add(1)
		return nil, err
	}

	p.hitCount.Add(1)
	fetched := map[string]any{
		q.featureKey: val,
	}
	if p.cacheTTL > 0 {
		p.cacheMu.Lock()
		p.cache[cacheKey] = cacheEntry{
			values:    cloneFeatures(fetched),
			expiresAt: now.Add(p.cacheTTL),
		}
		p.cacheMu.Unlock()
	}

	return mergeFeatures(fetched, req.Features), nil
}

func (p *FeatureProvider) recordHealth(failed bool, latencyMs int64, nowMs int64) {
	p.healthMu.Lock()
	p.samples[p.sampleHead] = healthSample{failed: failed, latencyMs: latencyMs}
	p.sampleHead = (p.sampleHead + 1) % len(p.samples)
	if p.sampleCount < len(p.samples) {
		p.sampleCount++
	}

	var failedCount int
	latencies := make([]int64, p.sampleCount)
	for i := 0; i < p.sampleCount; i++ {
		if p.samples[i].failed {
			failedCount++
		}
		latencies[i] = p.samples[i].latencyMs
	}
	p.healthMu.Unlock()

	if p.degrade == nil {
		return
	}
	errRate := float64(failedCount) / float64(len(latencies))
	p99Ms := percentileMs(latencies, 0.99)
	p.degrade.OnSignal(!failed || errRate < 1.0, errRate, p99Ms, nowMs)
}

func (p *FeatureProvider) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_feature_fetch_total Total feature fetches by source and outcome\n")
	b.WriteString("# TYPE risk_feature_fetch_total counter\n")
	fmt.Fprintf(&b, "risk_feature_fetch_total{source=\"redis\",outcome=\"hit\"} %d\n", p.hitCount.Load())
	fmt.Fprintf(&b, "risk_feature_fetch_total{source=\"redis\",outcome=\"cache_hit\"} %d\n", p.cacheHitCount.Load())
	fmt.Fprintf(&b, "risk_feature_fetch_total{source=\"redis\",outcome=\"error\"} %d\n", p.errCount.Load())
	b.WriteString(p.fetchLatency.Render("risk_feature_fetch_duration_seconds", "Latency distribution of live Redis feature fetches in seconds"))
	return b.String()
}

func percentileMs(values []int64, p float64) int64 {
	if len(values) == 0 {
		return 0
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	idx := int(math.Ceil(p*float64(len(values)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(values) {
		idx = len(values) - 1
	}
	return values[idx]
}

func cloneFeatures(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func mergeFeatures(base, overrides map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(overrides))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range overrides {
		out[k] = v
	}
	return out
}
