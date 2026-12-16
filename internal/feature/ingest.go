package feature

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/chinwe/risk-platform/internal/metrics"
)

var (
	ErrInvalidEvent      = errors.New("invalid ingest event")
	ErrIngestSaturated   = errors.New("event ingest saturated")
	ErrIngestUnavailable = errors.New("event ingest backend unavailable")
)

const (
	maxIngestDelta         = 1000
	maxDistinctMemberBytes = 512
)

type IngestEvent struct {
	EventID        string `json:"eventId"`
	TenantID       string `json:"tenantId"`
	SubjectID      string `json:"subjectId"`
	EventType      string `json:"eventType"`
	Delta          int64  `json:"delta,omitempty"`
	OccurredAt     int64  `json:"occurredAt,omitempty"`
	DistinctGroup  string `json:"distinctGroup,omitempty"`
	DistinctMember string `json:"distinctMember,omitempty"`
}

type IngestResult struct {
	EventID            string `json:"eventId"`
	FeatureKey         string `json:"featureKey"`
	WindowSec          int    `json:"windowSec"`
	CurrentCount       int64  `json:"currentCount"`
	DistinctFeatureKey string `json:"distinctFeatureKey,omitempty"`
	DistinctCount      int64  `json:"distinctCount,omitempty"`
	Duplicate          bool   `json:"duplicate"`
}

func ValidateIngestEvent(ev IngestEvent) (IngestEvent, error) {
	ev.EventID = strings.TrimSpace(ev.EventID)
	ev.TenantID = strings.TrimSpace(ev.TenantID)
	ev.SubjectID = strings.TrimSpace(ev.SubjectID)
	ev.EventType = strings.TrimSpace(ev.EventType)
	ev.DistinctGroup = strings.TrimSpace(ev.DistinctGroup)
	ev.DistinctMember = strings.TrimSpace(ev.DistinctMember)

	if ev.EventID == "" {
		return IngestEvent{}, fmt.Errorf("%w: eventId is required", ErrInvalidEvent)
	}
	if ev.TenantID == "" {
		return IngestEvent{}, fmt.Errorf("%w: tenantId is required", ErrInvalidEvent)
	}
	if ev.SubjectID == "" {
		return IngestEvent{}, fmt.Errorf("%w: subjectId is required", ErrInvalidEvent)
	}
	if ev.EventType == "" {
		return IngestEvent{}, fmt.Errorf("%w: eventType is required", ErrInvalidEvent)
	}
	if hasUnsafeKeyChar(ev.TenantID) {
		return IngestEvent{}, fmt.Errorf("%w: tenantId contains forbidden delimiter or whitespace", ErrInvalidEvent)
	}
	if hasUnsafeKeyChar(ev.SubjectID) {
		return IngestEvent{}, fmt.Errorf("%w: subjectId contains forbidden delimiter or whitespace", ErrInvalidEvent)
	}
	if ev.DistinctGroup != "" && hasUnsafeKeyChar(ev.DistinctGroup) {
		return IngestEvent{}, fmt.Errorf("%w: distinctGroup contains forbidden delimiter or whitespace", ErrInvalidEvent)
	}
	if len(ev.DistinctMember) > maxDistinctMemberBytes {
		return IngestEvent{}, fmt.Errorf("%w: distinctMember exceeds max length %d", ErrInvalidEvent, maxDistinctMemberBytes)
	}
	if ev.Delta == 0 {
		ev.Delta = 1
	}
	if ev.Delta < 0 || ev.Delta > maxIngestDelta {
		return IngestEvent{}, fmt.Errorf("%w: delta must be in [1, %d]", ErrInvalidEvent, maxIngestDelta)
	}
	if ev.OccurredAt < 0 {
		return IngestEvent{}, fmt.Errorf("%w: occurredAt must be non-negative", ErrInvalidEvent)
	}
	return ev, nil
}

func hasUnsafeKeyChar(s string) bool {
	for _, r := range s {
		if r == ':' || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

type CounterBackend interface {
	Increment(ctx context.Context, key string, spec WindowSpec, nowSec int64, delta int64) (int64, error)
}

type HLLBackend interface {
	AddHLL(ctx context.Context, keys []string, member string, ttlSec int, nowSec int64) (int64, error)
}

type CacheInvalidator interface {
	Invalidate(tenantID, subjectID, eventType string)
}

type IdempotencyStore interface {
	Claim(ctx context.Context, tenant, eventID string, ttl time.Duration) (claimed bool, err error)
}

type IngestorConfig struct {
	Backend            CounterBackend
	HLL                HLLBackend
	Invalidator        CacheInvalidator
	IdempotencyStore   IdempotencyStore
	MaxInFlight        int
	WriteTimeout       time.Duration
	IdempotencyTTL     time.Duration
	MaxIdempotencyKeys int
	NowFunc            func() time.Time
}

type idempotencyEntry struct {
	result    IngestResult
	expiresAt time.Time
	seq       uint64
}

type Ingestor struct {
	backend      CounterBackend
	hll          HLLBackend
	invalidator  CacheInvalidator
	idempStore   IdempotencyStore
	sem          chan struct{}
	writeTimeout time.Duration
	idempTTL     time.Duration
	maxIdempKeys int
	nowFunc      func() time.Time

	idempMu  sync.Mutex
	idemp    map[string]idempotencyEntry
	idempSeq uint64

	accepted  atomic.Int64
	duplicate atomic.Int64
	invalid   atomic.Int64
	saturated atomic.Int64
	errCount  atomic.Int64
	duration  *metrics.Histogram
}

func NewIngestor(cfg IngestorConfig) *Ingestor {
	maxInFlight := cfg.MaxInFlight
	if maxInFlight <= 0 {
		maxInFlight = 64
	}
	writeTimeout := cfg.WriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = 50 * time.Millisecond
	}
	idempTTL := cfg.IdempotencyTTL
	if idempTTL <= 0 {
		idempTTL = 10 * time.Minute
	}
	maxIdempKeys := cfg.MaxIdempotencyKeys
	if maxIdempKeys <= 0 {
		maxIdempKeys = 10000
	}
	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Ingestor{
		backend:      cfg.Backend,
		hll:          cfg.HLL,
		invalidator:  cfg.Invalidator,
		idempStore:   cfg.IdempotencyStore,
		sem:          make(chan struct{}, maxInFlight),
		writeTimeout: writeTimeout,
		idempTTL:     idempTTL,
		maxIdempKeys: maxIdempKeys,
		nowFunc:      nowFunc,
		idemp:        make(map[string]idempotencyEntry),
		duration:     metrics.NewHistogram(metrics.DefaultLatencyBuckets),
	}
}

func (g *Ingestor) SetIdempotencyStore(store IdempotencyStore) {
	if g == nil {
		return
	}
	g.idempStore = store
}

func (g *Ingestor) Ingest(ctx context.Context, raw IngestEvent) (IngestResult, error) {
	ev, err := ValidateIngestEvent(raw)
	if err != nil {
		g.invalid.Add(1)
		return IngestResult{}, err
	}

	now := g.nowFunc()
	idempKey := ev.TenantID + "|" + ev.EventID

	if cached, ok := g.lookupIdempotent(idempKey, now); ok {
		g.duplicate.Add(1)
		return cached, nil
	}

	select {
	case g.sem <- struct{}{}:
		defer func() { <-g.sem }()
	default:
		g.saturated.Add(1)
		return IngestResult{}, ErrIngestSaturated
	}

	now = g.nowFunc()
	if cached, ok := g.lookupIdempotent(idempKey, now); ok {
		g.duplicate.Add(1)
		return cached, nil
	}

	if g.idempStore != nil {
		claimCtx, claimCancel := context.WithTimeout(ctx, g.writeTimeout)
		claimed, claimErr := g.idempStore.Claim(claimCtx, ev.TenantID, ev.EventID, g.idempTTL)
		claimCancel()
		if claimErr == nil && !claimed {
			spec := LookupWindowSpec(ev.EventType)
			g.duplicate.Add(1)
			return IngestResult{
				EventID:    ev.EventID,
				FeatureKey: spec.FeatureKey,
				WindowSec:  spec.WindowSec,
				Duplicate:  true,
			}, nil
		}
	}

	if g.backend == nil {
		g.errCount.Add(1)
		return IngestResult{}, ErrIngestUnavailable
	}

	spec := LookupWindowSpec(ev.EventType)
	key := WindowKey(ev.TenantID, ev.SubjectID, spec.FeatureKey)
	nowSec := now.Unix()
	if ev.OccurredAt > 0 {
		nowSec = ev.OccurredAt
	}

	writeCtx, cancel := context.WithTimeout(ctx, g.writeTimeout)
	defer cancel()

	start := g.nowFunc()
	count, err := g.backend.Increment(writeCtx, key, spec, nowSec, ev.Delta)
	elapsed := g.nowFunc().Sub(start)
	if elapsed < 0 {
		elapsed = 0
	}
	g.duration.Observe(elapsed)

	if err != nil {
		g.errCount.Add(1)
		return IngestResult{}, fmt.Errorf("%w: %v", ErrIngestUnavailable, err)
	}

	var distinctFeatureKey string
	var distinctCount int64
	var hllGroup string
	if ev.DistinctMember != "" && g.hll != nil {
		if hllSpec, ok := LookupHLLSpec(ev.EventType); ok {
			hllGroup = ev.DistinctGroup
			if hllGroup == "" {
				hllGroup = ev.SubjectID
			}
			hllKeys := HLLBucketKeys(ev.TenantID, hllGroup, hllSpec.FeatureKey, hllSpec, nowSec)
			ttlSec := hllSpec.WindowSec + hllSpec.BucketSec*2
			cnt, hllErr := g.hll.AddHLL(writeCtx, hllKeys, ev.DistinctMember, ttlSec, nowSec)
			if hllErr != nil {
				g.errCount.Add(1)
				return IngestResult{}, fmt.Errorf("%w: %v", ErrIngestUnavailable, hllErr)
			}
			distinctFeatureKey = hllSpec.FeatureKey
			distinctCount = cnt
		}
	}

	if g.invalidator != nil {
		g.invalidator.Invalidate(ev.TenantID, ev.SubjectID, ev.EventType)
		if hllGroup != "" && hllGroup != ev.SubjectID {
			g.invalidator.Invalidate(ev.TenantID, hllGroup, ev.EventType)
		}
	}

	res := IngestResult{
		EventID:            ev.EventID,
		FeatureKey:         spec.FeatureKey,
		WindowSec:          spec.WindowSec,
		CurrentCount:       count,
		DistinctFeatureKey: distinctFeatureKey,
		DistinctCount:      distinctCount,
		Duplicate:          false,
	}
	g.recordIdempotent(idempKey, res, g.nowFunc())
	g.accepted.Add(1)
	return res, nil
}

func (g *Ingestor) lookupIdempotent(key string, now time.Time) (IngestResult, bool) {
	g.idempMu.Lock()
	defer g.idempMu.Unlock()
	entry, ok := g.idemp[key]
	if !ok {
		return IngestResult{}, false
	}
	if !now.Before(entry.expiresAt) {
		delete(g.idemp, key)
		return IngestResult{}, false
	}
	res := entry.result
	res.Duplicate = true
	return res, true
}

func (g *Ingestor) recordIdempotent(key string, res IngestResult, now time.Time) {
	g.idempMu.Lock()
	defer g.idempMu.Unlock()

	if _, exists := g.idemp[key]; !exists && len(g.idemp) >= g.maxIdempKeys {
		for k, entry := range g.idemp {
			if !now.Before(entry.expiresAt) {
				delete(g.idemp, k)
			}
		}
		if len(g.idemp) >= g.maxIdempKeys {
			var oldestKey string
			var oldestSeq uint64
			first := true
			for k, entry := range g.idemp {
				if first || entry.seq < oldestSeq {
					oldestKey = k
					oldestSeq = entry.seq
					first = false
				}
			}
			if !first {
				delete(g.idemp, oldestKey)
			}
		}
	}

	g.idempSeq++
	g.idemp[key] = idempotencyEntry{
		result:    res,
		expiresAt: now.Add(g.idempTTL),
		seq:       g.idempSeq,
	}
}

func (g *Ingestor) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_event_ingest_total Total event ingest requests by outcome\n")
	b.WriteString("# TYPE risk_event_ingest_total counter\n")
	fmt.Fprintf(&b, "risk_event_ingest_total{outcome=\"accepted\"} %d\n", g.accepted.Load())
	fmt.Fprintf(&b, "risk_event_ingest_total{outcome=\"duplicate\"} %d\n", g.duplicate.Load())
	fmt.Fprintf(&b, "risk_event_ingest_total{outcome=\"invalid\"} %d\n", g.invalid.Load())
	fmt.Fprintf(&b, "risk_event_ingest_total{outcome=\"saturated\"} %d\n", g.saturated.Load())
	fmt.Fprintf(&b, "risk_event_ingest_total{outcome=\"error\"} %d\n", g.errCount.Load())
	b.WriteString(g.duration.Render("risk_event_ingest_duration_seconds", "Latency distribution of event ingest backend writes in seconds"))
	return b.String()
}
