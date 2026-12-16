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

	"github.com/chinwe/risk-platform/internal/agentgov"
	"github.com/chinwe/risk-platform/internal/dbsc"
	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/devicefp"
	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/metrics"
	"github.com/chinwe/risk-platform/internal/regfunnel"
	"github.com/chinwe/risk-platform/internal/service"
	"github.com/chinwe/risk-platform/internal/spaceguard"
	"github.com/chinwe/risk-platform/internal/ssf"
)

type Config struct {
	Runner        ScriptRunner
	Degrade       *degrade.StateMachine
	SSFSignals    ssf.SignalStore
	DBSCStore     dbsc.Store
	AgentGov      *agentgov.Governor
	RegFunnel     *regfunnel.Manager
	DeviceFP      *devicefp.Manager
	SpaceGuard    *spaceguard.Manager
	SourceTimeout time.Duration
	CacheTTL      time.Duration
	HealthWindow  int
	NowFunc       func() time.Time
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
	ssfSignals    ssf.SignalStore
	dbscStore     dbsc.Store
	agentGov      *agentgov.Governor
	regFunnel     *regfunnel.Manager
	deviceFP      *devicefp.Manager
	spaceGuard    *spaceguard.Manager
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
		ssfSignals:    cfg.SSFSignals,
		dbscStore:     cfg.DBSCStore,
		agentGov:      cfg.AgentGov,
		regFunnel:     cfg.RegFunnel,
		deviceFP:      cfg.DeviceFP,
		spaceGuard:    cfg.SpaceGuard,
		sourceTimeout: timeout,
		cacheTTL:      cacheTTL,
		nowFunc:       nowFunc,
		cache:         make(map[string]cacheEntry),
		samples:       make([]healthSample, healthWindow),
		fetchLatency:  metrics.NewHistogram(metrics.DefaultLatencyBuckets),
	}
}

func (p *FeatureProvider) SetSSFSignalStore(store ssf.SignalStore) {
	if p == nil {
		return
	}
	p.ssfSignals = store
}

func (p *FeatureProvider) SetDBSCStore(store dbsc.Store) {
	if p == nil {
		return
	}
	p.dbscStore = store
}

func (p *FeatureProvider) SetAgentGovernor(gov *agentgov.Governor) {
	if p == nil {
		return
	}
	p.agentGov = gov
}

func (p *FeatureProvider) SetRegFunnel(mgr *regfunnel.Manager) {
	if p == nil {
		return
	}
	p.regFunnel = mgr
}

func (p *FeatureProvider) SetDeviceFP(mgr *devicefp.Manager) {
	if p == nil {
		return
	}
	p.deviceFP = mgr
}

func (p *FeatureProvider) SetSpaceGuard(mgr *spaceguard.Manager) {
	if p == nil {
		return
	}
	p.spaceGuard = mgr
}

func (p *FeatureProvider) Invalidate(tenantID, subjectID, eventType string) {
	if p == nil {
		return
	}
	subjPrefix := tenantID + "|" + subjectID + "|" + eventType + "|"
	tenantPrefix := tenantID + "|"
	groupSuffix := "|" + eventType + "|" + subjectID
	groupToken := groupSuffix + "|"
	p.cacheMu.Lock()
	for k := range p.cache {
		if strings.HasPrefix(k, subjPrefix) || (strings.HasPrefix(k, tenantPrefix) && (strings.Contains(k, groupToken) || strings.HasSuffix(k, groupSuffix))) {
			delete(p.cache, k)
		}
	}
	p.cacheMu.Unlock()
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

	hllSpec, hasHLLSpec := feature.LookupHLLSpec(eventType)
	var hllGroup string
	if hasHLLSpec {
		hllGroup = feature.ResolveHLLGroup(hllSpec, req.Payload)
		if hllGroup == "" && eventType == "video.live_view" {
			hllGroup = strings.TrimSpace(req.SubjectID)
		}
	}
	sessionID := service.ResolveSessionID(req)
	cacheKey := req.TenantID + "|" + req.SubjectID + "|" + eventType + "|" + hllGroup + "|" + sessionID

	if p.cacheTTL > 0 {
		p.cacheMu.RLock()
		entry, ok := p.cache[cacheKey]
		p.cacheMu.RUnlock()
		if ok && now.Before(entry.expiresAt) {
			p.cacheHitCount.Add(1)
			base := cloneFeatures(entry.values)
			if err := p.applySSF(ctx, req, now.Unix(), base); err != nil {
				return nil, err
			}
			if err := p.applyDBSC(ctx, req, sessionID, now.Unix(), base); err != nil {
				return nil, err
			}
			if eventType == "agent.tool_call" && p.agentGov != nil {
				assessCtx, assessCancel := context.WithTimeout(ctx, p.sourceTimeout)
				depth, escalated, approved, assessErr := p.agentGov.AssessToolCall(assessCtx, req.TenantID, req.SubjectID, req.Payload)
				assessCancel()
				if assessErr != nil {
					return nil, assessErr
				}
				base["agent_delegation_depth"] = depth
				base["agent_scope_escalated"] = escalated
				base["agent_hitl_approved"] = approved
			}
			if err := p.applyRegFunnel(ctx, eventType, req, base); err != nil {
				return nil, err
			}
			if err := p.applyDeviceFP(ctx, req, base); err != nil {
				return nil, err
			}
			if err := p.applySpaceGuard(ctx, eventType, req, base); err != nil {
				return nil, err
			}
			return mergeFeatures(base, req.Features), nil
		}
	}

	spec := feature.LookupWindowSpec(eventType)
	redisKey := feature.WindowKey(req.TenantID, req.SubjectID, spec.FeatureKey)

	fetchCtx, cancel := context.WithTimeout(ctx, p.sourceTimeout)
	defer cancel()

	start := p.nowFunc()
	val, err := p.runner.EvalInt(fetchCtx, feature.RedisBucketedHashIncrLua, []string{redisKey}, now.Unix(), spec.BucketSec, spec.WindowSec, 0)
	var hllVal int64
	if err == nil && hasHLLSpec && hllGroup != "" {
		hllKeys := feature.HLLBucketKeys(req.TenantID, hllGroup, hllSpec.FeatureKey, hllSpec, now.Unix())
		hllVal, err = p.runner.EvalInt(fetchCtx, feature.RedisHLLWindowCountLua, hllKeys)
	}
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
		spec.FeatureKey: val,
	}
	if hasHLLSpec && hllGroup != "" {
		fetched[hllSpec.FeatureKey] = hllVal
	}
	if p.cacheTTL > 0 {
		p.cacheMu.Lock()
		p.cache[cacheKey] = cacheEntry{
			values:    cloneFeatures(fetched),
			expiresAt: now.Add(p.cacheTTL),
		}
		p.cacheMu.Unlock()
	}

	if err := p.applySSF(ctx, req, now.Unix(), fetched); err != nil {
		return nil, err
	}
	if err := p.applyDBSC(ctx, req, sessionID, now.Unix(), fetched); err != nil {
		return nil, err
	}
	if eventType == "agent.tool_call" && p.agentGov != nil {
		depth, escalated, approved, assessErr := p.agentGov.AssessToolCall(fetchCtx, req.TenantID, req.SubjectID, req.Payload)
		if assessErr != nil {
			return nil, assessErr
		}
		fetched["agent_delegation_depth"] = depth
		fetched["agent_scope_escalated"] = escalated
		fetched["agent_hitl_approved"] = approved
	}
	if err := p.applyRegFunnel(fetchCtx, eventType, req, fetched); err != nil {
		return nil, err
	}
	if err := p.applySpaceGuard(fetchCtx, eventType, req, fetched); err != nil {
		return nil, err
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

func (p *FeatureProvider) applyRegFunnel(ctx context.Context, eventType string, req service.DecideRequest, out map[string]any) error {
	if p == nil || p.regFunnel == nil {
		return nil
	}
	switch eventType {
	case "auth.reg_sms_send":
		rfCtx, rfCancel := context.WithTimeout(ctx, p.sourceTimeout)
		defer rfCancel()
		token := service.PayloadString(req.Payload, "regStageToken")
		ip24 := service.PayloadString(req.Payload, "ip24")
		devID := service.PayloadString(req.Payload, "deviceId")
		valid, err := p.regFunnel.ValidateStageToken(rfCtx, req.TenantID, token, ip24, devID, false)
		if err != nil {
			return err
		}
		out["reg_stage_valid"] = valid
	case "auth.reg_email_send":
		rfCtx, rfCancel := context.WithTimeout(ctx, p.sourceTimeout)
		defer rfCancel()
		sessTok := service.PayloadString(req.Payload, "sendSessionToken")
		email := service.PayloadString(req.Payload, "email")
		ip24 := service.PayloadString(req.Payload, "ip24")
		devID := service.PayloadString(req.Payload, "deviceId")
		assess, err := p.regFunnel.EvaluateSendCaptcha(rfCtx, req.TenantID, sessTok, email, ip24, devID)
		if err != nil {
			return err
		}
		out["reg_captcha_required"] = assess.CaptchaRequired
	}
	return nil
}

func (p *FeatureProvider) applyDeviceFP(ctx context.Context, req service.DecideRequest, out map[string]any) error {
	if p == nil || p.deviceFP == nil {
		return nil
	}
	devID, fpIn := service.ExtractDeviceFPInput(req.TenantID, req.Payload)
	if devID == "" && fpIn == nil {
		return nil
	}
	dfpCtx, dfpCancel := context.WithTimeout(ctx, p.sourceTimeout)
	defer dfpCancel()
	cloneSuspected, sim, resolvedID, err := p.deviceFP.Assess(dfpCtx, req.TenantID, devID, fpIn)
	if err != nil {
		return err
	}
	if resolvedID != "" || fpIn != nil {
		out["dev_clone_suspected"] = cloneSuspected
		if resolvedID != "" {
			out["dev_fp_similarity"] = sim
		}
	}
	return nil
}

func (p *FeatureProvider) applySpaceGuard(ctx context.Context, eventType string, req service.DecideRequest, out map[string]any) error {
	if p == nil || p.spaceGuard == nil || eventType != "video.live_view" {
		return nil
	}
	sgCtx, sgCancel := context.WithTimeout(ctx, p.sourceTimeout)
	defer sgCancel()
	return service.ApplySpaceGuard(sgCtx, p.spaceGuard, req, out)
}

func (p *FeatureProvider) applySSF(ctx context.Context, req service.DecideRequest, nowUnix int64, out map[string]any) error {
	if p == nil || p.ssfSignals == nil || req.SubjectID == "" {
		return nil
	}
	ssfCtx, cancel := context.WithTimeout(ctx, p.sourceTimeout)
	defer cancel()
	ssfLevel, err := p.ssfSignals.GetSignal(ssfCtx, req.TenantID, req.SubjectID, nowUnix)
	if err != nil {
		return err
	}
	switch ssfLevel {
	case ssf.SignalCAEPChallenge:
		out["ssf_session_revoked"] = true
	case ssf.SignalRISCCompromised:
		out["ssf_session_revoked"] = true
		out["ssf_account_compromised"] = true
	}
	return nil
}

func (p *FeatureProvider) applyDBSC(ctx context.Context, req service.DecideRequest, sessionID string, nowUnix int64, out map[string]any) error {
	if p == nil || p.dbscStore == nil || sessionID == "" {
		return nil
	}
	dbscCtx, cancel := context.WithTimeout(ctx, p.sourceTimeout)
	defer cancel()
	sess, ok, err := p.dbscStore.GetSession(dbscCtx, req.TenantID, sessionID, nowUnix)
	if err != nil {
		return err
	}
	if ok && (req.SubjectID == "" || sess.SubjectID == "" || sess.SubjectID == req.SubjectID) {
		out["dbsc_bound"] = true
	}
	return nil
}
