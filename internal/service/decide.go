package service

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/model"
)

const (
	EngineVersion             = "risk-service-go/1.0.0"
	IdempotencyTTLMs          = 10 * 60 * 1000
	DefaultMaxIdempEntries    = 10000
	DefaultMaxMemoryDecisions = 10000

	defaultDecisionIdempTimeout = 25 * time.Millisecond
	defaultRemoteSaveTimeout    = 25 * time.Millisecond
	defaultRemoteGetTimeout     = 200 * time.Millisecond
)

type DecideRequest struct {
	RequestID      string           `json:"requestId"`
	IdempotencyKey string           `json:"idempotencyKey"`
	SubjectType    string           `json:"subjectType"`
	SubjectID      string           `json:"subjectId"`
	TenantID       string           `json:"tenantId"`
	TenantTier     model.TenantTier `json:"tenantTier,omitempty"`
	Action         string           `json:"action"`
	EventType      string           `json:"eventType"`
	SID            string           `json:"sid"`
	Payload        map[string]any   `json:"payload"`
	Features       map[string]any   `json:"features,omitempty"`
	TimeoutMs      int64            `json:"timeoutMs"`
}

type FeatureProvider interface {
	Fetch(ctx context.Context, req DecideRequest) (map[string]any, error)
}

type DegradeStateSource interface {
	State() degrade.State
}

type StaticFeatureProvider struct {
	Features map[string]any
}

func (p StaticFeatureProvider) Fetch(_ context.Context, req DecideRequest) (map[string]any, error) {
	out := make(map[string]any, len(p.Features)+len(req.Features))
	for k, v := range p.Features {
		out[k] = v
	}
	for k, v := range req.Features {
		out[k] = v
	}
	return out, nil
}

type DecisionStore interface {
	Save(ctx context.Context, d model.Decision) error
	Get(ctx context.Context, decisionID string) (model.Decision, bool)
}

type DecisionIdempotencyStore interface {
	GetDecision(ctx context.Context, tenantID, key string) (model.DecisionView, bool, error)
	PutDecisionIfAbsent(ctx context.Context, tenantID, key string, view model.DecisionView, ttl time.Duration) (model.DecisionView, bool, error)
}

type MemoryDecisionStore struct {
	mu         sync.RWMutex
	records    map[string]model.Decision
	order      []string
	maxRecords int
}

func NewMemoryDecisionStore() *MemoryDecisionStore {
	return NewBoundedMemoryDecisionStore(DefaultMaxMemoryDecisions)
}

func NewBoundedMemoryDecisionStore(maxRecords int) *MemoryDecisionStore {
	if maxRecords <= 0 {
		maxRecords = DefaultMaxMemoryDecisions
	}
	return &MemoryDecisionStore{
		records:    make(map[string]model.Decision),
		order:      make([]string, 0, min(maxRecords, 1024)),
		maxRecords: maxRecords,
	}
}

func (s *MemoryDecisionStore) Save(_ context.Context, d model.Decision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.records[d.DecisionID]; !exists {
		if s.maxRecords > 0 && len(s.order) >= s.maxRecords {
			evictID := s.order[0]
			s.order = s.order[1:]
			delete(s.records, evictID)
		}
		s.order = append(s.order, d.DecisionID)
	}
	s.records[d.DecisionID] = d
	return nil
}

func (s *MemoryDecisionStore) Get(_ context.Context, decisionID string) (model.Decision, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.records[decisionID]
	return d, ok
}

func (s *MemoryDecisionStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}

// TieredDecisionStore combines a fast local store (memory or JSONL audit) with a shared
// remote store (Redis) for cross-pod /v1/risk/replay lookups. Reads never write back to local
// so JSONL audit logs are never duplicated on cross-pod replay.
type TieredDecisionStore struct {
	local       DecisionStore
	remote      DecisionStore
	saveTimeout time.Duration
	getTimeout  time.Duration
}

func NewTieredDecisionStore(local, remote DecisionStore) *TieredDecisionStore {
	if local == nil {
		local = NewMemoryDecisionStore()
	}
	return &TieredDecisionStore{
		local:       local,
		remote:      remote,
		saveTimeout: defaultRemoteSaveTimeout,
		getTimeout:  defaultRemoteGetTimeout,
	}
}

func (t *TieredDecisionStore) Save(ctx context.Context, d model.Decision) error {
	localErr := t.local.Save(ctx, d)
	if t.remote != nil {
		saveCtx, cancel := context.WithTimeout(ctx, t.saveTimeout)
		_ = t.remote.Save(saveCtx, d)
		cancel()
	}
	return localErr
}

func (t *TieredDecisionStore) Get(ctx context.Context, decisionID string) (model.Decision, bool) {
	if d, ok := t.local.Get(ctx, decisionID); ok {
		return d, true
	}
	if t.remote == nil {
		return model.Decision{}, false
	}
	getCtx, cancel := context.WithTimeout(ctx, t.getTimeout)
	defer cancel()
	return t.remote.Get(getCtx, decisionID)
}

type idempHold struct {
	view        model.DecisionView
	expiresAtMs int64
	seq         uint64
}

type RiskDecideService struct {
	engine        *engine.RuleEngine
	router        *engine.PolicyRouter
	features      FeatureProvider
	degrade       *degrade.StateMachine
	degradeSource DegradeStateSource
	store         DecisionStore
	idempStore    DecisionIdempotencyStore
	replicaTag    string
	seq           atomic.Int64

	idempMu         sync.Mutex
	idemp           map[string]idempHold
	idempSeq        uint64
	maxIdempEntries int
	idempTTLMs      int64
	idempTimeout    time.Duration

	idempLocalHit    atomic.Int64
	idempRemoteHit   atomic.Int64
	idempRemoteError atomic.Int64
	idempEvicted     atomic.Int64
}

func NewRiskDecideService(eng *engine.RuleEngine, fp FeatureProvider, sm *degrade.StateMachine, store DecisionStore) *RiskDecideService {
	if fp == nil {
		fp = StaticFeatureProvider{}
	}
	if store == nil {
		store = NewMemoryDecisionStore()
	}
	return &RiskDecideService{
		engine:          eng,
		router:          engine.NewPolicyRouter(eng),
		features:        fp,
		degrade:         sm,
		store:           store,
		idemp:           make(map[string]idempHold),
		maxIdempEntries: DefaultMaxIdempEntries,
		idempTTLMs:      IdempotencyTTLMs,
		idempTimeout:    defaultDecisionIdempTimeout,
	}
}

func (s *RiskDecideService) Engine() *engine.RuleEngine {
	return s.engine
}

func (s *RiskDecideService) Router() *engine.PolicyRouter {
	return s.router
}

func (s *RiskDecideService) SetPolicyRouter(r *engine.PolicyRouter) {
	if r != nil {
		s.router = r
	}
}

func (s *RiskDecideService) SetDegradeSource(src DegradeStateSource) {
	s.degradeSource = src
}

func (s *RiskDecideService) SetIdempotencyStore(store DecisionIdempotencyStore) {
	s.idempStore = store
}

func (s *RiskDecideService) SetIdempotencyLimits(maxEntries int, ttl time.Duration) {
	s.idempMu.Lock()
	defer s.idempMu.Unlock()
	if maxEntries > 0 {
		s.maxIdempEntries = maxEntries
	}
	if ttl > 0 {
		s.idempTTLMs = ttl.Milliseconds()
		if s.idempTTLMs < 1 {
			s.idempTTLMs = 1
		}
	}
}

func (s *RiskDecideService) SetReplicaID(replicaID string) {
	cleaned := sanitizeReplicaTag(replicaID)
	s.replicaTag = cleaned
}

func sanitizeReplicaTag(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func (s *RiskDecideService) IdempotencyCacheLen() int {
	s.idempMu.Lock()
	defer s.idempMu.Unlock()
	return len(s.idemp)
}

func (s *RiskDecideService) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_decide_idemp_total Total decision idempotency lookups and cache events by outcome\n")
	b.WriteString("# TYPE risk_decide_idemp_total counter\n")
	fmt.Fprintf(&b, "risk_decide_idemp_total{outcome=\"local_hit\"} %d\n", s.idempLocalHit.Load())
	fmt.Fprintf(&b, "risk_decide_idemp_total{outcome=\"remote_hit\"} %d\n", s.idempRemoteHit.Load())
	fmt.Fprintf(&b, "risk_decide_idemp_total{outcome=\"remote_error\"} %d\n", s.idempRemoteError.Load())
	fmt.Fprintf(&b, "risk_decide_idemp_total{outcome=\"evicted\"} %d\n", s.idempEvicted.Load())
	return b.String()
}

func (s *RiskDecideService) currentDegradeState() degrade.State {
	if s.degradeSource != nil {
		return s.degradeSource.State()
	}
	if s.degrade != nil {
		return s.degrade.State()
	}
	return degrade.StateNormal
}

func (s *RiskDecideService) Store() DecisionStore {
	return s.store
}

func normalizeIdempTenant(tenantID string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		return "default"
	}
	return t
}

func (s *RiskDecideService) nextDecisionID(nowMs int64) string {
	seq := s.seq.Add(1)
	if s.replicaTag != "" {
		return fmt.Sprintf("dec_%d_%s_%d", nowMs, s.replicaTag, seq)
	}
	return fmt.Sprintf("dec_%d_%d", nowMs, seq)
}

func (s *RiskDecideService) Evaluate(ctx context.Context, req DecideRequest, nowMs int64) model.DecisionView {
	if nowMs <= 0 {
		nowMs = time.Now().UnixMilli()
	}
	start := time.Now()
	subject := model.Subject{
		Type:       req.SubjectType,
		ID:         req.SubjectID,
		TenantID:   req.TenantID,
		TenantTier: req.TenantTier,
	}

	idempKey := strings.TrimSpace(req.IdempotencyKey)
	idempTenant := normalizeIdempTenant(req.TenantID)
	if idempKey != "" {
		if view, ok := s.lookupIdempotent(ctx, idempTenant, idempKey, nowMs); ok {
			return view
		}
	}

	decisionID := s.nextDecisionID(nowMs)
	evalAt := time.UnixMilli(nowMs).UTC().Format(time.RFC3339Nano)

	dState := s.currentDegradeState()
	if dState.Degraded() {
		return s.buildDegradedDecision(ctx, req, subject, decisionID, dState, nowMs, evalAt, start)
	}

	fetchCtx := ctx
	var cancel context.CancelFunc
	if req.TimeoutMs > 0 {
		fetchCtx, cancel = context.WithTimeout(ctx, time.Duration(req.TimeoutMs)*time.Millisecond)
		defer cancel()
	}
	snap, err := s.features.Fetch(fetchCtx, req)
	if err != nil {
		return s.buildDegradedDecision(ctx, req, subject, decisionID, degrade.StateD1, nowMs, evalAt, start)
	}

	evType := req.EventType
	if evType == "" {
		evType = req.Action
	}
	rr := s.router.Evaluate(engine.EvalInput{
		EventType:  evType,
		Payload:    req.Payload,
		SID:        req.SID,
		TenantID:   req.TenantID,
		TenantTier: req.TenantTier,
		SubjectID:  req.SubjectID,
		Features:   snap,
		NowMillis:  nowMs,
	})

	view := toWhitelistView(decisionID, rr.Live, false, evalAt)

	var shadowEval *model.ShadowEvaluation
	if rr.Shadow != nil {
		shadowEval = &model.ShadowEvaluation{
			RuleSetVersion: rr.ShadowVersion,
			Effect:         rr.Shadow.Effect,
			Score:          rr.Shadow.Score,
			ReasonCategory: rr.Shadow.ReasonCategory,
			Diff:           rr.ShadowDiff,
		}
	}

	_ = s.store.Save(ctx, model.Decision{
		DecisionID:      decisionID,
		RequestID:       req.RequestID,
		Subject:         subject,
		Action:          req.Action,
		EventType:       evType,
		Result:          rr.Live,
		RuleSetVersion:  rr.LiveVersion,
		EngineVersion:   EngineVersion,
		Cohort:          rr.Cohort,
		Shadow:          shadowEval,
		FeatureSnapshot: snap,
		EventSnapshot: map[string]any{
			"sid":     req.SID,
			"payload": req.Payload,
		},
		Degraded:        false,
		DegradeState:    string(degrade.StateNormal),
		LatencyMs:       time.Since(start).Milliseconds(),
		DecidedAtMillis: nowMs,
		EvaluatedAt:     evalAt,
	})

	return s.storeIdempotent(ctx, idempTenant, idempKey, view, nowMs)
}

func (s *RiskDecideService) buildDegradedDecision(
	ctx context.Context,
	req DecideRequest,
	subject model.Subject,
	decisionID string,
	dState degrade.State,
	nowMs int64,
	evalAt string,
	start time.Time,
) model.DecisionView {
	verdict := degrade.MatrixVerdict(model.ClassifyAction(req.Action), dState)
	eff := model.EffectPass
	var ch *model.Challenge
	obligations := []string{}
	if verdict.NeedAudit {
		obligations = append(obligations, "full_audit")
	}
	if verdict.FailClosed {
		eff = model.EffectReject
	} else if verdict.ForceMFA {
		eff = model.EffectChallenge
		ch = &model.Challenge{Type: "mfa", Method: "default"}
		obligations = append(obligations, "force_mfa")
	}

	view := model.DecisionView{
		DecisionID:     decisionID,
		Effect:         eff,
		ReasonCategory: model.ReasonPolicy,
		TTLSec:         60,
		Challenge:      ch,
		Obligations:    obligations,
		Degraded:       true,
		EvaluatedAt:    evalAt,
	}

	_ = s.store.Save(ctx, model.Decision{
		DecisionID:      decisionID,
		RequestID:       req.RequestID,
		Subject:         subject,
		Action:          req.Action,
		EventType:       req.EventType,
		Result:          model.EvaluationResult{Effect: eff, ReasonCategory: model.ReasonPolicy},
		RuleSetVersion:  s.engine.RuleSet().Version,
		EngineVersion:   EngineVersion,
		FeatureSnapshot: map[string]any{},
		EventSnapshot:   map[string]any{"sid": req.SID, "payload": req.Payload},
		Degraded:        true,
		DegradeState:    string(dState),
		LatencyMs:       time.Since(start).Milliseconds(),
		DecidedAtMillis: nowMs,
		EvaluatedAt:     evalAt,
	})

	return s.storeIdempotent(ctx, normalizeIdempTenant(req.TenantID), strings.TrimSpace(req.IdempotencyKey), view, nowMs)
}

func localIdempKey(tenantID, key string) string {
	return tenantID + "\x00" + key
}

func (s *RiskDecideService) lookupIdempotent(ctx context.Context, tenantID, key string, nowMs int64) (model.DecisionView, bool) {
	lKey := localIdempKey(tenantID, key)
	if view, ok := s.lookupLocalIdempotent(lKey, nowMs); ok {
		s.idempLocalHit.Add(1)
		return view, true
	}
	if s.idempStore == nil {
		return model.DecisionView{}, false
	}
	opCtx, cancel := context.WithTimeout(ctx, s.idempTimeout)
	defer cancel()
	view, ok, err := s.idempStore.GetDecision(opCtx, tenantID, key)
	if err != nil {
		s.idempRemoteError.Add(1)
		return model.DecisionView{}, false
	}
	if !ok {
		return model.DecisionView{}, false
	}
	s.recordLocalIdempotent(lKey, view, nowMs)
	s.idempRemoteHit.Add(1)
	return view, true
}

func (s *RiskDecideService) storeIdempotent(ctx context.Context, tenantID, key string, view model.DecisionView, nowMs int64) model.DecisionView {
	if key == "" {
		return view
	}
	if s.idempStore != nil {
		s.idempMu.Lock()
		ttl := time.Duration(s.idempTTLMs) * time.Millisecond
		s.idempMu.Unlock()

		opCtx, cancel := context.WithTimeout(ctx, s.idempTimeout)
		winner, won, err := s.idempStore.PutDecisionIfAbsent(opCtx, tenantID, key, view, ttl)
		cancel()
		if err != nil {
			s.idempRemoteError.Add(1)
		} else if !won && winner.DecisionID != "" {
			view = winner
			s.idempRemoteHit.Add(1)
		}
	}
	s.recordLocalIdempotent(localIdempKey(tenantID, key), view, nowMs)
	return view
}

func (s *RiskDecideService) lookupLocalIdempotent(localKey string, nowMs int64) (model.DecisionView, bool) {
	s.idempMu.Lock()
	defer s.idempMu.Unlock()
	h, ok := s.idemp[localKey]
	if !ok {
		return model.DecisionView{}, false
	}
	if nowMs >= h.expiresAtMs {
		delete(s.idemp, localKey)
		s.idempEvicted.Add(1)
		return model.DecisionView{}, false
	}
	return h.view, true
}

func (s *RiskDecideService) recordLocalIdempotent(localKey string, view model.DecisionView, nowMs int64) {
	s.idempMu.Lock()
	defer s.idempMu.Unlock()

	maxEntries := s.maxIdempEntries
	if maxEntries <= 0 {
		maxEntries = DefaultMaxIdempEntries
	}
	ttlMs := s.idempTTLMs
	if ttlMs <= 0 {
		ttlMs = IdempotencyTTLMs
	}

	if _, exists := s.idemp[localKey]; !exists && len(s.idemp) >= maxEntries {
		for k, entry := range s.idemp {
			if nowMs >= entry.expiresAtMs {
				delete(s.idemp, k)
				s.idempEvicted.Add(1)
			}
		}
		if len(s.idemp) >= maxEntries {
			var oldestKey string
			var oldestSeq uint64
			first := true
			for k, entry := range s.idemp {
				if first || entry.seq < oldestSeq {
					oldestKey = k
					oldestSeq = entry.seq
					first = false
				}
			}
			if !first {
				delete(s.idemp, oldestKey)
				s.idempEvicted.Add(1)
			}
		}
	}

	s.idempSeq++
	s.idemp[localKey] = idempHold{
		view:        view,
		expiresAtMs: nowMs + ttlMs,
		seq:         s.idempSeq,
	}
}

func toWhitelistView(decisionID string, res model.EvaluationResult, degraded bool, evalAt string) model.DecisionView {
	var ch *model.Challenge
	ttl := 60
	for _, h := range res.Hits {
		if h.Shadow {
			continue
		}
		for _, act := range h.Actions {
			if cMap, ok := act["challenge"].(map[string]any); ok {
				cType, _ := cMap["type"].(string)
				cMethod, _ := cMap["method"].(string)
				ch = &model.Challenge{
					Type:         cType,
					Method:       cMethod,
					Alternatives: extractAlternatives(cMap["alternatives"]),
				}
				if t, ok := cMap["ttl"].(int); ok && t > 0 {
					ttl = t
				}
				break
			}
		}
		if ch != nil {
			break
		}
	}

	obligations := []string{}
	seen := make(map[string]bool, len(res.Obligations))
	hasFallbackChallenge := false
	for _, ob := range res.Obligations {
		if ob == "" || seen[ob] {
			continue
		}
		seen[ob] = true
		obligations = append(obligations, ob)
		if ob == "feature_fallback_challenge" {
			hasFallbackChallenge = true
		}
	}
	if res.Effect == model.EffectChallenge && ch == nil && hasFallbackChallenge {
		ch = &model.Challenge{Type: "mfa", Method: "default"}
	}

	return model.DecisionView{
		DecisionID:     decisionID,
		Effect:         res.Effect,
		ReasonCategory: res.ReasonCategory,
		TTLSec:         ttl,
		Challenge:      ch,
		Obligations:    obligations,
		Degraded:       degraded,
		EvaluatedAt:    evalAt,
	}
}

func extractAlternatives(raw any) []string {
	var out []string
	switch list := raw.(type) {
	case []string:
		for _, item := range list {
			s := strings.TrimSpace(item)
			if s != "" {
				out = append(out, s)
			}
		}
	case []any:
		for _, item := range list {
			if item == nil {
				continue
			}
			s := strings.TrimSpace(fmt.Sprint(item))
			if s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}
