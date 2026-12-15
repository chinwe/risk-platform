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
	EngineVersion    = "risk-service-go/1.0.0"
	IdempotencyTTLMs = 10 * 60 * 1000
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

type MemoryDecisionStore struct {
	mu      sync.RWMutex
	records map[string]model.Decision
}

func NewMemoryDecisionStore() *MemoryDecisionStore {
	return &MemoryDecisionStore{records: make(map[string]model.Decision)}
}

func (s *MemoryDecisionStore) Save(_ context.Context, d model.Decision) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records[d.DecisionID] = d
	return nil
}

func (s *MemoryDecisionStore) Get(_ context.Context, decisionID string) (model.Decision, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.records[decisionID]
	return d, ok
}

type idempHold struct {
	view model.DecisionView
	atMs int64
}

type RiskDecideService struct {
	engine        *engine.RuleEngine
	router        *engine.PolicyRouter
	features      FeatureProvider
	degrade       *degrade.StateMachine
	degradeSource DegradeStateSource
	store         DecisionStore
	seq           atomic.Int64

	idempMu sync.Mutex
	idemp   map[string]idempHold
}

func NewRiskDecideService(eng *engine.RuleEngine, fp FeatureProvider, sm *degrade.StateMachine, store DecisionStore) *RiskDecideService {
	if fp == nil {
		fp = StaticFeatureProvider{}
	}
	if store == nil {
		store = NewMemoryDecisionStore()
	}
	return &RiskDecideService{
		engine:   eng,
		router:   engine.NewPolicyRouter(eng),
		features: fp,
		degrade:  sm,
		store:    store,
		idemp:    make(map[string]idempHold),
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

	if req.IdempotencyKey != "" {
		s.idempMu.Lock()
		if h, ok := s.idemp[req.IdempotencyKey]; ok && nowMs-h.atMs < IdempotencyTTLMs {
			s.idempMu.Unlock()
			return h.view
		}
		s.idempMu.Unlock()
	}

	decisionID := fmt.Sprintf("dec_%d_%d", nowMs, s.seq.Add(1))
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

	s.cacheIdempotent(req.IdempotencyKey, view, nowMs)
	return view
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

	s.cacheIdempotent(req.IdempotencyKey, view, nowMs)
	return view
}

func (s *RiskDecideService) cacheIdempotent(key string, view model.DecisionView, nowMs int64) {
	if key == "" {
		return
	}
	s.idempMu.Lock()
	defer s.idempMu.Unlock()
	s.idemp[key] = idempHold{view: view, atMs: nowMs}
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
