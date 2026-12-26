package engine

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/chinwe/risk-platform/internal/catalog"
	"github.com/chinwe/risk-platform/internal/model"
)

type WhitelistResolver func(subjectID, tenantID string) map[string]bool

type EvalInput struct {
	EventType  string
	Payload    map[string]any
	Context    map[string]any
	SID        string
	TenantID   string
	TenantTier model.TenantTier
	SubjectID  string
	Features   map[string]any
	NowMillis  int64
}

// RuleEngine is a stateless, pure-function evaluation kernel with lock-free hot-reload.
type RuleEngine struct {
	ruleSet   atomic.Pointer[RuleSet]
	sandbox   *SafeExpressions
	whitelist WhitelistResolver

	mu               sync.RWMutex
	hitCounters      map[string]*atomic.Int64
	missCounters     map[string]*atomic.Int64
	skipCounters     map[string]*atomic.Int64
	circuitCounters  map[string]*atomic.Int64
	shadowCounters   map[string]*atomic.Int64
	fallbackCounters map[string]*atomic.Int64
}

func NewRuleEngine(rs *RuleSet, sandbox *SafeExpressions, wl WhitelistResolver) *RuleEngine {
	e := &RuleEngine{
		sandbox:          sandbox,
		whitelist:        wl,
		hitCounters:      make(map[string]*atomic.Int64),
		missCounters:     make(map[string]*atomic.Int64),
		skipCounters:     make(map[string]*atomic.Int64),
		circuitCounters:  make(map[string]*atomic.Int64),
		shadowCounters:   make(map[string]*atomic.Int64),
		fallbackCounters: make(map[string]*atomic.Int64),
	}
	e.ruleSet.Store(rs)
	return e
}

func (e *RuleEngine) RuleSet() *RuleSet {
	return e.ruleSet.Load()
}

// SwapRuleSet atomically switches to a newly compiled RuleSet without blocking in-flight evaluations.
func (e *RuleEngine) SwapRuleSet(rs *RuleSet) {
	e.ruleSet.Store(rs)
}

func (e *RuleEngine) inc(m map[string]*atomic.Int64, ruleID string) {
	e.mu.RLock()
	c, ok := m[ruleID]
	e.mu.RUnlock()
	if ok {
		c.Add(1)
		return
	}
	e.mu.Lock()
	c, ok = m[ruleID]
	if !ok {
		c = &atomic.Int64{}
		m[ruleID] = c
	}
	e.mu.Unlock()
	c.Add(1)
}

func (e *RuleEngine) HitCount(ruleID string) int64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if c, ok := e.hitCounters[ruleID]; ok {
		return c.Load()
	}
	return 0
}

func (e *RuleEngine) MissCount(ruleID string) int64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if c, ok := e.missCounters[ruleID]; ok {
		return c.Load()
	}
	return 0
}

func (e *RuleEngine) FallbackCount(ruleID string) int64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if c, ok := e.fallbackCounters[ruleID]; ok {
		return c.Load()
	}
	return 0
}

// PrometheusMetrics renders OpenMetrics text for rule evaluation counters.
func (e *RuleEngine) PrometheusMetrics() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var b strings.Builder
	b.WriteString("# HELP risk_rule_eval_total Total rule evaluations by rule_id and outcome\n")
	b.WriteString("# TYPE risk_rule_eval_total counter\n")
	writeMap := func(outcome string, m map[string]*atomic.Int64) {
		for id, c := range m {
			fmt.Fprintf(&b, "risk_rule_eval_total{rule_id=%q,outcome=%q} %d\n", id, outcome, c.Load())
		}
	}
	writeMap("hit", e.hitCounters)
	writeMap("miss", e.missCounters)
	writeMap("skip", e.skipCounters)
	writeMap("circuit", e.circuitCounters)
	writeMap("shadow", e.shadowCounters)
	writeMap("fallback", e.fallbackCounters)
	return b.String()
}

func (e *RuleEngine) Evaluate(in EvalInput) model.EvaluationResult {
	return e.evaluateWith(e.ruleSet.Load(), in, true)
}

func overrideBeats(cand, cur *CompiledRule) bool {
	candSpecific := cand.Spec.Scope.IsSpecificTenant()
	curSpecific := cur.Spec.Scope.IsSpecificTenant()
	if candSpecific != curSpecific {
		return candSpecific
	}
	if cand.Spec.Priority != cur.Spec.Priority {
		return cand.Spec.Priority > cur.Spec.Priority
	}
	return cand.Spec.ID < cur.Spec.ID
}

func resolveOverrides(rules []*CompiledRule, eventType string, tier model.TenantTier, tenantID string) map[string]string {
	var best map[string]*CompiledRule
	for _, cr := range rules {
		spec := cr.Spec
		if spec.OverridesRule == "" || spec.When.Event != eventType {
			continue
		}
		// Shadow rules are observe-only and must never suppress an active baseline or override.
		if spec.Status == "suspended" || spec.Status == "deprecated" || spec.Status == "draft" || spec.Status == "shadow" {
			continue
		}
		if !spec.Scope.Matches(tier, tenantID) {
			continue
		}
		if best == nil {
			best = make(map[string]*CompiledRule)
		}
		if cur, ok := best[spec.OverridesRule]; !ok || overrideBeats(cr, cur) {
			best[spec.OverridesRule] = cr
		}
	}
	if len(best) == 0 {
		return nil
	}
	out := make(map[string]string, len(best))
	for targetID, winner := range best {
		out[targetID] = winner.Spec.ID
	}
	return out
}

func (e *RuleEngine) evaluateWith(rs *RuleSet, in EvalInput, recordCounters bool) model.EvaluationResult {
	if rs == nil {
		return model.EvaluationResult{
			Effect:         model.EffectPass,
			ReasonCategory: model.ReasonPolicy,
		}
	}
	var whitelisted map[string]bool
	if e.whitelist != nil {
		whitelisted = e.whitelist(in.SubjectID, in.TenantID)
	}

	overriddenBy := resolveOverrides(rs.Rules, in.EventType, in.TenantTier, in.TenantID)

	var hits []model.Hit
	var skips []model.Skip
	var obligations []string
	seenObligations := make(map[string]bool)
	addObligation := func(ob string) {
		if !seenObligations[ob] {
			seenObligations[ob] = true
			obligations = append(obligations, ob)
		}
	}
	totalScore := 0
	effect := model.EffectPass
	category := model.ReasonPolicy

	for _, cr := range rs.Rules {
		spec := cr.Spec
		if spec.When.Event != in.EventType {
			continue
		}
		if spec.Status == "suspended" || spec.Status == "deprecated" || spec.Status == "draft" {
			continue
		}
		if !spec.Scope.Matches(in.TenantTier, in.TenantID) {
			continue
		}
		if spec.OverridesRule != "" && spec.Status != "shadow" && overriddenBy[spec.OverridesRule] != spec.ID {
			continue
		}
		if childID, ok := overriddenBy[spec.ID]; ok {
			if recordCounters {
				e.inc(e.skipCounters, spec.ID)
			}
			skips = append(skips, model.Skip{RuleID: spec.ID, Reason: "overridden_by:" + childID})
			continue
		}
		if whitelisted[spec.ID] {
			if recordCounters {
				e.inc(e.skipCounters, spec.ID)
			}
			skips = append(skips, model.Skip{RuleID: spec.ID, Reason: "whitelisted"})
			continue
		}

		vars := buildEvalVars(in.Features, in.Payload, in.Context, in.SID, spec.ID, in.TenantID, in.TenantTier, in.NowMillis)

		if cr.Filter != nil {
			ok, err := e.safeEval(cr.Filter, vars)
			if err != nil {
				if recordCounters {
					e.inc(e.circuitCounters, spec.ID)
				}
				skips = append(skips, model.Skip{RuleID: spec.ID, Reason: "filter_circuit: " + err.Error()})
				continue
			}
			if !ok {
				continue
			}
		}

		missingChallenge := false
		missingPass := false
		for _, fKey := range spec.Features {
			if val, ok := in.Features[fKey]; ok && val != nil {
				continue
			}
			feat, _ := catalog.FindFeature(fKey)
			featPolicy := feat.EffectiveFallback()
			if featPolicy == catalog.FallbackDefault && spec.OnMissing != "challenge" {
				vars[fKey] = normalizeNumber(feat.FallbackValue)
				continue
			}
			if spec.OnMissing == "challenge" || featPolicy == catalog.FallbackChallenge {
				missingChallenge = true
			} else {
				missingPass = true
			}
		}
		if missingChallenge {
			if recordCounters {
				e.inc(e.fallbackCounters, spec.ID)
			}
			skips = append(skips, model.Skip{RuleID: spec.ID, Reason: "feature_missing_challenge"})
			if spec.Status != "shadow" {
				effect = model.StrongestEffect(effect, model.EffectChallenge)
				addObligation("feature_fallback_challenge")
			}
			continue
		}
		if missingPass {
			if recordCounters {
				e.inc(e.skipCounters, spec.ID)
			}
			skips = append(skips, model.Skip{RuleID: spec.ID, Reason: "feature_missing_pass"})
			continue
		}

		matched, err := e.safeEval(cr.Expr, vars)
		if err != nil {
			if recordCounters {
				e.inc(e.circuitCounters, spec.ID)
			}
			skips = append(skips, model.Skip{RuleID: spec.ID, Reason: "expr_circuit: " + err.Error()})
			continue
		}
		if !matched {
			if recordCounters {
				e.inc(e.missCounters, spec.ID)
			}
			continue
		}

		isShadow := spec.Status == "shadow"
		if recordCounters {
			if isShadow {
				e.inc(e.shadowCounters, spec.ID)
			} else {
				e.inc(e.hitCounters, spec.ID)
			}
		}

		hit := model.Hit{
			RuleID:   spec.ID,
			RuleName: spec.Name,
			Version:  spec.Version,
			Effect:   spec.Decision,
			Score:    spec.Score,
			Category: spec.Category,
			Shadow:   isShadow,
			Actions:  spec.Action,
		}
		hits = append(hits, hit)

		if !isShadow {
			totalScore += spec.Score
			if spec.Decision.Strength() > effect.Strength() {
				effect = spec.Decision
				if spec.Category != "" {
					category = spec.Category
				}
			}
			if spec.ShortCircuit {
				break
			}
		}
	}

	if totalScore > 100 {
		totalScore = 100
	}
	return model.EvaluationResult{
		Effect:         effect,
		Score:          totalScore,
		ReasonCategory: category,
		Hits:           hits,
		Skips:          skips,
		Obligations:    obligations,
	}
}

func (e *RuleEngine) safeEval(ce *CompiledExpr, vars map[string]any) (res bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return e.sandbox.EvalBool(ce, vars)
}

func buildEvalVars(features, payload, ctxMap map[string]any, sid, ruleID, tenant string, tenantTier model.TenantTier, nowMs int64) map[string]any {
	if payload == nil {
		payload = map[string]any{}
	}
	if ctxMap == nil {
		ctxMap = map[string]any{}
	}
	vars := make(map[string]any, len(catalog.AllFeatures())+8)
	for k := range catalog.AllFeatures() {
		vars[k] = nil
	}
	for k, v := range features {
		vars[k] = normalizeNumber(v)
	}
	vars["payload"] = payload
	vars["context"] = ctxMap
	vars["sid"] = sid
	vars["tenant"] = tenant
	vars["tenant_tier"] = string(tenantTier)
	vars["__sid__"] = sid
	vars["__rule_id__"] = ruleID
	vars["__now__"] = nowMs
	return vars
}

func normalizeNumber(v any) any {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int32:
		return int64(n)
	case float32:
		return float64(n)
	default:
		return v
	}
}
