package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chinwe/risk-platform/internal/model"
	"github.com/chinwe/risk-platform/internal/service"
)

const DefaultDecisionStoreTTL = 24 * time.Hour

var (
	_ service.DecisionStore            = (*DecisionStore)(nil)
	_ service.DecisionIdempotencyStore = (*DecisionStore)(nil)
)

// DecisionStore persists short-lived Decision snapshots for cross-pod /v1/risk/replay
// and strict-whitelist DecisionView records for cross-pod evaluate idempotency.
// Every operation uses single-key GET / SET EX / SET EX NX so it is natively Redis Cluster safe.
type DecisionStore struct {
	runner      ScriptRunner
	decisionTTL time.Duration

	saved      atomic.Int64
	saveErrors atomic.Int64
	hits       atomic.Int64
	misses     atomic.Int64
	getErrors  atomic.Int64
}

func NewDecisionStore(runner ScriptRunner, decisionTTL time.Duration) *DecisionStore {
	if decisionTTL <= 0 {
		decisionTTL = DefaultDecisionStoreTTL
	}
	return &DecisionStore{
		runner:      runner,
		decisionTTL: decisionTTL,
	}
}

func normalizeDecisionTenant(tenantID string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		return "default"
	}
	return t
}

func DecisionRecordKey(decisionID string) string {
	return fmt.Sprintf("risk:decision:{%s}", strings.TrimSpace(decisionID))
}

func DecisionIdempKey(tenantID, key string) string {
	return fmt.Sprintf("risk:decide:idemp:{%s}:%s", normalizeDecisionTenant(tenantID), strings.TrimSpace(key))
}

func (s *DecisionStore) Save(ctx context.Context, d model.Decision) error {
	if s == nil || s.runner == nil {
		return errors.New("redis decision store runner not configured")
	}
	id := strings.TrimSpace(d.DecisionID)
	if id == "" {
		return errors.New("decisionID is required")
	}
	raw, err := json.Marshal(d)
	if err != nil {
		s.saveErrors.Add(1)
		return err
	}
	ttlSec := int64(s.decisionTTL.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}
	if err := redisSetEX(ctx, s.runner, DecisionRecordKey(id), string(raw), ttlSec); err != nil {
		s.saveErrors.Add(1)
		return err
	}
	s.saved.Add(1)
	return nil
}

func (s *DecisionStore) Get(ctx context.Context, decisionID string) (model.Decision, bool) {
	if s == nil || s.runner == nil {
		return model.Decision{}, false
	}
	id := strings.TrimSpace(decisionID)
	if id == "" {
		return model.Decision{}, false
	}
	raw, ok, err := redisGet(ctx, s.runner, DecisionRecordKey(id))
	if err != nil {
		s.getErrors.Add(1)
		return model.Decision{}, false
	}
	if !ok {
		s.misses.Add(1)
		return model.Decision{}, false
	}
	var dec model.Decision
	if err := json.Unmarshal([]byte(raw), &dec); err != nil {
		s.getErrors.Add(1)
		return model.Decision{}, false
	}
	s.hits.Add(1)
	return dec, true
}

func (s *DecisionStore) GetDecision(ctx context.Context, tenantID, key string) (model.DecisionView, bool, error) {
	if s == nil || s.runner == nil {
		return model.DecisionView{}, false, errors.New("redis decision store runner not configured")
	}
	k := strings.TrimSpace(key)
	if k == "" {
		return model.DecisionView{}, false, errors.New("idempotency key is required")
	}
	raw, ok, err := redisGet(ctx, s.runner, DecisionIdempKey(tenantID, k))
	if err != nil || !ok {
		return model.DecisionView{}, ok, err
	}
	var view model.DecisionView
	if err := json.Unmarshal([]byte(raw), &view); err != nil {
		return model.DecisionView{}, false, err
	}
	return view, true, nil
}

func (s *DecisionStore) PutDecisionIfAbsent(ctx context.Context, tenantID, key string, view model.DecisionView, ttl time.Duration) (model.DecisionView, bool, error) {
	if s == nil || s.runner == nil {
		return model.DecisionView{}, false, errors.New("redis decision store runner not configured")
	}
	k := strings.TrimSpace(key)
	if k == "" {
		return model.DecisionView{}, false, errors.New("idempotency key is required")
	}
	raw, err := json.Marshal(view)
	if err != nil {
		return model.DecisionView{}, false, err
	}
	ttlSec := int64(ttl.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}
	claimed, err := redisSetNXEX(ctx, s.runner, DecisionIdempKey(tenantID, k), string(raw), ttlSec)
	if err != nil {
		return model.DecisionView{}, false, err
	}
	if claimed {
		return view, true, nil
	}
	existing, ok, err := s.GetDecision(ctx, tenantID, k)
	if err != nil {
		return model.DecisionView{}, false, err
	}
	if !ok {
		return view, false, nil
	}
	return existing, false, nil
}

func (s *DecisionStore) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_decision_store_total Total Redis decision store operations by outcome\n")
	b.WriteString("# TYPE risk_decision_store_total counter\n")
	fmt.Fprintf(&b, "risk_decision_store_total{source=\"redis\",outcome=\"saved\"} %d\n", s.saved.Load())
	fmt.Fprintf(&b, "risk_decision_store_total{source=\"redis\",outcome=\"save_error\"} %d\n", s.saveErrors.Load())
	fmt.Fprintf(&b, "risk_decision_store_total{source=\"redis\",outcome=\"hit\"} %d\n", s.hits.Load())
	fmt.Fprintf(&b, "risk_decision_store_total{source=\"redis\",outcome=\"miss\"} %d\n", s.misses.Load())
	fmt.Fprintf(&b, "risk_decision_store_total{source=\"redis\",outcome=\"get_error\"} %d\n", s.getErrors.Load())
	return b.String()
}
