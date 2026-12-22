package redis

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/model"
	"github.com/chinwe/risk-platform/internal/service"
)

func TestRedisDecisionStoreSaveGetAndPutIfAbsent(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	defer srv.Close()

	client := NewClient(srv.Addr(), "", 0)
	defer func() { _ = client.Close() }()

	store := NewDecisionStore(client, time.Hour)
	ctx := context.Background()

	dec := model.Decision{
		DecisionID: "dec_1000_pod-a_1",
		RequestID:  "req-1",
		Subject: model.Subject{
			Type:       "user",
			ID:         "u_1",
			TenantID:   "t_A",
			TenantTier: model.TierConsumer,
		},
		Action:         "auth.login",
		EventType:      "auth.login",
		RuleSetVersion: "v1.0.0",
		EngineVersion:  service.EngineVersion,
		Result: model.EvaluationResult{
			Effect:         model.EffectReject,
			Score:          90,
			ReasonCategory: model.ReasonCredentialRisk,
			Hits: []model.Hit{
				{RuleID: "R-01", RuleName: "CRED_STUFFING_BURST", Effect: model.EffectReject, Score: 90, Category: model.ReasonCredentialRisk},
			},
		},
		FeatureSnapshot: map[string]any{
			"login_fail_accounts_ip24": float64(25),
			"did_account_cnt_7d":       float64(5),
			"asn_type":                 "idc",
		},
		EventSnapshot: map[string]any{
			"sid":     "sid-1",
			"payload": map[string]any{"result": "fail"},
		},
		DecidedAtMillis: 1000,
		EvaluatedAt:     "2026-12-21T00:00:01Z",
	}

	if err := store.Save(ctx, dec); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	got, ok := store.Get(ctx, dec.DecisionID)
	if !ok {
		t.Fatalf("expected Get hit for %s", dec.DecisionID)
	}
	if got.DecisionID != dec.DecisionID || got.Result.Effect != model.EffectReject || len(got.Result.Hits) != 1 {
		t.Fatalf("unexpected round-tripped Decision: %+v", got)
	}
	if _, ok := store.Get(ctx, "dec_nonexistent"); ok {
		t.Fatalf("expected miss for nonexistent decision")
	}

	viewA := model.DecisionView{
		DecisionID:     "dec_1000_pod-a_1",
		Effect:         model.EffectReject,
		ReasonCategory: model.ReasonCredentialRisk,
		TTLSec:         60,
		Obligations:    []string{},
		EvaluatedAt:    "2026-12-21T00:00:01Z",
	}
	viewB := model.DecisionView{
		DecisionID:     "dec_1001_pod-b_1",
		Effect:         model.EffectPass,
		ReasonCategory: model.ReasonPolicy,
		TTLSec:         60,
		Obligations:    []string{},
		EvaluatedAt:    "2026-12-21T00:00:02Z",
	}

	winner1, won1, err := store.PutDecisionIfAbsent(ctx, "t_A", "idem-1", viewA, 10*time.Minute)
	if err != nil || !won1 || winner1.DecisionID != viewA.DecisionID {
		t.Fatalf("first PutDecisionIfAbsent expected won=true viewA, got (%+v, %v, %v)", winner1, won1, err)
	}
	winner2, won2, err := store.PutDecisionIfAbsent(ctx, "t_A", "idem-1", viewB, 10*time.Minute)
	if err != nil || won2 || winner2.DecisionID != viewA.DecisionID || winner2.Effect != model.EffectReject {
		t.Fatalf("second PutDecisionIfAbsent expected won=false viewA, got (%+v, %v, %v)", winner2, won2, err)
	}

	// Tenant isolation: same key under t_B wins independently.
	winnerB, wonB, err := store.PutDecisionIfAbsent(ctx, "t_B", "idem-1", viewB, 10*time.Minute)
	if err != nil || !wonB || winnerB.DecisionID != viewB.DecisionID {
		t.Fatalf("other tenant PutDecisionIfAbsent expected won=true viewB, got (%+v, %v, %v)", winnerB, wonB, err)
	}

	// Verify stored idempotency payload contains no internal fields.
	rawIdemp, ok, err := redisGet(ctx, client, DecisionIdempKey("t_A", "idem-1"))
	if err != nil || !ok {
		t.Fatalf("expected raw idemp key in Redis: ok=%v err=%v", ok, err)
	}
	for _, forbidden := range []string{"score", "hits", "featureSnapshot", "ruleName", "cohort", "shadow", "tenantTier"} {
		if strings.Contains(rawIdemp, forbidden) {
			t.Fatalf("idempotency Redis payload leaked internal field %q: %s", forbidden, rawIdemp)
		}
	}

	metricsText := store.PrometheusMetrics()
	for _, want := range []string{
		`risk_decision_store_total{source="redis",outcome="saved"} 1`,
		`risk_decision_store_total{source="redis",outcome="hit"} 1`,
		`risk_decision_store_total{source="redis",outcome="miss"} 1`,
	} {
		if !strings.Contains(metricsText, want) {
			t.Fatalf("metrics missing %q:\n%s", want, metricsText)
		}
	}
}

func TestCrossInstanceDecisionIdempotencyAndReplayOverRedis(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	defer srv.Close()

	clientA := NewClient(srv.Addr(), "", 0)
	defer func() { _ = clientA.Close() }()
	clientB := NewClient(srv.Addr(), "", 0)
	defer func() { _ = clientB.Close() }()

	sandbox, err := engine.NewSafeExpressions(engine.StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := engine.NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("NewRuleCompiler: %v", err)
	}
	specs, err := engine.LoadRulesFromDir(filepath.Join("..", "..", "..", "configs", "rules"))
	if err != nil {
		t.Fatalf("LoadRulesFromDir: %v", err)
	}
	rs, err := compiler.CompileAll("v1.0.0", specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}

	engA := engine.NewRuleEngine(rs, sandbox, nil)
	engB := engine.NewRuleEngine(rs, sandbox, nil)
	smA := degrade.NewStateMachine(degrade.StandardPolicy())
	smB := degrade.NewStateMachine(degrade.StandardPolicy())

	redisStoreA := NewDecisionStore(clientA, time.Hour)
	redisStoreB := NewDecisionStore(clientB, time.Hour)

	svcA := service.NewRiskDecideService(engA, service.StaticFeatureProvider{}, smA, service.NewTieredDecisionStore(service.NewMemoryDecisionStore(), redisStoreA))
	svcA.SetReplicaID("pod-a")
	svcA.SetIdempotencyStore(redisStoreA)

	svcB := service.NewRiskDecideService(engB, service.StaticFeatureProvider{}, smB, service.NewTieredDecisionStore(service.NewMemoryDecisionStore(), redisStoreB))
	svcB.SetReplicaID("pod-b")
	svcB.SetIdempotencyStore(redisStoreB)

	ctx := context.Background()
	req := service.DecideRequest{
		RequestID:      "req-redis-xpod-1",
		IdempotencyKey: "idem-redis-xpod-1",
		SubjectType:    "user",
		SubjectID:      "u_xpod",
		TenantID:       "t_A",
		Action:         "auth.login",
		EventType:      "auth.login",
		SID:            "sid-xpod-1",
		Payload:        map[string]any{"result": "fail"},
		Features: map[string]any{
			"login_fail_accounts_ip24": 30,
			"did_account_cnt_7d":       5,
			"asn_type":                 "idc",
		},
	}

	viewA := svcA.Evaluate(ctx, req, 1700000000000)
	if viewA.Effect != model.EffectReject {
		t.Fatalf("expected REJECT on Pod A, got %+v", viewA)
	}

	// Retry on Pod B with benign features -> must return Pod A's cached DecisionView via Redis.
	reqB := req
	reqB.Features = map[string]any{"login_fail_accounts_ip24": 0}
	viewB := svcB.Evaluate(ctx, reqB, 1700000001000)
	if viewB.DecisionID != viewA.DecisionID || viewB.Effect != model.EffectReject {
		t.Fatalf("expected cross-pod Redis idempotency match: A=%+v B=%+v", viewA, viewB)
	}

	// Replay Pod A's decision on Pod B via Redis DecisionStore.
	decOnB, ok := svcB.Store().Get(ctx, viewA.DecisionID)
	if !ok {
		t.Fatalf("expected Pod B to resolve decision %s from Redis", viewA.DecisionID)
	}
	replayRes := engine.NewReplayService(engB).Replay(decOnB)
	if !replayRes.Consistent {
		t.Fatalf("expected consistent cross-pod replay, got diffs=%v", replayRes.Diffs)
	}
}
