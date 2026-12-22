package service

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/model"
)

func TestDecideServiceWhitelistIdempotencyAndDegradeFirst(t *testing.T) {
	sandbox, _ := engine.NewSafeExpressions(engine.StandardJitter())
	compiler, _ := engine.NewRuleCompiler(sandbox)
	specs, _ := engine.LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	rs, err := compiler.CompileAll("v1", specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	eng := engine.NewRuleEngine(rs, sandbox, nil)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())
	svc := NewRiskDecideService(eng, StaticFeatureProvider{}, sm, NewMemoryDecisionStore())

	req := DecideRequest{
		RequestID:      "req-1",
		IdempotencyKey: "idem-1",
		SubjectType:    "user",
		SubjectID:      "u_1",
		TenantID:       "t_A",
		Action:         "auth.login",
		EventType:      "auth.login",
		SID:            "sid-1",
		Payload:        map[string]any{"result": "fail"},
		Features: map[string]any{
			"login_fail_accounts_ip24": 30,
			"did_account_cnt_7d":       5,
			"asn_type":                 "proxy",
		},
	}

	v1 := svc.Evaluate(context.Background(), req, 1000)
	if v1.Effect != model.EffectReject {
		t.Fatalf("expected REJECT, got %s", v1.Effect)
	}

	raw, _ := json.Marshal(v1)
	wire := string(raw)
	for _, forbidden := range []string{"score", "hits", "R-01", "featureSnapshot", "CRED_STUFFING"} {
		if strings.Contains(wire, forbidden) {
			t.Fatalf("DecisionView leaked internal field %q: %s", forbidden, wire)
		}
	}

	req.Features = map[string]any{"login_fail_accounts_ip24": 0}
	v2 := svc.Evaluate(context.Background(), req, 2000)
	if v2.DecisionID != v1.DecisionID || v2.Effect != v1.Effect {
		t.Fatalf("idempotency broken: v1=%+v v2=%+v", v1, v2)
	}

	sm.OnSignal(false, 1.0, 500, 3000)
	exportReq := DecideRequest{
		RequestID:   "req-export",
		SubjectType: "user",
		SubjectID:   "u_1",
		TenantID:    "t_A",
		Action:      "video:export",
		EventType:   "video.export",
	}
	vDeg := svc.Evaluate(context.Background(), exportReq, 4000)
	if !vDeg.Degraded || vDeg.Effect != model.EffectReject {
		t.Fatalf("expected degraded fail-closed REJECT on export, got %+v", vDeg)
	}
}

func TestDecisionViewChallengeAlternativesAndFallbackObligations(t *testing.T) {
	sandbox, _ := engine.NewSafeExpressions(engine.StandardJitter())
	compiler, _ := engine.NewRuleCompiler(sandbox)

	faceSpec := engine.RuleSpec{
		ID:       "R-FACE",
		Name:     "FACE_STEP_UP",
		Version:  1,
		Status:   "gray",
		Threats:  []string{"AT1-3.1"},
		When:     engine.WhenSpec{Event: "auth.step_up"},
		Features: []string{"did_new_for_account"},
		Expr:     "did_new_for_account == true",
		Priority: 90,
		Score:    50,
		Decision: model.EffectChallenge,
		Category: model.ReasonDeviceRisk,
		Action: []map[string]any{
			{"challenge": map[string]any{
				"type":         "face",
				"method":       "liveness_v2",
				"ttl":          300,
				"alternatives": []any{"passkey", "manual_review"},
			}},
		},
	}
	prodSpecs, err := engine.LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	if err != nil {
		t.Fatalf("LoadRulesFromDir: %v", err)
	}
	rs, err := compiler.CompileAll("v-wire", append(prodSpecs, faceSpec))
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	eng := engine.NewRuleEngine(rs, sandbox, nil)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())
	svc := NewRiskDecideService(eng, StaticFeatureProvider{}, sm, NewMemoryDecisionStore())

	faceView := svc.Evaluate(context.Background(), DecideRequest{
		RequestID:   "req-face",
		SubjectType: "user",
		SubjectID:   "u_1",
		TenantID:    "t_A",
		Action:      "auth.step_up",
		EventType:   "auth.step_up",
		SID:         "sid-face",
		Features:    map[string]any{"did_new_for_account": true},
	}, 5000)

	if faceView.Effect != model.EffectChallenge || faceView.Challenge == nil {
		t.Fatalf("expected CHALLENGE with Challenge payload, got %+v", faceView)
	}
	wantAlts := []string{"passkey", "manual_review"}
	if !reflect.DeepEqual(faceView.Challenge.Alternatives, wantAlts) {
		t.Fatalf("expected alternatives %v, got %v", wantAlts, faceView.Challenge.Alternatives)
	}
	rawFace, _ := json.Marshal(faceView)
	for _, forbidden := range []string{"score", "hits", "R-FACE", "FACE_STEP_UP", "featureSnapshot"} {
		if strings.Contains(string(rawFace), forbidden) {
			t.Fatalf("DecisionView leaked %q: %s", forbidden, string(rawFace))
		}
	}

	fbView := svc.Evaluate(context.Background(), DecideRequest{
		RequestID:   "req-fb",
		SubjectType: "user",
		SubjectID:   "u_1",
		TenantID:    "t_A",
		Action:      "auth.login",
		EventType:   "auth.login",
		SID:         "sid-fb",
		Payload:     map[string]any{"result": "fail"},
		Features:    map[string]any{"did_account_cnt_7d": 4, "asn_type": "idc"},
	}, 6000)

	if fbView.Effect != model.EffectChallenge || fbView.Degraded {
		t.Fatalf("expected non-degraded CHALLENGE on missing feature fallback, got %+v", fbView)
	}
	if fbView.Challenge == nil || fbView.Challenge.Type != "mfa" || fbView.Challenge.Method != "default" {
		t.Fatalf("expected default mfa challenge on fallback, got %+v", fbView.Challenge)
	}
	if !reflect.DeepEqual(fbView.Obligations, []string{"feature_fallback_challenge"}) {
		t.Fatalf("expected feature_fallback_challenge obligation, got %v", fbView.Obligations)
	}
	rawFB, _ := json.Marshal(fbView)
	for _, forbidden := range []string{"score", "hits", "R-01", "featureSnapshot"} {
		if strings.Contains(string(rawFB), forbidden) {
			t.Fatalf("fallback DecisionView leaked %q: %s", forbidden, string(rawFB))
		}
	}
}

func TestDecideServiceShadowAndCanaryRouting(t *testing.T) {
	sandbox, err := engine.NewSafeExpressions(engine.StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := engine.NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("NewRuleCompiler: %v", err)
	}
	primarySpecs, err := engine.LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	if err != nil {
		t.Fatalf("LoadRulesFromDir: %v", err)
	}
	primaryRS, err := compiler.CompileAll("v1-primary", primarySpecs)
	if err != nil {
		t.Fatalf("CompileAll primary: %v", err)
	}

	candSpecs := make([]engine.RuleSpec, len(primarySpecs))
	copy(candSpecs, primarySpecs)
	for i := range candSpecs {
		if candSpecs[i].ID == "R-01" {
			candSpecs[i].Decision = model.EffectChallenge
			for j := range candSpecs[i].Tests {
				if candSpecs[i].Tests[j].Expect == model.EffectReject {
					candSpecs[i].Tests[j].Expect = model.EffectChallenge
				}
			}
		}
	}
	candidateRS, err := compiler.CompileAll("v2-candidate", candSpecs)
	if err != nil {
		t.Fatalf("CompileAll candidate: %v", err)
	}

	eng := engine.NewRuleEngine(primaryRS, sandbox, nil)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())
	store := NewMemoryDecisionStore()
	svc := NewRiskDecideService(eng, StaticFeatureProvider{}, sm, store)

	if err := svc.Router().Swap(&engine.PolicySnapshot{
		Primary:   primaryRS,
		Candidate: candidateRS,
		Mode:      engine.ModeShadow,
	}); err != nil {
		t.Fatalf("Swap shadow: %v", err)
	}

	req := DecideRequest{
		RequestID:   "req-shadow-1",
		SubjectType: "user",
		SubjectID:   "u_shadow",
		TenantID:    "t_A",
		Action:      "auth.login",
		EventType:   "auth.login",
		SID:         "sid-shadow-1",
		Payload:     map[string]any{"result": "fail"},
		Features: map[string]any{
			"login_fail_accounts_ip24": 25,
			"did_account_cnt_7d":       4,
			"asn_type":                 "idc",
		},
	}

	view := svc.Evaluate(context.Background(), req, 1000)
	if view.Effect != model.EffectReject {
		t.Fatalf("shadow mode must preserve primary REJECT, got %s", view.Effect)
	}
	raw, _ := json.Marshal(view)
	for _, forbidden := range []string{"cohort", "shadow", "score", "hits", "ruleName", "featureSnapshot"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("DecisionView leaked %q: %s", forbidden, string(raw))
		}
	}

	dec, ok := store.Get(context.Background(), view.DecisionID)
	if !ok {
		t.Fatalf("decision %s not found in store", view.DecisionID)
	}
	if dec.Cohort != "primary" || dec.RuleSetVersion != "v1-primary" {
		t.Fatalf("unexpected stored decision routing metadata: cohort=%q version=%q", dec.Cohort, dec.RuleSetVersion)
	}
	if dec.Shadow == nil || dec.Shadow.RuleSetVersion != "v2-candidate" || dec.Shadow.Effect != model.EffectChallenge || !dec.Shadow.Diff {
		t.Fatalf("unexpected stored shadow evaluation: %+v", dec.Shadow)
	}

	if err := svc.Router().Swap(&engine.PolicySnapshot{
		Primary:           primaryRS,
		Candidate:         candidateRS,
		Mode:              engine.ModeCanary,
		CanaryBasisPoints: 10000,
	}); err != nil {
		t.Fatalf("Swap canary 100%%: %v", err)
	}

	req.RequestID = "req-canary-1"
	canaryView := svc.Evaluate(context.Background(), req, 2000)
	if canaryView.Effect != model.EffectChallenge {
		t.Fatalf("expected 100%% canary CHALLENGE, got %s", canaryView.Effect)
	}
	canaryDec, ok := store.Get(context.Background(), canaryView.DecisionID)
	if !ok || canaryDec.Cohort != "canary" || canaryDec.RuleSetVersion != "v2-candidate" {
		t.Fatalf("unexpected canary decision record: ok=%v dec=%+v", ok, canaryDec)
	}
}

func TestDecideServiceMultiTenantLayeringAndNonLeakage(t *testing.T) {
	sandbox, err := engine.NewSafeExpressions(engine.StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := engine.NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("NewRuleCompiler: %v", err)
	}
	specs, err := engine.LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	if err != nil {
		t.Fatalf("LoadRulesFromDir: %v", err)
	}
	rs, err := compiler.CompileAll("v-tenant", specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	eng := engine.NewRuleEngine(rs, sandbox, nil)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())
	store := NewMemoryDecisionStore()
	svc := NewRiskDecideService(eng, StaticFeatureProvider{}, sm, store)

	cView := svc.Evaluate(context.Background(), DecideRequest{
		RequestID:   "req-c-1",
		SubjectType: "user",
		SubjectID:   "u_c1",
		TenantID:    "t_c",
		TenantTier:  model.TierConsumer,
		Action:      "auth.login",
		EventType:   "auth.login",
		SID:         "sid-c-1",
		Payload:     map[string]any{"result": "fail"},
		Features: map[string]any{
			"login_fail_accounts_ip24": 20,
			"did_account_cnt_7d":       4,
			"asn_type":                 "broadband",
		},
	}, 1000)
	if cView.Effect != model.EffectReject {
		t.Fatalf("consumer expected REJECT, got %+v", cView)
	}

	proPassView := svc.Evaluate(context.Background(), DecideRequest{
		RequestID:   "req-pro-pass",
		SubjectType: "user",
		SubjectID:   "u_pro1",
		TenantID:    "t_pro",
		TenantTier:  model.TierProInstaller,
		Action:      "auth.login",
		EventType:   "auth.login",
		SID:         "sid-pro-pass",
		Payload:     map[string]any{"result": "fail"},
		Features: map[string]any{
			"login_fail_accounts_ip24": 20,
			"did_account_cnt_7d":       4,
			"asn_type":                 "broadband",
		},
	}, 2000)
	if proPassView.Effect != model.EffectPass {
		t.Fatalf("pro_installer 20/3 expected PASS, got %+v", proPassView)
	}

	proChallengeView := svc.Evaluate(context.Background(), DecideRequest{
		RequestID:   "req-pro-challenge",
		SubjectType: "user",
		SubjectID:   "u_pro2",
		TenantID:    "t_pro",
		TenantTier:  model.TierProInstaller,
		Action:      "auth.login",
		EventType:   "auth.login",
		SID:         "sid-pro-challenge",
		Payload:     map[string]any{"result": "fail"},
		Features: map[string]any{
			"login_fail_accounts_ip24": 20,
			"did_account_cnt_7d":       12,
			"asn_type":                 "broadband",
		},
	}, 3000)
	if proChallengeView.Effect != model.EffectChallenge {
		t.Fatalf("pro_installer 20/12 expected CHALLENGE, got %+v", proChallengeView)
	}

	for _, v := range []model.DecisionView{cView, proPassView, proChallengeView} {
		raw, _ := json.Marshal(v)
		wire := string(raw)
		for _, forbidden := range []string{"tenantTier", "scope", "overridden_by", "R-01-PRO", "cohort", "shadow", "score", "hits", "ruleName", "featureSnapshot"} {
			if strings.Contains(wire, forbidden) {
				t.Fatalf("DecisionView leaked %q: %s", forbidden, wire)
			}
		}
	}

	stored, ok := store.Get(context.Background(), proPassView.DecisionID)
	if !ok {
		t.Fatalf("pro_installer decision not stored")
	}
	if stored.Subject.TenantTier != model.TierProInstaller {
		t.Fatalf("expected stored TenantTier=%q, got %q", model.TierProInstaller, stored.Subject.TenantTier)
	}
	foundSkip := false
	for _, sk := range stored.Result.Skips {
		if sk.RuleID == "R-01" && sk.Reason == "overridden_by:R-01-PRO" {
			foundSkip = true
			break
		}
	}
	if !foundSkip {
		t.Fatalf("expected stored skip overridden_by:R-01-PRO, got %+v", stored.Result.Skips)
	}
}

type fakeDistributedIdempStore struct {
	entries  map[string]model.DecisionView
	failNext bool
	getCalls int
	putCalls int
}

func newFakeDistributedIdempStore() *fakeDistributedIdempStore {
	return &fakeDistributedIdempStore{entries: make(map[string]model.DecisionView)}
}

func (f *fakeDistributedIdempStore) GetDecision(_ context.Context, tenantID, key string) (model.DecisionView, bool, error) {
	f.getCalls++
	if f.failNext {
		return model.DecisionView{}, false, context.DeadlineExceeded
	}
	v, ok := f.entries[tenantID+":"+key]
	return v, ok, nil
}

func (f *fakeDistributedIdempStore) PutDecisionIfAbsent(_ context.Context, tenantID, key string, view model.DecisionView, _ time.Duration) (model.DecisionView, bool, error) {
	f.putCalls++
	if f.failNext {
		return model.DecisionView{}, false, context.DeadlineExceeded
	}
	k := tenantID + ":" + key
	if existing, ok := f.entries[k]; ok {
		return existing, false, nil
	}
	f.entries[k] = view
	return view, true, nil
}

func TestBoundedMemoryDecisionStoreFIFOEviction(t *testing.T) {
	store := NewBoundedMemoryDecisionStore(3)
	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		id := fmt.Sprintf("dec_%d", i)
		if err := store.Save(ctx, model.Decision{DecisionID: id}); err != nil {
			t.Fatalf("Save %s: %v", id, err)
		}
	}
	if store.Len() != 3 {
		t.Fatalf("expected bounded Len=3, got %d", store.Len())
	}
	for _, evicted := range []string{"dec_1", "dec_2"} {
		if _, ok := store.Get(ctx, evicted); ok {
			t.Fatalf("expected %s to be evicted", evicted)
		}
	}
	for _, kept := range []string{"dec_3", "dec_4", "dec_5"} {
		if _, ok := store.Get(ctx, kept); !ok {
			t.Fatalf("expected %s to remain", kept)
		}
	}
}

func TestDecideServiceBoundedIdempotencyAndTenantIsolation(t *testing.T) {
	sandbox, _ := engine.NewSafeExpressions(engine.StandardJitter())
	compiler, _ := engine.NewRuleCompiler(sandbox)
	specs, _ := engine.LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	rs, err := compiler.CompileAll("v-bound", specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	eng := engine.NewRuleEngine(rs, sandbox, nil)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())
	svc := NewRiskDecideService(eng, StaticFeatureProvider{}, sm, NewMemoryDecisionStore())
	svc.SetReplicaID("pod-a:01")
	svc.SetIdempotencyLimits(3, 5*time.Second)

	makeReq := func(tenant, key string, failCount int) DecideRequest {
		return DecideRequest{
			RequestID:      "req-" + tenant + "-" + key,
			IdempotencyKey: key,
			SubjectType:    "user",
			SubjectID:      "u_1",
			TenantID:       tenant,
			Action:         "auth.login",
			EventType:      "auth.login",
			SID:            "sid-" + key,
			Payload:        map[string]any{"result": "fail"},
			Features: map[string]any{
				"login_fail_accounts_ip24": failCount,
				"did_account_cnt_7d":       5,
				"asn_type":                 "idc",
			},
		}
	}

	vA := svc.Evaluate(context.Background(), makeReq("t_A", "shared-key", 25), 1000)
	if vA.Effect != model.EffectReject {
		t.Fatalf("expected tenant A REJECT, got %+v", vA)
	}
	if !strings.Contains(vA.DecisionID, "_pod-a_01_") {
		t.Fatalf("expected sanitized replica tag in decisionId, got %q", vA.DecisionID)
	}

	// Same idempotency key under a different tenant must not collide.
	vB := svc.Evaluate(context.Background(), makeReq("t_B", "shared-key", 0), 1100)
	if vB.Effect != model.EffectPass || vB.DecisionID == vA.DecisionID {
		t.Fatalf("cross-tenant idempotency collision: vA=%+v vB=%+v", vA, vB)
	}

	// Insert additional keys to exceed maxEntries=3 and verify strict bound + FIFO eviction.
	_ = svc.Evaluate(context.Background(), makeReq("t_A", "k3", 0), 1200)
	_ = svc.Evaluate(context.Background(), makeReq("t_A", "k4", 0), 1300)
	_ = svc.Evaluate(context.Background(), makeReq("t_A", "k5", 0), 1400)
	if got := svc.IdempotencyCacheLen(); got > 3 {
		t.Fatalf("idempotency cache exceeded bound 3: got %d", got)
	}

	// Original t_A/shared-key was oldest and evicted, so re-evaluating with benign features produces a new PASS decision.
	vAAfterEvict := svc.Evaluate(context.Background(), makeReq("t_A", "shared-key", 0), 1500)
	if vAAfterEvict.DecisionID == vA.DecisionID || vAAfterEvict.Effect != model.EffectPass {
		t.Fatalf("expected evicted key to re-evaluate, got %+v (old %+v)", vAAfterEvict, vA)
	}

	// After TTL expiry (5000ms), cached k5 expires cleanly and re-evaluates.
	vK5Expired := svc.Evaluate(context.Background(), makeReq("t_A", "k5", 25), 7000)
	if vK5Expired.Effect != model.EffectReject {
		t.Fatalf("expected expired k5 to re-evaluate as REJECT, got %+v", vK5Expired)
	}

	metricsText := svc.PrometheusMetrics()
	if !strings.Contains(metricsText, `risk_decide_idemp_total{outcome="evicted"}`) {
		t.Fatalf("expected evicted metric in %s", metricsText)
	}
}

func TestDecideServiceDistributedIdempotencyTieredStoreAndFailOpen(t *testing.T) {
	sandbox, _ := engine.NewSafeExpressions(engine.StandardJitter())
	compiler, _ := engine.NewRuleCompiler(sandbox)
	specs, _ := engine.LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	rs, err := compiler.CompileAll("v-dist", specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	engA := engine.NewRuleEngine(rs, sandbox, nil)
	engB := engine.NewRuleEngine(rs, sandbox, nil)
	smA := degrade.NewStateMachine(degrade.StandardPolicy())
	smB := degrade.NewStateMachine(degrade.StandardPolicy())

	sharedRemoteDecisions := NewMemoryDecisionStore()
	sharedIdemp := newFakeDistributedIdempStore()

	localA := NewMemoryDecisionStore()
	localB := NewMemoryDecisionStore()
	tieredA := NewTieredDecisionStore(localA, sharedRemoteDecisions)
	tieredB := NewTieredDecisionStore(localB, sharedRemoteDecisions)

	svcA := NewRiskDecideService(engA, StaticFeatureProvider{}, smA, tieredA)
	svcA.SetReplicaID("pod-a")
	svcA.SetIdempotencyStore(sharedIdemp)

	svcB := NewRiskDecideService(engB, StaticFeatureProvider{}, smB, tieredB)
	svcB.SetReplicaID("pod-b")
	svcB.SetIdempotencyStore(sharedIdemp)

	req := DecideRequest{
		RequestID:      "req-dist-1",
		IdempotencyKey: "idem-dist-1",
		SubjectType:    "user",
		SubjectID:      "u_dist",
		TenantID:       "t_A",
		Action:         "auth.login",
		EventType:      "auth.login",
		SID:            "sid-dist-1",
		Payload:        map[string]any{"result": "fail"},
		Features: map[string]any{
			"login_fail_accounts_ip24": 30,
			"did_account_cnt_7d":       5,
			"asn_type":                 "idc",
		},
	}

	viewA := svcA.Evaluate(context.Background(), req, 1000)
	if viewA.Effect != model.EffectReject {
		t.Fatalf("expected Pod A REJECT, got %+v", viewA)
	}

	// Retry on Pod B with different features must hit distributed idempotency and return Pod A's exact DecisionView.
	retryReq := req
	retryReq.Features = map[string]any{"login_fail_accounts_ip24": 0}
	viewB := svcB.Evaluate(context.Background(), retryReq, 1500)
	if viewB.DecisionID != viewA.DecisionID || viewB.Effect != viewA.Effect {
		t.Fatalf("cross-pod idempotency mismatch: A=%+v B=%+v", viewA, viewB)
	}
	if !strings.Contains(svcB.PrometheusMetrics(), `risk_decide_idemp_total{outcome="remote_hit"} 1`) {
		t.Fatalf("expected remote_hit=1 on Pod B, got:\n%s", svcB.PrometheusMetrics())
	}

	// Second retry on Pod B hits Pod B's backfilled local cache without hitting remote again.
	prevGets := sharedIdemp.getCalls
	viewB2 := svcB.Evaluate(context.Background(), retryReq, 1600)
	if viewB2.DecisionID != viewA.DecisionID || sharedIdemp.getCalls != prevGets {
		t.Fatalf("expected local cache backfill hit on Pod B (getCalls before=%d after=%d)", prevGets, sharedIdemp.getCalls)
	}

	// Cross-pod replay lookup via TieredDecisionStore on Pod B finds Pod A's decision without mutating localB.
	replayedDec, ok := tieredB.Get(context.Background(), viewA.DecisionID)
	if !ok || replayedDec.DecisionID != viewA.DecisionID {
		t.Fatalf("expected Pod B TieredDecisionStore to find %s from remote", viewA.DecisionID)
	}
	if localB.Len() != 0 {
		t.Fatalf("TieredDecisionStore.Get must not duplicate records into localB, got len=%d", localB.Len())
	}

	// Fail-open when distributed idempotency store fails.
	sharedIdemp.failNext = true
	failOpenReq := req
	failOpenReq.IdempotencyKey = "idem-failopen-1"
	viewFO := svcB.Evaluate(context.Background(), failOpenReq, 2000)
	if viewFO.Effect != model.EffectReject || viewFO.Degraded {
		t.Fatalf("expected non-degraded fail-open REJECT when idempStore errors, got %+v", viewFO)
	}
	if !strings.Contains(svcB.PrometheusMetrics(), `risk_decide_idemp_total{outcome="remote_error"}`) {
		t.Fatalf("expected remote_error metric after idempStore failure, got:\n%s", svcB.PrometheusMetrics())
	}
}

