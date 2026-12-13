package engine

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/chinwe/risk-platform/internal/model"
)

func compileTestRuleSet(t *testing.T, version string, decision model.Effect, score int) *RuleSet {
	t.Helper()
	sandbox, err := NewSafeExpressions(StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("NewRuleCompiler: %v", err)
	}
	spec := RuleSpec{
		ID:       "R-TEST",
		Name:     "TEST_LOGIN_RULE",
		Version:  1,
		Status:   "gray",
		Threats:  []string{"AT1-2.1"},
		When:     WhenSpec{Event: "auth.login"},
		Features:         []string{"login_fail_accounts_ip24", "did_account_cnt_7d"},
		Expr:             "jgte(login_fail_accounts_ip24, 10) and jgte(did_account_cnt_7d, 1)",
		Priority:         100,
		Score:            score,
		Decision:         decision,
		Category:         model.ReasonCredentialRisk,
		EvidenceRequired: 2,
	}
	rs, err := compiler.CompileAll(version, []RuleSpec{spec})
	if err != nil {
		t.Fatalf("CompileAll(%s): %v", version, err)
	}
	return rs
}

func newRouterTestEngine(t *testing.T, rs *RuleSet) *RuleEngine {
	t.Helper()
	sandbox, err := NewSafeExpressions(StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	return NewRuleEngine(rs, sandbox, nil)
}

func TestDeterministicBucketStabilityAndDistribution(t *testing.T) {
	b1 := DeterministicBucket("t_A", "u_42", "sid-1")
	b2 := DeterministicBucket("t_A", "u_42", "sid-999")
	if b1 != b2 {
		t.Fatalf("expected identical bucket for same tenant/subject, got %d vs %d", b1, b2)
	}
	if b1 < 0 || b1 >= 10000 {
		t.Fatalf("bucket out of range: %d", b1)
	}

	sid1 := DeterministicBucket("", "", "sid-only-1")
	sid2 := DeterministicBucket("", "", "sid-only-1")
	if sid1 != sid2 {
		t.Fatalf("expected deterministic sid fallback bucket, got %d vs %d", sid1, sid2)
	}

	canaryHits := 0
	const total = 1000
	for i := 0; i < total; i++ {
		if DeterministicBucket("t_dist", fmt.Sprintf("u_%d", i), "") < 2000 {
			canaryHits++
		}
	}
	if canaryHits < 150 || canaryHits > 250 {
		t.Fatalf("expected 20%% canary in [150, 250] out of %d, got %d", total, canaryHits)
	}
}

func TestPolicyRouterPrimaryOnlyAndShadowIsolation(t *testing.T) {
	primaryRS := compileTestRuleSet(t, "v1-primary", model.EffectChallenge, 40)
	candidateRS := compileTestRuleSet(t, "v2-candidate", model.EffectReject, 80)
	eng := newRouterTestEngine(t, primaryRS)
	router := NewPolicyRouter(eng)

	in := EvalInput{
		EventType: "auth.login",
		SID:       "sid-1",
		TenantID:  "t_A",
		SubjectID: "u_1",
		Features:  map[string]any{"login_fail_accounts_ip24": 15, "did_account_cnt_7d": 3},
		NowMillis: 1000,
	}

	resPrimary := router.Evaluate(in)
	if resPrimary.Cohort != "primary" || resPrimary.LiveVersion != "v1-primary" {
		t.Fatalf("unexpected primary route result: %+v", resPrimary)
	}
	if resPrimary.Live.Effect != model.EffectChallenge || resPrimary.Shadow != nil || resPrimary.ShadowDiff {
		t.Fatalf("unexpected primary evaluation: %+v", resPrimary)
	}
	if got := eng.HitCount("R-TEST"); got != 1 {
		t.Fatalf("expected 1 live hit, got %d", got)
	}

	if err := router.Swap(&PolicySnapshot{
		Primary:   primaryRS,
		Candidate: candidateRS,
		Mode:      ModeShadow,
	}); err != nil {
		t.Fatalf("Swap(shadow): %v", err)
	}

	resShadow := router.Evaluate(in)
	if resShadow.Cohort != "primary" || resShadow.LiveVersion != "v1-primary" {
		t.Fatalf("expected primary cohort in shadow mode, got %+v", resShadow)
	}
	if resShadow.Live.Effect != model.EffectChallenge {
		t.Fatalf("shadow mode must not alter live effect, got %s", resShadow.Live.Effect)
	}
	if resShadow.Shadow == nil || resShadow.Shadow.Effect != model.EffectReject || resShadow.ShadowVersion != "v2-candidate" {
		t.Fatalf("unexpected shadow result: %+v", resShadow)
	}
	if !resShadow.ShadowDiff {
		t.Fatalf("expected ShadowDiff=true for CHALLENGE vs REJECT")
	}
	if got := eng.HitCount("R-TEST"); got != 2 {
		t.Fatalf("shadow evaluation polluted live HitCount: expected 2, got %d", got)
	}

	missIn := EvalInput{
		EventType: "auth.login",
		SID:       "sid-2",
		TenantID:  "t_A",
		SubjectID: "u_2",
		Features:  map[string]any{"login_fail_accounts_ip24": 2, "did_account_cnt_7d": 1},
		NowMillis: 2000,
	}
	resMatch := router.Evaluate(missIn)
	if resMatch.Shadow == nil || resMatch.ShadowDiff {
		t.Fatalf("expected shadow match on PASS vs PASS, got %+v", resMatch)
	}
}

func TestPolicyRouterCanaryAndShadowNonCanary(t *testing.T) {
	primaryRS := compileTestRuleSet(t, "v1-primary", model.EffectChallenge, 40)
	candidateRS := compileTestRuleSet(t, "v2-canary", model.EffectReject, 80)
	eng := newRouterTestEngine(t, primaryRS)
	router := NewPolicyRouter(eng)

	in := EvalInput{
		EventType: "auth.login",
		SID:       "sid-canary",
		TenantID:  "t_A",
		SubjectID: "u_canary",
		Features:  map[string]any{"login_fail_accounts_ip24": 20, "did_account_cnt_7d": 3},
		NowMillis: 1000,
	}

	if err := router.Swap(&PolicySnapshot{
		Primary:           primaryRS,
		Candidate:         candidateRS,
		Mode:              ModeCanary,
		CanaryBasisPoints: 0,
		ShadowNonCanary:   true,
	}); err != nil {
		t.Fatalf("Swap(0%%): %v", err)
	}
	r0 := router.Evaluate(in)
	if r0.Cohort != "primary" || r0.Live.Effect != model.EffectChallenge {
		t.Fatalf("expected primary at 0%% canary, got %+v", r0)
	}
	if r0.Shadow == nil || r0.Shadow.Effect != model.EffectReject || !r0.ShadowDiff {
		t.Fatalf("expected shadow eval on non-canary traffic, got %+v", r0)
	}

	if err := router.Swap(&PolicySnapshot{
		Primary:           primaryRS,
		Candidate:         candidateRS,
		Mode:              ModeCanary,
		CanaryBasisPoints: 10000,
		ShadowNonCanary:   true,
	}); err != nil {
		t.Fatalf("Swap(100%%): %v", err)
	}
	r100 := router.Evaluate(in)
	if r100.Cohort != "canary" || r100.LiveVersion != "v2-canary" || r100.Live.Effect != model.EffectReject {
		t.Fatalf("expected canary at 100%%, got %+v", r100)
	}
	if r100.Shadow != nil {
		t.Fatalf("canary cohort must not run redundant shadow eval, got %+v", r100.Shadow)
	}

	if err := router.Swap(&PolicySnapshot{
		Primary:           primaryRS,
		Candidate:         candidateRS,
		Mode:              ModeCanary,
		CanaryBasisPoints: 5000,
	}); err != nil {
		t.Fatalf("Swap(50%%): %v", err)
	}
	canaryCount := 0
	for i := 0; i < 200; i++ {
		sub := fmt.Sprintf("u_split_%d", i)
		first := router.Evaluate(EvalInput{
			EventType: "auth.login",
			TenantID:  "t_A",
			SubjectID: sub,
			Features:  map[string]any{"login_fail_accounts_ip24": 20, "did_account_cnt_7d": 3},
		})
		second := router.Evaluate(EvalInput{
			EventType: "auth.login",
			TenantID:  "t_A",
			SubjectID: sub,
			Features:  map[string]any{"login_fail_accounts_ip24": 20, "did_account_cnt_7d": 3},
		})
		if first.Cohort != second.Cohort || first.Live.Effect != second.Live.Effect {
			t.Fatalf("non-deterministic canary routing for %s", sub)
		}
		if first.Cohort == "canary" {
			canaryCount++
		}
	}
	if canaryCount < 70 || canaryCount > 130 {
		t.Fatalf("expected ~50%% canary split out of 200, got %d", canaryCount)
	}
}

func TestPolicyRouterSwapValidationAndConcurrentRace(t *testing.T) {
	primaryRS := compileTestRuleSet(t, "v1", model.EffectChallenge, 40)
	candidateRS := compileTestRuleSet(t, "v2", model.EffectReject, 80)
	eng := newRouterTestEngine(t, primaryRS)
	router := NewPolicyRouter(eng)

	invalid := []*PolicySnapshot{
		nil,
		{Primary: nil, Mode: ModePrimaryOnly},
		{Primary: primaryRS, Mode: RoutingMode("invalid")},
		{Primary: primaryRS, Candidate: candidateRS, Mode: ModeCanary, CanaryBasisPoints: -1},
		{Primary: primaryRS, Candidate: candidateRS, Mode: ModeCanary, CanaryBasisPoints: 10001},
		{Primary: primaryRS, Candidate: nil, Mode: ModeShadow},
		{Primary: primaryRS, Candidate: nil, Mode: ModeCanary, CanaryBasisPoints: 1000},
	}
	for i, snap := range invalid {
		if err := router.Swap(snap); err == nil {
			t.Fatalf("case %d: expected Swap error, got nil", i)
		}
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				_ = router.Evaluate(EvalInput{
					EventType: "auth.login",
					TenantID:  "t_race",
					SubjectID: fmt.Sprintf("u_%d_%d", id, i),
					Features:  map[string]any{"login_fail_accounts_ip24": 15, "did_account_cnt_7d": 3},
				})
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			mode := ModeShadow
			if i%2 == 0 {
				mode = ModeCanary
			}
			_ = router.Swap(&PolicySnapshot{
				Primary:           primaryRS,
				Candidate:         candidateRS,
				Mode:              mode,
				CanaryBasisPoints: (i * 200) % 10001,
				ShadowNonCanary:   true,
			})
			router.RecordReload(true)
			_ = router.PrometheusMetrics()
		}
	}()
	wg.Wait()
}

func TestPolicyRouterPrometheusMetricsFormat(t *testing.T) {
	primaryRS := compileTestRuleSet(t, "v1.0", model.EffectChallenge, 40)
	candidateRS := compileTestRuleSet(t, "v2.0", model.EffectReject, 80)
	eng := newRouterTestEngine(t, primaryRS)
	router := NewPolicyRouter(eng)

	if err := router.Swap(&PolicySnapshot{
		Primary:   primaryRS,
		Candidate: candidateRS,
		Mode:      ModeShadow,
	}); err != nil {
		t.Fatalf("Swap: %v", err)
	}
	router.Evaluate(EvalInput{
		EventType: "auth.login",
		TenantID:  "t_A",
		SubjectID: "u_1",
		Features:  map[string]any{"login_fail_accounts_ip24": 20, "did_account_cnt_7d": 3},
	})
	router.Evaluate(EvalInput{
		EventType: "auth.login",
		TenantID:  "t_A",
		SubjectID: "u_2",
		Features:  map[string]any{"login_fail_accounts_ip24": 1, "did_account_cnt_7d": 1},
	})
	router.RecordReload(true)
	router.RecordReload(false)

	metrics := router.PrometheusMetrics()
	for _, want := range []string{
		`risk_policy_route_total{cohort="primary",version="v1.0"} 2`,
		`risk_shadow_eval_total{outcome="diff",primary_version="v1.0",shadow_version="v2.0"} 1`,
		`risk_shadow_eval_total{outcome="match",primary_version="v1.0",shadow_version="v2.0"} 1`,
		`risk_shadow_diff_total{from="CHALLENGE",to="REJECT",primary_version="v1.0",shadow_version="v2.0"} 1`,
		`risk_policy_reload_total{outcome="success"} 1`,
		`risk_policy_reload_total{outcome="rejected"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("missing %q in metrics:\n%s", want, metrics)
		}
	}
}
