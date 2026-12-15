package engine

import (
	"testing"

	"github.com/chinwe/risk-platform/internal/model"
)

var (
	benchResultSink model.EvaluationResult
	benchRouteSink  RouteResult
)

func loadBenchRuleSet(b *testing.B, version string) (*RuleSet, *SafeExpressions) {
	b.Helper()
	specs, err := LoadRulesFromDir("../../configs/rules")
	if err != nil {
		b.Fatalf("LoadRulesFromDir: %v", err)
	}
	sandbox, err := NewSafeExpressions(StandardJitter())
	if err != nil {
		b.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := NewRuleCompiler(sandbox)
	if err != nil {
		b.Fatalf("NewRuleCompiler: %v", err)
	}
	rs, err := compiler.CompileAll(version, specs)
	if err != nil {
		b.Fatalf("CompileAll(%s): %v", version, err)
	}
	return rs, sandbox
}

func BenchmarkRuleEngine_Evaluate_R01(b *testing.B) {
	rs, sandbox := loadBenchRuleSet(b, "bench-v1")
	eng := NewRuleEngine(rs, sandbox, nil)
	in := EvalInput{
		EventType: "auth.login",
		Payload:   map[string]any{"result": "fail"},
		SID:       "sid-bench-r01",
		TenantID:  "t_bench",
		SubjectID: "u_bench_r01",
		Features: map[string]any{
			"login_fail_accounts_ip24": 25,
			"did_account_cnt_7d":       4,
			"asn_type":                 "idc",
		},
		NowMillis: 1700000000000,
	}

	if got := eng.Evaluate(in); got.Effect != model.EffectReject {
		b.Fatalf("pre-loop sanity: expected REJECT for R-01 burst, got %s", got.Effect)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchResultSink = eng.Evaluate(in)
	}
}

func BenchmarkRuleEngine_Evaluate_ProInstallerOverride(b *testing.B) {
	rs, sandbox := loadBenchRuleSet(b, "bench-v1")
	eng := NewRuleEngine(rs, sandbox, nil)
	in := EvalInput{
		EventType:  "auth.login",
		Payload:    map[string]any{"result": "fail"},
		SID:        "sid-bench-pro",
		TenantID:   "t_pro_bench",
		TenantTier: model.TierProInstaller,
		SubjectID:  "u_bench_pro",
		Features: map[string]any{
			"login_fail_accounts_ip24": 20,
			"did_account_cnt_7d":       3,
			"asn_type":                 "broadband",
		},
		NowMillis: 1700000000000,
	}

	if got := eng.Evaluate(in); got.Effect != model.EffectPass {
		b.Fatalf("pre-loop sanity: expected PASS for pro_installer override, got %s", got.Effect)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchResultSink = eng.Evaluate(in)
	}
}

func BenchmarkPolicyRouter_Evaluate_Shadow(b *testing.B) {
	primary, sandbox := loadBenchRuleSet(b, "bench-primary")
	candidate, _ := loadBenchRuleSet(b, "bench-candidate")
	eng := NewRuleEngine(primary, sandbox, nil)
	router := NewPolicyRouter(eng)
	if err := router.Swap(&PolicySnapshot{
		Primary:   primary,
		Candidate: candidate,
		Mode:      ModeShadow,
	}); err != nil {
		b.Fatalf("router.Swap shadow: %v", err)
	}

	in := EvalInput{
		EventType: "auth.login",
		Payload:   map[string]any{"result": "fail"},
		SID:       "sid-bench-shadow",
		TenantID:  "t_bench",
		SubjectID: "u_bench_shadow",
		Features: map[string]any{
			"login_fail_accounts_ip24": 25,
			"did_account_cnt_7d":       4,
			"asn_type":                 "idc",
		},
		NowMillis: 1700000000000,
	}

	if got := router.Evaluate(in); got.Live.Effect != model.EffectReject || got.Shadow == nil {
		b.Fatalf("pre-loop sanity: expected live REJECT with shadow result, got %+v", got)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchRouteSink = router.Evaluate(in)
	}
}

func BenchmarkPolicyRouter_Evaluate_Canary(b *testing.B) {
	primary, sandbox := loadBenchRuleSet(b, "bench-primary")
	candidate, _ := loadBenchRuleSet(b, "bench-candidate")
	eng := NewRuleEngine(primary, sandbox, nil)
	router := NewPolicyRouter(eng)
	if err := router.Swap(&PolicySnapshot{
		Primary:           primary,
		Candidate:         candidate,
		Mode:              ModeCanary,
		CanaryBasisPoints: 5000,
	}); err != nil {
		b.Fatalf("router.Swap canary: %v", err)
	}

	in := EvalInput{
		EventType: "auth.login",
		Payload:   map[string]any{"result": "fail"},
		SID:       "sid-bench-canary",
		TenantID:  "t_bench",
		SubjectID: "u_bench_canary",
		Features: map[string]any{
			"login_fail_accounts_ip24": 25,
			"did_account_cnt_7d":       4,
			"asn_type":                 "idc",
		},
		NowMillis: 1700000000000,
	}

	if got := router.Evaluate(in); got.Live.Effect != model.EffectReject || (got.Cohort != "canary" && got.Cohort != "primary") {
		b.Fatalf("pre-loop sanity: expected live REJECT in canary/primary cohort, got %+v", got)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchRouteSink = router.Evaluate(in)
	}
}
