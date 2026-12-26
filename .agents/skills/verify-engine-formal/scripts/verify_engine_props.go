package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/model"
)

func makeBaseRule(id string, dec model.Effect, floor bool, onMissing string, feature string) engine.RuleSpec {
	spec := engine.RuleSpec{
		ID:              id,
		Name:            "Base " + id,
		Version:         1,
		Status:          "active",
		Priority:        90,
		Score:           50,
		Decision:        dec,
		Category:        model.ReasonDeviceRisk,
		ComplianceFloor: floor,
		OnMissing:       onMissing,
		Threats:         []string{"AT1-1.1"},
		Features:        []string{feature},
		When:            engine.WhenSpec{Event: "auth.login"},
		Expr:            feature + " == true",
		Tests: []engine.RuleTestCase{
			{Name: "hit", Kind: "hit", Given: map[string]any{feature: true}, Expect: dec},
			{Name: "miss", Kind: "miss", Given: map[string]any{feature: false}, Expect: model.EffectPass},
			{Name: "boundary", Kind: "boundary", Given: map[string]any{feature: false}, Expect: model.EffectPass},
		},
	}
	if dec == model.EffectReject {
		spec.Score = 95
		spec.EvidenceRequired = 2
		spec.Action = []map[string]any{{"block_ip": map[string]any{"duration": "10m"}}}
	} else if dec == model.EffectChallenge {
		spec.Action = []map[string]any{{"challenge": map[string]any{"type": "otp", "ttl": "5m"}}}
	}
	return spec
}

func makeOverrideRule(id, targetID, status string, dec model.Effect, priority int, scope engine.RuleScope, feature string) engine.RuleSpec {
	spec := engine.RuleSpec{
		ID:            id,
		Name:          "Override " + id,
		Version:       1,
		Status:        status,
		Priority:      priority,
		Score:         50,
		Decision:      dec,
		Category:      model.ReasonDeviceRisk,
		OverridesRule: targetID,
		Scope:         scope,
		Threats:       []string{"AT1-1.1"},
		Features:      []string{feature},
		When:          engine.WhenSpec{Event: "auth.login"},
		Expr:          feature + " == true",
	}
	if dec == model.EffectReject {
		spec.Score = 95
		spec.EvidenceRequired = 2
		spec.Action = []map[string]any{{"block_ip": map[string]any{"duration": "10m"}}}
	} else if dec == model.EffectChallenge {
		spec.Action = []map[string]any{{"challenge": map[string]any{"type": "otp", "ttl": "5m"}}}
	}
	if status == "active" {
		spec.Tests = []engine.RuleTestCase{
			{Name: "hit", Kind: "hit", Given: map[string]any{feature: true}, Expect: dec},
			{Name: "miss", Kind: "miss", Given: map[string]any{feature: false}, Expect: model.EffectPass},
			{Name: "boundary", Kind: "boundary", Given: map[string]any{feature: false}, Expect: model.EffectPass},
		}
	}
	return spec
}

func hasObligation(obs []string, target string) bool {
	for _, ob := range obs {
		if ob == target {
			return true
		}
	}
	return false
}

func main() {
	sandbox, err := engine.NewSafeExpressions(engine.StandardJitter())
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewSafeExpressions: %v\n", err)
		os.Exit(2)
	}
	compiler, err := engine.NewRuleCompiler(sandbox)
	if err != nil {
		fmt.Fprintf(os.Stderr, "NewRuleCompiler: %v\n", err)
		os.Exit(2)
	}

	var failures []string
	recorded := map[string]bool{}
	failOnce := func(inv, detail string) {
		if recorded[inv] {
			return
		}
		recorded[inv] = true
		failures = append(failures, fmt.Sprintf("[FAIL] %s: %s", inv, detail))
	}

	// Exhaustive override matrix: ShadowNeverAltersLiveDecision and ComplianceFloorNotWeakened.
	baseDecisions := []model.Effect{model.EffectChallenge, model.EffectReject}
	ovrDecisions := []model.Effect{model.EffectPass, model.EffectChallenge, model.EffectReview, model.EffectReject}
	ovrStatuses := []string{"active", "gray", "shadow", "suspended", "deprecated", "draft"}
	proScope := engine.RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}

	matrixCases := 0
	for _, bDec := range baseDecisions {
		for _, bFloor := range []bool{false, true} {
			for _, oSt := range ovrStatuses {
				for _, oDec := range ovrDecisions {
					matrixCases++
					base := makeBaseRule("R-BASE", bDec, bFloor, "", "dev_rebind_owner_changed")
					ovr := makeOverrideRule("R-OVR", "R-BASE", oSt, oDec, 90, proScope, "dev_rebind_owner_changed")

					rs, cerr := compiler.CompileAll("v-check", []engine.RuleSpec{base, ovr})
					isDisabled := oSt == "suspended" || oSt == "deprecated" || oSt == "draft" || oSt == "shadow"
					if bFloor && (oDec.Strength() < bDec.Strength() || isDisabled) {
						if cerr == nil {
							failOnce("ComplianceFloorCompileGate", fmt.Sprintf("CompileAll accepted floor=%v base=%s override=%s/%s", bFloor, bDec, oSt, oDec))
						}
						continue
					}
					if cerr != nil {
						failOnce("CompileValidMatrix", fmt.Sprintf("unexpected compile error for floor=%v base=%s override=%s/%s: %v", bFloor, bDec, oSt, oDec, cerr))
						continue
					}

					oracleRS, oerr := compiler.CompileAll("v-oracle", []engine.RuleSpec{base})
					if oerr != nil {
						failOnce("CompileValidMatrix", fmt.Sprintf("oracle compile failed: %v", oerr))
						continue
					}

					eng := engine.NewRuleEngine(rs, sandbox, nil)
					oracleEng := engine.NewRuleEngine(oracleRS, sandbox, nil)

					featureVariants := []struct {
						name     string
						features map[string]any
						matched  bool
						missing  bool
					}{
						{"hit", map[string]any{"dev_rebind_owner_changed": true}, true, false},
						{"miss", map[string]any{"dev_rebind_owner_changed": false}, false, false},
						{"missing_challenge", map[string]any{}, false, true},
					}

					for _, fv := range featureVariants {
						in := engine.EvalInput{
							EventType:  "auth.login",
							SID:        "sid-matrix",
							TenantID:   "t-pro-1",
							TenantTier: model.TierProInstaller,
							SubjectID:  "u-1",
							Features:   fv.features,
							NowMillis:  1700000000000,
						}
						live := eng.Evaluate(in)
						if oSt == "shadow" {
							oracle := oracleEng.Evaluate(in)
							if live.Effect != oracle.Effect {
								failOnce("ShadowNeverAltersLiveDecision", fmt.Sprintf(
									"base=%s(floor=%v) override=shadow/%s input=%s -> live=%s oracle=%s skips=%+v",
									bDec, bFloor, oDec, fv.name, live.Effect, oracle.Effect, live.Skips,
								))
							}
						}
						if bFloor && fv.matched && !fv.missing && live.Effect.Strength() < bDec.Strength() {
							failOnce("ComplianceFloorNotWeakened", fmt.Sprintf(
								"base=%s(floor=true) override=%s/%s input=%s -> live=%s skips=%+v",
								bDec, oSt, oDec, fv.name, live.Effect, live.Skips,
							))
						}
					}
				}
			}
		}
	}

	// Override precedence uniqueness: tenant_id > tenant_tier > priority > rule_id, order-independent.
	precBase := makeBaseRule("R-PREC-BASE", model.EffectReject, false, "", "dev_clone_suspected")
	ovrTierLow := makeOverrideRule("R-PREC-TIER-B", "R-PREC-BASE", "active", model.EffectPass, 80,
		engine.RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}, "dev_clone_suspected")
	ovrTierHigh := makeOverrideRule("R-PREC-TIER-A", "R-PREC-BASE", "active", model.EffectChallenge, 95,
		engine.RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}, "dev_clone_suspected")
	ovrTenantLow := makeOverrideRule("R-PREC-TID-B", "R-PREC-BASE", "active", model.EffectReview, 70,
		engine.RuleScope{TenantIDs: []string{"t-exact"}}, "dev_clone_suspected")
	ovrTenantTieA := makeOverrideRule("R-PREC-TID-A", "R-PREC-BASE", "active", model.EffectChallenge, 70,
		engine.RuleScope{TenantIDs: []string{"t-exact"}}, "dev_clone_suspected")

	permutations := [][]engine.RuleSpec{
		{precBase, ovrTierLow, ovrTierHigh, ovrTenantLow, ovrTenantTieA},
		{ovrTenantTieA, ovrTenantLow, ovrTierHigh, ovrTierLow, precBase},
		{ovrTierHigh, precBase, ovrTenantLow, ovrTierLow, ovrTenantTieA},
	}
	for idx, perm := range permutations {
		rs, cerr := compiler.CompileAll("v-prec", perm)
		if cerr != nil {
			failOnce("OverridePrecedenceUnique", fmt.Sprintf("compile perm %d: %v", idx, cerr))
			continue
		}
		eng := engine.NewRuleEngine(rs, sandbox, nil)
		// Exact tenant match must pick tenant_id scope over higher-priority tenant_tier, breaking priority tie by smaller ID (R-PREC-TID-A).
		resTenant := eng.Evaluate(engine.EvalInput{
			EventType:  "auth.login",
			SID:        "sid-prec-1",
			TenantID:   "t-exact",
			TenantTier: model.TierProInstaller,
			SubjectID:  "u-1",
			Features:   map[string]any{"dev_clone_suspected": true},
			NowMillis:  1700000000000,
		})
		if len(resTenant.Hits) != 1 || resTenant.Hits[0].RuleID != "R-PREC-TID-A" {
			failOnce("OverridePrecedenceUnique", fmt.Sprintf("perm %d tenant_id winner expected R-PREC-TID-A, got hits=%+v", idx, resTenant.Hits))
		}
		// Other pro_installer tenant must pick higher-priority tier override (R-PREC-TIER-A).
		resTier := eng.Evaluate(engine.EvalInput{
			EventType:  "auth.login",
			SID:        "sid-prec-2",
			TenantID:   "t-other-pro",
			TenantTier: model.TierProInstaller,
			SubjectID:  "u-1",
			Features:   map[string]any{"dev_clone_suspected": true},
			NowMillis:  1700000000000,
		})
		if len(resTier.Hits) != 1 || resTier.Hits[0].RuleID != "R-PREC-TIER-A" {
			failOnce("OverridePrecedenceUnique", fmt.Sprintf("perm %d tier winner expected R-PREC-TIER-A, got hits=%+v", idx, resTier.Hits))
		}
	}

	// FallbackChallengeSemantics across all rule statuses (standalone rules, no override).
	for _, st := range ovrStatuses {
		r := makeBaseRule("R-FB-"+strings.ToUpper(st), model.EffectReject, false, "challenge", "dev_rebind_owner_changed")
		r.Status = st
		if st != "active" {
			r.Tests = nil
		}
		rs, cerr := compiler.CompileAll("v-fb", []engine.RuleSpec{r})
		if cerr != nil {
			failOnce("FallbackChallengeSemantics", fmt.Sprintf("compile status=%s: %v", st, cerr))
			continue
		}
		eng := engine.NewRuleEngine(rs, sandbox, nil)
		res := eng.Evaluate(engine.EvalInput{
			EventType: "auth.login",
			SID:       "sid-fb",
			TenantID:  "t-1",
			SubjectID: "u-1",
			Features:  map[string]any{},
			NowMillis: 1700000000000,
		})
		wantEscalate := st == "active" || st == "gray"
		if wantEscalate {
			if res.Effect.Strength() < model.EffectChallenge.Strength() || !hasObligation(res.Obligations, "feature_fallback_challenge") {
				failOnce("FallbackChallengeSemantics", fmt.Sprintf("status=%s missing feature expected >=CHALLENGE + obligation, got effect=%s obs=%+v", st, res.Effect, res.Obligations))
			}
		} else {
			if res.Effect != model.EffectPass || hasObligation(res.Obligations, "feature_fallback_challenge") {
				failOnce("FallbackChallengeSemantics", fmt.Sprintf("status=%s missing feature expected PASS without obligation, got effect=%s obs=%+v", st, res.Effect, res.Obligations))
			}
		}
	}

	// ShadowRouterZeroLiveCounterPollution and live effect isolation in PolicyRouter.
	primSpec := makeBaseRule("R-PRIMARY-ONLY", model.EffectPass, false, "", "dev_clone_suspected")
	candSpec := makeBaseRule("R-CANDIDATE-ONLY", model.EffectReject, false, "", "dev_clone_suspected")
	primRS, err := compiler.CompileAll("v1", []engine.RuleSpec{primSpec})
	if err != nil {
		fmt.Fprintf(os.Stderr, "compile primary: %v\n", err)
		os.Exit(2)
	}
	candRS, err := compiler.CompileAll("v2", []engine.RuleSpec{candSpec})
	if err != nil {
		fmt.Fprintf(os.Stderr, "compile candidate: %v\n", err)
		os.Exit(2)
	}
	eng := engine.NewRuleEngine(primRS, sandbox, nil)
	router := engine.NewPolicyRouter(eng)
	if err := router.Swap(&engine.PolicySnapshot{
		Primary:           primRS,
		Candidate:         candRS,
		Mode:              engine.ModeShadow,
		CanaryBasisPoints: 0,
		Revision:          1,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "router.Swap shadow: %v\n", err)
		os.Exit(2)
	}
	inShadow := engine.EvalInput{
		EventType: "auth.login",
		SID:       "sid-router-shadow",
		TenantID:  "t-router",
		SubjectID: "u-router",
		Features:  map[string]any{"dev_clone_suspected": true},
		NowMillis: 1700000000000,
	}
	routeRes := router.Evaluate(inShadow)
	if routeRes.Live.Effect != model.EffectPass || routeRes.Shadow == nil || routeRes.Shadow.Effect != model.EffectReject || !routeRes.ShadowDiff {
		failOnce("ShadowRouterZeroLiveCounterPollution", fmt.Sprintf("ModeShadow expected live=PASS shadow=REJECT diff=true, got %+v", routeRes))
	}
	if eng.HitCount("R-CANDIDATE-ONLY") != 0 || strings.Contains(eng.PrometheusMetrics(), `rule_id="R-CANDIDATE-ONLY"`) {
		failOnce("ShadowRouterZeroLiveCounterPollution", fmt.Sprintf("ModeShadow polluted live RuleEngine counters: %s", eng.PrometheusMetrics()))
	}

	// Canary non-canary shadow pass must also keep live RuleEngine counters isolated.
	if err := router.Swap(&engine.PolicySnapshot{
		Primary:           primRS,
		Candidate:         candRS,
		Mode:              engine.ModeCanary,
		CanaryBasisPoints: 0,
		ShadowNonCanary:   true,
		Revision:          2,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "router.Swap canary: %v\n", err)
		os.Exit(2)
	}
	routeCanaryRes := router.Evaluate(inShadow)
	if routeCanaryRes.Cohort != "primary" || routeCanaryRes.Live.Effect != model.EffectPass || routeCanaryRes.Shadow == nil || routeCanaryRes.Shadow.Effect != model.EffectReject {
		failOnce("ShadowRouterZeroLiveCounterPollution", fmt.Sprintf("ModeCanary(0bp,ShadowNonCanary) unexpected result: %+v", routeCanaryRes))
	}
	if eng.HitCount("R-CANDIDATE-ONLY") != 0 || strings.Contains(eng.PrometheusMetrics(), `rule_id="R-CANDIDATE-ONLY"`) {
		failOnce("ShadowRouterZeroLiveCounterPollution", fmt.Sprintf("ModeCanary ShadowNonCanary polluted live RuleEngine counters: %s", eng.PrometheusMetrics()))
	}

	// CanaryBucketMonotonicity, RoutingRevisionMonotonic, and StableJitter determinism/bounds.
	for i := 0; i < 500; i++ {
		tid := fmt.Sprintf("tenant-%d", i%17)
		sub := fmt.Sprintf("user-%d", i)
		sid := fmt.Sprintf("sid-%d", i)
		b1 := engine.DeterministicBucket(tid, sub, sid)
		b2 := engine.DeterministicBucket(tid, sub, sid)
		if b1 != b2 || b1 < 0 || b1 >= 10000 {
			failOnce("CanaryBucketMonotonicity", fmt.Sprintf("bucket out of range or non-deterministic: %d vs %d", b1, b2))
		}
		inPrev := false
		for _, bp := range []int{0, 2500, 5000, 7500, 10000} {
			inCur := b1 < bp
			if inPrev && !inCur {
				failOnce("CanaryBucketMonotonicity", fmt.Sprintf("bucket=%d left canary as bp increased to %d", b1, bp))
			}
			inPrev = inCur
		}
		j1 := engine.StandardJitter()
		j2 := engine.StandardJitter()
		jb1 := j1.Bucket(sid, "R-01")
		jb2 := j2.Bucket(sid, "R-01")
		jf := j1.Factor(sid, "R-01")
		if jb1 != jb2 || jb1 < -100 || jb1 > 100 || jf < 0.95-1e-9 || jf > 1.05+1e-9 {
			failOnce("StableJitterDeterminism", fmt.Sprintf("jitter out of bounds or non-deterministic: bucket=%d/%d factor=%v", jb1, jb2, jf))
		}
	}

	appliedStale, err := router.ApplyRoutingState(engine.PolicyRoutingState{
		Mode:             engine.ModePrimaryOnly,
		PrimaryVersion:   "v1",
		CandidateVersion: "v2",
		Revision:         2,
	})
	if err != nil || appliedStale {
		failOnce("RoutingRevisionMonotonic", fmt.Sprintf("equal revision 2 should be ignored, got applied=%v err=%v", appliedStale, err))
	}
	appliedOlder, err := router.ApplyRoutingState(engine.PolicyRoutingState{
		Mode:             engine.ModePrimaryOnly,
		PrimaryVersion:   "v1",
		CandidateVersion: "v2",
		Revision:         1,
	})
	if err != nil || appliedOlder {
		failOnce("RoutingRevisionMonotonic", fmt.Sprintf("older revision 1 should be ignored, got applied=%v err=%v", appliedOlder, err))
	}
	appliedNext, err := router.ApplyRoutingState(engine.PolicyRoutingState{
		Mode:             engine.ModePrimaryOnly,
		PrimaryVersion:   "v1",
		CandidateVersion: "v2",
		Revision:         3,
	})
	if err != nil || !appliedNext || router.Snapshot().Revision != 3 {
		failOnce("RoutingRevisionMonotonic", fmt.Sprintf("newer revision 3 should apply, got applied=%v rev=%d err=%v", appliedNext, router.Snapshot().Revision, err))
	}

	fmt.Printf("Checked %d override-matrix combinations + precedence, fallback, router isolation, canary, revision, and jitter properties.\n", matrixCases)
	if len(failures) > 0 {
		for _, f := range failures {
			fmt.Println(f)
		}
		os.Exit(1)
	}
	fmt.Println("[CODE_PROPS_OK] all core engine code-level properties hold")
}
