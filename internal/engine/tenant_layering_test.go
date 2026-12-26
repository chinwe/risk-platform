package engine

import (
	"path/filepath"
	"testing"

	"github.com/chinwe/risk-platform/internal/model"
)

func baseGlobalRule(id string, complianceFloor bool, decision model.Effect) RuleSpec {
	evReq := 1
	actions := []map[string]any{
		{"challenge": map[string]any{"type": "slider_captcha", "ttl": 300}},
	}
	if decision == model.EffectReject {
		evReq = 2
		actions = []map[string]any{
			{"suspend_action": map[string]any{"action": "auth.login", "duration": "15m", "scope": "ip24"}},
		}
	}
	return RuleSpec{
		ID:               id,
		Name:             "BASE_" + id,
		Version:          1,
		Status:           "gray",
		Owner:            "risk-team",
		Threats:          []string{"AT1-2.1"},
		ComplianceFloor:  complianceFloor,
		When:             WhenSpec{Event: "auth.login", Filter: "payload.result == 'fail'"},
		Features:         []string{"login_fail_accounts_ip24", "did_account_cnt_7d", "asn_type"},
		Expr:             "jgte(login_fail_accounts_ip24, 5) and jgte(did_account_cnt_7d, 3)",
		Priority:         100,
		Score:            75,
		Decision:         decision,
		ShortCircuit:     true,
		Category:         model.ReasonCredentialRisk,
		EvidenceRequired: evReq,
		Action:           actions,
	}
}

func TestTenantLayeringCompileGates(t *testing.T) {
	sandbox, err := NewSafeExpressions(StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("NewRuleCompiler: %v", err)
	}

	t.Run("E_SCOPE_INVALID_tier", func(t *testing.T) {
		r := baseGlobalRule("R-BAD-TIER", false, model.EffectChallenge)
		r.Scope = RuleScope{TenantTiers: []model.TenantTier{"vip_unknown"}}
		_, err := compiler.Compile(r)
		rce, ok := err.(*RuleCompileError)
		if !ok || !rce.HasCode("E_SCOPE_INVALID") {
			t.Fatalf("expected E_SCOPE_INVALID, got %v", err)
		}
	})

	t.Run("E_SCOPE_INVALID_empty_tenant_id", func(t *testing.T) {
		r := baseGlobalRule("R-BAD-TID", false, model.EffectChallenge)
		r.Scope = RuleScope{TenantIDs: []string{"  "}}
		_, err := compiler.Compile(r)
		rce, ok := err.(*RuleCompileError)
		if !ok || !rce.HasCode("E_SCOPE_INVALID") {
			t.Fatalf("expected E_SCOPE_INVALID, got %v", err)
		}
	})

	t.Run("E_OVERRIDE_UNSCOPED", func(t *testing.T) {
		r := baseGlobalRule("R-OVR-GLOBAL", false, model.EffectChallenge)
		r.OverridesRule = "R-BASE"
		_, err := compiler.Compile(r)
		rce, ok := err.(*RuleCompileError)
		if !ok || !rce.HasCode("E_OVERRIDE_UNSCOPED") {
			t.Fatalf("expected E_OVERRIDE_UNSCOPED, got %v", err)
		}
	})

	t.Run("E_OVERRIDE_TARGET_MISSING_self", func(t *testing.T) {
		r := baseGlobalRule("R-SELF", false, model.EffectChallenge)
		r.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}
		r.OverridesRule = "R-SELF"
		_, err := compiler.Compile(r)
		rce, ok := err.(*RuleCompileError)
		if !ok || !rce.HasCode("E_OVERRIDE_TARGET_MISSING") {
			t.Fatalf("expected E_OVERRIDE_TARGET_MISSING, got %v", err)
		}
	})

	t.Run("E_OVERRIDE_TARGET_MISSING_absent", func(t *testing.T) {
		ovr := baseGlobalRule("R-OVR-ABSENT", false, model.EffectChallenge)
		ovr.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}
		ovr.OverridesRule = "R-DOES-NOT-EXIST"
		_, err := compiler.CompileAll("v1", []RuleSpec{ovr})
		rce, ok := err.(*RuleCompileError)
		if !ok || !rce.HasCode("E_OVERRIDE_TARGET_MISSING") {
			t.Fatalf("expected E_OVERRIDE_TARGET_MISSING, got %v", err)
		}
	})

	t.Run("E_OVERRIDE_TARGET_MISSING_chained", func(t *testing.T) {
		base := baseGlobalRule("R-BASE", false, model.EffectReject)
		mid := baseGlobalRule("R-MID", false, model.EffectChallenge)
		mid.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}
		mid.OverridesRule = "R-BASE"
		leaf := baseGlobalRule("R-LEAF", false, model.EffectChallenge)
		leaf.Scope = RuleScope{TenantIDs: []string{"t_vip"}}
		leaf.OverridesRule = "R-MID"

		_, err := compiler.CompileAll("v1", []RuleSpec{base, mid, leaf})
		rce, ok := err.(*RuleCompileError)
		if !ok || !rce.HasCode("E_OVERRIDE_TARGET_MISSING") {
			t.Fatalf("expected E_OVERRIDE_TARGET_MISSING for chained override, got %v", err)
		}
	})

	t.Run("E_OVERRIDE_TARGET_MISSING_non_global_target", func(t *testing.T) {
		scopedBase := baseGlobalRule("R-SCOPED-BASE", false, model.EffectReject)
		scopedBase.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierEnterprise}}
		ovr := baseGlobalRule("R-OVR-SCOPED", false, model.EffectChallenge)
		ovr.Scope = RuleScope{TenantIDs: []string{"t_ent_1"}}
		ovr.OverridesRule = "R-SCOPED-BASE"

		_, err := compiler.CompileAll("v1", []RuleSpec{scopedBase, ovr})
		rce, ok := err.(*RuleCompileError)
		if !ok || !rce.HasCode("E_OVERRIDE_TARGET_MISSING") {
			t.Fatalf("expected E_OVERRIDE_TARGET_MISSING for non-global target, got %v", err)
		}
	})

	t.Run("E_OVERRIDE_EVENT_MISMATCH", func(t *testing.T) {
		base := baseGlobalRule("R-BASE", false, model.EffectReject)
		ovr := baseGlobalRule("R-OVR-EV", false, model.EffectChallenge)
		ovr.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}
		ovr.OverridesRule = "R-BASE"
		ovr.When.Event = "session.refresh"

		_, err := compiler.CompileAll("v1", []RuleSpec{base, ovr})
		rce, ok := err.(*RuleCompileError)
		if !ok || !rce.HasCode("E_OVERRIDE_EVENT_MISMATCH") {
			t.Fatalf("expected E_OVERRIDE_EVENT_MISMATCH, got %v", err)
		}
	})

	t.Run("E_COMPLIANCE_FLOOR_OVERRIDE_weaken_and_disable", func(t *testing.T) {
		floor := baseGlobalRule("R-FLOOR", true, model.EffectReview)

		weaker := baseGlobalRule("R-WEAK", false, model.EffectChallenge)
		weaker.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}
		weaker.OverridesRule = "R-FLOOR"
		_, err := compiler.CompileAll("v1", []RuleSpec{floor, weaker})
		rce, ok := err.(*RuleCompileError)
		if !ok || !rce.HasCode("E_COMPLIANCE_FLOOR_OVERRIDE") {
			t.Fatalf("expected E_COMPLIANCE_FLOOR_OVERRIDE for weakening, got %v", err)
		}

		for _, status := range []string{"suspended", "deprecated", "draft", "shadow"} {
			disabled := baseGlobalRule("R-DIS-"+status, false, model.EffectReject)
			disabled.Status = status
			disabled.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierEnterprise}}
			disabled.OverridesRule = "R-FLOOR"
			_, err := compiler.CompileAll("v1", []RuleSpec{floor, disabled})
			rce, ok := err.(*RuleCompileError)
			if !ok || !rce.HasCode("E_COMPLIANCE_FLOOR_OVERRIDE") {
				t.Fatalf("expected E_COMPLIANCE_FLOOR_OVERRIDE for status=%s, got %v", status, err)
			}
		}

		equal := baseGlobalRule("R-EQ", false, model.EffectReview)
		equal.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}
		equal.OverridesRule = "R-FLOOR"
		if _, err := compiler.CompileAll("v1", []RuleSpec{floor, equal}); err != nil {
			t.Fatalf("equal strength override on compliance floor should pass, got %v", err)
		}

		stronger := baseGlobalRule("R-STRONG", false, model.EffectReject)
		stronger.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierEnterprise}}
		stronger.OverridesRule = "R-FLOOR"
		if _, err := compiler.CompileAll("v1", []RuleSpec{floor, stronger}); err != nil {
			t.Fatalf("stronger override on compliance floor should pass, got %v", err)
		}
	})

	t.Run("E_COMPLIANCE_FACE_SOLE_METHOD_on_override", func(t *testing.T) {
		base := baseGlobalRule("R-BASE", false, model.EffectReject)
		faceOvr := baseGlobalRule("R-FACE-OVR", false, model.EffectChallenge)
		faceOvr.Scope = RuleScope{TenantIDs: []string{"t_vip"}}
		faceOvr.OverridesRule = "R-BASE"
		faceOvr.Action = []map[string]any{
			{"challenge": map[string]any{"type": "face", "ttl": 300}},
		}
		_, err := compiler.CompileAll("v1", []RuleSpec{base, faceOvr})
		rce, ok := err.(*RuleCompileError)
		if !ok || !rce.HasCode("E_COMPLIANCE_FACE_SOLE_METHOD") {
			t.Fatalf("expected E_COMPLIANCE_FACE_SOLE_METHOD on override, got %v", err)
		}
	})

	t.Run("tenant_tier_var_in_expr_and_filter", func(t *testing.T) {
		r := baseGlobalRule("R-TIER-VAR", false, model.EffectChallenge)
		r.When.Filter = "payload.result == 'fail' and tenant_tier == 'enterprise'"
		r.Expr = "tenant_tier == 'enterprise' and jgte(login_fail_accounts_ip24, 5)"
		if _, err := compiler.Compile(r); err != nil {
			t.Fatalf("expected tenant_tier variable to compile in expr and filter, got %v", err)
		}
	})
}

func TestTenantLayeringRuntimeAndPrecedence(t *testing.T) {
	sandbox, err := NewSafeExpressions(StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("NewRuleCompiler: %v", err)
	}
	specs, err := LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	if err != nil {
		t.Fatalf("LoadRulesFromDir: %v", err)
	}

	tenantSpecific := RuleSpec{
		ID:               "R-01-T-VIP",
		Name:             "CRED_STUFFING_BURST_VIP_TENANT",
		Version:          1,
		Status:           "gray",
		Owner:            "risk-team",
		Threats:          []string{"AT1-2.1"},
		OverridesRule:    "R-01",
		Scope:            RuleScope{TenantIDs: []string{"t_vip"}},
		When:             WhenSpec{Event: "auth.login", Filter: "payload.result == 'fail'"},
		Features:         []string{"login_fail_accounts_ip24", "did_account_cnt_7d", "asn_type"},
		Expr:             "jgte(login_fail_accounts_ip24, 50) and jgte(did_account_cnt_7d, 25)",
		Priority:         80,
		Score:            40,
		Decision:         model.EffectReview,
		ShortCircuit:     true,
		Category:         model.ReasonCredentialRisk,
		EvidenceRequired: 2,
		Action: []map[string]any{
			{"challenge": map[string]any{"type": "slider_captcha", "ttl": 300}},
		},
	}

	rs, err := compiler.CompileAll("v-layer", append(specs, tenantSpecific))
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	eng := NewRuleEngine(rs, sandbox, nil)

	moderateFeatures := map[string]any{
		"login_fail_accounts_ip24": 20,
		"did_account_cnt_7d":       4,
		"asn_type":                 "broadband",
	}
	highFeatures := map[string]any{
		"login_fail_accounts_ip24": 20,
		"did_account_cnt_7d":       12,
		"asn_type":                 "broadband",
	}

	for _, tier := range []model.TenantTier{model.TierConsumer, ""} {
		res := eng.Evaluate(EvalInput{
			EventType:  "auth.login",
			Payload:    map[string]any{"result": "fail"},
			SID:        "sid-c-1",
			TenantID:   "t_consumer",
			TenantTier: tier,
			SubjectID:  "u_c1",
			Features:   moderateFeatures,
			NowMillis:  1700000000000,
		})
		if res.Effect != model.EffectReject {
			t.Fatalf("tier=%q expected REJECT from R-01, got %+v", tier, res)
		}
		if len(res.Hits) == 0 || res.Hits[0].RuleID != "R-01" {
			t.Fatalf("tier=%q expected R-01 hit, got %+v", tier, res.Hits)
		}
	}

	proPass := eng.Evaluate(EvalInput{
		EventType:  "auth.login",
		Payload:    map[string]any{"result": "fail"},
		SID:        "sid-pro-1",
		TenantID:   "t_pro",
		TenantTier: model.TierProInstaller,
		SubjectID:  "u_pro1",
		Features:   moderateFeatures,
		NowMillis:  1700000000000,
	})
	if proPass.Effect != model.EffectPass {
		t.Fatalf("pro_installer moderate features expected PASS, got %+v", proPass)
	}
	foundOverrideSkip := false
	for _, sk := range proPass.Skips {
		if sk.RuleID == "R-01" && sk.Reason == "overridden_by:R-01-PRO" {
			foundOverrideSkip = true
			break
		}
	}
	if !foundOverrideSkip {
		t.Fatalf("expected skip overridden_by:R-01-PRO, got %+v", proPass.Skips)
	}

	proChallenge := eng.Evaluate(EvalInput{
		EventType:  "auth.login",
		Payload:    map[string]any{"result": "fail"},
		SID:        "sid-pro-2",
		TenantID:   "t_pro",
		TenantTier: model.TierProInstaller,
		SubjectID:  "u_pro2",
		Features:   highFeatures,
		NowMillis:  1700000000000,
	})
	if proChallenge.Effect != model.EffectChallenge {
		t.Fatalf("pro_installer high features expected CHALLENGE, got %+v", proChallenge)
	}
	if len(proChallenge.Hits) == 0 || proChallenge.Hits[0].RuleID != "R-01-PRO" {
		t.Fatalf("expected R-01-PRO hit, got %+v", proChallenge.Hits)
	}

	vipRes := eng.Evaluate(EvalInput{
		EventType:  "auth.login",
		Payload:    map[string]any{"result": "fail"},
		SID:        "sid-vip-1",
		TenantID:   "t_vip",
		TenantTier: model.TierProInstaller,
		SubjectID:  "u_vip1",
		Features:   highFeatures,
		NowMillis:  1700000000000,
	})
	if vipRes.Effect != model.EffectPass {
		t.Fatalf("tenant-specific override R-01-T-VIP should beat R-01-PRO and return PASS on 20/12, got %+v", vipRes)
	}
	foundVIPSkip := false
	for _, sk := range vipRes.Skips {
		if sk.RuleID == "R-01" && sk.Reason == "overridden_by:R-01-T-VIP" {
			foundVIPSkip = true
			break
		}
	}
	if !foundVIPSkip {
		t.Fatalf("expected skip overridden_by:R-01-T-VIP, got %+v", vipRes.Skips)
	}
}

func TestBatchReplayPreservesTenantTier(t *testing.T) {
	sandbox, err := NewSafeExpressions(StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("NewRuleCompiler: %v", err)
	}
	specs, err := LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	if err != nil {
		t.Fatalf("LoadRulesFromDir: %v", err)
	}
	rs, err := compiler.CompileAll("v-prod", specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	eng := NewRuleEngine(rs, sandbox, nil)

	decisions := []model.Decision{
		{
			DecisionID: "d-consumer",
			EventType:  "auth.login",
			Subject:    model.Subject{Type: "user", ID: "u_c", TenantID: "t_c", TenantTier: model.TierConsumer},
			EventSnapshot: map[string]any{
				"sid":     "sid-c",
				"payload": map[string]any{"result": "fail"},
			},
			FeatureSnapshot: map[string]any{
				"login_fail_accounts_ip24": 20,
				"did_account_cnt_7d":       4,
				"asn_type":                 "broadband",
			},
			DecidedAtMillis: 1700000000000,
		},
		{
			DecisionID: "d-pro-pass",
			EventType:  "auth.login",
			Subject:    model.Subject{Type: "user", ID: "u_p1", TenantID: "t_p", TenantTier: model.TierProInstaller},
			EventSnapshot: map[string]any{
				"sid":     "sid-p1",
				"payload": map[string]any{"result": "fail"},
			},
			FeatureSnapshot: map[string]any{
				"login_fail_accounts_ip24": 20,
				"did_account_cnt_7d":       4,
				"asn_type":                 "broadband",
			},
			DecidedAtMillis: 1700000001000,
		},
		{
			DecisionID: "d-pro-challenge",
			EventType:  "auth.login",
			Subject:    model.Subject{Type: "user", ID: "u_p2", TenantID: "t_p", TenantTier: model.TierProInstaller},
			EventSnapshot: map[string]any{
				"sid":     "sid-p2",
				"payload": map[string]any{"result": "fail"},
			},
			FeatureSnapshot: map[string]any{
				"login_fail_accounts_ip24": 20,
				"did_account_cnt_7d":       12,
				"asn_type":                 "broadband",
			},
			DecidedAtMillis: 1700000002000,
		},
	}

	report := BatchReplay(decisions, eng, eng, BatchThresholds{MaxNewRejectRate: 0.01, MaxNewChallengeRate: 0.01})
	if !report.Deterministic || !report.GatePassed || report.Changed != 0 || report.Total != 3 {
		t.Fatalf("unexpected BatchReplay report: %+v", report)
	}

	for _, d := range decisions {
		in := evalInputFromDecision(d)
		if in.TenantTier != d.Subject.TenantTier {
			t.Fatalf("evalInputFromDecision lost TenantTier: want %q got %q", d.Subject.TenantTier, in.TenantTier)
		}
	}
}

func TestShadowOverrideDoesNotSuppressActiveBaselineOrFallback(t *testing.T) {
	sandbox, err := NewSafeExpressions(StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("NewRuleCompiler: %v", err)
	}

	t.Run("shadow_override_preserves_active_baseline_and_records_shadow_hit", func(t *testing.T) {
		base := baseGlobalRule("R-BASE", false, model.EffectReject)
		base.ShortCircuit = false
		shadowOvr := baseGlobalRule("R-BASE-SHADOW", false, model.EffectPass)
		shadowOvr.Status = "shadow"
		shadowOvr.Tests = nil
		shadowOvr.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}
		shadowOvr.OverridesRule = "R-BASE"

		rs, err := compiler.CompileAll("v-shadow-1", []RuleSpec{base, shadowOvr})
		if err != nil {
			t.Fatalf("CompileAll: %v", err)
		}
		eng := NewRuleEngine(rs, sandbox, nil)
		res := eng.Evaluate(EvalInput{
			EventType:  "auth.login",
			Payload:    map[string]any{"result": "fail"},
			SID:        "sid-shadow-1",
			TenantID:   "t_pro",
			TenantTier: model.TierProInstaller,
			SubjectID:  "u1",
			Features: map[string]any{
				"login_fail_accounts_ip24": 20,
				"did_account_cnt_7d":       10,
				"asn_type":                 "broadband",
			},
			NowMillis: 1700000000000,
		})
		if res.Effect != model.EffectReject {
			t.Fatalf("expected active baseline REJECT preserved, got %s (hits=%+v skips=%+v)", res.Effect, res.Hits, res.Skips)
		}
		for _, sk := range res.Skips {
			if sk.RuleID == "R-BASE" {
				t.Fatalf("active baseline R-BASE must not be skipped by shadow override, got skip=%+v", sk)
			}
		}
		sawLiveBase := false
		sawShadowOvr := false
		for _, h := range res.Hits {
			if h.RuleID == "R-BASE" && !h.Shadow {
				sawLiveBase = true
			}
			if h.RuleID == "R-BASE-SHADOW" && h.Shadow {
				sawShadowOvr = true
			}
		}
		if !sawLiveBase || !sawShadowOvr {
			t.Fatalf("expected both live R-BASE hit and observe-only shadow R-BASE-SHADOW hit, got %+v", res.Hits)
		}
	})

	t.Run("shadow_override_preserves_baseline_fallback_challenge", func(t *testing.T) {
		base := baseGlobalRule("R-FB-BASE", false, model.EffectChallenge)
		base.OnMissing = "challenge"
		shadowOvr := baseGlobalRule("R-FB-SHADOW", false, model.EffectPass)
		shadowOvr.Status = "shadow"
		shadowOvr.Tests = nil
		shadowOvr.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}
		shadowOvr.OverridesRule = "R-FB-BASE"

		rs, err := compiler.CompileAll("v-shadow-fb", []RuleSpec{base, shadowOvr})
		if err != nil {
			t.Fatalf("CompileAll: %v", err)
		}
		eng := NewRuleEngine(rs, sandbox, nil)
		res := eng.Evaluate(EvalInput{
			EventType:  "auth.login",
			Payload:    map[string]any{"result": "fail"},
			SID:        "sid-shadow-fb",
			TenantID:   "t_pro",
			TenantTier: model.TierProInstaller,
			SubjectID:  "u1",
			Features:   map[string]any{},
			NowMillis:  1700000000000,
		})
		if res.Effect != model.EffectChallenge {
			t.Fatalf("expected FallbackChallenge preserved as CHALLENGE, got %s (skips=%+v)", res.Effect, res.Skips)
		}
		hasOb := false
		for _, ob := range res.Obligations {
			if ob == "feature_fallback_challenge" {
				hasOb = true
			}
		}
		if !hasOb {
			t.Fatalf("expected feature_fallback_challenge obligation, got %+v", res.Obligations)
		}
	})

	t.Run("tenant_id_shadow_override_does_not_suppress_active_tier_override", func(t *testing.T) {
		base := baseGlobalRule("R-HIER-BASE", false, model.EffectReject)
		tierOvr := baseGlobalRule("R-HIER-TIER", false, model.EffectChallenge)
		tierOvr.Scope = RuleScope{TenantTiers: []model.TenantTier{model.TierProInstaller}}
		tierOvr.OverridesRule = "R-HIER-BASE"

		tenantShadow := baseGlobalRule("R-HIER-TID-SHADOW", false, model.EffectPass)
		tenantShadow.Status = "shadow"
		tenantShadow.Tests = nil
		tenantShadow.Scope = RuleScope{TenantIDs: []string{"t_vip"}}
		tenantShadow.OverridesRule = "R-HIER-BASE"

		rs, err := compiler.CompileAll("v-shadow-hier", []RuleSpec{base, tierOvr, tenantShadow})
		if err != nil {
			t.Fatalf("CompileAll: %v", err)
		}
		eng := NewRuleEngine(rs, sandbox, nil)
		res := eng.Evaluate(EvalInput{
			EventType:  "auth.login",
			Payload:    map[string]any{"result": "fail"},
			SID:        "sid-shadow-hier",
			TenantID:   "t_vip",
			TenantTier: model.TierProInstaller,
			SubjectID:  "u1",
			Features: map[string]any{
				"login_fail_accounts_ip24": 20,
				"did_account_cnt_7d":       10,
				"asn_type":                 "broadband",
			},
			NowMillis: 1700000000000,
		})
		if res.Effect != model.EffectChallenge {
			t.Fatalf("expected active tier override CHALLENGE preserved over tenant_id shadow override, got %s (hits=%+v skips=%+v)", res.Effect, res.Hits, res.Skips)
		}
	})
}

