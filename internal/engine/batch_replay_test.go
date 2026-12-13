package engine

import (
	"strings"
	"testing"

	"github.com/chinwe/risk-platform/internal/model"
)

func mustCompileEngine(t *testing.T, version string, specs []RuleSpec) *RuleEngine {
	t.Helper()
	sandbox, err := NewSafeExpressions(StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("NewRuleCompiler: %v", err)
	}
	rs, err := compiler.CompileAll(version, specs)
	if err != nil {
		t.Fatalf("CompileAll(%s): %v", version, err)
	}
	return NewRuleEngine(rs, sandbox, nil)
}

func sampleDecisions() []model.Decision {
	return []model.Decision{
		{
			DecisionID: "dec-1",
			EventType:  "auth.login",
			Subject:    model.Subject{Type: "user", ID: "u1", TenantID: "t_A"},
			EventSnapshot: map[string]any{
				"sid":     "sid-1",
				"payload": map[string]any{"result": "fail"},
			},
			FeatureSnapshot: map[string]any{
				"login_fail_accounts_ip24": 25,
				"did_account_cnt_7d":       4,
				"asn_type":                 "idc",
			},
			DecidedAtMillis: 1700000000000,
		},
		{
			DecisionID: "dec-2",
			EventType:  "auth.login",
			Subject:    model.Subject{Type: "user", ID: "u2", TenantID: "t_A"},
			EventSnapshot: map[string]any{
				"sid":     "sid-2",
				"payload": map[string]any{"result": "fail"},
			},
			FeatureSnapshot: map[string]any{
				"login_fail_accounts_ip24": 5,
				"did_account_cnt_7d":       3,
				"asn_type":                 "broadband",
			},
			DecidedAtMillis: 1700000001000,
		},
		{
			DecisionID: "dec-3",
			EventType:  "auth.login",
			Subject:    model.Subject{Type: "user", ID: "u3", TenantID: "t_A"},
			EventSnapshot: map[string]any{
				"sid":     "sid-3",
				"payload": map[string]any{"result": "fail"},
			},
			FeatureSnapshot: map[string]any{
				"login_fail_accounts_ip24": 1,
				"did_account_cnt_7d":       1,
				"asn_type":                 "proxy",
			},
			DecidedAtMillis: 1700000002000,
		},
		{
			DecisionID: "dec-4",
			EventType:  "auth.login",
			Subject:    model.Subject{Type: "user", ID: "u4", TenantID: "t_A"},
			EventSnapshot: map[string]any{
				"sid":     "sid-4",
				"payload": map[string]any{"result": "ok"},
			},
			FeatureSnapshot: map[string]any{
				"login_fail_accounts_ip24": 0,
				"did_account_cnt_7d":       1,
				"asn_type":                 "broadband",
			},
			DecidedAtMillis: 1700000003000,
		},
	}
}

func baselineSpec() RuleSpec {
	return RuleSpec{
		ID:               "R-BASE",
		Name:             "BASE_CRED_STUFFING",
		Version:          1,
		Status:           "active",
		Threats:          []string{"AT1-2.1"},
		When:             WhenSpec{Event: "auth.login", Filter: "payload.result == 'fail'"},
		Features:         []string{"login_fail_accounts_ip24", "did_account_cnt_7d"},
		Expr:             "jgte(login_fail_accounts_ip24, 10) and jgte(did_account_cnt_7d, 3)",
		Priority:         100,
		Score:            75,
		Decision:         model.EffectReject,
		Category:         model.ReasonCredentialRisk,
		EvidenceRequired: 2,
		Action: []map[string]any{
			{"suspend_action": map[string]any{"duration": "15m"}},
		},
		Tests: []RuleTestCase{
			{Name: "hit", Kind: "hit", Given: map[string]any{"login_fail_accounts_ip24": 20, "did_account_cnt_7d": 4}, Expect: model.EffectReject},
			{Name: "miss", Kind: "miss", Given: map[string]any{"login_fail_accounts_ip24": 2, "did_account_cnt_7d": 1}, Expect: model.EffectPass},
			{Name: "boundary", Kind: "boundary", Given: map[string]any{"login_fail_accounts_ip24": 10, "did_account_cnt_7d": 3}, Expect: model.EffectReject},
		},
	}
}

func TestBatchReplayIdentical(t *testing.T) {
	baseEng := mustCompileEngine(t, "v1", []RuleSpec{baselineSpec()})
	candEng := mustCompileEngine(t, "v1", []RuleSpec{baselineSpec()})

	rep := BatchReplay(sampleDecisions(), baseEng, candEng, BatchThresholds{
		MaxNewRejectRate:    0.005,
		MaxNewChallengeRate: 0.05,
	})

	if rep.Total != 4 {
		t.Fatalf("expected total=4, got %d", rep.Total)
	}
	if rep.Changed != 0 {
		t.Fatalf("expected changed=0, got %d", rep.Changed)
	}
	if rep.IFCR != 0 {
		t.Fatalf("expected ifcr=0, got %f", rep.IFCR)
	}
	if !rep.Deterministic {
		t.Fatal("expected deterministic=true")
	}
	if !rep.GatePassed {
		t.Fatalf("expected gatePassed=true, violations=%v", rep.GateViolations)
	}
	if len(rep.ActiveRuleDeltas) != 0 || len(rep.ShadowRuleDeltas) != 0 {
		t.Fatalf("expected zero deltas, got active=%v shadow=%v", rep.ActiveRuleDeltas, rep.ShadowRuleDeltas)
	}
}

func TestBatchReplayStricterCandidate(t *testing.T) {
	baseSpecs := []RuleSpec{baselineSpec()}
	candSpecs := []RuleSpec{
		baselineSpec(),
		{
			ID:               "R-STRICT-REJ",
			Name:             "STRICT_REJECT",
			Version:          1,
			Status:           "active",
			Threats:          []string{"AT1-2.1"},
			When:             WhenSpec{Event: "auth.login", Filter: "payload.result == 'fail'"},
			Features:         []string{"login_fail_accounts_ip24", "did_account_cnt_7d"},
			Expr:             "jgte(login_fail_accounts_ip24, 2) and jgte(did_account_cnt_7d, 2)",
			Priority:         90,
			Score:            80,
			Decision:         model.EffectReject,
			Category:         model.ReasonCredentialRisk,
			EvidenceRequired: 2,
			Action: []map[string]any{
				{"suspend_action": map[string]any{"duration": "15m"}},
			},
			Tests: []RuleTestCase{
				{Name: "hit", Kind: "hit", Given: map[string]any{"login_fail_accounts_ip24": 5, "did_account_cnt_7d": 3}, Expect: model.EffectReject},
				{Name: "miss", Kind: "miss", Given: map[string]any{"login_fail_accounts_ip24": 1, "did_account_cnt_7d": 1}, Expect: model.EffectPass},
				{Name: "boundary", Kind: "boundary", Given: map[string]any{"login_fail_accounts_ip24": 2, "did_account_cnt_7d": 2}, Expect: model.EffectReject},
			},
		},
		{
			ID:       "R-STRICT-CHAL",
			Name:     "STRICT_CHALLENGE",
			Version:  1,
			Status:   "active",
			Threats:  []string{"AT1-2.1"},
			When:     WhenSpec{Event: "auth.login", Filter: "payload.result == 'fail'"},
			Features: []string{"asn_type"},
			Expr:     "asn_type == 'proxy'",
			Priority: 80,
			Score:    40,
			Decision: model.EffectChallenge,
			Category: model.ReasonCredentialRisk,
			Action: []map[string]any{
				{"challenge": map[string]any{"type": "slider_captcha", "ttl": 300}},
			},
			Tests: []RuleTestCase{
				{Name: "hit", Kind: "hit", Given: map[string]any{"asn_type": "proxy"}, Expect: model.EffectChallenge},
				{Name: "miss", Kind: "miss", Given: map[string]any{"asn_type": "broadband"}, Expect: model.EffectPass},
				{Name: "boundary", Kind: "boundary", Given: map[string]any{"asn_type": "proxy"}, Expect: model.EffectChallenge},
			},
		},
	}

	baseEng := mustCompileEngine(t, "v1", baseSpecs)
	candEng := mustCompileEngine(t, "v2", candSpecs)

	rep := BatchReplay(sampleDecisions(), baseEng, candEng, BatchThresholds{
		MaxNewRejectRate:    0.10,
		MaxNewChallengeRate: 0.10,
	})

	if rep.Changed != 2 {
		t.Fatalf("expected changed=2, got %d", rep.Changed)
	}
	if rep.Transitions["PASS->REJECT"] != 1 || rep.Transitions["PASS->CHALLENGE"] != 1 {
		t.Fatalf("unexpected transitions: %v", rep.Transitions)
	}
	if rep.NewRejectCount != 1 || rep.NewChallengeCount != 1 {
		t.Fatalf("expected newReject=1 newChallenge=1, got %d %d", rep.NewRejectCount, rep.NewChallengeCount)
	}
	if rep.IFCR != 0.5 {
		t.Fatalf("expected ifcr=0.5, got %f", rep.IFCR)
	}
	if rep.ActiveRuleDeltas["R-STRICT-REJ"] != 2 || rep.ActiveRuleDeltas["R-STRICT-CHAL"] != 1 {
		t.Fatalf("unexpected active rule deltas: %v", rep.ActiveRuleDeltas)
	}
	if rep.GatePassed {
		t.Fatal("expected gatePassed=false when thresholds exceeded")
	}
	if len(rep.GateViolations) != 2 {
		t.Fatalf("expected 2 gate violations, got %v", rep.GateViolations)
	}
	md := rep.RenderMarkdown()
	if !strings.Contains(md, "FAIL") || !strings.Contains(md, "PASS->REJECT") {
		t.Fatalf("unexpected markdown output:\n%s", md)
	}
}

func TestBatchReplayShadowRule(t *testing.T) {
	baseSpecs := []RuleSpec{baselineSpec()}
	candSpecs := []RuleSpec{
		baselineSpec(),
		{
			ID:       "R-SHADOW",
			Name:     "SHADOW_PROXY_WATCH",
			Version:  1,
			Status:   "shadow",
			Threats:  []string{"AT1-2.1"},
			When:     WhenSpec{Event: "auth.login", Filter: "payload.result == 'fail'"},
			Features: []string{"asn_type"},
			Expr:     "asn_type in ['idc', 'proxy']",
			Priority: 50,
			Score:    30,
			Decision: model.EffectChallenge,
			Category: model.ReasonCredentialRisk,
		},
	}

	baseEng := mustCompileEngine(t, "v1", baseSpecs)
	candEng := mustCompileEngine(t, "v2-shadow", candSpecs)

	rep := BatchReplay(sampleDecisions(), baseEng, candEng, BatchThresholds{
		MaxNewRejectRate:    0.005,
		MaxNewChallengeRate: 0.05,
	})

	if rep.Changed != 0 {
		t.Fatalf("expected changed=0 for shadow rule, got %d", rep.Changed)
	}
	if rep.IFCR != 0 {
		t.Fatalf("expected ifcr=0 for shadow rule, got %f", rep.IFCR)
	}
	if rep.ShadowRuleDeltas["R-SHADOW"] != 2 {
		t.Fatalf("expected R-SHADOW delta=2, got %v", rep.ShadowRuleDeltas)
	}
	if !rep.GatePassed {
		t.Fatalf("expected gatePassed=true, violations=%v", rep.GateViolations)
	}
}

func TestBatchReplayEmptyInput(t *testing.T) {
	baseEng := mustCompileEngine(t, "v1", []RuleSpec{baselineSpec()})
	candEng := mustCompileEngine(t, "v1", []RuleSpec{baselineSpec()})

	rep := BatchReplay(nil, baseEng, candEng, BatchThresholds{
		MaxNewRejectRate:    0.005,
		MaxNewChallengeRate: 0.05,
	})

	if rep.Total != 0 || rep.NewRejectRate != 0 || rep.NewChallengeRate != 0 || rep.IFCR != 0 {
		t.Fatalf("expected zero metrics on empty input, got %+v", rep)
	}
	if !rep.Deterministic || !rep.GatePassed {
		t.Fatalf("expected deterministic=true and gatePassed=true, got %+v", rep)
	}
}
