package engine

import (
	"path/filepath"
	"testing"

	"github.com/chinwe/risk-platform/internal/model"
)

func TestCompileAllProductionRules(t *testing.T) {
	sandbox, err := NewSafeExpressions(StandardJitter())
	if err != nil {
		t.Fatalf("NewSafeExpressions: %v", err)
	}
	compiler, err := NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("NewRuleCompiler: %v", err)
	}

	rulesDir := filepath.Join("..", "..", "configs", "rules")
	specs, err := LoadRulesFromDir(rulesDir)
	if err != nil {
		t.Fatalf("LoadRulesFromDir: %v", err)
	}
	if len(specs) != 8 {
		t.Fatalf("expected 8 rules, got %d", len(specs))
	}
	rs, err := compiler.CompileAll("2026-12-13", specs)
	if err != nil {
		t.Fatalf("CompileAll failed on valid R-01..R-08: %v", err)
	}
	if len(rs.Rules) != 8 {
		t.Fatalf("expected 8 compiled rules, got %d", len(rs.Rules))
	}
	if rs.Rules[0].Spec.ID != "R-01" || rs.Rules[0].Spec.Priority != 100 {
		t.Fatalf("expected highest priority R-01 (100), got %s (%d)", rs.Rules[0].Spec.ID, rs.Rules[0].Spec.Priority)
	}
	last := rs.Rules[len(rs.Rules)-1]
	if last.Spec.ID != "R-04" || last.Spec.Priority != 70 {
		t.Fatalf("expected lowest priority R-04 (70), got %s (%d)", last.Spec.ID, last.Spec.Priority)
	}
}

func TestPostLoginDefenseRulesR05ToR08(t *testing.T) {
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
	rs, err := compiler.CompileAll("2026-12-13", specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	eng := NewRuleEngine(rs, sandbox, nil)

	cases := []struct {
		name         string
		eventType    string
		features     map[string]any
		wantEffect   model.Effect
		wantCategory model.ReasonCategory
		wantRuleID   string
	}{
		{
			name:      "R-05_hit_session_cookie_replay",
			eventType: "session.refresh",
			features: map[string]any{
				"dbsc_bound":             false,
				"session_ip_asn_changed": true,
				"session_ja4_changed":    true,
			},
			wantEffect:   model.EffectReject,
			wantCategory: model.ReasonCredentialRisk,
			wantRuleID:   "R-05",
		},
		{
			name:      "R-05_miss_dbsc_bound",
			eventType: "session.refresh",
			features: map[string]any{
				"dbsc_bound":             true,
				"session_ip_asn_changed": true,
				"session_ja4_changed":    true,
			},
			wantEffect: model.EffectPass,
		},
		{
			name:      "R-06_hit_oauth_device_code_phishing",
			eventType: "oauth.consent",
			features: map[string]any{
				"oauth_device_code_flow": true,
				"oauth_app_verified":     false,
				"oauth_high_priv_scope":  true,
			},
			wantEffect:   model.EffectReject,
			wantCategory: model.ReasonCredentialRisk,
			wantRuleID:   "R-06",
		},
		{
			name:      "R-06_miss_verified_app",
			eventType: "oauth.consent",
			features: map[string]any{
				"oauth_device_code_flow": true,
				"oauth_app_verified":     true,
				"oauth_high_priv_scope":  true,
			},
			wantEffect: model.EffectPass,
		},
		{
			name:      "R-07_hit_recovery_aal_downgrade",
			eventType: "auth.recovery",
			features: map[string]any{
				"recovery_aal_downgraded": true,
				"account_aal":             "AAL2",
			},
			wantEffect:   model.EffectReject,
			wantCategory: model.ReasonPolicy,
			wantRuleID:   "R-07",
		},
		{
			name:      "R-07_miss_aal1_account",
			eventType: "auth.recovery",
			features: map[string]any{
				"recovery_aal_downgraded": true,
				"account_aal":             "AAL1",
			},
			wantEffect: model.EffectPass,
		},
		{
			name:      "R-08_hit_agent_unbound_sensitive_call",
			eventType: "agent.tool_call",
			features: map[string]any{
				"agent_sensitive_tool":   true,
				"dpop_bound":             false,
				"agent_tool_call_cnt_1m": 3,
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonDeviceRisk,
			wantRuleID:   "R-08",
		},
		{
			name:      "R-08_hit_agent_high_rate_bound_call",
			eventType: "agent.tool_call",
			features: map[string]any{
				"agent_sensitive_tool":   true,
				"dpop_bound":             true,
				"agent_tool_call_cnt_1m": 25,
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonDeviceRisk,
			wantRuleID:   "R-08",
		},
		{
			name:      "R-08_miss_agent_bound_low_rate",
			eventType: "agent.tool_call",
			features: map[string]any{
				"agent_sensitive_tool":   true,
				"dpop_bound":             true,
				"agent_tool_call_cnt_1m": 5,
			},
			wantEffect: model.EffectPass,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := eng.Evaluate(EvalInput{
				EventType: tc.eventType,
				SID:       "sid_post_login_" + tc.name,
				TenantID:  "t_A",
				SubjectID: "u_post_login",
				Features:  tc.features,
				NowMillis: 1700000000000,
			})
			if res.Effect != tc.wantEffect {
				t.Fatalf("expected effect %s, got %s (hits=%+v)", tc.wantEffect, res.Effect, res.Hits)
			}
			if tc.wantRuleID != "" {
				if len(res.Hits) != 1 || res.Hits[0].RuleID != tc.wantRuleID {
					t.Fatalf("expected hit %s, got %+v", tc.wantRuleID, res.Hits)
				}
				if res.ReasonCategory != tc.wantCategory {
					t.Fatalf("expected category %s, got %s", tc.wantCategory, res.ReasonCategory)
				}
			} else if len(res.Hits) != 0 {
				t.Fatalf("expected no hits, got %+v", res.Hits)
			}
		})
	}
}

func TestCompilerGatesAndSandboxEscapes(t *testing.T) {
	sandbox, _ := NewSafeExpressions(StandardJitter())
	compiler, _ := NewRuleCompiler(sandbox)

	base := func() RuleSpec {
		return RuleSpec{
			ID:               "R-TEST",
			Name:             "TEST_RULE",
			Version:          1,
			Status:           "shadow",
			Threats:          []string{"AT1-2.1"},
			When:             WhenSpec{Event: "auth.login"},
			Features:         []string{"login_fail_accounts_ip24", "asn_type"},
			Expr:             "jgte(login_fail_accounts_ip24, 5)",
			Priority:         50,
			Score:            40,
			Decision:         model.EffectChallenge,
			Category:         model.ReasonCredentialRisk,
			EvidenceRequired: 2,
			Action: []map[string]any{
				{"challenge": map[string]any{"type": "slider", "ttl": 300}},
			},
		}
	}

	cases := []struct {
		name     string
		mutate   func(*RuleSpec)
		wantCode string
	}{
		{"unknown_threat", func(s *RuleSpec) { s.Threats = []string{"AT9-9.9"} }, "E_THREAT_UNKNOWN"},
		{"empty_threat", func(s *RuleSpec) { s.Threats = nil }, "E_THREAT_EMPTY"},
		{"inactive_feature", func(s *RuleSpec) { s.Features = append(s.Features, "legacy_ip_reputation") }, "E_FEATURE_INACTIVE"},
		{"unknown_feature", func(s *RuleSpec) { s.Features = append(s.Features, "nonexistent_feat") }, "E_FEATURE_UNKNOWN"},
		{"reject_single_evidence", func(s *RuleSpec) { s.Decision = model.EffectReject; s.EvidenceRequired = 1 }, "E_EVIDENCE_INSUFFICIENT"},
		{"hardcoded_uid", func(s *RuleSpec) { s.Expr = "sid == 'u_10086'" }, "E_HARDCODED_UID"},
		{"hardcoded_ip", func(s *RuleSpec) { s.Expr = "asn_type == '10.0.0.1'" }, "E_HARDCODED_LITERAL"},
		{"jitter_bypass", func(s *RuleSpec) { s.Expr = "login_fail_accounts_ip24 >= 5" }, "E_JITTER_BYPASS"},
		{"redos_regex", func(s *RuleSpec) { s.Expr = "re_matches(asn_type, '(a+)+$')" }, "E_REDOS_REGEX"},
		{"seq_bypass", func(s *RuleSpec) { s.Expr = "seq.map(asn_type, x)" }, "E_FUNCTION_NOT_ALLOWED"},
		{"undeclared_var", func(s *RuleSpec) { s.Expr = "jgte(sms_send_cnt_ip, 5)" }, "E_VAR_UNDECLARED"},
		{"alert_no_dedup", func(s *RuleSpec) { s.Action = []map[string]any{{"alert": map[string]any{"channel": "ops"}}} }, "E_ALERT_NO_DEDUP"},
		{"challenge_no_ttl", func(s *RuleSpec) { s.Action = []map[string]any{{"challenge": map[string]any{"type": "slider"}}} }, "E_ACTION_NO_TTL"},
		{"reject_only_alert", func(s *RuleSpec) {
			s.Decision = model.EffectReject
			s.Action = []map[string]any{{"alert": map[string]any{"channel": "ops", "dedup": "5m"}}}
		}, "E_ACTION_ONLY_ALERT"},
		{"active_missing_tests", func(s *RuleSpec) { s.Status = "active"; s.Tests = nil }, "E_TESTS_INSUFFICIENT"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := base()
			tc.mutate(&s)
			_, err := compiler.Compile(s)
			if err == nil {
				t.Fatalf("expected compile error %s, got nil", tc.wantCode)
			}
			rce, ok := err.(*RuleCompileError)
			if !ok || !rce.HasCode(tc.wantCode) {
				t.Fatalf("expected code %s, got: %v", tc.wantCode, err)
			}
		})
	}

	escapes := []string{
		"new java.io.File('/etc/passwd')",
		"Class.forName('java.lang.Runtime')",
		"use java.lang.Runtime",
		"lambda(x) -> x",
		"os.Exec('id')",
		"system('whoami')",
	}
	for _, payload := range escapes {
		s := base()
		s.Expr = payload
		if _, err := compiler.Compile(s); err == nil {
			t.Fatalf("escape payload was not blocked: %s", payload)
		}
	}
}

func TestStableJitterDeterministicAndJavaParity(t *testing.T) {
	j := StandardJitter()
	b1 := j.Bucket("sid_abc_123", "R-01")
	b2 := j.Bucket("sid_abc_123", "R-01")
	if b1 != b2 {
		t.Fatalf("jitter not deterministic: %d != %d", b1, b2)
	}
	if b1 < -100 || b1 > 100 {
		t.Fatalf("bucket out of range: %d", b1)
	}
	f := j.Factor("sid_abc_123", "R-01")
	if f < 0.95 || f > 1.05 {
		t.Fatalf("factor out of [0.95, 1.05]: %v", f)
	}
}

func TestRuleEngineEvaluateAndReplayConsistency(t *testing.T) {
	sandbox, _ := NewSafeExpressions(StandardJitter())
	compiler, _ := NewRuleCompiler(sandbox)
	specs, _ := LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	rs, err := compiler.CompileAll("2026-12-13", specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	eng := NewRuleEngine(rs, sandbox, nil)

	in := EvalInput{
		EventType: "auth.login",
		Payload:   map[string]any{"result": "fail"},
		SID:       "sid_replay_1",
		TenantID:  "t_A",
		SubjectID: "u_99",
		Features: map[string]any{
			"login_fail_accounts_ip24": 25,
			"did_account_cnt_7d":       5,
			"asn_type":                 "idc",
		},
		NowMillis: 1700000000000,
	}
	res := eng.Evaluate(in)
	if res.Effect != model.EffectReject || len(res.Hits) != 1 || res.Hits[0].RuleID != "R-01" {
		t.Fatalf("expected R-01 REJECT, got: %+v", res)
	}

	replaySvc := NewReplayService(eng)
	dec := model.Decision{
		DecisionID:      "dec_1",
		Subject:         model.Subject{Type: "user", ID: "u_99", TenantID: "t_A"},
		EventType:       "auth.login",
		Result:          res,
		RuleSetVersion:  "2026-12-13",
		FeatureSnapshot: in.Features,
		EventSnapshot:   map[string]any{"sid": in.SID, "payload": in.Payload},
		DecidedAtMillis: in.NowMillis,
	}
	rr := replaySvc.Replay(dec)
	if !rr.Consistent {
		t.Fatalf("expected consistent replay, got diffs: %v", rr.Diffs)
	}
}
