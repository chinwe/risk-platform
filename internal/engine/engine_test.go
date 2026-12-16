package engine

import (
	"path/filepath"
	"strings"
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
	if len(specs) != 22 {
		t.Fatalf("expected 22 rules, got %d", len(specs))
	}
	rs, err := compiler.CompileAll("2026-12-13", specs)
	if err != nil {
		t.Fatalf("CompileAll failed on valid R-01..R-18: %v", err)
	}
	if len(rs.Rules) != 22 {
		t.Fatalf("expected 22 compiled rules, got %d", len(rs.Rules))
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
		{
			name:      "R-08_miss_agent_hitl_approved_bypass",
			eventType: "agent.tool_call",
			features: map[string]any{
				"agent_sensitive_tool":   true,
				"agent_hitl_approved":    true,
				"dpop_bound":             false,
				"agent_tool_call_cnt_1m": 25,
			},
			wantEffect: model.EffectPass,
		},
		{
			name:      "R-13_hit_agent_scope_escalated",
			eventType: "agent.tool_call",
			features: map[string]any{
				"agent_scope_escalated":  true,
				"agent_delegation_depth": 2,
			},
			wantEffect:   model.EffectReject,
			wantCategory: model.ReasonCredentialRisk,
			wantRuleID:   "R-13",
		},
		{
			name:      "R-13_hit_agent_delegation_depth_exceeded",
			eventType: "agent.tool_call",
			features: map[string]any{
				"agent_scope_escalated":  false,
				"agent_delegation_depth": 4,
			},
			wantEffect:   model.EffectReject,
			wantCategory: model.ReasonCredentialRisk,
			wantRuleID:   "R-13",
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
		{"face_no_alternatives", func(s *RuleSpec) {
			s.Action = []map[string]any{{"challenge": map[string]any{"type": "face", "ttl": 300}}}
		}, "E_COMPLIANCE_FACE_SOLE_METHOD"},
		{"liveness_empty_alternatives", func(s *RuleSpec) {
			s.Action = []map[string]any{{"challenge": map[string]any{"type": "liveness", "ttl": 300, "alternatives": []string{}}}}
		}, "E_COMPLIANCE_FACE_SOLE_METHOD"},
		{"face_only_biometric_alternatives", func(s *RuleSpec) {
			s.Action = []map[string]any{{"challenge": map[string]any{"type": "biometric_face", "ttl": 300, "alternatives": []any{"voiceprint", "fingerprint"}}}}
		}, "E_COMPLIANCE_FACE_SOLE_METHOD"},
		{"face_recognition_no_alternatives", func(s *RuleSpec) {
			s.Action = []map[string]any{{"challenge": map[string]any{"type": "face_recognition", "ttl": 300}}}
		}, "E_COMPLIANCE_FACE_SOLE_METHOD"},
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

	for _, alts := range []any{
		[]string{"passkey", "manual_review"},
		[]any{"TOTP"},
	} {
		s := base()
		s.Action = []map[string]any{
			{"challenge": map[string]any{"type": "face", "ttl": 300, "alternatives": alts}},
		}
		if _, err := compiler.Compile(s); err != nil {
			t.Fatalf("expected face challenge with non-biometric alternatives %v to compile, got: %v", alts, err)
		}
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

func TestFeatureFallbackSemantics(t *testing.T) {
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

	t.Run("fallback_default_dbsc_bound_omitted_hits_R05", func(t *testing.T) {
		res := eng.Evaluate(EvalInput{
			EventType: "session.refresh",
			SID:       "sid_fb_default",
			TenantID:  "t_A",
			SubjectID: "u_fb",
			Features: map[string]any{
				"session_ip_asn_changed": true,
				"session_ja4_changed":    true,
			},
			NowMillis: 1700000000000,
		})
		if res.Effect != model.EffectReject || len(res.Hits) != 1 || res.Hits[0].RuleID != "R-05" {
			t.Fatalf("expected R-05 REJECT via FallbackDefault, got %+v", res)
		}
		if len(res.Skips) != 0 {
			t.Fatalf("expected zero skips, got %+v", res.Skips)
		}
		if eng.FallbackCount("R-05") != 0 {
			t.Fatalf("expected R-05 FallbackCount == 0, got %d", eng.FallbackCount("R-05"))
		}
	})

	t.Run("fallback_challenge_login_fail_accounts_ip24_omitted", func(t *testing.T) {
		res := eng.Evaluate(EvalInput{
			EventType: "auth.login",
			Payload:   map[string]any{"result": "fail"},
			SID:       "sid_fb_challenge",
			TenantID:  "t_A",
			SubjectID: "u_fb",
			Features: map[string]any{
				"did_account_cnt_7d": 4,
				"asn_type":           "idc",
			},
			NowMillis: 1700000000000,
		})
		if res.Effect != model.EffectChallenge {
			t.Fatalf("expected CHALLENGE, got %s (res=%+v)", res.Effect, res)
		}
		if len(res.Obligations) != 1 || res.Obligations[0] != "feature_fallback_challenge" {
			t.Fatalf("expected feature_fallback_challenge obligation, got %v", res.Obligations)
		}
		if eng.FallbackCount("R-01") != 1 {
			t.Fatalf("expected R-01 FallbackCount == 1, got %d", eng.FallbackCount("R-01"))
		}
		foundSkip := false
		for _, sk := range res.Skips {
			if strings.HasPrefix(sk.Reason, "expr_circuit") {
				t.Fatalf("unexpected expr_circuit skip: %+v", sk)
			}
			if sk.RuleID == "R-01" && sk.Reason == "feature_missing_challenge" {
				foundSkip = true
			}
		}
		if !foundSkip {
			t.Fatalf("expected R-01 feature_missing_challenge skip, got %+v", res.Skips)
		}
		metrics := eng.PrometheusMetrics()
		if !strings.Contains(metrics, `risk_rule_eval_total{rule_id="R-01",outcome="fallback"} 1`) {
			t.Fatalf("expected fallback metric for R-01, got:\n%s", metrics)
		}
	})

	t.Run("fallback_pass_and_rule_override_challenge", func(t *testing.T) {
		customSpecs := []RuleSpec{
			{
				ID:        "R-PASS",
				Name:      "PASS_ON_MISSING",
				Version:   1,
				Status:    "gray",
				Threats:   []string{"AT1-3.2"},
				When:      WhenSpec{Event: "custom.pass"},
				Features:  []string{"sms_send_cnt_phone"},
				Expr:      "jgte(sms_send_cnt_phone, 5)",
				Priority:  50,
				Score:     30,
				Decision:  model.EffectChallenge,
				Category:  model.ReasonVolumeRisk,
				OnMissing: "pass",
			},
			{
				ID:        "R-OVR",
				Name:      "OVERRIDE_TO_CHALLENGE",
				Version:   1,
				Status:    "gray",
				Threats:   []string{"AT1-3.2"},
				When:      WhenSpec{Event: "custom.override"},
				Features:  []string{"sms_send_cnt_phone"},
				Expr:      "jgte(sms_send_cnt_phone, 5)",
				Priority:  50,
				Score:     30,
				Decision:  model.EffectChallenge,
				Category:  model.ReasonVolumeRisk,
				OnMissing: "challenge",
			},
		}
		customRS, err := compiler.CompileAll("v-custom", customSpecs)
		if err != nil {
			t.Fatalf("CompileAll custom: %v", err)
		}
		customEng := NewRuleEngine(customRS, sandbox, nil)

		passRes := customEng.Evaluate(EvalInput{
			EventType: "custom.pass",
			SID:       "sid_pass",
			TenantID:  "t_A",
			SubjectID: "u_1",
			Features:  map[string]any{},
			NowMillis: 1700000000000,
		})
		if passRes.Effect != model.EffectPass {
			t.Fatalf("expected PASS, got %+v", passRes)
		}
		if len(passRes.Skips) != 1 || passRes.Skips[0].RuleID != "R-PASS" || passRes.Skips[0].Reason != "feature_missing_pass" {
			t.Fatalf("expected R-PASS feature_missing_pass skip, got %+v", passRes.Skips)
		}
		if customEng.FallbackCount("R-PASS") != 0 {
			t.Fatalf("expected R-PASS FallbackCount == 0, got %d", customEng.FallbackCount("R-PASS"))
		}

		ovrRes := customEng.Evaluate(EvalInput{
			EventType: "custom.override",
			SID:       "sid_ovr",
			TenantID:  "t_A",
			SubjectID: "u_1",
			Features:  map[string]any{},
			NowMillis: 1700000000000,
		})
		if ovrRes.Effect != model.EffectChallenge {
			t.Fatalf("expected CHALLENGE from rule-level on_missing override, got %+v", ovrRes)
		}
		if len(ovrRes.Obligations) != 1 || ovrRes.Obligations[0] != "feature_fallback_challenge" {
			t.Fatalf("expected feature_fallback_challenge obligation, got %v", ovrRes.Obligations)
		}
		if len(ovrRes.Skips) != 1 || ovrRes.Skips[0].RuleID != "R-OVR" || ovrRes.Skips[0].Reason != "feature_missing_challenge" {
			t.Fatalf("expected R-OVR feature_missing_challenge skip, got %+v", ovrRes.Skips)
		}
		if customEng.FallbackCount("R-OVR") != 1 {
			t.Fatalf("expected R-OVR FallbackCount == 1, got %d", customEng.FallbackCount("R-OVR"))
		}
	})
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

func TestVSaaSDeviceAndNVRRulesR09ToR10(t *testing.T) {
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
	rs, err := compiler.CompileAll("2026-12-15", specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	eng := NewRuleEngine(rs, sandbox, nil)

	cases := []struct {
		name           string
		eventType      string
		payload        map[string]any
		tenantTier     model.TenantTier
		features       map[string]any
		wantEffect     model.Effect
		wantCategory   model.ReasonCategory
		wantRuleID     string
		wantObligation string
	}{
		{
			name:       "R-09_consumer_reject",
			eventType:  "device.credential_auth",
			payload:    map[string]any{"result": "fail"},
			tenantTier: model.TierConsumer,
			features: map[string]any{
				"dev_cred_fail_sn":             15,
				"dev_cred_fail_distinct_sn_ip": 8,
				"asn_type":                     "broadband",
			},
			wantEffect:   model.EffectReject,
			wantCategory: model.ReasonDeviceRisk,
			wantRuleID:   "R-09",
		},
		{
			name:       "R-09-PRO_pro_installer_pass_at_consumer_threshold",
			eventType:  "device.credential_auth",
			payload:    map[string]any{"result": "fail"},
			tenantTier: model.TierProInstaller,
			features: map[string]any{
				"dev_cred_fail_sn":             15,
				"dev_cred_fail_distinct_sn_ip": 8,
				"asn_type":                     "broadband",
			},
			wantEffect: model.EffectPass,
		},
		{
			name:       "R-09-PRO_pro_installer_challenge_at_pro_threshold",
			eventType:  "device.credential_auth",
			payload:    map[string]any{"result": "fail"},
			tenantTier: model.TierProInstaller,
			features: map[string]any{
				"dev_cred_fail_sn":             40,
				"dev_cred_fail_distinct_sn_ip": 25,
				"asn_type":                     "broadband",
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonDeviceRisk,
			wantRuleID:   "R-09-PRO",
		},
		{
			name:       "R-10_rebind_hijack_without_mtls_challenge",
			eventType:  "device.provision",
			tenantTier: model.TierConsumer,
			features: map[string]any{
				"dev_bind_attempt_cnt_uid": 1,
				"dev_rebind_owner_changed": true,
				"dev_mtls_cert_valid":      false,
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonDeviceRisk,
			wantRuleID:   "R-10",
		},
		{
			name:       "R-10_high_bind_count_without_mtls_challenge",
			eventType:  "device.provision",
			tenantTier: model.TierConsumer,
			features: map[string]any{
				"dev_bind_attempt_cnt_uid": 20,
				"dev_rebind_owner_changed": false,
				"dev_mtls_cert_valid":      false,
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonDeviceRisk,
			wantRuleID:   "R-10",
		},
		{
			name:       "R-10_valid_mtls_pass",
			eventType:  "device.provision",
			tenantTier: model.TierConsumer,
			features: map[string]any{
				"dev_bind_attempt_cnt_uid": 20,
				"dev_rebind_owner_changed": true,
				"dev_mtls_cert_valid":      true,
			},
			wantEffect: model.EffectPass,
		},
		{
			name:       "R-10_missing_rebind_triggers_fallback_challenge",
			eventType:  "device.provision",
			tenantTier: model.TierConsumer,
			features: map[string]any{
				"dev_bind_attempt_cnt_uid": 2,
				"dev_mtls_cert_valid":      true,
			},
			wantEffect:     model.EffectChallenge,
			wantObligation: "feature_fallback_challenge",
		},
		{
			name:       "R-10_missing_mtls_defaults_false_challenge",
			eventType:  "device.provision",
			tenantTier: model.TierConsumer,
			features: map[string]any{
				"dev_bind_attempt_cnt_uid": 20,
				"dev_rebind_owner_changed": false,
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonDeviceRisk,
			wantRuleID:   "R-10",
		},
		{
			name:       "R-10-PRO_batch_provisioning_25_pass",
			eventType:  "device.provision",
			tenantTier: model.TierProInstaller,
			features: map[string]any{
				"dev_bind_attempt_cnt_uid": 25,
				"dev_rebind_owner_changed": false,
				"dev_mtls_cert_valid":      false,
			},
			wantEffect: model.EffectPass,
		},
		{
			name:       "R-10-PRO_rebind_without_mtls_still_challenge",
			eventType:  "device.provision",
			tenantTier: model.TierProInstaller,
			features: map[string]any{
				"dev_bind_attempt_cnt_uid": 1,
				"dev_rebind_owner_changed": true,
				"dev_mtls_cert_valid":      false,
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonDeviceRisk,
			wantRuleID:   "R-10-PRO",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := eng.Evaluate(EvalInput{
				EventType:  tc.eventType,
				Payload:    tc.payload,
				SID:        "sid_vsaas_" + tc.name,
				TenantID:   "t_vsaas",
				TenantTier: tc.tenantTier,
				SubjectID:  "dev_nvr_1",
				Features:   tc.features,
				NowMillis:  1700000000000,
			})
			if res.Effect != tc.wantEffect {
				t.Fatalf("expected effect %s, got %s (hits=%+v, skips=%+v)", tc.wantEffect, res.Effect, res.Hits, res.Skips)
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
			if tc.wantObligation != "" {
				found := false
				for _, ob := range res.Obligations {
					if ob == tc.wantObligation {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected obligation %q, got %v", tc.wantObligation, res.Obligations)
				}
			}
		})
	}
}

func TestSSFSignalReverseLoopRulesR11ToR12(t *testing.T) {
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
	rs, err := compiler.CompileAll("2026-12-15", specs)
	if err != nil {
		t.Fatalf("CompileAll: %v", err)
	}
	eng := NewRuleEngine(rs, sandbox, nil)

	cases := []struct {
		name         string
		features     map[string]any
		wantEffect   model.Effect
		wantCategory model.ReasonCategory
		wantRuleID   string
	}{
		{
			name: "R-11_hit_risc_compromised_without_dbsc",
			features: map[string]any{
				"ssf_account_compromised": true,
				"ssf_session_revoked":     true,
				"dbsc_bound":              false,
			},
			wantEffect:   model.EffectReject,
			wantCategory: model.ReasonCredentialRisk,
			wantRuleID:   "R-11",
		},
		{
			name: "R-11_boundary_risc_compromised_with_dbsc_bound",
			features: map[string]any{
				"ssf_account_compromised": true,
				"ssf_session_revoked":     true,
				"dbsc_bound":              true,
			},
			wantEffect: model.EffectPass,
		},
		{
			name: "R-12_hit_caep_session_revoked",
			features: map[string]any{
				"ssf_session_revoked":     true,
				"ssf_account_compromised": false,
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonCredentialRisk,
			wantRuleID:   "R-12",
		},
		{
			name: "R-11_R-12_miss_clean_session_refresh",
			features: map[string]any{
				"ssf_session_revoked":     false,
				"ssf_account_compromised": false,
			},
			wantEffect: model.EffectPass,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := eng.Evaluate(EvalInput{
				EventType: "session.refresh",
				SID:       "sid_ssf_" + tc.name,
				TenantID:  "t_A",
				SubjectID: "u_ssf",
				Features:  tc.features,
				NowMillis: 1700000000000,
			})
			if res.Effect != tc.wantEffect {
				t.Fatalf("expected effect %s, got %s (hits=%+v, skips=%+v)", tc.wantEffect, res.Effect, res.Hits, res.Skips)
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

func TestRegistrationFunnelRulesR14AndR15(t *testing.T) {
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
	rs, err := compiler.CompileAll("2026-12-16", specs)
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
			name:         "R-14_hit_missing_stage_token",
			eventType:    "auth.reg_sms_send",
			features:     map[string]any{"reg_stage_valid": false},
			wantEffect:   model.EffectReject,
			wantCategory: model.ReasonVolumeRisk,
			wantRuleID:   "R-14",
		},
		{
			name:       "R-14_miss_valid_stage_token",
			eventType:  "auth.reg_sms_send",
			features:   map[string]any{"reg_stage_valid": true},
			wantEffect: model.EffectPass,
		},
		{
			name:         "R-15_hit_captcha_required_unverified",
			eventType:    "auth.reg_email_send",
			features:     map[string]any{"reg_captcha_required": true, "captcha_verified": false},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonVolumeRisk,
			wantRuleID:   "R-15",
		},
		{
			name:       "R-15_miss_captcha_exempt",
			eventType:  "auth.reg_email_send",
			features:   map[string]any{"reg_captcha_required": false, "captcha_verified": false},
			wantEffect: model.EffectPass,
		},
		{
			name:       "R-15_boundary_captcha_verified",
			eventType:  "auth.reg_email_send",
			features:   map[string]any{"reg_captcha_required": true, "captcha_verified": true},
			wantEffect: model.EffectPass,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := eng.Evaluate(EvalInput{
				EventType: tc.eventType,
				SID:       "sid_reg_" + tc.name,
				TenantID:  "t_A",
				SubjectID: "u_reg",
				Features:  tc.features,
				NowMillis: 1700000000000,
			})
			if dec.Effect != tc.wantEffect {
				t.Fatalf("expected effect %s, got %s (hits=%+v)", tc.wantEffect, dec.Effect, dec.Hits)
			}
			if tc.wantRuleID != "" {
				if dec.ReasonCategory != tc.wantCategory {
					t.Fatalf("expected category %s, got %s", tc.wantCategory, dec.ReasonCategory)
				}
				if len(dec.Hits) == 0 || dec.Hits[0].RuleID != tc.wantRuleID {
					t.Fatalf("expected hit %s, got %+v", tc.wantRuleID, dec.Hits)
				}
			}
		})
	}
}

func TestDeviceCloneDetectionRuleR16(t *testing.T) {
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
		features     map[string]any
		wantEffect   model.Effect
		wantCategory model.ReasonCategory
		wantRuleID   string
	}{
		{
			name:         "R-16_hit_clone_suspected",
			features:     map[string]any{"dev_clone_suspected": true},
			wantEffect:   model.EffectReject,
			wantCategory: model.ReasonDeviceRisk,
			wantRuleID:   "R-16",
		},
		{
			name:       "R-16_miss_clean_device",
			features:   map[string]any{"dev_clone_suspected": false},
			wantEffect: model.EffectPass,
		},
		{
			name:       "R-16_boundary_missing_feature_fallback",
			features:   map[string]any{},
			wantEffect: model.EffectPass,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := eng.Evaluate(EvalInput{
				EventType: "auth.login",
				SID:       "sid_devfp_" + tc.name,
				TenantID:  "t_A",
				SubjectID: "u_devfp",
				Features:  tc.features,
				NowMillis: 1700000000000,
			})
			if dec.Effect != tc.wantEffect {
				t.Fatalf("expected effect %s, got %s (hits=%+v)", tc.wantEffect, dec.Effect, dec.Hits)
			}
			if tc.wantRuleID != "" {
				if dec.ReasonCategory != tc.wantCategory {
					t.Fatalf("expected category %s, got %s", tc.wantCategory, dec.ReasonCategory)
				}
				if len(dec.Hits) == 0 || dec.Hits[0].RuleID != tc.wantRuleID {
					t.Fatalf("expected hit %s, got %+v", tc.wantRuleID, dec.Hits)
				}
			}
		})
	}
}

func TestVSaaSVideoSpaceGuardRulesR17AndR18(t *testing.T) {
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
		tenantTier   string
		features     map[string]any
		wantEffect   model.Effect
		wantCategory model.ReasonCategory
		wantRuleID   string
	}{
		{
			name:       "R-17_hit_cross_tenant_without_grant",
			tenantTier: "",
			features: map[string]any{
				"space_cross_tenant":          true,
				"space_installer_grant_valid": false,
				"video_distinct_cam_uid_10m":  1,
				"video_privacy_mask_off":      false,
			},
			wantEffect:   model.EffectReject,
			wantCategory: model.ReasonCredentialRisk,
			wantRuleID:   "R-17",
		},
		{
			name:       "R-17_miss_cross_tenant_with_grant",
			tenantTier: "",
			features: map[string]any{
				"space_cross_tenant":          true,
				"space_installer_grant_valid": true,
				"video_distinct_cam_uid_10m":  1,
				"video_privacy_mask_off":      false,
			},
			wantEffect: model.EffectPass,
		},
		{
			name:       "R-18_hit_c_end_bulk_snooping_20_cams",
			tenantTier: "",
			features: map[string]any{
				"space_cross_tenant":          false,
				"space_installer_grant_valid": true,
				"video_distinct_cam_uid_10m":  20,
				"video_privacy_mask_off":      false,
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonVolumeRisk,
			wantRuleID:   "R-18",
		},
		{
			name:       "R-18-PRO_miss_pro_installer_20_cams_pass",
			tenantTier: "pro_installer",
			features: map[string]any{
				"space_cross_tenant":          true,
				"space_installer_grant_valid": true,
				"video_distinct_cam_uid_10m":  20,
				"video_privacy_mask_off":      false,
			},
			wantEffect: model.EffectPass,
		},
		{
			name:       "R-18-PRO_hit_pro_installer_45_cams_challenge",
			tenantTier: "pro_installer",
			features: map[string]any{
				"space_cross_tenant":          true,
				"space_installer_grant_valid": true,
				"video_distinct_cam_uid_10m":  45,
				"video_privacy_mask_off":      false,
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonVolumeRisk,
			wantRuleID:   "R-18-PRO",
		},
		{
			name:       "R-18_hit_cross_tenant_privacy_mask_off",
			tenantTier: "",
			features: map[string]any{
				"space_cross_tenant":          true,
				"space_installer_grant_valid": true,
				"video_distinct_cam_uid_10m":  1,
				"video_privacy_mask_off":      true,
			},
			wantEffect:   model.EffectChallenge,
			wantCategory: model.ReasonVolumeRisk,
			wantRuleID:   "R-18",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := eng.Evaluate(EvalInput{
				EventType:  "video.live_view",
				SID:        "sid_video_" + tc.name,
				TenantID:   "t_pro",
				TenantTier: model.TenantTier(tc.tenantTier),
				SubjectID:  "op_1",
				Features:   tc.features,
				NowMillis:  1700000000000,
			})
			if dec.Effect != tc.wantEffect {
				t.Fatalf("expected effect %s, got %s (hits=%+v)", tc.wantEffect, dec.Effect, dec.Hits)
			}
			if tc.wantRuleID != "" {
				if dec.ReasonCategory != tc.wantCategory {
					t.Fatalf("expected category %s, got %s", tc.wantCategory, dec.ReasonCategory)
				}
				if len(dec.Hits) == 0 || dec.Hits[0].RuleID != tc.wantRuleID {
					t.Fatalf("expected hit %s, got %+v", tc.wantRuleID, dec.Hits)
				}
			}
		})
	}
}

