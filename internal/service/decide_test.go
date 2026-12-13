package service

import (
	"context"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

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
