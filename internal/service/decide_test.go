package service

import (
	"context"
	"encoding/json"
	"path/filepath"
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

	// Whitelist JSON check: score, hits, featureSnapshot must NEVER appear on wire
	raw, _ := json.Marshal(v1)
	wire := string(raw)
	for _, forbidden := range []string{"score", "hits", "R-01", "featureSnapshot", "CRED_STUFFING"} {
		if strings.Contains(wire, forbidden) {
			t.Fatalf("DecisionView leaked internal field %q: %s", forbidden, wire)
		}
	}

	// Idempotency: same key within 10m returns identical decisionId without recomputing
	req.Features = map[string]any{"login_fail_accounts_ip24": 0}
	v2 := svc.Evaluate(context.Background(), req, 2000)
	if v2.DecisionID != v1.DecisionID || v2.Effect != v1.Effect {
		t.Fatalf("idempotency broken: v1=%+v v2=%+v", v1, v2)
	}

	// Degrade BEFORE rules: force D2, sensitive export must fail-closed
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
