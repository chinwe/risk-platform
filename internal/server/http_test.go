package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/service"
)

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	sandbox, err := engine.NewSafeExpressions(engine.StandardJitter())
	if err != nil {
		t.Fatalf("init sandbox: %v", err)
	}
	compiler, err := engine.NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("init compiler: %v", err)
	}
	specs, err := engine.LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	rs, err := compiler.CompileAll("v-pin", specs)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	eng := engine.NewRuleEngine(rs, sandbox, nil)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())
	svc := service.NewRiskDecideService(eng, service.StaticFeatureProvider{}, sm, service.NewMemoryDecisionStore())
	return httptest.NewServer(NewHTTPServer(svc).Handler())
}

func TestHTTPContractEvaluateReplayMetricsAndProbes(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	for _, ep := range []string{"/healthz", "/readyz"} {
		resp, err := http.Get(ts.URL + ep)
		if err != nil {
			t.Fatalf("GET %s: %v", ep, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d", ep, resp.StatusCode)
		}
	}

	reqBody := `{
		"requestId": "req-pin-1",
		"idempotencyKey": "idem-pin-1",
		"subjectType": "user",
		"subjectId": "u_pin",
		"tenantId": "t_A",
		"action": "auth.login",
		"eventType": "auth.login",
		"sid": "sid-pin-1",
		"payload": {"result": "fail"},
		"features": {
			"login_fail_accounts_ip24": 25,
			"did_account_cnt_7d": 4,
			"asn_type": "idc"
		}
	}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/risk/evaluate", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/risk/evaluate: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("evaluate status: got %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("traceparent"); got != "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01" {
		t.Fatalf("traceparent not propagated: %q", got)
	}

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	wire := buf.String()
	for _, forbidden := range []string{"score", "hits", "R-01", "featureSnapshot"} {
		if strings.Contains(wire, forbidden) {
			t.Fatalf("evaluate wire leaked %q: %s", forbidden, wire)
		}
	}

	var view struct {
		DecisionID     string `json:"decisionId"`
		Effect         string `json:"effect"`
		ReasonCategory string `json:"reasonCategory"`
		Degraded       bool   `json:"degraded"`
	}
	if err := json.Unmarshal(buf.Bytes(), &view); err != nil {
		t.Fatalf("decode view: %v", err)
	}
	if view.DecisionID == "" || view.Effect != "REJECT" || view.ReasonCategory != "CREDENTIAL_RISK" || view.Degraded {
		t.Fatalf("unexpected evaluate response: %+v", view)
	}

	replayResp, err := http.Post(ts.URL+"/v1/risk/replay", "application/json",
		strings.NewReader(`{"decisionId":"`+view.DecisionID+`"}`))
	if err != nil {
		t.Fatalf("POST /v1/risk/replay: %v", err)
	}
	defer replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusOK {
		t.Fatalf("replay status: got %d, want 200", replayResp.StatusCode)
	}
	var rr struct {
		Consistent bool `json:"consistent"`
	}
	if err := json.NewDecoder(replayResp.Body).Decode(&rr); err != nil {
		t.Fatalf("decode replay: %v", err)
	}
	if !rr.Consistent {
		t.Fatalf("replay must be consistent for identical ruleset")
	}

	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer mResp.Body.Close()
	var mBuf bytes.Buffer
	_, _ = mBuf.ReadFrom(mResp.Body)
	if !strings.Contains(mBuf.String(), `risk_rule_eval_total{rule_id="R-01",outcome="hit"} 2`) {
		t.Fatalf("expected R-01 hit counter == 2 (evaluate + replay), got:\n%s", mBuf.String())
	}
}
