package server

import (
	"bytes"
	"context"
	"errors"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/model"
	"github.com/chinwe/risk-platform/internal/service"
	"github.com/chinwe/risk-platform/internal/ssf"
)

func newTestHTTPServer(t *testing.T) *HTTPServer {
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
	return NewHTTPServer(svc)
}

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(newTestHTTPServer(t).Handler())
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

func TestHTTPFallbackDefaultChallengeAndMetrics(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	defaultReq := `{
		"requestId": "req-fb-default",
		"subjectType": "user",
		"subjectId": "u_fb",
		"tenantId": "t_A",
		"action": "session.refresh",
		"eventType": "session.refresh",
		"sid": "sid-fb-default",
		"features": {
			"session_ip_asn_changed": true,
			"session_ja4_changed": true
		}
	}`
	respDefault, err := http.Post(ts.URL+"/v1/risk/evaluate", "application/json", strings.NewReader(defaultReq))
	if err != nil {
		t.Fatalf("POST R-05 fallback default: %v", err)
	}
	defer respDefault.Body.Close()
	var defBuf bytes.Buffer
	_, _ = defBuf.ReadFrom(respDefault.Body)
	for _, forbidden := range []string{"score", "hits", "R-05", "featureSnapshot"} {
		if strings.Contains(defBuf.String(), forbidden) {
			t.Fatalf("R-05 fallback wire leaked %q: %s", forbidden, defBuf.String())
		}
	}
	var defView struct {
		Effect         string `json:"effect"`
		ReasonCategory string `json:"reasonCategory"`
		Degraded       bool   `json:"degraded"`
	}
	if err := json.Unmarshal(defBuf.Bytes(), &defView); err != nil {
		t.Fatalf("decode R-05 fallback view: %v", err)
	}
	if defView.Effect != "REJECT" || defView.ReasonCategory != "CREDENTIAL_RISK" || defView.Degraded {
		t.Fatalf("expected REJECT/CREDENTIAL_RISK on omitted dbsc_bound, got %+v", defView)
	}

	challengeReq := `{
		"requestId": "req-fb-challenge",
		"subjectType": "user",
		"subjectId": "u_fb",
		"tenantId": "t_A",
		"action": "auth.login",
		"eventType": "auth.login",
		"sid": "sid-fb-challenge",
		"payload": {"result": "fail"},
		"features": {
			"did_account_cnt_7d": 4,
			"asn_type": "idc"
		}
	}`
	respCh, err := http.Post(ts.URL+"/v1/risk/evaluate", "application/json", strings.NewReader(challengeReq))
	if err != nil {
		t.Fatalf("POST R-01 fallback challenge: %v", err)
	}
	defer respCh.Body.Close()
	var chBuf bytes.Buffer
	_, _ = chBuf.ReadFrom(respCh.Body)
	for _, forbidden := range []string{"score", "hits", "R-01", "featureSnapshot"} {
		if strings.Contains(chBuf.String(), forbidden) {
			t.Fatalf("R-01 fallback wire leaked %q: %s", forbidden, chBuf.String())
		}
	}
	var chView struct {
		Effect      string   `json:"effect"`
		Obligations []string `json:"obligations"`
		Degraded    bool     `json:"degraded"`
		Challenge   *struct {
			Type   string `json:"type"`
			Method string `json:"method"`
		} `json:"challenge"`
	}
	if err := json.Unmarshal(chBuf.Bytes(), &chView); err != nil {
		t.Fatalf("decode R-01 fallback view: %v", err)
	}
	if chView.Effect != "CHALLENGE" || chView.Degraded {
		t.Fatalf("expected non-degraded CHALLENGE on omitted login_fail_accounts_ip24, got %+v", chView)
	}
	if chView.Challenge == nil || chView.Challenge.Type != "mfa" || chView.Challenge.Method != "default" {
		t.Fatalf("expected default mfa challenge, got %+v", chView.Challenge)
	}
	if len(chView.Obligations) != 1 || chView.Obligations[0] != "feature_fallback_challenge" {
		t.Fatalf("expected feature_fallback_challenge obligation, got %v", chView.Obligations)
	}

	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer mResp.Body.Close()
	var mBuf bytes.Buffer
	_, _ = mBuf.ReadFrom(mResp.Body)
	if !strings.Contains(mBuf.String(), `risk_rule_eval_total{rule_id="R-01",outcome="fallback"} 1`) {
		t.Fatalf("expected R-01 fallback metric == 1, got:\n%s", mBuf.String())
	}
	if !strings.Contains(mBuf.String(), `risk_rule_eval_total{rule_id="R-05",outcome="hit"} 1`) {
		t.Fatalf("expected R-05 hit metric == 1, got:\n%s", mBuf.String())
	}
}

func TestHTTPSSFSignalEndpoint(t *testing.T) {
	unconfigured := newTestServer(t)
	defer unconfigured.Close()

	resp501, err := http.Post(unconfigured.URL+"/v1/signals/ssf", "application/secevent+jwt", strings.NewReader("a.b.c"))
	if err != nil {
		t.Fatalf("POST unconfigured /v1/signals/ssf: %v", err)
	}
	defer resp501.Body.Close()
	if resp501.StatusCode != http.StatusNotImplemented {
		t.Fatalf("unconfigured SSF status: got %d, want 501", resp501.StatusCode)
	}

	secret := []byte("http-ssf-secret")
	sink := ssf.NewMemoryActionSink()
	srv := newTestHTTPServer(t)
	srv.SetSSFReceiver(ssf.NewReceiver(ssf.Config{
		AllowedIssuers:   []string{"https://idp.example.com"},
		ExpectedAudience: "https://risk-service.local/v1/signals/ssf",
		Verifier:         ssf.HS256Verifier{Secret: secret},
		Sink:             sink,
	}))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	respCT, err := http.Post(ts.URL+"/v1/signals/ssf", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST wrong content-type: %v", err)
	}
	defer respCT.Body.Close()
	if respCT.StatusCode != http.StatusBadRequest {
		t.Fatalf("wrong content-type status: got %d, want 400", respCT.StatusCode)
	}

	tok, err := ssf.SignHS256(ssf.SETClaims{
		Iss:   "https://idp.example.com",
		Iat:   time.Now().Unix(),
		Jti:   "http-jti-1",
		Aud:   ssf.Audience{"https://risk-service.local/v1/signals/ssf"},
		SubID: &ssf.SubjectID{Format: "iss_sub", Iss: "https://idp.example.com", Sub: "u-http-1"},
		Events: map[string]map[string]any{
			ssf.EventSessionRevoked: {"reason": "idp_logout"},
		},
	}, secret)
	if err != nil {
		t.Fatalf("sign SET: %v", err)
	}

	respOK, err := http.Post(ts.URL+"/v1/signals/ssf", "application/secevent+jwt; charset=utf-8", strings.NewReader(tok))
	if err != nil {
		t.Fatalf("POST valid SET: %v", err)
	}
	defer respOK.Body.Close()
	if respOK.StatusCode != http.StatusAccepted {
		t.Fatalf("valid SET status: got %d, want 202", respOK.StatusCode)
	}

	respDup, err := http.Post(ts.URL+"/v1/signals/ssf", "application/secevent+jwt", strings.NewReader(tok))
	if err != nil {
		t.Fatalf("POST duplicate SET: %v", err)
	}
	defer respDup.Body.Close()
	if respDup.StatusCode != http.StatusAccepted {
		t.Fatalf("duplicate SET status: got %d, want 202", respDup.StatusCode)
	}
	if len(sink.Actions()) != 2 {
		t.Fatalf("expected 2 actions emitted once across duplicate, got %d", len(sink.Actions()))
	}

	badTok, _ := ssf.SignHS256(ssf.SETClaims{
		Iss:   "https://idp.example.com",
		Iat:   time.Now().Unix(),
		Jti:   "http-jti-bad",
		Aud:   ssf.Audience{"https://risk-service.local/v1/signals/ssf"},
		SubID: &ssf.SubjectID{Format: "opaque", ID: "u-bad"},
		Events: map[string]map[string]any{
			ssf.EventSessionRevoked: {},
		},
	}, []byte("wrong-secret"))
	respBad, err := http.Post(ts.URL+"/v1/signals/ssf", "application/secevent+jwt", strings.NewReader(badTok))
	if err != nil {
		t.Fatalf("POST bad-sig SET: %v", err)
	}
	defer respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad-sig status: got %d, want 400", respBad.StatusCode)
	}
	var derr ssf.DeliveryError
	if err := json.NewDecoder(respBad.Body).Decode(&derr); err != nil {
		t.Fatalf("decode delivery error: %v", err)
	}
	if derr.Err != ssf.ErrAuthenticationFailed {
		t.Fatalf("expected authentication_failed, got %+v", derr)
	}

	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer mResp.Body.Close()
	var mBuf bytes.Buffer
	_, _ = mBuf.ReadFrom(mResp.Body)
	metrics := mBuf.String()
	for _, want := range []string{
		`risk_ssf_signals_total{event_type="session-revoked",outcome="accepted"} 1`,
		`risk_ssf_signals_total{event_type="session-revoked",outcome="duplicate"} 1`,
		`risk_ssf_signals_total{event_type="unknown",outcome="rejected"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("expected %q in /metrics:\n%s", want, metrics)
		}
	}
}

func TestHTTPPolicyShadowMetricsAndWhitelist(t *testing.T) {
	sandbox, err := engine.NewSafeExpressions(engine.StandardJitter())
	if err != nil {
		t.Fatalf("init sandbox: %v", err)
	}
	compiler, err := engine.NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("init compiler: %v", err)
	}
	primarySpecs, err := engine.LoadRulesFromDir(filepath.Join("..", "..", "configs", "rules"))
	if err != nil {
		t.Fatalf("load primary rules: %v", err)
	}
	primaryRS, err := compiler.CompileAll("v-primary", primarySpecs)
	if err != nil {
		t.Fatalf("compile primary: %v", err)
	}
	candSpecs := make([]engine.RuleSpec, len(primarySpecs))
	copy(candSpecs, primarySpecs)
	for i := range candSpecs {
		if candSpecs[i].ID == "R-01" {
			candSpecs[i].Decision = model.EffectChallenge
			for j := range candSpecs[i].Tests {
				if candSpecs[i].Tests[j].Expect == model.EffectReject {
					candSpecs[i].Tests[j].Expect = model.EffectChallenge
				}
			}
		}
	}
	candRS, err := compiler.CompileAll("v-shadow", candSpecs)
	if err != nil {
		t.Fatalf("compile candidate: %v", err)
	}

	eng := engine.NewRuleEngine(primaryRS, sandbox, nil)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())
	svc := service.NewRiskDecideService(eng, service.StaticFeatureProvider{}, sm, service.NewMemoryDecisionStore())
	if err := svc.Router().Swap(&engine.PolicySnapshot{
		Primary:   primaryRS,
		Candidate: candRS,
		Mode:      engine.ModeShadow,
	}); err != nil {
		t.Fatalf("router swap: %v", err)
	}
	ts := httptest.NewServer(NewHTTPServer(svc).Handler())
	defer ts.Close()

	reqBody := `{
		"requestId": "req-http-shadow-1",
		"subjectType": "user",
		"subjectId": "u_http_shadow",
		"tenantId": "t_A",
		"action": "auth.login",
		"eventType": "auth.login",
		"sid": "sid-http-shadow-1",
		"payload": {"result": "fail"},
		"features": {
			"login_fail_accounts_ip24": 25,
			"did_account_cnt_7d": 4,
			"asn_type": "idc"
		}
	}`
	resp, err := http.Post(ts.URL+"/v1/risk/evaluate", "application/json", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("POST /v1/risk/evaluate: %v", err)
	}
	defer resp.Body.Close()

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	wire := buf.String()
	for _, forbidden := range []string{"cohort", "shadow", "score", "hits", "ruleName", "featureSnapshot"} {
		if strings.Contains(wire, forbidden) {
			t.Fatalf("wire leaked %q: %s", forbidden, wire)
		}
	}

	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer mResp.Body.Close()
	var mBuf bytes.Buffer
	_, _ = mBuf.ReadFrom(mResp.Body)
	metrics := mBuf.String()
	for _, want := range []string{
		`risk_policy_route_total{cohort="primary",version="v-primary"} 1`,
		`risk_shadow_eval_total{outcome="diff",primary_version="v-primary",shadow_version="v-shadow"} 1`,
		`risk_shadow_diff_total{from="REJECT",to="CHALLENGE",primary_version="v-primary",shadow_version="v-shadow"} 1`,
		`risk_rule_eval_total{rule_id="R-01",outcome="hit"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("expected %q in /metrics:\n%s", want, metrics)
		}
	}
}

type stubBlockingBackend struct {
	started chan struct{}
	release chan struct{}
}

func (b *stubBlockingBackend) Increment(ctx context.Context, _ string, _ feature.WindowSpec, _ int64, delta int64) (int64, error) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
		return delta, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

type stubFailingBackend struct{}

func (stubFailingBackend) Increment(_ context.Context, _ string, _ feature.WindowSpec, _ int64, _ int64) (int64, error) {
	return 0, errors.New("backend down")
}

func TestHTTPEventIngestEndpoint(t *testing.T) {
	// 501 when ingestor is not configured.
	unconfigured := newTestServer(t)
	defer unconfigured.Close()

	resp501, err := http.Post(unconfigured.URL+"/v1/events/ingest", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST unconfigured /v1/events/ingest: %v", err)
	}
	resp501.Body.Close()
	if resp501.StatusCode != http.StatusNotImplemented {
		t.Fatalf("unconfigured ingest status: got %d, want 501", resp501.StatusCode)
	}

	// 200, duplicate idempotency, 400, and /metrics.
	srv := newTestHTTPServer(t)
	memWin := feature.NewMemoryWindowStore()
	srv.SetEventIngestor(feature.NewIngestor(feature.IngestorConfig{Backend: memWin}))
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	respBadJSON, err := http.Post(ts.URL+"/v1/events/ingest", "application/json", strings.NewReader(`{bad`))
	if err != nil {
		t.Fatalf("POST bad json: %v", err)
	}
	respBadJSON.Body.Close()
	if respBadJSON.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad json status: got %d, want 400", respBadJSON.StatusCode)
	}

	respInvalid, err := http.Post(ts.URL+"/v1/events/ingest", "application/json", strings.NewReader(`{"eventId":"e1","tenantId":"t:bad","subjectId":"u1","eventType":"auth.login"}`))
	if err != nil {
		t.Fatalf("POST invalid event: %v", err)
	}
	respInvalid.Body.Close()
	if respInvalid.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid event status: got %d, want 400", respInvalid.StatusCode)
	}

	validBody := `{"eventId":"ev_http_1","tenantId":"t_A","subjectId":"u_1","eventType":"agent.tool_call","delta":25}`
	respOK, err := http.Post(ts.URL+"/v1/events/ingest", "application/json", strings.NewReader(validBody))
	if err != nil {
		t.Fatalf("POST valid event: %v", err)
	}
	defer respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("valid event status: got %d, want 200", respOK.StatusCode)
	}
	var res1 feature.IngestResult
	if err := json.NewDecoder(respOK.Body).Decode(&res1); err != nil {
		t.Fatalf("decode ingest result: %v", err)
	}
	if res1.CurrentCount != 25 || res1.Duplicate || res1.FeatureKey != "agent_tool_call_cnt_1m" || res1.WindowSec != 60 {
		t.Fatalf("unexpected ingest result: %+v", res1)
	}

	respDup, err := http.Post(ts.URL+"/v1/events/ingest", "application/json", strings.NewReader(validBody))
	if err != nil {
		t.Fatalf("POST duplicate event: %v", err)
	}
	defer respDup.Body.Close()
	if respDup.StatusCode != http.StatusOK {
		t.Fatalf("duplicate event status: got %d, want 200", respDup.StatusCode)
	}
	var res2 feature.IngestResult
	if err := json.NewDecoder(respDup.Body).Decode(&res2); err != nil {
		t.Fatalf("decode duplicate result: %v", err)
	}
	if !res2.Duplicate || res2.CurrentCount != 25 {
		t.Fatalf("unexpected duplicate result: %+v", res2)
	}

	mResp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer mResp.Body.Close()
	var mBuf bytes.Buffer
	_, _ = mBuf.ReadFrom(mResp.Body)
	metricsText := mBuf.String()
	for _, want := range []string{
		`risk_event_ingest_total{outcome="accepted"} 1`,
		`risk_event_ingest_total{outcome="duplicate"} 1`,
		`risk_event_ingest_total{outcome="invalid"} 1`,
		`risk_event_ingest_duration_seconds_count 1`,
	} {
		if !strings.Contains(metricsText, want) {
			t.Fatalf("expected %q in /metrics:\n%s", want, metricsText)
		}
	}

	// 429 with Retry-After: 1 on saturation.
	blockBackend := &stubBlockingBackend{
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	satSrv := newTestHTTPServer(t)
	satSrv.SetEventIngestor(feature.NewIngestor(feature.IngestorConfig{
		Backend:      blockBackend,
		MaxInFlight:  1,
		WriteTimeout: 2 * time.Second,
	}))
	satTS := httptest.NewServer(satSrv.Handler())
	defer satTS.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, err := http.Post(satTS.URL+"/v1/events/ingest", "application/json",
			strings.NewReader(`{"eventId":"ev_slow","tenantId":"t_A","subjectId":"u_1","eventType":"auth.login"}`))
		if err == nil {
			r.Body.Close()
		}
	}()
	<-blockBackend.started

	resp429, err := http.Post(satTS.URL+"/v1/events/ingest", "application/json",
		strings.NewReader(`{"eventId":"ev_fast","tenantId":"t_A","subjectId":"u_1","eventType":"auth.login"}`))
	if err != nil {
		t.Fatalf("POST saturated: %v", err)
	}
	resp429.Body.Close()
	if resp429.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("saturated status: got %d, want 429", resp429.StatusCode)
	}
	if got := resp429.Header.Get("Retry-After"); got != "1" {
		t.Fatalf("expected Retry-After: 1, got %q", got)
	}
	close(blockBackend.release)
	wg.Wait()

	// 503 on backend failure.
	failSrv := newTestHTTPServer(t)
	failSrv.SetEventIngestor(feature.NewIngestor(feature.IngestorConfig{
		Backend: stubFailingBackend{},
	}))
	failTS := httptest.NewServer(failSrv.Handler())
	defer failTS.Close()

	resp503, err := http.Post(failTS.URL+"/v1/events/ingest", "application/json",
		strings.NewReader(`{"eventId":"ev_fail","tenantId":"t_A","subjectId":"u_1","eventType":"auth.login"}`))
	if err != nil {
		t.Fatalf("POST failing backend: %v", err)
	}
	resp503.Body.Close()
	if resp503.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("failing backend status: got %d, want 503", resp503.StatusCode)
	}
}

func TestReadyzWithDependencyCheck(t *testing.T) {
	srv := newTestHTTPServer(t)
	h := srv.Handler()

	// Default (no readyCheck): 200.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when readyCheck unset, got %d", rec.Code)
	}

	// Failing readyCheck: 503.
	var failErr atomic.Bool
	failErr.Store(true)
	var called atomic.Int64
	srv.SetReadyCheck(func(ctx context.Context) error {
		called.Add(1)
		if failErr.Load() {
			return errors.New("redis connection refused")
		}
		return nil
	})

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when readyCheck fails, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "dependency_unavailable") {
		t.Fatalf("expected dependency_unavailable in body, got %s", rec.Body.String())
	}

	// Healthy readyCheck: 200.
	failErr.Store(false)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when readyCheck succeeds, got %d: %s", rec.Code, rec.Body.String())
	}

	// Shutdown drain (SetReady(false)) short-circuits without calling readyCheck.
	prevCalls := called.Load()
	srv.SetReady(false)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when SetReady(false), got %d", rec.Code)
	}
	if called.Load() != prevCalls {
		t.Fatalf("expected readyCheck not called during shutdown drain")
	}
}
