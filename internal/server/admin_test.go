package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/engine"
)

func newTestRouter(t *testing.T, withCandidate bool) *engine.PolicyRouter {
	t.Helper()
	primary := &engine.RuleSet{Version: "v1.0.0"}
	eng := engine.NewRuleEngine(primary, nil, nil)
	router := engine.NewPolicyRouter(eng)
	var cand *engine.RuleSet
	if withCandidate {
		cand = &engine.RuleSet{Version: "cand-v2"}
	}
	if err := router.Swap(&engine.PolicySnapshot{
		Primary:   primary,
		Candidate: cand,
		Mode:      engine.ModePrimaryOnly,
	}); err != nil {
		t.Fatalf("seed router snapshot: %v", err)
	}
	return router
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func TestNewAdminServerValidation(t *testing.T) {
	router := newTestRouter(t, true)
	if _, err := NewAdminServer(nil, "secret", discardLogger()); err == nil {
		t.Fatal("expected error for nil router")
	}
	if _, err := NewAdminServer(router, "", discardLogger()); err == nil {
		t.Fatal("expected error for empty token")
	}
	if _, err := NewAdminServer(router, "   \t\n ", discardLogger()); err == nil {
		t.Fatal("expected error for whitespace token")
	}
	srv, err := NewAdminServer(router, "valid-token", nil)
	if err != nil {
		t.Fatalf("expected valid admin server, got err: %v", err)
	}
	if srv == nil {
		t.Fatal("expected non-nil admin server")
	}
}

func TestAdminServerAuth(t *testing.T) {
	router := newTestRouter(t, true)
	adminSrv, err := NewAdminServer(router, "top-secret", discardLogger())
	if err != nil {
		t.Fatalf("NewAdminServer: %v", err)
	}
	h := adminSrv.Handler()

	cases := []struct {
		name   string
		method string
		path   string
		auth   string
	}{
		{name: "missing_header_get", method: http.MethodGet, path: "/admin/v1/policy/routing", auth: ""},
		{name: "wrong_scheme", method: http.MethodGet, path: "/admin/v1/policy/routing", auth: "Basic top-secret"},
		{name: "wrong_token_put", method: http.MethodPut, path: "/admin/v1/policy/routing", auth: "Bearer wrong"},
		{name: "wrong_token_rollback", method: http.MethodPost, path: "/admin/v1/policy/rollback", auth: "Bearer wrong"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.auth != "" {
				req.Header.Set("Authorization", tc.auth)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401, got %d (body=%s)", rec.Code, rec.Body.String())
			}
			var errResp map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
				t.Fatalf("decode 401 json: %v", err)
			}
			if errResp["error"] != "unauthorized" {
				t.Fatalf("expected error=unauthorized, got %v", errResp)
			}
		})
	}

	metrics := adminSrv.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_admin_routing_change_total{action="update",outcome="unauthorized"} 3`) {
		t.Fatalf("expected update unauthorized=3 in metrics:\n%s", metrics)
	}
	if !strings.Contains(metrics, `risk_admin_routing_change_total{action="rollback",outcome="unauthorized"} 1`) {
		t.Fatalf("expected rollback unauthorized=1 in metrics:\n%s", metrics)
	}
}

func TestAdminServerRoutingLifecycleAndValidation(t *testing.T) {
	router := newTestRouter(t, true)
	adminSrv, err := NewAdminServer(router, "admin-tok", discardLogger())
	if err != nil {
		t.Fatalf("NewAdminServer: %v", err)
	}
	h := adminSrv.Handler()

	doReq := func(method, path, body string) *httptest.ResponseRecorder {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, r)
		req.Header.Set("Authorization", "Bearer admin-tok")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := doReq(http.MethodGet, "/admin/v1/policy/routing", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET routing expected 200, got %d", rec.Code)
	}
	var view RoutingStateView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode initial GET: %v", err)
	}
	if view.Mode != engine.ModePrimaryOnly || view.PrimaryVersion != "v1.0.0" || !view.HasCandidate || view.CandidateVersion != "cand-v2" {
		t.Fatalf("unexpected initial view: %+v", view)
	}

	rec = doReq(http.MethodPut, "/admin/v1/policy/routing", `{"mode":"shadow","actor":"ops","reason":"bake"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT shadow expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode shadow view: %v", err)
	}
	if view.Mode != engine.ModeShadow {
		t.Fatalf("expected shadow mode, got %+v", view)
	}

	rec = doReq(http.MethodPut, "/admin/v1/policy/routing", `{"mode":"canary","canaryPct":25,"shadowNonCanary":true,"actor":"ops","reason":"ramp25"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT canary 25%% expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode canary 25%% view: %v", err)
	}
	if view.Mode != engine.ModeCanary || view.CanaryBasisPoints != 2500 || view.CanaryPct != 25 || !view.ShadowNonCanary {
		t.Fatalf("unexpected canary 25%% view: %+v", view)
	}

	rec = doReq(http.MethodPut, "/admin/v1/policy/routing", `{"mode":"canary","canaryPct":100,"actor":"ops","reason":"cutover"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT canary 100%% expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode canary 100%% view: %v", err)
	}
	if view.Mode != engine.ModeCanary || view.CanaryBasisPoints != 10000 || view.CanaryPct != 100 || !view.ShadowNonCanary {
		t.Fatalf("unexpected canary 100%% view: %+v", view)
	}

	badPayloads := []struct {
		name string
		body string
		want string
	}{
		{name: "invalid_mode", body: `{"mode":"bogus"}`, want: "invalid routing mode"},
		{name: "negative_pct", body: `{"mode":"canary","canaryPct":-1}`, want: "out of range"},
		{name: "over_100_pct", body: `{"mode":"canary","canaryPct":101}`, want: "out of range"},
		{name: "over_10000_bp", body: `{"mode":"canary","canaryBasisPoints":10001}`, want: "out of range"},
		{name: "ambiguous_weight", body: `{"mode":"canary","canaryPct":10,"canaryBasisPoints":1000}`, want: "ambiguous_canary_weight"},
		{name: "invalid_json", body: `{not-json`, want: "invalid_json"},
	}
	for _, tc := range badPayloads {
		t.Run(tc.name, func(t *testing.T) {
			r := doReq(http.MethodPut, "/admin/v1/policy/routing", tc.body)
			if r.Code != http.StatusBadRequest {
				t.Fatalf("expected 400, got %d: %s", r.Code, r.Body.String())
			}
			if !strings.Contains(r.Body.String(), tc.want) {
				t.Fatalf("expected error containing %q, got %s", tc.want, r.Body.String())
			}
		})
	}

	metrics := adminSrv.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_admin_routing_change_total{action="update",outcome="success"} 3`) {
		t.Fatalf("expected update success=3 in metrics:\n%s", metrics)
	}
	if !strings.Contains(metrics, `risk_admin_routing_change_total{action="update",outcome="rejected"} 6`) {
		t.Fatalf("expected update rejected=6 in metrics:\n%s", metrics)
	}
}

func TestAdminServerRejectsMissingCandidate(t *testing.T) {
	router := newTestRouter(t, false)
	adminSrv, err := NewAdminServer(router, "admin-tok", discardLogger())
	if err != nil {
		t.Fatalf("NewAdminServer: %v", err)
	}
	h := adminSrv.Handler()

	for _, mode := range []string{"shadow", "canary"} {
		req := httptest.NewRequest(http.MethodPut, "/admin/v1/policy/routing", strings.NewReader(`{"mode":"`+mode+`"}`))
		req.Header.Set("Authorization", "Bearer admin-tok")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("mode %s without candidate expected 400, got %d: %s", mode, rec.Code, rec.Body.String())
		}
	}
}

func TestAdminServerRollbackIdempotentAndPreservesCandidate(t *testing.T) {
	router := newTestRouter(t, true)
	adminSrv, err := NewAdminServer(router, "admin-tok", discardLogger())
	if err != nil {
		t.Fatalf("NewAdminServer: %v", err)
	}
	h := adminSrv.Handler()

	put := httptest.NewRequest(http.MethodPut, "/admin/v1/policy/routing", strings.NewReader(`{"mode":"canary","canaryBasisPoints":5000,"shadowNonCanary":true}`))
	put.Header.Set("Authorization", "Bearer admin-tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, put)
	if rec.Code != http.StatusOK {
		t.Fatalf("seed canary failed: %d %s", rec.Code, rec.Body.String())
	}

	for i, body := range []string{"", `{"actor":"oncall","reason":"incident"}`} {
		rb := httptest.NewRequest(http.MethodPost, "/admin/v1/policy/rollback", strings.NewReader(body))
		rb.Header.Set("Authorization", "Bearer admin-tok")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, rb)
		if rec.Code != http.StatusOK {
			t.Fatalf("rollback #%d expected 200, got %d: %s", i+1, rec.Code, rec.Body.String())
		}
		var view RoutingStateView
		if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
			t.Fatalf("decode rollback #%d: %v", i+1, err)
		}
		if view.Mode != engine.ModePrimaryOnly || view.CanaryBasisPoints != 0 || view.ShadowNonCanary {
			t.Fatalf("rollback #%d did not reset routing: %+v", i+1, view)
		}
		if !view.HasCandidate || view.CandidateVersion != "cand-v2" {
			t.Fatalf("rollback #%d dropped candidate: %+v", i+1, view)
		}
	}

	reShadow := httptest.NewRequest(http.MethodPut, "/admin/v1/policy/routing", strings.NewReader(`{"mode":"shadow"}`))
	reShadow.Header.Set("Authorization", "Bearer admin-tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reShadow)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-enabling shadow after rollback expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	metrics := adminSrv.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_admin_routing_change_total{action="rollback",outcome="success"} 2`) {
		t.Fatalf("expected rollback success=2 in metrics:\n%s", metrics)
	}
}

func TestAdminServerConcurrentAccessRace(t *testing.T) {
	router := newTestRouter(t, true)
	adminSrv, err := NewAdminServer(router, "race-tok", discardLogger())
	if err != nil {
		t.Fatalf("NewAdminServer: %v", err)
	}
	h := adminSrv.Handler()

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				var req *http.Request
				switch (id + i) % 3 {
				case 0:
					req = httptest.NewRequest(http.MethodGet, "/admin/v1/policy/routing", nil)
				case 1:
					body := bytes.NewBufferString(`{"mode":"canary","canaryPct":50,"actor":"race"}`)
					req = httptest.NewRequest(http.MethodPut, "/admin/v1/policy/routing", body)
				default:
					req = httptest.NewRequest(http.MethodPost, "/admin/v1/policy/rollback", nil)
				}
				req.Header.Set("Authorization", "Bearer race-tok")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("concurrent request failed: %d %s", rec.Code, rec.Body.String())
					return
				}
			}
		}(g)
	}
	wg.Wait()
	if adminSrv.PrometheusMetrics() == "" {
		t.Fatal("expected non-empty metrics")
	}
}

func TestAdminServerDegradeNotConfiguredAndAuth(t *testing.T) {
	router := newTestRouter(t, false)
	adminSrv, err := NewAdminServer(router, "degrade-tok", discardLogger())
	if err != nil {
		t.Fatalf("NewAdminServer: %v", err)
	}
	h := adminSrv.Handler()

	unauthReq := httptest.NewRequest(http.MethodPut, "/admin/v1/degrade", strings.NewReader(`{"state":"D2"}`))
	unauthRec := httptest.NewRecorder()
	h.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthorized, got %d", unauthRec.Code)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/admin/v1/degrade", nil)
	getReq.Header.Set("Authorization", "Bearer degrade-tok")
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 when coordinator is nil, got %d: %s", getRec.Code, getRec.Body.String())
	}

	putReq := httptest.NewRequest(http.MethodPut, "/admin/v1/degrade", strings.NewReader(`{"state":"D2"}`))
	putReq.Header.Set("Authorization", "Bearer degrade-tok")
	putRec := httptest.NewRecorder()
	h.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 on PUT when coordinator is nil, got %d", putRec.Code)
	}

	metrics := adminSrv.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_admin_degrade_change_total{outcome="unauthorized"} 1`) {
		t.Fatalf("expected degrade unauthorized=1 in metrics:\n%s", metrics)
	}
}

func TestAdminServerDegradeLifecycleAndValidation(t *testing.T) {
	router := newTestRouter(t, false)
	adminSrv, err := NewAdminServer(router, "degrade-tok", discardLogger())
	if err != nil {
		t.Fatalf("NewAdminServer: %v", err)
	}
	coord := degrade.NewCoordinator(degrade.CoordinatorConfig{ReplicaID: "pod-test"})
	adminSrv.SetDegradeCoordinator(coord)
	h := adminSrv.Handler()

	doReq := func(method, body string) *httptest.ResponseRecorder {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, "/admin/v1/degrade", r)
		req.Header.Set("Authorization", "Bearer degrade-tok")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := doReq(http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /admin/v1/degrade expected 200, got %d", rec.Code)
	}
	var st degrade.CoordinatorStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode GET degrade status: %v", err)
	}
	if st.EffectiveState != degrade.StateNormal || st.ReplicaID != "pod-test" {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	rec = doReq(http.MethodPut, `{"state":"D2","ttlSec":60,"actor":"ops","reason":"drill"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT D2 expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode PUT D2 status: %v", err)
	}
	if st.EffectiveState != degrade.StateD2 || st.ManualState != degrade.StateD2 || st.ManualExpiresAt == "" {
		t.Fatalf("unexpected D2 status: %+v", st)
	}

	rec = doReq(http.MethodPut, `{"state":"NORMAL","actor":"ops","reason":"recover"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT NORMAL expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var cleared degrade.CoordinatorStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &cleared); err != nil {
		t.Fatalf("decode PUT NORMAL status: %v", err)
	}
	if cleared.EffectiveState != degrade.StateNormal || cleared.ManualState != "" || cleared.ManualExpiresAt != "" {
		t.Fatalf("unexpected NORMAL status: %+v", cleared)
	}

	for _, badBody := range []string{
		`{"state":"D9"}`,
		`{"state":"D1","ttlSec":-1}`,
		`{"state":"D1","ttlSec":90000}`,
		`{not-json`,
	} {
		rec = doReq(http.MethodPut, badBody)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for %s, got %d: %s", badBody, rec.Code, rec.Body.String())
		}
	}

	metrics := adminSrv.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_admin_degrade_change_total{outcome="success"} 2`) {
		t.Fatalf("expected degrade success=2 in metrics:\n%s", metrics)
	}
	if !strings.Contains(metrics, `risk_admin_degrade_change_total{outcome="rejected"} 4`) {
		t.Fatalf("expected degrade rejected=4 in metrics:\n%s", metrics)
	}
}

type stubRoutingStore struct {
	mu    sync.Mutex
	state engine.PolicyRoutingState
	has   bool
	err   error
	saves int
}

func (s *stubRoutingStore) Save(_ context.Context, st engine.PolicyRoutingState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.saves++
	if s.err != nil {
		return s.err
	}
	s.state = st
	s.has = true
	return nil
}

func (s *stubRoutingStore) Load(_ context.Context) (engine.PolicyRoutingState, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return engine.PolicyRoutingState{}, false, s.err
	}
	return s.state, s.has, nil
}

func TestAdminServerRoutingStoreSyncAndFailOpen(t *testing.T) {
	router := newTestRouter(t, true)
	adminSrv, err := NewAdminServer(router, "admin-tok", discardLogger())
	if err != nil {
		t.Fatalf("NewAdminServer: %v", err)
	}
	store := &stubRoutingStore{}
	adminSrv.SetPolicyRoutingStore(store)
	h := adminSrv.Handler()

	// 1. Successful PUT persists to store and reports clusterSynced=true.
	req := httptest.NewRequest(http.MethodPut, "/admin/v1/policy/routing", strings.NewReader(`{"mode":"canary","canaryPct":30,"actor":"ops"}`))
	req.Header.Set("Authorization", "Bearer admin-tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT canary expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var view RoutingStateView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode view: %v", err)
	}
	if view.ClusterSynced == nil || !*view.ClusterSynced {
		t.Fatalf("expected clusterSynced=true, got %+v", view.ClusterSynced)
	}
	if view.Revision <= 0 || store.state.Revision != view.Revision || store.state.CanaryBasisPoints != 3000 {
		t.Fatalf("expected persisted state matching view, got store=%+v view=%+v", store.state, view)
	}

	// 2. Store failure on rollback still swaps locally (fail-open) and reports clusterSynced=false.
	store.mu.Lock()
	store.err = errors.New("redis down")
	store.mu.Unlock()

	rb := httptest.NewRequest(http.MethodPost, "/admin/v1/policy/rollback", strings.NewReader(`{"actor":"oncall"}`))
	rb.Header.Set("Authorization", "Bearer admin-tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rb)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST rollback expected 200 even on store error, got %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode rollback view: %v", err)
	}
	if view.Mode != engine.ModePrimaryOnly || view.ClusterSynced == nil || *view.ClusterSynced {
		t.Fatalf("expected primary_only and clusterSynced=false, got %+v", view)
	}
}
