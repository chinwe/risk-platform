package server

import (
	"encoding/json"
	"net/http"
	"sync/atomic"

	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/service"
)

type HTTPServer struct {
	svc    *service.RiskDecideService
	replay *engine.ReplayService
	ready  atomic.Bool
}

func NewHTTPServer(svc *service.RiskDecideService) *HTTPServer {
	s := &HTTPServer{
		svc:    svc,
		replay: engine.NewReplayService(svc.Engine()),
	}
	s.ready.Store(true)
	return s
}

func (s *HTTPServer) SetReady(v bool) {
	s.ready.Store(v)
}

func (s *HTTPServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/risk/evaluate", s.handleEvaluate)
	mux.HandleFunc("POST /v1/risk/replay", s.handleReplay)
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	return traceMiddleware(mux)
}

func traceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tp := r.Header.Get("traceparent"); tp != "" {
			w.Header().Set("traceparent", tp)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *HTTPServer) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	var req service.DecideRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid_json"}`, http.StatusBadRequest)
		return
	}
	view := s.svc.Evaluate(r.Context(), req, 0)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(view)
}

func (s *HTTPServer) handleReplay(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DecisionID string `json:"decisionId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil || req.DecisionID == "" {
		http.Error(w, `{"error":"decisionId_required"}`, http.StatusBadRequest)
		return
	}
	dec, ok := s.svc.Store().Get(r.Context(), req.DecisionID)
	if !ok {
		http.Error(w, `{"error":"decision_not_found"}`, http.StatusNotFound)
		return
	}
	res := s.replay.Replay(dec)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (s *HTTPServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *HTTPServer) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if !s.ready.Load() {
		http.Error(w, `{"status":"not_ready"}`, http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ready"}`))
}

func (s *HTTPServer) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(s.svc.Engine().PrometheusMetrics()))
}
