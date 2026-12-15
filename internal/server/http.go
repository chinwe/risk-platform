package server

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/metrics"
	"github.com/chinwe/risk-platform/internal/service"
	"github.com/chinwe/risk-platform/internal/ssf"
)

type HTTPServer struct {
	svc            *service.RiskDecideService
	replay         *engine.ReplayService
	ssf            *ssf.Receiver
	ingestor       *feature.Ingestor
	evalLatency    *metrics.Histogram
	ready          atomic.Bool
	metricsMu      sync.RWMutex
	metricsSources []func() string
}

func NewHTTPServer(svc *service.RiskDecideService) *HTTPServer {
	s := &HTTPServer{
		svc:         svc,
		replay:      engine.NewReplayService(svc.Engine()),
		evalLatency: metrics.NewHistogram(metrics.DefaultLatencyBuckets),
	}
	s.ready.Store(true)
	return s
}

func (s *HTTPServer) SetReady(v bool) {
	s.ready.Store(v)
}

func (s *HTTPServer) SetSSFReceiver(rx *ssf.Receiver) {
	s.ssf = rx
}

func (s *HTTPServer) SetEventIngestor(ing *feature.Ingestor) {
	s.ingestor = ing
}

func (s *HTTPServer) AddMetricsSource(fn func() string) {
	if fn == nil {
		return
	}
	s.metricsMu.Lock()
	s.metricsSources = append(s.metricsSources, fn)
	s.metricsMu.Unlock()
}

func (s *HTTPServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/risk/evaluate", s.handleEvaluate)
	mux.HandleFunc("POST /v1/risk/replay", s.handleReplay)
	mux.HandleFunc("POST /v1/events/ingest", s.handleEventIngest)
	mux.HandleFunc("POST /v1/signals/ssf", s.handleSSFSignal)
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
	start := time.Now()
	view := s.svc.Evaluate(r.Context(), req, 0)
	s.evalLatency.Observe(time.Since(start))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(view)
}

func (s *HTTPServer) handleEventIngest(w http.ResponseWriter, r *http.Request) {
	if s.ingestor == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var ev feature.IngestEvent
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&ev); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	res, err := s.ingestor.Ingest(r.Context(), ev)
	if err != nil {
		switch {
		case errors.Is(err, feature.ErrInvalidEvent):
			writeJSONError(w, http.StatusBadRequest, "invalid_event")
		case errors.Is(err, feature.ErrIngestSaturated):
			w.Header().Set("Retry-After", "1")
			writeJSONError(w, http.StatusTooManyRequests, "ingest_saturated")
		default:
			writeJSONError(w, http.StatusServiceUnavailable, "ingest_unavailable")
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func writeJSONError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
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

func (s *HTTPServer) handleSSFSignal(w http.ResponseWriter, r *http.Request) {
	if s.ssf == nil {
		writeSSFError(w, http.StatusNotImplemented, ssf.DeliveryError{
			Err:         "not_configured",
			Description: "ssf receiver not enabled",
		})
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/secevent+jwt" {
		writeSSFError(w, http.StatusBadRequest, ssf.DeliveryError{
			Err:         ssf.ErrInvalidRequest,
			Description: "content-type must be application/secevent+jwt",
		})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil {
		writeSSFError(w, http.StatusBadRequest, ssf.DeliveryError{
			Err:         ssf.ErrInvalidRequest,
			Description: "failed to read SET body",
		})
		return
	}
	if _, derr := s.ssf.Ingest(r.Context(), strings.TrimSpace(string(raw)), 0); derr != nil {
		writeSSFError(w, http.StatusBadRequest, *derr)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func writeSSFError(w http.ResponseWriter, status int, derr ssf.DeliveryError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(derr)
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
	_, _ = w.Write([]byte(s.evalLatency.Render("risk_evaluate_duration_seconds", "Latency distribution of /v1/risk/evaluate requests in seconds")))
	_, _ = w.Write([]byte(s.svc.Engine().PrometheusMetrics()))
	if router := s.svc.Router(); router != nil {
		_, _ = w.Write([]byte(router.PrometheusMetrics()))
	}
	if s.ssf != nil {
		_, _ = w.Write([]byte(s.ssf.PrometheusMetrics()))
	}
	if s.ingestor != nil {
		_, _ = w.Write([]byte(s.ingestor.PrometheusMetrics()))
	}
	s.metricsMu.RLock()
	sources := make([]func() string, len(s.metricsSources))
	copy(sources, s.metricsSources)
	s.metricsMu.RUnlock()
	for _, fn := range sources {
		if text := fn(); text != "" {
			_, _ = w.Write([]byte(text))
		}
	}
}
