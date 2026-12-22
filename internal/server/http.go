package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chinwe/risk-platform/internal/agentgov"
	"github.com/chinwe/risk-platform/internal/dbsc"
	"github.com/chinwe/risk-platform/internal/devicefp"
	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/metrics"
	"github.com/chinwe/risk-platform/internal/regfunnel"
	"github.com/chinwe/risk-platform/internal/service"
	"github.com/chinwe/risk-platform/internal/spaceguard"
	"github.com/chinwe/risk-platform/internal/ssf"
)

type HTTPServer struct {
	svc            *service.RiskDecideService
	replay         *engine.ReplayService
	ssf            *ssf.Receiver
	ingestor       *feature.Ingestor
	dbsc           *dbsc.Verifier
	agentGov       *agentgov.Governor
	regFunnel      *regfunnel.Manager
	deviceFP       *devicefp.Manager
	spaceGuard     *spaceguard.Manager
	evalLatency    *metrics.Histogram
	ready          atomic.Bool
	readyCheckMu   sync.RWMutex
	readyCheck     func(ctx context.Context) error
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

func (s *HTTPServer) SetReadyCheck(fn func(ctx context.Context) error) {
	s.readyCheckMu.Lock()
	s.readyCheck = fn
	s.readyCheckMu.Unlock()
}

func (s *HTTPServer) SetSSFReceiver(rx *ssf.Receiver) {
	s.ssf = rx
}

func (s *HTTPServer) SetEventIngestor(ing *feature.Ingestor) {
	s.ingestor = ing
}

func (s *HTTPServer) SetDBSCVerifier(v *dbsc.Verifier) {
	s.dbsc = v
}

func (s *HTTPServer) SetAgentGovernor(gov *agentgov.Governor) {
	s.agentGov = gov
}

func (s *HTTPServer) SetRegFunnel(mgr *regfunnel.Manager) {
	s.regFunnel = mgr
}

func (s *HTTPServer) SetDeviceFP(mgr *devicefp.Manager) {
	s.deviceFP = mgr
}

func (s *HTTPServer) SetSpaceGuard(mgr *spaceguard.Manager) {
	s.spaceGuard = mgr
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
	mux.HandleFunc("POST /v1/auth/dbsc/challenge", s.handleDBSCChallenge)
	mux.HandleFunc("POST /v1/auth/dbsc/register", s.handleDBSCRegister)
	mux.HandleFunc("POST /v1/auth/dbsc/verify", s.handleDBSCVerify)
	mux.HandleFunc("POST /v1/auth/dbsc/revoke", s.handleDBSCRevoke)
	mux.HandleFunc("POST /v1/agent/approvals", s.handleAgentApprovalCreate)
	mux.HandleFunc("POST /v1/agent/approvals/approve", s.handleAgentApprovalApprove)
	mux.HandleFunc("POST /v1/agent/approvals/deny", s.handleAgentApprovalDeny)
	mux.HandleFunc("GET /v1/agent/approvals/{id}", s.handleAgentApprovalGet)
	mux.HandleFunc("POST /v1/auth/reg/otp/issue", s.handleRegOTPIssue)
	mux.HandleFunc("POST /v1/auth/reg/otp/verify", s.handleRegOTPVerify)
	mux.HandleFunc("POST /v1/auth/reg/stage/consume", s.handleRegStageConsume)
	mux.HandleFunc("POST /v1/device/fingerprint/resolve", s.handleDeviceFPResolve)
	mux.HandleFunc("GET /v1/device/fingerprint/{id}", s.handleDeviceFPGet)
	mux.HandleFunc("POST /v1/space/grants", s.handleSpaceGrantCreate)
	mux.HandleFunc("POST /v1/space/grants/revoke", s.handleSpaceGrantRevoke)
	mux.HandleFunc("GET /v1/space/grants/{id}", s.handleSpaceGrantGet)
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

func (s *HTTPServer) handleDBSCChallenge(w http.ResponseWriter, r *http.Request) {
	if s.dbsc == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		TenantID  string `json:"tenantId"`
		SessionID string `json:"sessionId"`
		SubjectID string `json:"subjectId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	ch, err := s.dbsc.IssueChallenge(r.Context(), req.TenantID, req.SessionID, req.SubjectID)
	if err != nil {
		if errors.Is(err, dbsc.ErrInvalidRequest) {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		writeJSONError(w, http.StatusServiceUnavailable, "dbsc_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"nonce":     ch.Nonce,
		"expiresAt": ch.ExpiresAt,
	})
}

func (s *HTTPServer) handleDBSCRegister(w http.ResponseWriter, r *http.Request) {
	if s.dbsc == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		TenantID  string `json:"tenantId"`
		SessionID string `json:"sessionId"`
		SubjectID string `json:"subjectId"`
		Proof     string `json:"proof"`
		Aud       string `json:"aud"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	sess, err := s.dbsc.RegisterSession(r.Context(), req.TenantID, req.SessionID, req.SubjectID, req.Proof, req.Aud)
	if err != nil {
		writeDBSCError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"bound":     true,
		"sessionId": sess.SessionID,
		"jkt":       sess.JKT,
		"expiresAt": sess.ExpiresAt,
	})
}

func (s *HTTPServer) handleDBSCVerify(w http.ResponseWriter, r *http.Request) {
	if s.dbsc == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		TenantID  string `json:"tenantId"`
		SessionID string `json:"sessionId"`
		Proof     string `json:"proof"`
		Aud       string `json:"aud"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	sess, err := s.dbsc.VerifyProof(r.Context(), req.TenantID, req.SessionID, req.Proof, req.Aud)
	if err != nil {
		writeDBSCError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"verified":  true,
		"sessionId": sess.SessionID,
		"subjectId": sess.SubjectID,
		"jkt":       sess.JKT,
	})
}

func (s *HTTPServer) handleDBSCRevoke(w http.ResponseWriter, r *http.Request) {
	if s.dbsc == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		TenantID  string `json:"tenantId"`
		SessionID string `json:"sessionId"`
		SubjectID string `json:"subjectId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	if err := s.dbsc.RevokeSession(r.Context(), req.TenantID, req.SessionID, req.SubjectID); err != nil {
		writeDBSCError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"revoked": true,
	})
}

func writeDBSCError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, dbsc.ErrInvalidRequest):
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, dbsc.ErrChallengeReplayOrExpired):
		writeJSONError(w, http.StatusUnauthorized, "challenge_replay_or_expired")
	case errors.Is(err, dbsc.ErrSessionNotBound):
		writeJSONError(w, http.StatusUnauthorized, "session_not_bound")
	case errors.Is(err, dbsc.ErrInvalidProof):
		writeJSONError(w, http.StatusUnauthorized, "invalid_proof")
	default:
		writeJSONError(w, http.StatusServiceUnavailable, "dbsc_unavailable")
	}
}


func (s *HTTPServer) handleAgentApprovalCreate(w http.ResponseWriter, r *http.Request) {
	if s.agentGov == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		TenantID  string `json:"tenantId"`
		SubjectID string `json:"subjectId"`
		ToolName  string `json:"toolName"`
		ArgsHash  string `json:"argsHash"`
		Reason    string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	rec, err := s.agentGov.RequestApproval(r.Context(), req.TenantID, req.SubjectID, req.ToolName, req.ArgsHash, req.Reason)
	if err != nil {
		writeAgentGovError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(rec)
}

func (s *HTTPServer) handleAgentApprovalApprove(w http.ResponseWriter, r *http.Request) {
	if s.agentGov == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		TenantID   string `json:"tenantId"`
		ApprovalID string `json:"approvalId"`
		ApproverID string `json:"approverId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	rec, err := s.agentGov.Approve(r.Context(), req.TenantID, req.ApprovalID, req.ApproverID)
	if err != nil {
		writeAgentGovError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rec)
}

func (s *HTTPServer) handleAgentApprovalDeny(w http.ResponseWriter, r *http.Request) {
	if s.agentGov == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		TenantID   string `json:"tenantId"`
		ApprovalID string `json:"approvalId"`
		ApproverID string `json:"approverId"`
		Reason     string `json:"reason"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	rec, err := s.agentGov.Deny(r.Context(), req.TenantID, req.ApprovalID, req.ApproverID, req.Reason)
	if err != nil {
		writeAgentGovError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rec)
}

func (s *HTTPServer) handleAgentApprovalGet(w http.ResponseWriter, r *http.Request) {
	if s.agentGov == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	tenantID := strings.TrimSpace(r.URL.Query().Get("tenantId"))
	rec, ok, err := s.agentGov.GetApproval(r.Context(), tenantID, id)
	if err != nil {
		writeAgentGovError(w, err)
		return
	}
	if !ok {
		writeJSONError(w, http.StatusNotFound, "approval_not_found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rec)
}

func writeAgentGovError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, agentgov.ErrInvalidRequest):
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, agentgov.ErrSelfApprovalForbidden):
		writeJSONError(w, http.StatusForbidden, "self_approval_forbidden")
	case errors.Is(err, agentgov.ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "approval_not_found")
	case errors.Is(err, agentgov.ErrInvalidTransition):
		writeJSONError(w, http.StatusConflict, "invalid_transition")
	case errors.Is(err, agentgov.ErrExpired):
		writeJSONError(w, http.StatusConflict, "approval_expired")
	default:
		writeJSONError(w, http.StatusServiceUnavailable, "agent_gov_unavailable")
	}
}


func (s *HTTPServer) handleRegOTPIssue(w http.ResponseWriter, r *http.Request) {
	if s.regFunnel == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		TenantID         string `json:"tenantId"`
		Channel          string `json:"channel"`
		Target           string `json:"target"`
		Code             string `json:"code"`
		SendSessionToken string `json:"sendSessionToken"`
		IP24             string `json:"ip24"`
		DeviceID         string `json:"deviceId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	res, err := s.regFunnel.IssueOTP(r.Context(), req.TenantID, req.Channel, req.Target, req.Code, req.SendSessionToken, req.IP24, req.DeviceID)
	if err != nil {
		writeRegFunnelError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (s *HTTPServer) handleRegOTPVerify(w http.ResponseWriter, r *http.Request) {
	if s.regFunnel == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		TenantID string `json:"tenantId"`
		Channel  string `json:"channel"`
		Target   string `json:"target"`
		Code     string `json:"code"`
		IP24     string `json:"ip24"`
		DeviceID string `json:"deviceId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	res, err := s.regFunnel.VerifyOTP(r.Context(), req.TenantID, req.Channel, req.Target, req.Code, req.IP24, req.DeviceID)
	if err != nil {
		writeRegFunnelError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (s *HTTPServer) handleRegStageConsume(w http.ResponseWriter, r *http.Request) {
	if s.regFunnel == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		TenantID      string `json:"tenantId"`
		RegStageToken string `json:"regStageToken"`
		IP24          string `json:"ip24"`
		DeviceID      string `json:"deviceId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	ok, err := s.regFunnel.ValidateStageToken(r.Context(), req.TenantID, req.RegStageToken, req.IP24, req.DeviceID, true)
	if err != nil {
		writeRegFunnelError(w, err)
		return
	}
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "stage_token_invalid")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"consumed": true,
	})
}

func writeRegFunnelError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, regfunnel.ErrInvalidRequest):
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
	case errors.Is(err, regfunnel.ErrOTPBurned):
		writeJSONError(w, http.StatusTooManyRequests, "otp_burned")
	case errors.Is(err, regfunnel.ErrOTPInvalid):
		writeJSONError(w, http.StatusUnauthorized, "otp_invalid")
	case errors.Is(err, regfunnel.ErrOTPNotFoundOrExpired):
		writeJSONError(w, http.StatusUnauthorized, "otp_not_found_or_expired")
	case errors.Is(err, regfunnel.ErrStageTokenInvalid):
		writeJSONError(w, http.StatusUnauthorized, "stage_token_invalid")
	default:
		writeJSONError(w, http.StatusServiceUnavailable, "regfunnel_unavailable")
	}
}

func (s *HTTPServer) handleDeviceFPResolve(w http.ResponseWriter, r *http.Request) {
	if s.deviceFP == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var in devicefp.FingerprintInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	res, err := s.deviceFP.IngestAndResolve(r.Context(), in)
	if err != nil {
		if errors.Is(err, devicefp.ErrInvalidRequest) {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		writeJSONError(w, http.StatusServiceUnavailable, "devicefp_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}

func (s *HTTPServer) handleDeviceFPGet(w http.ResponseWriter, r *http.Request) {
	if s.deviceFP == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	tenantID := r.URL.Query().Get("tenantId")
	prof, ok, err := s.deviceFP.GetProfile(r.Context(), tenantID, id)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "devicefp_unavailable")
		return
	}
	if !ok {
		writeJSONError(w, http.StatusNotFound, "not_found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(prof)
}

func (s *HTTPServer) handleSpaceGrantCreate(w http.ResponseWriter, r *http.Request) {
	if s.spaceGuard == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		CustomerTenantID string   `json:"customerTenantId"`
		SpaceID          string   `json:"spaceId"`
		GranteeSubjectID string   `json:"granteeSubjectId"`
		GranteeTenantID  string   `json:"granteeTenantId"`
		Scopes           []string `json:"scopes"`
		AllowedCameraSNs []string `json:"allowedCameraSns"`
		TTLSec           int64    `json:"ttlSec"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	var ttl time.Duration
	if req.TTLSec > 0 {
		ttl = time.Duration(req.TTLSec) * time.Second
	}
	grant, err := s.spaceGuard.CreateGrant(r.Context(), spaceguard.InstallerGrant{
		CustomerTenantID: req.CustomerTenantID,
		SpaceID:          req.SpaceID,
		GranteeSubjectID: req.GranteeSubjectID,
		GranteeTenantID:  req.GranteeTenantID,
		Scopes:           req.Scopes,
		AllowedCameraSNs: req.AllowedCameraSNs,
	}, ttl)
	if err != nil {
		if errors.Is(err, spaceguard.ErrInvalidRequest) {
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
			return
		}
		writeJSONError(w, http.StatusServiceUnavailable, "spaceguard_unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(grant)
}

func (s *HTTPServer) handleSpaceGrantRevoke(w http.ResponseWriter, r *http.Request) {
	if s.spaceGuard == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req struct {
		CustomerTenantID string `json:"customerTenantId"`
		GrantID          string `json:"grantId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	grant, err := s.spaceGuard.RevokeGrant(r.Context(), req.CustomerTenantID, req.GrantID)
	if err != nil {
		switch {
		case errors.Is(err, spaceguard.ErrInvalidRequest):
			writeJSONError(w, http.StatusBadRequest, "invalid_request")
		case errors.Is(err, spaceguard.ErrNotFound):
			writeJSONError(w, http.StatusNotFound, "not_found")
		default:
			writeJSONError(w, http.StatusServiceUnavailable, "spaceguard_unavailable")
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(grant)
}

func (s *HTTPServer) handleSpaceGrantGet(w http.ResponseWriter, r *http.Request) {
	if s.spaceGuard == nil {
		writeJSONError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	customerTenantID := strings.TrimSpace(r.URL.Query().Get("customerTenantId"))
	if id == "" || customerTenantID == "" {
		writeJSONError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	grant, ok, err := s.spaceGuard.GetGrant(r.Context(), customerTenantID, id)
	if err != nil {
		writeJSONError(w, http.StatusServiceUnavailable, "spaceguard_unavailable")
		return
	}
	if !ok {
		writeJSONError(w, http.StatusNotFound, "not_found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(grant)
}

func (s *HTTPServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *HTTPServer) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if !s.ready.Load() {
		http.Error(w, `{"status":"not_ready"}`, http.StatusServiceUnavailable)
		return
	}
	s.readyCheckMu.RLock()
	check := s.readyCheck
	s.readyCheckMu.RUnlock()
	if check != nil {
		checkCtx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
		err := check(checkCtx)
		cancel()
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status": "not_ready",
				"reason": "dependency_unavailable",
			})
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ready"}`))
}

func (s *HTTPServer) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(s.evalLatency.Render("risk_evaluate_duration_seconds", "Latency distribution of /v1/risk/evaluate requests in seconds")))
	_, _ = w.Write([]byte(s.svc.Engine().PrometheusMetrics()))
	_, _ = w.Write([]byte(s.svc.PrometheusMetrics()))
	if router := s.svc.Router(); router != nil {
		_, _ = w.Write([]byte(router.PrometheusMetrics()))
	}
	if s.ssf != nil {
		_, _ = w.Write([]byte(s.ssf.PrometheusMetrics()))
	}
	if s.ingestor != nil {
		_, _ = w.Write([]byte(s.ingestor.PrometheusMetrics()))
	}
	if s.dbsc != nil {
		_, _ = w.Write([]byte(s.dbsc.PrometheusMetrics()))
	}
	if s.agentGov != nil {
		_, _ = w.Write([]byte(s.agentGov.PrometheusMetrics()))
	}
	if s.regFunnel != nil {
		_, _ = w.Write([]byte(s.regFunnel.PrometheusMetrics()))
	}
	if s.deviceFP != nil {
		_, _ = w.Write([]byte(s.deviceFP.PrometheusMetrics()))
	}
	if s.spaceGuard != nil {
		_, _ = w.Write([]byte(s.spaceGuard.PrometheusMetrics()))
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
