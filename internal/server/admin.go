package server

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/chinwe/risk-platform/internal/engine"
)

const maxAdminBodyBytes = 64 << 10

type RoutingStateView struct {
	Mode              engine.RoutingMode `json:"mode"`
	PrimaryVersion    string             `json:"primaryVersion"`
	CandidateVersion  string             `json:"candidateVersion,omitempty"`
	HasCandidate      bool               `json:"hasCandidate"`
	CanaryBasisPoints int                `json:"canaryBasisPoints"`
	CanaryPct         float64            `json:"canaryPct"`
	ShadowNonCanary   bool               `json:"shadowNonCanary"`
}

type RoutingUpdateRequest struct {
	Mode              engine.RoutingMode `json:"mode"`
	CanaryPct         *float64           `json:"canaryPct,omitempty"`
	CanaryBasisPoints *int               `json:"canaryBasisPoints,omitempty"`
	ShadowNonCanary   *bool              `json:"shadowNonCanary,omitempty"`
	Actor             string             `json:"actor,omitempty"`
	Reason            string             `json:"reason,omitempty"`
}

type RoutingRollbackRequest struct {
	Actor  string `json:"actor,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type AdminServer struct {
	router *engine.PolicyRouter
	token  []byte
	logger *slog.Logger

	swapMu sync.Mutex

	updateSuccess        atomic.Int64
	updateRejected       atomic.Int64
	updateUnauthorized   atomic.Int64
	rollbackSuccess      atomic.Int64
	rollbackRejected     atomic.Int64
	rollbackUnauthorized atomic.Int64
}

func NewAdminServer(router *engine.PolicyRouter, token string, logger *slog.Logger) (*AdminServer, error) {
	if router == nil {
		return nil, errors.New("admin server requires non-nil policy router")
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("admin server requires non-empty bearer token")
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &AdminServer{
		router: router,
		token:  []byte(token),
		logger: logger,
	}, nil
}

func (s *AdminServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/v1/policy/routing", s.handleGetRouting)
	mux.HandleFunc("PUT /admin/v1/policy/routing", s.handleUpdateRouting)
	mux.HandleFunc("POST /admin/v1/policy/rollback", s.handleRollback)
	return traceMiddleware(s.authMiddleware(mux))
}

func (s *AdminServer) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(provided), s.token) != 1 {
			if r.URL.Path == "/admin/v1/policy/rollback" {
				s.rollbackUnauthorized.Add(1)
			} else {
				s.updateUnauthorized.Add(1)
			}
			writeAdminError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *AdminServer) handleGetRouting(w http.ResponseWriter, _ *http.Request) {
	writeAdminJSON(w, http.StatusOK, snapshotToView(s.router.Snapshot()))
}

func (s *AdminServer) handleUpdateRouting(w http.ResponseWriter, r *http.Request) {
	var req RoutingUpdateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)).Decode(&req); err != nil {
		s.updateRejected.Add(1)
		writeAdminError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	if req.CanaryPct != nil && req.CanaryBasisPoints != nil {
		s.updateRejected.Add(1)
		writeAdminError(w, http.StatusBadRequest, "ambiguous_canary_weight")
		return
	}

	var explicitBP *int
	if req.CanaryPct != nil {
		pct := *req.CanaryPct
		if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 || pct > 100 {
			s.updateRejected.Add(1)
			writeAdminError(w, http.StatusBadRequest, "canaryPct out of range [0, 100]")
			return
		}
		v := int(math.Round(pct * 100))
		explicitBP = &v
	}
	if req.CanaryBasisPoints != nil {
		bp := *req.CanaryBasisPoints
		if bp < 0 || bp > 10000 {
			s.updateRejected.Add(1)
			writeAdminError(w, http.StatusBadRequest, "canaryBasisPoints out of range [0, 10000]")
			return
		}
		v := bp
		explicitBP = &v
	}

	s.swapMu.Lock()
	defer s.swapMu.Unlock()

	cur := s.router.Snapshot()
	var (
		primary    *engine.RuleSet
		candidate  *engine.RuleSet
		prevMode   engine.RoutingMode
		prevBP     int
		bp         int
		shadowNC   bool
	)
	if cur != nil {
		primary = cur.Primary
		candidate = cur.Candidate
		prevMode = cur.Mode
		prevBP = cur.CanaryBasisPoints
		bp = cur.CanaryBasisPoints
		shadowNC = cur.ShadowNonCanary
	}
	if req.Mode == engine.ModePrimaryOnly {
		bp = 0
		shadowNC = false
	}
	if explicitBP != nil {
		bp = *explicitBP
	}
	if req.ShadowNonCanary != nil {
		shadowNC = *req.ShadowNonCanary
	}

	next := &engine.PolicySnapshot{
		Primary:           primary,
		Candidate:         candidate,
		Mode:              req.Mode,
		CanaryBasisPoints: bp,
		ShadowNonCanary:   shadowNC,
	}
	if err := s.router.Swap(next); err != nil {
		s.updateRejected.Add(1)
		s.logger.Warn("admin_policy_routing_rejected",
			"action", "update",
			"actor", req.Actor,
			"reason", req.Reason,
			"requested_mode", req.Mode,
			"err", err,
		)
		writeAdminError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.updateSuccess.Add(1)
	s.logger.Info("admin_policy_routing_change",
		"action", "update",
		"actor", req.Actor,
		"reason", req.Reason,
		"prev_mode", prevMode,
		"new_mode", next.Mode,
		"prev_bp", prevBP,
		"new_bp", next.CanaryBasisPoints,
	)
	writeAdminJSON(w, http.StatusOK, snapshotToView(next))
}

func (s *AdminServer) handleRollback(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAdminBodyBytes))
	if err != nil {
		s.rollbackRejected.Add(1)
		writeAdminError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	var req RoutingRollbackRequest
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			s.rollbackRejected.Add(1)
			writeAdminError(w, http.StatusBadRequest, "invalid_json")
			return
		}
	}

	s.swapMu.Lock()
	defer s.swapMu.Unlock()

	cur := s.router.Snapshot()
	var (
		primary   *engine.RuleSet
		candidate *engine.RuleSet
		prevMode  engine.RoutingMode
		prevBP    int
	)
	if cur != nil {
		primary = cur.Primary
		candidate = cur.Candidate
		prevMode = cur.Mode
		prevBP = cur.CanaryBasisPoints
	}

	next := &engine.PolicySnapshot{
		Primary:           primary,
		Candidate:         candidate,
		Mode:              engine.ModePrimaryOnly,
		CanaryBasisPoints: 0,
		ShadowNonCanary:   false,
	}
	if err := s.router.Swap(next); err != nil {
		s.rollbackRejected.Add(1)
		s.logger.Warn("admin_policy_routing_rejected",
			"action", "rollback",
			"actor", req.Actor,
			"reason", req.Reason,
			"err", err,
		)
		writeAdminError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.rollbackSuccess.Add(1)
	s.logger.Info("admin_policy_routing_change",
		"action", "rollback",
		"actor", req.Actor,
		"reason", req.Reason,
		"prev_mode", prevMode,
		"new_mode", next.Mode,
		"prev_bp", prevBP,
		"new_bp", next.CanaryBasisPoints,
	)
	writeAdminJSON(w, http.StatusOK, snapshotToView(next))
}

func (s *AdminServer) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_admin_routing_change_total Total runtime policy routing admin changes by action and outcome\n")
	b.WriteString("# TYPE risk_admin_routing_change_total counter\n")
	fmt.Fprintf(&b, "risk_admin_routing_change_total{action=\"rollback\",outcome=\"rejected\"} %d\n", s.rollbackRejected.Load())
	fmt.Fprintf(&b, "risk_admin_routing_change_total{action=\"rollback\",outcome=\"success\"} %d\n", s.rollbackSuccess.Load())
	fmt.Fprintf(&b, "risk_admin_routing_change_total{action=\"rollback\",outcome=\"unauthorized\"} %d\n", s.rollbackUnauthorized.Load())
	fmt.Fprintf(&b, "risk_admin_routing_change_total{action=\"update\",outcome=\"rejected\"} %d\n", s.updateRejected.Load())
	fmt.Fprintf(&b, "risk_admin_routing_change_total{action=\"update\",outcome=\"success\"} %d\n", s.updateSuccess.Load())
	fmt.Fprintf(&b, "risk_admin_routing_change_total{action=\"update\",outcome=\"unauthorized\"} %d\n", s.updateUnauthorized.Load())
	return b.String()
}

func snapshotToView(snap *engine.PolicySnapshot) RoutingStateView {
	if snap == nil {
		return RoutingStateView{}
	}
	v := RoutingStateView{
		Mode:              snap.Mode,
		CanaryBasisPoints: snap.CanaryBasisPoints,
		CanaryPct:         float64(snap.CanaryBasisPoints) / 100.0,
		ShadowNonCanary:   snap.ShadowNonCanary,
	}
	if snap.Primary != nil {
		v.PrimaryVersion = snap.Primary.Version
	}
	if snap.Candidate != nil {
		v.HasCandidate = true
		v.CandidateVersion = snap.Candidate.Version
	}
	return v
}

func writeAdminJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeAdminError(w http.ResponseWriter, status int, msg string) {
	writeAdminJSON(w, status, map[string]string{"error": msg})
}
