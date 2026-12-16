package server

import (
	"bytes"
	"context"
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
	"time"

	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/engine"
)

const (
	maxAdminBodyBytes       = 64 << 10
	defaultRoutingSyncTimeout = 500 * time.Millisecond
)

type RoutingStateView struct {
	Mode              engine.RoutingMode `json:"mode"`
	PrimaryVersion    string             `json:"primaryVersion"`
	CandidateVersion  string             `json:"candidateVersion,omitempty"`
	HasCandidate      bool               `json:"hasCandidate"`
	CanaryBasisPoints int                `json:"canaryBasisPoints"`
	CanaryPct         float64            `json:"canaryPct"`
	ShadowNonCanary   bool               `json:"shadowNonCanary"`
	Revision          int64              `json:"revision,omitempty"`
	ClusterSynced     *bool              `json:"clusterSynced,omitempty"`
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

type DegradeUpdateRequest struct {
	State  degrade.State `json:"state"`
	TTLSec int64         `json:"ttlSec,omitempty"`
	Actor  string        `json:"actor,omitempty"`
	Reason string        `json:"reason,omitempty"`
}

type AdminServer struct {
	router       *engine.PolicyRouter
	routingStore engine.PolicyRoutingStore
	degradeCoord *degrade.Coordinator
	token        []byte
	logger       *slog.Logger

	swapMu sync.Mutex

	updateSuccess         atomic.Int64
	updateRejected        atomic.Int64
	updateUnauthorized    atomic.Int64
	rollbackSuccess       atomic.Int64
	rollbackRejected      atomic.Int64
	rollbackUnauthorized  atomic.Int64
	degradeUpdateSuccess  atomic.Int64
	degradeUpdateRejected atomic.Int64
	degradeUnauthorized   atomic.Int64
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

func (s *AdminServer) SetDegradeCoordinator(c *degrade.Coordinator) {
	s.degradeCoord = c
}

func (s *AdminServer) SetPolicyRoutingStore(store engine.PolicyRoutingStore) {
	s.routingStore = store
}

func (s *AdminServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /admin/v1/policy/routing", s.handleGetRouting)
	mux.HandleFunc("PUT /admin/v1/policy/routing", s.handleUpdateRouting)
	mux.HandleFunc("POST /admin/v1/policy/rollback", s.handleRollback)
	mux.HandleFunc("GET /admin/v1/degrade", s.handleGetDegrade)
	mux.HandleFunc("PUT /admin/v1/degrade", s.handleUpdateDegrade)
	return traceMiddleware(s.authMiddleware(mux))
}

func (s *AdminServer) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || subtle.ConstantTimeCompare([]byte(provided), s.token) != 1 {
			switch r.URL.Path {
			case "/admin/v1/policy/rollback":
				s.rollbackUnauthorized.Add(1)
			case "/admin/v1/degrade":
				s.degradeUnauthorized.Add(1)
			default:
				s.updateUnauthorized.Add(1)
			}
			writeAdminError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *AdminServer) handleGetDegrade(w http.ResponseWriter, _ *http.Request) {
	if s.degradeCoord == nil {
		writeAdminError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	writeAdminJSON(w, http.StatusOK, s.degradeCoord.Status())
}

func (s *AdminServer) handleUpdateDegrade(w http.ResponseWriter, r *http.Request) {
	if s.degradeCoord == nil {
		writeAdminError(w, http.StatusNotImplemented, "not_configured")
		return
	}
	var req DegradeUpdateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminBodyBytes)).Decode(&req); err != nil {
		s.degradeUpdateRejected.Add(1)
		writeAdminError(w, http.StatusBadRequest, "invalid_json")
		return
	}
	if !req.State.Valid() {
		s.degradeUpdateRejected.Add(1)
		writeAdminError(w, http.StatusBadRequest, "invalid_degrade_state")
		return
	}
	if req.TTLSec < 0 || req.TTLSec > 86400 {
		s.degradeUpdateRejected.Add(1)
		writeAdminError(w, http.StatusBadRequest, "ttlSec out of range [0, 86400]")
		return
	}

	status, err := s.degradeCoord.SetManual(r.Context(), req.State, time.Duration(req.TTLSec)*time.Second, req.Actor, req.Reason)
	if err != nil {
		s.degradeUpdateRejected.Add(1)
		s.logger.Warn("admin_degrade_rejected",
			"actor", req.Actor,
			"reason", req.Reason,
			"requested_state", req.State,
			"ttl_sec", req.TTLSec,
			"err", err,
		)
		writeAdminError(w, http.StatusBadRequest, err.Error())
		return
	}

	s.degradeUpdateSuccess.Add(1)
	s.logger.Info("admin_degrade_change",
		"actor", req.Actor,
		"reason", req.Reason,
		"requested_state", req.State,
		"ttl_sec", req.TTLSec,
		"effective_state", status.EffectiveState,
		"cluster_synced", status.ClusterSynced,
	)
	writeAdminJSON(w, http.StatusOK, status)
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
		prevRev    int64
		bp         int
		shadowNC   bool
	)
	if cur != nil {
		primary = cur.Primary
		candidate = cur.Candidate
		prevMode = cur.Mode
		prevBP = cur.CanaryBasisPoints
		prevRev = cur.Revision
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
		Revision:          nextMonotonicRevision(prevRev),
		UpdatedAt:         time.Now().UTC().Format(time.RFC3339Nano),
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

	view := snapshotToView(next)
	if synced, configured := s.persistRouting(r.Context(), "update", next); configured {
		view.ClusterSynced = &synced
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
		"revision", next.Revision,
	)
	writeAdminJSON(w, http.StatusOK, view)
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
		prevRev   int64
	)
	if cur != nil {
		primary = cur.Primary
		candidate = cur.Candidate
		prevMode = cur.Mode
		prevBP = cur.CanaryBasisPoints
		prevRev = cur.Revision
	}

	next := &engine.PolicySnapshot{
		Primary:           primary,
		Candidate:         candidate,
		Mode:              engine.ModePrimaryOnly,
		CanaryBasisPoints: 0,
		ShadowNonCanary:   false,
		Revision:          nextMonotonicRevision(prevRev),
		UpdatedAt:         time.Now().UTC().Format(time.RFC3339Nano),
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

	view := snapshotToView(next)
	if synced, configured := s.persistRouting(r.Context(), "rollback", next); configured {
		view.ClusterSynced = &synced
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
		"revision", next.Revision,
	)
	writeAdminJSON(w, http.StatusOK, view)
}

func (s *AdminServer) persistRouting(ctx context.Context, action string, snap *engine.PolicySnapshot) (synced bool, configured bool) {
	if s.routingStore == nil {
		return false, false
	}
	saveCtx, cancel := context.WithTimeout(ctx, defaultRoutingSyncTimeout)
	defer cancel()
	if err := s.routingStore.Save(saveCtx, snapshotToRoutingState(snap)); err != nil {
		s.logger.Warn("admin_policy_routing_sync_failed",
			"action", action,
			"revision", snap.Revision,
			"err", err,
		)
		return false, true
	}
	return true, true
}

func nextMonotonicRevision(prev int64) int64 {
	next := prev + 1
	if nowMs := time.Now().UnixMilli(); nowMs > next {
		next = nowMs
	}
	return next
}

func snapshotToRoutingState(snap *engine.PolicySnapshot) engine.PolicyRoutingState {
	state := engine.PolicyRoutingState{
		Mode:              snap.Mode,
		CanaryBasisPoints: snap.CanaryBasisPoints,
		ShadowNonCanary:   snap.ShadowNonCanary,
		Revision:          snap.Revision,
		UpdatedAt:         snap.UpdatedAt,
	}
	if snap.Primary != nil {
		state.PrimaryVersion = snap.Primary.Version
	}
	if snap.Candidate != nil {
		state.CandidateVersion = snap.Candidate.Version
	}
	return state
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
	b.WriteString("# HELP risk_admin_degrade_change_total Total runtime degrade admin changes by outcome\n")
	b.WriteString("# TYPE risk_admin_degrade_change_total counter\n")
	fmt.Fprintf(&b, "risk_admin_degrade_change_total{outcome=\"rejected\"} %d\n", s.degradeUpdateRejected.Load())
	fmt.Fprintf(&b, "risk_admin_degrade_change_total{outcome=\"success\"} %d\n", s.degradeUpdateSuccess.Load())
	fmt.Fprintf(&b, "risk_admin_degrade_change_total{outcome=\"unauthorized\"} %d\n", s.degradeUnauthorized.Load())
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
		Revision:          snap.Revision,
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
