package agentgov

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultMaxDepth    = 3
	defaultApprovalTTL = 5 * time.Minute
)

var (
	ErrInvalidRequest        = errors.New("agentgov: invalid request")
	ErrNotFound              = errors.New("agentgov: approval not found")
	ErrSelfApprovalForbidden = errors.New("agentgov: self-approval is forbidden")
	ErrInvalidTransition     = errors.New("agentgov: invalid approval status transition")
	ErrExpired               = errors.New("agentgov: approval expired")
)

type DelegationHop struct {
	ActorID   string   `json:"actorId"`
	SubjectID string   `json:"subjectId"`
	Scopes    []string `json:"scopes"`
	IssuedAt  int64    `json:"issuedAt"`
	ExpiresAt int64    `json:"expiresAt"`
}

type DelegationAssessment struct {
	Valid          bool   `json:"valid"`
	Depth          int    `json:"depth"`
	ScopeEscalated bool   `json:"scopeEscalated"`
	MissingScope   bool   `json:"missingScope"`
	Expired        bool   `json:"expired"`
	Reason         string `json:"reason,omitempty"`
}

func ValidateDelegationChain(chain []DelegationHop, requiredScope string, maxDepth int, nowSec int64) DelegationAssessment {
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}
	if len(chain) == 0 {
		return DelegationAssessment{Valid: true, Depth: 0}
	}

	out := DelegationAssessment{
		Depth: len(chain),
	}

	var prevScopes map[string]struct{}
	for i, hop := range chain {
		if hop.ExpiresAt > 0 && hop.ExpiresAt <= nowSec {
			out.Expired = true
		}
		currScopes := make(map[string]struct{}, len(hop.Scopes))
		for _, raw := range hop.Scopes {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			currScopes[s] = struct{}{}
			if i > 0 {
				if _, ok := prevScopes[s]; !ok {
					out.ScopeEscalated = true
				}
			}
		}
		prevScopes = currScopes
	}

	reqScope := strings.TrimSpace(requiredScope)
	if reqScope != "" {
		if _, ok := prevScopes[reqScope]; !ok {
			out.MissingScope = true
		}
	}

	out.Valid = !out.ScopeEscalated && !out.Expired && !out.MissingScope && out.Depth <= maxDepth
	if !out.Valid {
		switch {
		case out.ScopeEscalated:
			out.Reason = "scope_escalated"
		case out.Depth > maxDepth:
			out.Reason = "max_depth_exceeded"
		case out.Expired:
			out.Reason = "hop_expired"
		case out.MissingScope:
			out.Reason = "missing_required_scope"
		}
	}
	return out
}

type ApprovalStatus string

const (
	StatusPending  ApprovalStatus = "PENDING"
	StatusApproved ApprovalStatus = "APPROVED"
	StatusDenied   ApprovalStatus = "DENIED"
)

type Approval struct {
	ApprovalID string         `json:"approvalId"`
	TenantID   string         `json:"tenantId"`
	SubjectID  string         `json:"subjectId"`
	ToolName   string         `json:"toolName"`
	ArgsHash   string         `json:"argsHash"`
	Reason     string         `json:"reason,omitempty"`
	ApproverID string         `json:"approverId,omitempty"`
	Status     ApprovalStatus `json:"status"`
	CreatedAt  int64          `json:"createdAt"`
	DecidedAt  int64          `json:"decidedAt,omitempty"`
	ExpiresAt  int64          `json:"expiresAt"`
}

type ApprovalStore interface {
	PutApproval(ctx context.Context, a Approval) error
	GetApproval(ctx context.Context, tenantID, approvalID string) (Approval, bool, error)
	TransitionApproval(ctx context.Context, tenantID, approvalID string, to ApprovalStatus, approverID, reason string, nowSec int64) (Approval, error)
	FindApproved(ctx context.Context, tenantID, subjectID, toolName, argsHash string, nowSec int64) (Approval, bool, error)
}

func NormalizeTenant(tenantID string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		return "default"
	}
	return t
}

func approvalMapKey(tenantID, approvalID string) string {
	return NormalizeTenant(tenantID) + "|" + strings.TrimSpace(approvalID)
}

func approvalIndexKey(tenantID, subjectID, toolName, argsHash string) string {
	return NormalizeTenant(tenantID) + "|" + strings.TrimSpace(subjectID) + "|" + strings.TrimSpace(toolName) + "|" + strings.TrimSpace(argsHash)
}

type MemoryApprovalStore struct {
	mu        sync.RWMutex
	approvals map[string]Approval
	approved  map[string]string
}

func NewMemoryApprovalStore() *MemoryApprovalStore {
	return &MemoryApprovalStore{
		approvals: make(map[string]Approval),
		approved:  make(map[string]string),
	}
}

func (s *MemoryApprovalStore) PutApproval(_ context.Context, a Approval) error {
	if strings.TrimSpace(a.ApprovalID) == "" || strings.TrimSpace(a.SubjectID) == "" || strings.TrimSpace(a.ToolName) == "" {
		return ErrInvalidRequest
	}
	a.TenantID = NormalizeTenant(a.TenantID)
	a.ApprovalID = strings.TrimSpace(a.ApprovalID)
	a.SubjectID = strings.TrimSpace(a.SubjectID)
	a.ToolName = strings.TrimSpace(a.ToolName)
	a.ArgsHash = strings.TrimSpace(a.ArgsHash)

	s.mu.Lock()
	s.approvals[approvalMapKey(a.TenantID, a.ApprovalID)] = a
	if a.Status == StatusApproved {
		s.approved[approvalIndexKey(a.TenantID, a.SubjectID, a.ToolName, a.ArgsHash)] = a.ApprovalID
	}
	s.mu.Unlock()
	return nil
}

func (s *MemoryApprovalStore) GetApproval(_ context.Context, tenantID, approvalID string) (Approval, bool, error) {
	if strings.TrimSpace(approvalID) == "" {
		return Approval{}, false, nil
	}
	key := approvalMapKey(tenantID, approvalID)
	s.mu.RLock()
	a, ok := s.approvals[key]
	s.mu.RUnlock()
	if !ok {
		return Approval{}, false, nil
	}
	return a, true, nil
}

func (s *MemoryApprovalStore) TransitionApproval(_ context.Context, tenantID, approvalID string, to ApprovalStatus, approverID, reason string, nowSec int64) (Approval, error) {
	if strings.TrimSpace(approvalID) == "" || strings.TrimSpace(approverID) == "" {
		return Approval{}, ErrInvalidRequest
	}
	if to != StatusApproved && to != StatusDenied {
		return Approval{}, ErrInvalidTransition
	}
	key := approvalMapKey(tenantID, approvalID)

	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.approvals[key]
	if !ok {
		return Approval{}, ErrNotFound
	}
	if a.Status != StatusPending {
		return Approval{}, ErrInvalidTransition
	}
	if a.ExpiresAt <= nowSec {
		return Approval{}, ErrExpired
	}
	a.Status = to
	a.ApproverID = strings.TrimSpace(approverID)
	a.DecidedAt = nowSec
	if trimmedReason := strings.TrimSpace(reason); trimmedReason != "" {
		a.Reason = trimmedReason
	}
	s.approvals[key] = a
	if to == StatusApproved {
		s.approved[approvalIndexKey(a.TenantID, a.SubjectID, a.ToolName, a.ArgsHash)] = a.ApprovalID
	}
	return a, nil
}

func (s *MemoryApprovalStore) FindApproved(_ context.Context, tenantID, subjectID, toolName, argsHash string, nowSec int64) (Approval, bool, error) {
	if strings.TrimSpace(subjectID) == "" || strings.TrimSpace(toolName) == "" {
		return Approval{}, false, nil
	}
	idxKey := approvalIndexKey(tenantID, subjectID, toolName, argsHash)
	s.mu.RLock()
	approvalID, ok := s.approved[idxKey]
	if !ok {
		s.mu.RUnlock()
		return Approval{}, false, nil
	}
	a, exists := s.approvals[approvalMapKey(tenantID, approvalID)]
	s.mu.RUnlock()
	if !exists || a.Status != StatusApproved || a.ExpiresAt <= nowSec {
		return Approval{}, false, nil
	}
	return a, true, nil
}

type CacheInvalidator interface {
	Invalidate(tenantID, subjectID, eventType string)
}

type Config struct {
	Store       ApprovalStore
	Invalidator CacheInvalidator
	MaxDepth    int
	ApprovalTTL time.Duration
	NowFunc     func() time.Time
}

type Governor struct {
	store       ApprovalStore
	invalidator CacheInvalidator
	maxDepth    int
	approvalTTL time.Duration
	nowFunc     func() time.Time

	opChainOK            atomic.Int64
	opChainEscalated     atomic.Int64
	opChainDepthExceeded atomic.Int64
	opHITLRequested      atomic.Int64
	opHITLApproved       atomic.Int64
	opHITLDenied         atomic.Int64
	opHITLMatched        atomic.Int64
}

func NewGovernor(cfg Config) *Governor {
	store := cfg.Store
	if store == nil {
		store = NewMemoryApprovalStore()
	}
	maxDepth := cfg.MaxDepth
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}
	ttl := cfg.ApprovalTTL
	if ttl <= 0 {
		ttl = defaultApprovalTTL
	}
	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Governor{
		store:       store,
		invalidator: cfg.Invalidator,
		maxDepth:    maxDepth,
		approvalTTL: ttl,
		nowFunc:     nowFunc,
	}
}

func (g *Governor) RequestApproval(ctx context.Context, tenantID, subjectID, toolName, argsHash, reason string) (Approval, error) {
	subjectID = strings.TrimSpace(subjectID)
	toolName = strings.TrimSpace(toolName)
	argsHash = strings.TrimSpace(argsHash)
	reason = strings.TrimSpace(reason)
	if subjectID == "" || toolName == "" {
		return Approval{}, ErrInvalidRequest
	}
	id, err := newApprovalID()
	if err != nil {
		return Approval{}, err
	}
	nowSec := g.nowFunc().Unix()
	ttlSec := int64(g.approvalTTL.Seconds())
	if ttlSec <= 0 {
		ttlSec = 1
	}
	a := Approval{
		ApprovalID: id,
		TenantID:   NormalizeTenant(tenantID),
		SubjectID:  subjectID,
		ToolName:   toolName,
		ArgsHash:   argsHash,
		Reason:     reason,
		Status:     StatusPending,
		CreatedAt:  nowSec,
		ExpiresAt:  nowSec + ttlSec,
	}
	if err := g.store.PutApproval(ctx, a); err != nil {
		return Approval{}, err
	}
	g.opHITLRequested.Add(1)
	return a, nil
}

func (g *Governor) Approve(ctx context.Context, tenantID, approvalID, approverID string) (Approval, error) {
	approvalID = strings.TrimSpace(approvalID)
	approverID = strings.TrimSpace(approverID)
	if approvalID == "" || approverID == "" {
		return Approval{}, ErrInvalidRequest
	}
	existing, ok, err := g.store.GetApproval(ctx, tenantID, approvalID)
	if err != nil {
		return Approval{}, err
	}
	if !ok {
		return Approval{}, ErrNotFound
	}
	if strings.EqualFold(approverID, strings.TrimSpace(existing.SubjectID)) {
		return Approval{}, ErrSelfApprovalForbidden
	}
	updated, err := g.store.TransitionApproval(ctx, tenantID, approvalID, StatusApproved, approverID, "", g.nowFunc().Unix())
	if err != nil {
		return Approval{}, err
	}
	g.opHITLApproved.Add(1)
	g.invalidateCache(tenantID, updated.TenantID, updated.SubjectID)
	return updated, nil
}

func (g *Governor) Deny(ctx context.Context, tenantID, approvalID, approverID, reason string) (Approval, error) {
	approvalID = strings.TrimSpace(approvalID)
	approverID = strings.TrimSpace(approverID)
	if approvalID == "" || approverID == "" {
		return Approval{}, ErrInvalidRequest
	}
	updated, err := g.store.TransitionApproval(ctx, tenantID, approvalID, StatusDenied, approverID, strings.TrimSpace(reason), g.nowFunc().Unix())
	if err != nil {
		return Approval{}, err
	}
	g.opHITLDenied.Add(1)
	g.invalidateCache(tenantID, updated.TenantID, updated.SubjectID)
	return updated, nil
}

func (g *Governor) GetApproval(ctx context.Context, tenantID, approvalID string) (Approval, bool, error) {
	return g.store.GetApproval(ctx, tenantID, approvalID)
}

func (g *Governor) AssessToolCall(ctx context.Context, tenantID, subjectID string, payload map[string]any) (depth int, scopeEscalated bool, hitlApproved bool, err error) {
	nowSec := g.nowFunc().Unix()
	chain := parseDelegationChain(payload)
	requiredScope := payloadString(payload, "requiredScope")
	toolName := payloadString(payload, "toolName")
	argsHash := payloadString(payload, "argsHash")
	approvalID := payloadString(payload, "approvalId")

	assess := ValidateDelegationChain(chain, requiredScope, g.maxDepth, nowSec)
	depth = assess.Depth
	scopeEscalated = assess.ScopeEscalated
	if len(chain) > 0 {
		if assess.ScopeEscalated {
			g.opChainEscalated.Add(1)
		}
		if assess.Depth > g.maxDepth {
			g.opChainDepthExceeded.Add(1)
		}
		if assess.Valid {
			g.opChainOK.Add(1)
		}
	}

	if approvalID != "" {
		a, ok, getErr := g.store.GetApproval(ctx, tenantID, approvalID)
		if getErr != nil {
			return depth, scopeEscalated, false, getErr
		}
		if ok && a.Status == StatusApproved && a.ExpiresAt > nowSec &&
			(strings.TrimSpace(subjectID) == "" || strings.TrimSpace(a.SubjectID) == strings.TrimSpace(subjectID)) &&
			(toolName == "" || (a.ToolName == toolName && a.ArgsHash == argsHash)) {
			hitlApproved = true
		}
	} else if toolName != "" && strings.TrimSpace(subjectID) != "" {
		_, ok, findErr := g.store.FindApproved(ctx, tenantID, subjectID, toolName, argsHash, nowSec)
		if findErr != nil {
			return depth, scopeEscalated, false, findErr
		}
		if ok {
			hitlApproved = true
		}
	}

	if hitlApproved {
		g.opHITLMatched.Add(1)
	}
	return depth, scopeEscalated, hitlApproved, nil
}

func (g *Governor) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_agent_gov_total Total AI Agent OBO delegation and HITL approval governance operations\n")
	b.WriteString("# TYPE risk_agent_gov_total counter\n")
	fmt.Fprintf(&b, "risk_agent_gov_total{op=\"chain_ok\"} %d\n", g.opChainOK.Load())
	fmt.Fprintf(&b, "risk_agent_gov_total{op=\"chain_escalated\"} %d\n", g.opChainEscalated.Load())
	fmt.Fprintf(&b, "risk_agent_gov_total{op=\"chain_depth_exceeded\"} %d\n", g.opChainDepthExceeded.Load())
	fmt.Fprintf(&b, "risk_agent_gov_total{op=\"hitl_requested\"} %d\n", g.opHITLRequested.Load())
	fmt.Fprintf(&b, "risk_agent_gov_total{op=\"hitl_approved\"} %d\n", g.opHITLApproved.Load())
	fmt.Fprintf(&b, "risk_agent_gov_total{op=\"hitl_denied\"} %d\n", g.opHITLDenied.Load())
	fmt.Fprintf(&b, "risk_agent_gov_total{op=\"hitl_matched\"} %d\n", g.opHITLMatched.Load())
	return b.String()
}

func (g *Governor) invalidateCache(rawTenantID, normTenantID, subjectID string) {
	if g.invalidator == nil {
		return
	}
	g.invalidator.Invalidate(normTenantID, subjectID, "agent.tool_call")
	if rawTenantID != normTenantID {
		g.invalidator.Invalidate(rawTenantID, subjectID, "agent.tool_call")
	}
}

func newApprovalID() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "hitl_" + hex.EncodeToString(buf[:]), nil
}

func payloadString(payload map[string]any, key string) string {
	if payload == nil {
		return ""
	}
	raw, ok := payload[key]
	if !ok || raw == nil {
		return ""
	}
	if s, ok := raw.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func parseDelegationChain(payload map[string]any) []DelegationHop {
	if payload == nil {
		return nil
	}
	raw, ok := payload["delegationChain"]
	if !ok || raw == nil {
		return nil
	}
	if hops, ok := raw.([]DelegationHop); ok {
		return hops
	}
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil
	}
	encoded, err := json.Marshal(items)
	if err != nil {
		return nil
	}
	var hops []DelegationHop
	if err := json.Unmarshal(encoded, &hops); err != nil {
		return nil
	}
	return hops
}
