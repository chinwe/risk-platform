package spaceguard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const defaultGrantTTL = 2 * time.Hour

var (
	ErrInvalidRequest = errors.New("spaceguard: invalid request")
	ErrNotFound       = errors.New("spaceguard: grant not found")
)

type InstallerGrant struct {
	GrantID          string   `json:"grantId"`
	CustomerTenantID string   `json:"customerTenantId"`
	SpaceID          string   `json:"spaceId"`
	GranteeSubjectID string   `json:"granteeSubjectId"`
	GranteeTenantID  string   `json:"granteeTenantId,omitempty"`
	Scopes           []string `json:"scopes"`
	AllowedCameraSNs []string `json:"allowedCameraSns,omitempty"`
	CreatedAt        int64    `json:"createdAt"`
	ExpiresAt        int64    `json:"expiresAt"`
	Revoked          bool     `json:"revoked"`
	RevokedAt        int64    `json:"revokedAt,omitempty"`
}

type AccessCheck struct {
	SubjectID       string `json:"subjectId"`
	SubjectTenantID string `json:"subjectTenantId"`
	TargetTenantID  string `json:"targetTenantId"`
	SpaceID         string `json:"spaceId"`
	CameraSN        string `json:"cameraSn"`
	RequiredScope   string `json:"requiredScope"`
}

type AccessAssessment struct {
	CrossTenant    bool   `json:"crossTenant"`
	GrantValid     bool   `json:"grantValid"`
	MatchedGrantID string `json:"matchedGrantId,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

type Store interface {
	PutGrant(ctx context.Context, g InstallerGrant) error
	GetGrant(ctx context.Context, customerTenantID, grantID string) (InstallerGrant, bool, error)
	RevokeGrant(ctx context.Context, customerTenantID, grantID string, nowSec int64) (InstallerGrant, error)
	FindActiveGrants(ctx context.Context, customerTenantID, spaceID, granteeSubjectID string, nowSec int64) ([]InstallerGrant, error)
}

func NormalizeTenant(tenantID string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		return "default"
	}
	return t
}

func cloneGrant(g InstallerGrant) InstallerGrant {
	if g.Scopes != nil {
		scopes := make([]string, len(g.Scopes))
		copy(scopes, g.Scopes)
		g.Scopes = scopes
	}
	if g.AllowedCameraSNs != nil {
		cams := make([]string, len(g.AllowedCameraSNs))
		copy(cams, g.AllowedCameraSNs)
		g.AllowedCameraSNs = cams
	}
	return g
}

func normalizeStringSlice(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func containsExact(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

type MemoryStore struct {
	mu     sync.RWMutex
	grants map[string]InstallerGrant
	index  map[string][]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		grants: make(map[string]InstallerGrant),
		index:  make(map[string][]string),
	}
}

func grantKey(customerTenantID, grantID string) string {
	return NormalizeTenant(customerTenantID) + "|" + strings.TrimSpace(grantID)
}

func indexKey(customerTenantID, spaceID, granteeSubjectID string) string {
	return NormalizeTenant(customerTenantID) + "|" + strings.TrimSpace(spaceID) + "|" + strings.TrimSpace(granteeSubjectID)
}

func (s *MemoryStore) PutGrant(_ context.Context, g InstallerGrant) error {
	if s == nil {
		return errors.New("spaceguard: nil memory store")
	}
	g.CustomerTenantID = NormalizeTenant(g.CustomerTenantID)
	g.GrantID = strings.TrimSpace(g.GrantID)
	g.SpaceID = strings.TrimSpace(g.SpaceID)
	g.GranteeSubjectID = strings.TrimSpace(g.GranteeSubjectID)
	if g.GrantID == "" || g.SpaceID == "" || g.GranteeSubjectID == "" {
		return ErrInvalidRequest
	}
	g = cloneGrant(g)

	s.mu.Lock()
	defer s.mu.Unlock()
	gk := grantKey(g.CustomerTenantID, g.GrantID)
	s.grants[gk] = g

	ik := indexKey(g.CustomerTenantID, g.SpaceID, g.GranteeSubjectID)
	ids := s.index[ik]
	if !containsExact(ids, g.GrantID) {
		s.index[ik] = append(ids, g.GrantID)
	}
	return nil
}

func (s *MemoryStore) GetGrant(_ context.Context, customerTenantID, grantID string) (InstallerGrant, bool, error) {
	if s == nil {
		return InstallerGrant{}, false, errors.New("spaceguard: nil memory store")
	}
	gid := strings.TrimSpace(grantID)
	if gid == "" {
		return InstallerGrant{}, false, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	g, ok := s.grants[grantKey(customerTenantID, gid)]
	if !ok {
		return InstallerGrant{}, false, nil
	}
	return cloneGrant(g), true, nil
}

func (s *MemoryStore) RevokeGrant(_ context.Context, customerTenantID, grantID string, nowSec int64) (InstallerGrant, error) {
	if s == nil {
		return InstallerGrant{}, errors.New("spaceguard: nil memory store")
	}
	gid := strings.TrimSpace(grantID)
	if gid == "" {
		return InstallerGrant{}, ErrInvalidRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	gk := grantKey(customerTenantID, gid)
	g, ok := s.grants[gk]
	if !ok {
		return InstallerGrant{}, ErrNotFound
	}
	if !g.Revoked {
		g.Revoked = true
		g.RevokedAt = nowSec
		s.grants[gk] = g
	}
	return cloneGrant(g), nil
}

func (s *MemoryStore) FindActiveGrants(_ context.Context, customerTenantID, spaceID, granteeSubjectID string, nowSec int64) ([]InstallerGrant, error) {
	if s == nil {
		return nil, errors.New("spaceguard: nil memory store")
	}
	ct := NormalizeTenant(customerTenantID)
	sp := strings.TrimSpace(spaceID)
	sub := strings.TrimSpace(granteeSubjectID)
	if sp == "" || sub == "" {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.index[indexKey(ct, sp, sub)]
	if len(ids) == 0 {
		return nil, nil
	}
	out := make([]InstallerGrant, 0, len(ids))
	for _, gid := range ids {
		g, ok := s.grants[grantKey(ct, gid)]
		if !ok || g.Revoked || g.ExpiresAt <= nowSec {
			continue
		}
		out = append(out, cloneGrant(g))
	}
	return out, nil
}

type Manager struct {
	store      Store
	defaultTTL time.Duration
	nowFunc    func() time.Time

	grantCreated       atomic.Int64
	grantRevoked       atomic.Int64
	crossTenantAllowed atomic.Int64
	crossTenantDenied  atomic.Int64
}

func NewManager(store Store, defaultTTL time.Duration, nowFunc func() time.Time) *Manager {
	if store == nil {
		store = NewMemoryStore()
	}
	if defaultTTL <= 0 {
		defaultTTL = defaultGrantTTL
	}
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Manager{
		store:      store,
		defaultTTL: defaultTTL,
		nowFunc:    nowFunc,
	}
}

func newGrantID() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "grant_" + hex.EncodeToString(buf[:]), nil
}

func (m *Manager) CreateGrant(ctx context.Context, g InstallerGrant, ttl time.Duration) (InstallerGrant, error) {
	if m == nil || m.store == nil {
		return InstallerGrant{}, errors.New("spaceguard: manager not initialized")
	}
	if strings.TrimSpace(g.CustomerTenantID) == "" ||
		strings.TrimSpace(g.SpaceID) == "" ||
		strings.TrimSpace(g.GranteeSubjectID) == "" {
		return InstallerGrant{}, fmt.Errorf("%w: customerTenantId, spaceId, and granteeSubjectId are required", ErrInvalidRequest)
	}
	scopes := normalizeStringSlice(g.Scopes)
	if len(scopes) == 0 {
		return InstallerGrant{}, fmt.Errorf("%w: at least one scope is required", ErrInvalidRequest)
	}
	g.CustomerTenantID = NormalizeTenant(g.CustomerTenantID)
	g.SpaceID = strings.TrimSpace(g.SpaceID)
	g.GranteeSubjectID = strings.TrimSpace(g.GranteeSubjectID)
	if gt := strings.TrimSpace(g.GranteeTenantID); gt != "" {
		g.GranteeTenantID = NormalizeTenant(gt)
	} else {
		g.GranteeTenantID = ""
	}
	g.Scopes = scopes
	g.AllowedCameraSNs = normalizeStringSlice(g.AllowedCameraSNs)

	if strings.TrimSpace(g.GrantID) == "" {
		id, err := newGrantID()
		if err != nil {
			return InstallerGrant{}, err
		}
		g.GrantID = id
	} else {
		g.GrantID = strings.TrimSpace(g.GrantID)
	}

	if ttl <= 0 {
		ttl = m.defaultTTL
	}
	nowSec := m.nowFunc().Unix()
	ttlSec := int64(ttl.Seconds())
	if ttlSec < 1 {
		ttlSec = 1
	}
	g.CreatedAt = nowSec
	g.ExpiresAt = nowSec + ttlSec
	g.Revoked = false
	g.RevokedAt = 0

	if err := m.store.PutGrant(ctx, g); err != nil {
		return InstallerGrant{}, err
	}
	m.grantCreated.Add(1)
	return cloneGrant(g), nil
}

func (m *Manager) RevokeGrant(ctx context.Context, customerTenantID, grantID string) (InstallerGrant, error) {
	if m == nil || m.store == nil {
		return InstallerGrant{}, errors.New("spaceguard: manager not initialized")
	}
	if strings.TrimSpace(customerTenantID) == "" || strings.TrimSpace(grantID) == "" {
		return InstallerGrant{}, fmt.Errorf("%w: customerTenantId and grantId are required", ErrInvalidRequest)
	}
	g, err := m.store.RevokeGrant(ctx, NormalizeTenant(customerTenantID), strings.TrimSpace(grantID), m.nowFunc().Unix())
	if err != nil {
		return InstallerGrant{}, err
	}
	m.grantRevoked.Add(1)
	return g, nil
}

func (m *Manager) GetGrant(ctx context.Context, customerTenantID, grantID string) (InstallerGrant, bool, error) {
	if m == nil || m.store == nil {
		return InstallerGrant{}, false, errors.New("spaceguard: manager not initialized")
	}
	if strings.TrimSpace(customerTenantID) == "" || strings.TrimSpace(grantID) == "" {
		return InstallerGrant{}, false, nil
	}
	return m.store.GetGrant(ctx, NormalizeTenant(customerTenantID), strings.TrimSpace(grantID))
}

func (m *Manager) Assess(ctx context.Context, check AccessCheck) (AccessAssessment, error) {
	if m == nil || m.store == nil {
		return AccessAssessment{}, errors.New("spaceguard: manager not initialized")
	}
	subT := NormalizeTenant(check.SubjectTenantID)
	rawTarget := strings.TrimSpace(check.TargetTenantID)
	if rawTarget == "" || subT == NormalizeTenant(rawTarget) {
		return AccessAssessment{
			CrossTenant: false,
			GrantValid:  true,
			Reason:      "same_tenant",
		}, nil
	}

	tgtT := NormalizeTenant(rawTarget)
	spaceID := strings.TrimSpace(check.SpaceID)
	subID := strings.TrimSpace(check.SubjectID)
	if spaceID == "" || subID == "" {
		m.crossTenantDenied.Add(1)
		return AccessAssessment{
			CrossTenant: true,
			GrantValid:  false,
			Reason:      "missing_space_or_subject",
		}, nil
	}

	nowSec := m.nowFunc().Unix()
	grants, err := m.store.FindActiveGrants(ctx, tgtT, spaceID, subID, nowSec)
	if err != nil {
		return AccessAssessment{
			CrossTenant: true,
			GrantValid:  false,
			Reason:      "store_error",
		}, err
	}

	reqScope := strings.TrimSpace(check.RequiredScope)
	camSN := strings.TrimSpace(check.CameraSN)

	for _, g := range grants {
		if g.Revoked || g.ExpiresAt <= nowSec {
			continue
		}
		if g.GranteeTenantID != "" && NormalizeTenant(g.GranteeTenantID) != subT {
			continue
		}
		if reqScope != "" && !containsExact(g.Scopes, reqScope) {
			continue
		}
		if len(g.AllowedCameraSNs) > 0 && camSN != "" && !containsExact(g.AllowedCameraSNs, camSN) {
			continue
		}
		m.crossTenantAllowed.Add(1)
		return AccessAssessment{
			CrossTenant:    true,
			GrantValid:     true,
			MatchedGrantID: g.GrantID,
			Reason:         "grant_matched",
		}, nil
	}

	m.crossTenantDenied.Add(1)
	reason := "no_active_grant"
	if len(grants) > 0 {
		reason = "grant_constraint_mismatch"
	}
	return AccessAssessment{
		CrossTenant: true,
		GrantValid:  false,
		Reason:      reason,
	}, nil
}

func (m *Manager) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_spaceguard_ops_total Total space guard grant and cross-tenant assessment operations\n")
	b.WriteString("# TYPE risk_spaceguard_ops_total counter\n")
	if m == nil {
		fmt.Fprintf(&b, "risk_spaceguard_ops_total{op=\"grant_created\"} 0\n")
		fmt.Fprintf(&b, "risk_spaceguard_ops_total{op=\"grant_revoked\"} 0\n")
		fmt.Fprintf(&b, "risk_spaceguard_ops_total{op=\"cross_tenant_allowed\"} 0\n")
		fmt.Fprintf(&b, "risk_spaceguard_ops_total{op=\"cross_tenant_denied\"} 0\n")
		return b.String()
	}
	fmt.Fprintf(&b, "risk_spaceguard_ops_total{op=\"grant_created\"} %d\n", m.grantCreated.Load())
	fmt.Fprintf(&b, "risk_spaceguard_ops_total{op=\"grant_revoked\"} %d\n", m.grantRevoked.Load())
	fmt.Fprintf(&b, "risk_spaceguard_ops_total{op=\"cross_tenant_allowed\"} %d\n", m.crossTenantAllowed.Load())
	fmt.Fprintf(&b, "risk_spaceguard_ops_total{op=\"cross_tenant_denied\"} %d\n", m.crossTenantDenied.Load())
	return b.String()
}
