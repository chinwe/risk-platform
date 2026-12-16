package devicefp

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

var (
	ErrInvalidRequest = errors.New("invalid device fingerprint request")
	ErrNotFound       = errors.New("device profile not found")
)

const (
	WeightPopJKT      = 50.0
	WeightSMBIOS      = 20.0
	WeightDiskSN      = 15.0
	WeightMachineGUID = 15.0
	WeightGPU         = 10.0

	defaultMergeThreshold = 0.70
	defaultForkWindow     = 30 * time.Minute
	defaultCloneTTL       = 30 * time.Minute
	defaultProfileTTL     = 30 * 24 * time.Hour
)

type FingerprintInput struct {
	TenantID         string `json:"tenantId"`
	PopJKT           string `json:"popJkt"`
	SMBIOSHash       string `json:"smbiosHash"`
	DiskSNHash       string `json:"diskSnHash"`
	MachineGUIDHash  string `json:"machineGuidHash"`
	GPUHash          string `json:"gpuHash"`
	MonotonicCounter int64  `json:"monotonicCounter"`
	ObservedAt       int64  `json:"observedAt"`
}

type DeviceProfile struct {
	DeviceID          string `json:"deviceId"`
	TenantID          string `json:"tenantId"`
	PopJKT            string `json:"popJkt"`
	SMBIOSHash        string `json:"smbiosHash"`
	DiskSNHash        string `json:"diskSnHash"`
	MachineGUIDHash   string `json:"machineGuidHash"`
	GPUHash           string `json:"gpuHash"`
	LastCounter       int64  `json:"lastCounter"`
	FirstSeen         int64  `json:"firstSeen"`
	LastSeen          int64  `json:"lastSeen"`
	CloneFlagged      bool   `json:"cloneFlagged"`
	CloneReason       string `json:"cloneReason,omitempty"`
	CloneFlaggedUntil int64  `json:"cloneFlaggedUntil,omitempty"`
}

type ResolveResult struct {
	DeviceID             string  `json:"deviceId"`
	Matched              bool    `json:"matched"`
	Merged               bool    `json:"merged"`
	Similarity           float64 `json:"similarity"`
	HardwareSlotsChanged int     `json:"hardwareSlotsChanged"`
	CloneSuspected       bool    `json:"cloneSuspected"`
	CloneReason          string  `json:"cloneReason,omitempty"`
}

func NormalizeTenant(tenantID string) string {
	t := strings.TrimSpace(tenantID)
	if t == "" {
		return "default"
	}
	return t
}

func normalizeInput(in FingerprintInput) FingerprintInput {
	in.TenantID = NormalizeTenant(in.TenantID)
	in.PopJKT = strings.TrimSpace(in.PopJKT)
	in.SMBIOSHash = strings.TrimSpace(in.SMBIOSHash)
	in.DiskSNHash = strings.TrimSpace(in.DiskSNHash)
	in.MachineGUIDHash = strings.TrimSpace(in.MachineGUIDHash)
	in.GPUHash = strings.TrimSpace(in.GPUHash)
	return in
}

func hasAnySlot(in FingerprintInput) bool {
	return in.PopJKT != "" ||
		in.SMBIOSHash != "" ||
		in.DiskSNHash != "" ||
		in.MachineGUIDHash != "" ||
		in.GPUHash != ""
}

func profileToInput(p DeviceProfile) FingerprintInput {
	return FingerprintInput{
		TenantID:         p.TenantID,
		PopJKT:           p.PopJKT,
		SMBIOSHash:       p.SMBIOSHash,
		DiskSNHash:       p.DiskSNHash,
		MachineGUIDHash:  p.MachineGUIDHash,
		GPUHash:          p.GPUHash,
		MonotonicCounter: p.LastCounter,
		ObservedAt:       p.LastSeen,
	}
}

func ScoreSimilarity(a, b FingerprintInput) (similarity float64, hwSlotsChanged int) {
	slots := []struct {
		va     string
		vb     string
		weight float64
		coreHW bool
	}{
		{strings.TrimSpace(a.PopJKT), strings.TrimSpace(b.PopJKT), WeightPopJKT, false},
		{strings.TrimSpace(a.SMBIOSHash), strings.TrimSpace(b.SMBIOSHash), WeightSMBIOS, true},
		{strings.TrimSpace(a.DiskSNHash), strings.TrimSpace(b.DiskSNHash), WeightDiskSN, true},
		{strings.TrimSpace(a.MachineGUIDHash), strings.TrimSpace(b.MachineGUIDHash), WeightMachineGUID, true},
		{strings.TrimSpace(a.GPUHash), strings.TrimSpace(b.GPUHash), WeightGPU, false},
	}

	var matchedWeight, totalWeight float64
	for _, s := range slots {
		if s.va != "" || s.vb != "" {
			totalWeight += s.weight
			if s.va != "" && s.va == s.vb {
				matchedWeight += s.weight
			}
		}
		if s.coreHW && s.va != "" && s.vb != "" && s.va != s.vb {
			hwSlotsChanged++
		}
	}
	if totalWeight == 0 {
		return 0, 0
	}
	return matchedWeight / totalWeight, hwSlotsChanged
}

type Store interface {
	FindCandidates(ctx context.Context, tenantID string, in FingerprintInput) ([]DeviceProfile, error)
	UpsertProfile(ctx context.Context, p DeviceProfile) error
	GetProfile(ctx context.Context, tenantID, deviceID string) (DeviceProfile, bool, error)
}

type MemoryStore struct {
	mu       sync.RWMutex
	profiles map[string]DeviceProfile
	slotIdx  map[string]string
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		profiles: make(map[string]DeviceProfile),
		slotIdx:  make(map[string]string),
	}
}

func memProfileKey(tenantID, deviceID string) string {
	return NormalizeTenant(tenantID) + "|" + strings.TrimSpace(deviceID)
}

func memSlotKey(tenantID, slot, val string) string {
	return NormalizeTenant(tenantID) + "|" + slot + "|" + strings.TrimSpace(val)
}

func (s *MemoryStore) FindCandidates(_ context.Context, tenantID string, in FingerprintInput) ([]DeviceProfile, error) {
	t := NormalizeTenant(tenantID)
	in = normalizeInput(in)

	s.mu.RLock()
	defer s.mu.RUnlock()

	seen := make(map[string]struct{})
	var out []DeviceProfile
	lookups := []struct {
		slot string
		val  string
	}{
		{"pop", in.PopJKT},
		{"smbios", in.SMBIOSHash},
		{"disk", in.DiskSNHash},
		{"mguid", in.MachineGUIDHash},
	}
	for _, l := range lookups {
		if l.val == "" {
			continue
		}
		if devID, ok := s.slotIdx[memSlotKey(t, l.slot, l.val)]; ok {
			if _, dup := seen[devID]; dup {
				continue
			}
			if p, exists := s.profiles[memProfileKey(t, devID)]; exists {
				seen[devID] = struct{}{}
				out = append(out, p)
			}
		}
	}
	return out, nil
}

func (s *MemoryStore) UpsertProfile(_ context.Context, p DeviceProfile) error {
	p.TenantID = NormalizeTenant(p.TenantID)
	p.DeviceID = strings.TrimSpace(p.DeviceID)
	if p.DeviceID == "" {
		return ErrInvalidRequest
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.profiles[memProfileKey(p.TenantID, p.DeviceID)] = p
	indexSlots := []struct {
		slot string
		val  string
	}{
		{"pop", strings.TrimSpace(p.PopJKT)},
		{"smbios", strings.TrimSpace(p.SMBIOSHash)},
		{"disk", strings.TrimSpace(p.DiskSNHash)},
		{"mguid", strings.TrimSpace(p.MachineGUIDHash)},
	}
	for _, idx := range indexSlots {
		if idx.val != "" {
			s.slotIdx[memSlotKey(p.TenantID, idx.slot, idx.val)] = p.DeviceID
		}
	}
	return nil
}

func (s *MemoryStore) GetProfile(_ context.Context, tenantID, deviceID string) (DeviceProfile, bool, error) {
	devID := strings.TrimSpace(deviceID)
	if devID == "" {
		return DeviceProfile{}, false, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.profiles[memProfileKey(tenantID, devID)]
	return p, ok, nil
}

type Config struct {
	Store          Store
	MergeThreshold float64
	ForkWindow     time.Duration
	CloneTTL       time.Duration
	NowFunc        func() time.Time
}

type Manager struct {
	Store          Store
	MergeThreshold float64
	ForkWindow     time.Duration
	CloneTTL       time.Duration
	NowFunc        func() time.Time

	opCreated             atomic.Int64
	opMatched             atomic.Int64
	opMerged              atomic.Int64
	opCloneCounterRoll    atomic.Int64
	opCloneHardwareFork   atomic.Int64
	opAssessedClone       atomic.Int64
}

func NewManager(cfg Config) *Manager {
	store := cfg.Store
	if store == nil {
		store = NewMemoryStore()
	}
	threshold := cfg.MergeThreshold
	if threshold <= 0 || threshold > 1 {
		threshold = defaultMergeThreshold
	}
	forkWindow := cfg.ForkWindow
	if forkWindow <= 0 {
		forkWindow = defaultForkWindow
	}
	cloneTTL := cfg.CloneTTL
	if cloneTTL <= 0 {
		cloneTTL = defaultCloneTTL
	}
	nowFunc := cfg.NowFunc
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &Manager{
		Store:          store,
		MergeThreshold: threshold,
		ForkWindow:     forkWindow,
		CloneTTL:       cloneTTL,
		NowFunc:        nowFunc,
	}
}

func (m *Manager) effectiveThreshold() float64 {
	if m.MergeThreshold <= 0 || m.MergeThreshold > 1 {
		return defaultMergeThreshold
	}
	return m.MergeThreshold
}

func (m *Manager) effectiveForkWindow() time.Duration {
	if m.ForkWindow <= 0 {
		return defaultForkWindow
	}
	return m.ForkWindow
}

func (m *Manager) effectiveCloneTTL() time.Duration {
	if m.CloneTTL <= 0 {
		return defaultCloneTTL
	}
	return m.CloneTTL
}

func (m *Manager) now() time.Time {
	if m.NowFunc == nil {
		return time.Now()
	}
	return m.NowFunc()
}

func newDeviceID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "dev_" + hex.EncodeToString(b[:]), nil
}

func selectBestCandidate(candidates []DeviceProfile, in FingerprintInput) (best DeviceProfile, exactPop bool, sim float64, hwChanged int, found bool) {
	if len(candidates) == 0 {
		return DeviceProfile{}, false, 0, 0, false
	}
	var bestPop *DeviceProfile
	var bestPopSim float64
	var bestPopHW int

	var bestAny *DeviceProfile
	var bestAnySim float64
	var bestAnyHW int

	for i := range candidates {
		c := candidates[i]
		s, hw := ScoreSimilarity(profileToInput(c), in)
		if in.PopJKT != "" && c.PopJKT == in.PopJKT {
			if bestPop == nil || s > bestPopSim {
				cp := c
				bestPop = &cp
				bestPopSim = s
				bestPopHW = hw
			}
		}
		if bestAny == nil || s > bestAnySim {
			cp := c
			bestAny = &cp
			bestAnySim = s
			bestAnyHW = hw
		}
	}
	if bestPop != nil {
		return *bestPop, true, bestPopSim, bestPopHW, true
	}
	if bestAny != nil {
		return *bestAny, false, bestAnySim, bestAnyHW, true
	}
	return DeviceProfile{}, false, 0, 0, false
}

func (m *Manager) IngestAndResolve(ctx context.Context, in FingerprintInput) (ResolveResult, error) {
	if m == nil || m.Store == nil {
		return ResolveResult{}, ErrInvalidRequest
	}
	in = normalizeInput(in)
	if !hasAnySlot(in) {
		return ResolveResult{}, ErrInvalidRequest
	}
	nowSec := in.ObservedAt
	if nowSec <= 0 {
		nowSec = m.now().Unix()
	}

	candidates, err := m.Store.FindCandidates(ctx, in.TenantID, in)
	if err != nil {
		return ResolveResult{}, err
	}

	cand, exactPop, sim, hwChanged, found := selectBestCandidate(candidates, in)
	threshold := m.effectiveThreshold()
	forkWindowSec := int64(m.effectiveForkWindow().Seconds())
	cloneTTLSec := int64(m.effectiveCloneTTL().Seconds())

	if found && exactPop {
		counterRollback := cand.LastCounter > 0 && in.MonotonicCounter > 0 && in.MonotonicCounter < cand.LastCounter
		hardwareFork := hwChanged >= 2 && (nowSec-cand.LastSeen) <= forkWindowSec
		if counterRollback || hardwareFork {
			reason := "hardware_fork"
			if counterRollback {
				reason = "counter_rollback"
				m.opCloneCounterRoll.Add(1)
			} else {
				m.opCloneHardwareFork.Add(1)
			}
			cand.CloneFlagged = true
			cand.CloneReason = reason
			cand.CloneFlaggedUntil = nowSec + cloneTTLSec
			cand.LastSeen = nowSec
			if err := m.Store.UpsertProfile(ctx, cand); err != nil {
				return ResolveResult{}, err
			}
			return ResolveResult{
				DeviceID:             cand.DeviceID,
				Matched:              true,
				Similarity:           sim,
				HardwareSlotsChanged: hwChanged,
				CloneSuspected:       true,
				CloneReason:          reason,
			}, nil
		}

		if sim >= threshold {
			mergeSlots(&cand, in)
			if in.MonotonicCounter > cand.LastCounter {
				cand.LastCounter = in.MonotonicCounter
			}
			cand.LastSeen = nowSec
			if err := m.Store.UpsertProfile(ctx, cand); err != nil {
				return ResolveResult{}, err
			}
			if hwChanged > 0 {
				m.opMerged.Add(1)
			} else {
				m.opMatched.Add(1)
			}
			cloneActive := cand.CloneFlagged && cand.CloneFlaggedUntil > nowSec
			cloneReason := ""
			if cloneActive {
				cloneReason = cand.CloneReason
			}
			return ResolveResult{
				DeviceID:             cand.DeviceID,
				Matched:              true,
				Merged:               hwChanged > 0,
				Similarity:           sim,
				HardwareSlotsChanged: hwChanged,
				CloneSuspected:       cloneActive,
				CloneReason:          cloneReason,
			}, nil
		}
	} else if found && sim >= threshold {
		mergeSlots(&cand, in)
		if cand.PopJKT == "" && in.PopJKT != "" {
			cand.PopJKT = in.PopJKT
		}
		if in.MonotonicCounter > cand.LastCounter {
			cand.LastCounter = in.MonotonicCounter
		}
		cand.LastSeen = nowSec
		if err := m.Store.UpsertProfile(ctx, cand); err != nil {
			return ResolveResult{}, err
		}
		if hwChanged > 0 {
			m.opMerged.Add(1)
		} else {
			m.opMatched.Add(1)
		}
		cloneActive := cand.CloneFlagged && cand.CloneFlaggedUntil > nowSec
		cloneReason := ""
		if cloneActive {
			cloneReason = cand.CloneReason
		}
		return ResolveResult{
			DeviceID:             cand.DeviceID,
			Matched:              true,
			Merged:               hwChanged > 0,
			Similarity:           sim,
			HardwareSlotsChanged: hwChanged,
			CloneSuspected:       cloneActive,
			CloneReason:          cloneReason,
		}, nil
	}

	devID, err := newDeviceID()
	if err != nil {
		return ResolveResult{}, err
	}
	prof := DeviceProfile{
		DeviceID:        devID,
		TenantID:        in.TenantID,
		PopJKT:          in.PopJKT,
		SMBIOSHash:      in.SMBIOSHash,
		DiskSNHash:      in.DiskSNHash,
		MachineGUIDHash: in.MachineGUIDHash,
		GPUHash:         in.GPUHash,
		LastCounter:     in.MonotonicCounter,
		FirstSeen:       nowSec,
		LastSeen:        nowSec,
	}
	if err := m.Store.UpsertProfile(ctx, prof); err != nil {
		return ResolveResult{}, err
	}
	m.opCreated.Add(1)
	return ResolveResult{
		DeviceID:   devID,
		Matched:    false,
		Similarity: 1.0,
	}, nil
}

func mergeSlots(cand *DeviceProfile, in FingerprintInput) {
	if in.SMBIOSHash != "" {
		cand.SMBIOSHash = in.SMBIOSHash
	}
	if in.DiskSNHash != "" {
		cand.DiskSNHash = in.DiskSNHash
	}
	if in.MachineGUIDHash != "" {
		cand.MachineGUIDHash = in.MachineGUIDHash
	}
	if in.GPUHash != "" {
		cand.GPUHash = in.GPUHash
	}
}

func (m *Manager) Assess(ctx context.Context, tenantID, deviceID string, in *FingerprintInput) (cloneSuspected bool, similarity float64, resolvedID string, err error) {
	if m == nil || m.Store == nil {
		return false, 1.0, "", nil
	}
	tenant := NormalizeTenant(tenantID)
	devID := strings.TrimSpace(deviceID)
	similarity = 1.0
	nowSec := m.now().Unix()
	if in != nil && in.ObservedAt > 0 {
		nowSec = in.ObservedAt
	}
	forkWindowSec := int64(m.effectiveForkWindow().Seconds())

	if devID != "" {
		p, ok, getErr := m.Store.GetProfile(ctx, tenant, devID)
		if getErr != nil {
			return false, 1.0, "", getErr
		}
		if ok {
			resolvedID = p.DeviceID
			if p.CloneFlagged && p.CloneFlaggedUntil > nowSec {
				cloneSuspected = true
			}
			if in != nil {
				norm := normalizeInput(*in)
				sim, hwChanged := ScoreSimilarity(profileToInput(p), norm)
				similarity = sim
				if p.LastCounter > 0 && norm.MonotonicCounter > 0 && norm.MonotonicCounter < p.LastCounter {
					cloneSuspected = true
				}
				if p.PopJKT != "" && norm.PopJKT == p.PopJKT && hwChanged >= 2 && (nowSec-p.LastSeen) <= forkWindowSec {
					cloneSuspected = true
				}
			}
		}
	}

	if in != nil && resolvedID == "" {
		norm := normalizeInput(*in)
		if hasAnySlot(norm) {
			candidates, findErr := m.Store.FindCandidates(ctx, tenant, norm)
			if findErr != nil {
				return false, 1.0, "", findErr
			}
			cand, exactPop, sim, hwChanged, found := selectBestCandidate(candidates, norm)
			if found {
				resolvedID = cand.DeviceID
				similarity = sim
				if cand.CloneFlagged && cand.CloneFlaggedUntil > nowSec {
					cloneSuspected = true
				}
				if exactPop {
					if cand.LastCounter > 0 && norm.MonotonicCounter > 0 && norm.MonotonicCounter < cand.LastCounter {
						cloneSuspected = true
					}
					if hwChanged >= 2 && (nowSec-cand.LastSeen) <= forkWindowSec {
						cloneSuspected = true
					}
				}
			}
		}
	}

	if cloneSuspected {
		m.opAssessedClone.Add(1)
	}
	return cloneSuspected, similarity, resolvedID, nil
}

func (m *Manager) GetProfile(ctx context.Context, tenantID, deviceID string) (DeviceProfile, bool, error) {
	if m == nil || m.Store == nil {
		return DeviceProfile{}, false, ErrNotFound
	}
	return m.Store.GetProfile(ctx, NormalizeTenant(tenantID), strings.TrimSpace(deviceID))
}

func (m *Manager) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_devicefp_ops_total Total device fingerprint resolution and clone detection operations\n")
	b.WriteString("# TYPE risk_devicefp_ops_total counter\n")
	fmt.Fprintf(&b, "risk_devicefp_ops_total{op=\"created\"} %d\n", m.opCreated.Load())
	fmt.Fprintf(&b, "risk_devicefp_ops_total{op=\"matched\"} %d\n", m.opMatched.Load())
	fmt.Fprintf(&b, "risk_devicefp_ops_total{op=\"merged\"} %d\n", m.opMerged.Load())
	fmt.Fprintf(&b, "risk_devicefp_ops_total{op=\"clone_counter_rollback\"} %d\n", m.opCloneCounterRoll.Load())
	fmt.Fprintf(&b, "risk_devicefp_ops_total{op=\"clone_hardware_fork\"} %d\n", m.opCloneHardwareFork.Load())
	fmt.Fprintf(&b, "risk_devicefp_ops_total{op=\"assessed_clone\"} %d\n", m.opAssessedClone.Load())
	return b.String()
}
