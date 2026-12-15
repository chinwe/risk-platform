package ssf

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type SignalLevel string

const (
	SignalNone            SignalLevel = "none"
	SignalCAEPChallenge   SignalLevel = "caep_challenge"
	SignalRISCCompromised SignalLevel = "risc_compromised"
)

func (l SignalLevel) Rank() int {
	switch l {
	case SignalRISCCompromised:
		return 2
	case SignalCAEPChallenge:
		return 1
	default:
		return 0
	}
}

func SignalLevelFromRank(rank int64) SignalLevel {
	switch {
	case rank >= 2:
		return SignalRISCCompromised
	case rank == 1:
		return SignalCAEPChallenge
	default:
		return SignalNone
	}
}

func ClassifySignalLevel(eventType string) SignalLevel {
	switch eventType {
	case EventAccountCompromised, EventAccountCredChangeRequired:
		return SignalRISCCompromised
	case EventSessionRevoked, EventCredentialChange, EventTokenClaimsChange,
		EventAssuranceLevelChange, EventDeviceComplianceChange:
		return SignalCAEPChallenge
	default:
		return SignalNone
	}
}

type SignalStore interface {
	SetSignal(ctx context.Context, tenantID, subjectID string, level SignalLevel, ttlSec int64, nowSec int64) error
	GetSignal(ctx context.Context, tenantID, subjectID string, nowSec int64) (SignalLevel, error)
}

type signalEntry struct {
	level     SignalLevel
	expireSec int64
}

type MemorySignalStore struct {
	mu      sync.RWMutex
	entries map[string]signalEntry
}

func NewMemorySignalStore() *MemorySignalStore {
	return &MemorySignalStore{
		entries: make(map[string]signalEntry),
	}
}

func normalizeTenant(tenantID string) string {
	if t := strings.TrimSpace(tenantID); t != "" {
		return t
	}
	return "default"
}

func (s *MemorySignalStore) SetSignal(_ context.Context, tenantID, subjectID string, level SignalLevel, ttlSec int64, nowSec int64) error {
	subj := strings.TrimSpace(subjectID)
	if subj == "" || level == SignalNone || ttlSec <= 0 {
		return nil
	}
	if nowSec <= 0 {
		nowSec = time.Now().Unix()
	}
	key := normalizeTenant(tenantID) + "|" + subj
	exp := nowSec + ttlSec

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.entries[key]; ok && existing.expireSec > nowSec {
		if existing.level.Rank() > level.Rank() {
			level = existing.level
		}
		if existing.expireSec > exp {
			exp = existing.expireSec
		}
	}
	s.entries[key] = signalEntry{level: level, expireSec: exp}
	return nil
}

func (s *MemorySignalStore) GetSignal(_ context.Context, tenantID, subjectID string, nowSec int64) (SignalLevel, error) {
	subj := strings.TrimSpace(subjectID)
	if subj == "" {
		return SignalNone, nil
	}
	if nowSec <= 0 {
		nowSec = time.Now().Unix()
	}
	key := normalizeTenant(tenantID) + "|" + subj

	s.mu.RLock()
	entry, ok := s.entries[key]
	s.mu.RUnlock()
	if !ok {
		return SignalNone, nil
	}
	if entry.expireSec <= nowSec {
		s.mu.Lock()
		if cur, exists := s.entries[key]; exists && cur.expireSec <= nowSec {
			delete(s.entries, key)
		}
		s.mu.Unlock()
		return SignalNone, nil
	}
	return entry.level, nil
}

type CacheInvalidator interface {
	Invalidate(tenantID, subjectID, eventType string)
}

var ssfInvalidatedEvents = []string{
	"session.refresh",
	"auth.login",
	"device.provision",
}

type SignalStoreSink struct {
	Store           SignalStore
	DefaultTenantID string
	TTLSec          int64
	Invalidator     CacheInvalidator
	NowFunc         func() time.Time
}

func (s *SignalStoreSink) Emit(ctx context.Context, action RevocationAction) error {
	if s == nil || s.Store == nil {
		return nil
	}
	level := ClassifySignalLevel(action.EventType)
	if level == SignalNone {
		return nil
	}
	subjectID := action.Subject.CanonicalSubjectID()
	if subjectID == "" {
		return nil
	}
	tenantID := strings.TrimSpace(action.Subject.TenantID)
	if tenantID == "" {
		tenantID = strings.TrimSpace(s.DefaultTenantID)
	}
	if tenantID == "" {
		tenantID = "default"
	}
	ttlSec := s.TTLSec
	if ttlSec <= 0 {
		ttlSec = 1800
	}
	var nowSec int64
	if s.NowFunc != nil {
		nowSec = s.NowFunc().Unix()
	} else if action.ReceivedAt > 0 {
		nowSec = action.ReceivedAt
	} else {
		nowSec = time.Now().Unix()
	}
	if err := s.Store.SetSignal(ctx, tenantID, subjectID, level, ttlSec, nowSec); err != nil {
		return err
	}
	if s.Invalidator != nil {
		for _, ev := range ssfInvalidatedEvents {
			s.Invalidator.Invalidate(tenantID, subjectID, ev)
		}
	}
	return nil
}

type RevocationEvent struct {
	EventID    string `json:"eventId"`
	EventType  string `json:"eventType"`
	Action     string `json:"action"`
	Issuer     string `json:"issuer"`
	TenantID   string `json:"tenantId"`
	SubjectID  string `json:"subjectId"`
	SessionID  string `json:"sessionId,omitempty"`
	Reason     string `json:"reason,omitempty"`
	ReceivedAt int64  `json:"receivedAt"`
}

type EventPublisher interface {
	Publish(ctx context.Context, partitionKey string, ev RevocationEvent) error
}

type eventBusItem struct {
	partitionKey string
	event        RevocationEvent
}

type AsyncEventBusSink struct {
	publisher     EventPublisher
	defaultTenant string
	ch            chan eventBusItem

	mu     sync.RWMutex
	closed bool
	wg     sync.WaitGroup

	published atomic.Int64
	dropped   atomic.Int64
	errors    atomic.Int64
}

func NewAsyncEventBusSink(publisher EventPublisher, bufferSize int) *AsyncEventBusSink {
	if bufferSize <= 0 {
		bufferSize = 1024
	}
	s := &AsyncEventBusSink{
		publisher:     publisher,
		defaultTenant: "default",
		ch:            make(chan eventBusItem, bufferSize),
	}
	s.wg.Add(1)
	go s.run()
	return s
}

func (s *AsyncEventBusSink) run() {
	defer s.wg.Done()
	for item := range s.ch {
		if s.publisher == nil {
			s.published.Add(1)
			continue
		}
		pubCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.publisher.Publish(pubCtx, item.partitionKey, item.event)
		cancel()
		if err != nil {
			s.errors.Add(1)
		} else {
			s.published.Add(1)
		}
	}
}

func (s *AsyncEventBusSink) Emit(_ context.Context, action RevocationAction) error {
	if s == nil {
		return nil
	}
	tenantID := strings.TrimSpace(action.Subject.TenantID)
	if tenantID == "" {
		tenantID = s.defaultTenant
	}
	subjectID := action.Subject.CanonicalSubjectID()
	ev := RevocationEvent{
		EventID:    action.JTI,
		EventType:  action.EventType,
		Action:     string(action.Action),
		Issuer:     action.Issuer,
		TenantID:   tenantID,
		SubjectID:  subjectID,
		SessionID:  action.Subject.SessionID,
		Reason:     action.Reason,
		ReceivedAt: action.ReceivedAt,
	}
	partKey := tenantID + ":" + subjectID

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		s.dropped.Add(1)
		return nil
	}
	select {
	case s.ch <- eventBusItem{partitionKey: partKey, event: ev}:
	default:
		s.dropped.Add(1)
	}
	s.mu.RUnlock()
	return nil
}

func (s *AsyncEventBusSink) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *AsyncEventBusSink) PrometheusMetrics() string {
	var b strings.Builder
	b.WriteString("# HELP risk_ssf_eventbus_total Total SSF revocation events handled by async event bus\n")
	b.WriteString("# TYPE risk_ssf_eventbus_total counter\n")
	fmt.Fprintf(&b, "risk_ssf_eventbus_total{outcome=\"published\"} %d\n", s.published.Load())
	fmt.Fprintf(&b, "risk_ssf_eventbus_total{outcome=\"dropped\"} %d\n", s.dropped.Load())
	fmt.Fprintf(&b, "risk_ssf_eventbus_total{outcome=\"error\"} %d\n", s.errors.Load())
	return b.String()
}

type MultiActionSink []ActionSink

func (m MultiActionSink) Emit(ctx context.Context, action RevocationAction) error {
	for _, sink := range m {
		if sink == nil {
			continue
		}
		if err := sink.Emit(ctx, action); err != nil {
			return err
		}
	}
	return nil
}
