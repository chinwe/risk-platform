package feature

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLookupWindowSpecAndKey(t *testing.T) {
	cases := []struct {
		eventType string
		want      WindowSpec
	}{
		{"auth.login", WindowSpec{FeatureKey: "login_fail_cnt_uid", BucketSec: 10, WindowSec: 300}},
		{"sms.send", WindowSpec{FeatureKey: "sms_send_cnt_phone", BucketSec: 10, WindowSec: 3600}},
		{"auth.sms_send", WindowSpec{FeatureKey: "sms_send_cnt_phone", BucketSec: 10, WindowSec: 3600}},
		{"video.play", WindowSpec{FeatureKey: "ticket_issue_cnt_uid", BucketSec: 10, WindowSec: 3600}},
		{"agent.tool_call", WindowSpec{FeatureKey: "agent_tool_call_cnt_1m", BucketSec: 10, WindowSec: 60}},
		{"device.credential_auth", WindowSpec{FeatureKey: "dev_cred_fail_sn", BucketSec: 10, WindowSec: 600}},
		{"device.provision", WindowSpec{FeatureKey: "dev_bind_attempt_cnt_uid", BucketSec: 10, WindowSec: 600}},
		{"unknown.event", WindowSpec{FeatureKey: "deny_cnt_uid", BucketSec: 10, WindowSec: 300}},
	}
	for _, tc := range cases {
		got := LookupWindowSpec(tc.eventType)
		if got != tc.want {
			t.Fatalf("LookupWindowSpec(%q) = %+v, want %+v", tc.eventType, got, tc.want)
		}
	}
	if key := WindowKey("t_A", "u_1", "agent_tool_call_cnt_1m"); key != "risk:win:t_A:u_1:agent_tool_call_cnt_1m" {
		t.Fatalf("unexpected window key: %q", key)
	}
}

func TestValidateIngestEvent(t *testing.T) {
	valid, err := ValidateIngestEvent(IngestEvent{
		EventID:   " ev_1 ",
		TenantID:  " t_A ",
		SubjectID: " u_1 ",
		EventType: " agent.tool_call ",
	})
	if err != nil {
		t.Fatalf("expected valid event, got %v", err)
	}
	if valid.EventID != "ev_1" || valid.TenantID != "t_A" || valid.SubjectID != "u_1" || valid.EventType != "agent.tool_call" || valid.Delta != 1 {
		t.Fatalf("unexpected normalized event: %+v", valid)
	}

	invalidCases := []struct {
		name string
		ev   IngestEvent
	}{
		{"missing eventId", IngestEvent{TenantID: "t_A", SubjectID: "u_1", EventType: "auth.login"}},
		{"missing tenantId", IngestEvent{EventID: "e1", SubjectID: "u_1", EventType: "auth.login"}},
		{"missing subjectId", IngestEvent{EventID: "e1", TenantID: "t_A", EventType: "auth.login"}},
		{"missing eventType", IngestEvent{EventID: "e1", TenantID: "t_A", SubjectID: "u_1"}},
		{"colon in tenantId", IngestEvent{EventID: "e1", TenantID: "t:A", SubjectID: "u_1", EventType: "auth.login"}},
		{"colon in subjectId", IngestEvent{EventID: "e1", TenantID: "t_A", SubjectID: "u:1", EventType: "auth.login"}},
		{"space in tenantId", IngestEvent{EventID: "e1", TenantID: "t A", SubjectID: "u_1", EventType: "auth.login"}},
		{"tab in subjectId", IngestEvent{EventID: "e1", TenantID: "t_A", SubjectID: "u\t1", EventType: "auth.login"}},
		{"negative delta", IngestEvent{EventID: "e1", TenantID: "t_A", SubjectID: "u_1", EventType: "auth.login", Delta: -1}},
		{"delta above max", IngestEvent{EventID: "e1", TenantID: "t_A", SubjectID: "u_1", EventType: "auth.login", Delta: 1001}},
		{"negative occurredAt", IngestEvent{EventID: "e1", TenantID: "t_A", SubjectID: "u_1", EventType: "auth.login", OccurredAt: -5}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ValidateIngestEvent(tc.ev); !errors.Is(err, ErrInvalidEvent) {
				t.Fatalf("expected ErrInvalidEvent, got %v", err)
			}
		})
	}
}

func TestMemoryWindowStoreBucketsAndExpiry(t *testing.T) {
	store := NewMemoryWindowStore()
	spec := LookupWindowSpec("agent.tool_call")
	key := WindowKey("t_A", "u_1", spec.FeatureKey)

	c1, err := store.Increment(context.Background(), key, spec, 1004, 10)
	if err != nil || c1 != 10 {
		t.Fatalf("expected 10, got %d err=%v", c1, err)
	}
	c2, err := store.Increment(context.Background(), key, spec, 1025, 15)
	if err != nil || c2 != 25 {
		t.Fatalf("expected 25, got %d err=%v", c2, err)
	}
	if got := store.Count(key, spec, 1059); got != 25 {
		t.Fatalf("expected 25 before expiry, got %d", got)
	}
	// At t=1060, curBucket=1060, minBucket=1000 so bucket 1000 expires (b <= minBucket).
	if got := store.Count(key, spec, 1060); got != 15 {
		t.Fatalf("expected 15 after bucket 1000 expires, got %d", got)
	}
	// At t=1080, curBucket=1080, minBucket=1020 so bucket 1020 expires.
	if got := store.Count(key, spec, 1080); got != 0 {
		t.Fatalf("expected 0 after all buckets expire, got %d", got)
	}
}

type recordingInvalidator struct {
	mu    sync.Mutex
	calls []string
}

func (r *recordingInvalidator) Invalidate(tenantID, subjectID, eventType string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, tenantID+"|"+subjectID+"|"+eventType)
}

func TestIngestorIdempotencyTTLExpiryAndCapEviction(t *testing.T) {
	now := time.Unix(1700000000, 0)
	store := NewMemoryWindowStore()
	inv := &recordingInvalidator{}
	ing := NewIngestor(IngestorConfig{
		Backend:            store,
		Invalidator:        inv,
		IdempotencyTTL:     5 * time.Second,
		MaxIdempotencyKeys: 2,
		NowFunc:            func() time.Time { return now },
	})

	ev := IngestEvent{
		EventID:   "ev_1",
		TenantID:  "t_A",
		SubjectID: "u_1",
		EventType: "agent.tool_call",
		Delta:     25,
	}
	res1, err := ing.Ingest(context.Background(), ev)
	if err != nil {
		t.Fatalf("first ingest failed: %v", err)
	}
	if res1.CurrentCount != 25 || res1.Duplicate || res1.FeatureKey != "agent_tool_call_cnt_1m" || res1.WindowSec != 60 {
		t.Fatalf("unexpected first result: %+v", res1)
	}

	res2, err := ing.Ingest(context.Background(), ev)
	if err != nil {
		t.Fatalf("duplicate ingest failed: %v", err)
	}
	if !res2.Duplicate || res2.CurrentCount != 25 {
		t.Fatalf("expected duplicate with count=25, got %+v", res2)
	}
	if len(inv.calls) != 1 {
		t.Fatalf("expected 1 invalidation call, got %d", len(inv.calls))
	}

	// Advance past idempotency TTL; same eventId should be accepted again.
	now = now.Add(6 * time.Second)
	res3, err := ing.Ingest(context.Background(), ev)
	if err != nil {
		t.Fatalf("post-TTL ingest failed: %v", err)
	}
	if res3.Duplicate || res3.CurrentCount != 50 {
		t.Fatalf("expected post-TTL non-duplicate with count=50, got %+v", res3)
	}

	// Fill cap=2 with ev_2 and ev_3; ev_1 should be evicted as oldest.
	if _, err := ing.Ingest(context.Background(), IngestEvent{EventID: "ev_2", TenantID: "t_A", SubjectID: "u_1", EventType: "agent.tool_call", Delta: 1}); err != nil {
		t.Fatalf("ev_2 failed: %v", err)
	}
	if _, err := ing.Ingest(context.Background(), IngestEvent{EventID: "ev_3", TenantID: "t_A", SubjectID: "u_1", EventType: "agent.tool_call", Delta: 1}); err != nil {
		t.Fatalf("ev_3 failed: %v", err)
	}
	res4, err := ing.Ingest(context.Background(), ev)
	if err != nil {
		t.Fatalf("ev_1 after cap eviction failed: %v", err)
	}
	if res4.Duplicate {
		t.Fatalf("expected ev_1 to be evicted when idempotency cap was exceeded")
	}

	metrics := ing.PrometheusMetrics()
	for _, want := range []string{
		`risk_event_ingest_total{outcome="accepted"} 5`,
		`risk_event_ingest_total{outcome="duplicate"} 1`,
		`risk_event_ingest_duration_seconds_count 5`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("missing %q in metrics:\n%s", want, metrics)
		}
	}
}

type blockingBackend struct {
	started chan struct{}
	release chan struct{}
}

func (b *blockingBackend) Increment(ctx context.Context, _ string, _ WindowSpec, _ int64, delta int64) (int64, error) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	select {
	case <-b.release:
		return delta, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func TestIngestorBackpressureSaturation(t *testing.T) {
	backend := &blockingBackend{
		started: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	ing := NewIngestor(IngestorConfig{
		Backend:      backend,
		MaxInFlight:  1,
		WriteTimeout: 2 * time.Second,
	})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = ing.Ingest(context.Background(), IngestEvent{
			EventID:   "ev_slow",
			TenantID:  "t_A",
			SubjectID: "u_1",
			EventType: "auth.login",
		})
	}()

	<-backend.started

	_, err := ing.Ingest(context.Background(), IngestEvent{
		EventID:   "ev_fast",
		TenantID:  "t_A",
		SubjectID: "u_1",
		EventType: "auth.login",
	})
	if !errors.Is(err, ErrIngestSaturated) {
		t.Fatalf("expected ErrIngestSaturated, got %v", err)
	}

	close(backend.release)
	wg.Wait()

	metrics := ing.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_event_ingest_total{outcome="saturated"} 1`) {
		t.Fatalf("expected saturated=1 in metrics:\n%s", metrics)
	}
}

type flakyBackend struct {
	calls atomic.Int64
}

func (f *flakyBackend) Increment(_ context.Context, _ string, _ WindowSpec, _ int64, delta int64) (int64, error) {
	if f.calls.Add(1) == 1 {
		return 0, errors.New("temporary redis outage")
	}
	return delta, nil
}

func TestIngestorRetryAfterBackendFailure(t *testing.T) {
	backend := &flakyBackend{}
	ing := NewIngestor(IngestorConfig{
		Backend: backend,
	})

	ev := IngestEvent{
		EventID:   "ev_retry",
		TenantID:  "t_A",
		SubjectID: "u_1",
		EventType: "auth.login",
		Delta:     3,
	}
	if _, err := ing.Ingest(context.Background(), ev); !errors.Is(err, ErrIngestUnavailable) {
		t.Fatalf("expected ErrIngestUnavailable on first try, got %v", err)
	}

	res, err := ing.Ingest(context.Background(), ev)
	if err != nil {
		t.Fatalf("expected retry to succeed, got %v", err)
	}
	if res.Duplicate || res.CurrentCount != 3 {
		t.Fatalf("expected non-duplicate count=3 on retry, got %+v", res)
	}

	metrics := ing.PrometheusMetrics()
	for _, want := range []string{
		`risk_event_ingest_total{outcome="error"} 1`,
		`risk_event_ingest_total{outcome="accepted"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("missing %q in metrics:\n%s", want, metrics)
		}
	}
}
