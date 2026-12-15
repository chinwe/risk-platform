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

func TestLookupHLLSpecKeysAndGroupResolution(t *testing.T) {
	spec, ok := LookupHLLSpec("auth.login")
	if !ok || spec.FeatureKey != "login_fail_accounts_ip24" || spec.BucketSec != 60 || spec.WindowSec != 3600 {
		t.Fatalf("unexpected auth.login HLLSpec: ok=%v spec=%+v", ok, spec)
	}
	if smsSpec, ok := LookupHLLSpec("sms.send"); !ok || smsSpec.FeatureKey != "sms_distinct_phone_ip" {
		t.Fatalf("unexpected sms.send HLLSpec: ok=%v spec=%+v", ok, smsSpec)
	}
	if authSMSSpec, ok := LookupHLLSpec("auth.sms_send"); !ok || authSMSSpec.FeatureKey != "sms_distinct_phone_ip" {
		t.Fatalf("unexpected auth.sms_send HLLSpec: ok=%v spec=%+v", ok, authSMSSpec)
	}
	if devSpec, ok := LookupHLLSpec("device.credential_auth"); !ok || devSpec.FeatureKey != "dev_cred_fail_distinct_sn_ip" || devSpec.WindowSec != 600 {
		t.Fatalf("unexpected device.credential_auth HLLSpec: ok=%v spec=%+v", ok, devSpec)
	}
	if _, ok := LookupHLLSpec("agent.tool_call"); ok {
		t.Fatalf("did not expect HLLSpec for agent.tool_call")
	}

	keys := HLLBucketKeys("t_A", "203.0.113.0/24", spec.FeatureKey, spec, 1700000059)
	if len(keys) != 60 {
		t.Fatalf("expected 60 1m buckets for 3600s window, got %d", len(keys))
	}
	wantTag := "{t_A:203.0.113.0/24:login_fail_accounts_ip24}"
	if keys[0] != "risk:hll:"+wantTag+":1700000040" {
		t.Fatalf("unexpected KEYS[1]: %q", keys[0])
	}
	if keys[59] != "risk:hll:"+wantTag+":1699996500" {
		t.Fatalf("unexpected KEYS[60]: %q", keys[59])
	}
	for i, k := range keys {
		if !strings.Contains(k, wantTag) {
			t.Fatalf("bucket %d missing hash tag %q: %q", i, wantTag, k)
		}
	}

	if got := ResolveHLLGroup(spec, map[string]any{"ip24": " 203.0.113.0/24 ", "ip": "203.0.113.9"}); got != "203.0.113.0/24" {
		t.Fatalf("expected ip24 precedence, got %q", got)
	}
	if got := ResolveHLLGroup(spec, map[string]any{"ip": " 198.51.100.7 "}); got != "198.51.100.7" {
		t.Fatalf("expected ip fallback, got %q", got)
	}
	if got := ResolveHLLGroup(spec, map[string]any{"ip24": "   "}); got != "" {
		t.Fatalf("expected empty group for blank payload key, got %q", got)
	}
}

func TestMemoryWindowStoreHLLBucketsAndExpiry(t *testing.T) {
	store := NewMemoryWindowStore()
	spec, _ := LookupHLLSpec("device.credential_auth") // 60s buckets, 600s window (10 buckets)
	group := "198.51.100.9"

	k1 := HLLBucketKeys("t_A", group, spec.FeatureKey, spec, 1020)
	cnt, err := store.AddHLL(context.Background(), k1, "sn_1", 720, 1020)
	if err != nil || cnt != 1 {
		t.Fatalf("expected cnt=1, got %d err=%v", cnt, err)
	}
	// Duplicate member in same bucket does not increase cardinality.
	cnt, err = store.AddHLL(context.Background(), k1, "sn_1", 720, 1020)
	if err != nil || cnt != 1 {
		t.Fatalf("expected dedup cnt=1, got %d err=%v", cnt, err)
	}

	// Add sn_2 at t=1140 (different 1m bucket); union should be 2.
	k2 := HLLBucketKeys("t_A", group, spec.FeatureKey, spec, 1140)
	cnt, err = store.AddHLL(context.Background(), k2, "sn_2", 720, 1140)
	if err != nil || cnt != 2 {
		t.Fatalf("expected union cnt=2, got %d err=%v", cnt, err)
	}

	// At t=1620, window covers [1080..1620], so bucket 1020 has expired, leaving only sn_2.
	k3 := HLLBucketKeys("t_A", group, spec.FeatureKey, spec, 1620)
	if got := store.CountHLL(k3); got != 1 {
		t.Fatalf("expected 1 after bucket 1020 expired, got %d", got)
	}
}

type flakyHLLBackend struct {
	calls atomic.Int64
}

func (f *flakyHLLBackend) AddHLL(_ context.Context, _ []string, _ string, _ int, _ int64) (int64, error) {
	if f.calls.Add(1) == 1 {
		return 0, errors.New("temporary hll outage")
	}
	return 1, nil
}

func TestIngestorHLLDedupIdempotencyAndRetryOnFailure(t *testing.T) {
	if _, err := ValidateIngestEvent(IngestEvent{
		EventID:       "e1",
		TenantID:      "t_A",
		SubjectID:     "u_1",
		EventType:     "auth.login",
		DistinctGroup: "203.0.113.0:24",
	}); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("expected ErrInvalidEvent for colon in distinctGroup, got %v", err)
	}
	if _, err := ValidateIngestEvent(IngestEvent{
		EventID:        "e1",
		TenantID:       "t_A",
		SubjectID:      "u_1",
		EventType:      "auth.login",
		DistinctMember: strings.Repeat("a", 513),
	}); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("expected ErrInvalidEvent for oversized distinctMember, got %v", err)
	}

	now := time.Unix(1700000000, 0)
	store := NewMemoryWindowStore()
	inv := &recordingInvalidator{}
	ing := NewIngestor(IngestorConfig{
		Backend:     store,
		HLL:         store,
		Invalidator: inv,
		NowFunc:     func() time.Time { return now },
	})

	// Ingest two distinct accounts and one duplicate account on the same /24.
	r1, err := ing.Ingest(context.Background(), IngestEvent{
		EventID:        "ev_hll_1",
		TenantID:       "t_A",
		SubjectID:      "u_1",
		EventType:      "auth.login",
		DistinctGroup:  "203.0.113.0/24",
		DistinctMember: "u_1",
	})
	if err != nil || r1.DistinctFeatureKey != "login_fail_accounts_ip24" || r1.DistinctCount != 1 {
		t.Fatalf("unexpected r1: %+v err=%v", r1, err)
	}
	r2, err := ing.Ingest(context.Background(), IngestEvent{
		EventID:        "ev_hll_2",
		TenantID:       "t_A",
		SubjectID:      "u_1",
		EventType:      "auth.login",
		DistinctGroup:  "203.0.113.0/24",
		DistinctMember: "u_1",
	})
	if err != nil || r2.DistinctCount != 1 || r2.Duplicate {
		t.Fatalf("expected deduped distinctCount=1, got %+v err=%v", r2, err)
	}
	r3, err := ing.Ingest(context.Background(), IngestEvent{
		EventID:        "ev_hll_3",
		TenantID:       "t_A",
		SubjectID:      "u_2",
		EventType:      "auth.login",
		DistinctGroup:  "203.0.113.0/24",
		DistinctMember: "u_2",
	})
	if err != nil || r3.DistinctCount != 2 {
		t.Fatalf("expected distinctCount=2, got %+v err=%v", r3, err)
	}

	// Idempotent replay of ev_hll_3 returns cached DistinctCount without re-writing.
	r3Dup, err := ing.Ingest(context.Background(), IngestEvent{
		EventID:        "ev_hll_3",
		TenantID:       "t_A",
		SubjectID:      "u_2",
		EventType:      "auth.login",
		DistinctGroup:  "203.0.113.0/24",
		DistinctMember: "u_2",
	})
	if err != nil || !r3Dup.Duplicate || r3Dup.DistinctCount != 2 {
		t.Fatalf("expected duplicate with distinctCount=2, got %+v err=%v", r3Dup, err)
	}

	// HLL backend failure must return ErrIngestUnavailable and NOT cache in idempotency map.
	flakyIng := NewIngestor(IngestorConfig{
		Backend: NewMemoryWindowStore(),
		HLL:     &flakyHLLBackend{},
		NowFunc: func() time.Time { return now },
	})
	evFail := IngestEvent{
		EventID:        "ev_hll_retry",
		TenantID:       "t_A",
		SubjectID:      "u_1",
		EventType:      "auth.login",
		DistinctGroup:  "203.0.113.0/24",
		DistinctMember: "u_1",
	}
	if _, err := flakyIng.Ingest(context.Background(), evFail); !errors.Is(err, ErrIngestUnavailable) {
		t.Fatalf("expected ErrIngestUnavailable on HLL failure, got %v", err)
	}
	retryRes, err := flakyIng.Ingest(context.Background(), evFail)
	if err != nil || retryRes.Duplicate || retryRes.DistinctCount != 1 {
		t.Fatalf("expected retry to succeed non-duplicate with distinctCount=1, got %+v err=%v", retryRes, err)
	}
}
