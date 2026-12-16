package redis

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/ssf"
)

type stubCounterBackend struct {
	calls atomic.Int64
}

func (b *stubCounterBackend) Increment(_ context.Context, _ string, _ feature.WindowSpec, _ int64, delta int64) (int64, error) {
	return b.calls.Add(delta), nil
}

func TestIdempStoreClaimAndClaimJTI(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	defer srv.Close()

	client := NewClient(srv.Addr(), "", 0)
	defer func() { _ = client.Close() }()

	store := NewIdempStore(client)
	ctx := context.Background()

	claimed, err := store.Claim(ctx, "tenantA", "evt-1", 10*time.Minute)
	if err != nil || !claimed {
		t.Fatalf("first Claim expected (true, nil), got (%v, %v)", claimed, err)
	}
	claimed, err = store.Claim(ctx, "tenantA", "evt-1", 10*time.Minute)
	if err != nil || claimed {
		t.Fatalf("duplicate Claim expected (false, nil), got (%v, %v)", claimed, err)
	}

	// Different tenant with same eventId should be distinct.
	claimed, err = store.Claim(ctx, "tenantB", "evt-1", 10*time.Minute)
	if err != nil || !claimed {
		t.Fatalf("other tenant Claim expected (true, nil), got (%v, %v)", claimed, err)
	}

	jtiClaimed, err := store.ClaimJTI(ctx, "jti-abc", time.Hour)
	if err != nil || !jtiClaimed {
		t.Fatalf("first ClaimJTI expected (true, nil), got (%v, %v)", jtiClaimed, err)
	}
	jtiClaimed, err = store.ClaimJTI(ctx, "jti-abc", time.Hour)
	if err != nil || jtiClaimed {
		t.Fatalf("duplicate ClaimJTI expected (false, nil), got (%v, %v)", jtiClaimed, err)
	}
}

func TestCrossInstanceIngestorAndSSFReplayProtection(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	defer srv.Close()

	clientA := NewClient(srv.Addr(), "", 0)
	defer func() { _ = clientA.Close() }()
	clientB := NewClient(srv.Addr(), "", 0)
	defer func() { _ = clientB.Close() }()

	storeA := NewIdempStore(clientA)
	storeB := NewIdempStore(clientB)

	backend := &stubCounterBackend{}
	ingA := feature.NewIngestor(feature.IngestorConfig{
		Backend:          backend,
		IdempotencyStore: storeA,
	})
	ingB := feature.NewIngestor(feature.IngestorConfig{
		Backend:          backend,
		IdempotencyStore: storeB,
	})

	ctx := context.Background()
	ev := feature.IngestEvent{
		EventID:   "evt-cross-pod-1",
		TenantID:  "t1",
		SubjectID: "u1",
		EventType: "auth.login",
		Delta:     1,
	}
	resA, err := ingA.Ingest(ctx, ev)
	if err != nil {
		t.Fatalf("ingA.Ingest failed: %v", err)
	}
	if resA.Duplicate || resA.CurrentCount != 1 {
		t.Fatalf("expected non-duplicate count=1 on Pod A, got %+v", resA)
	}

	resB, err := ingB.Ingest(ctx, ev)
	if err != nil {
		t.Fatalf("ingB.Ingest failed: %v", err)
	}
	if !resB.Duplicate {
		t.Fatalf("expected Duplicate=true on Pod B, got %+v", resB)
	}
	if got := backend.calls.Load(); got != 1 {
		t.Fatalf("expected backend Increment called once across pods, got %d", got)
	}

	secret := []byte("cross-pod-ssf-secret")
	sinkA := ssf.NewMemoryActionSink()
	sinkB := ssf.NewMemoryActionSink()
	rxA := ssf.NewReceiver(ssf.Config{
		AllowedIssuers:   []string{"https://idp.example"},
		ExpectedAudience: "https://risk.example/ssf",
		Verifier:         ssf.HS256Verifier{Secret: secret},
		Sink:             sinkA,
		ReplayStore:      storeA,
	})
	rxB := ssf.NewReceiver(ssf.Config{
		AllowedIssuers:   []string{"https://idp.example"},
		ExpectedAudience: "https://risk.example/ssf",
		Verifier:         ssf.HS256Verifier{Secret: secret},
		Sink:             sinkB,
		ReplayStore:      storeB,
	})

	nowSec := time.Now().Unix()
	rawSET, err := ssf.SignHS256(ssf.SETClaims{
		Iss: "https://idp.example",
		Iat: nowSec,
		Jti: "jti-cross-pod-1",
		Aud: ssf.Audience{"https://risk.example/ssf"},
		SubID: &ssf.SubjectID{
			Format: "opaque",
			ID:     "u1",
		},
		Events: map[string]map[string]any{
			ssf.EventSessionRevoked: {"reason": "logout"},
		},
	}, secret)
	if err != nil {
		t.Fatalf("SignHS256: %v", err)
	}

	ssfResA, derr := rxA.Ingest(ctx, rawSET, nowSec)
	if derr != nil {
		t.Fatalf("rxA.Ingest failed: %v", derr)
	}
	if ssfResA.Duplicate || len(sinkA.Actions()) == 0 {
		t.Fatalf("expected Pod A to accept SET and emit actions, got %+v", ssfResA)
	}

	ssfResB, derr := rxB.Ingest(ctx, rawSET, nowSec)
	if derr != nil {
		t.Fatalf("rxB.Ingest failed: %v", derr)
	}
	if !ssfResB.Duplicate || len(sinkB.Actions()) != 0 {
		t.Fatalf("expected Pod B to block replayed JTI, got %+v actions=%d", ssfResB, len(sinkB.Actions()))
	}
}

func TestIngestorAndSSFFailOpenOnRedisError(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	addr := srv.Addr()
	srv.Close()

	client := NewClient(addr, "", 50*time.Millisecond)
	defer func() { _ = client.Close() }()
	store := NewIdempStore(client)

	backend := &stubCounterBackend{}
	ing := feature.NewIngestor(feature.IngestorConfig{
		Backend:          backend,
		IdempotencyStore: store,
	})

	ctx := context.Background()
	ev := feature.IngestEvent{
		EventID:   "evt-failopen-1",
		TenantID:  "t1",
		SubjectID: "u1",
		EventType: "auth.login",
	}
	res1, err := ing.Ingest(ctx, ev)
	if err != nil || res1.Duplicate {
		t.Fatalf("expected fail-open accept on first ingest, got (%+v, %v)", res1, err)
	}
	res2, err := ing.Ingest(ctx, ev)
	if err != nil || !res2.Duplicate {
		t.Fatalf("expected local map dedup on second ingest, got (%+v, %v)", res2, err)
	}
}
