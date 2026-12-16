package redis

import (
	"context"
	"testing"

	"github.com/chinwe/risk-platform/internal/engine"
)

func TestPolicyRoutingStoreSaveAndLoad(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	defer srv.Close()

	client := NewClient(srv.Addr(), "", 0)
	defer func() { _ = client.Close() }()

	store := NewPolicyRoutingStore(client)
	ctx := context.Background()

	_, ok, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("initial Load error: %v", err)
	}
	if ok {
		t.Fatal("expected initial Load ok=false")
	}

	want := engine.PolicyRoutingState{
		Mode:              engine.ModeCanary,
		PrimaryVersion:    "v1.0.0",
		CandidateVersion:  "cand-v2",
		CanaryBasisPoints: 2500,
		ShadowNonCanary:   true,
		Revision:          42,
		UpdatedAt:         "2026-12-16T14:00:00Z",
	}
	if err := store.Save(ctx, want); err != nil {
		t.Fatalf("Save error: %v", err)
	}

	got, ok, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("Load after Save error: %v", err)
	}
	if !ok {
		t.Fatal("expected Load ok=true")
	}
	if got != want {
		t.Fatalf("Load mismatch: got %+v, want %+v", got, want)
	}

	srv.mu.Lock()
	rawSaved, savedOK := srv.kv[DefaultPolicyRoutingKey]
	srv.mu.Unlock()
	if !savedOK || rawSaved == "" {
		t.Fatalf("expected key %q to be persisted in Redis", DefaultPolicyRoutingKey)
	}
}

func TestPolicyRoutingStoreErrorsOnUnreachableRedis(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	addr := srv.Addr()
	srv.Close()

	client := NewClient(addr, "", 0)
	defer func() { _ = client.Close() }()

	store := NewPolicyRoutingStore(client)
	ctx := context.Background()

	if err := store.Save(ctx, engine.PolicyRoutingState{Mode: engine.ModePrimaryOnly, Revision: 1}); err == nil {
		t.Fatal("expected Save error when Redis is unreachable")
	}
	if _, _, err := store.Load(ctx); err == nil {
		t.Fatal("expected Load error when Redis is unreachable")
	}
}
