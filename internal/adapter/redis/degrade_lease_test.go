package redis

import (
	"context"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/degrade"
)

func TestDegradeLeaseStoreSyncOverRESP(t *testing.T) {
	srv := startMockRESPServer(t, "lease-secret", 2)
	defer srv.Close()

	client := NewRESPClient(srv.Addr(), "lease-secret", 500*time.Millisecond)
	store := NewDegradeLeaseStore(client)

	nowMs := int64(1700000000000)
	got, err := store.SyncLease(context.Background(), "admin:manual", degrade.StateD2, 30_000, nowMs)
	if err != nil {
		t.Fatalf("SyncLease D2 failed: %v", err)
	}
	if got != degrade.StateD2 {
		t.Fatalf("expected StateD2, got %s", got)
	}
	if srv.evalCnt.Load() != 1 {
		t.Fatalf("expected 1 EVAL call, got %d", srv.evalCnt.Load())
	}

	srv.mu.Lock()
	lastKey := srv.lastKey
	lastArgs := append([]string(nil), srv.lastArgs...)
	srv.mu.Unlock()

	if lastKey != DefaultDegradeLeaseKey {
		t.Fatalf("expected key %q, got %q", DefaultDegradeLeaseKey, lastKey)
	}
	if len(lastArgs) != 5 {
		t.Fatalf("expected 5 EVAL args, got %d (%v)", len(lastArgs), lastArgs)
	}
	if lastArgs[0] != "admin:manual" || lastArgs[1] != "2" || lastArgs[2] != "1700000030000" || lastArgs[3] != "1700000000000" {
		t.Fatalf("unexpected D2 EVAL args: %v", lastArgs)
	}

	srv.evalVal.Store(0)
	got, err = store.SyncLease(context.Background(), "admin:manual", degrade.StateNormal, 0, nowMs+1000)
	if err != nil {
		t.Fatalf("SyncLease NORMAL failed: %v", err)
	}
	if got != degrade.StateNormal {
		t.Fatalf("expected StateNormal, got %s", got)
	}

	srv.mu.Lock()
	clearArgs := append([]string(nil), srv.lastArgs...)
	srv.mu.Unlock()
	if len(clearArgs) != 5 || clearArgs[0] != "admin:manual" || clearArgs[1] != "0" || clearArgs[2] != "0" {
		t.Fatalf("unexpected NORMAL clear EVAL args: %v", clearArgs)
	}
}

func TestDegradeLeaseStoreUnreachableError(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	addr := srv.Addr()
	srv.Close()

	client := NewRESPClient(addr, "", 100*time.Millisecond)
	store := NewDegradeLeaseStore(client)
	if _, err := store.SyncLease(context.Background(), "pod-a", degrade.StateD1, 10_000, 1700000000000); err == nil {
		t.Fatal("expected error when Redis is unreachable")
	}
}
