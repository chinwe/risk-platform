package redis

import (
	"context"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/ssf"
)

func TestSSFSignalStoreSetAndGetOverRESP(t *testing.T) {
	srv := startMockRESPServer(t, "ssf-secret", 2)
	defer srv.Close()

	client := NewRESPClient(srv.Addr(), "ssf-secret", 500*time.Millisecond)
	store := NewSSFSignalStore(client)
	now := int64(1700000000)

	if err := store.SetSignal(context.Background(), "t_A", "u_ssf_1", ssf.SignalRISCCompromised, 1800, now); err != nil {
		t.Fatalf("SetSignal failed: %v", err)
	}
	srv.mu.Lock()
	setKey := srv.lastKey
	setArgs := append([]string(nil), srv.lastArgs...)
	srv.mu.Unlock()

	if setKey != "risk:ssf:t_A:u_ssf_1" {
		t.Fatalf("expected key risk:ssf:t_A:u_ssf_1, got %q", setKey)
	}
	if len(setArgs) != 3 || setArgs[0] != "2" || setArgs[1] != "1800" || setArgs[2] != "1700000000" {
		t.Fatalf("unexpected SetSignal args: %v", setArgs)
	}

	lvl, err := store.GetSignal(context.Background(), "t_A", "u_ssf_1", now+10)
	if err != nil {
		t.Fatalf("GetSignal failed: %v", err)
	}
	if lvl != ssf.SignalRISCCompromised {
		t.Fatalf("expected SignalRISCCompromised, got %q", lvl)
	}

	srv.evalVal.Store(1)
	lvl, err = store.GetSignal(context.Background(), "", "u_ssf_2", now+20)
	if err != nil {
		t.Fatalf("GetSignal CAEP failed: %v", err)
	}
	if lvl != ssf.SignalCAEPChallenge {
		t.Fatalf("expected SignalCAEPChallenge, got %q", lvl)
	}
	srv.mu.Lock()
	defaultKey := srv.lastKey
	srv.mu.Unlock()
	if defaultKey != "risk:ssf:default:u_ssf_2" {
		t.Fatalf("expected default tenant key, got %q", defaultKey)
	}

	srv.evalVal.Store(0)
	lvl, err = store.GetSignal(context.Background(), "t_A", "u_none", now+30)
	if err != nil || lvl != ssf.SignalNone {
		t.Fatalf("expected SignalNone, got %q err=%v", lvl, err)
	}
}

func TestSSFSignalStoreUnreachableError(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	addr := srv.Addr()
	srv.Close()

	client := NewRESPClient(addr, "", 100*time.Millisecond)
	store := NewSSFSignalStore(client)
	if err := store.SetSignal(context.Background(), "t_A", "u_1", ssf.SignalCAEPChallenge, 60, 1700000000); err == nil {
		t.Fatal("expected SetSignal error when Redis unreachable")
	}
	if _, err := store.GetSignal(context.Background(), "t_A", "u_1", 1700000000); err == nil {
		t.Fatal("expected GetSignal error when Redis unreachable")
	}
}
