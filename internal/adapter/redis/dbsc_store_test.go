package redis

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/dbsc"
)

func TestDBSCStoreLifecycleOverRESP(t *testing.T) {
	var kvMu sync.Mutex
	kv := make(map[string]string)

	srv := startMockRESPServer(t, "dbsc-secret", 0)
	srv.mu.Lock()
	srv.evalRESP = func(script string, keys, args []string) string {
		kvMu.Lock()
		defer kvMu.Unlock()
		key := ""
		if len(keys) > 0 {
			key = keys[0]
		}
		switch script {
		case RedisDBSCBindLua:
			kv[key] = args[0]
			return ":1\r\n"
		case RedisDBSCChallengeConsumeLua:
			val, ok := kv[key]
			if !ok {
				return "$0\r\n\r\n"
			}
			delete(kv, key)
			return fmt.Sprintf("$%d\r\n%s\r\n", len(val), val)
		case RedisDBSCGetLua:
			val, ok := kv[key]
			if !ok {
				return "$0\r\n\r\n"
			}
			return fmt.Sprintf("$%d\r\n%s\r\n", len(val), val)
		case RedisDBSCRevokeLua:
			if _, ok := kv[key]; ok {
				delete(kv, key)
				return ":1\r\n"
			}
			return ":0\r\n"
		default:
			return "-ERR unexpected script\r\n"
		}
	}
	srv.mu.Unlock()
	defer srv.Close()

	now := int64(1700000000)
	client := NewRESPClient(srv.Addr(), "dbsc-secret", 500*time.Millisecond)
	store := NewDBSCStore(client)
	store.nowFunc = func() time.Time { return time.Unix(now, 0) }
	ctx := context.Background()

	ch := dbsc.Challenge{
		Nonce:     "nonce_1",
		TenantID:  "t_A",
		SessionID: "sess_1",
		SubjectID: "u_1",
		ExpiresAt: now + 120,
	}
	if err := store.PutChallenge(ctx, ch); err != nil {
		t.Fatalf("PutChallenge failed: %v", err)
	}
	gotCh, ok, err := store.ConsumeChallenge(ctx, "t_A", "sess_1", "nonce_1", now+10)
	if err != nil || !ok || gotCh.Nonce != "nonce_1" {
		t.Fatalf("ConsumeChallenge failed: ch=%+v ok=%v err=%v", gotCh, ok, err)
	}
	// Second consume must miss (atomic single-use).
	if _, ok, err := store.ConsumeChallenge(ctx, "t_A", "sess_1", "nonce_1", now+10); err != nil || ok {
		t.Fatalf("expected replay miss, got ok=%v err=%v", ok, err)
	}

	// Expired challenge must be rejected even if present in KV.
	expiredCh := dbsc.Challenge{
		Nonce:     "nonce_exp",
		TenantID:  "",
		SessionID: "sess_2",
		ExpiresAt: now + 5,
	}
	if err := store.PutChallenge(ctx, expiredCh); err != nil {
		t.Fatalf("PutChallenge expired failed: %v", err)
	}
	if _, ok, err := store.ConsumeChallenge(ctx, "", "sess_2", "nonce_exp", now+10); err != nil || ok {
		t.Fatalf("expected expired challenge rejection, got ok=%v err=%v", ok, err)
	}

	sess := dbsc.BoundSession{
		TenantID:  "t_A",
		SessionID: "sess_1",
		SubjectID: "u_1",
		JKT:       "jkt-123",
		PublicKey: dbsc.JWK{Kty: "EC", Crv: "P-256", X: "x", Y: "y"},
		BoundAt:   now,
		ExpiresAt: now + 3600,
	}
	if err := store.BindSession(ctx, sess); err != nil {
		t.Fatalf("BindSession failed: %v", err)
	}
	gotSess, ok, err := store.GetSession(ctx, "t_A", "sess_1", now+10)
	if err != nil || !ok || gotSess.JKT != "jkt-123" {
		t.Fatalf("GetSession failed: sess=%+v ok=%v err=%v", gotSess, ok, err)
	}
	if _, ok, err := store.GetSession(ctx, "t_A", "sess_1", now+4000); err != nil || ok {
		t.Fatalf("expected expired session miss, got ok=%v err=%v", ok, err)
	}
	if err := store.RevokeSession(ctx, "t_A", "sess_1"); err != nil {
		t.Fatalf("RevokeSession failed: %v", err)
	}
	if _, ok, err := store.GetSession(ctx, "t_A", "sess_1", now+10); err != nil || ok {
		t.Fatalf("expected miss after revoke, got ok=%v err=%v", ok, err)
	}
}

func TestDBSCStoreUnreachableError(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	addr := srv.Addr()
	srv.Close()

	client := NewRESPClient(addr, "", 100*time.Millisecond)
	store := NewDBSCStore(client)
	ctx := context.Background()

	if err := store.PutChallenge(ctx, dbsc.Challenge{Nonce: "n", SessionID: "s", ExpiresAt: time.Now().Unix() + 60}); err == nil {
		t.Fatal("expected PutChallenge error when Redis unreachable")
	}
	if _, _, err := store.ConsumeChallenge(ctx, "t", "s", "n", time.Now().Unix()); err == nil {
		t.Fatal("expected ConsumeChallenge error when Redis unreachable")
	}
	if err := store.BindSession(ctx, dbsc.BoundSession{SessionID: "s", ExpiresAt: time.Now().Unix() + 60}); err == nil {
		t.Fatal("expected BindSession error when Redis unreachable")
	}
	if _, _, err := store.GetSession(ctx, "t", "s", time.Now().Unix()); err == nil {
		t.Fatal("expected GetSession error when Redis unreachable")
	}
	if err := store.RevokeSession(ctx, "t", "s"); err == nil {
		t.Fatal("expected RevokeSession error when Redis unreachable")
	}
}
