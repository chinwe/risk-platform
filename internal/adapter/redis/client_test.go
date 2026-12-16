package redis

import (
	"context"
	"net"
	"reflect"
	"sort"
	"testing"
	"time"
)

func TestClientPingDoAndNilHandling(t *testing.T) {
	srv := startMockRESPServer(t, "pw", 0)
	defer srv.Close()

	client := NewClient(srv.Addr(), "pw", 500*time.Millisecond)
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	if err := client.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	gotNil, err := client.Do(ctx, "GET", "missing:key")
	if err != nil {
		t.Fatalf("GET missing key failed: %v", err)
	}
	if gotNil != nil {
		t.Fatalf("expected nil for missing key, got %#v", gotNil)
	}

	if err := redisSetEX(ctx, client, "k1", "v1", 60); err != nil {
		t.Fatalf("redisSetEX failed: %v", err)
	}
	val, ok, err := redisGet(ctx, client, "k1")
	if err != nil || !ok || val != "v1" {
		t.Fatalf("redisGet got (%q, %v, %v), want (v1, true, nil)", val, ok, err)
	}

	if err := redisSAddExpire(ctx, client, "s1", "m1", 60); err != nil {
		t.Fatalf("redisSAddExpire m1 failed: %v", err)
	}
	if err := redisSAddExpire(ctx, client, "s1", "m2", 60); err != nil {
		t.Fatalf("redisSAddExpire m2 failed: %v", err)
	}
	members, err := redisSMembers(ctx, client, "s1")
	if err != nil {
		t.Fatalf("redisSMembers failed: %v", err)
	}
	sort.Strings(members)
	if !reflect.DeepEqual(members, []string{"m1", "m2"}) {
		t.Fatalf("redisSMembers = %v, want [m1 m2]", members)
	}

	if err := redisSRem(ctx, client, "s1", "m1"); err != nil {
		t.Fatalf("redisSRem failed: %v", err)
	}
	members, err = redisSMembers(ctx, client, "s1")
	if err != nil {
		t.Fatalf("redisSMembers after SREM failed: %v", err)
	}
	if !reflect.DeepEqual(members, []string{"m2"}) {
		t.Fatalf("redisSMembers after SREM = %v, want [m2]", members)
	}
}

func TestClientEvalIntAndEvalStringWithNoScriptFallback(t *testing.T) {
	srv := startMockRESPServer(t, "", 42)
	defer srv.Close()

	client := NewClient(srv.Addr(), "", 500*time.Millisecond)
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	script := "return 42"

	// First call: EVALSHA misses with NOSCRIPT, rueidis transparently falls back to EVAL.
	n, err := client.EvalInt(ctx, script, []string{"{t1}:k"}, "arg1")
	if err != nil {
		t.Fatalf("first EvalInt failed: %v", err)
	}
	if n != 42 {
		t.Fatalf("EvalInt = %d, want 42", n)
	}

	// Second call: EVALSHA hits cached script on server.
	n2, err := client.EvalInt(ctx, script, []string{"{t1}:k"}, "arg1")
	if err != nil {
		t.Fatalf("second EvalInt failed: %v", err)
	}
	if n2 != 42 {
		t.Fatalf("second EvalInt = %d, want 42", n2)
	}

	srv.mu.Lock()
	srv.evalRESP = func(script string, keys, args []string) string {
		return "$9\r\nhello-lua\r\n"
	}
	srv.mu.Unlock()

	s, err := client.EvalString(ctx, "return 'hello-lua'", []string{"{t1}:s"})
	if err != nil {
		t.Fatalf("EvalString failed: %v", err)
	}
	if s != "hello-lua" {
		t.Fatalf("EvalString = %q, want hello-lua", s)
	}

	srv.mu.Lock()
	srv.evalRESP = func(script string, keys, args []string) string {
		return "$-1\r\n"
	}
	srv.mu.Unlock()

	nilStr, err := client.EvalString(ctx, "return nil", []string{"{t1}:nil"})
	if err != nil {
		t.Fatalf("EvalString nil failed: %v", err)
	}
	if nilStr != "" {
		t.Fatalf("EvalString nil = %q, want empty string", nilStr)
	}
}

func TestParseSeedAddrs(t *testing.T) {
	got := parseSeedAddrs(" 10.0.0.1:6379 , , 10.0.0.2:6379,10.0.0.3:6379 ")
	want := []string{"10.0.0.1:6379", "10.0.0.2:6379", "10.0.0.3:6379"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseSeedAddrs = %v, want %v", got, want)
	}
	if empty := parseSeedAddrs(" , "); len(empty) != 0 {
		t.Fatalf("expected empty slice, got %v", empty)
	}
}

func TestClientLazyInitAndRecovery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	client := NewClient(addr, "", 200*time.Millisecond)
	defer func() { _ = client.Close() }()

	if err := client.Ping(context.Background()); err == nil {
		t.Fatalf("expected Ping error when Redis is unreachable")
	}

	ln2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("could not rebind %s for recovery test: %v", addr, err)
	}
	srv := &mockRESPServer{
		ln:      ln2,
		kv:      make(map[string]string),
		sets:    make(map[string]map[string]struct{}),
		scripts: make(map[string]string),
		conns:   make(map[net.Conn]struct{}),
	}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, acceptErr := ln2.Accept()
			if acceptErr != nil {
				return
			}
			srv.mu.Lock()
			srv.conns[conn] = struct{}{}
			srv.mu.Unlock()
			srv.wg.Add(1)
			go func(c net.Conn) {
				defer srv.wg.Done()
				defer func() {
					srv.mu.Lock()
					delete(srv.conns, c)
					srv.mu.Unlock()
					_ = c.Close()
				}()
				srv.handleConn(c)
			}(conn)
		}
	}()
	defer srv.Close()

	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("expected lazy recovery Ping to succeed, got: %v", err)
	}
}

func TestClientCloseIdempotent(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	defer srv.Close()

	client := NewClient(srv.Addr(), "", 500*time.Millisecond)
	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("Ping before Close failed: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
	if err := client.Ping(context.Background()); err == nil {
		t.Fatalf("expected Ping after Close to fail")
	}
}
