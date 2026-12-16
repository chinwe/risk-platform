package redis

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type respTestServer struct {
	ln          net.Listener
	acceptCount atomic.Int64
	mu          sync.Mutex
	conns       map[net.Conn]struct{}
	wg          sync.WaitGroup
	handler     func(conn net.Conn, args []string, connState map[string]any) (reply string, closeConn bool)
}

func startRESPTestServer(t *testing.T, handler func(conn net.Conn, args []string, connState map[string]any) (string, bool)) *respTestServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &respTestServer{
		ln:      ln,
		conns:   make(map[net.Conn]struct{}),
		handler: handler,
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.acceptCount.Add(1)
			s.mu.Lock()
			s.conns[conn] = struct{}{}
			s.mu.Unlock()
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer func() {
					s.mu.Lock()
					delete(s.conns, c)
					s.mu.Unlock()
					_ = c.Close()
				}()
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				state := make(map[string]any)
				for {
					args, err := readRESPArray(r)
					if err != nil {
						return
					}
					reply, closeConn := s.handler(c, args, state)
					if reply != "" {
						if _, err := w.WriteString(reply); err != nil {
							return
						}
						if err := w.Flush(); err != nil {
							return
						}
					}
					if closeConn {
						return
					}
				}
			}(conn)
		}
	}()
	return s
}

func (s *respTestServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *respTestServer) Close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func TestRESPClientConnectionReuse(t *testing.T) {
	srv := startRESPTestServer(t, func(_ net.Conn, args []string, _ map[string]any) (string, bool) {
		switch strings.ToUpper(args[0]) {
		case "AUTH":
			return "+OK\r\n", false
		case "PING":
			return "+PONG\r\n", false
		default:
			return "-ERR unknown\r\n", false
		}
	})
	defer srv.Close()

	client := NewRESPClient(srv.Addr(), "pw", 500*time.Millisecond)
	defer client.Close()

	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if err := client.Ping(ctx); err != nil {
			t.Fatalf("ping %d failed: %v", i, err)
		}
	}
	if got := srv.acceptCount.Load(); got != 1 {
		t.Fatalf("expected 1 accepted TCP connection for sequential calls, got %d", got)
	}
}

func TestRESPClientBrokenPooledConnRetry(t *testing.T) {
	var pingCalls atomic.Int64
	srv := startRESPTestServer(t, func(_ net.Conn, args []string, _ map[string]any) (string, bool) {
		switch strings.ToUpper(args[0]) {
		case "PING":
			n := pingCalls.Add(1)
			if n == 1 {
				// Return +PONG then immediately close the TCP connection so the pooled conn is stale.
				return "+PONG\r\n", true
			}
			return "+PONG\r\n", false
		default:
			return "-ERR unknown\r\n", false
		}
	})
	defer srv.Close()

	client := NewRESPClient(srv.Addr(), "", 500*time.Millisecond)
	defer client.Close()

	ctx := context.Background()
	if err := client.Ping(ctx); err != nil {
		t.Fatalf("first ping failed: %v", err)
	}
	// Give the server goroutine a moment to close the first connection.
	time.Sleep(20 * time.Millisecond)

	if err := client.Ping(ctx); err != nil {
		t.Fatalf("second ping should transparently retry on fresh conn, got: %v", err)
	}
	if got := srv.acceptCount.Load(); got != 2 {
		t.Fatalf("expected 2 accepted TCP connections after broken conn eviction, got %d", got)
	}
}

func TestRESPClientEvalSHACachingAndFallback(t *testing.T) {
	const script = "return 42"
	sum := sha1.Sum([]byte(script))
	expectedSHA := hex.EncodeToString(sum[:])

	var mu sync.Mutex
	scripts := make(map[string]string)
	var cmds []string

	srv := startRESPTestServer(t, func(_ net.Conn, args []string, _ map[string]any) (string, bool) {
		cmd := strings.ToUpper(args[0])
		mu.Lock()
		cmds = append(cmds, cmd)
		mu.Unlock()
		switch cmd {
		case "EVALSHA":
			mu.Lock()
			_, ok := scripts[args[1]]
			mu.Unlock()
			if !ok {
				return "-NOSCRIPT No matching script. Please use EVAL.\r\n", false
			}
			return ":42\r\n", false
		case "EVAL":
			if args[1] != script {
				return "-ERR unexpected script\r\n", false
			}
			s := sha1.Sum([]byte(args[1]))
			sha := hex.EncodeToString(s[:])
			mu.Lock()
			scripts[sha] = args[1]
			mu.Unlock()
			return ":42\r\n", false
		default:
			return "-ERR unknown\r\n", false
		}
	})
	defer srv.Close()

	client := NewRESPClient(srv.Addr(), "", 500*time.Millisecond)
	defer client.Close()

	ctx := context.Background()
	v1, err := client.EvalInt(ctx, script, []string{"k1"}, "a1")
	if err != nil || v1 != 42 {
		t.Fatalf("first EvalInt failed: v1=%d err=%v", v1, err)
	}
	v2, err := client.EvalInt(ctx, script, []string{"k1"}, "a1")
	if err != nil || v2 != 42 {
		t.Fatalf("second EvalInt failed: v2=%d err=%v", v2, err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(cmds) != 3 || cmds[0] != "EVALSHA" || cmds[1] != "EVAL" || cmds[2] != "EVALSHA" {
		t.Fatalf("expected [EVALSHA, EVAL, EVALSHA], got %v (sha=%s)", cmds, expectedSHA)
	}
}

func TestRESPClientClusterMovedRedirect(t *testing.T) {
	var srv2Auths atomic.Int64
	srv2 := startRESPTestServer(t, func(_ net.Conn, args []string, state map[string]any) (string, bool) {
		switch strings.ToUpper(args[0]) {
		case "AUTH":
			if args[1] != "cluster-pw" {
				return "-ERR bad auth\r\n", false
			}
			srv2Auths.Add(1)
			state["authed"] = true
			return "+OK\r\n", false
		case "GET":
			if state["authed"] != true {
				return "-NOAUTH\r\n", false
			}
			return "$5\r\nhello\r\n", false
		default:
			return "-ERR unknown\r\n", false
		}
	})
	defer srv2.Close()

	srv1 := startRESPTestServer(t, func(_ net.Conn, args []string, state map[string]any) (string, bool) {
		switch strings.ToUpper(args[0]) {
		case "AUTH":
			if args[1] != "cluster-pw" {
				return "-ERR bad auth\r\n", false
			}
			state["authed"] = true
			return "+OK\r\n", false
		case "GET":
			return fmt.Sprintf("-MOVED 3999 %s\r\n", srv2.Addr()), false
		default:
			return "-ERR unknown\r\n", false
		}
	})
	defer srv1.Close()

	client := NewRESPClient(srv1.Addr(), "cluster-pw", 500*time.Millisecond)
	defer client.Close()

	got, err := client.Do(context.Background(), "GET", "foo")
	if err != nil {
		t.Fatalf("GET with MOVED failed: %v", err)
	}
	if got != "hello" {
		t.Fatalf("expected hello, got %#v", got)
	}
	if srv2Auths.Load() != 1 {
		t.Fatalf("expected AUTH on redirected node, got %d", srv2Auths.Load())
	}
}

func TestRESPClientClusterAskRedirect(t *testing.T) {
	var srv2Askings atomic.Int64
	srv2 := startRESPTestServer(t, func(_ net.Conn, args []string, state map[string]any) (string, bool) {
		switch strings.ToUpper(args[0]) {
		case "ASKING":
			srv2Askings.Add(1)
			state["asking"] = true
			return "+OK\r\n", false
		case "GET":
			if state["asking"] != true {
				return "-TRYAGAIN ASKING required on same connection\r\n", false
			}
			state["asking"] = false
			return "$5\r\nworld\r\n", false
		default:
			return "-ERR unknown\r\n", false
		}
	})
	defer srv2.Close()

	srv1 := startRESPTestServer(t, func(_ net.Conn, args []string, _ map[string]any) (string, bool) {
		if strings.ToUpper(args[0]) == "GET" {
			return fmt.Sprintf("-ASK 42 %s\r\n", srv2.Addr()), false
		}
		return "-ERR unknown\r\n", false
	})
	defer srv1.Close()

	client := NewRESPClient(srv1.Addr(), "", 500*time.Millisecond)
	defer client.Close()

	got, err := client.Do(context.Background(), "GET", "bar")
	if err != nil {
		t.Fatalf("GET with ASK failed: %v", err)
	}
	if got != "world" {
		t.Fatalf("expected world, got %#v", got)
	}
	if srv2Askings.Load() != 1 {
		t.Fatalf("expected 1 ASKING command on target node, got %d", srv2Askings.Load())
	}
	if srv2.acceptCount.Load() != 1 {
		t.Fatalf("expected ASKING and GET on same TCP connection, got %d accepts", srv2.acceptCount.Load())
	}
}

func TestRESPClientCloseClosesPooledConnections(t *testing.T) {
	var closedOnServer atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				r := bufio.NewReader(conn)
				w := bufio.NewWriter(conn)
				for {
					args, err := readRESPArray(r)
					if err != nil {
						closedOnServer.Add(1)
						return
					}
					if strings.ToUpper(args[0]) == "PING" {
						_, _ = w.WriteString("+PONG\r\n")
						_ = w.Flush()
					}
				}
			}(c)
		}
	}()

	client := NewRESPClient(ln.Addr().String(), "", 500*time.Millisecond)
	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("ping failed: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}
	// Calling Close twice should be idempotent.
	if err := client.Close(); err != nil {
		t.Fatalf("second close failed: %v", err)
	}
	if err := client.Ping(context.Background()); err == nil {
		t.Fatalf("expected error after Close()")
	}

	_ = ln.Close()
	wg.Wait()
	if closedOnServer.Load() != 1 {
		t.Fatalf("expected pooled conn to close on client.Close(), got %d", closedOnServer.Load())
	}
	_ = strconv.Itoa(0)
}
