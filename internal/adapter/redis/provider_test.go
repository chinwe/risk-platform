package redis

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/dbsc"
	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/service"
	"github.com/chinwe/risk-platform/internal/ssf"
)

type mockRESPServer struct {
	ln       net.Listener
	password string
	evalVal  atomic.Int64
	evalCnt  atomic.Int64
	authCnt  atomic.Int64
	pingCnt  atomic.Int64

	mu       sync.Mutex
	lastKey  string
	lastArgs []string
	evalRESP func(script string, keys, args []string) string
	scripts  map[string]string
	kv       map[string]string
	sets     map[string]map[string]struct{}
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
}

func startMockRESPServer(t *testing.T, password string, evalVal int64) *mockRESPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock resp: %v", err)
	}
	s := &mockRESPServer{
		ln:       ln,
		password: password,
		scripts:  make(map[string]string),
		kv:       make(map[string]string),
		sets:     make(map[string]map[string]struct{}),
		conns:    make(map[net.Conn]struct{}),
	}
	s.evalVal.Store(evalVal)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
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
				s.handleConn(c)
			}(conn)
		}
	}()
	return s
}

func (s *mockRESPServer) Close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *mockRESPServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *mockRESPServer) handleConn(c net.Conn) {
	r := bufio.NewReader(c)
	w := bufio.NewWriter(c)
	authed := s.password == ""
	for {
		args, err := readRESPArray(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "HELLO":
			_, _ = w.WriteString("-ERR unknown command 'HELLO'\r\n")
		case "CLIENT":
			if len(args) > 1 && strings.ToUpper(args[1]) == "ID" {
				_, _ = w.WriteString(":1\r\n")
			} else {
				_, _ = w.WriteString("+OK\r\n")
			}
		case "CLUSTER":
			_, _ = w.WriteString("-ERR This instance has cluster support disabled\r\n")
		case "SELECT":
			_, _ = w.WriteString("+OK\r\n")
		case "AUTH":
			s.authCnt.Add(1)
			if len(args) < 2 || args[1] != s.password {
				_, _ = w.WriteString("-ERR invalid password\r\n")
			} else {
				authed = true
				_, _ = w.WriteString("+OK\r\n")
			}
		case "PING":
			if !authed {
				_, _ = w.WriteString("-NOAUTH Authentication required\r\n")
			} else {
				s.pingCnt.Add(1)
				_, _ = w.WriteString("+PONG\r\n")
			}
		case "GET":
			if !authed {
				_, _ = w.WriteString("-NOAUTH Authentication required\r\n")
			} else if len(args) < 2 {
				_, _ = w.WriteString("-ERR wrong number of arguments\r\n")
			} else {
				s.mu.Lock()
				val, ok := s.kv[args[1]]
				s.mu.Unlock()
				if !ok {
					_, _ = w.WriteString("$-1\r\n")
				} else {
					_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(val), val)
				}
			}
		case "SET":
			if !authed {
				_, _ = w.WriteString("-NOAUTH Authentication required\r\n")
			} else if len(args) < 3 {
				_, _ = w.WriteString("-ERR wrong number of arguments\r\n")
			} else {
				nx := false
				for i := 3; i < len(args); i++ {
					opt := strings.ToUpper(args[i])
					if opt == "NX" {
						nx = true
					} else if opt == "EX" && i+1 < len(args) {
						i++
					}
				}
				s.mu.Lock()
				_, exists := s.kv[args[1]]
				if nx && exists {
					s.mu.Unlock()
					_, _ = w.WriteString("$-1\r\n")
				} else {
					s.kv[args[1]] = args[2]
					s.mu.Unlock()
					_, _ = w.WriteString("+OK\r\n")
				}
			}
		case "EXPIRE":
			if !authed {
				_, _ = w.WriteString("-NOAUTH Authentication required\r\n")
			} else {
				_, _ = w.WriteString(":1\r\n")
			}
		case "SADD":
			if !authed {
				_, _ = w.WriteString("-NOAUTH Authentication required\r\n")
			} else if len(args) < 3 {
				_, _ = w.WriteString("-ERR wrong number of arguments\r\n")
			} else {
				s.mu.Lock()
				set := s.sets[args[1]]
				if set == nil {
					set = make(map[string]struct{})
					s.sets[args[1]] = set
				}
				var added int
				for _, m := range args[2:] {
					if _, exists := set[m]; !exists {
						set[m] = struct{}{}
						added++
					}
				}
				s.mu.Unlock()
				_, _ = fmt.Fprintf(w, ":%d\r\n", added)
			}
		case "SMEMBERS":
			if !authed {
				_, _ = w.WriteString("-NOAUTH Authentication required\r\n")
			} else if len(args) < 2 {
				_, _ = w.WriteString("-ERR wrong number of arguments\r\n")
			} else {
				s.mu.Lock()
				set := s.sets[args[1]]
				members := make([]string, 0, len(set))
				for m := range set {
					members = append(members, m)
				}
				s.mu.Unlock()
				_, _ = fmt.Fprintf(w, "*%d\r\n", len(members))
				for _, m := range members {
					_, _ = fmt.Fprintf(w, "$%d\r\n%s\r\n", len(m), m)
				}
			}
		case "SREM":
			if !authed {
				_, _ = w.WriteString("-NOAUTH Authentication required\r\n")
			} else if len(args) < 3 {
				_, _ = w.WriteString("-ERR wrong number of arguments\r\n")
			} else {
				s.mu.Lock()
				set := s.sets[args[1]]
				var removed int
				for _, m := range args[2:] {
					if _, exists := set[m]; exists {
						delete(set, m)
						removed++
					}
				}
				s.mu.Unlock()
				_, _ = fmt.Fprintf(w, ":%d\r\n", removed)
			}
		case "EVAL", "EVALSHA":
			if !authed {
				_, _ = w.WriteString("-NOAUTH Authentication required\r\n")
			} else if len(args) < 3 {
				_, _ = w.WriteString("-ERR wrong number of arguments\r\n")
			} else {
				script := args[1]
				if cmd == "EVALSHA" {
					s.mu.Lock()
					cached, ok := s.scripts[strings.ToLower(args[1])]
					s.mu.Unlock()
					if !ok {
						_, _ = w.WriteString("-NOSCRIPT No matching script. Please use EVAL.\r\n")
						break
					}
					script = cached
				} else {
					sum := sha1.Sum([]byte(script))
					sha := hex.EncodeToString(sum[:])
					s.mu.Lock()
					s.scripts[sha] = script
					s.mu.Unlock()
				}
				s.evalCnt.Add(1)
				s.mu.Lock()
				if len(args) >= 4 {
					s.lastKey = args[3]
					s.lastArgs = append([]string(nil), args[4:]...)
				}
				evalFn := s.evalRESP
				s.mu.Unlock()
				if evalFn != nil {
					numKeys, _ := strconv.Atoi(args[2])
					var keys, evalArgs []string
					if 3+numKeys <= len(args) {
						keys = args[3 : 3+numKeys]
						evalArgs = args[3+numKeys:]
					}
					_, _ = w.WriteString(evalFn(script, keys, evalArgs))
				} else {
					_, _ = fmt.Fprintf(w, ":%d\r\n", s.evalVal.Load())
				}
			}
		default:
			_, _ = fmt.Fprintf(w, "-ERR unknown command %s\r\n", cmd)
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

func readRESPLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), nil
}

func readRESPArray(r *bufio.Reader) ([]string, error) {
	line, err := readRESPLine(r)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("expected array header, got %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := readRESPLine(r)
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(hdr, "$") {
			return nil, fmt.Errorf("expected bulk header, got %q", hdr)
		}
		sz, err := strconv.Atoi(hdr[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:sz]))
	}
	return args, nil
}

func TestClientAndFeatureProviderTCP(t *testing.T) {
	srv := startMockRESPServer(t, "s3cr3t", 7)
	defer srv.Close()

	badClient := NewClient(srv.Addr(), "wrong", 200*time.Millisecond)
	if err := badClient.Ping(context.Background()); err == nil {
		t.Fatalf("expected AUTH failure with wrong password")
	}

	client := NewClient(srv.Addr(), "s3cr3t", 200*time.Millisecond)
	if err := client.Ping(context.Background()); err != nil {
		t.Fatalf("ping failed: %v", err)
	}
	if srv.pingCnt.Load() != 1 {
		t.Fatalf("expected 1 ping, got %d", srv.pingCnt.Load())
	}

	now := time.Unix(1700000000, 0)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())
	fp := NewFeatureProvider(Config{
		Runner:        client,
		Degrade:       sm,
		SourceTimeout: 200 * time.Millisecond,
		CacheTTL:      2 * time.Second,
		NowFunc:       func() time.Time { return now },
	})

	req := service.DecideRequest{
		TenantID:  "t_A",
		SubjectID: "u_1",
		EventType: "auth.login",
		Features:  map[string]any{"asn_type": "idc"},
	}
	got, err := fp.Fetch(context.Background(), req)
	if err != nil {
		t.Fatalf("first fetch failed: %v", err)
	}
	if got["login_fail_cnt_uid"] != int64(7) {
		t.Fatalf("expected login_fail_cnt_uid=7, got %#v", got["login_fail_cnt_uid"])
	}
	if got["asn_type"] != "idc" {
		t.Fatalf("expected caller override asn_type=idc, got %#v", got["asn_type"])
	}
	if srv.evalCnt.Load() != 1 {
		t.Fatalf("expected 1 EVAL call, got %d", srv.evalCnt.Load())
	}
	srv.mu.Lock()
	lastKey := srv.lastKey
	lastArgs := append([]string(nil), srv.lastArgs...)
	srv.mu.Unlock()
	if lastKey != "risk:win:t_A:u_1:login_fail_cnt_uid" {
		t.Fatalf("unexpected redis key %q", lastKey)
	}
	if len(lastArgs) != 4 || lastArgs[3] != "0" {
		t.Fatalf("expected read-only incr=0 args, got %v", lastArgs)
	}

	reqOverride := service.DecideRequest{
		TenantID:  "t_A",
		SubjectID: "u_1",
		EventType: "auth.login",
		Features:  map[string]any{"login_fail_cnt_uid": 99},
	}
	gotCached, err := fp.Fetch(context.Background(), reqOverride)
	if err != nil {
		t.Fatalf("cached fetch failed: %v", err)
	}
	if srv.evalCnt.Load() != 1 {
		t.Fatalf("expected L1 cache hit to skip Redis EVAL, got %d calls", srv.evalCnt.Load())
	}
	if gotCached["login_fail_cnt_uid"] != 99 {
		t.Fatalf("expected caller feature override on cache hit, got %#v", gotCached["login_fail_cnt_uid"])
	}

	now = now.Add(3 * time.Second)
	srv.evalVal.Store(11)
	gotAfterTTL, err := fp.Fetch(context.Background(), req)
	if err != nil {
		t.Fatalf("post-TTL fetch failed: %v", err)
	}
	if srv.evalCnt.Load() != 2 || gotAfterTTL["login_fail_cnt_uid"] != int64(11) {
		t.Fatalf("expected cache expiry refetch with value 11, evalCnt=%d got=%#v", srv.evalCnt.Load(), gotAfterTTL)
	}

	metrics := fp.PrometheusMetrics()
	for _, want := range []string{
		`risk_feature_fetch_total{source="redis",outcome="hit"} 2`,
		`risk_feature_fetch_total{source="redis",outcome="cache_hit"} 1`,
		`risk_feature_fetch_total{source="redis",outcome="error"} 0`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("missing %q in metrics:\n%s", want, metrics)
		}
	}
	if sm.State() != degrade.StateNormal {
		t.Fatalf("expected NORMAL state after healthy fetches, got %s", sm.State())
	}
}

type scriptedRunner struct {
	mu      sync.Mutex
	results []error
	idx     int
}

func (r *scriptedRunner) Ping(_ context.Context) error { return nil }

func (r *scriptedRunner) EvalString(_ context.Context, _ string, _ []string, _ ...any) (string, error) { return "", nil }

func (r *scriptedRunner) EvalInt(_ context.Context, _ string, _ []string, _ ...any) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.idx >= len(r.results) {
		return 0, errors.New("redis unavailable")
	}
	err := r.results[r.idx]
	r.idx++
	if err != nil {
		return 0, err
	}
	return 1, nil
}

func TestFeatureProviderDegradeFeedbackD1AndD2(t *testing.T) {
	policy := degrade.Policy{
		ErrorRateThreshold: 0.05,
		P99ThresholdMs:     50,
		EnterHoldMs:        1_000,
		RecoverHoldMs:      2_000,
		D1ToD2Ms:           3_000,
		D2MaxMillis:        10_000,
	}
	sm := degrade.NewStateMachine(policy)
	now := time.Unix(1700000000, 0)
	runner := &scriptedRunner{
		results: []error{
			nil,
			errors.New("timeout"),
			errors.New("timeout"),
			errors.New("timeout"),
		},
	}
	fp := NewFeatureProvider(Config{
		Runner:        runner,
		Degrade:       sm,
		SourceTimeout: 50 * time.Millisecond,
		CacheTTL:      -1,
		HealthWindow:  4,
		NowFunc:       func() time.Time { return now },
	})

	req := service.DecideRequest{TenantID: "t_A", SubjectID: "u_deg", EventType: "agent.tool_call"}

	if _, err := fp.Fetch(context.Background(), req); err != nil {
		t.Fatalf("initial healthy fetch failed: %v", err)
	}
	if sm.State() != degrade.StateNormal {
		t.Fatalf("expected NORMAL, got %s", sm.State())
	}

	if _, err := fp.Fetch(context.Background(), req); err == nil {
		t.Fatalf("expected error on 2nd fetch")
	}
	if sm.State() != degrade.StateNormal {
		t.Fatalf("expected NORMAL before EnterHoldMs elapses, got %s", sm.State())
	}

	now = now.Add(1500 * time.Millisecond)
	if _, err := fp.Fetch(context.Background(), req); err == nil {
		t.Fatalf("expected error on 3rd fetch")
	}
	if sm.State() != degrade.StateD1 {
		t.Fatalf("expected D1 after error rate exceeded for EnterHoldMs, got %s", sm.State())
	}

	now = now.Add(3500 * time.Millisecond)
	if _, err := fp.Fetch(context.Background(), req); err == nil {
		t.Fatalf("expected error on 4th fetch")
	}
	if sm.State() != degrade.StateD2 {
		t.Fatalf("expected D2 after D1ToD2Ms elapsed, got %s", sm.State())
	}

	metrics := fp.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_feature_fetch_total{source="redis",outcome="error"} 3`) {
		t.Fatalf("expected 3 errors in metrics:\n%s", metrics)
	}
}

func TestWindowBackendIncrementInvalidateAndDegradeIsolation(t *testing.T) {
	srv := startMockRESPServer(t, "s3cr3t", 0)
	defer srv.Close()

	client := NewClient(srv.Addr(), "s3cr3t", 200*time.Millisecond)
	now := time.Unix(1700000000, 0)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())
	fp := NewFeatureProvider(Config{
		Runner:        client,
		Degrade:       sm,
		SourceTimeout: 200 * time.Millisecond,
		CacheTTL:      30 * time.Second,
		NowFunc:       func() time.Time { return now },
	})

	req := service.DecideRequest{
		TenantID:  "t_A",
		SubjectID: "u_ing",
		EventType: "agent.tool_call",
	}
	got1, err := fp.Fetch(context.Background(), req)
	if err != nil {
		t.Fatalf("initial fetch failed: %v", err)
	}
	if got1["agent_tool_call_cnt_1m"] != int64(0) {
		t.Fatalf("expected initial count 0, got %#v", got1["agent_tool_call_cnt_1m"])
	}

	// Simulate Redis returning incremented value on next EVAL and execute WindowBackend.Increment over TCP RESP2.
	srv.evalVal.Store(25)
	backend := NewWindowBackend(client)
	spec := feature.LookupWindowSpec("agent.tool_call")
	key := feature.WindowKey("t_A", "u_ing", spec.FeatureKey)
	count, err := backend.Increment(context.Background(), key, spec, now.Unix(), 25)
	if err != nil {
		t.Fatalf("window backend increment failed: %v", err)
	}
	if count != 25 {
		t.Fatalf("expected count=25, got %d", count)
	}
	srv.mu.Lock()
	lastKey := srv.lastKey
	lastArgs := append([]string(nil), srv.lastArgs...)
	srv.mu.Unlock()
	if lastKey != "risk:win:t_A:u_ing:agent_tool_call_cnt_1m" {
		t.Fatalf("unexpected redis key %q", lastKey)
	}
	if len(lastArgs) != 4 || lastArgs[3] != "25" {
		t.Fatalf("expected incr=25 in EVAL args, got %v", lastArgs)
	}

	// Without invalidation, L1 cache still serves 0; after Invalidate, Fetch hits Redis immediately.
	gotCached, err := fp.Fetch(context.Background(), req)
	if err != nil || gotCached["agent_tool_call_cnt_1m"] != int64(0) {
		t.Fatalf("expected stale L1 cache 0 before invalidate, got %#v err=%v", gotCached, err)
	}
	fp.Invalidate("t_A", "u_ing", "agent.tool_call")
	gotFresh, err := fp.Fetch(context.Background(), req)
	if err != nil {
		t.Fatalf("fetch after invalidate failed: %v", err)
	}
	if gotFresh["agent_tool_call_cnt_1m"] != int64(25) {
		t.Fatalf("expected fresh value 25 after invalidate, got %#v", gotFresh["agent_tool_call_cnt_1m"])
	}

	// Write-path failures must never transition degrade.StateMachine out of NORMAL.
	failingRunner := &scriptedRunner{
		results: []error{
			errors.New("write timeout"),
			errors.New("write timeout"),
			errors.New("write timeout"),
		},
	}
	failingBackend := NewWindowBackend(failingRunner)
	for i := 0; i < 3; i++ {
		if _, err := failingBackend.Increment(context.Background(), key, spec, now.Unix(), 1); err == nil {
			t.Fatalf("expected write error on attempt %d", i+1)
		}
	}
	if sm.State() != degrade.StateNormal {
		t.Fatalf("write-path failures must not degrade read StateMachine, got %s", sm.State())
	}
}

type recordingRunner struct {
	mu    sync.Mutex
	calls []recordedEval
	vals  []int64
}

type recordedEval struct {
	script string
	keys   []string
	args   []any
}

func (r *recordingRunner) Ping(_ context.Context) error { return nil }

func (r *recordingRunner) EvalString(_ context.Context, _ string, _ []string, _ ...any) (string, error) { return "", nil }

func (r *recordingRunner) EvalInt(_ context.Context, script string, keys []string, args ...any) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	idx := len(r.calls)
	r.calls = append(r.calls, recordedEval{
		script: script,
		keys:   append([]string(nil), keys...),
		args:   append([]any(nil), args...),
	})
	if idx < len(r.vals) {
		return r.vals[idx], nil
	}
	return 0, nil
}

func TestWindowBackendAddHLLAndFeatureProviderHLLFetch(t *testing.T) {
	runner := &recordingRunner{
		vals: []int64{3, 2, 5, 1, 0, 2, 9},
	}
	backend := NewWindowBackend(runner)
	spec, ok := feature.LookupHLLSpec("auth.login")
	if !ok {
		t.Fatalf("expected HLLSpec for auth.login")
	}
	now := time.Unix(1700000000, 0)
	hllKeys := feature.HLLBucketKeys("t_A", "203.0.113.0/24", spec.FeatureKey, spec, now.Unix())
	cnt, err := backend.AddHLL(context.Background(), hllKeys, "u_1", 3720, now.Unix())
	if err != nil || cnt != 3 {
		t.Fatalf("expected AddHLL cnt=3, got %d err=%v", cnt, err)
	}

	runner.mu.Lock()
	addCall := runner.calls[0]
	runner.mu.Unlock()
	if addCall.script != feature.RedisHLLWindowAddLua {
		t.Fatalf("expected RedisHLLWindowAddLua script")
	}
	if len(addCall.keys) != 60 || addCall.keys[0] != hllKeys[0] {
		t.Fatalf("unexpected HLL keys: len=%d first=%q", len(addCall.keys), addCall.keys[0])
	}
	if len(addCall.args) != 2 || addCall.args[0] != "u_1" || addCall.args[1] != 3720 {
		t.Fatalf("unexpected HLL args: %v", addCall.args)
	}

	fp := NewFeatureProvider(Config{
		Runner:   runner,
		CacheTTL: 30 * time.Second,
		NowFunc:  func() time.Time { return now },
	})

	req1 := service.DecideRequest{
		TenantID:  "t_A",
		SubjectID: "u_1",
		EventType: "auth.login",
		Payload:   map[string]any{"ip24": "203.0.113.0/24"},
	}
	got1, err := fp.Fetch(context.Background(), req1)
	if err != nil {
		t.Fatalf("fetch with ip24 failed: %v", err)
	}
	if got1["login_fail_cnt_uid"] != int64(2) || got1["login_fail_accounts_ip24"] != int64(5) {
		t.Fatalf("unexpected fetched features for req1: %+v", got1)
	}

	runner.mu.Lock()
	hllReadCall := runner.calls[2]
	runner.mu.Unlock()
	if hllReadCall.script != feature.RedisHLLWindowCountLua {
		t.Fatalf("expected RedisHLLWindowCountLua script")
	}
	if len(hllReadCall.keys) != 60 || hllReadCall.keys[0] != hllKeys[0] {
		t.Fatalf("unexpected HLL read keys: len=%d first=%q", len(hllReadCall.keys), hllReadCall.keys[0])
	}

	// Different ip24 subnet must not collide in L1 cache.
	req2 := service.DecideRequest{
		TenantID:  "t_A",
		SubjectID: "u_1",
		EventType: "auth.login",
		Payload:   map[string]any{"ip24": "203.0.114.0/24"},
	}
	got2, err := fp.Fetch(context.Background(), req2)
	if err != nil {
		t.Fatalf("fetch with second ip24 failed: %v", err)
	}
	if got2["login_fail_accounts_ip24"] != int64(0) {
		t.Fatalf("expected separate L1 cache entry for second ip24, got %+v", got2)
	}

	// Invalidate by distinctGroup clears req1's L1 cache entry.
	fp.Invalidate("t_A", "203.0.113.0/24", "auth.login")
	got1Fresh, err := fp.Fetch(context.Background(), req1)
	if err != nil {
		t.Fatalf("fetch after group invalidate failed: %v", err)
	}
	if got1Fresh["login_fail_cnt_uid"] != int64(2) || got1Fresh["login_fail_accounts_ip24"] != int64(9) {
		t.Fatalf("expected fresh HLL value 9 after invalidate, got %+v", got1Fresh)
	}
}

func TestFeatureProviderLiveSSFAndDBSCBypassL1Cache(t *testing.T) {
	srv := startMockRESPServer(t, "", 3)
	defer srv.Close()

	client := NewClient(srv.Addr(), "", 0)
	defer func() { _ = client.Close() }()

	now := time.Unix(1700000000, 0)
	ssfStore := ssf.NewMemorySignalStore()
	dbscStore := dbsc.NewMemoryStore()

	// Seed a bound DBSC session initially.
	if err := dbscStore.BindSession(context.Background(), dbsc.BoundSession{
		TenantID:  "t_live",
		SessionID: "sess_live",
		SubjectID: "u_live",
		ExpiresAt: now.Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatalf("BindSession: %v", err)
	}

	fp := NewFeatureProvider(Config{
		Runner:     client,
		SSFSignals: ssfStore,
		DBSCStore:  dbscStore,
		CacheTTL:   2 * time.Second,
		NowFunc:    func() time.Time { return now },
	})

	req := service.DecideRequest{
		TenantID:  "t_live",
		SubjectID: "u_live",
		EventType: "session.refresh",
		SID:       "sess_live",
	}

	// 1. Initial Fetch populates 2s L1 cache.
	got1, err := fp.Fetch(context.Background(), req)
	if err != nil {
		t.Fatalf("initial Fetch failed: %v", err)
	}
	if got1["dbsc_bound"] != true {
		t.Fatalf("expected dbsc_bound=true initially, got %+v", got1)
	}
	if _, hasSSF := got1["ssf_session_revoked"]; hasSSF {
		t.Fatalf("expected no ssf_session_revoked initially, got %+v", got1)
	}

	// 2. Immediately write SSF compromise signal and revoke DBSC session (without advancing clock or invalidating L1 cache).
	if err := ssfStore.SetSignal(context.Background(), "t_live", "u_live", ssf.SignalRISCCompromised, 300, now.Unix()); err != nil {
		t.Fatalf("SetSignal: %v", err)
	}
	if err := dbscStore.RevokeSession(context.Background(), "t_live", "sess_live"); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}

	// 3. Immediate next Fetch (<50ms, L1 cache hit on window counter) must reflect both changes.
	start := time.Now()
	got2, err := fp.Fetch(context.Background(), req)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("second Fetch failed: %v", err)
	}
	if elapsed >= 50*time.Millisecond {
		t.Fatalf("expected L1 cache hit fetch <50ms, took %s", elapsed)
	}
	if got2["ssf_session_revoked"] != true || got2["ssf_account_compromised"] != true {
		t.Fatalf("expected live SSF flags immediately on next Fetch, got %+v", got2)
	}
	if _, stillBound := got2["dbsc_bound"]; stillBound {
		t.Fatalf("expected dbsc_bound to be cleared immediately after revocation, got %+v", got2)
	}
	if fp.cacheHitCount.Load() != 1 {
		t.Fatalf("expected cacheHitCount=1, got %d", fp.cacheHitCount.Load())
	}
}
