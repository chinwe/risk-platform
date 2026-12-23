package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/dbsc"
	"github.com/chinwe/risk-platform/internal/ssf"
)

var (
	repoRoot       string
	binDir         string
	riskServiceBin string
	riskReplayBin  string
	authzProbeBin  string
)

func TestMain(m *testing.M) {
	root, err := findRepoRoot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "locate repo root: %v\n", err)
		os.Exit(1)
	}
	repoRoot = root
	binDir = filepath.Join(repoRoot, ".verify", "e2e_bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "create e2e bin dir: %v\n", err)
		os.Exit(1)
	}

	riskServiceBin = filepath.Join(binDir, "risk-service")
	riskReplayBin = filepath.Join(binDir, "risk-replay")
	authzProbeBin = filepath.Join(binDir, "authz-probe")

	builds := []struct {
		out string
		pkg string
	}{
		{out: riskServiceBin, pkg: "./cmd/risk-service"},
		{out: riskReplayBin, pkg: "./cmd/risk-replay"},
		{out: authzProbeBin, pkg: "./cmd/authz-probe"},
	}
	for _, b := range builds {
		cmd := exec.Command("go", "build", "-o", b.out, b.pkg)
		cmd.Dir = repoRoot
		if out, err := cmd.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build %s failed: %v\n%s\n", b.pkg, err, string(out))
			_ = os.RemoveAll(binDir)
			os.Exit(1)
		}
	}

	code := m.Run()
	_ = os.RemoveAll(binDir)
	os.Exit(code)
}

func findRepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("go.mod not found")
		}
		dir = parent
	}
}

func reserveLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type runningService struct {
	addr   string
	base   string
	cmd    *exec.Cmd
	logs   *bytes.Buffer
	logMu  sync.Mutex
	exited chan error
}

type lockedBuffer struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func startRiskService(t *testing.T, extraArgs ...string) *runningService {
	t.Helper()
	addr := reserveLoopbackAddr(t)
	hasRulesDir := false
	for _, a := range extraArgs {
		if strings.HasPrefix(a, "-rules-dir") || strings.HasPrefix(a, "--rules-dir") {
			hasRulesDir = true
			break
		}
	}
	args := []string{"-addr=" + addr}
	if !hasRulesDir {
		args = append(args, "-rules-dir="+filepath.Join(repoRoot, "configs", "rules"))
	}
	args = append(args, extraArgs...)

	rs := &runningService{
		addr:   addr,
		base:   "http://" + addr,
		logs:   &bytes.Buffer{},
		exited: make(chan error, 1),
	}
	cmd := exec.Command(riskServiceBin, args...)
	cmd.Dir = repoRoot
	lw := lockedBuffer{mu: &rs.logMu, buf: rs.logs}
	cmd.Stdout = lw
	cmd.Stderr = lw
	if err := cmd.Start(); err != nil {
		t.Fatalf("start risk-service: %v", err)
	}
	rs.cmd = cmd
	go func() {
		rs.exited <- cmd.Wait()
	}()

	t.Cleanup(func() {
		rs.stop(t)
	})

	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-rs.exited:
			rs.exited <- err
			t.Fatalf("risk-service exited early (%v):\n%s", err, rs.logOutput())
		default:
		}
		resp, err := client.Get(rs.base + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return rs
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("risk-service did not become ready:\n%s", rs.logOutput())
	return nil
}

func (rs *runningService) logOutput() string {
	rs.logMu.Lock()
	defer rs.logMu.Unlock()
	return rs.logs.String()
}

func (rs *runningService) stop(t *testing.T) {
	t.Helper()
	if rs == nil || rs.cmd == nil || rs.cmd.Process == nil {
		return
	}
	select {
	case <-rs.exited:
		return
	default:
	}
	_ = rs.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-rs.exited:
	case <-time.After(5 * time.Second):
		_ = rs.cmd.Process.Kill()
		<-rs.exited
	}
}

func (rs *runningService) terminateAndWait(t *testing.T) {
	t.Helper()
	if err := rs.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}
	select {
	case err := <-rs.exited:
		if err != nil {
			t.Fatalf("risk-service clean exit failed: %v\n%s", err, rs.logOutput())
		}
	case <-time.After(5 * time.Second):
		_ = rs.cmd.Process.Kill()
		t.Fatalf("risk-service did not exit within 5s:\n%s", rs.logOutput())
	}
	rs.cmd = nil
}

type evaluateResp struct {
	DecisionID     string `json:"decisionId"`
	Effect         string `json:"effect"`
	ReasonCategory string `json:"reasonCategory"`
	TTLSec         int    `json:"ttlSec"`
	Challenge      *struct {
		Type         string   `json:"type"`
		Method       string   `json:"method"`
		Alternatives []string `json:"alternatives"`
	} `json:"challenge"`
	Obligations []string `json:"obligations"`
	Degraded    bool     `json:"degraded"`
	EvaluatedAt string   `json:"evaluatedAt"`
}

func postEvaluate(t *testing.T, baseURL string, body map[string]any) (int, []byte, evaluateResp) {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Post(baseURL+"/v1/risk/evaluate", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("POST /v1/risk/evaluate: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read evaluate body: %v", err)
	}
	var parsed evaluateResp
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("decode evaluate json (%s): %v", string(raw), err)
		}
	}
	return resp.StatusCode, raw, parsed
}

func getMetrics(t *testing.T, baseURL string) string {
	t.Helper()
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(baseURL + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /metrics: %v", err)
	}
	return string(raw)
}

func assertNoWireLeakage(t *testing.T, raw []byte, forbidden ...string) {
	t.Helper()
	s := string(raw)
	for _, token := range forbidden {
		if strings.Contains(s, token) {
			t.Fatalf("wire response leaked forbidden token %q: %s", token, s)
		}
	}
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

func copyRulesDir(t *testing.T, dst string) {
	t.Helper()
	src := filepath.Join(repoRoot, "configs", "rules")
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("read rules dir: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), data, 0o644); err != nil {
			t.Fatalf("write %s: %v", e.Name(), err)
		}
	}
}

type fakeRESPServer struct {
	ln       net.Listener
	password string
	failMode atomic.Bool
	evalVal  atomic.Int64
	mu       sync.Mutex
	scripts  map[string]string
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
}

func startFakeRESPServer(t *testing.T, password string, defaultEvalVal int64) *fakeRESPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake redis: %v", err)
	}
	s := &fakeRESPServer{
		ln:       ln,
		password: password,
		scripts:  make(map[string]string),
		conns:    make(map[net.Conn]struct{}),
	}
	s.evalVal.Store(defaultEvalVal)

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
				s.serveConn(c)
			}(conn)
		}
	}()

	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return s
}

func (s *fakeRESPServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *fakeRESPServer) serveConn(c net.Conn) {
	r := bufio.NewReader(c)
	w := bufio.NewWriter(c)
	for {
		args, err := readRESPCommand(r)
		if err != nil || len(args) == 0 {
			return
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
			if len(args) < 2 || args[1] != s.password {
				_, _ = w.WriteString("-ERR invalid password\r\n")
			} else {
				_, _ = w.WriteString("+OK\r\n")
			}
		case "PING":
			if s.failMode.Load() {
				_, _ = w.WriteString("-ERR injected failure\r\n")
			} else {
				_, _ = w.WriteString("+PONG\r\n")
			}
		case "EVAL", "EVALSHA":
			if s.failMode.Load() {
				_, _ = w.WriteString("-ERR injected redis failure\r\n")
			} else if len(args) < 3 {
				_, _ = w.WriteString("-ERR wrong number of arguments\r\n")
			} else {
				if cmd == "EVALSHA" {
					s.mu.Lock()
					_, ok := s.scripts[strings.ToLower(args[1])]
					s.mu.Unlock()
					if !ok {
						_, _ = w.WriteString("-NOSCRIPT No matching script. Please use EVAL.\r\n")
						break
					}
				} else {
					sum := sha1.Sum([]byte(args[1]))
					sha := hex.EncodeToString(sum[:])
					s.mu.Lock()
					s.scripts[sha] = args[1]
					s.mu.Unlock()
				}
				val := s.evalVal.Load()
				if len(args) >= 4 {
					key := args[3]
					switch {
					case key == "risk:degrade:leases":
						val = 0
					case strings.Contains(key, "login_fail_accounts_ip24"):
						val = 20
					case strings.Contains(key, "did_account_cnt_7d"):
						val = 3
					}
				}
				_, _ = fmt.Fprintf(w, ":%d\r\n", val)
			}
		default:
			_, _ = w.WriteString("-ERR unsupported command\r\n")
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

func readRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("expected array, got %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n < 0 {
		return nil, fmt.Errorf("invalid array length %q", line)
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hdr = strings.TrimRight(hdr, "\r\n")
		if !strings.HasPrefix(hdr, "$") {
			return nil, fmt.Errorf("expected bulk string, got %q", hdr)
		}
		sz, err := strconv.Atoi(hdr[1:])
		if err != nil || sz < 0 {
			return nil, fmt.Errorf("invalid bulk length %q", hdr)
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:sz]))
	}
	return args, nil
}

func TestE2E_LiveRedisFeatureFetchAndDegradeTransition(t *testing.T) {
	redisSrv := startFakeRESPServer(t, "e2e-redis-pass", 20)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	srv := startRiskService(t,
		"-redis-addr="+redisSrv.Addr(),
		"-redis-password=e2e-redis-pass",
		"-audit-jsonl="+auditPath,
	)

	status, raw, resp := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "req-redis-1",
		"subjectType": "user",
		"subjectId":   "u_redis_1",
		"tenantId":    "t_redis",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-redis-1",
		"payload":     map[string]any{"result": "fail"},
		"features": map[string]any{
			"login_fail_accounts_ip24": 20,
			"did_account_cnt_7d":       4,
			"asn_type":                 "broadband",
		},
	})
	if status != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", status, string(raw))
	}
	if resp.Effect != "REJECT" || resp.Degraded {
		t.Fatalf("expected REJECT non-degraded, got %+v", resp)
	}
	assertNoWireLeakage(t, raw, "score", "hits", "R-01", "featureSnapshot", "cohort", "shadow", "tenantTier")

	redisSrv.failMode.Store(true)

	status, raw, sensitiveResp := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "req-redis-deg-sens",
		"subjectType": "user",
		"subjectId":   "u_redis_deg_1",
		"tenantId":    "t_redis",
		"action":      "auth.recovery",
		"eventType":   "auth.recovery",
		"sid":         "sid-redis-deg-1",
		"payload":     map[string]any{},
		"features":    map[string]any{},
	})
	if status != http.StatusOK {
		t.Fatalf("expected 200 on degraded sensitive action, got %d: %s", status, string(raw))
	}
	if sensitiveResp.Effect != "REJECT" || !sensitiveResp.Degraded {
		t.Fatalf("expected fail-closed REJECT degraded=true, got %+v", sensitiveResp)
	}

	status, raw, entryResp := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "req-redis-deg-entry",
		"subjectType": "user",
		"subjectId":   "u_redis_deg_2",
		"tenantId":    "t_redis",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-redis-deg-2",
		"payload":     map[string]any{"result": "fail"},
		"features":    map[string]any{},
	})
	if status != http.StatusOK {
		t.Fatalf("expected 200 on degraded entry action, got %d: %s", status, string(raw))
	}
	if entryResp.Effect != "CHALLENGE" || !entryResp.Degraded {
		t.Fatalf("expected CHALLENGE degraded=true, got %+v", entryResp)
	}
	if !containsString(entryResp.Obligations, "force_mfa") {
		t.Fatalf("expected obligations to contain force_mfa, got %v", entryResp.Obligations)
	}

	metrics := getMetrics(t, srv.base)
	if !strings.Contains(metrics, `risk_feature_fetch_total{source="redis",outcome="hit"} 1`) {
		t.Fatalf("missing redis hit metric in:\n%s", metrics)
	}
	if !strings.Contains(metrics, `risk_feature_fetch_total{source="redis",outcome="error"}`) {
		t.Fatalf("missing redis error metric in:\n%s", metrics)
	}
	if !strings.Contains(metrics, `risk_feature_fetch_duration_seconds_bucket{le="+Inf"}`) {
		t.Fatalf("missing redis fetch duration histogram in:\n%s", metrics)
	}
	if !strings.Contains(metrics, `risk_evaluate_duration_seconds_bucket{le="+Inf"}`) {
		t.Fatalf("missing evaluate duration histogram +Inf bucket in:\n%s", metrics)
	}
	if !strings.Contains(metrics, `risk_evaluate_duration_seconds_count`) {
		t.Fatalf("missing evaluate duration histogram count in:\n%s", metrics)
	}
}

func TestE2E_MultiTenantProInstallerLayering(t *testing.T) {
	srv := startRiskService(t)

	burstFeatures := map[string]any{
		"login_fail_accounts_ip24": 20,
		"did_account_cnt_7d":       3,
		"asn_type":                 "broadband",
	}

	_, rawDefault, respDefault := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "req-mt-default",
		"subjectType": "user",
		"subjectId":   "u_mt_1",
		"tenantId":    "t_c_1",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-mt-1",
		"payload":     map[string]any{"result": "fail"},
		"features":    burstFeatures,
	})
	if respDefault.Effect != "REJECT" {
		t.Fatalf("expected default tier REJECT, got %s", respDefault.Effect)
	}
	assertNoWireLeakage(t, rawDefault, "tenantTier", "R-01-PRO", "score", "hits")

	_, _, respConsumer := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "req-mt-consumer",
		"subjectType": "user",
		"subjectId":   "u_mt_2",
		"tenantId":    "t_c_2",
		"tenantTier":  "consumer",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-mt-2",
		"payload":     map[string]any{"result": "fail"},
		"features":    burstFeatures,
	})
	if respConsumer.Effect != "REJECT" {
		t.Fatalf("expected consumer tier REJECT, got %s", respConsumer.Effect)
	}

	_, rawProPass, respProPass := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "req-mt-pro-pass",
		"subjectType": "user",
		"subjectId":   "u_mt_3",
		"tenantId":    "t_pro_1",
		"tenantTier":  "pro_installer",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-mt-3",
		"payload":     map[string]any{"result": "fail"},
		"features":    burstFeatures,
	})
	if respProPass.Effect != "PASS" {
		t.Fatalf("expected pro_installer normal burst PASS, got %s", respProPass.Effect)
	}
	assertNoWireLeakage(t, rawProPass, "tenantTier", "R-01-PRO", "score", "hits")

	_, rawProHit, respProHit := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "req-mt-pro-hit",
		"subjectType": "user",
		"subjectId":   "u_mt_4",
		"tenantId":    "t_pro_1",
		"tenantTier":  "pro_installer",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-mt-4",
		"payload":     map[string]any{"result": "fail"},
		"features": map[string]any{
			"login_fail_accounts_ip24": 20,
			"did_account_cnt_7d":       12,
			"asn_type":                 "broadband",
		},
	})
	if respProHit.Effect != "CHALLENGE" {
		t.Fatalf("expected pro_installer high burst CHALLENGE, got %s", respProHit.Effect)
	}
	if respProHit.Challenge == nil ||
		!containsString(respProHit.Challenge.Alternatives, "passkey") ||
		!containsString(respProHit.Challenge.Alternatives, "totp") {
		t.Fatalf("expected challenge alternatives to include passkey and totp, got %+v", respProHit.Challenge)
	}
	assertNoWireLeakage(t, rawProHit, "tenantTier", "R-01-PRO", "score", "hits")
}

func TestE2E_PolicyShadowCanaryAndSIGHUPHotReload(t *testing.T) {
	primaryDir := t.TempDir()
	candDir := t.TempDir()
	copyRulesDir(t, primaryDir)
	copyRulesDir(t, candDir)

	candR01Path := filepath.Join(candDir, "R-01.yaml")
	candR01Raw, err := os.ReadFile(candR01Path)
	if err != nil {
		t.Fatalf("read candidate R-01.yaml: %v", err)
	}
	tweaked := strings.Replace(string(candR01Raw), "decision: REJECT", "decision: CHALLENGE", 1)
	tweaked = strings.ReplaceAll(tweaked, "expect: REJECT", "expect: CHALLENGE")
	if err := os.WriteFile(candR01Path, []byte(tweaked), 0o644); err != nil {
		t.Fatalf("write tweaked candidate R-01.yaml: %v", err)
	}

	shadowSrv := startRiskService(t,
		"-rules-dir="+primaryDir,
		"-candidate-rules-dir="+candDir,
		"-candidate-version=v1-shadow",
		"-routing-mode=shadow",
	)

	r01Req := map[string]any{
		"requestId":   "req-shadow-1",
		"subjectType": "user",
		"subjectId":   "u_shadow_1",
		"tenantId":    "t_shadow",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-shadow-1",
		"payload":     map[string]any{"result": "fail"},
		"features": map[string]any{
			"login_fail_accounts_ip24": 20,
			"did_account_cnt_7d":       4,
			"asn_type":                 "broadband",
		},
	}

	_, _, resp := postEvaluate(t, shadowSrv.base, r01Req)
	if resp.Effect != "REJECT" {
		t.Fatalf("expected live shadow-mode decision REJECT, got %s", resp.Effect)
	}

	metrics := getMetrics(t, shadowSrv.base)
	for _, want := range []string{
		`risk_policy_route_total{cohort="primary"`,
		`risk_shadow_eval_total{outcome="diff"`,
		`risk_shadow_diff_total{from="REJECT",to="CHALLENGE"`,
		`risk_rule_eval_total{rule_id="R-01",outcome="hit"} 1`,
		`risk_evaluate_duration_seconds_bucket{le="+Inf"}`,
		`risk_evaluate_duration_seconds_count`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("expected metrics to contain %q, got:\n%s", want, metrics)
		}
	}

	primaryR01Path := filepath.Join(primaryDir, "R-01.yaml")
	validR01, err := os.ReadFile(primaryR01Path)
	if err != nil {
		t.Fatalf("read primary R-01.yaml: %v", err)
	}
	if err := os.WriteFile(primaryR01Path, []byte("id: R-01\nexpr: \"login_fail_accounts_ip24 >= 5\"\n"), 0o644); err != nil {
		t.Fatalf("corrupt primary R-01.yaml: %v", err)
	}
	if err := shadowSrv.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP (corrupt): %v", err)
	}
	waitForMetric(t, shadowSrv.base, `risk_policy_reload_total{outcome="rejected"} 1`)

	client := &http.Client{Timeout: 2 * time.Second}
	readyResp, err := client.Get(shadowSrv.base + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz after rejected reload: %v", err)
	}
	_ = readyResp.Body.Close()
	if readyResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /readyz 200 after rejected reload, got %d", readyResp.StatusCode)
	}

	_, _, afterRejectResp := postEvaluate(t, shadowSrv.base, r01Req)
	if afterRejectResp.Effect != "REJECT" {
		t.Fatalf("expected previous snapshot REJECT after rejected reload, got %s", afterRejectResp.Effect)
	}

	if err := os.WriteFile(primaryR01Path, validR01, 0o644); err != nil {
		t.Fatalf("restore primary R-01.yaml: %v", err)
	}
	if err := shadowSrv.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP (restore): %v", err)
	}
	waitForMetric(t, shadowSrv.base, `risk_policy_reload_total{outcome="success"} 1`)

	canarySrv := startRiskService(t,
		"-rules-dir="+primaryDir,
		"-candidate-rules-dir="+candDir,
		"-candidate-version=v1-canary",
		"-routing-mode=canary",
		"-canary-pct=50",
	)

	seenEffects := make(map[string]bool)
	for i := 0; i < 12; i++ {
		subject := fmt.Sprintf("u_canary_%d", i)
		var firstEffect string
		for attempt := 0; attempt < 3; attempt++ {
			_, _, cResp := postEvaluate(t, canarySrv.base, map[string]any{
				"requestId":   fmt.Sprintf("req-canary-%d-%d", i, attempt),
				"subjectType": "user",
				"subjectId":   subject,
				"tenantId":    "t_canary",
				"action":      "auth.login",
				"eventType":   "auth.login",
				"sid":         fmt.Sprintf("sid-canary-%d", i),
				"payload":     map[string]any{"result": "fail"},
				"features": map[string]any{
					"login_fail_accounts_ip24": 20,
					"did_account_cnt_7d":       4,
					"asn_type":                 "broadband",
				},
			})
			if attempt == 0 {
				firstEffect = cResp.Effect
			} else if cResp.Effect != firstEffect {
				t.Fatalf("non-deterministic canary effect for %s: first=%s retry=%s", subject, firstEffect, cResp.Effect)
			}
			seenEffects[cResp.Effect] = true
		}
	}
	if !seenEffects["REJECT"] || !seenEffects["CHALLENGE"] {
		t.Fatalf("expected 50%% canary to exercise both primary (REJECT) and canary (CHALLENGE), got %v", seenEffects)
	}
}

func waitForMetric(t *testing.T, baseURL, substr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(getMetrics(t, baseURL), substr) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for metric %q; latest:\n%s", substr, getMetrics(t, baseURL))
}

func TestE2E_IdempotencyAndSingleDecisionReplay(t *testing.T) {
	srv := startRiskService(t)

	reqBody := map[string]any{
		"requestId":      "req-idem-1",
		"idempotencyKey": "idem-e2e-key-1",
		"subjectType":    "user",
		"subjectId":      "u_idem_1",
		"tenantId":       "t_idem",
		"action":         "auth.login",
		"eventType":      "auth.login",
		"sid":            "sid-idem-1",
		"payload":        map[string]any{"result": "fail"},
		"features": map[string]any{
			"login_fail_accounts_ip24": 20,
			"did_account_cnt_7d":       3,
			"asn_type":                 "broadband",
		},
	}

	_, _, first := postEvaluate(t, srv.base, reqBody)
	_, _, second := postEvaluate(t, srv.base, reqBody)
	if first.DecisionID == "" || first.DecisionID != second.DecisionID {
		t.Fatalf("expected identical decisionId, got first=%q second=%q", first.DecisionID, second.DecisionID)
	}
	if first.Effect != "REJECT" || second.Effect != first.Effect {
		t.Fatalf("expected identical REJECT effect, got first=%q second=%q", first.Effect, second.Effect)
	}

	replayPayload, _ := json.Marshal(map[string]string{"decisionId": first.DecisionID})
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Post(srv.base+"/v1/risk/replay", "application/json", bytes.NewReader(replayPayload))
	if err != nil {
		t.Fatalf("POST /v1/risk/replay: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on replay, got %d: %s", resp.StatusCode, string(raw))
	}
	var replayOut struct {
		Consistent bool `json:"consistent"`
		Replayed   struct {
			Effect string `json:"effect"`
		} `json:"replayed"`
	}
	if err := json.Unmarshal(raw, &replayOut); err != nil {
		t.Fatalf("decode replay json: %v", err)
	}
	if !replayOut.Consistent || replayOut.Replayed.Effect != first.Effect {
		t.Fatalf("expected consistent replay matching %s, got %+v", first.Effect, replayOut)
	}
}

func TestE2E_SSFSignalPushDelivery(t *testing.T) {
	secret := "e2e-ssf-hmac-secret"
	issuer := "https://idp.e2e.local"
	audience := "https://risk.e2e.local/v1/signals/ssf"

	srv := startRiskService(t,
		"-ssf-hmac-secret="+secret,
		"-ssf-issuers="+issuer,
		"-ssf-audience="+audience,
	)

	token, err := ssf.SignHS256(ssf.SETClaims{
		Iss: issuer,
		Iat: time.Now().Unix(),
		Jti: "jti-e2e-1",
		Aud: ssf.Audience{audience},
		SubID: &ssf.SubjectID{
			Format: "opaque",
			ID:     "u_ssf_1",
		},
		Events: map[string]map[string]any{
			ssf.EventSessionRevoked: {
				"reason": "e2e_test_revocation",
			},
		},
	}, []byte(secret))
	if err != nil {
		t.Fatalf("sign SET: %v", err)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	postSET := func(contentType, body string) (int, []byte) {
		req, err := http.NewRequest(http.MethodPost, srv.base+"/v1/signals/ssf", strings.NewReader(body))
		if err != nil {
			t.Fatalf("new ssf request: %v", err)
		}
		req.Header.Set("Content-Type", contentType)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /v1/signals/ssf: %v", err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	code, body := postSET("application/secevent+jwt", token)
	if code != http.StatusAccepted {
		t.Fatalf("expected 202 for valid SET, got %d: %s", code, string(body))
	}

	code, body = postSET("application/secevent+jwt", token)
	if code != http.StatusAccepted {
		t.Fatalf("expected 202 for duplicate SET, got %d: %s", code, string(body))
	}
	metrics := getMetrics(t, srv.base)
	if !strings.Contains(metrics, `risk_ssf_signals_total{event_type="session-revoked",outcome="duplicate"} 1`) {
		t.Fatalf("expected duplicate SSF metric, got:\n%s", metrics)
	}

	parts := strings.Split(token, ".")
	sig := parts[2]
	if sig[0] == 'A' {
		parts[2] = "Z" + sig[1:]
	} else {
		parts[2] = "A" + sig[1:]
	}
	tampered := strings.Join(parts, ".")
	code, body = postSET("application/secevent+jwt", tampered)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for tampered SET, got %d: %s", code, string(body))
	}
	var derr struct {
		Err string `json:"err"`
	}
	if err := json.Unmarshal(body, &derr); err != nil || derr.Err != "authentication_failed" {
		t.Fatalf("expected authentication_failed, got %s", string(body))
	}

	code, body = postSET("application/json", token)
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong content-type, got %d: %s", code, string(body))
	}
	derr.Err = ""
	if err := json.Unmarshal(body, &derr); err != nil || derr.Err != "invalid_request" {
		t.Fatalf("expected invalid_request, got %s", string(body))
	}
}

func TestE2E_AuditJSONLToRiskReplayCLIGate(t *testing.T) {
	tmpDir := t.TempDir()
	auditPath := filepath.Join(tmpDir, "decisions.jsonl")
	srv := startRiskService(t, "-audit-jsonl="+auditPath)

	requests := []map[string]any{
		{
			"requestId":   "req-aud-r01",
			"subjectType": "user",
			"subjectId":   "u_aud_1",
			"tenantId":    "t_c",
			"action":      "auth.login",
			"eventType":   "auth.login",
			"sid":         "sid-aud-1",
			"payload":     map[string]any{"result": "fail"},
			"features": map[string]any{
				"login_fail_accounts_ip24": 20,
				"did_account_cnt_7d":       3,
				"asn_type":                 "broadband",
			},
		},
		{
			"requestId":   "req-aud-r01-pro",
			"subjectType": "user",
			"subjectId":   "u_aud_2",
			"tenantId":    "t_pro",
			"tenantTier":  "pro_installer",
			"action":      "auth.login",
			"eventType":   "auth.login",
			"sid":         "sid-aud-2",
			"payload":     map[string]any{"result": "fail"},
			"features": map[string]any{
				"login_fail_accounts_ip24": 20,
				"did_account_cnt_7d":       3,
				"asn_type":                 "broadband",
			},
		},
		{
			"requestId":   "req-aud-r05",
			"subjectType": "user",
			"subjectId":   "u_aud_3",
			"tenantId":    "t_c",
			"action":      "session.refresh",
			"eventType":   "session.refresh",
			"sid":         "sid-aud-3",
			"payload":     map[string]any{},
			"features": map[string]any{
				"dbsc_bound":             false,
				"session_ip_asn_changed": true,
				"session_ja4_changed":    true,
			},
		},
		{
			"requestId":   "req-aud-r06",
			"subjectType": "user",
			"subjectId":   "u_aud_4",
			"tenantId":    "t_c",
			"action":      "oauth.consent",
			"eventType":   "oauth.consent",
			"sid":         "sid-aud-4",
			"payload":     map[string]any{},
			"features": map[string]any{
				"oauth_device_code_flow": true,
				"oauth_app_verified":     false,
				"oauth_high_priv_scope":  true,
			},
		},
	}
	for _, r := range requests {
		status, raw, _ := postEvaluate(t, srv.base, r)
		if status != http.StatusOK {
			t.Fatalf("evaluate failed (%d): %s", status, string(raw))
		}
	}

	srv.terminateAndWait(t)

	rulesDir := filepath.Join(repoRoot, "configs", "rules")
	out, err := exec.Command(riskReplayBin,
		"-input", auditPath,
		"-baseline", rulesDir,
		"-candidate", rulesDir,
		"-format", "json",
	).CombinedOutput()
	if err != nil {
		t.Fatalf("risk-replay same-rules failed: %v\n%s", err, string(out))
	}
	var report struct {
		Total         int  `json:"total"`
		Changed       int  `json:"changed"`
		Deterministic bool `json:"deterministic"`
		GatePassed    bool `json:"gatePassed"`
	}
	if err := json.Unmarshal(out, &report); err != nil {
		t.Fatalf("decode risk-replay json: %v\n%s", err, string(out))
	}
	if report.Total != 4 || report.Changed != 0 || !report.Deterministic || !report.GatePassed {
		t.Fatalf("unexpected same-rules replay report: %+v", report)
	}

	stricterCandDir := filepath.Join(tmpDir, "stricter_candidate")
	if err := os.MkdirAll(stricterCandDir, 0o755); err != nil {
		t.Fatalf("mkdir stricter candidate dir: %v", err)
	}
	copyRulesDir(t, stricterCandDir)
	proPath := filepath.Join(stricterCandDir, "R-01-PRO.yaml")
	proRaw, err := os.ReadFile(proPath)
	if err != nil {
		t.Fatalf("read R-01-PRO.yaml: %v", err)
	}
	stricter := strings.Replace(string(proRaw), "jgte(did_account_cnt_7d, 10)", "jgte(did_account_cnt_7d, 2)", 1)
	stricter = strings.Replace(stricter, "did_account_cnt_7d: 3", "did_account_cnt_7d: 1", 1)
	stricter = strings.Replace(stricter, "did_account_cnt_7d: 10", "did_account_cnt_7d: 2", 1)
	if err := os.WriteFile(proPath, []byte(stricter), 0o644); err != nil {
		t.Fatalf("write stricter R-01-PRO.yaml: %v", err)
	}

	cmdViol := exec.Command(riskReplayBin,
		"-input", auditPath,
		"-baseline", rulesDir,
		"-candidate", stricterCandDir,
		"-max-new-challenge-rate", "0.001",
		"-format", "json",
	)
	violOut, violErr := cmdViol.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(violErr, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("expected risk-replay exit 1 on gate violation, got err=%v\n%s", violErr, string(violOut))
	}

	cmdMissing := exec.Command(riskReplayBin,
		"-input", filepath.Join(tmpDir, "does-not-exist.jsonl"),
		"-baseline", rulesDir,
		"-candidate", rulesDir,
	)
	_, missingErr := cmdMissing.CombinedOutput()
	if !errors.As(missingErr, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("expected risk-replay exit 2 on missing input, got err=%v", missingErr)
	}
}

func TestE2E_AuthzProbeCLIDemo(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, authzProbeBin, "--demo")
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("expected authz-probe --demo exit 1, got err=%v\n%s", err, string(out))
	}
	text := string(out)
	if !strings.Contains(text, "VULNERABLE") || !strings.Contains(text, "EXISTENCE_LEAK") {
		t.Fatalf("expected demo findings in output, got:\n%s", text)
	}
}

func TestE2E_PostLoginDefenseAndFallbackSemantics(t *testing.T) {
	srv := startRiskService(t)

	cases := []struct {
		name           string
		req            map[string]any
		wantEffect     string
		wantObligation string
	}{
		{
			name: "R-05_session_refresh",
			req: map[string]any{
				"requestId":   "req-pl-r05",
				"subjectType": "user",
				"subjectId":   "u_pl_1",
				"tenantId":    "t_pl",
				"action":      "session.refresh",
				"eventType":   "session.refresh",
				"sid":         "sid-pl-1",
				"payload":     map[string]any{},
				"features": map[string]any{
					"dbsc_bound":             false,
					"session_ip_asn_changed": true,
					"session_ja4_changed":    true,
				},
			},
			wantEffect: "REJECT",
		},
		{
			name: "R-06_oauth_consent",
			req: map[string]any{
				"requestId":   "req-pl-r06",
				"subjectType": "user",
				"subjectId":   "u_pl_2",
				"tenantId":    "t_pl",
				"action":      "oauth.consent",
				"eventType":   "oauth.consent",
				"sid":         "sid-pl-2",
				"payload":     map[string]any{},
				"features": map[string]any{
					"oauth_device_code_flow": true,
					"oauth_app_verified":     false,
					"oauth_high_priv_scope":  true,
				},
			},
			wantEffect: "REJECT",
		},
		{
			name: "R-07_auth_recovery",
			req: map[string]any{
				"requestId":   "req-pl-r07",
				"subjectType": "user",
				"subjectId":   "u_pl_3",
				"tenantId":    "t_pl",
				"action":      "auth.recovery",
				"eventType":   "auth.recovery",
				"sid":         "sid-pl-3",
				"payload":     map[string]any{},
				"features": map[string]any{
					"recovery_aal_downgraded": true,
					"account_aal":             "AAL3",
				},
			},
			wantEffect: "REJECT",
		},
		{
			name: "R-08_agent_tool_call",
			req: map[string]any{
				"requestId":   "req-pl-r08",
				"subjectType": "agent",
				"subjectId":   "agent_1",
				"tenantId":    "t_pl",
				"action":      "agent.tool_call",
				"eventType":   "agent.tool_call",
				"sid":         "sid-pl-4",
				"payload":     map[string]any{},
				"features": map[string]any{
					"agent_sensitive_tool":   true,
					"dpop_bound":             false,
					"agent_tool_call_cnt_1m": 1,
				},
			},
			wantEffect: "CHALLENGE",
		},
		{
			name: "FallbackDefault_dbsc_bound_omitted",
			req: map[string]any{
				"requestId":   "req-pl-fb-default",
				"subjectType": "user",
				"subjectId":   "u_pl_5",
				"tenantId":    "t_pl",
				"action":      "session.refresh",
				"eventType":   "session.refresh",
				"sid":         "sid-pl-5",
				"payload":     map[string]any{},
				"features": map[string]any{
					"session_ip_asn_changed": true,
					"session_ja4_changed":    true,
				},
			},
			wantEffect: "REJECT",
		},
		{
			name: "FallbackChallenge_login_fail_accounts_ip24_omitted",
			req: map[string]any{
				"requestId":   "req-pl-fb-challenge",
				"subjectType": "user",
				"subjectId":   "u_pl_6",
				"tenantId":    "t_pl",
				"action":      "auth.login",
				"eventType":   "auth.login",
				"sid":         "sid-pl-6",
				"payload":     map[string]any{"result": "fail"},
				"features": map[string]any{
					"did_account_cnt_7d": 1,
					"asn_type":           "broadband",
				},
			},
			wantEffect:     "CHALLENGE",
			wantObligation: "feature_fallback_challenge",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, raw, resp := postEvaluate(t, srv.base, tc.req)
			if status != http.StatusOK {
				t.Fatalf("expected 200, got %d: %s", status, string(raw))
			}
			if resp.Effect != tc.wantEffect {
				t.Fatalf("expected effect %s, got %s (raw=%s)", tc.wantEffect, resp.Effect, string(raw))
			}
			if tc.wantObligation != "" && !containsString(resp.Obligations, tc.wantObligation) {
				t.Fatalf("expected obligation %q, got %v", tc.wantObligation, resp.Obligations)
			}
		})
	}
}

func TestE2E_AdminPolicyRoutingAndRollback(t *testing.T) {
	candDir := t.TempDir()
	copyRulesDir(t, candDir)

	candR01Path := filepath.Join(candDir, "R-01.yaml")
	candR01Raw, err := os.ReadFile(candR01Path)
	if err != nil {
		t.Fatalf("read candidate R-01.yaml: %v", err)
	}
	tweaked := strings.Replace(string(candR01Raw), "decision: REJECT", "decision: CHALLENGE", 1)
	tweaked = strings.ReplaceAll(tweaked, "expect: REJECT", "expect: CHALLENGE")
	if err := os.WriteFile(candR01Path, []byte(tweaked), 0o644); err != nil {
		t.Fatalf("write tweaked candidate R-01.yaml: %v", err)
	}

	adminAddr := reserveLoopbackAddr(t)
	adminBase := "http://" + adminAddr
	const adminToken = "e2e-admin-secret"

	srv := startRiskService(t,
		"-admin-addr="+adminAddr,
		"-admin-token="+adminToken,
		"-candidate-rules-dir="+candDir,
		"-candidate-version=v1-cand-e2e",
		"-routing-mode=primary_only",
	)

	client := &http.Client{Timeout: 3 * time.Second}

	dataAdminResp, err := client.Get(srv.base + "/admin/v1/policy/routing")
	if err != nil {
		t.Fatalf("GET data-plane /admin/v1/policy/routing: %v", err)
	}
	_ = dataAdminResp.Body.Close()
	if dataAdminResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on data-plane admin path, got %d", dataAdminResp.StatusCode)
	}

	var unauthStatus int
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get(adminBase + "/admin/v1/policy/routing")
		if err == nil {
			unauthStatus = resp.StatusCode
			_ = resp.Body.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if unauthStatus != http.StatusUnauthorized {
		t.Fatalf("expected 401 on admin port without token, got %d", unauthStatus)
	}

	evalBurst := func(reqID string) evaluateResp {
		t.Helper()
		status, raw, resp := postEvaluate(t, srv.base, map[string]any{
			"requestId":   reqID,
			"subjectType": "user",
			"subjectId":   "u_admin_1",
			"tenantId":    "t_admin",
			"action":      "auth.login",
			"eventType":   "auth.login",
			"sid":         "sid-admin-1",
			"payload":     map[string]any{"result": "fail"},
			"features": map[string]any{
				"login_fail_accounts_ip24": 20,
				"did_account_cnt_7d":       4,
				"asn_type":                 "broadband",
			},
		})
		if status != http.StatusOK {
			t.Fatalf("POST /v1/risk/evaluate expected 200, got %d: %s", status, string(raw))
		}
		return resp
	}

	before := evalBurst("req-admin-before")
	if before.Effect != "REJECT" {
		t.Fatalf("expected REJECT in primary_only mode, got %s", before.Effect)
	}

	putReq, err := http.NewRequest(http.MethodPut, adminBase+"/admin/v1/policy/routing", strings.NewReader(`{"mode":"canary","canaryPct":100,"actor":"e2e","reason":"cutover"}`))
	if err != nil {
		t.Fatalf("new PUT request: %v", err)
	}
	putReq.Header.Set("Authorization", "Bearer "+adminToken)
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := client.Do(putReq)
	if err != nil {
		t.Fatalf("PUT /admin/v1/policy/routing: %v", err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /admin/v1/policy/routing expected 200, got %d: %s", putResp.StatusCode, string(putBody))
	}

	during := evalBurst("req-admin-canary")
	if during.Effect != "CHALLENGE" {
		t.Fatalf("expected CHALLENGE after live canary 100%% cutover, got %s", during.Effect)
	}

	rbReq, err := http.NewRequest(http.MethodPost, adminBase+"/admin/v1/policy/rollback", strings.NewReader(`{"actor":"e2e","reason":"revert"}`))
	if err != nil {
		t.Fatalf("new rollback request: %v", err)
	}
	rbReq.Header.Set("Authorization", "Bearer "+adminToken)
	rbReq.Header.Set("Content-Type", "application/json")
	rbResp, err := client.Do(rbReq)
	if err != nil {
		t.Fatalf("POST /admin/v1/policy/rollback: %v", err)
	}
	rbBody, _ := io.ReadAll(rbResp.Body)
	_ = rbResp.Body.Close()
	if rbResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /admin/v1/policy/rollback expected 200, got %d: %s", rbResp.StatusCode, string(rbBody))
	}
	var rbView struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(rbBody, &rbView); err != nil {
		t.Fatalf("decode rollback response: %v", err)
	}
	if rbView.Mode != "primary_only" {
		t.Fatalf("expected mode primary_only after rollback, got %q", rbView.Mode)
	}

	after := evalBurst("req-admin-after")
	if after.Effect != "REJECT" {
		t.Fatalf("expected REJECT immediately after rollback, got %s", after.Effect)
	}

	metrics := getMetrics(t, srv.base)
	for _, want := range []string{
		`risk_admin_routing_change_total{action="update",outcome="success"} 1`,
		`risk_admin_routing_change_total{action="rollback",outcome="success"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("expected /metrics to contain %q, got:\n%s", want, metrics)
		}
	}
}

type degradeLeaseEntry struct {
	level    int64
	expireMs int64
}

type statefulRESPServer struct {
	ln       net.Listener
	mu       sync.Mutex
	counters map[string]int64
	leases   map[string]degradeLeaseEntry
	kv       map[string]string
	incrs    []int64
	scripts  map[string]string
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
}

func startStatefulRESPServer(t *testing.T) *statefulRESPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen stateful redis: %v", err)
	}
	s := &statefulRESPServer{
		ln:       ln,
		counters: make(map[string]int64),
		leases:   make(map[string]degradeLeaseEntry),
		kv:       make(map[string]string),
		scripts:  make(map[string]string),
		conns:    make(map[net.Conn]struct{}),
	}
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
				s.serveConn(c)
			}(conn)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return s
}

func (s *statefulRESPServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *statefulRESPServer) serveConn(c net.Conn) {
	r := bufio.NewReader(c)
	w := bufio.NewWriter(c)
	for {
		args, err := readRESPCommand(r)
		if err != nil || len(args) == 0 {
			return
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
		case "QUIT":
			_, _ = w.WriteString("+OK\r\n")
			_ = w.Flush()
			return
		case "PING":
			_, _ = w.WriteString("+PONG\r\n")
		case "GET":
			if len(args) < 2 {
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
			if len(args) < 3 {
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
		case "EVAL", "EVALSHA":
			if len(args) < 3 {
				_, _ = w.WriteString("-ERR wrong number of arguments\r\n")
				break
			}
			if cmd == "EVALSHA" {
				s.mu.Lock()
				_, ok := s.scripts[strings.ToLower(args[1])]
				s.mu.Unlock()
				if !ok {
					_, _ = w.WriteString("-NOSCRIPT No matching script. Please use EVAL.\r\n")
					break
				}
			} else {
				sum := sha1.Sum([]byte(args[1]))
				sha := hex.EncodeToString(sum[:])
				s.mu.Lock()
				s.scripts[sha] = args[1]
				s.mu.Unlock()
			}
			var val int64
			if len(args) >= 8 && args[3] == "risk:degrade:leases" {
				memberID := args[4]
				level, _ := strconv.ParseInt(args[5], 10, 64)
				expireMs, _ := strconv.ParseInt(args[6], 10, 64)
				nowMs, _ := strconv.ParseInt(args[7], 10, 64)
				s.mu.Lock()
				if level > 0 && expireMs > nowMs {
					s.leases[memberID] = degradeLeaseEntry{level: level, expireMs: expireMs}
				} else {
					delete(s.leases, memberID)
				}
				for k, e := range s.leases {
					if e.expireMs <= nowMs {
						delete(s.leases, k)
						continue
					}
					if e.level > val {
						val = e.level
					}
				}
				s.mu.Unlock()
			} else if len(args) >= 8 {
				key := args[3]
				incr, _ := strconv.ParseInt(args[7], 10, 64)
				s.mu.Lock()
				if incr > 0 {
					s.counters[key] += incr
					s.incrs = append(s.incrs, incr)
				}
				val = s.counters[key]
				s.mu.Unlock()
			}
			_, _ = fmt.Fprintf(w, ":%d\r\n", val)
		default:
			_, _ = w.WriteString("-ERR unsupported command\r\n")
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

func (s *statefulRESPServer) recordedIncrs() []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]int64, len(s.incrs))
	copy(out, s.incrs)
	return out
}

type ingestResp struct {
	EventID            string `json:"eventId"`
	FeatureKey         string `json:"featureKey"`
	WindowSec          int    `json:"windowSec"`
	CurrentCount       int64  `json:"currentCount"`
	DistinctFeatureKey string `json:"distinctFeatureKey"`
	DistinctCount      int64  `json:"distinctCount"`
	Duplicate          bool   `json:"duplicate"`
}

func postIngest(t *testing.T, baseURL string, body map[string]any) (int, []byte, ingestResp) {
	t.Helper()
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal ingest request: %v", err)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Post(baseURL+"/v1/events/ingest", "application/json", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("POST /v1/events/ingest: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read ingest body: %v", err)
	}
	var parsed ingestResp
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("decode ingest json (%s): %v", string(raw), err)
		}
	}
	return resp.StatusCode, raw, parsed
}

func TestE2E_EventIngestClosedLoopAndRedis(t *testing.T) {
	t.Run("standalone_memory_window", func(t *testing.T) {
		srv := startRiskService(t)

		evalReq := func(reqID string) evaluateResp {
			t.Helper()
			status, raw, view := postEvaluate(t, srv.base, map[string]any{
				"requestId":   reqID,
				"subjectType": "agent",
				"subjectId":   "agent_ingest_1",
				"tenantId":    "t_ingest",
				"action":      "agent.tool_call",
				"eventType":   "agent.tool_call",
				"sid":         "sid-ingest-1",
				"payload":     map[string]any{},
				"features": map[string]any{
					"agent_sensitive_tool": true,
					"dpop_bound":           true,
				},
			})
			if status != http.StatusOK {
				t.Fatalf("POST /v1/risk/evaluate expected 200, got %d: %s", status, string(raw))
			}
			return view
		}

		before := evalReq("req-ing-before")
		if before.Effect != "PASS" {
			t.Fatalf("expected PASS before ingest, got %+v", before)
		}

		ev := map[string]any{
			"eventId":   "ev_1",
			"tenantId":  "t_ingest",
			"subjectId": "agent_ingest_1",
			"eventType": "agent.tool_call",
			"delta":     25,
		}
		code, raw, res1 := postIngest(t, srv.base, ev)
		if code != http.StatusOK || res1.CurrentCount != 25 || res1.Duplicate {
			t.Fatalf("expected 200 currentCount=25 duplicate=false, got code=%d res=%+v raw=%s", code, res1, string(raw))
		}

		code, raw, res2 := postIngest(t, srv.base, ev)
		if code != http.StatusOK || res2.CurrentCount != 25 || !res2.Duplicate {
			t.Fatalf("expected 200 currentCount=25 duplicate=true, got code=%d res=%+v raw=%s", code, res2, string(raw))
		}

		after := evalReq("req-ing-after")
		if after.Effect != "CHALLENGE" || after.ReasonCategory != "DEVICE_RISK" {
			t.Fatalf("expected CHALLENGE/DEVICE_RISK after ingest, got %+v", after)
		}

		metrics := getMetrics(t, srv.base)
		for _, want := range []string{
			`risk_event_ingest_total{outcome="accepted"} 1`,
			`risk_event_ingest_total{outcome="duplicate"} 1`,
			`risk_event_ingest_duration_seconds_count 1`,
		} {
			if !strings.Contains(metrics, want) {
				t.Fatalf("expected /metrics to contain %q, got:\n%s", want, metrics)
			}
		}
	})

	t.Run("redis_tcp_with_l1_invalidation", func(t *testing.T) {
		redisSrv := startStatefulRESPServer(t)
		srv := startRiskService(t, "-redis-addr="+redisSrv.Addr())

		evalReq := func(reqID string) evaluateResp {
			t.Helper()
			status, raw, view := postEvaluate(t, srv.base, map[string]any{
				"requestId":   reqID,
				"subjectType": "agent",
				"subjectId":   "agent_redis_1",
				"tenantId":    "t_redis_ing",
				"action":      "agent.tool_call",
				"eventType":   "agent.tool_call",
				"sid":         "sid-redis-ing-1",
				"payload":     map[string]any{},
				"features": map[string]any{
					"agent_sensitive_tool": true,
					"dpop_bound":           true,
				},
			})
			if status != http.StatusOK {
				t.Fatalf("POST /v1/risk/evaluate expected 200, got %d: %s", status, string(raw))
			}
			return view
		}

		before := evalReq("req-redis-ing-before")
		if before.Effect != "PASS" {
			t.Fatalf("expected PASS before Redis ingest, got %+v", before)
		}

		code, raw, res := postIngest(t, srv.base, map[string]any{
			"eventId":   "ev_redis_1",
			"tenantId":  "t_redis_ing",
			"subjectId": "agent_redis_1",
			"eventType": "agent.tool_call",
			"delta":     25,
		})
		if code != http.StatusOK || res.CurrentCount != 25 || res.Duplicate {
			t.Fatalf("expected 200 currentCount=25 duplicate=false, got code=%d res=%+v raw=%s", code, res, string(raw))
		}

		incrs := redisSrv.recordedIncrs()
		if len(incrs) != 1 || incrs[0] != 25 {
			t.Fatalf("expected Redis to receive single incr=25, got %v", incrs)
		}

		after := evalReq("req-redis-ing-after")
		if after.Effect != "CHALLENGE" || after.ReasonCategory != "DEVICE_RISK" {
			t.Fatalf("expected immediate CHALLENGE/DEVICE_RISK after L1 cache invalidation, got %+v", after)
		}
	})
}

func TestE2E_VSaaSDeviceNVRRiskClosedLoop(t *testing.T) {
	srv := startRiskService(t)

	code, raw, ingCred := postIngest(t, srv.base, map[string]any{
		"eventId":   "ev_dev_cred_1",
		"tenantId":  "t_vsaas_e2e",
		"subjectId": "nvr_sn_e2e_1",
		"eventType": "device.credential_auth",
		"delta":     15,
	})
	if code != http.StatusOK || ingCred.CurrentCount != 15 || ingCred.FeatureKey != "dev_cred_fail_sn" || ingCred.WindowSec != 600 {
		t.Fatalf("unexpected device.credential_auth ingest: code=%d res=%+v raw=%s", code, ingCred, string(raw))
	}

	credReq := func(reqID, tier string) (int, []byte, evaluateResp) {
		return postEvaluate(t, srv.base, map[string]any{
			"requestId":   reqID,
			"subjectType": "device",
			"subjectId":   "nvr_sn_e2e_1",
			"tenantId":    "t_vsaas_e2e",
			"tenantTier":  tier,
			"action":      "device.credential_auth",
			"eventType":   "device.credential_auth",
			"sid":         "sid-vsaas-cred-" + tier,
			"payload":     map[string]any{"result": "fail"},
			"features": map[string]any{
				"dev_cred_fail_distinct_sn_ip": 8,
				"asn_type":                     "broadband",
			},
		})
	}

	cStatus, cRaw, cResp := credReq("req-vsaas-r09-consumer", "consumer")
	if cStatus != http.StatusOK || cResp.Effect != "REJECT" || cResp.ReasonCategory != "DEVICE_RISK" {
		t.Fatalf("expected consumer REJECT/DEVICE_RISK via R-09, got status=%d resp=%+v raw=%s", cStatus, cResp, string(cRaw))
	}

	pStatus, pRaw, pResp := credReq("req-vsaas-r09-pro", "pro_installer")
	if pStatus != http.StatusOK || pResp.Effect != "PASS" {
		t.Fatalf("expected pro_installer PASS via R-09-PRO, got status=%d resp=%+v raw=%s", pStatus, pResp, string(pRaw))
	}
	for _, forbidden := range []string{"R-09-PRO", "tenantTier"} {
		if strings.Contains(string(pRaw), forbidden) {
			t.Fatalf("response leaked %q: %s", forbidden, string(pRaw))
		}
	}

	code, raw, ingProv := postIngest(t, srv.base, map[string]any{
		"eventId":   "ev_dev_prov_1",
		"tenantId":  "t_vsaas_e2e",
		"subjectId": "u_nvr_prov_1",
		"eventType": "device.provision",
		"delta":     20,
	})
	if code != http.StatusOK || ingProv.CurrentCount != 20 || ingProv.FeatureKey != "dev_bind_attempt_cnt_uid" || ingProv.WindowSec != 600 {
		t.Fatalf("unexpected device.provision ingest: code=%d res=%+v raw=%s", code, ingProv, string(raw))
	}

	provReq := func(reqID, tier string, features map[string]any) (int, []byte, evaluateResp) {
		return postEvaluate(t, srv.base, map[string]any{
			"requestId":   reqID,
			"subjectType": "user",
			"subjectId":   "u_nvr_prov_1",
			"tenantId":    "t_vsaas_e2e",
			"tenantTier":  tier,
			"action":      "device.provision",
			"eventType":   "device.provision",
			"sid":         "sid-vsaas-prov-" + reqID,
			"payload":     map[string]any{},
			"features":    features,
		})
	}

	pcStatus, pcRaw, pcResp := provReq("req-vsaas-r10-consumer", "consumer", map[string]any{
		"dev_rebind_owner_changed": false,
	})
	if pcStatus != http.StatusOK || pcResp.Effect != "CHALLENGE" || pcResp.ReasonCategory != "DEVICE_RISK" {
		t.Fatalf("expected consumer CHALLENGE/DEVICE_RISK via R-10, got status=%d resp=%+v raw=%s", pcStatus, pcResp, string(pcRaw))
	}
	if pcResp.Challenge == nil || pcResp.Challenge.Method != "webauthn" || len(pcResp.Challenge.Alternatives) == 0 {
		t.Fatalf("expected webauthn challenge with alternatives, got %+v", pcResp.Challenge)
	}

	ppStatus, ppRaw, ppResp := provReq("req-vsaas-r10-pro", "pro_installer", map[string]any{
		"dev_rebind_owner_changed": false,
	})
	if ppStatus != http.StatusOK || ppResp.Effect != "PASS" {
		t.Fatalf("expected pro_installer PASS via R-10-PRO, got status=%d resp=%+v raw=%s", ppStatus, ppResp, string(ppRaw))
	}
	for _, forbidden := range []string{"R-10-PRO", "tenantTier"} {
		if strings.Contains(string(ppRaw), forbidden) {
			t.Fatalf("response leaked %q: %s", forbidden, string(ppRaw))
		}
	}

	fbStatus, fbRaw, fbResp := provReq("req-vsaas-r10-fallback", "consumer", map[string]any{
		"dev_mtls_cert_valid": true,
	})
	if fbStatus != http.StatusOK || fbResp.Effect != "CHALLENGE" || !containsString(fbResp.Obligations, "feature_fallback_challenge") {
		t.Fatalf("expected CHALLENGE with feature_fallback_challenge when dev_rebind_owner_changed omitted, got status=%d resp=%+v raw=%s", fbStatus, fbResp, string(fbRaw))
	}
}

func TestE2E_DistributedDegradeCoordinatorAndAdmin(t *testing.T) {
	redisSrv := startStatefulRESPServer(t)

	adminAddrA := reserveLoopbackAddr(t)
	adminBaseA := "http://" + adminAddrA
	adminAddrB := reserveLoopbackAddr(t)
	adminBaseB := "http://" + adminAddrB
	const adminToken = "e2e-degrade-admin-secret"

	replicaA := startRiskService(t,
		"-admin-addr="+adminAddrA,
		"-admin-token="+adminToken,
		"-redis-addr="+redisSrv.Addr(),
		"-replica-id=pod-a",
		"-degrade-sync-interval=100ms",
		"-degrade-lease-ttl=2s",
	)
	replicaB := startRiskService(t,
		"-admin-addr="+adminAddrB,
		"-admin-token="+adminToken,
		"-redis-addr="+redisSrv.Addr(),
		"-replica-id=pod-b",
		"-degrade-sync-interval=100ms",
		"-degrade-lease-ttl=2s",
	)

	evalOAuth := func(baseURL, reqID string) evaluateResp {
		t.Helper()
		status, raw, view := postEvaluate(t, baseURL, map[string]any{
			"requestId":   reqID,
			"subjectType": "user",
			"subjectId":   "u_deg_e2e",
			"tenantId":    "t_deg_e2e",
			"action":      "oauth.consent",
			"eventType":   "oauth.consent",
			"sid":         "sid-" + reqID,
			"payload":     map[string]any{},
			"features": map[string]any{
				"oauth_app_verified":    true,
				"oauth_high_priv_scope": false,
			},
		})
		if status != http.StatusOK {
			t.Fatalf("POST %s/v1/risk/evaluate expected 200, got %d: %s", baseURL, status, string(raw))
		}
		return view
	}

	if initA := evalOAuth(replicaA.base, "req-deg-init-a"); initA.Effect != "PASS" || initA.Degraded {
		t.Fatalf("expected replica A initial PASS non-degraded, got %+v", initA)
	}
	if initB := evalOAuth(replicaB.base, "req-deg-init-b"); initB.Effect != "PASS" || initB.Degraded {
		t.Fatalf("expected replica B initial PASS non-degraded, got %+v", initB)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	putDegrade := func(targetAdminBase, body string) struct {
		EffectiveState string `json:"effectiveState"`
	} {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, targetAdminBase+"/admin/v1/degrade", strings.NewReader(body))
		if err != nil {
			t.Fatalf("new PUT /admin/v1/degrade: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+adminToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("PUT /admin/v1/degrade: %v", err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT /admin/v1/degrade expected 200, got %d: %s", resp.StatusCode, string(raw))
		}
		var out struct {
			EffectiveState string `json:"effectiveState"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode PUT /admin/v1/degrade: %v", err)
		}
		return out
	}

	waitAdminReady := func(targetAdminBase string) {
		t.Helper()
		adminReadyDeadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(adminReadyDeadline) {
			req, _ := http.NewRequest(http.MethodGet, targetAdminBase+"/admin/v1/degrade", nil)
			req.Header.Set("Authorization", "Bearer "+adminToken)
			if resp, err := client.Do(req); err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("admin server %s did not become ready", targetAdminBase)
	}
	waitAdminReady(adminBaseA)
	waitAdminReady(adminBaseB)

	d2Out := putDegrade(adminBaseA, `{"state":"D2","ttlSec":30,"actor":"e2e","reason":"cluster_drill"}`)
	if d2Out.EffectiveState != "D2" {
		t.Fatalf("expected effectiveState=D2 on replica A, got %+v", d2Out)
	}

	// Poll Replica B until it observes D2 from the shared Redis lease and fails closed on oauth.consent.
	var propagated bool
	deadline := time.Now().Add(5 * time.Second)
	for i := 0; time.Now().Before(deadline); i++ {
		res := evalOAuth(replicaB.base, fmt.Sprintf("req-deg-b-d2-%d", i))
		if res.Effect == "REJECT" && res.Degraded {
			propagated = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !propagated {
		t.Fatal("replica B did not observe D2 fail-closed propagation within deadline")
	}

	// Clear manual override on Replica B (cross-pod clear) and verify both Replica A and Replica B recover without resurrecting D2.
	normOut := putDegrade(adminBaseB, `{"state":"NORMAL","actor":"e2e","reason":"cross_pod_recover"}`)
	if normOut.EffectiveState != "NORMAL" {
		t.Fatalf("expected effectiveState=NORMAL on replica B, got %+v", normOut)
	}

	var recoveredA bool
	deadline = time.Now().Add(5 * time.Second)
	for i := 0; time.Now().Before(deadline); i++ {
		res := evalOAuth(replicaA.base, fmt.Sprintf("req-deg-a-norm-%d", i))
		if res.Effect == "PASS" && !res.Degraded {
			recoveredA = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !recoveredA {
		t.Fatal("replica A did not reconcile to NORMAL after cross-pod clear on replica B")
	}

	// Wait across multiple background sync ticks and ensure neither replica resurrects D2.
	time.Sleep(350 * time.Millisecond)
	if resA := evalOAuth(replicaA.base, "req-deg-a-steady"); resA.Effect != "PASS" || resA.Degraded {
		t.Fatalf("replica A resurrected degraded state after cross-pod clear: %+v", resA)
	}
	if resB := evalOAuth(replicaB.base, "req-deg-b-steady"); resB.Effect != "PASS" || resB.Degraded {
		t.Fatalf("replica B resurrected degraded state after cross-pod clear: %+v", resB)
	}

	metricsA := getMetrics(t, replicaA.base)
	for _, want := range []string{
		`risk_degrade_state{state="NORMAL"} 1`,
		`risk_admin_degrade_change_total{outcome="success"} 1`,
	} {
		if !strings.Contains(metricsA, want) {
			t.Fatalf("expected replica A /metrics to contain %q, got:\n%s", want, metricsA)
		}
	}
	metricsB := getMetrics(t, replicaB.base)
	for _, want := range []string{
		`risk_degrade_state{state="NORMAL"} 1`,
		`risk_admin_degrade_change_total{outcome="success"} 1`,
	} {
		if !strings.Contains(metricsB, want) {
			t.Fatalf("expected replica B /metrics to contain %q, got:\n%s", want, metricsB)
		}
	}
}

func TestE2E_HLLCardinalityIngestAndEvaluate(t *testing.T) {
	// 1. Standalone mode: MemoryWindowStore 1m-bucketed HLL closed loop for R-01.
	svc := startRiskService(t)
	base := svc.base

	ingestHLL := func(baseURL, eventID, tenantID, subjectID, eventType, group, member string, delta int64) ingestResp {
		t.Helper()
		body := map[string]any{
			"eventId":        eventID,
			"tenantId":       tenantID,
			"subjectId":      subjectID,
			"eventType":      eventType,
			"distinctGroup":  group,
			"distinctMember": member,
		}
		if delta > 0 {
			body["delta"] = delta
		}
		status, raw, out := postIngest(t, baseURL, body)
		if status != http.StatusOK {
			t.Fatalf("POST /v1/events/ingest expected 200, got %d: %s", status, string(raw))
		}
		return out
	}

	// Ingest 5 distinct accounts + 1 duplicate ("u_1") on 203.0.113.0/24.
	var last ingestResp
	for i := 1; i <= 5; i++ {
		uid := fmt.Sprintf("u_%d", i)
		last = ingestHLL(base, fmt.Sprintf("e2e-hll-r01-%d", i), "t_hll", uid, "auth.login", "203.0.113.0/24", uid, 1)
	}
	if last.DistinctFeatureKey != "login_fail_accounts_ip24" || last.DistinctCount != 5 {
		t.Fatalf("expected login_fail_accounts_ip24=5 after 5 distinct accounts, got %+v", last)
	}
	dupRes := ingestHLL(base, "e2e-hll-r01-dup", "t_hll", "u_1", "auth.login", "203.0.113.0/24", "u_1", 1)
	if dupRes.DistinctCount != 5 {
		t.Fatalf("expected HLL deduplication to keep distinctCount=5, got %+v", dupRes)
	}

	// Evaluate auth.login omitting login_fail_accounts_ip24; WindowFeatureProvider resolves ip24 -> R-01 REJECT.
	status, raw, view := postEvaluate(t, base, map[string]any{
		"requestId":   "req-hll-r01-reject",
		"subjectType": "user",
		"subjectId":   "u_1",
		"tenantId":    "t_hll",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-hll-r01-0",
		"payload":     map[string]any{"result": "fail", "ip24": "203.0.113.0/24"},
		"features":    map[string]any{"did_account_cnt_7d": 1, "asn_type": "idc"},
	})
	if status != http.StatusOK || view.Effect != "REJECT" || view.ReasonCategory != "CREDENTIAL_RISK" {
		t.Fatalf("expected R-01 REJECT/CREDENTIAL_RISK from HLL ingest, got status=%d view=%+v raw=%s", status, view, string(raw))
	}

	// Different /24 with only 2 distinct accounts must PASS.
	for i := 1; i <= 2; i++ {
		uid := fmt.Sprintf("u_low_%d", i)
		ingestHLL(base, fmt.Sprintf("e2e-hll-low-%d", i), "t_hll", uid, "auth.login", "203.0.114.0/24", uid, 1)
	}
	status, raw, lowView := postEvaluate(t, base, map[string]any{
		"requestId":   "req-hll-r01-pass",
		"subjectType": "user",
		"subjectId":   "u_low_1",
		"tenantId":    "t_hll",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-hll-r01-0",
		"payload":     map[string]any{"result": "fail", "ip24": "203.0.114.0/24"},
		"features":    map[string]any{"did_account_cnt_7d": 1, "asn_type": "idc"},
	})
	if status != http.StatusOK || lowView.Effect != "PASS" {
		t.Fatalf("expected PASS for /24 with 2 distinct accounts, got status=%d view=%+v raw=%s", status, lowView, string(raw))
	}

	// 2. Redis TCP mode: stateful mock RESP2 server supporting counter hashes + HLL PFADD/PFCOUNT.
	redisAddr, stopRedis := startStatefulHLLRESPServer(t)
	defer stopRedis()
	redisSvc := startRiskService(t, "-redis-addr="+redisAddr)
	redisBase := redisSvc.base

	// Initially sn_1 on 198.51.100.9 has 0 failures -> PASS.
	status, raw, initDev := postEvaluate(t, redisBase, map[string]any{
		"requestId":   "req-hll-r09-init",
		"subjectType": "device",
		"subjectId":   "sn_1",
		"tenantId":    "t_dev",
		"action":      "device.credential_auth",
		"eventType":   "device.credential_auth",
		"sid":         "sid-hll-r09-2",
		"payload":     map[string]any{"result": "fail", "ip": "198.51.100.9"},
		"features":    map[string]any{"asn_type": "broadband"},
	})
	if status != http.StatusOK || initDev.Effect != "PASS" {
		t.Fatalf("expected initial PASS for R-09, got status=%d view=%+v raw=%s", status, initDev, string(raw))
	}

	// Ingest 5 distinct SNs from ip=198.51.100.9 (sn_1 accumulates delta=12 >= 10).
	for i := 1; i <= 5; i++ {
		sn := fmt.Sprintf("sn_%d", i)
		delta := int64(1)
		if i == 1 {
			delta = 12
		}
		res := ingestHLL(redisBase, fmt.Sprintf("e2e-hll-r09-%d", i), "t_dev", sn, "device.credential_auth", "198.51.100.9", sn, delta)
		if res.DistinctFeatureKey != "dev_cred_fail_distinct_sn_ip" || res.DistinctCount != int64(i) {
			t.Fatalf("expected dev_cred_fail_distinct_sn_ip=%d, got %+v", i, res)
		}
	}

	// Re-evaluate sn_1 omitting dev_cred_fail_sn and dev_cred_fail_distinct_sn_ip -> R-09 REJECT (DEVICE_RISK).
	status, raw, devReject := postEvaluate(t, redisBase, map[string]any{
		"requestId":   "req-hll-r09-reject",
		"subjectType": "device",
		"subjectId":   "sn_1",
		"tenantId":    "t_dev",
		"action":      "device.credential_auth",
		"eventType":   "device.credential_auth",
		"sid":         "sid-hll-r09-2",
		"payload":     map[string]any{"result": "fail", "ip": "198.51.100.9"},
		"features":    map[string]any{"asn_type": "broadband"},
	})
	if status != http.StatusOK || devReject.Effect != "REJECT" || devReject.ReasonCategory != "DEVICE_RISK" {
		t.Fatalf("expected R-09 REJECT/DEVICE_RISK via Redis HLL, got status=%d view=%+v raw=%s", status, devReject, string(raw))
	}
}

func startStatefulHLLRESPServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock redis: %v", err)
	}

	var mu sync.Mutex
	counters := make(map[string]int64)
	hllSets := make(map[string]map[string]struct{})
	scripts := make(map[string]string)
	conns := make(map[net.Conn]struct{})
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns[conn] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, c)
					mu.Unlock()
					_ = c.Close()
				}()
				r := bufio.NewReader(c)
				w := bufio.NewWriter(c)
				for {
					args, err := readRESPCommand(r)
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
					case "PING":
						_, _ = w.WriteString("+PONG\r\n")
					case "EVAL", "EVALSHA":
						if len(args) < 3 {
							_, _ = w.WriteString("-ERR wrong number of arguments\r\n")
							break
						}
						script := args[1]
						if cmd == "EVALSHA" {
							mu.Lock()
							cached, ok := scripts[strings.ToLower(args[1])]
							mu.Unlock()
							if !ok {
								_, _ = w.WriteString("-NOSCRIPT No matching script. Please use EVAL.\r\n")
								break
							}
							script = cached
						} else {
							sum := sha1.Sum([]byte(script))
							sha := hex.EncodeToString(sum[:])
							mu.Lock()
							scripts[sha] = script
							mu.Unlock()
						}
						numKeys, _ := strconv.Atoi(args[2])
						keys := args[3 : 3+numKeys]
						scriptArgs := args[3+numKeys:]

						mu.Lock()
						switch {
						case strings.Contains(script, "HINCRBY"):
							key := keys[0]
							incr, _ := strconv.ParseInt(scriptArgs[3], 10, 64)
							if incr > 0 {
								counters[key] += incr
							}
							_, _ = fmt.Fprintf(w, ":%d\r\n", counters[key])
						case strings.Contains(script, "PFADD"):
							member := scriptArgs[0]
							if hllSets[keys[0]] == nil {
								hllSets[keys[0]] = make(map[string]struct{})
							}
							hllSets[keys[0]][member] = struct{}{}
							union := make(map[string]struct{})
							for _, k := range keys {
								for m := range hllSets[k] {
									union[m] = struct{}{}
								}
							}
							_, _ = fmt.Fprintf(w, ":%d\r\n", len(union))
						case strings.Contains(script, "PFCOUNT"):
							union := make(map[string]struct{})
							for _, k := range keys {
								for m := range hllSets[k] {
									union[m] = struct{}{}
								}
							}
							_, _ = fmt.Fprintf(w, ":%d\r\n", len(union))
						default:
							_, _ = w.WriteString(":0\r\n")
						}
						mu.Unlock()
					default:
						_, _ = fmt.Fprintf(w, "-ERR unknown command %s\r\n", args[0])
					}
					if err := w.Flush(); err != nil {
						return
					}
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		mu.Lock()
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
}

func TestE2E_SSFAsymmetricJWKSAndSignalReverseLoop(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	ecJWK, err := ssf.JWKFromPublicKey("e2e-ec-1", &ecPriv.PublicKey)
	if err != nil {
		t.Fatalf("ec JWK: %v", err)
	}
	rsaJWK, err := ssf.JWKFromPublicKey("e2e-rsa-1", &rsaPriv.PublicKey)
	if err != nil {
		t.Fatalf("rsa JWK: %v", err)
	}

	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ssf.JWKS{Keys: []ssf.JWK{ecJWK, rsaJWK}})
	}))
	defer jwksSrv.Close()

	issuer := "https://idp.example.com"
	audience := "https://risk-service.local/v1/signals/ssf"
	busJSONL := filepath.Join(t.TempDir(), "ssf_eventbus.jsonl")

	srv := startRiskService(t,
		"-ssf-jwks-url="+jwksSrv.URL,
		"-ssf-issuers="+issuer,
		"-ssf-audience="+audience,
		"-ssf-eventbus-jsonl="+busJSONL,
	)

	evalRefresh := func(reqID, subjectID string) evaluateResp {
		t.Helper()
		status, raw, view := postEvaluate(t, srv.base, map[string]any{
			"requestId":   reqID,
			"subjectType": "user",
			"subjectId":   subjectID,
			"tenantId":    "t_A",
			"action":      "session.refresh",
			"eventType":   "session.refresh",
			"sid":         "sid-" + reqID,
			"payload":     map[string]any{},
			"features":    map[string]any{},
		})
		if status != http.StatusOK {
			t.Fatalf("POST /v1/risk/evaluate expected 200, got %d: %s", status, string(raw))
		}
		return view
	}

	before := evalRefresh("req-ssf-before-1", "u_ssf_1")
	if before.Effect != "PASS" {
		t.Fatalf("expected initial PASS for u_ssf_1, got %+v", before)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	postSET := func(rawToken string) (int, []byte) {
		req, err := http.NewRequest(http.MethodPost, srv.base+"/v1/signals/ssf", strings.NewReader(rawToken))
		if err != nil {
			t.Fatalf("new ssf request: %v", err)
		}
		req.Header.Set("Content-Type", "application/secevent+jwt")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /v1/signals/ssf: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, body
	}

	now := time.Now().Unix()
	caepTok, err := ssf.SignES256(ssf.SETClaims{
		Iss: issuer,
		Iat: now,
		Jti: "jti-e2e-es256-1",
		Aud: ssf.Audience{audience},
		SubID: &ssf.SubjectID{
			Format:   "opaque",
			ID:       "u_ssf_1",
			TenantID: "t_A",
		},
		Events: map[string]map[string]any{
			ssf.EventSessionRevoked: {"reason": "idp_logout"},
		},
	}, "e2e-ec-1", ecPriv)
	if err != nil {
		t.Fatalf("SignES256: %v", err)
	}
	if code, body := postSET(caepTok); code != http.StatusAccepted {
		t.Fatalf("expected 202 for ES256 CAEP SET, got %d: %s", code, string(body))
	}

	afterCAEP := evalRefresh("req-ssf-after-caep", "u_ssf_1")
	if afterCAEP.Effect != "CHALLENGE" || afterCAEP.ReasonCategory != "CREDENTIAL_RISK" {
		t.Fatalf("expected CHALLENGE (CREDENTIAL_RISK) after CAEP session-revoked, got %+v", afterCAEP)
	}

	riscTok, err := ssf.SignRS256(ssf.SETClaims{
		Iss: issuer,
		Iat: now,
		Jti: "jti-e2e-rs256-1",
		Aud: ssf.Audience{audience},
		SubID: &ssf.SubjectID{
			Format:   "opaque",
			ID:       "u_ssf_2",
			TenantID: "t_A",
		},
		Events: map[string]map[string]any{
			ssf.EventAccountCompromised: {"reason": "infostealer_cookie_theft"},
		},
	}, "e2e-rsa-1", rsaPriv)
	if err != nil {
		t.Fatalf("SignRS256: %v", err)
	}
	if code, body := postSET(riscTok); code != http.StatusAccepted {
		t.Fatalf("expected 202 for RS256 RISC SET, got %d: %s", code, string(body))
	}

	afterRISC := evalRefresh("req-ssf-after-risc", "u_ssf_2")
	if afterRISC.Effect != "REJECT" || afterRISC.ReasonCategory != "CREDENTIAL_RISK" {
		t.Fatalf("expected REJECT (CREDENTIAL_RISK) after RISC account-compromised, got %+v", afterRISC)
	}

	parts := strings.Split(caepTok, ".")
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"secevent+jwt"}`))
	if code, body := postSET(noneHdr + "." + parts[1] + ".AAAA"); code != http.StatusBadRequest || !strings.Contains(string(body), "authentication_failed") {
		t.Fatalf("expected 400 authentication_failed for alg=none, got %d: %s", code, string(body))
	}
	badSig := base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	if code, body := postSET(parts[0] + "." + parts[1] + "." + badSig); code != http.StatusBadRequest || !strings.Contains(string(body), "authentication_failed") {
		t.Fatalf("expected 400 authentication_failed for invalid signature, got %d: %s", code, string(body))
	}

	waitForMetric(t, srv.base, `risk_ssf_eventbus_total{outcome="published"} 4`)
	metrics := getMetrics(t, srv.base)
	for _, want := range []string{
		`risk_ssf_jwks_fetch_total{outcome="miss_refresh"} 1`,
		`risk_ssf_jwks_fetch_total{outcome="hit"}`,
		`risk_ssf_eventbus_total{outcome="published"} 4`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("metrics missing %q:\n%s", want, metrics)
		}
	}

	srv.terminateAndWait(t)

	rawBus, err := os.ReadFile(busJSONL)
	if err != nil {
		t.Fatalf("read eventbus jsonl: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawBus)), "\n")
	if len(lines) < 4 {
		t.Fatalf("expected >=4 RevocationEvent lines in %s, got %d:\n%s", busJSONL, len(lines), string(rawBus))
	}
	var sawCAEP, sawRISC bool
	for _, line := range lines {
		var rec struct {
			PartitionKey string `json:"partitionKey"`
			EventType    string `json:"eventType"`
			SubjectID    string `json:"subjectId"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("decode eventbus line %q: %v", line, err)
		}
		if rec.PartitionKey == "t_A:u_ssf_1" && rec.EventType == ssf.EventSessionRevoked {
			sawCAEP = true
		}
		if rec.PartitionKey == "t_A:u_ssf_2" && rec.EventType == ssf.EventAccountCompromised {
			sawRISC = true
		}
	}
	if !sawCAEP || !sawRISC {
		t.Fatalf("expected both CAEP and RISC RevocationEvent records in %s (sawCAEP=%v sawRISC=%v):\n%s", busJSONL, sawCAEP, sawRISC, string(rawBus))
	}
}


func TestE2E_DBSCBindingAndSessionReplayClosedLoop(t *testing.T) {
	srv := startRiskService(t)
	defer srv.terminateAndWait(t)

	evalRefresh := func(reqID string) evaluateResp {
		body := fmt.Sprintf(`{"requestId":%q,"subjectId":"u_dbsc_1","tenantId":"t_A","action":"session.refresh","eventType":"session.refresh","sid":"sess_dbsc_1","features":{"session_ip_asn_changed":true,"session_ja4_changed":true}}`, reqID)
		resp, err := http.Post(srv.base+"/v1/risk/evaluate", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("evaluate %s: %v", reqID, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("evaluate %s status %d: %s", reqID, resp.StatusCode, string(raw))
		}
		var out evaluateResp
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode evaluate %s: %v", reqID, err)
		}
		return out
	}

	postJSON := func(path string, payload any) (int, []byte) {
		b, _ := json.Marshal(payload)
		resp, err := http.Post(srv.base+path, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("post %s: %v", path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	// Unbound session triggers R-05 (REJECT).
	initial := evalRefresh("req-dbsc-1")
	if initial.Effect != "REJECT" || initial.ReasonCategory != "CREDENTIAL_RISK" {
		t.Fatalf("expected REJECT (CREDENTIAL_RISK) before DBSC binding, got %+v", initial)
	}

	// Issue challenge.
	code, rawChal := postJSON("/v1/auth/dbsc/challenge", map[string]string{
		"tenantId":  "t_A",
		"sessionId": "sess_dbsc_1",
		"subjectId": "u_dbsc_1",
	})
	if code != http.StatusOK {
		t.Fatalf("challenge expected 200, got %d: %s", code, string(rawChal))
	}
	var chalResp struct {
		Nonce     string `json:"nonce"`
		ExpiresAt int64  `json:"expiresAt"`
	}
	if err := json.Unmarshal(rawChal, &chalResp); err != nil || chalResp.Nonce == "" {
		t.Fatalf("invalid challenge response: %s (%v)", string(rawChal), err)
	}

	// Register ES256 key proof.
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	ecJWK, err := dbsc.JWKFromPublicKey("e2e-dbsc-1", &ecPriv.PublicKey)
	if err != nil {
		t.Fatalf("jwk from public key: %v", err)
	}
	regProof, err := dbsc.SignProofES256(&ecJWK, ecPriv, chalResp.Nonce, "https://risk.local", time.Now().Unix())
	if err != nil {
		t.Fatalf("SignProofES256 register: %v", err)
	}
	code, rawReg := postJSON("/v1/auth/dbsc/register", map[string]string{
		"tenantId":  "t_A",
		"sessionId": "sess_dbsc_1",
		"subjectId": "u_dbsc_1",
		"proof":     regProof,
		"aud":       "https://risk.local",
	})
	if code != http.StatusOK {
		t.Fatalf("register expected 200, got %d: %s", code, string(rawReg))
	}
	var regResp struct {
		Bound bool   `json:"bound"`
		JKT   string `json:"jkt"`
	}
	if err := json.Unmarshal(rawReg, &regResp); err != nil || !regResp.Bound || regResp.JKT == "" {
		t.Fatalf("unexpected register response: %s (%v)", string(rawReg), err)
	}

	// Replay of register with consumed nonce must return 401.
	code, rawReplay := postJSON("/v1/auth/dbsc/register", map[string]string{
		"tenantId":  "t_A",
		"sessionId": "sess_dbsc_1",
		"subjectId": "u_dbsc_1",
		"proof":     regProof,
		"aud":       "https://risk.local",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on register replay, got %d: %s", code, string(rawReplay))
	}

	// Re-evaluate session.refresh -> PASS because dbsc_bound resolves to true.
	afterBind := evalRefresh("req-dbsc-2")
	if afterBind.Effect != "PASS" {
		t.Fatalf("expected PASS after DBSC binding, got %+v", afterBind)
	}

	// Verify PoP with fresh challenge and wrong-key rejection.
	code, rawChal2 := postJSON("/v1/auth/dbsc/challenge", map[string]string{
		"tenantId":  "t_A",
		"sessionId": "sess_dbsc_1",
		"subjectId": "u_dbsc_1",
	})
	if code != http.StatusOK {
		t.Fatalf("challenge 2 expected 200, got %d: %s", code, string(rawChal2))
	}
	var chal2 struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(rawChal2, &chal2)
	verifyProof, err := dbsc.SignProofES256(nil, ecPriv, chal2.Nonce, "https://risk.local", time.Now().Unix())
	if err != nil {
		t.Fatalf("SignProofES256 verify: %v", err)
	}
	code, rawVer := postJSON("/v1/auth/dbsc/verify", map[string]string{
		"tenantId":  "t_A",
		"sessionId": "sess_dbsc_1",
		"proof":     verifyProof,
		"aud":       "https://risk.local",
	})
	if code != http.StatusOK || !strings.Contains(string(rawVer), `"verified":true`) {
		t.Fatalf("verify expected 200 verified:true, got %d: %s", code, string(rawVer))
	}

	// Wrong key verify must return 401.
	code, rawChal3 := postJSON("/v1/auth/dbsc/challenge", map[string]string{
		"tenantId":  "t_A",
		"sessionId": "sess_dbsc_1",
	})
	if code != http.StatusOK {
		t.Fatalf("challenge 3 expected 200, got %d", code)
	}
	var chal3 struct {
		Nonce string `json:"nonce"`
	}
	_ = json.Unmarshal(rawChal3, &chal3)
	otherPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrongProof, _ := dbsc.SignProofES256(nil, otherPriv, chal3.Nonce, "https://risk.local", time.Now().Unix())
	code, rawWrong := postJSON("/v1/auth/dbsc/verify", map[string]string{
		"tenantId":  "t_A",
		"sessionId": "sess_dbsc_1",
		"proof":     wrongProof,
		"aud":       "https://risk.local",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong key proof, got %d: %s", code, string(rawWrong))
	}

	// Revoke session and verify R-05 flips back to REJECT.
	code, rawRev := postJSON("/v1/auth/dbsc/revoke", map[string]string{
		"tenantId":  "t_A",
		"sessionId": "sess_dbsc_1",
		"subjectId": "u_dbsc_1",
	})
	if code != http.StatusOK {
		t.Fatalf("revoke expected 200, got %d: %s", code, string(rawRev))
	}
	afterRevoke := evalRefresh("req-dbsc-3")
	if afterRevoke.Effect != "REJECT" || afterRevoke.ReasonCategory != "CREDENTIAL_RISK" {
		t.Fatalf("expected REJECT (CREDENTIAL_RISK) after DBSC revoke, got %+v", afterRevoke)
	}

	metrics := getMetrics(t, srv.base)
	for _, want := range []string{
		`risk_dbsc_ops_total{op="challenge"}`,
		`risk_dbsc_ops_total{op="register"} 1`,
		`risk_dbsc_ops_total{op="verify"} 1`,
		`risk_dbsc_ops_total{op="revoke"} 1`,
		`risk_dbsc_ops_total{op="replay_blocked"} 1`,
	} {
		if !strings.Contains(metrics, want) {
			t.Fatalf("metrics missing %q:\n%s", want, metrics)
		}
	}
}


func TestE2E_AgentDelegationChainAndHITLApprovalClosedLoop(t *testing.T) {
	srv := startRiskService(t)
	defer srv.terminateAndWait(t)

	postJSON := func(path string, payload any) (int, []byte) {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal %s: %v", path, err)
		}
		resp, err := http.Post(srv.base+path, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("post %s: %v", path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	evalAgent := func(reqID string, payload map[string]any, features map[string]any) evaluateResp {
		code, raw := postJSON("/v1/risk/evaluate", map[string]any{
			"requestId":   reqID,
			"subjectType": "agent",
			"subjectId":   "agent_u1",
			"tenantId":    "t_A",
			"action":      "agent.tool_call",
			"eventType":   "agent.tool_call",
			"sid":         "sid-" + reqID,
			"payload":     payload,
			"features":    features,
		})
		if code != http.StatusOK {
			t.Fatalf("evaluate %s status %d: %s", reqID, code, string(raw))
		}
		var out evaluateResp
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode evaluate %s: %v", reqID, err)
		}
		return out
	}

	exp := time.Now().Unix() + 600

	// 1. Scope-escalated OBO chain triggers R-13 (REJECT).
	escResp := evalAgent("req-agent-esc", map[string]any{
		"toolName": "delete_nvr_footage",
		"argsHash": "sha256:esc1",
		"delegationChain": []map[string]any{
			{"actorId": "user_1", "subjectId": "agent_u1", "scopes": []string{"read:cam"}, "expiresAt": exp},
			{"actorId": "agent_rogue", "subjectId": "agent_u1", "scopes": []string{"read:cam", "delete:nvr"}, "expiresAt": exp},
		},
	}, map[string]any{"agent_sensitive_tool": true, "dpop_bound": true})
	if escResp.Effect != "REJECT" || escResp.ReasonCategory != "CREDENTIAL_RISK" {
		t.Fatalf("expected REJECT (CREDENTIAL_RISK) for scope escalation, got %+v", escResp)
	}

	// 2. 4-hop OBO chain (depth=4 > 3) triggers R-13 (REJECT).
	deepResp := evalAgent("req-agent-deep", map[string]any{
		"toolName": "read_cam_status",
		"argsHash": "sha256:deep1",
		"delegationChain": []map[string]any{
			{"actorId": "h1", "subjectId": "agent_u1", "scopes": []string{"read:cam"}, "expiresAt": exp},
			{"actorId": "h2", "subjectId": "agent_u1", "scopes": []string{"read:cam"}, "expiresAt": exp},
			{"actorId": "h3", "subjectId": "agent_u1", "scopes": []string{"read:cam"}, "expiresAt": exp},
			{"actorId": "h4", "subjectId": "agent_u1", "scopes": []string{"read:cam"}, "expiresAt": exp},
		},
	}, map[string]any{"agent_sensitive_tool": false, "dpop_bound": true})
	if deepResp.Effect != "REJECT" || deepResp.ReasonCategory != "CREDENTIAL_RISK" {
		t.Fatalf("expected REJECT (CREDENTIAL_RISK) for 4-hop chain, got %+v", deepResp)
	}

	// 3. Valid attenuated chain + sensitive unbound tool triggers R-08 (CHALLENGE).
	validPayload := map[string]any{
		"toolName": "delete_nvr_footage",
		"argsHash": "sha256:hitl1",
		"delegationChain": []map[string]any{
			{"actorId": "user_1", "subjectId": "agent_u1", "scopes": []string{"read:cam", "delete:nvr"}, "expiresAt": exp},
			{"actorId": "agent_ops", "subjectId": "agent_u1", "scopes": []string{"delete:nvr"}, "expiresAt": exp},
		},
	}
	chalResp := evalAgent("req-agent-chal", validPayload, map[string]any{"agent_sensitive_tool": true, "dpop_bound": false, "agent_tool_call_cnt_1m": 1})
	if chalResp.Effect != "CHALLENGE" || chalResp.ReasonCategory != "DEVICE_RISK" {
		t.Fatalf("expected CHALLENGE (DEVICE_RISK) before HITL approval, got %+v", chalResp)
	}

	// 4. Create HITL approval ticket -> 201 PENDING.
	code, rawCreate := postJSON("/v1/agent/approvals", map[string]string{
		"tenantId":  "t_A",
		"subjectId": "agent_u1",
		"toolName":  "delete_nvr_footage",
		"argsHash":  "sha256:hitl1",
		"reason":    "approved incident cleanup",
	})
	if code != http.StatusCreated {
		t.Fatalf("create approval expected 201, got %d: %s", code, string(rawCreate))
	}
	var ticket struct {
		ApprovalID string `json:"approvalId"`
		Status     string `json:"status"`
	}
	if err := json.Unmarshal(rawCreate, &ticket); err != nil || ticket.ApprovalID == "" || ticket.Status != "PENDING" {
		t.Fatalf("unexpected created ticket: %s (%v)", string(rawCreate), err)
	}

	// Verify GET /v1/agent/approvals/{id}.
	getResp, err := http.Get(srv.base + "/v1/agent/approvals/" + ticket.ApprovalID + "?tenantId=t_A")
	if err != nil {
		t.Fatalf("get approval: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("get approval expected 200, got %d", getResp.StatusCode)
	}

	// 5. Self-approval must be rejected with 403.
	code, rawSelf := postJSON("/v1/agent/approvals/approve", map[string]string{
		"tenantId":   "t_A",
		"approvalId": ticket.ApprovalID,
		"approverId": "agent_u1",
	})
	if code != http.StatusForbidden {
		t.Fatalf("self-approval expected 403, got %d: %s", code, string(rawSelf))
	}

	// 6. Distinct human approver succeeds -> 200 APPROVED.
	code, rawApprove := postJSON("/v1/agent/approvals/approve", map[string]string{
		"tenantId":   "t_A",
		"approvalId": ticket.ApprovalID,
		"approverId": "sec_ops_1",
	})
	if code != http.StatusOK || !strings.Contains(string(rawApprove), `"status":"APPROVED"`) {
		t.Fatalf("approve expected 200 APPROVED, got %d: %s", code, string(rawApprove))
	}

	// 7. Re-evaluate exact same agent.tool_call -> flips to PASS.
	passResp := evalAgent("req-agent-pass", validPayload, map[string]any{"agent_sensitive_tool": true, "dpop_bound": false, "agent_tool_call_cnt_1m": 1})
	if passResp.Effect != "PASS" {
		t.Fatalf("expected PASS after HITL approval, got %+v", passResp)
	}

	// 8. Verify /metrics contains risk_agent_gov_total.
	mResp, err := http.Get(srv.base + "/metrics")
	if err != nil {
		t.Fatalf("get metrics: %v", err)
	}
	defer mResp.Body.Close()
	mRaw, _ := io.ReadAll(mResp.Body)
	metricsText := string(mRaw)
	for _, needle := range []string{
		`risk_agent_gov_total{op="chain_escalated"} 1`,
		`risk_agent_gov_total{op="chain_depth_exceeded"} 1`,
		`risk_agent_gov_total{op="chain_ok"} 2`,
		`risk_agent_gov_total{op="hitl_requested"} 1`,
		`risk_agent_gov_total{op="hitl_approved"} 1`,
		`risk_agent_gov_total{op="hitl_matched"} 1`,
	} {
		if !strings.Contains(metricsText, needle) {
			t.Fatalf("expected metric %q in /metrics:\n%s", needle, metricsText)
		}
	}
}

func TestE2E_RegistrationFunnelOTPAndCaptchaExemptionClosedLoop(t *testing.T) {
	srv := startRiskService(t)
	defer srv.terminateAndWait(t)

	postJSON := func(path string, body any) (int, []byte) {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s: %v", path, err)
		}
		resp, err := http.Post(srv.base+path, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	evalReg := func(reqID, eventType string, payload, features map[string]any) evaluateResp {
		t.Helper()
		code, raw := postJSON("/v1/risk/evaluate", map[string]any{
			"requestId":   reqID,
			"subjectType": "user",
			"subjectId":   "reg_alice",
			"tenantId":    "t_A",
			"action":      eventType,
			"eventType":   eventType,
			"sid":         "sid-" + reqID,
			"payload":     payload,
			"features":    features,
		})
		if code != http.StatusOK {
			t.Fatalf("evaluate %s expected 200, got %d: %s", reqID, code, string(raw))
		}
		var out evaluateResp
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("decode %s: %v", reqID, err)
		}
		return out
	}

	// 1. auth.reg_sms_send without regStageToken -> REJECT (R-14).
	dSMSBypass := evalReg("req-reg-sms-bypass", "auth.reg_sms_send", map[string]any{
		"ip24":     "203.0.113.0/24",
		"deviceId": "dev_1",
	}, map[string]any{})
	if dSMSBypass.Effect != "REJECT" || dSMSBypass.ReasonCategory != "VOLUME_RISK" {
		t.Fatalf("expected REJECT (VOLUME_RISK) for SMS bypass, got %+v", dSMSBypass)
	}

	// 2. auth.reg_email_send first send (no sendSessionToken, captcha_verified=false) -> CHALLENGE (R-15).
	dEmail1 := evalReg("req-reg-email-1", "auth.reg_email_send", map[string]any{
		"email":    "alice@example.com",
		"ip24":     "203.0.113.0/24",
		"deviceId": "dev_1",
	}, map[string]any{"captcha_verified": false})
	if dEmail1.Effect != "CHALLENGE" || dEmail1.ReasonCategory != "VOLUME_RISK" {
		t.Fatalf("expected CHALLENGE (VOLUME_RISK) for first email send, got %+v", dEmail1)
	}

	// 3. Issue first email OTP -> returns sendSessionToken.
	code, rawIssue1 := postJSON("/v1/auth/reg/otp/issue", map[string]any{
		"tenantId": "t_A",
		"channel":  "email",
		"target":   "alice@example.com",
		"code":     "111111",
		"ip24":     "203.0.113.0/24",
		"deviceId": "dev_1",
	})
	if code != http.StatusOK {
		t.Fatalf("issue otp 1 expected 200, got %d: %s", code, string(rawIssue1))
	}
	var issue1 struct {
		SendSessionToken string `json:"sendSessionToken"`
	}
	if err := json.Unmarshal(rawIssue1, &issue1); err != nil || issue1.SendSessionToken == "" {
		t.Fatalf("expected sendSessionToken from issue 1, got %s (%v)", string(rawIssue1), err)
	}

	// 4. First resend with same email & env (SendCount == 1) -> PASS (exempt!).
	dEmailExempt := evalReg("req-reg-email-exempt", "auth.reg_email_send", map[string]any{
		"sendSessionToken": issue1.SendSessionToken,
		"email":            "alice@example.com",
		"ip24":             "203.0.113.0/24",
		"deviceId":         "dev_1",
	}, map[string]any{"captcha_verified": false})
	if dEmailExempt.Effect != "PASS" {
		t.Fatalf("expected PASS on first same-email same-env resend, got %+v", dEmailExempt)
	}

	// 5. Resend email OTP (SendCount == 2) -> re-evaluate flips back to CHALLENGE (R-15).
	code, rawIssue2 := postJSON("/v1/auth/reg/otp/issue", map[string]any{
		"tenantId":         "t_A",
		"channel":          "email",
		"target":           "alice@example.com",
		"code":             "222222",
		"sendSessionToken": issue1.SendSessionToken,
		"ip24":             "203.0.113.0/24",
		"deviceId":         "dev_1",
	})
	if code != http.StatusOK {
		t.Fatalf("issue otp 2 expected 200, got %d: %s", code, string(rawIssue2))
	}
	dEmail2 := evalReg("req-reg-email-2", "auth.reg_email_send", map[string]any{
		"sendSessionToken": issue1.SendSessionToken,
		"email":            "alice@example.com",
		"ip24":             "203.0.113.0/24",
		"deviceId":         "dev_1",
	}, map[string]any{"captcha_verified": false})
	if dEmail2.Effect != "CHALLENGE" || dEmail2.ReasonCategory != "VOLUME_RISK" {
		t.Fatalf("expected CHALLENGE on second resend, got %+v", dEmail2)
	}

	// 6. Verify previous code "111111" within dual-slot grace window -> 200 with regStageToken.
	code, rawVer := postJSON("/v1/auth/reg/otp/verify", map[string]any{
		"tenantId": "t_A",
		"channel":  "email",
		"target":   "alice@example.com",
		"code":     "111111",
		"ip24":     "203.0.113.0/24",
		"deviceId": "dev_1",
	})
	if code != http.StatusOK {
		t.Fatalf("verify prev otp expected 200, got %d: %s", code, string(rawVer))
	}
	var verResp struct {
		Verified      bool   `json:"verified"`
		RegStageToken string `json:"regStageToken"`
	}
	if err := json.Unmarshal(rawVer, &verResp); err != nil || !verResp.Verified || verResp.RegStageToken == "" {
		t.Fatalf("unexpected verify response: %s (%v)", string(rawVer), err)
	}

	// 7. auth.reg_sms_send with regStageToken + matching env -> PASS; drifted ip24 -> REJECT (R-14).
	dSMSPass := evalReg("req-reg-sms-pass", "auth.reg_sms_send", map[string]any{
		"regStageToken": verResp.RegStageToken,
		"ip24":          "203.0.113.0/24",
		"deviceId":      "dev_1",
	}, map[string]any{})
	if dSMSPass.Effect != "PASS" {
		t.Fatalf("expected PASS for SMS with valid stage token, got %+v", dSMSPass)
	}
	dSMSDrift := evalReg("req-reg-sms-drift", "auth.reg_sms_send", map[string]any{
		"regStageToken": verResp.RegStageToken,
		"ip24":          "198.51.100.0/24",
		"deviceId":      "dev_1",
	}, map[string]any{})
	if dSMSDrift.Effect != "REJECT" || dSMSDrift.ReasonCategory != "VOLUME_RISK" {
		t.Fatalf("expected REJECT for SMS with drifted ip24, got %+v", dSMSDrift)
	}

	// Consume stage token once -> 200, second consume -> 401.
	code, rawCons1 := postJSON("/v1/auth/reg/stage/consume", map[string]any{
		"tenantId":      "t_A",
		"regStageToken": verResp.RegStageToken,
		"ip24":          "203.0.113.0/24",
		"deviceId":      "dev_1",
	})
	if code != http.StatusOK || !strings.Contains(string(rawCons1), `"consumed":true`) {
		t.Fatalf("consume stage token 1 expected 200 consumed=true, got %d: %s", code, string(rawCons1))
	}
	code, _ = postJSON("/v1/auth/reg/stage/consume", map[string]any{
		"tenantId":      "t_A",
		"regStageToken": verResp.RegStageToken,
		"ip24":          "203.0.113.0/24",
		"deviceId":      "dev_1",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("consume stage token replay expected 401, got %d", code)
	}

	// 8. 5-attempt burn-on-failure on a second target.
	code, _ = postJSON("/v1/auth/reg/otp/issue", map[string]any{
		"tenantId": "t_A",
		"channel":  "sms",
		"target":   "+14155550199",
		"code":     "999888",
		"ip24":     "203.0.113.0/24",
		"deviceId": "dev_2",
	})
	if code != http.StatusOK {
		t.Fatalf("issue burn target otp expected 200, got %d", code)
	}
	for i := 1; i <= 4; i++ {
		c, _ := postJSON("/v1/auth/reg/otp/verify", map[string]any{
			"tenantId": "t_A",
			"channel":  "sms",
			"target":   "+14155550199",
			"code":     "000000",
			"ip24":     "203.0.113.0/24",
			"deviceId": "dev_2",
		})
		if c != http.StatusUnauthorized {
			t.Fatalf("wrong attempt %d expected 401, got %d", i, c)
		}
	}
	code, rawBurn := postJSON("/v1/auth/reg/otp/verify", map[string]any{
		"tenantId": "t_A",
		"channel":  "sms",
		"target":   "+14155550199",
		"code":     "000000",
		"ip24":     "203.0.113.0/24",
		"deviceId": "dev_2",
	})
	if code != http.StatusTooManyRequests || !strings.Contains(string(rawBurn), `"otp_burned"`) {
		t.Fatalf("5th wrong attempt expected 429 otp_burned, got %d: %s", code, string(rawBurn))
	}
	code, _ = postJSON("/v1/auth/reg/otp/verify", map[string]any{
		"tenantId": "t_A",
		"channel":  "sms",
		"target":   "+14155550199",
		"code":     "999888",
		"ip24":     "203.0.113.0/24",
		"deviceId": "dev_2",
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("6th attempt with real code after burn expected 401, got %d", code)
	}

	// 9. Verify /metrics contains risk_regfunnel_ops_total.
	mResp, err := http.Get(srv.base + "/metrics")
	if err != nil {
		t.Fatalf("get metrics: %v", err)
	}
	defer mResp.Body.Close()
	mRaw, _ := io.ReadAll(mResp.Body)
	metricsText := string(mRaw)
	for _, needle := range []string{
		`risk_regfunnel_ops_total{op="otp_issued"} 3`,
		`risk_regfunnel_ops_total{op="otp_verified"} 1`,
		`risk_regfunnel_ops_total{op="otp_burned"} 1`,
		`risk_regfunnel_ops_total{op="stage_issued"} 1`,
		`risk_regfunnel_ops_total{op="stage_valid"} 2`,
		`risk_regfunnel_ops_total{op="captcha_exempt"} 1`,
		`risk_regfunnel_ops_total{op="captcha_required"} 2`,
	} {
		if !strings.Contains(metricsText, needle) {
			t.Fatalf("expected metric %q in /metrics:\n%s", needle, metricsText)
		}
	}
}

func TestE2E_DeviceFingerprintFuzzyMergeAndCloneDetection(t *testing.T) {
	srv := startRiskService(t)

	postJSON := func(path string, body any) (int, []byte) {
		t.Helper()
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s: %v", path, err)
		}
		resp, err := http.Post(srv.base+path, "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("post %s: %v", path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}

	type resolveResp struct {
		DeviceID             string  `json:"deviceId"`
		Matched              bool    `json:"matched"`
		Merged               bool    `json:"merged"`
		Similarity           float64 `json:"similarity"`
		HardwareSlotsChanged int     `json:"hardwareSlotsChanged"`
		CloneSuspected       bool    `json:"cloneSuspected"`
		CloneReason          string  `json:"cloneReason"`
	}

	// 1. Baseline PC device fingerprint registration.
	code, raw1 := postJSON("/v1/device/fingerprint/resolve", map[string]any{
		"tenantId":         "t_A",
		"popJkt":           "jkt-pc-e2e-1",
		"smbiosHash":       "smbios-e2e-1",
		"diskSnHash":       "disk-e2e-1",
		"machineGuidHash":  "mguid-e2e-1",
		"monotonicCounter": 10,
	})
	if code != http.StatusOK {
		t.Fatalf("baseline resolve expected 200, got %d: %s", code, string(raw1))
	}
	var res1 resolveResp
	if err := json.Unmarshal(raw1, &res1); err != nil {
		t.Fatalf("unmarshal res1: %v", err)
	}
	if res1.DeviceID == "" || res1.CloneSuspected {
		t.Fatalf("unexpected baseline resolve: %+v", res1)
	}

	// 2. Single disk replacement fuzzy-merges into same deviceId; auth.login -> PASS.
	code, raw2 := postJSON("/v1/device/fingerprint/resolve", map[string]any{
		"tenantId":         "t_A",
		"popJkt":           "jkt-pc-e2e-1",
		"smbiosHash":       "smbios-e2e-1",
		"diskSnHash":       "disk-e2e-2",
		"machineGuidHash":  "mguid-e2e-1",
		"monotonicCounter": 11,
	})
	if code != http.StatusOK {
		t.Fatalf("disk swap resolve expected 200, got %d: %s", code, string(raw2))
	}
	var res2 resolveResp
	if err := json.Unmarshal(raw2, &res2); err != nil {
		t.Fatalf("unmarshal res2: %v", err)
	}
	if res2.DeviceID != res1.DeviceID || !res2.Merged || res2.Similarity < 0.70 || res2.CloneSuspected {
		t.Fatalf("expected fuzzy merge to same deviceId, got %+v", res2)
	}

	status, rawEvalPass, evalPass := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "e2e-devfp-pass",
		"subjectType": "user",
		"subjectId":   "u_devfp_1",
		"tenantId":    "t_A",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-devfp-1",
		"payload":     map[string]any{"deviceId": res1.DeviceID},
		"features":    map[string]any{"asn_type": "broadband"},
	})
	if status != http.StatusOK || evalPass.Effect != "PASS" {
		t.Fatalf("expected PASS after benign disk swap, got status=%d resp=%+v raw=%s", status, evalPass, string(rawEvalPass))
	}

	// 3. Snapshot rollback (monotonicCounter: 5 < 11 on same popJkt) -> counter_rollback.
	code, raw3 := postJSON("/v1/device/fingerprint/resolve", map[string]any{
		"tenantId":         "t_A",
		"popJkt":           "jkt-pc-e2e-1",
		"smbiosHash":       "smbios-e2e-1",
		"diskSnHash":       "disk-e2e-2",
		"machineGuidHash":  "mguid-e2e-1",
		"monotonicCounter": 5,
	})
	if code != http.StatusOK {
		t.Fatalf("rollback resolve expected 200, got %d: %s", code, string(raw3))
	}
	var res3 resolveResp
	if err := json.Unmarshal(raw3, &res3); err != nil {
		t.Fatalf("unmarshal res3: %v", err)
	}
	if !res3.CloneSuspected || res3.CloneReason != "counter_rollback" {
		t.Fatalf("expected counter_rollback clone detection, got %+v", res3)
	}

	// 4. auth.login with flagged deviceId -> REJECT (R-16, DEVICE_RISK).
	status, rawEvalRej, evalRej := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "e2e-devfp-rollback-rej",
		"subjectType": "user",
		"subjectId":   "u_devfp_1",
		"tenantId":    "t_A",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-devfp-2",
		"payload":     map[string]any{"deviceId": res1.DeviceID},
		"features":    map[string]any{"asn_type": "broadband"},
	})
	if status != http.StatusOK || evalRej.Effect != "REJECT" || evalRej.ReasonCategory != "DEVICE_RISK" {
		t.Fatalf("expected REJECT/DEVICE_RISK on rollback device, got status=%d resp=%+v raw=%s", status, evalRej, string(rawEvalRej))
	}

	// 5. Second device hardware fork (same popJkt, all 3 core anchors changed within fork window).
	code, raw4 := postJSON("/v1/device/fingerprint/resolve", map[string]any{
		"tenantId":         "t_A",
		"popJkt":           "jkt-pc-e2e-2",
		"smbiosHash":       "smbios-fork-a",
		"diskSnHash":       "disk-fork-a",
		"machineGuidHash":  "mguid-fork-a",
		"monotonicCounter": 1,
	})
	if code != http.StatusOK {
		t.Fatalf("fork baseline resolve expected 200, got %d: %s", code, string(raw4))
	}
	var res4 resolveResp
	if err := json.Unmarshal(raw4, &res4); err != nil {
		t.Fatalf("unmarshal res4: %v", err)
	}

	code, raw5 := postJSON("/v1/device/fingerprint/resolve", map[string]any{
		"tenantId":         "t_A",
		"popJkt":           "jkt-pc-e2e-2",
		"smbiosHash":       "smbios-fork-b",
		"diskSnHash":       "disk-fork-b",
		"machineGuidHash":  "mguid-fork-b",
		"monotonicCounter": 2,
	})
	if code != http.StatusOK {
		t.Fatalf("forked resolve expected 200, got %d: %s", code, string(raw5))
	}
	var res5 resolveResp
	if err := json.Unmarshal(raw5, &res5); err != nil {
		t.Fatalf("unmarshal res5: %v", err)
	}
	if !res5.CloneSuspected || res5.CloneReason != "hardware_fork" {
		t.Fatalf("expected hardware_fork clone detection, got %+v", res5)
	}

	status, rawEvalFork, evalFork := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "e2e-devfp-fork-rej",
		"subjectType": "user",
		"subjectId":   "u_devfp_2",
		"tenantId":    "t_A",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-devfp-3",
		"payload":     map[string]any{"deviceId": res4.DeviceID},
		"features":    map[string]any{"asn_type": "broadband"},
	})
	if status != http.StatusOK || evalFork.Effect != "REJECT" || evalFork.ReasonCategory != "DEVICE_RISK" {
		t.Fatalf("expected REJECT/DEVICE_RISK on hardware fork device, got status=%d resp=%+v raw=%s", status, evalFork, string(rawEvalFork))
	}

	// 6. Verify /metrics contains risk_devicefp_ops_total.
	metricsText := getMetrics(t, srv.base)
	for _, needle := range []string{
		`risk_devicefp_ops_total{op="created"} 2`,
		`risk_devicefp_ops_total{op="merged"} 1`,
		`risk_devicefp_ops_total{op="clone_counter_rollback"} 1`,
		`risk_devicefp_ops_total{op="clone_hardware_fork"} 1`,
		`risk_devicefp_ops_total{op="assessed_clone"} 2`,
	} {
		if !strings.Contains(metricsText, needle) {
			t.Fatalf("expected metric %q in /metrics:\n%s", needle, metricsText)
		}
	}
}

func TestE2E_VSaaSVideoSpaceGuardAndBulkSnoopingClosedLoop(t *testing.T) {
	srv := startRiskService(t)
	client := &http.Client{Timeout: 5 * time.Second}

	postJSON := func(path string, body map[string]any) (int, []byte) {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal %s: %v", path, err)
		}
		resp, err := client.Post(srv.base+path, "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		out, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read %s body: %v", path, err)
		}
		return resp.StatusCode, out
	}

	// Cross-tenant video.live_view without grant -> REJECT (R-17).
	status, raw1, dec1 := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "e2e-sg-no-grant",
		"subjectType": "user",
		"subjectId":   "op_1",
		"tenantId":    "t_pro",
		"action":      "video.live_view",
		"eventType":   "video.live_view",
		"sid":         "sid-sg-1",
		"payload": map[string]any{
			"targetTenantId": "t_cust",
			"spaceId":        "sp_1",
			"cameraSn":       "cam_01",
		},
	})
	if status != http.StatusOK || dec1.Effect != "REJECT" || dec1.ReasonCategory != "CREDENTIAL_RISK" {
		t.Fatalf("expected REJECT/CREDENTIAL_RISK without grant, got status=%d resp=%+v raw=%s", status, dec1, string(raw1))
	}

	// Grant temporary PRO installer access for live_view on ("t_cust", "sp_1").
	code, grantRaw := postJSON("/v1/space/grants", map[string]any{
		"customerTenantId": "t_cust",
		"spaceId":          "sp_1",
		"granteeSubjectId": "op_1",
		"granteeTenantId":  "t_pro",
		"scopes":           []string{"live_view"},
		"ttlSec":           1800,
	})
	if code != http.StatusCreated {
		t.Fatalf("POST /v1/space/grants expected 201, got %d: %s", code, string(grantRaw))
	}
	var createdGrant struct {
		GrantID string `json:"grantId"`
	}
	if err := json.Unmarshal(grantRaw, &createdGrant); err != nil || createdGrant.GrantID == "" {
		t.Fatalf("unexpected grant response: %s (err=%v)", string(grantRaw), err)
	}

	getResp, err := client.Get(fmt.Sprintf("%s/v1/space/grants/%s?customerTenantId=t_cust", srv.base, createdGrant.GrantID))
	if err != nil {
		t.Fatalf("GET /v1/space/grants: %v", err)
	}
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/space/grants expected 200, got %d", getResp.StatusCode)
	}

	// Re-evaluate cross-tenant video.live_view -> PASS.
	status, raw2, dec2 := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "e2e-sg-with-grant",
		"subjectType": "user",
		"subjectId":   "op_1",
		"tenantId":    "t_pro",
		"action":      "video.live_view",
		"eventType":   "video.live_view",
		"sid":         "sid-sg-2",
		"payload": map[string]any{
			"targetTenantId": "t_cust",
			"spaceId":        "sp_1",
			"cameraSn":       "cam_01",
		},
	})
	if status != http.StatusOK || dec2.Effect != "PASS" {
		t.Fatalf("expected PASS with valid grant, got status=%d resp=%+v raw=%s", status, dec2, string(raw2))
	}

	// Cross-tenant privacyMaskOff: true when grant only has live_view -> REJECT (R-17).
	status, raw3, dec3 := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "e2e-sg-privacy-off",
		"subjectType": "user",
		"subjectId":   "op_1",
		"tenantId":    "t_pro",
		"action":      "video.live_view",
		"eventType":   "video.live_view",
		"sid":         "sid-sg-3",
		"payload": map[string]any{
			"targetTenantId": "t_cust",
			"spaceId":        "sp_1",
			"cameraSn":       "cam_01",
			"privacyMaskOff": true,
		},
	})
	if status != http.StatusOK || dec3.Effect != "REJECT" {
		t.Fatalf("expected REJECT on unapproved privacyMaskOff, got status=%d resp=%+v raw=%s", status, dec3, string(raw3))
	}

	// Bulk camera snooping: ingest 20 distinct cameraSn members for operatorId op_1.
	for i := 1; i <= 20; i++ {
		code, ingRaw := postJSON("/v1/events/ingest", map[string]any{
			"eventId":        fmt.Sprintf("e2e-sg-cam-%02d", i),
			"tenantId":       "t_pro",
			"subjectId":      "op_1",
			"eventType":      "video.live_view",
			"delta":          1,
			"distinctGroup":  "op_1",
			"distinctMember": fmt.Sprintf("cam_%02d", i),
		})
		if code != http.StatusOK {
			t.Fatalf("ingest camera %d expected 200, got %d: %s", i, code, string(ingRaw))
		}
	}

	// Default C-end tenant -> CHALLENGE (R-18, >= 15 distinct cams).
	status, raw4, dec4 := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "e2e-sg-bulk-c-end",
		"subjectType": "user",
		"subjectId":   "op_1",
		"tenantId":    "t_pro",
		"tenantTier":  "",
		"action":      "video.live_view",
		"eventType":   "video.live_view",
		"sid":         "sid-sg-4",
		"payload": map[string]any{
			"operatorId":     "op_1",
			"targetTenantId": "t_cust",
			"spaceId":        "sp_1",
			"cameraSn":       "cam_01",
		},
	})
	if status != http.StatusOK || dec4.Effect != "CHALLENGE" || dec4.ReasonCategory != "VOLUME_RISK" {
		t.Fatalf("expected CHALLENGE/VOLUME_RISK for default C-end bulk snooping, got status=%d resp=%+v raw=%s", status, dec4, string(raw4))
	}

	// pro_installer tenant with 20 distinct cams -> PASS (R-18-PRO threshold is 40).
	status, raw5, dec5 := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "e2e-sg-bulk-pro",
		"subjectType": "user",
		"subjectId":   "op_1",
		"tenantId":    "t_pro",
		"tenantTier":  "pro_installer",
		"action":      "video.live_view",
		"eventType":   "video.live_view",
		"sid":         "sid-sg-5",
		"payload": map[string]any{
			"operatorId":     "op_1",
			"targetTenantId": "t_cust",
			"spaceId":        "sp_1",
			"cameraSn":       "cam_01",
		},
	})
	if status != http.StatusOK || dec5.Effect != "PASS" {
		t.Fatalf("expected PASS for pro_installer at 20 distinct cams, got status=%d resp=%+v raw=%s", status, dec5, string(raw5))
	}

	// Revoke grant -> cross-tenant video.live_view immediately flips back to REJECT (R-17).
	code, revRaw := postJSON("/v1/space/grants/revoke", map[string]any{
		"customerTenantId": "t_cust",
		"grantId":          createdGrant.GrantID,
	})
	if code != http.StatusOK {
		t.Fatalf("POST /v1/space/grants/revoke expected 200, got %d: %s", code, string(revRaw))
	}

	status, raw6, dec6 := postEvaluate(t, srv.base, map[string]any{
		"requestId":   "e2e-sg-after-revoke",
		"subjectType": "user",
		"subjectId":   "op_1",
		"tenantId":    "t_pro",
		"action":      "video.live_view",
		"eventType":   "video.live_view",
		"sid":         "sid-sg-6",
		"payload": map[string]any{
			"targetTenantId": "t_cust",
			"spaceId":        "sp_1",
			"cameraSn":       "cam_01",
		},
	})
	if status != http.StatusOK || dec6.Effect != "REJECT" {
		t.Fatalf("expected REJECT after grant revoke, got status=%d resp=%+v raw=%s", status, dec6, string(raw6))
	}

	metricsText := getMetrics(t, srv.base)
	for _, needle := range []string{
		`risk_spaceguard_ops_total{op="grant_created"} 1`,
		`risk_spaceguard_ops_total{op="grant_revoked"} 1`,
		`risk_spaceguard_ops_total{op="cross_tenant_allowed"} 3`,
		`risk_spaceguard_ops_total{op="cross_tenant_denied"} 3`,
	} {
		if !strings.Contains(metricsText, needle) {
			t.Fatalf("expected metric %q in /metrics:\n%s", needle, metricsText)
		}
	}
}

func TestE2EGracefulShutdownEndpointsDrainDelay(t *testing.T) {
	srv := startRiskService(t, "-shutdown-drain-delay=600ms")

	client := &http.Client{Timeout: 500 * time.Millisecond}
	sigTime := time.Now()
	if err := srv.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM: %v", err)
	}

	var got503 bool
	deadline := time.Now().Add(400 * time.Millisecond)
	for time.Now().Before(deadline) {
		resp, err := client.Get(srv.base + "/readyz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusServiceUnavailable {
				got503 = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !got503 {
		t.Fatalf("expected /readyz to return 503 during drain window:\n%s", srv.logOutput())
	}

	hResp, err := client.Get(srv.base + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz during drain window failed: %v", err)
	}
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz=200 during drain window, got %d", hResp.StatusCode)
	}

	select {
	case exitErr := <-srv.exited:
		if exitErr != nil {
			t.Fatalf("risk-service clean exit failed: %v\n%s", exitErr, srv.logOutput())
		}
	case <-time.After(5 * time.Second):
		_ = srv.cmd.Process.Kill()
		t.Fatalf("risk-service did not exit within 5s:\n%s", srv.logOutput())
	}
	srv.cmd = nil

	if elapsed := time.Since(sigTime); elapsed < 550*time.Millisecond {
		t.Fatalf("expected exit after >=550ms drain delay, exited in %v", elapsed)
	}
}

func TestE2E_DistributedPolicyRoutingSyncAndRollback(t *testing.T) {
	redisSrv := startStatefulRESPServer(t)

	adminAddrA := reserveLoopbackAddr(t)
	adminAddrB := reserveLoopbackAddr(t)
	const adminToken = "e2e-routing-sync-secret"
	candDir := filepath.Join(repoRoot, "configs", "rules")

	replicaA := startRiskService(t,
		"-admin-addr="+adminAddrA,
		"-admin-token="+adminToken,
		"-redis-addr="+redisSrv.Addr(),
		"-candidate-rules-dir="+candDir,
		"-candidate-version=cand-v2",
		"-policy-sync-interval=100ms",
	)
	replicaB := startRiskService(t,
		"-admin-addr="+adminAddrB,
		"-admin-token="+adminToken,
		"-redis-addr="+redisSrv.Addr(),
		"-candidate-rules-dir="+candDir,
		"-candidate-version=cand-v2",
		"-policy-sync-interval=100ms",
	)

	client := &http.Client{Timeout: 3 * time.Second}
	waitAdmin := func(base string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			req, _ := http.NewRequest(http.MethodGet, base+"/admin/v1/policy/routing", nil)
			req.Header.Set("Authorization", "Bearer "+adminToken)
			if resp, err := client.Do(req); err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return
				}
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("admin endpoint %s did not become ready", base)
	}
	waitAdmin("http://" + adminAddrA)
	waitAdmin("http://" + adminAddrB)

	// 1. PUT /admin/v1/policy/routing on Pod A -> canary 100%.
	putReq, _ := http.NewRequest(http.MethodPut, "http://"+adminAddrA+"/admin/v1/policy/routing",
		strings.NewReader(`{"mode":"canary","canaryPct":100,"actor":"e2e","reason":"sync_test"}`))
	putReq.Header.Set("Authorization", "Bearer "+adminToken)
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := client.Do(putReq)
	if err != nil {
		t.Fatalf("PUT /admin/v1/policy/routing on A: %v", err)
	}
	putBody, _ := io.ReadAll(putResp.Body)
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT routing on A expected 200, got %d: %s", putResp.StatusCode, string(putBody))
	}
	if !strings.Contains(string(putBody), `"clusterSynced":true`) {
		t.Fatalf("expected clusterSynced=true in PUT response, got %s", string(putBody))
	}

	// 2. Poll Pod B until it converges to canary 100%.
	type routingView struct {
		Mode              string `json:"mode"`
		CanaryBasisPoints int    `json:"canaryBasisPoints"`
	}
	var convergedCanary bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		getReq, _ := http.NewRequest(http.MethodGet, "http://"+adminAddrB+"/admin/v1/policy/routing", nil)
		getReq.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := client.Do(getReq)
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			var v routingView
			if json.Unmarshal(raw, &v) == nil && v.Mode == "canary" && v.CanaryBasisPoints == 10000 {
				convergedCanary = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !convergedCanary {
		t.Fatalf("replica B did not converge to canary 100%% within deadline\nA logs:\n%s\nB logs:\n%s", replicaA.logOutput(), replicaB.logOutput())
	}

	// Evaluate on Pod B and verify canary cohort metric increments for cand-v2.
	status, raw, _ := postEvaluate(t, replicaB.base, map[string]any{
		"requestId":   "req-route-b-1",
		"subjectType": "user",
		"subjectId":   "u_route_b",
		"tenantId":    "t_route_b",
		"action":      "auth.login",
		"eventType":   "auth.login",
		"sid":         "sid-route-b-1",
		"payload":     map[string]any{},
		"features":    map[string]any{},
	})
	if status != http.StatusOK {
		t.Fatalf("evaluate on B failed: %d %s", status, string(raw))
	}
	if metricsB := getMetrics(t, replicaB.base); !strings.Contains(metricsB, `risk_policy_route_total{cohort="canary",version="cand-v2"} 1`) {
		t.Fatalf("expected Pod B to route via cand-v2 canary, metrics:\n%s", metricsB)
	}

	// 3. POST /admin/v1/policy/rollback on Pod A -> Pod B converges back to primary_only.
	rbReq, _ := http.NewRequest(http.MethodPost, "http://"+adminAddrA+"/admin/v1/policy/rollback",
		strings.NewReader(`{"actor":"e2e","reason":"rollback_sync"}`))
	rbReq.Header.Set("Authorization", "Bearer "+adminToken)
	rbResp, err := client.Do(rbReq)
	if err != nil {
		t.Fatalf("POST /admin/v1/policy/rollback on A: %v", err)
	}
	rbBody, _ := io.ReadAll(rbResp.Body)
	_ = rbResp.Body.Close()
	if rbResp.StatusCode != http.StatusOK {
		t.Fatalf("POST rollback on A expected 200, got %d: %s", rbResp.StatusCode, string(rbBody))
	}

	var convergedRollback bool
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		getReq, _ := http.NewRequest(http.MethodGet, "http://"+adminAddrB+"/admin/v1/policy/routing", nil)
		getReq.Header.Set("Authorization", "Bearer "+adminToken)
		resp, err := client.Do(getReq)
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			var v routingView
			if json.Unmarshal(raw, &v) == nil && v.Mode == "primary_only" && v.CanaryBasisPoints == 0 {
				convergedRollback = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !convergedRollback {
		t.Fatalf("replica B did not converge to primary_only rollback within deadline")
	}
}

func TestE2E_ReadyzRedisCheck(t *testing.T) {
	redisSrv := startStatefulRESPServer(t)
	srv := startRiskService(t,
		"-redis-addr="+redisSrv.Addr(),
		"-readyz-check-redis=true",
	)

	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(srv.base + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected /readyz=200 when Redis is healthy, got %d", resp.StatusCode)
	}

	// Simulate Redis becoming unreachable.
	_ = redisSrv.ln.Close()
	redisSrv.mu.Lock()
	for c := range redisSrv.conns {
		_ = c.Close()
	}
	redisSrv.mu.Unlock()
	redisSrv.wg.Wait()

	var got503 bool
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		r, err := client.Get(srv.base + "/readyz")
		if err == nil {
			_ = r.Body.Close()
			if r.StatusCode == http.StatusServiceUnavailable {
				got503 = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !got503 {
		t.Fatalf("expected /readyz=503 when Redis is unreachable")
	}
}

func TestE2E_DistributedDecisionIdempotencyAndCrossPodReplay(t *testing.T) {
	redisSrv := startStatefulRESPServer(t)
	auditPathB := filepath.Join(t.TempDir(), "pod_b_audit.jsonl")

	replicaA := startRiskService(t,
		"-replica-id=pod-a",
		"-redis-addr="+redisSrv.Addr(),
		"-decision-idemp-max-entries=3",
		"-decision-idemp-ttl=5m",
		"-decision-store-ttl=1h",
	)
	replicaB := startRiskService(t,
		"-replica-id=pod-b",
		"-redis-addr="+redisSrv.Addr(),
		"-audit-jsonl="+auditPathB,
		"-decision-idemp-max-entries=3",
		"-decision-idemp-ttl=5m",
		"-decision-store-ttl=1h",
	)

	// Evaluate on Pod A with an idempotency key that triggers R-01 REJECT.
	statusA, rawA, viewA := postEvaluate(t, replicaA.base, map[string]any{
		"requestId":      "req-xpod-1",
		"idempotencyKey": "idem-xpod-1",
		"subjectType":    "user",
		"subjectId":      "u_xpod_1",
		"tenantId":       "t_A",
		"action":         "auth.login",
		"eventType":      "auth.login",
		"sid":            "sid-xpod-1",
		"payload":        map[string]any{"result": "fail"},
		"features": map[string]any{
			"login_fail_accounts_ip24": 30,
			"did_account_cnt_7d":       5,
			"asn_type":                 "idc",
		},
	})
	if statusA != http.StatusOK || viewA.Effect != "REJECT" {
		t.Fatalf("Pod A evaluate expected 200 REJECT, got %d %+v (%s)", statusA, viewA, string(rawA))
	}
	if !strings.Contains(viewA.DecisionID, "_pod-a_") {
		t.Fatalf("expected replica-scoped decisionId containing _pod-a_, got %q", viewA.DecisionID)
	}
	for _, forbidden := range []string{"score", "hits", "R-01", "featureSnapshot", "cohort", "shadow", "tenantTier"} {
		if strings.Contains(string(rawA), forbidden) {
			t.Fatalf("Pod A DecisionView leaked %q: %s", forbidden, string(rawA))
		}
	}

	// Retry same idempotencyKey on Pod B with benign features -> must return Pod A's exact DecisionView via Redis.
	statusB, rawB, viewB := postEvaluate(t, replicaB.base, map[string]any{
		"requestId":      "req-xpod-1-retry",
		"idempotencyKey": "idem-xpod-1",
		"subjectType":    "user",
		"subjectId":      "u_xpod_1",
		"tenantId":       "t_A",
		"action":         "auth.login",
		"eventType":      "auth.login",
		"sid":            "sid-xpod-1",
		"payload":        map[string]any{"result": "fail"},
		"features": map[string]any{
			"login_fail_accounts_ip24": 0,
			"did_account_cnt_7d":       1,
			"asn_type":                 "broadband",
		},
	})
	if statusB != http.StatusOK {
		t.Fatalf("Pod B idempotent retry expected 200, got %d: %s", statusB, string(rawB))
	}
	if viewB.DecisionID != viewA.DecisionID || viewB.Effect != "REJECT" || viewB.ReasonCategory != viewA.ReasonCategory {
		t.Fatalf("cross-pod idempotency mismatch: A=%+v B=%+v", viewA, viewB)
	}

	// Second retry on Pod B hits Pod B's backfilled local cache.
	statusB2, _, viewB2 := postEvaluate(t, replicaB.base, map[string]any{
		"requestId":      "req-xpod-1-retry-2",
		"idempotencyKey": "idem-xpod-1",
		"subjectType":    "user",
		"subjectId":      "u_xpod_1",
		"tenantId":       "t_A",
		"action":         "auth.login",
		"eventType":      "auth.login",
		"sid":            "sid-xpod-1",
		"payload":        map[string]any{"result": "fail"},
		"features":       map[string]any{"login_fail_accounts_ip24": 0},
	})
	if statusB2 != http.StatusOK || viewB2.DecisionID != viewA.DecisionID {
		t.Fatalf("Pod B local cache retry mismatch: status=%d view=%+v", statusB2, viewB2)
	}

	// Cross-pod /v1/risk/replay on Pod B using Pod A's decisionId must succeed and be consistent.
	replayReqBody := fmt.Sprintf(`{"decisionId":%q}`, viewA.DecisionID)
	replayResp, err := http.Post(replicaB.base+"/v1/risk/replay", "application/json", strings.NewReader(replayReqBody))
	if err != nil {
		t.Fatalf("POST /v1/risk/replay on Pod B: %v", err)
	}
	replayRaw, _ := io.ReadAll(replayResp.Body)
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusOK {
		t.Fatalf("cross-pod replay on Pod B expected 200, got %d: %s", replayResp.StatusCode, string(replayRaw))
	}
	var replayOut struct {
		Consistent bool     `json:"consistent"`
		Diffs      []string `json:"diffs"`
	}
	if err := json.Unmarshal(replayRaw, &replayOut); err != nil || !replayOut.Consistent {
		t.Fatalf("expected consistent cross-pod replay on Pod B, got %s (err=%v)", string(replayRaw), err)
	}

	// Bounded local idempotency eviction on Pod A (limit=3): send 5 additional unique keys.
	for i := 1; i <= 5; i++ {
		st, raw, _ := postEvaluate(t, replicaA.base, map[string]any{
			"requestId":      fmt.Sprintf("req-bound-%d", i),
			"idempotencyKey": fmt.Sprintf("idem-bound-%d", i),
			"subjectType":    "user",
			"subjectId":      fmt.Sprintf("u_bound_%d", i),
			"tenantId":       "t_A",
			"action":         "auth.login",
			"eventType":      "auth.login",
			"sid":            fmt.Sprintf("sid-bound-%d", i),
			"payload":        map[string]any{},
			"features":       map[string]any{},
		})
		if st != http.StatusOK {
			t.Fatalf("Pod A bounded eval %d failed: %d %s", i, st, string(raw))
		}
	}

	metricsA := getMetrics(t, replicaA.base)
	for _, want := range []string{
		`risk_decision_store_total{source="redis",outcome="saved"} 6`,
		`risk_decide_idemp_total{outcome="evicted"} 3`,
	} {
		if !strings.Contains(metricsA, want) {
			t.Fatalf("Pod A metrics missing %q:\n%s", want, metricsA)
		}
	}

	metricsB := getMetrics(t, replicaB.base)
	for _, want := range []string{
		`risk_decide_idemp_total{outcome="remote_hit"} 1`,
		`risk_decide_idemp_total{outcome="local_hit"} 1`,
		`risk_decision_store_total{source="redis",outcome="hit"} 1`,
	} {
		if !strings.Contains(metricsB, want) {
			t.Fatalf("Pod B metrics missing %q:\n%s", want, metricsB)
		}
	}

	// Shut down Pod B cleanly and verify its JSONL audit file remained empty (cross-pod replay never duplicates audit records).
	replicaB.terminateAndWait(t)
	rawAuditB, err := os.ReadFile(auditPathB)
	if err != nil {
		t.Fatalf("read Pod B audit jsonl: %v", err)
	}
	if strings.TrimSpace(string(rawAuditB)) != "" {
		t.Fatalf("Pod B JSONL audit file should not receive duplicate entries from cross-pod replay/idemp hits, got:\n%s", string(rawAuditB))
	}
}


