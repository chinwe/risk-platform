package audit

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/model"
)

func loadJSONLDecisions(t *testing.T, path string) []model.Decision {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open jsonl: %v", err)
	}
	defer f.Close()

	var out []model.Decision
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var d model.Decision
		if err := json.Unmarshal([]byte(line), &d); err != nil {
			t.Fatalf("unmarshal decision: %v", err)
		}
		out = append(out, d)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan jsonl: %v", err)
	}
	return out
}

func TestJSONLDecisionStoreConcurrentSaveGetAndBatchReplay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	store, err := NewJSONLDecisionStore(Config{
		Path:             path,
		QueueSize:        128,
		MaxMemoryRecords: 100,
	})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	const total = 20
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			d := model.Decision{
				DecisionID: fmt.Sprintf("dec_%d", idx),
				RequestID:  fmt.Sprintf("req_%d", idx),
				Subject:    model.Subject{Type: "user", ID: fmt.Sprintf("u_%d", idx), TenantID: "t_A"},
				Action:     "auth.login",
				EventType:  "auth.login",
				Result: model.EvaluationResult{
					Effect:         model.EffectReject,
					ReasonCategory: model.ReasonCredentialRisk,
				},
				FeatureSnapshot: map[string]any{
					"login_fail_accounts_ip24": 25,
					"did_account_cnt_7d":       4,
					"asn_type":                 "idc",
				},
				EventSnapshot: map[string]any{
					"sid":     fmt.Sprintf("sid_%d", idx),
					"payload": map[string]any{"result": "fail"},
				},
				DecidedAtMillis: 1700000000000 + int64(idx*1000),
				EvaluatedAt:     "2026-01-01T00:00:00Z",
			}
			if err := store.Save(context.Background(), d); err != nil {
				t.Errorf("save %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	for i := 0; i < total; i++ {
		id := fmt.Sprintf("dec_%d", i)
		got, ok := store.Get(context.Background(), id)
		if !ok || got.DecisionID != id {
			t.Fatalf("expected decision %s in memory store", id)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := store.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if err := store.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := store.Close(ctx); err != nil {
		t.Fatalf("idempotent second close: %v", err)
	}

	decisions := loadJSONLDecisions(t, path)
	if len(decisions) != total {
		t.Fatalf("expected %d persisted JSONL lines, got %d", total, len(decisions))
	}

	sandbox, err := engine.NewSafeExpressions(engine.StandardJitter())
	if err != nil {
		t.Fatalf("init sandbox: %v", err)
	}
	compiler, err := engine.NewRuleCompiler(sandbox)
	if err != nil {
		t.Fatalf("init compiler: %v", err)
	}
	specs, err := engine.LoadRulesFromDir(filepath.Join("..", "..", "..", "configs", "rules"))
	if err != nil {
		t.Fatalf("load rules: %v", err)
	}
	rs, err := compiler.CompileAll("v-audit-test", specs)
	if err != nil {
		t.Fatalf("compile rules: %v", err)
	}
	eng := engine.NewRuleEngine(rs, sandbox, nil)
	report := engine.BatchReplay(decisions, eng, eng, engine.BatchThresholds{
		MaxNewRejectRate:    0.005,
		MaxNewChallengeRate: 0.05,
	})
	if report.Total != total || report.Changed != 0 || !report.Deterministic || !report.GatePassed {
		t.Fatalf("unexpected BatchReplay report: %+v", report)
	}

	metrics := store.PrometheusMetrics()
	if !strings.Contains(metrics, fmt.Sprintf(`risk_audit_write_total{outcome="written"} %d`, total)) {
		t.Fatalf("expected written=%d in metrics:\n%s", total, metrics)
	}
}

func TestJSONLDecisionStoreBoundedMemoryAndNonBlockingDrop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "drop.jsonl")
	store, err := NewJSONLDecisionStore(Config{
		Path:             path,
		QueueSize:        1,
		MaxMemoryRecords: 2,
	})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := store.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}

	for i := 0; i < 3; i++ {
		if err := store.Save(context.Background(), model.Decision{DecisionID: fmt.Sprintf("drop_%d", i)}); err != nil {
			t.Fatalf("save after close should remain non-blocking, got err: %v", err)
		}
	}

	if _, ok := store.Get(context.Background(), "drop_0"); ok {
		t.Fatalf("expected oldest record drop_0 to be evicted when MaxMemoryRecords=2")
	}
	if _, ok := store.Get(context.Background(), "drop_2"); !ok {
		t.Fatalf("expected newest record drop_2 to remain in memory")
	}

	metrics := store.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_audit_write_total{outcome="dropped"} 3`) {
		t.Fatalf("expected dropped=3 in metrics:\n%s", metrics)
	}
}
