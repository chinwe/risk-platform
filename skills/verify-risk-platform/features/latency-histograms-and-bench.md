# Feature: Zero-Dep Prometheus Latency Histograms & Benchmark Regression Gate

User-facing path: operators scrape `GET /metrics` on `bin/risk-service` to monitor end-to-end `/v1/risk/evaluate` latency (`risk_evaluate_duration_seconds`) and live Redis feature fetch latency (`risk_feature_fetch_duration_seconds`) using lock-free, stdlib-only Prometheus histograms, and run `make bench` (`scripts/bench_gate.sh`) to guard engine and policy router latency/allocations against performance regressions.

## Drive

Run unit/race tests, the 5-run benchmark regression gate, and verify live `/metrics` histogram exposition:

```bash
go test -race -v ./internal/metrics/...
make bench
bin/risk-service -addr="127.0.0.1:${PORT}" -rules-dir=./configs/rules
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"hist-1","subjectType":"user","subjectId":"u_hist","tenantId":"t_A","action":"auth.login","eventType":"auth.login","sid":"sid-hist","payload":{"result":"fail"},"features":{"login_fail_accounts_ip24":25,"did_account_cnt_7d":4,"asn_type":"idc"}}'
curl -fsS "http://127.0.0.1:${PORT}/metrics" | grep 'risk_evaluate_duration_seconds'
```

## Observable End State

1. `internal/metrics` implements a zero-dependency, lock-free `Histogram` using `sync/atomic` with cumulative Prometheus buckets, negative-duration clamping, `_sum`, `_count`, and `+Inf` monotonicity under `-race`.
2. `GET /metrics` exposes `risk_evaluate_duration_seconds_bucket{le="+Inf"}`, `risk_evaluate_duration_seconds_sum`, and `risk_evaluate_duration_seconds_count` after `/v1/risk/evaluate` calls, plus `risk_feature_fetch_duration_seconds_bucket{le="+Inf"}` when `-redis-addr` is enabled.
3. `make bench` runs 5 iterations of `BenchmarkRuleEngine_Evaluate_R01`, `BenchmarkRuleEngine_Evaluate_ProInstallerOverride`, `BenchmarkPolicyRouter_Evaluate_Shadow`, and `BenchmarkPolicyRouter_Evaluate_Canary` against `configs/rules`, writes `.verify/bench-evidence.json`, and exits `0` when all medians stay within regression ceilings.
