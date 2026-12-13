# Feature: Policy Canary, Shadow Evaluation & atomic.Pointer Hot-Reload

User-facing path: operators launch `bin/risk-service` with `-candidate-rules-dir`, `-candidate-version`, `-routing-mode` (`primary_only|shadow|canary`), `-canary-pct`, and `-shadow-non-canary` (or their env fallbacks) to evaluate candidate rulesets safely in shadow or deterministic canary cohorts, and send `SIGHUP` to atomically hot-reload primary and candidate rulesets via `atomic.Pointer[PolicySnapshot]`.

## Drive

Start `bin/risk-service` in `shadow` mode against a tweaked candidate directory, send evaluation requests to `POST /v1/risk/evaluate`, trigger `SIGHUP`, and verify `/readyz` and `/metrics`:

```bash
bin/risk-service -addr="127.0.0.1:${PORT}" -rules-dir=./configs/rules -candidate-rules-dir=.verify/candidate_rules -candidate-version=v1-shadow -routing-mode=shadow -audit-jsonl=.verify/live_audit.jsonl
kill -HUP "$SRV_PID"
curl -fsS "http://127.0.0.1:${PORT}/readyz"
curl -fsS "http://127.0.0.1:${PORT}/metrics" | grep -E 'risk_policy_(route|reload)_total|risk_shadow_(eval|diff)_total'
```

## Observable End State

1. `POST /v1/risk/evaluate` returns the primary decision unchanged in `shadow` mode and never leaks `cohort` or `shadow` in the external `DecisionView` JSON wire response.
2. Shadow evaluations do not pollute live `risk_rule_eval_total` counters (`R-01` hit count reflects live + replay evaluations only).
3. `GET /metrics` exposes `risk_policy_route_total{cohort="primary",...}`, `risk_shadow_eval_total{outcome="diff",...}`, and `risk_shadow_diff_total{...}`.
4. After `SIGHUP`, `/readyz` remains `200` and `/metrics` reports `risk_policy_reload_total{outcome="success"} 1`; invalid reload configs leave the previous `PolicySnapshot` active and increment `outcome="rejected"`.
5. `bin/risk-replay` against `.verify/live_audit.jsonl` still exits `0` with `changed == 0` and `deterministic == true`.
