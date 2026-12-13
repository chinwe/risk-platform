# Feature: Redis Feature Provider & Async JSONL Audit Store

User-facing path: operators start `bin/risk-service` with `-redis-addr` (or `REDIS_ADDR`) for live sliding-window feature fetching with L1 TTL caching and degrade feedback, and `-audit-jsonl` (or `AUDIT_JSONL`) to persist non-blocking JSONL decision snapshots directly consumable by `bin/risk-replay`.

## Drive

Start `bin/risk-service` with `-audit-jsonl=".verify/live_audit.jsonl"`, send evaluation requests to `POST /v1/risk/evaluate`, inspect `GET /metrics`, stop the service cleanly with `SIGTERM`, and replay the captured JSONL file:

```bash
bin/risk-service -addr="127.0.0.1:${PORT}" -rules-dir=./configs/rules -audit-jsonl=.verify/live_audit.jsonl
curl -fsS "http://127.0.0.1:${PORT}/metrics" | grep risk_audit_write_total
bin/risk-replay --input .verify/live_audit.jsonl --baseline ./configs/rules --candidate ./configs/rules --format json
```

## Observable End State

1. `GET /metrics` exposes `risk_audit_write_total{outcome="written"}` with count `>= 1` (and `risk_feature_fetch_total{source="redis",outcome="hit|cache_hit|error"}` when `-redis-addr` is enabled).
2. Graceful `SIGTERM` drains and syncs all queued `model.Decision` snapshots to `live_audit.jsonl`.
3. `bin/risk-replay` exits `0` on `live_audit.jsonl` against identical rules with `total >= 4`, `changed == 0`, and `deterministic == true`.
4. Unit tests under `internal/adapter/redis` verify RESP2 TCP `AUTH`/`PING`/`EVAL`, L1 TTL cache hits, and `NORMAL -> D1 -> D2` degrade transitions under Redis failures.
