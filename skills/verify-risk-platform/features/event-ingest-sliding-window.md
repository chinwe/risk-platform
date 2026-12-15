# Feature: Real-Time Event Ingest & Sliding-Window Write Path

User-facing path: callers emit real-time risk events to `POST /v1/events/ingest` to increment 10s-bucketed sliding-window counters (backed by `feature.MemoryWindowStore` in standalone mode or `redis.WindowBackend` over RESP2 TCP when `-redis-addr` is set) with `eventId` idempotency, bounded backpressure (`-ingest-max-inflight`, `429` with `Retry-After: 1`), and immediate read-after-write visibility in `POST /v1/risk/evaluate` via L1 cache invalidation.

## Drive

Start `bin/risk-service`, verify `agent.tool_call` initially evaluates to `PASS`, ingest `delta=25` via `POST /v1/events/ingest`, replay the same `eventId` to confirm idempotent deduplication, re-evaluate `agent.tool_call` to observe `R-08` flip to `CHALLENGE` (`DEVICE_RISK`), and inspect `/metrics`:

```bash
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"ing-before","subjectType":"agent","subjectId":"agent_verify","tenantId":"t_ing","action":"agent.tool_call","eventType":"agent.tool_call","sid":"sid-ing","features":{"agent_sensitive_tool":true,"dpop_bound":true}}'

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/events/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"eventId":"verify-ing-1","tenantId":"t_ing","subjectId":"agent_verify","eventType":"agent.tool_call","delta":25}'

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/events/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"eventId":"verify-ing-1","tenantId":"t_ing","subjectId":"agent_verify","eventType":"agent.tool_call","delta":25}'

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"ing-after","subjectType":"agent","subjectId":"agent_verify","tenantId":"t_ing","action":"agent.tool_call","eventType":"agent.tool_call","sid":"sid-ing","features":{"agent_sensitive_tool":true,"dpop_bound":true}}'

curl -fsS "http://127.0.0.1:${PORT}/metrics" | grep risk_event_ingest_
```

## Observable End State

1. Initial `POST /v1/risk/evaluate` returns `effect == "PASS"` without caller-supplied `agent_tool_call_cnt_1m`.
2. First `POST /v1/events/ingest` returns `200` with `currentCount == 25`, `duplicate == false`, `featureKey == "agent_tool_call_cnt_1m"`, `windowSec == 60`.
3. Repeated `POST /v1/events/ingest` with the same `eventId` returns `200` with `currentCount == 25`, `duplicate == true`.
4. Subsequent `POST /v1/risk/evaluate` flips to `effect == "CHALLENGE"` and `reasonCategory == "DEVICE_RISK"` (rule `R-08`).
5. `GET /metrics` exposes `risk_event_ingest_total{outcome="accepted"} 1`, `risk_event_ingest_total{outcome="duplicate"} 1`, and `risk_event_ingest_duration_seconds_count 1`.
6. Unit and E2E tests additionally verify `:`/whitespace key-injection rejection (`400`), bounded concurrency saturation (`429` + `Retry-After: 1`), backend failure isolation from `degrade.StateMachine` (`503`), and Redis TCP L1 cache invalidation.
