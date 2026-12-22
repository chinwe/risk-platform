# Feature: Bounded Decision Idempotency & Cross-Pod Replay over Redis

## Scope
- `internal/service/decide.go`:
  - Bounds `MemoryDecisionStore` (default `10000` FIFO eviction via `NewBoundedMemoryDecisionStore`) and bounds `RiskDecideService` local idempotency cache (`-decision-idemp-max-entries`, default `10000`; `-decision-idemp-ttl`, default `10m`) with expired-entry sweep + oldest-sequence eviction (`risk_decide_idemp_total{outcome="evicted"}`), tenant-scoped keys, and replica-scoped `DecisionID`s (`dec_<ms>_<replicaTag>_<seq>`).
  - Introduces `DecisionIdempotencyStore` (`GetDecision`, `PutDecisionIfAbsent`) and `TieredDecisionStore` (writes local + remote fail-open; reads local then remote without duplicating JSONL audit records).
- `internal/adapter/redis/decision_store.go`:
  - Single-key Redis Cluster-safe `DecisionStore` implementing `service.DecisionStore` (`risk:decision:{<decisionID>}`, TTL `-decision-store-ttl`, default `24h`) and `service.DecisionIdempotencyStore` (`risk:decide:idemp:{<tenant>}:<key>`, `SET ... EX ... NX` + `GET` winner convergence, strict `DecisionView` whitelist payload).
  - Exposes `risk_decision_store_total{source="redis",outcome="saved"|"save_error"|"hit"|"miss"|"get_error"}`.
- `cmd/risk-service/main.go`, `internal/server/http.go`:
  - Wires `-decision-idemp-max-entries` (`DECISION_IDEMP_MAX_ENTRIES`), `-decision-idemp-ttl` (`DECISION_IDEMP_TTL`), `-decision-store-ttl` (`DECISION_STORE_TTL`), `SetReplicaID`, `TieredDecisionStore`, `SetIdempotencyStore`, and Prometheus metrics (`risk_decide_idemp_total`, `risk_decision_store_total`).

## Verification Criteria
1. Unit tests (`TestBoundedMemoryDecisionStoreFIFOEviction`, `TestDecideServiceBoundedIdempotencyAndTenantIsolation`, `TestDecideServiceDistributedIdempotencyTieredStoreAndFailOpen`): verify strict capacity bounds, expired/FIFO eviction, cross-tenant isolation, replica-scoped `DecisionID`s, cross-pod idempotency convergence, non-duplicating `TieredDecisionStore.Get`, and fail-open behavior on store errors.
2. Redis adapter tests (`TestRedisDecisionStoreSaveGetAndPutIfAbsent`, `TestCrossInstanceDecisionIdempotencyAndReplayOverRedis`, `TestRedisClusterMultiKeyHashTagsMatch`): verify round-trip `Decision` replay consistency, `SET NX EX` race convergence, strict whitelist JSON non-leakage in Redis idempotency values, and hash-tag slot safety.
3. Two-replica E2E (`TestE2E_DistributedDecisionIdempotencyAndCrossPodReplay`): Pod A evaluates `R-01` `REJECT` with `idempotencyKey`, Pod B retries with benign features and returns Pod A's exact `DecisionView` (`remote_hit` -> `local_hit`), Pod B replays Pod A's `decisionId` via `POST /v1/risk/replay` (`consistent: true`, `risk_decision_store_total{source="redis",outcome="hit"} 1`) without writing duplicates to Pod B's `-audit-jsonl`, and Pod A enforces bounded local eviction (`evicted` counter increments).
