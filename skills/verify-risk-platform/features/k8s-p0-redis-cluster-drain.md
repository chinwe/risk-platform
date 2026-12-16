# Feature: K8s Graceful Shutdown Endpoints Drain Delay & Redis Cluster Compatibility

## Scope
- `internal/adapter/redis/resp.go`: per-address TCP idle connection pooling (`maxIdle=16`), stale/broken pooled connection eviction with single transparent retry, `EVALSHA` script caching with `-NOSCRIPT` -> `EVAL` fallback, Redis Cluster `-MOVED` and `-ASK` (`ASKING` + command on same connection) redirect handling up to 3 hops, `AUTH` on redirected nodes, `SELECT` guarded by `db > 0`, and `Close()`.
- `internal/adapter/redis/agent_approval.go`, `devicefp_store.go`, `space_grant_store.go`: Redis Cluster slot safety via shared `{tenant}` / `{customerTenant}` hash tags on multi-key Lua scripts (`KEYS[1]`, `KEYS[2]`) and Go-side `SMEMBERS`/`GET`/`SREM` index fan-out, eliminating `CROSSSLOT` errors and undeclared Lua key concatenation (`..`).
- `internal/adapter/redis/cluster_safety_test.go`: AST guard test enforcing zero dynamic Lua key construction and matching `{hash_tag}` slots across multi-key builders.
- `cmd/risk-service/main.go`: `-shutdown-drain-delay` (`SHUTDOWN_DRAIN_DELAY`, default `0s`) sleeping after `srv.SetReady(false)` (`/readyz` -> `503`) before `httpSrv.Shutdown(ctx)`, plus `respClient.Close()` on shutdown.

## Verification Criteria
1. Sequential `RESPClient` commands reuse a single pooled TCP connection (`acceptCount == 1`), and stale/closed pooled connections are evicted and transparently retried once.
2. `Eval`/`EvalInt`/`EvalString` send `EVALSHA` first, fall back to `EVAL` on `-NOSCRIPT`, and reuse `EVALSHA` on subsequent calls.
3. `-MOVED` and `-ASK` cluster redirects route up to 3 hops (`ASK` sends `ASKING` + command on the same TCP connection to the target node) with `AUTH` applied.
4. Zero `CROSSSLOT` or undeclared Lua key construction across `internal/adapter/redis/*.go` (verified by `cluster_safety_test.go`).
5. On `SIGTERM` with `-shutdown-drain-delay=600ms`, `/readyz` immediately returns `503` while `/healthz` continues returning `200` during the drain window, and `risk-service` exits cleanly with code `0` after the drain delay.
