# Feature: K8s Graceful Shutdown Endpoints Drain Delay & Redis Cluster Compatibility

## Scope
- `internal/adapter/redis/client.go`: official `github.com/redis/rueidis` (`v1.0.80`) client wrapper (`Client`, `ScriptRunner`, `CommandRunner`) supporting comma-separated `REDIS_ADDR` Cluster seed addresses (`InitAddress`), native `CLUSTER SLOTS` routing and `-MOVED`/`-ASK` handling, auto-pipelining, RESP3 negotiation with automatic RESP2 fallback (`DisableCache: true`), `rueidis.NewLuaScript` `EVALSHA` caching with transparent `-NOSCRIPT` -> `EVAL` fallback, lazy/reconnect initialization for K8s fail-open startup, and idempotent `Close()`.
- `internal/adapter/redis/agent_approval.go`, `devicefp_store.go`, `space_grant_store.go`: Redis Cluster slot safety via shared `{tenant}` / `{customerTenant}` hash tags on multi-key Lua scripts (`KEYS[1]`, `KEYS[2]`) and Go-side `SMEMBERS`/`GET`/`SREM` index fan-out, eliminating `CROSSSLOT` errors and undeclared Lua key concatenation (`..`).
- `internal/adapter/redis/cluster_safety_test.go`: AST guard test enforcing zero dynamic Lua key construction and matching `{hash_tag}` slots across multi-key builders.
- `cmd/risk-service/main.go`: `-shutdown-drain-delay` (`SHUTDOWN_DRAIN_DELAY`, default `0s`) sleeping after `srv.SetReady(false)` (`/readyz` -> `503`) before `httpSrv.Shutdown(ctx)`, plus `redisClient.Close()` on shutdown.

## Verification Criteria
1. `Client` executes `Ping`, `Do`, and nil-safe `GET`/`SET`/`SADD`/`SMEMBERS`/`SREM` via `rueidis` against standalone/cluster-disabled RESP2/RESP3 servers, and supports comma-separated seed addresses (`parseSeedAddrs`).
2. `EvalInt`/`EvalString` use cached `*rueidis.Lua` (`rueidis.NewLuaScript`) sending `EVALSHA` first, transparently falling back to `EVAL` on `-NOSCRIPT`, and reusing `EVALSHA` on subsequent calls.
3. Lazy/reconnect initialization allows `NewClient` to construct cleanly even if Redis is temporarily unreachable at startup, recovering automatically once Redis becomes available, and `Close()` is idempotent.
4. Zero `CROSSSLOT` or undeclared Lua key construction across `internal/adapter/redis/*.go` (verified by `cluster_safety_test.go`).
5. On `SIGTERM` with `-shutdown-drain-delay=600ms`, `/readyz` immediately returns `503` while `/healthz` continues returning `200` during the drain window, and `risk-service` exits cleanly with code `0` after the drain delay.
