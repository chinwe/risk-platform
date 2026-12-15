# Feature: Runtime Policy Routing Control Plane API

User-facing path: operators start `bin/risk-service` with `-admin-addr` and `-admin-token` (or `ADMIN_ADDR` / `ADMIN_TOKEN`) to expose an isolated control-plane HTTP API (`GET`/`PUT /admin/v1/policy/routing` and `POST /admin/v1/policy/rollback`) for live shadow/canary traffic shifting and instant atomic rollback to `primary_only` without restarting the process.

## Drive

Start `bin/risk-service` with both `-addr` (data plane) and `-admin-addr`/`-admin-token` (control plane) plus a tweaked candidate rules directory, then verify plane isolation, Bearer auth, live canary cutover, instant rollback, and Prometheus metrics:

```bash
bin/risk-service -addr="127.0.0.1:${PORT}" -admin-addr="127.0.0.1:${ADMIN_PORT}" -admin-token="verify-admin-secret" -rules-dir=./configs/rules -candidate-rules-dir=.verify/candidate_rules -candidate-version=v1-shadow -routing-mode=shadow
curl -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:${PORT}/admin/v1/policy/routing"
curl -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:${ADMIN_PORT}/admin/v1/policy/routing"
curl -fsS -X PUT "http://127.0.0.1:${ADMIN_PORT}/admin/v1/policy/routing" \
  -H 'Authorization: Bearer verify-admin-secret' -H 'Content-Type: application/json' \
  -d '{"mode":"canary","canaryPct":100,"actor":"verify","reason":"cutover"}'
curl -fsS -X POST "http://127.0.0.1:${ADMIN_PORT}/admin/v1/policy/rollback" \
  -H 'Authorization: Bearer verify-admin-secret' -H 'Content-Type: application/json' \
  -d '{"actor":"verify","reason":"revert"}'
curl -fsS "http://127.0.0.1:${PORT}/metrics" | grep 'risk_admin_routing_change_total'
```

## Observable End State

1. Startup fails fast if `-admin-addr` is non-empty while `-admin-token` is empty.
2. Control-plane routes are never mounted on the data plane (`GET /admin/v1/policy/routing` on `-addr` returns `404`).
3. Requests to `-admin-addr` without a valid `Authorization: Bearer <token>` fail with `401` JSON `{"error":"unauthorized"}` (constant-time comparison).
4. `PUT /admin/v1/policy/routing` atomically shifts live traffic (e.g. `canary` `100%` flips live `R-01` burst decisions from `REJECT` to `CHALLENGE` with zero restart) and rejects invalid modes, ambiguous weights, or missing candidates with `400`.
5. `POST /admin/v1/policy/rollback` is idempotent, immediately restores `primary_only` (`REJECT`) while preserving the loaded `Candidate` ruleset, and `/metrics` records `risk_admin_routing_change_total{action="update",outcome="success"}` and `risk_admin_routing_change_total{action="rollback",outcome="success"}`.
