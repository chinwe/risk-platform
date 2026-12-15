# Feature: Distributed Degrade Coordinator & Admin Control Plane

User-facing path: operators run multi-replica `bin/risk-service` instances sharing a single-key Redis lease hash (`risk:degrade:leases`) via `degrade.Coordinator` + `redis.DegradeLeaseStore`, and use the isolated control-plane API (`GET`/`PUT /admin/v1/degrade`) to inspect cluster degradation state or trigger/clear manual `D1`/`D2` drills across all replicas without restarting processes.

## Drive

Start `bin/risk-service` with `-admin-addr`, `-admin-token` (and optionally `-redis-addr`, `-replica-id`, `-degrade-sync-interval`, `-degrade-lease-ttl`), then drive `GET /admin/v1/degrade`, `PUT /admin/v1/degrade` (`D2` -> `NORMAL`), sensitive action fail-closed verification (`oauth.consent`), and `/metrics` assertions:

```bash
curl -fsS "http://127.0.0.1:${ADMIN_PORT}/admin/v1/degrade" \
  -H 'Authorization: Bearer verify-admin-secret'
curl -fsS -X PUT "http://127.0.0.1:${ADMIN_PORT}/admin/v1/degrade" \
  -H 'Authorization: Bearer verify-admin-secret' -H 'Content-Type: application/json' \
  -d '{"state":"D2","ttlSec":30,"actor":"verify","reason":"drill"}'
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-deg-d2","subjectType":"user","subjectId":"u_deg","tenantId":"t_A","action":"oauth.consent","eventType":"oauth.consent","sid":"sid-deg-1","features":{"oauth_app_verified":true,"oauth_high_priv_scope":false}}'
curl -fsS -X PUT "http://127.0.0.1:${ADMIN_PORT}/admin/v1/degrade" \
  -H 'Authorization: Bearer verify-admin-secret' -H 'Content-Type: application/json' \
  -d '{"state":"NORMAL","actor":"verify","reason":"recover"}'
curl -fsS "http://127.0.0.1:${PORT}/metrics" | grep -E 'risk_degrade_state|risk_admin_degrade_change_total'
```

## Observable End State

1. `GET /admin/v1/degrade` returns `200` with `effectiveState`, `localState`, `clusterState`, `replicaId`, `clusterSynced`, and optional `manualState`/`manualExpiresAt`; unauthenticated requests return `401` and data-plane `/admin/v1/degrade` returns `404`.
2. `PUT /admin/v1/degrade` with `{"state":"D2","ttlSec":30}` immediately sets `effectiveState: "D2"` (and syncs `admin:manual` to `risk:degrade:leases` when Redis is enabled), causing `oauth.consent` (`ActionSensitive`) to fail closed (`effect: "REJECT"`, `degraded: true`) on both the local pod and peer replicas.
3. `PUT /admin/v1/degrade` with `{"state":"NORMAL"}` clears the manual override (and deletes `admin:manual` in Redis), restoring `oauth.consent` to `effect: "PASS"`, `degraded: false` across replicas.
4. When Redis is unavailable, `Coordinator` gracefully falls back to local `StateMachine` + local manual override once cached cluster leases expire, without blocking evaluations.
5. `GET /metrics` exposes `risk_degrade_state{state="NORMAL|D1|D2"}`, `risk_degrade_sync_total{outcome="ok|error"}`, and `risk_admin_degrade_change_total{outcome="success|rejected|unauthorized"}`.
