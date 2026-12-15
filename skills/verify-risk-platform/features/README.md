# Feature Verification Map

User-facing journeys verified against real compiled binaries:

1. `POST /v1/risk/evaluate` + `POST /v1/risk/replay` (`evaluate-and-replay.md`): verifies real rule evaluation (`R-01`), strict JSON whitelist non-leakage, W3C `traceparent` propagation, deterministic replay consistency, and Prometheus `/metrics` increments.
2. Rule compile-time gates (`rule-compile-gates.md`): verifies startup fail-fast on invalid rules, `cel-go` sandbox escape rejection, and `R-01`~`R-08.yaml` + `R-01-PRO.yaml` built-in `hit`/`miss`/`boundary` self-tests.
3. Post-login risk defense (`post-login-defense.md`): verifies live HTTP evaluation of `session.refresh` (`R-05`) and `oauth.consent` (`R-06`), unit evaluation of `R-05`~`R-08`, and fail-closed degradation classification for sensitive post-login actions.
4. `authz-probe --demo` (`authz-probe.md`): verifies Go AST/Spring scanning and black-box detection of all 3 planted defects (IDOR, list leak, 403/404 existence leak) with 0 false positives on the 2 secure endpoints.
5. `risk-replay` batch iFCR CLI (`batch-replay-cli.md`): verifies offline JSONL historical replay against baseline vs candidate rule directories, determinism checking, transition/iFCR metrics, and CI exit codes `0`/`1`/`2`.
6. `POST /v1/signals/ssf` (`ssf-signals.md`): verifies RFC 8417/8935 HS256 SET ingestion, CAEP revocation routing, `jti` idempotency, tampered-signature rejection (`400` `authentication_failed`), and `risk_ssf_signals_total` Prometheus metrics.
7. Redis feature provider & async JSONL audit store (`audit-and-redis-adapters.md`): verifies RESP2 TCP Lua sliding-window fetching with L1 TTL cache and `degrade.StateMachine` feedback, plus the live `risk-service -> live_audit.jsonl -> risk-replay` closed loop.
8. Policy canary, shadow evaluation & `SIGHUP` hot-reload (`policy-routing-and-reload.md`): verifies `PolicyRouter` shadow/canary routing, SHA-256 deterministic bucketing, zero live-counter pollution during shadow runs, strict `DecisionView` non-leakage of `cohort`/`shadow`, and atomic `SIGHUP` snapshot reload.
9. Multi-tenant & B/C-end policy layering (`multi-tenant-layering.md`): verifies `RuleScope` (`tenant_tiers`/`tenant_ids`), `overrides_rule` precedence (tenant-specific > tier-only > global baseline), `compliance_floor` non-weakening compile gates, live `pro_installer` override (`R-01-PRO`), strict `DecisionView` non-leakage of `tenantTier`/`R-01-PRO`, and `risk-replay` parity on `pro_installer` audit records.
10. Runtime policy routing control plane (`admin-routing-control-plane.md`): verifies `-admin-addr`/`-admin-token` plane isolation (`404` on data port), constant-time Bearer auth (`401`), live `PUT /admin/v1/policy/routing` canary cutover, idempotent `POST /admin/v1/policy/rollback` preserving candidate rulesets, and `risk_admin_routing_change_total` Prometheus metrics.
11. Zero-dep Prometheus latency histograms & benchmark gate (`latency-histograms-and-bench.md`): verifies lock-free `internal/metrics.Histogram` cumulative exposition, `/metrics` `risk_evaluate_duration_seconds` and `risk_feature_fetch_duration_seconds` buckets, and `make bench` 5-run median regression gating (`.verify/bench-evidence.json`).

Every journey runs inside `./scripts/verify.sh`. Keep this map updated whenever endpoints, rule gates, or probe exit semantics change.
