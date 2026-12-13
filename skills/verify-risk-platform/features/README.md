# Feature Verification Map

User-facing journeys verified against real compiled binaries:

1. `POST /v1/risk/evaluate` + `POST /v1/risk/replay` (`evaluate-and-replay.md`): verifies real rule evaluation (`R-01`), strict JSON whitelist non-leakage, W3C `traceparent` propagation, deterministic replay consistency, and Prometheus `/metrics` increments.
2. Rule compile-time gates (`rule-compile-gates.md`): verifies startup fail-fast on invalid rules, `cel-go` sandbox escape rejection, and `R-01`~`R-04.yaml` built-in `hit`/`miss`/`boundary` self-tests.
3. `authz-probe --demo` (`authz-probe.md`): verifies Go AST/Spring scanning and black-box detection of all 3 planted defects (IDOR, list leak, 403/404 existence leak) with 0 false positives on the 2 secure endpoints.

Every journey runs inside `./scripts/verify.sh`. Keep this map updated whenever endpoints, rule gates, or probe exit semantics change.
