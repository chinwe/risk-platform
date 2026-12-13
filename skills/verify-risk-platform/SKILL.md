---
name: verify-risk-platform
description: Drive the real risk-service HTTP microservice and authz-probe CLI end to end, capture structured verification evidence, and tear down cleanly. Use before claiming any change to rules, engine, degrade logic, HTTP API, or authz-probe works.
---

# Verify risk-platform

Primary surfaces:
1. `risk-service` HTTP API (`/readyz`, `/healthz`, `/v1/risk/evaluate`, `/v1/risk/replay`, `/metrics`).
2. `authz-probe` CLI (`--demo` and `--src` black-box authorization scanner).

## Isolation

Two `risk-service` instances can run side by side as long as each binds an ephemeral port (`-addr=127.0.0.1:<port>`). Never hardcode `:8080` in automated verification.

## Launch

```bash
go build -o bin/risk-service ./cmd/risk-service
./bin/risk-service -addr="127.0.0.1:${PORT}" -rules-dir="./configs/rules" >.verify/risk-service.log 2>&1 &
SRV_PID=$!
```

Readiness signal: HTTP `200` from `GET http://127.0.0.1:${PORT}/readyz` with body `{"status":"ready"}`. Startup fails fast if any YAML rule in `configs/rules/` violates a compile-time gate.

## Doctor

```bash
curl -fsS "http://127.0.0.1:${PORT}/readyz"
```

Confirm exit code `0` and `{"status":"ready"}` before driving any feature journey.

## Drive

Preferred canonical entrypoint (runs all 5 gates, launches on an ephemeral port, drives both surfaces, captures evidence, and tears down):

```bash
./scripts/verify.sh
```

Individual feature journeys are mapped in `skills/verify-risk-platform/features/README.md`.

## Evidence

`./scripts/verify.sh` writes artifacts that survive process teardown:

- `.verify/evidence.json`: pass/fail summary per gate (`go_vet`, `arch_check`, `unit_race`, `live_http_surface`, `authz_probe_demo`), `git_sha`, and timestamps.
- `.verify/last_evaluate.json`: raw HTTP response proving `effect == "REJECT"` and absence of `score`/`hits`/`R-01`/`featureSnapshot`.
- `.verify/last_replay.json`: raw replay response proving `"consistent": true`.
- `.verify/last_metrics.txt`: OpenMetrics text proving `risk_rule_eval_total{rule_id="R-01",outcome="hit"} 2`.
- `.verify/last_probe.md`: Markdown report from `authz-probe --demo` (expected exit code `1`).

## Cleanup

Tear down only the PID you launched (`kill "$SRV_PID"`). `./scripts/verify.sh` enforces cleanup via `trap cleanup EXIT` while preserving `.verify/`.
