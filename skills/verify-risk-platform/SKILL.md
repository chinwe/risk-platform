---
name: verify-risk-platform
description: Drive the real risk-service HTTP microservice, authz-probe CLI, and risk-replay CLI end to end, capture structured verification evidence, and tear down cleanly. Use before claiming any change to rules, engine, policy routing, multi-tenant layering, degrade logic, adapters, SSF signals, HTTP API, or CLIs works.
---

# Verify risk-platform

Primary surfaces:
1. `risk-service` HTTP API (`/readyz`, `/healthz`, `/v1/risk/evaluate`, `/v1/risk/replay`, `/v1/signals/ssf`, `/metrics`).
2. `authz-probe` CLI (`--demo` and `--src` black-box authorization scanner).
3. `risk-replay` CLI (offline JSONL batch replay and `iFCR` CI gate).

## Isolation

Two `risk-service` instances can run side by side as long as each binds an ephemeral port (`-addr=127.0.0.1:<port>`) and uses an isolated `-audit-jsonl` path. Never hardcode `:8080` in automated verification. Never execute compiled binaries from `/tmp/`; build into `bin/` or `.verify/`.

## Launch

```bash
go build -o bin/risk-service ./cmd/risk-service
./bin/risk-service -addr="127.0.0.1:${PORT}" -rules-dir="./configs/rules" >.verify/risk-service.log 2>&1 &
SRV_PID=$!
```

Readiness signal: HTTP `200` from `GET http://127.0.0.1:${PORT}/readyz` with body `{"status":"ready"}`. Startup fails fast if any YAML rule in `configs/rules/` violates a compile-time gate.

## Doctor

Before editing or driving live surfaces, run:

```bash
make doctor
```

Against a running `risk-service` instance, verify readiness before driving any journey:

```bash
curl -fsS "http://127.0.0.1:${PORT}/readyz"
```

Confirm exit code `0` and `{"status":"ready"}`.

## Drive

Canonical full verification (runs all 6 gates, launches on an ephemeral port, drives all 3 binaries, captures evidence, and tears down):

```bash
make verify
```

Process-level black-box Go E2E suite (8 scenarios under `-race`):

```bash
make e2e
```

Individual feature journeys are mapped in `skills/verify-risk-platform/features/README.md`.

## Evidence

`scripts/verify.sh` writes artifacts that survive process teardown:

- `.verify/evidence.json`: pass/fail summary per gate (`go_vet`, `arch_check`, `unit_race`, `live_http_surface`, `authz_probe_demo`, `risk_replay_cli`), `git_sha`, and timestamps.
- `.verify/last_evaluate.json`: raw HTTP response proving `effect == "REJECT"` and absence of `score`/`hits`/`R-01`/`featureSnapshot`/`cohort`/`shadow`/`tenantTier`.
- `.verify/last_replay.json`: raw replay response proving `"consistent": true`.
- `.verify/last_metrics.txt`: OpenMetrics text proving rule, policy-routing, shadow-diff, reload, SSF, and audit write counters.
- `.verify/live_audit.jsonl`: flushed decision audit log replayed by Gate 6 `risk-replay`.
- `.verify/last_probe.md`: Markdown report from `authz-probe --demo` (expected exit code `1`).

## Cleanup

Tear down only the PID you launched (`kill "$SRV_PID"`). `scripts/verify.sh` enforces cleanup via `trap cleanup EXIT` while preserving `.verify/`.
