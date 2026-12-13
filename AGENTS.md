# AGENTS.md

Agent entry contract for `github.com/chinwe/risk-platform`.

## Verification Loop (Mandatory)

Run the canonical verification lever before declaring any task done:

```bash
make verify
```

`scripts/verify.sh` runs six gates in order: `go vet`, `scripts/arch_check.sh`, `go test -race -count=1 ./...`, live HTTP surface verification against `bin/risk-service` (`/readyz`, `/v1/risk/evaluate` including B/C-end `pro_installer` layering, `/v1/risk/replay`, `/v1/signals/ssf`, shadow policy routing, `SIGHUP` hot-reload, `/metrics`, and `-audit-jsonl` persistence), live CLI verification against `bin/authz-probe --demo`, and live batch replay CLI verification against `bin/risk-replay` (including replaying the live `live_audit.jsonl` captured from `risk-service`). Evidence is written atomically to `.verify/evidence.json`.

For iterative autonomous runs, use the outer loop:

```bash
./scripts/loop.sh --max-iters 5 --goal "<short-goal>"
```

Each iteration appends a JSONL entry to `.verify/loop-log.jsonl`.

## Architecture & Enforced Invariants

| Layer | Packages | Invariant |
|---|---|---|
| Pure domain kernel | `internal/catalog`, `internal/model`, `internal/degrade`, `internal/engine`, `internal/feature`, `internal/ssf` | Zero `net/http`, `os/exec`, or `database/sql` imports (enforced by `scripts/arch_check.sh`). |
| I/O adapters | `internal/adapter/redis`, `internal/adapter/audit` | Stdlib-only external adapters (RESP2 TCP Redis client + L1 cache + degrade feedback, async non-blocking JSONL decision audit store); zero new `go.mod` dependencies. |
| Determinism | `internal/engine/jitter.go`, `internal/engine/router.go` | Never import `hash/maphash`; jitter hash and canary SHA-256 bucketing must remain deterministic across pods and Java/Go shadow runs. |
| External wire contract | `internal/model/model.go` (`DecisionView`) | Strict whitelist JSON only. Never expose `tenantTier`, `scope`, `cohort`, `shadow`, `score`, `hits`, `ruleName`, or `featureSnapshot`. |
| Degrade ordering | `internal/service/decide.go` | Always check `Idempotency -> Degrade -> FeatureFetch -> RuleEngine/PolicyRouter` in that exact order. |
| Multi-tenant layering & rule gates | `internal/engine/compiler.go`, `internal/engine/engine.go`, `internal/engine/router.go`, `configs/rules/*.yaml` | Startup is fail-fast; scoped `overrides_rule` must target a global baseline rule of the same event and cannot weaken/disable `compliance_floor` rules; tenant-specific overrides beat tier-only overrides; SIGHUP hot-reload atomically swaps `PolicySnapshot` via `atomic.Pointer` and is fail-safe. |
| Probe CLI | `cmd/authz-probe`, `internal/probe` | Exit code `0` pass, `1` HIGH/CRITICAL defect found, `2` execution/config error. |
| Replay CLI | `cmd/risk-replay`, `internal/engine/batch_replay.go` | Exit code `0` gate pass & deterministic, `1` gate violation or non-determinism, `2` flag/I/O/JSONL/compile error. |

## Project-Local Verification Skill

Read `skills/verify-risk-platform/SKILL.md` before driving live service or CLI surfaces manually. Feature verification maps live in `skills/verify-risk-platform/features/`.
