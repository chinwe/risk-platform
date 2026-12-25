# AGENTS.md

Agent entry contract for `github.com/chinwe/risk-platform`.

## Verification Loop (Mandatory)

Run the read-only preflight before editing, and the canonical verification lever before declaring any task done:

```bash
make doctor     # <1s: Go toolchain, git state, skill frontmatter, arch_check + doc_check
make doc-check  # <1s: verifies docs/ARCHITECTURE.md parity (rules, routes, flags, metrics, E2E)
make e2e        # ~9s: 23 black-box process-level E2E scenarios under -race
make bench      # ~30s: 5-run engine/router benchmark regression gate + .verify/bench-evidence.json
make verify     # ~20s: full 6-gate verification + .verify/evidence.json
```

`scripts/verify.sh` runs six gates in order: `go vet`, `scripts/arch_check.sh` (including `scripts/doc_check.sh`), `go test -race -count=1 ./...` (including `test/e2e`), live HTTP surface verification against `bin/risk-service` (`/readyz`, `/v1/risk/evaluate`, `/v1/risk/replay`, `/v1/signals/ssf`, `/metrics`, shadow routing, `pro_installer` multi-tenant layering, `SIGHUP` hot-reload, and `-audit-jsonl` persistence), live CLI verification against `bin/authz-probe --demo`, and live batch replay CLI verification against `bin/risk-replay` (including replaying `.verify/live_audit.jsonl`). Evidence is written atomically to `.verify/evidence.json`.

For iterative autonomous runs, use the outer loop:

```bash
./scripts/loop.sh --max-iters 5 --goal "<short-goal>"
```

Each iteration appends a JSONL entry to `.verify/loop-log.jsonl`.

## Architecture & Enforced Invariants

Full system design reference: `docs/ARCHITECTURE.md` (drift-checked by `scripts/doc_check.sh`).

| Layer | Packages | Invariant |
|---|---|---|
| Pure domain kernel | `internal/catalog`, `internal/model`, `internal/degrade`, `internal/engine`, `internal/feature`, `internal/ssf`, `internal/dbsc`, `internal/agentgov`, `internal/regfunnel`, `internal/devicefp`, `internal/spaceguard` | Zero `net/http`, `os/exec`, or `database/sql` imports (enforced by `scripts/arch_check.sh`). |
| I/O adapters | `internal/adapter/redis`, `internal/adapter/audit`, `internal/adapter/jwks` | Cannot import `internal/server` or `cmd/...`; `go.mod` direct dependencies restricted to `cel-go`, `yaml.v3`, and `rueidis`. |
| Determinism | `internal/engine/jitter.go`, `internal/engine/router.go` | Never import `hash/maphash`; jitter and SHA-256 canary buckets must remain deterministic across pods and replay runs. |
| External wire contract | `internal/model/model.go` (`DecisionView`) | Strict whitelist JSON only. Never expose `score`, `hits`, `ruleName`, `featureSnapshot`, `cohort`, `shadow`, or `tenantTier`. |
| Degrade ordering | `internal/service/decide.go` | Always check `Idempotency -> Degrade -> FeatureFetch -> PolicyRouter` in that exact order. |
| Formal degrade verification | `internal/degrade`, `internal/adapter/redis/degrade_lease.go`, `.agents/skills/verify-degrade-formal` | Re-run `bash .agents/skills/verify-degrade-formal/scripts/check.sh` whenever modifying degradation state transitions, `MatrixVerdict`, `Coordinator`, or Redis degrade leases. |
| Rule & layering gates | `internal/engine/compiler.go`, `configs/rules/*.yaml` | Startup is fail-fast; `SIGHUP` dual-ruleset hot-reload is fail-safe (`atomic.Pointer[PolicySnapshot]`). Scoped overrides (`R-*-PRO.yaml`) cannot bypass `compliance_floor` or `E_COMPLIANCE_FACE_SOLE_METHOD`. |
| Probe CLI | `cmd/authz-probe`, `internal/probe` | Exit code `0` pass, `1` HIGH/CRITICAL defect found, `2` execution/config error. |
| Replay CLI | `cmd/risk-replay`, `internal/engine/batch_replay.go` | Exit code `0` gate pass & deterministic, `1` gate violation or non-determinism, `2` flag/I/O/JSONL/compile error. |

## poteto-mode Operating Rules

- **Worktree & port isolation**: bind ephemeral ports (`127.0.0.1:0`) and isolated `-audit-jsonl` paths so parallel worktrees never collide.
- **No `/tmp/` binary execution**: build test/verification binaries inside `bin/` or `.verify/` and clean up temporary binaries on exit.
- **Small ordered commits**: separate core code + unit/E2E tests from `scripts/verify.sh` + docs updates.
- **No narrating comments**: `scripts/arch_check.sh` rejects `// Phase N` and `// Step N` comments in Go code. Keep comments strictly for non-obvious *why*.
- **Local scratch**: keep decision trails and run evidence under `.verify/` or `.pstack/` (both gitignored).

## Project-Local Verification Skill

Read `skills/verify-risk-platform/SKILL.md` before driving live service or CLI surfaces manually. Feature verification maps live in `skills/verify-risk-platform/features/` and their index hygiene is enforced by `scripts/arch_check.sh`.
