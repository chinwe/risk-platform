---
name: verify-engine-formal
description: Formally verify core risk engine compiler gates, multi-tenant rule override layering, compliance_floor protection, shadow isolation, fallback semantics, and PolicyRouter routing safety in internal/engine using TLA+ (TLC v1.7.4) and code-level exhaustive checks. Use before merging any change to compiler.go, engine.go, router.go, spec.go, or jitter.go.
---
# Verify Core Risk Engine (Formal)

Formally checks the core rule compiler, multi-tenant override resolution, shadow rule isolation, missing-feature fallback semantics, deterministic canary routing, and routing revision monotonicity in `internal/engine`.

## Covered Code & Sync Record

- **Sync commit**: `8281622cb4a1d2cca70cbc8d803b6850b604db2a` (`8281622`)
- **Covered files & functions**:
  - `internal/engine/compiler.go`: `RuleCompiler.CompileAll`, `RuleCompiler.Compile`, `compliance_floor` and `overrides_rule` compile gates
  - `internal/engine/engine.go`: `overrideBeats`, `resolveOverrides`, `RuleEngine.evaluateWith`, missing-feature `FallbackChallenge`/`FallbackPass`, shadow execution
  - `internal/engine/router.go`: `DeterministicBucket`, `PolicyRouter.Swap`, `PolicyRouter.ApplyRoutingState`, `PolicyRouter.Evaluate`
  - `internal/engine/spec.go`: `RuleScope.IsGlobal`, `RuleScope.IsSpecificTenant`, `RuleScope.Matches`
  - `internal/engine/jitter.go`: `StableJitter.Bucket`, `StableJitter.Factor`

If a change touches any file above, run this skill before declaring the change done. Move **Sync commit** forward in this file and in `scripts/check.sh` only after confirming `specs/EngineCore.tla`, `specs/EngineCore.view.mjs`, and `scripts/verify_engine_props.go` still match the code. For larger refactors that drifted without rechecking, run `/maintain-formal-verification-skill`.

## Verified Properties (Plain English)

| Property | Promise | Harm if Broken |
|---|---|---|
| `ShadowNeverAltersLiveDecision` | Adding a `status: shadow` rule (including a scoped override) never changes the live decision effect compared to the same ruleset without that shadow rule. | Deploying a rule in shadow mode to observe impact silently weakens or drops active production enforcement. |
| `ComplianceFloorNotWeakened` | No compiled scoped override can weaken a matching `compliance_floor: true` baseline below its declared decision strength. | A tenant-tier or tenant-ID override can bypass mandatory regulatory or security floors such as `R-16`/`R-17`. |
| `FallbackChallengeSemantics` | Missing a `FallbackChallenge` feature on a live (`active`/`gray`) rule escalates the effect to at least `CHALLENGE` and emits `feature_fallback_challenge`. Missing it on a `shadow` or disabled rule emits no live obligation. | Feature store outages silently fail open on critical rules, or shadow rules pollute live step-up challenges. |
| `ShadowRouterZeroLiveCounterPollution` | `PolicyRouter` shadow passes (`ModeShadow` and `ModeCanary` with `ShadowNonCanary`) never mutate live `RuleEngine` evaluation counters and never alter `RouteResult.Live`. | Shadow experiments corrupt live hit/miss Prometheus alerts or leak candidate decisions into production traffic. |
| `ExactOneLiveEvalPerRequest` | Every evaluated request runs exactly one live `RuleEngine` pass across `primary_only`, `shadow`, and `canary` modes. | Double live counting or dropped live evaluation under canary/shadow routing transitions. |
| `OverridePrecedenceUnique` | Competing overrides resolve uniquely in the order `tenant_id > tenant_tier > priority > rule_id`, independent of rule slice order (code-level check). | Non-deterministic override selection across reloads or pod restarts. |
| `CanaryBucketMonotonicity` & `RoutingRevisionMonotonic` & `StableJitterDeterminism` | SHA-256 canary buckets stay in `[0, 9999]` and monotonic in `canaryBasisPoints`, `ApplyRoutingState` ignores stale revisions (`rev <= cur.Revision`), and `StableJitter` stays deterministic within `[1-pct, 1+pct]` (code-level checks). | Users flip out of canary during rollout increases, stale Redis states roll back routing, or pods diverge on jittered thresholds. |

## How to Run

1. Run the single-command verifier (checks git drift since the sync commit, builds and runs the exhaustive Go property checker over `internal/engine`, and runs pinned TLC `v1.7.4` on `specs/EngineCore.tla`):

```bash
bash .agents/skills/verify-engine-formal/scripts/check.sh
```

2. **Always read TLA+ results with the pstack `/statechart` skill.** Pass it `specs/EngineCore.tla`, `specs/EngineCore.cfg`, and `specs/EngineCore.view.mjs` (writing output to a scratch directory outside git tracking, such as `.verify/formal-engine/statechart`). `/statechart` prints the shortest counterexample path for each broken invariant in plain English and renders a Mermaid statechart.

## Current Baseline Findings (at sync commit `8281622`)

At commit `8281622`, `scripts/check.sh` and TLC `v1.7.4` **fail on two real bugs** reproduced directly against `internal/engine`:

1. **`ShadowNeverAltersLiveDecision` fails (2 steps)**:
   - `resolveOverrides` in `internal/engine/engine.go:155` skips only `suspended`, `deprecated`, and `draft`, omitting `shadow`.
   - A scoped override with `status: shadow` wins `resolveOverrides`, causes `evaluateWith` (`engine.go:220-226`) to skip the active global baseline with `overridden_by:<shadowID>`, and then executes as shadow (`engine.go:324`) without updating `effect`. An active `CHALLENGE` or `REJECT` baseline (or its `FallbackChallenge` fail-closed path) silently degrades to `PASS`.
2. **`ComplianceFloorNotWeakened` fails (2 steps)**:
   - `RuleCompiler.CompileAll` in `internal/engine/compiler.go:168` checks `disabled := status in {suspended, deprecated, draft}`, omitting `shadow`.
   - A `status: shadow` scoped override with `decision >= target.Decision` passes `CompileAll` against a `compliance_floor: true` baseline, then suppresses the baseline at runtime and returns `PASS`.

All other properties hold across TLC (`FallbackChallengeSemantics`, `ShadowRouterZeroLiveCounterPollution`, `ExactOneLiveEvalPerRequest`, `TypeOK`, `NoDeadlock`) and across the Go code-level verifier (`OverridePrecedenceUnique`, `FallbackChallengeSemantics`, `ShadowRouterZeroLiveCounterPollution`, `CanaryBucketMonotonicity`, `RoutingRevisionMonotonic`, `StableJitterDeterminism`).

Once both `compiler.go:168` and `engine.go:155` treat `shadow` safely, re-run `scripts/check.sh` and `/statechart`, confirm zero violations, and advance `SYNC_COMMIT`.

## Bounds, Assumptions & Exclusions

- **Verified bounds**:
  - TLA+ model (`EngineCore.tla`): 1 global active baseline (`CHALLENGE` or `REJECT`, `compliance_floor` in `{FALSE, TRUE}`), 1 matching scoped override across 5 statuses (`active`, `gray`, `shadow`, `suspended`, `draft`) and 4 decisions (`PASS`, `CHALLENGE`, `REVIEW`, `REJECT`), 3 missing-feature modes (`none`, `challenge`, `pass`), CEL match outcomes, and all 3 `PolicyRouter` modes (`primary_only`, `shadow`, `canary` with `inCanary` and `shadowNonCanary`).
  - Go harness (`scripts/verify_engine_props.go`): all 96 `(baseDec, baseFloor, ovrStatus, ovrDec)` combinations x 3 feature states (288 real `RuleCompiler` + `RuleEngine` runs), override precedence permutations, standalone fallback across all 6 statuses, live `PolicyRouter` counter isolation, 500 canary/jitter samples, and revision monotonicity checks.
- **Left out of this model**:
  - CEL expression compilation safety (`E_REDOS_REGEX`, `E_JITTER_BYPASS`, `E_HARDCODED_UID`, `E_COMPLIANCE_FACE_SOLE_METHOD`) is covered by unit tests in `internal/engine/engine_test.go`.
  - `ShortCircuit` priority ordering across unrelated rules and `whitelist` bypasses are outside single-target override layering.
  - `SIGHUP` hot-reload wiring in `cmd/risk-service/main.go` (note: `main.go` resets `PolicySnapshot.Revision` to `0` on `SIGHUP`, a separate target outside `internal/engine`).

## Interpreting Failures & Updating the Spec

- **Real bug vs. modeling error**: Replay every TLC counterexample step-by-step against the real Go code in `internal/engine`. If the real code reproduces the bad state, fix the Go code rather than weakening the invariant. If the real code forbids a transition the model allowed, tighten the model action to match the code and re-verify.
- **Intended design changes**: When intentionally changing compiler gates, override precedence, fallback rules, or routing modes, update `specs/EngineCore.tla`, `specs/EngineCore.view.mjs`, and `scripts/verify_engine_props.go`, confirm every holding invariant can still fail on a broken mutation, re-run `scripts/check.sh` and `/statechart`, and advance `SYNC_COMMIT` in both `SKILL.md` and `scripts/check.sh`.
