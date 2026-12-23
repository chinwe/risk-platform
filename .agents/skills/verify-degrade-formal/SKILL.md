---
name: verify-degrade-formal
description: Formally verify multi-replica degradation safety, fail-closed matrix guarantees, lease expiry fallback, and cross-pod manual override clearing in internal/degrade and internal/adapter/redis/degrade_lease.go using TLA+ (TLC v1.7.4) and code-level exhaustive checks. Use before merging any change to degradation state transitions, MatrixVerdict, Coordinator, or Redis degrade leases.
---
# Verify Distributed Degradation Coordinator (Formal)

Formally checks the multi-replica degradation protocol across two replicas, a shared Redis lease hash (`risk:degrade:leases`), discrete time, transient Redis outages, local health transitions, and operator manual overrides (`PUT /admin/v1/degrade`).

## Covered Code & Sync Record

- **Sync commit**: `2de98b85d91d87ac889a2bfa02303f3521428ae9` (`2de98b8`)
- **Covered files & functions**:
  - `internal/degrade/degrade.go`: `State.Level`, `StateFromLevel`, `StrongestState`, `MatrixVerdict`, `StateMachine.OnSignal`, `StateMachine.transition`
  - `internal/degrade/coordinator.go`: `Coordinator.State`, `Coordinator.SetManual`, `Coordinator.SyncOnce`, `Coordinator.activeManualLocked`, `Coordinator.activeClusterLocked`
  - `internal/adapter/redis/degrade_lease.go`: `RedisDegradeLeaseSyncLua`, `DegradeLeaseStore.SyncLease`

If a change touches any of the three files above, run this skill before declaring the change done. Move **Sync commit** forward in this file and in `scripts/check.sh` **only** after confirming that `specs/DegradeCoordinator.tla`, `specs/DegradeCoordinator.view.mjs`, and `scripts/verify_code_props.go` accurately describe the code at the new commit. For larger refactors that drifted without rechecking, run `/maintain-formal-verification-skill`.

## Verified Properties (Plain English)

| Property | Promise | Harm if Broken |
|---|---|---|
| `LocalDegradeNeverWeakened` | A replica's effective degradation level is never weaker than its own local `StateMachine` state. | A healthy cluster sync or manual clear could make a failing replica silently fail-open. |
| `FailClosedUnderDegrade` | Whenever any replica is in `D1` or `D2`, `WRITE` and `SENSITIVE` actions fail closed (`REJECT`), `ENTRY` actions force MFA (`CHALLENGE`), and `D2` fails closed on `DEVICE_ACCESS`. | Mutating or sensitive operations (account recovery, OAuth consent, AI agent tools, exports) would bypass risk checks during an outage. |
| `ExpiredClusterCacheFallsBackToLocal` | Once a cached cluster lease expires (`now > clusterUntil`) and no active manual override applies, a replica falls back to its own local state. | A transient Redis outage could leave healthy replicas permanently pinned in `D2`. |
| `ManualClearNotResurrected` | Once an operator clears a manual degradation drill (`PUT /admin/v1/degrade {"state":"NORMAL"}`) on any replica and issues no new manual degrade, no other replica may resurrect `admin:manual` in Redis. | Ending a `D2` drill behind a K8s Service silently fails whenever the `NORMAL` request lands on a different Pod; the original Pod drags the whole cluster back into `D2` until the manual TTL expires (up to 24h). |

## How to Run

1. Run the single-command verifier (checks git drift since the sync commit, runs exhaustive Go code-level checks over `internal/degrade`, and runs pinned TLC `v1.7.4` on `specs/DegradeCoordinator.tla`):

```bash
bash .agents/skills/verify-degrade-formal/scripts/check.sh
```

2. **Always read TLA+ results with the pstack `/statechart` skill.** Pass it `specs/DegradeCoordinator.tla`, `specs/DegradeCoordinator.cfg`, and `specs/DegradeCoordinator.view.mjs` (writing output to a scratch directory outside git tracking, such as `.verify/formal/statechart`). `/statechart` renders each broken invariant as its shortest counterexample path in plain words, and draws the state transition diagram when all invariants hold.

## Known Open Finding (at sync commit `2de98b8`)

`ManualClearNotResurrected` **currently fails** on both TLC (shortest path: 3 steps across 26,352 reachable states) and the real Go code (`internal/degrade/coordinator.go:185-190`):

1. Operator sends `PUT /admin/v1/degrade {"state":"D2"}` and the load balancer routes it to **podA** (`podA.manualState = D2`, writes `admin:manual` to Redis).
2. Operator ends the drill with `PUT /admin/v1/degrade {"state":"NORMAL"}` and the load balancer routes it to **podB** (`podB` deletes `admin:manual` from Redis).
3. **podA**'s background `SyncOnce` runs (`coordinator.go:185-190`), sees its stale local `podA.manualState == D2` exceeds Redis `NORMAL`, and **re-publishes `admin:manual = D2` back into Redis**, dragging **podB** back into `D2`.

Do **not** weaken `ManualClearNotResurrected` or edit `DegradeCoordinator.tla` to hide this failure. Keep it failing until `coordinator.go` fixes cross-pod manual clear semantics (e.g., removing unconditional local re-publish of `admin:manual` or versioning manual overrides with a monotonic epoch/tombstone in Redis).

## Bounds, Assumptions & Exclusions

- **Verified bounds**: 2 replicas (`podA`, `podB`), discrete clock `MaxTime = 2`, `LeaseTTL = 1`, `ManualTTL = 2`, 3 degradation levels (`NORMAL`/`D1`/`D2`), atomic single-key Redis Lua lease sync (`RedisDegradeLeaseSyncLua`), transient Redis outage/recovery, and exhaustive `(RiskAction, State)` / `(local, manual, cluster)` code-level checks.
- **Left out of this model**:
  - `StateMachine` wall-clock millisecond thresholds (`EnterHoldMs`, `RecoverHoldMs`, `D1ToD2Ms`, `D2MaxMillis`) and floating-point `errorRate` rounding — covered by unit tests in `internal/degrade/degrade_test.go`.
  - Same-pod lock-gap interleaving inside `Coordinator.SetManual` between unlocking `c.mu` (`coordinator.go:137`) and `SyncLease` (`coordinator.go:141`) when two concurrent admin calls race on the same Pod.
  - Clock skew between Kubernetes Pods (assumes roughly synchronized clocks compared to `LeaseTTL`).
  - Downstream `RiskDecideService.Evaluate` pipeline ordering (`Idempotency -> Degrade -> FeatureFetch -> PolicyRouter`).

## Interpreting Failures & Updating the Spec

- **Real bug vs. modeling error**: Replay every TLC counterexample step-by-step against the real Go code (`internal/degrade/coordinator.go` and `internal/adapter/redis/degrade_lease.go`). If the real code reproduces the bad state, it is a real bug — report it and fix the Go code (not the invariant). If the real code forbids a transition that the model allowed, tighten the model action to match the real code and re-verify.
- **Intended design changes**: When intentionally changing degradation rules, lease TTL behavior, or `MatrixVerdict`, update `specs/DegradeCoordinator.tla`, `specs/DegradeCoordinator.view.mjs`, and `scripts/verify_code_props.go` to match the new contract, confirm every invariant is still able to fail on a broken mutation, re-run `scripts/check.sh` and `/statechart`, and then advance `SYNC_COMMIT` in both `SKILL.md` and `scripts/check.sh`.
