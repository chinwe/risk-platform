------------------------- MODULE DegradeCoordinator -------------------------
EXTENDS Naturals, FiniteSets

(*
 * Formal model of the multi-replica distributed degradation coordinator in
 * github.com/chinwe/risk-platform (synced at commit 2de98b85d91d87ac889a2bfa02303f3521428ae9):
 *   - internal/degrade/degrade.go             (State, StrongestState, MatrixVerdict, StateMachine)
 *   - internal/degrade/coordinator.go         (Coordinator.State, SetManual, SyncOnce, active*Locked)
 *   - internal/adapter/redis/degrade_lease.go (RedisDegradeLeaseSyncLua, DegradeLeaseStore.SyncLease)
 *
 * Levels: 0 = NORMAL, 1 = D1, 2 = D2.
 * Each atomic TLA+ action corresponds to an indivisible step in the Go/Lua code.
 *)

CONSTANTS
    Replicas,     \* e.g. {"podA", "podB"}
    MaxTime,      \* discrete clock upper bound, e.g. 2
    LeaseTTL,     \* replica lease TTL in ticks, e.g. 1
    ManualTTL     \* manual override TTL in ticks, e.g. 2

ASSUME MaxTime \in Nat /\ LeaseTTL >= 1 /\ ManualTTL >= 1

AdminMember == "admin:manual"
Members     == Replicas \cup {AdminMember}
Levels      == {0, 1, 2}

VARIABLES
    now,                \* discrete clock (0..MaxTime)
    localState,         \* [Replicas -> Levels]       (StateMachine.state)
    manualState,        \* [Replicas -> Levels]       (Coordinator.manualState)
    manualUntil,        \* [Replicas -> Nat]          (Coordinator.manualUntilMs)
    clusterState,       \* [Replicas -> Levels]       (Coordinator.clusterState)
    clusterUntil,       \* [Replicas -> Nat]          (Coordinator.clusterUntilMs)
    redisLevel,         \* [Members -> Levels]        (risk:degrade:leases level)
    redisExpire,        \* [Members -> Nat]           (risk:degrade:leases expireMs)
    redisUp,            \* BOOLEAN                    (Redis reachability)
    adminManualCleared  \* BOOLEAN ghost flag: TRUE after SetManual(NORMAL) synced until next manual degrade

vars == <<now, localState, manualState, manualUntil, clusterState, clusterUntil,
          redisLevel, redisExpire, redisUp, adminManualCleared>>

Max2(a, b) == IF b > a THEN b ELSE a
Max3(a, b, c) == Max2(Max2(a, b), c)

\* Coordinator.activeManualLocked (internal/degrade/coordinator.go:250-257)
ActiveManual(r) ==
    IF manualState[r] = 0 \/ manualUntil[r] <= 0 \/ now >= manualUntil[r]
    THEN 0
    ELSE manualState[r]

\* Coordinator.activeClusterLocked (internal/degrade/coordinator.go:259-264)
ActiveCluster(r) ==
    IF clusterState[r] = 0 \/ clusterUntil[r] <= 0 \/ now > clusterUntil[r]
    THEN 0
    ELSE clusterState[r]

\* Coordinator.State (internal/degrade/coordinator.go:96-106)
EffectiveState(r) ==
    Max3(localState[r], ActiveManual(r), ActiveCluster(r))

\* MatrixVerdict (internal/degrade/degrade.go:74-104)
MatrixFailClosed(action, lvl) ==
    IF lvl = 0 THEN FALSE
    ELSE IF action \in {"WRITE", "SENSITIVE"} THEN TRUE
    ELSE IF action = "DEVICE_ACCESS" THEN (lvl = 2)
    ELSE FALSE

MatrixForceMFA(action, lvl) ==
    IF lvl = 0 THEN FALSE
    ELSE (action = "ENTRY")

\* Atomic execution of RedisDegradeLeaseSyncLua (internal/adapter/redis/degrade_lease.go:12-47)
SyncLeaseNextLevel(curLvl, curExp, member, lvl, ttl) ==
    [m \in Members |->
        LET rawLvl == IF m = member THEN (IF lvl > 0 /\ ttl > 0 THEN lvl ELSE 0) ELSE curLvl[m]
            rawExp == IF m = member THEN (IF lvl > 0 /\ ttl > 0 THEN now + ttl ELSE 0) ELSE curExp[m]
        IN  IF rawLvl > 0 /\ rawExp > now THEN rawLvl ELSE 0]

SyncLeaseNextExpire(curLvl, curExp, member, lvl, ttl) ==
    [m \in Members |->
        LET rawLvl == IF m = member THEN (IF lvl > 0 /\ ttl > 0 THEN lvl ELSE 0) ELSE curLvl[m]
            rawExp == IF m = member THEN (IF lvl > 0 /\ ttl > 0 THEN now + ttl ELSE 0) ELSE curExp[m]
        IN  IF rawLvl > 0 /\ rawExp > now THEN rawExp ELSE 0]

MaxLeaseLevel(lvls) ==
    IF \E m \in Members : lvls[m] = 2 THEN 2
    ELSE IF \E m \in Members : lvls[m] = 1 THEN 1
    ELSE 0

Init ==
    /\ now = 0
    /\ localState = [r \in Replicas |-> 0]
    /\ manualState = [r \in Replicas |-> 0]
    /\ manualUntil = [r \in Replicas |-> 0]
    /\ clusterState = [r \in Replicas |-> 0]
    /\ clusterUntil = [r \in Replicas |-> 0]
    /\ redisLevel = [m \in Members |-> 0]
    /\ redisExpire = [m \in Members |-> 0]
    /\ redisUp = TRUE
    /\ adminManualCleared = FALSE

\* Local StateMachine.OnSignal escalation (internal/degrade/degrade.go:180-195)
LocalEscalateToD2(r) ==
    /\ localState[r] < 2
    /\ localState' = [localState EXCEPT ![r] = 2]
    /\ UNCHANGED <<now, manualState, manualUntil, clusterState, clusterUntil,
                   redisLevel, redisExpire, redisUp, adminManualCleared>>

\* Local StateMachine.OnSignal recovery after RecoverHoldMs (internal/degrade/degrade.go:190-198)
LocalRecover(r) ==
    /\ localState[r] > 0
    /\ localState' = [localState EXCEPT ![r] = 0]
    /\ UNCHANGED <<now, manualState, manualUntil, clusterState, clusterUntil,
                   redisLevel, redisExpire, redisUp, adminManualCleared>>

\* PUT /admin/v1/degrade {state: "D2"} -> Coordinator.SetManual (internal/degrade/coordinator.go:108-159)
AdminSetManualD2(r) ==
    /\ ActiveManual(r) # 2
    /\ manualState' = [manualState EXCEPT ![r] = 2]
    /\ manualUntil' = [manualUntil EXCEPT ![r] = now + ManualTTL]
    /\ adminManualCleared' = FALSE
    /\ IF redisUp
       THEN LET nextL == SyncLeaseNextLevel(redisLevel, redisExpire, AdminMember, 2, ManualTTL)
                nextE == SyncLeaseNextExpire(redisLevel, redisExpire, AdminMember, 2, ManualTTL)
                maxL  == MaxLeaseLevel(nextL)
            IN  /\ redisLevel' = nextL
                /\ redisExpire' = nextE
                /\ clusterState' = [clusterState EXCEPT ![r] = maxL]
                /\ clusterUntil' = [clusterUntil EXCEPT ![r] = now + LeaseTTL]
       ELSE UNCHANGED <<redisLevel, redisExpire, clusterState, clusterUntil>>
    /\ UNCHANGED <<now, localState, redisUp>>

\* PUT /admin/v1/degrade {state: "NORMAL"} -> Coordinator.SetManual (internal/degrade/coordinator.go:128-156)
AdminClearManual(r) ==
    /\ \/ ActiveManual(r) > 0
       \/ redisLevel[AdminMember] > 0
    /\ manualState' = [manualState EXCEPT ![r] = 0]
    /\ manualUntil' = [manualUntil EXCEPT ![r] = 0]
    /\ IF redisUp
       THEN LET nextL == SyncLeaseNextLevel(redisLevel, redisExpire, AdminMember, 0, 0)
                nextE == SyncLeaseNextExpire(redisLevel, redisExpire, AdminMember, 0, 0)
                maxL  == MaxLeaseLevel(nextL)
            IN  /\ redisLevel' = nextL
                /\ redisExpire' = nextE
                /\ clusterState' = [clusterState EXCEPT ![r] = maxL]
                /\ clusterUntil' = [clusterUntil EXCEPT ![r] = now + LeaseTTL]
                /\ adminManualCleared' = TRUE
       ELSE UNCHANGED <<redisLevel, redisExpire, clusterState, clusterUntil, adminManualCleared>>
    /\ UNCHANGED <<now, localState, redisUp>>

\* Background SyncOnce (internal/degrade/coordinator.go:161-200)
ReplicaSyncOnce(r) ==
    /\ redisUp
    /\ LET man     == ActiveManual(r)
           manRem  == IF manualUntil[r] > now THEN manualUntil[r] - now ELSE 0
           \* coordinator.go:176: SyncLease(replicaID, local, leaseTTL, now)
           l1      == SyncLeaseNextLevel(redisLevel, redisExpire, r, localState[r], LeaseTTL)
           e1      == SyncLeaseNextExpire(redisLevel, redisExpire, r, localState[r], LeaseTTL)
           cs1     == MaxLeaseLevel(l1)
           \* coordinator.go:185-190: re-publish local manual if clusterState < manual
           needRepublish == man > 0 /\ manRem > 0 /\ cs1 < man
           l2      == IF needRepublish
                      THEN SyncLeaseNextLevel(l1, e1, AdminMember, man, manRem)
                      ELSE l1
           e2      == IF needRepublish
                      THEN SyncLeaseNextExpire(l1, e1, AdminMember, man, manRem)
                      ELSE e1
           cs2     == IF needRepublish THEN MaxLeaseLevel(l2) ELSE cs1
       IN  /\ redisLevel' = l2
           /\ redisExpire' = e2
           /\ clusterState' = [clusterState EXCEPT ![r] = cs2]
           /\ clusterUntil' = [clusterUntil EXCEPT ![r] = now + LeaseTTL]
           \* activeManualLocked clears expired manualState on read (coordinator.go:250-255)
           /\ IF man = 0
              THEN /\ manualState' = [manualState EXCEPT ![r] = 0]
                   /\ manualUntil' = [manualUntil EXCEPT ![r] = 0]
              ELSE UNCHANGED <<manualState, manualUntil>>
    /\ UNCHANGED <<now, localState, redisUp, adminManualCleared>>

RedisOutage ==
    /\ redisUp
    /\ redisUp' = FALSE
    /\ UNCHANGED <<now, localState, manualState, manualUntil, clusterState, clusterUntil,
                   redisLevel, redisExpire, adminManualCleared>>

RedisRecover ==
    /\ ~redisUp
    /\ redisUp' = TRUE
    /\ UNCHANGED <<now, localState, manualState, manualUntil, clusterState, clusterUntil,
                   redisLevel, redisExpire, adminManualCleared>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<localState, manualState, manualUntil, clusterState, clusterUntil,
                   redisLevel, redisExpire, redisUp, adminManualCleared>>

Done ==
    /\ now = MaxTime
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Replicas : LocalEscalateToD2(r)
    \/ \E r \in Replicas : LocalRecover(r)
    \/ \E r \in Replicas : AdminSetManualD2(r)
    \/ \E r \in Replicas : AdminClearManual(r)
    \/ \E r \in Replicas : ReplicaSyncOnce(r)
    \/ RedisOutage
    \/ RedisRecover
    \/ Tick
    \/ Done

Spec == Init /\ [][Next]_vars

(* ---------- Safety Invariants ---------- *)

TypeOK ==
    /\ now \in 0..MaxTime
    /\ localState \in [Replicas -> Levels]
    /\ manualState \in [Replicas -> Levels]
    /\ clusterState \in [Replicas -> Levels]
    /\ redisLevel \in [Members -> Levels]
    /\ redisUp \in BOOLEAN
    /\ adminManualCleared \in BOOLEAN

\* Effective state on every replica is never weaker than its local StateMachine.
LocalDegradeNeverWeakened ==
    \A r \in Replicas : EffectiveState(r) >= localState[r]

\* While any replica is degraded, WRITE & SENSITIVE fail-closed, ENTRY forces MFA,
\* and under D2 DEVICE_ACCESS fails closed.
FailClosedUnderDegrade ==
    \A r \in Replicas :
        LET eff == EffectiveState(r)
        IN  eff > 0 =>
                /\ MatrixFailClosed("WRITE", eff)
                /\ MatrixFailClosed("SENSITIVE", eff)
                /\ MatrixForceMFA("ENTRY", eff)
                /\ (eff = 2 => MatrixFailClosed("DEVICE_ACCESS", eff))

\* Once cached cluster lease expires and no manual override is active,
\* a replica falls back cleanly to its local state (no permanent sticky degradation on Redis loss).
ExpiredClusterCacheFallsBackToLocal ==
    \A r \in Replicas :
        (now > clusterUntil[r] /\ ActiveManual(r) = 0) => EffectiveState(r) = localState[r]

\* Once an operator clears the manual override to NORMAL (and issues no new manual
\* degrade since), no replica may resurrect the deleted admin:manual lease in Redis.
ManualClearNotResurrected ==
    adminManualCleared => redisLevel[AdminMember] = 0

=============================================================================
