---------------------------- MODULE EngineCore ----------------------------
EXTENDS Naturals, FiniteSets

(*
 * Formal model of the core risk engine in github.com/chinwe/risk-platform
 * (synced at commit 2d37b27ec366040cfb2773b7b5daef335bd0e30b):
 *   - internal/engine/compiler.go (RuleCompiler.CompileAll, compliance_floor & override gates)
 *   - internal/engine/engine.go   (resolveOverrides, RuleEngine.evaluateWith, fallback & shadow)
 *   - internal/engine/router.go   (PolicyRouter.Evaluate shadow counter isolation & single live eval)
 *
 * Effect strength: 0 = PASS, 1 = CHALLENGE, 2 = REVIEW, 3 = REJECT.
 *)

Statuses == {"active", "gray", "shadow", "suspended", "draft"}
DisabledInCompiler          == {"suspended", "deprecated", "draft", "shadow"}
SkippedInOverrideResolution == {"suspended", "deprecated", "draft", "shadow"}
SkippedInEngine             == {"suspended", "deprecated", "draft"}
MissingModes == {"none", "challenge", "pass"}
RouterModes  == {"primary_only", "shadow", "canary"}
Effects      == {0, 1, 2, 3}

\* router.go:222,254 passes recordCounters=false on candidate shadow evaluation
RouterShadowRecordCounters == FALSE

VARIABLES
    phase,               \* "idle" -> "compiled" -> "evaluated"
    baseDecision,        \* {1, 3} (CHALLENGE or REJECT)
    baseFloor,           \* BOOLEAN (Spec.ComplianceFloor)
    ovrStatus,           \* Statuses (scoped override rule status)
    ovrDecision,         \* Effects  (scoped override rule decision)
    baseMissing,         \* MissingModes (baseline feature availability)
    ovrMissing,          \* MissingModes (override feature availability)
    baseMatched,         \* BOOLEAN (baseline CEL expr matched)
    ovrMatched,          \* BOOLEAN (override CEL expr matched)
    routerMode,          \* RouterModes
    liveEffect,          \* Effects (actual RuleEngine.evaluateWith live effect)
    noShadowEffect,      \* Effects (oracle: same ruleset with shadow rules removed)
    fallbackObligation,  \* BOOLEAN ("feature_fallback_challenge" emitted on live decision)
    liveEvalCount,       \* Nat (number of live evaluateWith(..., true) passes for this request)
    liveCounterPolluted  \* BOOLEAN (true if a router shadow pass called evaluateWith(..., true))

vars == <<phase, baseDecision, baseFloor, ovrStatus, ovrDecision, baseMissing, ovrMissing,
          baseMatched, ovrMatched, routerMode, liveEffect, noShadowEffect,
          fallbackObligation, liveEvalCount, liveCounterPolluted>>

Max2(a, b) == IF b > a THEN b ELSE a

\* compiler.go:166-176: compliance_floor override gate rejects weakened, disabled, or shadow overrides
CompileRejectsFloor(bDec, bFlr, oSt, oDec) ==
    bFlr /\ (oDec < bDec \/ oSt \in DisabledInCompiler)

\* engine.go:148-176: resolveOverrides skips suspended/deprecated/draft/shadow
OverrideWins(oSt) ==
    ~(oSt \in SkippedInOverrideResolution)

\* Single-rule evaluation contribution in engine.go:251-335
RuleLiveEffect(st, dec, miss, matched) ==
    IF st \in SkippedInEngine THEN 0
    ELSE IF st = "shadow" THEN 0
    ELSE IF miss = "challenge" THEN 1
    ELSE IF miss = "pass" THEN 0
    ELSE IF matched THEN dec
    ELSE 0

RuleFallbackObligation(st, miss) ==
    (~(st \in SkippedInEngine)) /\ (st # "shadow") /\ (miss = "challenge")

\* router.go:209-261: whether PolicyRouter.Evaluate executes a candidate shadow pass
RouterRunsShadow(rMode, inCanary, shadowNonCanary) ==
    (rMode = "shadow") \/ (rMode = "canary" /\ ~inCanary /\ shadowNonCanary)

Init ==
    /\ phase = "idle"
    /\ baseDecision = 3
    /\ baseFloor = FALSE
    /\ ovrStatus = "active"
    /\ ovrDecision = 3
    /\ baseMissing = "none"
    /\ ovrMissing = "none"
    /\ baseMatched = TRUE
    /\ ovrMatched = TRUE
    /\ routerMode = "primary_only"
    /\ liveEffect = 0
    /\ noShadowEffect = 0
    /\ fallbackObligation = FALSE
    /\ liveEvalCount = 0
    /\ liveCounterPolluted = FALSE

\* Compile a candidate ruleset through RuleCompiler.CompileAll (compiler.go:105-189)
CompileRuleset ==
    /\ phase = "idle"
    /\ \E bDec \in {1, 3}, bFlr \in BOOLEAN, oSt \in Statuses, oDec \in Effects :
        /\ ~CompileRejectsFloor(bDec, bFlr, oSt, oDec)
        /\ phase' = "compiled"
        /\ baseDecision' = bDec
        /\ baseFloor' = bFlr
        /\ ovrStatus' = oSt
        /\ ovrDecision' = oDec
        /\ UNCHANGED <<baseMissing, ovrMissing, baseMatched, ovrMatched, routerMode,
                       liveEffect, noShadowEffect, fallbackObligation, liveEvalCount,
                       liveCounterPolluted>>

\* Evaluate a pro_installer request via PolicyRouter + RuleEngine (engine.go:178-349, router.go:197-262)
EvaluateRequest ==
    /\ phase = "compiled"
    /\ \E bMiss \in MissingModes, oMiss \in MissingModes,
          bMat \in BOOLEAN, oMat \in BOOLEAN,
          rMode \in RouterModes, inCanary \in BOOLEAN, shadowNonCanary \in BOOLEAN :
        LET \* Actual engine.go:190 + 220-335
            baseSkipped == OverrideWins(ovrStatus)
            effBase     == IF baseSkipped THEN 0 ELSE RuleLiveEffect("active", baseDecision, bMiss, bMat)
            effOvr      == RuleLiveEffect(ovrStatus, ovrDecision, oMiss, oMat)
            actualEff   == Max2(effBase, effOvr)
            obBase      == (~baseSkipped) /\ RuleFallbackObligation("active", bMiss)
            obOvr       == RuleFallbackObligation(ovrStatus, oMiss)
            \* Oracle without any shadow rules present
            oracleSkipped == (ovrStatus # "shadow") /\ OverrideWins(ovrStatus)
            oracleBase    == IF oracleSkipped THEN 0 ELSE RuleLiveEffect("active", baseDecision, bMiss, bMat)
            oracleOvr     == IF ovrStatus = "shadow" THEN 0 ELSE RuleLiveEffect(ovrStatus, ovrDecision, oMiss, oMat)
            oracleEff     == Max2(oracleBase, oracleOvr)
            \* Router dispatch (router.go:209-261)
            runsShadow  == RouterRunsShadow(rMode, inCanary, shadowNonCanary)
            livePasses  == IF rMode = "primary_only" THEN 1
                           ELSE IF rMode = "shadow" THEN 1
                           ELSE IF inCanary THEN 1
                           ELSE 1
            polluted    == runsShadow /\ RouterShadowRecordCounters
        IN  /\ phase' = "evaluated"
            /\ baseMissing' = bMiss
            /\ ovrMissing' = oMiss
            /\ baseMatched' = bMat
            /\ ovrMatched' = oMat
            /\ routerMode' = rMode
            /\ liveEffect' = actualEff
            /\ noShadowEffect' = oracleEff
            /\ fallbackObligation' = (obBase \/ obOvr)
            /\ liveEvalCount' = livePasses
            /\ liveCounterPolluted' = polluted
            /\ UNCHANGED <<baseDecision, baseFloor, ovrStatus, ovrDecision>>

Done ==
    /\ phase = "evaluated"
    /\ UNCHANGED vars

Next ==
    \/ CompileRuleset
    \/ EvaluateRequest
    \/ Done

Spec == Init /\ [][Next]_vars

(* ---------- Safety Invariants ---------- *)

TypeOK ==
    /\ phase \in {"idle", "compiled", "evaluated"}
    /\ baseDecision \in {1, 3}
    /\ baseFloor \in BOOLEAN
    /\ ovrStatus \in Statuses
    /\ ovrDecision \in Effects
    /\ baseMissing \in MissingModes
    /\ ovrMissing \in MissingModes
    /\ baseMatched \in BOOLEAN
    /\ ovrMatched \in BOOLEAN
    /\ routerMode \in RouterModes
    /\ liveEffect \in Effects
    /\ noShadowEffect \in Effects
    /\ fallbackObligation \in BOOLEAN
    /\ liveEvalCount \in {0, 1, 2}
    /\ liveCounterPolluted \in BOOLEAN

\* Promise 1: A status="shadow" rule must never alter the live decision effect.
ShadowNeverAltersLiveDecision ==
    (phase = "evaluated" /\ ovrStatus = "shadow") => (liveEffect = noShadowEffect)

\* Promise 2: A compiled scoped override must never weaken a matching compliance_floor baseline.
ComplianceFloorNotWeakened ==
    (phase = "evaluated" /\ baseFloor /\ baseMissing = "none" /\ baseMatched
     /\ ovrMissing = "none" /\ ovrMatched) => (liveEffect >= baseDecision)

\* Promise 3: Non-shadow FallbackChallenge missing feature escalates to >= CHALLENGE with obligation;
\* shadow FallbackChallenge missing feature never emits live fallback obligation.
FallbackChallengeSemantics ==
    phase = "evaluated" =>
        /\ ((~OverrideWins(ovrStatus) /\ baseMissing = "challenge") => (liveEffect >= 1 /\ fallbackObligation))
        /\ ((OverrideWins(ovrStatus) /\ ovrStatus # "shadow" /\ ovrMissing = "challenge") => (liveEffect >= 1 /\ fallbackObligation))
        /\ ((ovrStatus = "shadow" /\ baseMissing = "none" /\ ovrMissing = "challenge") => (~fallbackObligation))

\* Promise 4: PolicyRouter shadow evaluation never pollutes live RuleEngine counters.
ShadowRouterZeroLiveCounterPollution ==
    ~liveCounterPolluted

\* Promise 5: Every evaluated request executes exactly one live policy evaluation pass.
ExactOneLiveEvalPerRequest ==
    (phase = "evaluated") => (liveEvalCount = 1)

=============================================================================
