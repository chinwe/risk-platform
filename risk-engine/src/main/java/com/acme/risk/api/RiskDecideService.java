package com.acme.risk.api;

import com.acme.risk.degrade.DegradeMatrix;
import com.acme.risk.degrade.DegradeState;
import com.acme.risk.degrade.DegradeStateMachine;
import com.acme.risk.dsl.CompiledRule;
import com.acme.risk.engine.EvalInput;
import com.acme.risk.engine.EvaluationResult;
import com.acme.risk.engine.FeatureProvider;
import com.acme.risk.engine.FeatureSnapshot;
import com.acme.risk.engine.Hit;
import com.acme.risk.engine.RuleEngine;
import com.acme.risk.model.Decision;
import com.acme.risk.model.DecisionView;
import com.acme.risk.model.Effect;
import com.acme.risk.model.ReasonCategory;
import com.acme.risk.model.Subject;
import com.acme.risk.store.DecisionStore;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 决策服务（§7.1 / §7.4 / §11）。内核之上只做四件事：幂等、降级、脱敏、留痕。
 * <p>顺序很重要：<b>先判降级再跑规则</b>。反过来会让"降级期仍然跑全量规则"，
 * 而规则依赖的特征此时已经不可信 —— 拿不可信输入算出的结论比没有结论更危险（它看起来像结论）。
 */
public final class RiskDecideService {

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");
    private static final DateTimeFormatter ISO =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSXXX");
    private static final long IDEMPOTENCY_TTL_MS = 10 * 60_000L;
    private static final String ENGINE_VERSION = "risk-decider-skeleton/0.1.0";

    private final RuleEngine engine;
    private final FeatureProvider features;
    private final DegradeStateMachine degrade;
    private final DecisionStore store;
    private final AtomicLong seq = new AtomicLong();
    private final Map<String, Hold> idempotency = new ConcurrentHashMap<>();

    private record Hold(String decisionId, long at) {}

    public RiskDecideService(RuleEngine engine, FeatureProvider features,
                             DegradeStateMachine degrade, DecisionStore store) {
        this.engine = engine;
        this.features = features;
        this.degrade = degrade;
        this.store = store;
    }

    public DecisionView evaluate(DecideRequest req) {
        return evaluate(req, System.currentTimeMillis());
    }

    public DecisionView evaluate(DecideRequest req, long now) {
        Subject subject = new Subject(req.subjectType(), req.subjectId(), req.tenantId());

        // ① 幂等：重复请求复用首次结论（不是重算）
        String key = req.idempotencyKey();
        if (key != null) {
            Hold h = idempotency.get(key);
            if (h != null && now - h.at() < IDEMPOTENCY_TTL_MS) {
                return store.get(h.decisionId())
                        .map(d -> toView(d, DegradeMatrix.Verdict.allow()))
                        .orElseGet(() -> evaluateFresh(req, subject, now));
            }
        }

        DecisionView v = evaluateFresh(req, subject, now);
        if (key != null) {
            idempotency.put(key, new Hold(v.decisionId(), now));
        }
        return v;
    }

    private DecisionView evaluateFresh(DecideRequest req, Subject subject, long now) {
        long start = System.nanoTime();

        // ② 降级判定先于规则
        DegradeState state = degrade.onSignal(true, features.errorRate(), features.p99Millis(), now);
        DegradeMatrix.Verdict verdict = degrade.verdictFor(req.action(), now);

        if (verdict.failClosed()) {
            Decision d = degradedDecision(req, subject, now, state, verdict,
                    "降级期敏感动作 fail-closed：" + verdict.reason());
            store.put(d);
            return toView(d, verdict);
        }

        // ③ 特征 + 规则
        FeatureSnapshot snapshot = features.snapshot(req.payload());
        EvalInput in = new EvalInput(req.eventType(), req.payload(), Map.of(), req.sid(),
                req.tenantId(), req.subjectId(), snapshot, now);
        EvaluationResult result = engine.evaluate(in);

        long latencyMs = (System.nanoTime() - start) / 1_000_000;

        // ④ 超时预算：超了不能当"算完了"用，按降级处理（§7.3 的 504 语义）
        if (latencyMs > req.timeoutMs()) {
            Decision d = degradedDecision(req, subject, now, state, verdict,
                    "决策超时 " + latencyMs + "ms > " + req.timeoutMs() + "ms，按降级处理");
            store.put(d);
            return toView(d, verdict);
        }

        Decision d = new Decision(
                nextDecisionId(now), req.requestId(), subject, req.action(), req.eventType(),
                result, engine.ruleSet().version(), ENGINE_VERSION,
                snapshot.asMap(), Map.of("payload", req.payload(), "sid", req.sid()),
                state.degraded(), state.name(), latencyMs, now, format(now));

        store.put(d);
        return toView(d, verdict);
    }

    private Decision degradedDecision(DecideRequest req, Subject subject, long now,
                                      DegradeState state, DegradeMatrix.Verdict verdict, String reason) {
        Effect effect = verdict.failClosed() ? Effect.REJECT
                : (verdict.forceMfa() ? Effect.CHALLENGE : Effect.PASS);
        EvaluationResult r = new EvaluationResult(effect, 0, List.of(), List.of(), false,
                ReasonCategory.POLICY);
        return new Decision(nextDecisionId(now), req.requestId(), subject, req.action(), req.eventType(),
                r, engine.ruleSet().version(), ENGINE_VERSION,
                Map.of(), Map.of("payload", req.payload(), "sid", req.sid()),
                true, state.name(), 0, now, format(now));
    }

    /**
     * 脱敏：内部对象 → 对外视图。
     * <p>这里顺便做一件容易被漏掉的事：<b>降级期的强制 MFA</b>。
     * 它不来自任何规则命中（规则此时可能根本没跑），所以必须在脱敏层合并进去，
     * 否则"降级了但用户照样无摩擦登录"，补偿控制就只写在文档里。
     */
    private DecisionView toView(Decision d, DegradeMatrix.Verdict verdict) {
        Effect effect = d.result().effect();
        if (verdict.forceMfa() && effect == Effect.PASS) {
            effect = Effect.CHALLENGE;
        }

        DecisionView.Challenge challenge = null;
        int ttl = 0;
        List<String> obligations = new ArrayList<>();

        for (Hit h : d.result().hits()) {
            if (challenge == null) {
                challenge = challengeOf(h);
            }
        }
        if (effect == Effect.CHALLENGE) {
            if (challenge == null) {
                challenge = new DecisionView.Challenge("mfa", "sms");
            }
            ttl = ttlOf(d.result().hits());
        }
        if (d.degraded()) {
            obligations.add("log_full");
        }
        if (verdict.forceMfa()) {
            obligations.add("force_mfa");
        }
        if (effect.atLeast(Effect.REVIEW)) {
            obligations.add("accountability_record");
        }

        return new DecisionView(d.decisionId(), effect, d.result().reasonCategory(),
                ttl, challenge, obligations, d.degraded(), d.evaluatedAt());
    }

    @SuppressWarnings("unchecked")
    private DecisionView.Challenge challengeOf(Hit h) {
        CompiledRule rule = engine.ruleSet().ordered().stream()
                .filter(r -> r.id().equals(h.ruleId()))
                .findFirst()
                .orElse(null);
        if (rule == null) {
            return null;
        }
        for (Map<String, Object> action : rule.spec().actions()) {
            Object params = action.containsKey("challenge") ? action.get("challenge") : action.get("require_mfa");
            if (params instanceof Map<?, ?> m) {
                Object typeRaw = m.get("type");
                String type = typeRaw == null ? "mfa" : String.valueOf(typeRaw);
                Object method = m.get("method");
                return new DecisionView.Challenge(type, method == null ? null : String.valueOf(method));
            }
        }
        return null;
    }

    /** 挑战凭证 TTL 取自规则动作，缺省 300 s。取不到就用缺省，不返回 0 —— 0 等于"立即过期"，用户永远过不去。 */
    private int ttlOf(List<Hit> hits) {
        for (Hit h : hits) {
            CompiledRule rule = engine.ruleSet().ordered().stream()
                    .filter(r -> r.id().equals(h.ruleId()))
                    .findFirst()
                    .orElse(null);
            if (rule == null) {
                continue;
            }
            for (Map<String, Object> action : rule.spec().actions()) {
                Object params = action.containsKey("challenge") ? action.get("challenge") : action.get("require_mfa");
                if (params instanceof Map<?, ?> m && m.get("ttl") instanceof Number n) {
                    return n.intValue();
                }
            }
        }
        return 300;
    }

    private String nextDecisionId(long now) {
        return "dec_" + Long.toString(now, 36) + "_" + seq.incrementAndGet();
    }

    private static String format(long millis) {
        return Instant.ofEpochMilli(millis).atZone(ZONE).format(ISO);
    }
}
