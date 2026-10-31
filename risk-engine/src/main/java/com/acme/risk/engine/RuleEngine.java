package com.acme.risk.engine;

import com.acme.risk.dsl.CompiledRule;
import com.acme.risk.dsl.RuleSet;
import com.acme.risk.expr.EvalContext;
import com.acme.risk.expr.ExprException;
import com.acme.risk.expr.SafeExpressions;
import com.acme.risk.model.Effect;
import com.acme.risk.model.ReasonCategory;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/**
 * 决策内核（§6.4）。纯函数式：相同 RuleSet + 相同 EvalInput ⇒ 相同结果。
 * <p>三条实现约束，每一条都对应一个真实的坑：
 * <ul>
 *   <li><b>不缓存决策</b>。缓存放在服务层（§7.4），内核保持无状态，否则回放会读到上一次的结论。</li>
 *   <li><b>未命中也要计数</b>。只记命中就无法回答"阈值从 5 降到 3 会多拦多少人"，
 *       而这正是规则调优唯一需要的数据。</li>
 *   <li><b>单规则异常不扩散</b>。一条规则超时/求值异常只熔断它自己，
 *       否则一条写坏的规则可以让整个登录链路 504。</li>
 * </ul>
 */
public final class RuleEngine {

    /** 白名单解析器：返回本次需要跳过的规则 ID 集合（语义是"跳过指定规则"，不是"跳过全部"）。 */
    @FunctionalInterface
    public interface WhitelistResolver {
        Set<String> skipRulesFor(String subjectId, String tenantId);

        static WhitelistResolver none() {
            return (s, t) -> Set.of();
        }
    }

    private final RuleSet ruleSet;
    private final SafeExpressions expr;
    private final WhitelistResolver whitelist;

    private final Map<String, LongAdder> hitCounters = new ConcurrentHashMap<>();
    private final Map<String, LongAdder> missCounters = new ConcurrentHashMap<>();
    private final Map<String, LongAdder> skipCounters = new ConcurrentHashMap<>();
    private final Map<String, LongAdder> circuitCounters = new ConcurrentHashMap<>();
    private final Map<String, LongAdder> shadowCounters = new ConcurrentHashMap<>();

    public RuleEngine(RuleSet ruleSet, SafeExpressions expr) {
        this(ruleSet, expr, WhitelistResolver.none());
    }

    public RuleEngine(RuleSet ruleSet, SafeExpressions expr, WhitelistResolver whitelist) {
        this.ruleSet = ruleSet;
        this.expr = expr;
        this.whitelist = whitelist;
    }

    public RuleSet ruleSet() {
        return ruleSet;
    }

    public EvaluationResult evaluate(EvalInput in) {
        List<Hit> hits = new ArrayList<>();
        List<Skip> skips = new ArrayList<>();
        Set<String> whitelisted = whitelist.skipRulesFor(in.subjectId(), in.tenantId());

        int total = 0;
        Effect shortCircuitEffect = null;

        for (CompiledRule rule : ruleSet.ordered()) {
            String id = rule.id();

            if (whitelisted.contains(id)) {
                skips.add(Skip.of(id, Skip.Reason.WHITELIST_SKIP));
                continue;
            }

            String status = rule.spec().status();
            boolean shadow = "shadow".equals(status);
            boolean gray = "gray".equals(status);
            if ("suspended".equals(status)) {
                skips.add(Skip.of(id, Skip.Reason.SUSPENDED));
                continue;
            }
            if (!("active".equals(status) || shadow || gray)) {
                skips.add(Skip.of(id, Skip.Reason.NOT_ACTIVE));
                continue;
            }
            if (gray && !inGray(id, in.tenantId())) {
                skips.add(Skip.of(id, Skip.Reason.GRAY_EXCLUDED));
                continue;
            }
            if (!Objects.equals(rule.spec().whenEvent(), in.eventType())) {
                skips.add(Skip.of(id, Skip.Reason.WHEN_NOT_MATCHED));
                continue;
            }
            if (rule.filter() != null && !evalFilter(rule, in)) {
                skips.add(Skip.of(id, Skip.Reason.WHEN_NOT_MATCHED));
                continue;
            }

            // 缺特征：跳过，绝不当 0。on_missing=challenge 时按挑战处理（高敏场景显式声明）
            List<String> missing = in.features().missingOf(rule.spec().features());
            if (!missing.isEmpty()) {
                skips.add(new Skip(id, Skip.Reason.FEATURE_MISSING, missing));
                if ("challenge".equals(rule.spec().onMissing())) {
                    hits.add(new Hit(id, rule.spec().name(), 0, Effect.CHALLENGE,
                            rule.spec().category(), Map.of()));
                }
                continue;
            }

            boolean matched;
            try {
                matched = evalExpr(rule, in);
            } catch (ExprException e) {
                // 单条规则熔断，不影响其它规则（R-07）
                circuitCounters.computeIfAbsent(id, k -> new LongAdder()).increment();
                skips.add(new Skip(id, Skip.Reason.BUDGET_EXCEEDED, List.of()));
                continue;
            }

            if (!matched) {
                missCounters.computeIfAbsent(id, k -> new LongAdder()).increment();
                skips.add(Skip.of(id, Skip.Reason.EXPR_FALSE));
                continue;
            }

            if (shadow) {
                // shadow：全量计算但不生效。这是"规则上线先看数据"的唯一实现方式
                shadowCounters.computeIfAbsent(id, k -> new LongAdder()).increment();
                skips.add(Skip.of(id, Skip.Reason.SHADOW));
                continue;
            }

            hitCounters.computeIfAbsent(id, k -> new LongAdder()).increment();
            hits.add(new Hit(id, rule.spec().name(), rule.spec().score(),
                    rule.spec().decision(), rule.spec().category(), usedFeatures(rule, in)));
            total += rule.spec().score();

            if (rule.spec().shortCircuit()) {
                shortCircuitEffect = rule.spec().decision();
                break;
            }
        }

        boolean truncated = total > 100;
        int score = Math.min(100, total);
        Effect effect = aggregate(shortCircuitEffect, score, hits);
        ReasonCategory category = dominantCategory(hits);

        // 跳过也要计数：监控上"某条规则跳过率突然 100%"是特征下线的第一信号
        skips.forEach(s -> skipCounters.computeIfAbsent(s.ruleId(), k -> new LongAdder()).increment());

        return new EvaluationResult(effect, score, List.copyOf(hits), List.copyOf(skips), truncated, category);
    }

    /**
     * 聚合（§6.4.3）：最高优先级规则定调，总分只做补充。
     * <p>"或"的逻辑是刻意的：单条规则已经是 REJECT，就不该被总分拉回 CHALLENGE。
     * 风控里"疑似"和"确认"不能混算。
     */
    private Effect aggregate(Effect shortCircuitEffect, int score, List<Hit> hits) {
        if (shortCircuitEffect != null) {
            return shortCircuitEffect;
        }
        boolean anyReject = hits.stream().anyMatch(h -> h.decision() == Effect.REJECT);
        boolean anyReview = hits.stream().anyMatch(h -> h.decision() == Effect.REVIEW);
        boolean anyChallenge = hits.stream().anyMatch(h -> h.decision() == Effect.CHALLENGE);

        if (score >= 85 || anyReject) {
            return Effect.REJECT;
        }
        if (score >= 60 || anyReview) {
            return Effect.REVIEW;
        }
        if (score >= 30 || anyChallenge) {
            return Effect.CHALLENGE;
        }
        return Effect.PASS;
    }

    private ReasonCategory dominantCategory(List<Hit> hits) {
        Hit best = null;
        for (Hit h : hits) {
            if (best == null) {
                best = h;
                continue;
            }
            if (h.decision().strength() > best.decision().strength()) {
                best = h;
            } else if (h.decision().strength() == best.decision().strength() && h.score() > best.score()) {
                best = h;
            }
        }
        return best == null ? ReasonCategory.POLICY : best.category();
    }

    private boolean evalFilter(CompiledRule rule, EvalInput in) {
        Map<String, Object> env = new HashMap<>();
        env.put("payload", in.payload());
        env.put("context", in.context());
        return run(rule, in, rule.filter(), env);
    }

    private boolean evalExpr(CompiledRule rule, EvalInput in) {
        Map<String, Object> env = new HashMap<>(in.features().asMap());
        env.put("payload", in.payload());
        env.put("context", in.context());
        env.put("sid", in.sid());
        env.put("tenant", in.tenantId());
        return run(rule, in, rule.expr(), env);
    }

    private boolean run(CompiledRule rule, EvalInput in, SafeExpressions.Compiled compiled,
                        Map<String, Object> env) {
        EvalContext.set(new EvalContext.Ctx(in.sid(), rule.id(), in.tenantId(), in.nowMillis()));
        try {
            return expr.evalBoolean(compiled, env);
        } finally {
            EvalContext.clear();
        }
    }

    private static Map<String, Object> usedFeatures(CompiledRule rule, EvalInput in) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (String f : rule.spec().features()) {
            m.put(f, in.features().get(f));
        }
        return Map.copyOf(m);
    }

    /** 灰度：按 (规则, 租户) 稳定散列取 5%，避免"每次请求随机"导致同一租户时生效时不生效。 */
    private static boolean inGray(String ruleId, String tenantId) {
        return Math.floorMod(Objects.hash(ruleId, tenantId), 100) < 5;
    }

    public Map<String, Long> hitCounts() {
        return snapshot(hitCounters);
    }

    public Map<String, Long> missCounts() {
        return snapshot(missCounters);
    }

    public Map<String, Long> skipCounts() {
        return snapshot(skipCounters);
    }

    public Map<String, Long> circuitCounts() {
        return snapshot(circuitCounters);
    }

    public Map<String, Long> shadowCounts() {
        return snapshot(shadowCounters);
    }

    /** 供心跳使用：某条规则在本窗口内的实际命中数。 */
    public long hitCount(String ruleId) {
        LongAdder a = hitCounters.get(ruleId);
        return a == null ? 0 : a.sum();
    }

    public Set<String> evaluatedRuleIds() {
        Set<String> ids = new LinkedHashSet<>(hitCounters.keySet());
        ids.addAll(missCounters.keySet());
        return ids;
    }

    private static Map<String, Long> snapshot(Map<String, LongAdder> src) {
        Map<String, Long> m = new LinkedHashMap<>();
        src.forEach((k, v) -> m.put(k, v.sum()));
        return m;
    }
}
