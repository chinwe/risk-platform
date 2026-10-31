package com.acme.risk.engine;

import com.acme.risk.TestRules;
import com.acme.risk.dsl.RuleCompiler;
import com.acme.risk.dsl.RuleLoader;
import com.acme.risk.dsl.RuleSet;
import com.acme.risk.expr.SafeExpressions;
import com.acme.risk.model.Effect;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 执行语义（§6.4）。覆盖 R-16 缺特征语义、短路优先级、聚合阈值、单规则熔断隔离。 */
class RuleEngineTest {

    private static final long NOW = 1_790_000_000_000L;
    private final SafeExpressions expr = TestRules.expressions();

    private EvalInput login(String result, Map<String, Object> features) {
        return EvalInput.of("auth.login", "sid_fixed", "t_1001", "u_88231",
                Map.of("result", result), FeatureSnapshot.of(features), NOW);
    }

    @Test
    @DisplayName("R-01 命中：20 账号同 /24 + 3 账号同设备 → REJECT")
    void stuffingRejected() {
        RuleEngine engine = new RuleEngine(TestRules.ruleSet(), expr);
        EvaluationResult r = engine.evaluate(login("fail",
                Map.of("login_fail_accounts_ip24", 20, "did_account_cnt_7d", 3, "asn_type", "broadband")));

        assertEquals(Effect.REJECT, r.effect());
        assertEquals(1, r.hits().size());
        assertEquals("R-01", r.hits().get(0).ruleId());
        // 短路：命中即出结论，后面的规则不再评估
        assertTrue(r.skips().stream().anyMatch(s -> s.ruleId().equals("R-02")));
    }

    @Test
    @DisplayName("学校 NAT 不误杀：5 账号同 /24 但设备各不同、宽带出口 → PASS")
    void schoolNatNotKilled() {
        RuleEngine engine = new RuleEngine(TestRules.ruleSet(), expr);
        EvaluationResult r = engine.evaluate(login("fail",
                Map.of("login_fail_accounts_ip24", 5, "did_account_cnt_7d", 1, "asn_type", "broadband")));

        assertEquals(Effect.PASS, r.effect());
        assertTrue(r.hits().isEmpty());
    }

    @Test
    @DisplayName("缺特征跳过而非当 0（R-16）：只给一个特征时 R-02 不参与判定")
    void missingFeatureSkips() {
        RuleEngine engine = new RuleEngine(TestRules.ruleSet(), expr);
        EvaluationResult r = engine.evaluate(EvalInput.of("auth.sms_send", "sid_1", "t_1", "u_1",
                Map.of(), FeatureSnapshot.of(Map.of("sms_send_cnt_phone", 99)), NOW));

        assertEquals(Effect.PASS, r.effect(), "缺特征不能推成命中，也不能推成 0 值命中");
        Skip skip = r.skips().stream().filter(s -> s.ruleId().equals("R-02")).findFirst().orElseThrow();
        assertEquals(Skip.Reason.FEATURE_MISSING, skip.reason());
        assertTrue(skip.missing().contains("sms_verify_ratio"));
    }

    @Test
    @DisplayName("on_missing=challenge：高敏场景缺特征时按挑战处理，而不是静默放行")
    void onMissingChallenge() {
        String y = "id: R-77\nname: MISSING_STRICT\nstatus: active\nowner: t\nthreats: [AT1-4.1]\n"
                + "when: { event: video.export }\n"
                + "features: [daily_export_minutes]\n"
                + "expr: |\n  jgte(daily_export_minutes, 10)\n"
                + "priority: 10\nscore: 40\ndecision: CHALLENGE\non_missing: challenge\n"
                + "category: VOLUME_RISK\n"
                + "action:\n  - challenge: { type: mfa, ttl: 300 }\n"
                + "tests:\n"
                + "  - { name: h, kind: hit, given: { }, expect: CHALLENGE }\n"
                + "  - { name: m, kind: miss, given: { }, expect: PASS }\n"
                + "  - { name: b, kind: boundary, given: { }, expect: CHALLENGE }\n";
        RuleSet set = new RuleCompiler(expr).compileAll("rs_t", java.util.List.of(RuleLoader.loadFromString(y)));
        RuleEngine engine = new RuleEngine(set, expr);

        EvaluationResult r = engine.evaluate(EvalInput.of("video.export", "s", "t", "u",
                Map.of(), FeatureSnapshot.empty(), NOW));

        assertEquals(Effect.CHALLENGE, r.effect());
    }

    @Test
    @DisplayName("短路优先于总分：低分规则短路时不被高分规则拉回")
    void shortCircuitBeatsScore() {
        String a = rule("R-A", 10, 10, "CHALLENGE", "jgte(login_fail_accounts_ip24, 1)", true);
        String b = rule("R-B", 20, 90, "PASS", "jgte(login_fail_accounts_ip24, 1)", false);
        RuleEngine engine = new RuleEngine(compile(a, b), expr);

        EvaluationResult r = engine.evaluate(login("fail", Map.of("login_fail_accounts_ip24", 5)));

        assertEquals(Effect.CHALLENGE, r.effect());
        assertEquals(10, r.score());
    }

    @Test
    @DisplayName("聚合阈值：40+40=80 → REVIEW；40×3=120 截断到 100 → REJECT")
    void aggregationThresholds() {
        String a = rule("R-A", 10, 40, "PASS", "jgte(login_fail_accounts_ip24, 1)", false);
        String b = rule("R-B", 20, 40, "PASS", "jgte(login_fail_accounts_ip24, 1)", false);
        String c = rule("R-C", 30, 40, "PASS", "jgte(login_fail_accounts_ip24, 1)", false);

        EvaluationResult two = new RuleEngine(compile(a, b), expr)
                .evaluate(login("fail", Map.of("login_fail_accounts_ip24", 5)));
        assertEquals(80, two.score());
        assertEquals(Effect.REVIEW, two.effect());
        assertTrue(!two.truncated());

        EvaluationResult three = new RuleEngine(compile(a, b, c), expr)
                .evaluate(login("fail", Map.of("login_fail_accounts_ip24", 5)));
        assertEquals(100, three.score());
        assertTrue(three.truncated());
        assertEquals(Effect.REJECT, three.effect());
    }

    @Test
    @DisplayName("单规则求值异常只熔断它自己，不影响其它规则（R-07）")
    void singleRuleErrorIsolated() {
        String bad = rule("R-BAD", 10, 30, "CHALLENGE", "jgte(asn_type, 5)",
                "login_fail_accounts_ip24, asn_type", false);
        String good = rule("R-GOOD", 20, 75, "REJECT", "jgte(login_fail_accounts_ip24, 5)", false);
        RuleEngine engine = new RuleEngine(compile(bad, good), expr);

        EvaluationResult r = engine.evaluate(login("fail",
                Map.of("login_fail_accounts_ip24", 20, "asn_type", "broadband")));

        assertEquals(Effect.REJECT, r.effect(), "坏规则不能让好规则失效");
        assertTrue(r.skips().stream().anyMatch(s -> s.ruleId().equals("R-BAD")
                && s.reason() == Skip.Reason.BUDGET_EXCEEDED));
        assertEquals(1L, engine.circuitCounts().get("R-BAD"));
    }

    @Test
    @DisplayName("shadow 只计算不生效，但会计数")
    void shadowComputesButDoesNotApply() {
        RuleEngine engine = new RuleEngine(TestRules.ruleSet(), expr);
        EvaluationResult r = engine.evaluate(EvalInput.of("video.export", "s", "t", "u",
                Map.of(), FeatureSnapshot.of(Map.of(
                        "daily_export_minutes", 400, "role_p99_export_minutes", 100)), NOW));

        assertEquals(Effect.PASS, r.effect(), "shadow 规则不允许影响结论");
        assertTrue(r.skips().stream().anyMatch(s -> s.ruleId().equals("R-04")
                && s.reason() == Skip.Reason.SHADOW));
        assertEquals(1L, engine.shadowCounts().get("R-04"));
    }

    @Test
    @DisplayName("未命中也要计数（阈值调优唯一需要的数据）")
    void missesAreCounted() {
        RuleEngine engine = new RuleEngine(TestRules.ruleSet(), expr);
        engine.evaluate(login("fail", Map.of("login_fail_accounts_ip24", 1, "did_account_cnt_7d", 1,
                "asn_type", "broadband")));
        assertNotNull(engine.missCounts().get("R-01"));
        assertEquals(1L, engine.missCounts().get("R-01"));
    }

    // ── 夹具 ──

    private RuleSet compile(String... yamls) {
        var specs = java.util.Arrays.stream(yamls).map(RuleLoader::loadFromString).toList();
        return new RuleCompiler(expr).compileAll("rs_custom", specs);
    }

    private static String rule(String id, int priority, int score, String decision,
                               String expr, boolean shortCircuit) {
        return rule(id, priority, score, decision, expr, "login_fail_accounts_ip24", shortCircuit);
    }

    private static String rule(String id, int priority, int score, String decision,
                               String expr, String features, boolean shortCircuit) {
        return "id: " + id + "\n"
                + "name: " + id + "_NAME\n"
                + "status: active\n"
                + "owner: t\n"
                + "threats: [AT1-2.1]\n"
                + "when: { event: auth.login }\n"
                + "features: [" + features + "]\n"
                + "expr: |\n  " + expr + "\n"
                + "priority: " + priority + "\n"
                + "score: " + score + "\n"
                + "decision: " + decision + "\n"
                + "short_circuit: " + shortCircuit + "\n"
                + "evidence_required: 2\n"
                + "category: CREDENTIAL_RISK\n"
                + "action:\n"
                + "  - challenge: { type: slider_captcha, ttl: 300 }\n"
                + "tests:\n"
                + "  - { name: h, kind: hit, given: { }, expect: " + decision + " }\n"
                + "  - { name: m, kind: miss, given: { }, expect: PASS }\n"
                + "  - { name: b, kind: boundary, given: { }, expect: " + decision + " }\n";
    }
}
