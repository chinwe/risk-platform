package com.acme.risk.api;

import com.acme.risk.TestRules;
import com.acme.risk.degrade.DegradeState;
import com.acme.risk.degrade.DegradeStateMachine;
import com.acme.risk.engine.RuleEngine;
import com.acme.risk.engine.StaticFeatureProvider;
import com.acme.risk.model.DecisionView;
import com.acme.risk.model.Effect;
import com.acme.risk.store.DecisionStore;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 决策接口契约（R-01 断言）+ 幂等 + 降级路径（R-13 / R-14）。
 * <p>契约测试是这一组里最该进 CI 的：泄漏 score 或规则名不会让功能坏掉，
 * 只会让攻击者更容易标定阈值 —— 功能测试永远发现不了，只有契约测试能守住。
 */
class RiskDecideServiceTest {

    private static final long NOW = 1_790_000_000_000L;
    private final RuleEngine engine = new RuleEngine(TestRules.ruleSet(), TestRules.expressions());
    private final DegradeStateMachine degrade = new DegradeStateMachine(DegradeStateMachine.Policy.standard());
    private final DecisionStore store = DecisionStore.inMemory();
    private final Gson gson = new Gson();

    private RiskDecideService service(Map<String, Object> features) {
        return new RiskDecideService(engine, new StaticFeatureProvider(features), degrade, store);
    }

    private static DecideRequest smsRequest(String idempotencyKey) {
        return new DecideRequest("req_1", idempotencyKey, "user", "u_88231", "t_1001",
                "auth.sms_send", "auth.sms_send", "sid_fixed", Map.of(), 200);
    }

    @Test
    @DisplayName("响应体只有白名单字段，且不含 score / 规则名 / 特征值")
    void responseIsWhitelisted() {
        DecisionView v = service(Map.of(
                "sms_send_cnt_phone", 6, "sms_send_cnt_ip", 1,
                "sms_distinct_phone_ip", 1, "sms_verify_ratio", 0.8))
                .evaluate(smsRequest("idem_1"), NOW);

        assertEquals(Effect.CHALLENGE, v.effect());
        assertEquals("VOLUME_RISK", v.reasonCategory().name());

        String json = v.toJson();
        Map<String, Object> wire = gson.fromJson(json, new TypeToken<Map<String, Object>>() {}.getType());

        Set<String> allowed = Set.of("decisionId", "effect", "reasonCategory", "ttlSec",
                "challenge", "obligations", "degraded", "evaluatedAt");
        assertTrue(allowed.containsAll(wire.keySet()), "新增了未登记字段：" + wire.keySet());

        assertFalse(json.contains("score"), "score 就是梯度信号，不能给：" + json);
        assertFalse(json.contains("R-02"), "规则名暴露检测维度：" + json);
        assertFalse(json.contains("sms_send_cnt_phone"), "特征值可反推阈值：" + json);
        assertFalse(json.contains("threshold"), json);
        assertNotNull(wire.get("decisionId"));
        assertEquals(600, ((Number) wire.get("ttlSec")).intValue(), "TTL 取自规则的 challenge.ttl");
    }

    @Test
    @DisplayName("同幂等键重复调用返回首次结论，不重算")
    void idempotentReplay() {
        RiskDecideService svc = service(Map.of("sms_send_cnt_phone", 1, "sms_send_cnt_ip", 1,
                "sms_distinct_phone_ip", 1, "sms_verify_ratio", 1.0));
        DecisionView a = svc.evaluate(smsRequest("idem_2"), NOW);
        DecisionView b = svc.evaluate(smsRequest("idem_2"), NOW + 1000);
        assertEquals(a.decisionId(), b.decisionId());
        assertEquals(1, store.size());
    }

    @Test
    @DisplayName("D1 下导出直接拒绝（R-14）")
    void exportFailsClosedInD1() {
        degrade.force(DegradeState.D1, NOW);
        DecideRequest req = new DecideRequest("req_x", "idem_x", "user", "u_1", "t_1",
                "video:export", "video.export", "sid", Map.of(), 200);

        DecisionView v = service(Map.of()).evaluate(req, NOW);

        assertEquals(Effect.REJECT, v.effect());
        assertTrue(v.degraded());
        assertTrue(v.obligations().contains("log_full"));
    }

    @Test
    @DisplayName("D2 下登录放行但强制 MFA，且审计标记完整（R-13）")
    void loginAllowedWithMfaInD2() {
        degrade.force(DegradeState.D2, NOW);
        DecideRequest req = DecideRequest.login("req_l", "u_1", "t_1", "sid", "success", NOW);

        DecisionView v = service(Map.of()).evaluate(req, NOW);

        assertEquals(Effect.CHALLENGE, v.effect());
        assertTrue(v.degraded());
        assertTrue(v.obligations().contains("force_mfa"));
        assertNotNull(v.challenge());
    }

    @Test
    @DisplayName("超过调用方预算按降级处理，不当成正常结论（504 语义）")
    void timeoutTreatedAsDegraded() {
        DecideRequest req = new DecideRequest("req_t", "idem_t", "user", "u_1", "t_1",
                "auth.login", "auth.login", "sid", Map.of("result", "fail"), -1);

        DecisionView v = service(Map.of()).evaluate(req, NOW);

        assertTrue(v.degraded());
        assertTrue(v.obligations().contains("log_full"));
    }

    @Test
    @DisplayName("PASS 不返回 challenge，也不给 TTL（前端不该看到无意义字段）")
    void passHasNoChallenge() {
        DecisionView v = service(Map.of("sms_send_cnt_phone", 1, "sms_send_cnt_ip", 1,
                "sms_distinct_phone_ip", 1, "sms_verify_ratio", 1.0))
                .evaluate(smsRequest("idem_pass"), NOW);

        assertEquals(Effect.PASS, v.effect());
        assertEquals(0, v.ttlSec());
        assertEquals(List.of(), v.obligations());
    }
}
