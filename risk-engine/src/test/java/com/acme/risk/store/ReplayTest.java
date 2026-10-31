package com.acme.risk.store;

import com.acme.risk.TestRules;
import com.acme.risk.api.DecideRequest;
import com.acme.risk.api.RiskDecideService;
import com.acme.risk.degrade.DegradeStateMachine;
import com.acme.risk.engine.RuleEngine;
import com.acme.risk.engine.StaticFeatureProvider;
import com.acme.risk.expr.SafeExpressions;
import com.acme.risk.model.Decision;
import com.acme.risk.model.DecisionView;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 决策回放（ADR-R1 / R-12）：同一快照回放必须 100% 一致。 */
class ReplayTest {

    private static final long NOW = 1_790_000_000_000L;

    private final SafeExpressions expr = TestRules.expressions();
    private final RuleEngine engine = new RuleEngine(TestRules.ruleSet(), expr);
    private final DecisionStore store = DecisionStore.inMemory();

    private Decision decide() {
        RiskDecideService svc = new RiskDecideService(engine,
                new StaticFeatureProvider(Map.of(
                        "login_fail_accounts_ip24", 20,
                        "did_account_cnt_7d", 3,
                        "asn_type", "broadband")),
                new DegradeStateMachine(DegradeStateMachine.Policy.standard()), store);
        DecisionView v = svc.evaluate(DecideRequest.login("req_r", "u_88231", "t_1001", "sid_fixed",
                "fail", NOW), NOW);
        return store.get(v.decisionId()).orElseThrow();
    }

    @Test
    @DisplayName("同一引擎回放：决策一致率 100%")
    void replayIsConsistent() {
        Decision d = decide();
        assertTrue(d.effect().name().equals("REJECT"));

        ReplayService.ReplayResult r = new ReplayService(engine).replay(d);

        assertTrue(r.consistent(), "回放不一致说明决策不是纯函数：" + r.diffs());
        assertTrue(r.diffs().isEmpty());
    }

    @Test
    @DisplayName("规则集变更后回放会报差异，并明确指出差异来自规则版本而非引擎缺陷")
    void replayReportsRuleSetChange() {
        Decision d = decide();
        RuleEngine other = new RuleEngine(TestRules.one("R-02.yaml"), expr);

        ReplayService.ReplayResult r = new ReplayService(other).replay(d);

        assertFalse(r.consistent());
        assertTrue(r.diffs().stream().anyMatch(x -> x.contains("规则集版本不同")), r.diffs().toString());
    }

    @Test
    @DisplayName("快照必须存决策时刻：否则 now() 类规则回放必不一致")
    void snapshotCarriesDecisionTime() {
        Decision d = decide();
        assertTrue(d.decidedAtMillis() == NOW);
    }
}
