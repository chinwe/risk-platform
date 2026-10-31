package com.acme.testkit.risk;

import com.acme.testkit.config.ProbeConfig;
import com.acme.testkit.http.HttpProbe;
import com.acme.testkit.mock.MockTargetServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 风控决策接口契约探测：字段泄漏、结论稳定性。 */
class RiskProbeSuiteTest {

    private static ProbeConfig config(String baseUrl) {
        return ProbeConfig.builder(baseUrl)
                .tokens(MockTargetServer.TOKEN_A, MockTargetServer.TOKEN_B)
                .timeoutMs(3000)
                .build();
    }

    @Test
    @DisplayName("响应里多给 score / 规则名 → HIGH 级告警")
    void detectsFieldLeak() throws Exception {
        try (MockTargetServer server = new MockTargetServer(true)) {
            server.start();
            ProbeConfig cfg = config(server.baseUrl());
            RiskProbeSuite.Result r = new RiskProbeSuite(new HttpProbe(cfg))
                    .run("/v1/risk/evaluate", cfg.tokenA(),
                            "{\"requestId\":\"p\",\"event\":{\"payload\":{\"note\":\"%s\"}}}");

            assertTrue(r.has("RISK_RESPONSE_FIELD_LEAK"), r.findings().toString());
            assertTrue(r.failed());
            assertTrue(r.responseKeys().contains("score"));
            assertTrue(r.responseKeys().contains("matchedRuleId"));
        }
    }

    @Test
    @DisplayName("契约合规的响应不报警（避免把正常实现判成漏洞）")
    void cleanResponsePasses() throws Exception {
        try (MockTargetServer server = new MockTargetServer(false)) {
            server.start();
            ProbeConfig cfg = config(server.baseUrl());
            RiskProbeSuite.Result r = new RiskProbeSuite(new HttpProbe(cfg))
                    .run("/v1/risk/evaluate", cfg.tokenA(),
                            "{\"requestId\":\"p\",\"event\":{\"payload\":{\"note\":\"%s\"}}}");

            assertFalse(r.failed(), r.findings().toString());
            assertTrue(r.findings().stream().anyMatch(f -> f.code().equals("RISK_OK")));
            assertFalse(r.responseKeys().contains("score"));
        }
    }

    @Test
    @DisplayName("同一会话重复探测 5 次，结论必须一致")
    void stableAcrossRepeats() throws Exception {
        try (MockTargetServer server = new MockTargetServer(false)) {
            server.start();
            ProbeConfig cfg = config(server.baseUrl());
            RiskProbeSuite.Result r = new RiskProbeSuite(new HttpProbe(cfg))
                    .run("/v1/risk/evaluate", cfg.tokenA(),
                            "{\"requestId\":\"p\",\"event\":{\"payload\":{\"note\":\"%s\"}}}");

            assertFalse(r.has("RISK_DECISION_UNSTABLE"), r.findings().toString());
            assertTrue(r.probes() >= 5);
        }
    }
}
