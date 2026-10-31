package com.acme.risk.dsl;

import com.acme.risk.TestRules;
import com.acme.risk.expr.SafeExpressions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 编译期门禁（§6.3.1 六步流水线）。对应验收断言 R-08 / R-09 与 AT3-1.x。
 * <p>这一组测试的价值在于：它们拦的是"评审时不可能看出来"的问题。
 * 一条带硬编码后门的规则和一条正常规则长得一模一样，只有扫描才知道。
 */
class RuleCompilerGateTest {

    private final RuleCompiler compiler = new RuleCompiler(TestRules.expressions());

    // ── 基线：合法规则必须能过 ──

    @Test
    @DisplayName("四条示例规则全部通过编译，且指纹稳定")
    void allSampleRulesCompile() {
        RuleSet set = TestRules.ruleSet();
        assertEquals(4, set.size());
        // priority 升序：R-04(70) R-03(80) R-02(90) R-01(100)
        assertEquals(List.of("R-04", "R-03", "R-02", "R-01"),
                set.ordered().stream().map(CompiledRule::id).toList());
        assertNotNull(set.fingerprint());
        assertEquals(64, set.fingerprint().length());
    }

    // ── 沙箱逃逸：12 条 payload 必须编译失败（R-08）──

    @ParameterizedTest(name = "沙箱逃逸被拒：{0}")
    @ValueSource(strings = {
            "new java.io.File('/etc/passwd') != null",
            "use java.lang.Runtime; true",
            "Runtime.getRuntime() != null",
            "java.lang.System.exit(0) == 0",
            "Class.forName('java.lang.Runtime') != null",
            "Math.class != null",
            "lambda(x) -> x end != null",
            "seq.list(1, 2) != null",
            "p = 1; p == 1",
            "if(true) { 1 } else { 2 } == 1",
            "for x in seq.list(1) { x } == 1",
            "System.out.println('x') == null"
    })
    void escapePayloadsAreRejected(String payload) {
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(yaml(payload))));
        assertTrue(!ex.problems().isEmpty());
    }

    @Test
    @DisplayName("ReDoS 正则编译期被拒（AT3-1.3 / R-09）")
    void redosRegexRejected() {
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(
                        yaml("matches(payload.ua, '(a+)+$') == true"))));
        assertTrue(ex.has("E_REDOS_REGEX"), ex.getMessage());
    }

    // ── 后门与常量 ──

    @Test
    @DisplayName("硬编码用户 ID 被拒（AT3-1.1）")
    void hardcodedUidRejected() {
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(
                        yaml("payload.uid == 'u_88231'"))));
        assertTrue(ex.has("E_HARDCODED_UID"), ex.getMessage());
    }

    @Test
    @DisplayName("硬编码 IP 被拒")
    void hardcodedIpRejected() {
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(
                        yaml("payload.ip == '112.10.1.1'"))));
        assertTrue(ex.has("E_HARDCODED_LITERAL"), ex.getMessage());
    }

    // ── 语义一致性 ──

    @Test
    @DisplayName("引用不存在的威胁编号被拒")
    void unknownThreatRejected() {
        String y = yaml("jgte(login_fail_accounts_ip24, 5)").replace("AT1-2.1", "AT9-9.9");
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(y)));
        assertTrue(ex.has("E_THREAT_UNKNOWN"), ex.getMessage());
    }

    @Test
    @DisplayName("引用已下线特征被拒（否则规则静默永不命中）")
    void inactiveFeatureRejected() {
        String y = yaml("jgte(legacy_ip_reputation, 5)")
                .replace("features: [login_fail_accounts_ip24, did_account_cnt_7d, asn_type]",
                        "features: [legacy_ip_reputation]");
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(y)));
        assertTrue(ex.has("E_FEATURE_INACTIVE"), ex.getMessage());
    }

    @Test
    @DisplayName("未在 features 声明的字段被拒（隐式依赖会让规则在特征变更后静默失效）")
    void undeclaredVariableRejected() {
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(
                        yaml("jgte(pwd_fail_success_ratio, 3)"))));
        assertTrue(ex.has("E_VAR_UNDECLARED"), ex.getMessage());
    }

    @Test
    @DisplayName("REJECT 但证据不足被拒（C-09）")
    void rejectWithoutEvidenceRejected() {
        String y = yaml("jgte(login_fail_accounts_ip24, 5)")
                .replace("decision: CHALLENGE", "decision: REJECT");
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(y)));
        assertTrue(ex.has("E_EVIDENCE_INSUFFICIENT"), ex.getMessage());
    }

    @Test
    @DisplayName("jitter 开启时的裸阈值比较被拒（否则阈值可被二分标定）")
    void bareThresholdRejectedWhenJitterOn() {
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(
                        yaml("login_fail_accounts_ip24 >= 5"))));
        assertTrue(ex.has("E_JITTER_BYPASS"), ex.getMessage());
    }

    @Test
    @DisplayName("告警动作缺 dedup 被拒（C-10 防告警风暴）")
    void alertWithoutDedupRejected() {
        String y = yaml("jgte(login_fail_accounts_ip24, 5)")
                .replace("challenge: { type: slider_captcha, ttl: 300 }",
                        "alert: { channel: security_oncall, level: P2 }");
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(y)));
        assertTrue(ex.has("E_ALERT_NO_DEDUP"), ex.getMessage());
    }

    @Test
    @DisplayName("active 规则缺 hit/miss/boundary 用例被拒")
    void missingTestKindsRejected() {
        String y = yaml("jgte(login_fail_accounts_ip24, 5)");
        int i = y.indexOf("tests:");
        String withoutTests = y.substring(0, i);
        RuleCompileException ex = assertThrows(RuleCompileException.class,
                () -> compiler.compile(RuleLoader.loadFromString(withoutTests)));
        assertTrue(ex.has("E_TESTS_INSUFFICIENT"), ex.getMessage());
    }

    @Test
    @DisplayName("YAML 重复键必须报错，不能静默覆盖")
    void duplicateKeysRejected() {
        String y = yaml("jgte(login_fail_accounts_ip24, 5)") + "\nexpr: |\n  true\n";
        assertThrows(RuntimeException.class, () -> RuleLoader.loadFromString(y));
    }

    @Test
    @DisplayName("语义指纹：键顺序变化不改变指纹，内容变化才改变")
    void semanticHashIsOrderInsensitive() {
        String a = "id: R-X\nname: N\nexpr: |\n  true\n";
        String b = "name: N\nid: R-X\nexpr: |\n  true\n";
        assertEquals(RuleLoader.semanticHash(RuleLoader.loadFromString(a).raw()),
                RuleLoader.semanticHash(RuleLoader.loadFromString(b).raw()));
    }

    // ── 夹具 ──

    static String yaml(String expr) {
        return "id: R-99\n"
                + "name: TEST_RULE\n"
                + "status: active\n"
                + "owner: test\n"
                + "threats: [AT1-2.1]\n"
                + "when: { event: auth.login }\n"
                + "features: [login_fail_accounts_ip24, did_account_cnt_7d, asn_type]\n"
                + "expr: |\n  " + expr + "\n"
                + "priority: 100\n"
                + "score: 50\n"
                + "decision: CHALLENGE\n"
                + "category: CREDENTIAL_RISK\n"
                + "action:\n"
                + "  - challenge: { type: slider_captcha, ttl: 300 }\n"
                + "tests:\n"
                + "  - { name: h, kind: hit, given: { }, expect: CHALLENGE }\n"
                + "  - { name: m, kind: miss, given: { }, expect: PASS }\n"
                + "  - { name: b, kind: boundary, given: { }, expect: CHALLENGE }\n";
    }

    static SafeExpressions expressions() {
        return TestRules.expressions();
    }
}
