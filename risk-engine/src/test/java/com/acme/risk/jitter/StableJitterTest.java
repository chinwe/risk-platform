package com.acme.risk.jitter;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 阈值抖动（§6.4.2，R-02 断言）。
 * <p>两个方向都要测：<b>同一会话必须恒定</b>（否则体验崩塌），
 * <b>不同会话必须分散</b>（否则标定一次就够）。
 */
class StableJitterTest {

    private final StableJitter jitter = StableJitter.standard();

    @Test
    @DisplayName("同一 sid + ruleId 求值 100 次，有效阈值恒定")
    void sameSidIsStable() {
        double first = jitter.effectiveThreshold(5, "sid_abc", "R-01");
        for (int i = 0; i < 100; i++) {
            assertEquals(first, jitter.effectiveThreshold(5, "sid_abc", "R-01"), 1e-12);
        }
    }

    @Test
    @DisplayName("不同 sid 的因子落在 ±5% 内，且分布不是单点")
    void differentSidSpreadsWithin5Percent() {
        Set<Integer> buckets = new HashSet<>();
        Set<Double> factors = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            String sid = "sid_" + i;
            double f = jitter.factor(sid, "R-01");
            assertTrue(f >= 0.95 - 1e-9 && f <= 1.05 + 1e-9, "factor out of range: " + f);
            buckets.add(jitter.bucket(sid, "R-01"));
            factors.add(f);
        }
        // 1000 个 sid 至少覆盖 150 个不同桶，否则"分散"是假的
        assertTrue(buckets.size() > 150, "buckets=" + buckets.size());
        assertTrue(factors.size() > 150, "distinct factors=" + factors.size());
    }

    @Test
    @DisplayName("同一 sid 在不同规则上得到不同抖动（否则按 sid 归因即可反推所有阈值）")
    void differentRuleDifferentFactor() {
        assertNotEquals(jitter.bucket("sid_abc", "R-01"), jitter.bucket("sid_abc", "R-02"));
    }

    @Test
    @DisplayName("抖动是对称的：均值约等于基准值")
    void symmetricAroundBase() {
        double sum = 0;
        int n = 2000;
        for (int i = 0; i < n; i++) {
            sum += jitter.effectiveThreshold(100, "sid_" + i, "R-03");
        }
        double avg = sum / n;
        assertEquals(100.0, avg, 1.0);
    }
}
