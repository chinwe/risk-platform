package com.acme.risk.heartbeat;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 规则心跳（R-18）：静默失效的唯一兜底。 */
class RuleHeartbeatTest {

    @Test
    @DisplayName("命中数跌破基线 50% 时告警")
    void alertsWhenBelowFloor() {
        RuleHeartbeat hb = new RuleHeartbeat(100, 0.5, 0);
        hb.register("R-01", 10);
        for (int i = 0; i < 3; i++) {
            hb.record("R-01");
        }
        List<RuleHeartbeat.Alert> alerts = hb.rollWindow(150);
        assertEquals(1, alerts.size());
        assertTrue(alerts.get(0).describe().contains("R-01"));
        assertEquals(3, alerts.get(0).actual());
    }

    @Test
    @DisplayName("命中数正常时不告警（避免告警疲劳，否则真出事没人看）")
    void silentWhenHealthy() {
        RuleHeartbeat hb = new RuleHeartbeat(100, 0.5, 0);
        hb.register("R-01", 10);
        for (int i = 0; i < 8; i++) {
            hb.record("R-01");
        }
        assertTrue(hb.rollWindow(150).isEmpty());
    }

    @Test
    @DisplayName("窗口未结束时不算")
    void noAlertBeforeWindowEnd() {
        RuleHeartbeat hb = new RuleHeartbeat(1000, 0.5, 0);
        hb.register("R-01", 10);
        assertTrue(hb.rollWindow(500).isEmpty());
    }

    @Test
    @DisplayName("滚动后计数清零，不会把上一窗口的命中算到下一窗口")
    void countsResetAfterRoll() {
        RuleHeartbeat hb = new RuleHeartbeat(100, 0.5, 0);
        hb.register("R-01", 10);
        for (int i = 0; i < 10; i++) {
            hb.record("R-01");
        }
        hb.rollWindow(150);
        assertTrue(hb.countsSnapshot().isEmpty());
        // 新窗口一条都没有 → 应当告警（这正是"规则突然不加载了"的样子）
        assertEquals(1, hb.rollWindow(300).size());
    }
}
