package com.acme.risk.heartbeat;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/**
 * 规则心跳（§9.6）。这是整份设计里我认为最容易被砍掉、但最不能砍的一个机制。
 * <p>风控最危险的状态不是"报错"，是<b>静默失效</b>：规则少加载了一半、特征返 null 被当 0、
 * 规则集发布回滚错了版本 —— 这些在监控上跟"今天没人攻击"长得一模一样。
 * <p>做法很土但有效：每条高价值规则配一个预期命中基线，窗口结束时命中数跌破基线 50% 就告警。
 * 基线必须来自 ≥ 14 天真实数据，否则第一次大促就会误报一片。
 */
public final class RuleHeartbeat {

    public record Alert(String ruleId, long expected, long actual, double ratio, long windowEnd) {
        public String describe() {
            return String.format("规则 %s 命中数异常：期望 %d，实际 %d（%.0f%%），窗口结束 %d",
                    ruleId, expected, actual, ratio * 100, windowEnd);
        }
    }

    private final long windowMillis;
    private final double floorRatio;
    private final Map<String, Long> expectedPerWindow = new ConcurrentHashMap<>();
    private final Map<String, LongAdder> counts = new ConcurrentHashMap<>();
    private volatile long windowStart;
    private volatile long lastWindowEnd;

    public RuleHeartbeat(long windowMillis, double floorRatio, long now) {
        this.windowMillis = windowMillis;
        this.floorRatio = floorRatio;
        this.windowStart = now;
        this.lastWindowEnd = now;
    }

    public static RuleHeartbeat standard(long now) {
        return new RuleHeartbeat(30 * 60_000L, 0.5, now);
    }

    public void register(String ruleId, long expectedPerWindow) {
        this.expectedPerWindow.put(ruleId, expectedPerWindow);
    }

    public void record(String ruleId) {
        counts.computeIfAbsent(ruleId, k -> new LongAdder()).increment();
    }

    /** 到窗口结束时评估并滚动。返回本轮告警（空表示正常）。 */
    public synchronized List<Alert> rollWindow(long now) {
        List<Alert> alerts = new ArrayList<>();
        if (now - windowStart < windowMillis) {
            return alerts;
        }
        for (Map.Entry<String, Long> e : expectedPerWindow.entrySet()) {
            String ruleId = e.getKey();
            long expected = e.getValue();
            if (expected <= 0) {
                continue;
            }
            LongAdder a = counts.get(ruleId);
            long actual = a == null ? 0 : a.sum();
            double ratio = (double) actual / expected;
            if (ratio < floorRatio) {
                alerts.add(new Alert(ruleId, expected, actual, ratio, now));
            }
        }
        counts.clear();
        lastWindowEnd = windowStart + windowMillis;
        windowStart = now;
        return alerts;
    }

    public Map<String, Long> countsSnapshot() {
        Map<String, Long> m = new LinkedHashMap<>();
        counts.forEach((k, v) -> m.put(k, v.sum()));
        return m;
    }

    public long lastWindowEnd() {
        return lastWindowEnd;
    }
}
