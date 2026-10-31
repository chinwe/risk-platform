package com.acme.risk.engine;

import java.util.Map;

/**
 * 特征来源。骨架里只有内存实现，生产实现应接 Redis/CH 并带健康度自评。
 * <p>健康度是降级状态机的唯一输入 —— 没有它，"特征服务悄悄变慢"和"今天没人攻击"无法区分。
 */
public interface FeatureProvider {

    FeatureSnapshot snapshot(Map<String, Object> event);

    /** 最近一分钟错误率，用于 D1 判定（> 5% 持续 30s）。 */
    default double errorRate() {
        return 0.0;
    }

    /** P99 延迟（毫秒），用于 D1 判定（> 50ms）。 */
    default long p99Millis() {
        return 0L;
    }
}
