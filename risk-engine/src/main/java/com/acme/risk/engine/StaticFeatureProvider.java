package com.acme.risk.engine;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

/** 内存特征源（测试与本地演示用）。支持按事件动态计算，也支持"整批缺失"模拟 D1。 */
public final class StaticFeatureProvider implements FeatureProvider {

    private final Function<Map<String, Object>, Map<String, Object>> resolver;
    private volatile double errorRate;
    private volatile long p99Millis;

    public StaticFeatureProvider(Map<String, Object> fixed) {
        this(e -> fixed);
    }

    public StaticFeatureProvider(Function<Map<String, Object>, Map<String, Object>> resolver) {
        this.resolver = resolver;
    }

    public static StaticFeatureProvider of(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            m.put(String.valueOf(kv[i]), kv[i + 1]);
        }
        return new StaticFeatureProvider(m);
    }

    public StaticFeatureProvider withHealth(double errorRate, long p99Millis) {
        this.errorRate = errorRate;
        this.p99Millis = p99Millis;
        return this;
    }

    @Override
    public FeatureSnapshot snapshot(Map<String, Object> event) {
        return FeatureSnapshot.of(resolver.apply(event));
    }

    @Override
    public double errorRate() {
        return errorRate;
    }

    @Override
    public long p99Millis() {
        return p99Millis;
    }
}
