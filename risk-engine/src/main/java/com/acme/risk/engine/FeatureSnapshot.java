package com.acme.risk.engine;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 特征快照。
 * <p>把"缺失"和"值为 0"分开是这份设计的底线之一：缺失走规则跳过，0 走正常判定。
 * 混为一谈的后果是"新用户第一次发短信 → 验证成功率 0 → 判定只发不验 → 误杀全量新用户"。
 * 所以这里用 {@code null} 表示缺失，且 {@link #has} 与 {@link #get} 严格区分。
 */
public final class FeatureSnapshot {

    private final Map<String, Object> values;

    private FeatureSnapshot(Map<String, Object> values) {
        this.values = Map.copyOf(values);
    }

    public static FeatureSnapshot of(Map<String, Object> values) {
        Map<String, Object> v = new LinkedHashMap<>();
        values.forEach((k, val) -> {
            if (val != null) {
                v.put(k, val);
            }
        });
        return new FeatureSnapshot(v);
    }

    public static FeatureSnapshot empty() {
        return new FeatureSnapshot(Map.of());
    }

    public boolean has(String key) {
        return values.get(key) != null;
    }

    public Object get(String key) {
        return values.get(key);
    }

    public boolean allPresent(Collection<String> keys) {
        for (String k : keys) {
            if (!has(k)) {
                return false;
            }
        }
        return true;
    }

    public List<String> missingOf(Collection<String> keys) {
        return keys.stream().filter(k -> !has(k)).toList();
    }

    public Set<String> keys() {
        return values.keySet();
    }

    public Map<String, Object> asMap() {
        return values;
    }
}
