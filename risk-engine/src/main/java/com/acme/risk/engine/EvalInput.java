package com.acme.risk.engine;

import java.util.Map;

/**
 * 一次求值的完整输入。刻意做成不可变值对象：决策必须是"输入的函数"（ADR-R1），
 * 任何可变输入都会让回放不可能 100% 一致。
 *
 * @param sid        会话 ID。抖动按它散列，所以它必须来自会话而不是请求（否则每次请求一个值 = 随机抖动）。
 * @param nowMillis  决策时刻。now() 与时间类特征都以它为基准。
 */
public record EvalInput(
        String eventType,
        Map<String, Object> payload,
        Map<String, Object> context,
        String sid,
        String tenantId,
        String subjectId,
        FeatureSnapshot features,
        long nowMillis) {

    public static EvalInput of(String eventType, String sid, String tenantId, String subjectId,
                               Map<String, Object> payload, FeatureSnapshot features, long nowMillis) {
        return new EvalInput(eventType, payload == null ? Map.of() : payload, Map.of(),
                sid, tenantId, subjectId, features, nowMillis);
    }
}
