package com.acme.risk.api;

import java.util.Map;

/**
 * 决策请求（§7.1）。
 *
 * @param idempotencyKey 幂等键，10 分钟窗口。重复请求返回首次结论而不是重算 ——
 *                       重算会让攻击者用"重放 + 微调"两次拿到两个不同结论，从而观察抖动。
 * @param timeoutMs      调用方预算。超时按 504 处理并走降级，<b>不重试</b>（重试会放大拥塞）。
 */
public record DecideRequest(
        String requestId,
        String idempotencyKey,
        String subjectType,
        String subjectId,
        String tenantId,
        String action,
        String eventType,
        String sid,
        Map<String, Object> payload,
        long timeoutMs) {

    public static DecideRequest login(String requestId, String subjectId, String tenantId, String sid,
                                      String result, long now) {
        return new DecideRequest(requestId, requestId, "user", subjectId, tenantId, "auth.login",
                "auth.login", sid, Map.of("result", result, "ts", now), 200);
    }
}
