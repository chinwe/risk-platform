package com.acme.risk.model;

import com.acme.risk.util.Json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 对外响应体（§7.1）。字段用<b>白名单</b>序列化，不是"排除敏感字段"。
 * <p>这个方向很重要：黑名单式的 "排除 score" 在新增字段时会默认暴露，
 * 而白名单在新增字段时默认不暴露——两种写法的失效方向相反，一种泄露，一种只是少给。
 */
public record DecisionView(
        String decisionId,
        Effect effect,
        ReasonCategory reasonCategory,
        int ttlSec,
        Challenge challenge,
        List<String> obligations,
        boolean degraded,
        String evaluatedAt) {

    /** 挑战凭证。前端据此渲染，不需要知道任何规则信息。 */
    public record Challenge(String type, String method) {}

    /** 线上传输的字段集合。新增字段必须改这里，因此不会"不小心"多给。 */
    public Map<String, Object> toWire() {
        Map<String, Object> w = new LinkedHashMap<>();
        w.put("decisionId", decisionId);
        w.put("effect", effect == null ? Effect.PASS.name() : effect.name());
        w.put("reasonCategory", reasonCategory == null ? ReasonCategory.POLICY.name() : reasonCategory.name());
        w.put("ttlSec", ttlSec);
        if (challenge != null) {
            Map<String, Object> c = new LinkedHashMap<>();
            c.put("type", challenge.type());
            if (challenge.method() != null) {
                c.put("method", challenge.method());
            }
            w.put("challenge", c);
        }
        w.put("obligations", obligations == null ? List.of() : new ArrayList<>(obligations));
        w.put("degraded", degraded);
        w.put("evaluatedAt", evaluatedAt);
        return w;
    }

    public String toJson() {
        return Json.write(toWire());
    }
}
