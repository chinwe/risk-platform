package com.acme.risk.model;

import com.acme.risk.engine.EvaluationResult;

import java.util.Map;

/**
 * 决策完整对象（§7.2）：只存在于服务端，通过 decisionId 索引。
 * <p>包含 score / hits / featureSnapshot —— 这些字段本身不是秘密，
 * 秘密在于"不能给到调用方"。客户端能拿到 score 就等于拿到了梯度信号。
 *
 * @param featureSnapshot  命中时刻的特征全量
 * @param eventSnapshot    事件原文（含 payload），用于重建求值输入
 * @param decidedAtMillis  决策时刻。<b>必须存数值</b>：now() 取的是它，回放要用同一个值，
 *                         否则时间类规则的回放结果必然不一致，回放工具就成了摆设。
 */
public record Decision(
        String decisionId,
        String requestId,
        Subject subject,
        String action,
        String eventType,
        EvaluationResult result,
        String ruleSetVersion,
        String engineVersion,
        Map<String, Object> featureSnapshot,
        Map<String, Object> eventSnapshot,
        boolean degraded,
        String degradeState,
        long latencyMs,
        long decidedAtMillis,
        String evaluatedAt) {

    public Effect effect() {
        return result.effect();
    }
}
