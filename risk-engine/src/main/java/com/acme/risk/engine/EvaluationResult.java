package com.acme.risk.engine;

import com.acme.risk.model.Effect;
import com.acme.risk.model.ReasonCategory;

import java.util.List;

/**
 * 聚合结果。
 *
 * @param truncated 总分超 100 被截断。记下来是因为截断意味着"多条中等规则叠加"，本身是个信号。
 */
public record EvaluationResult(
        Effect effect,
        int score,
        List<Hit> hits,
        List<Skip> skips,
        boolean truncated,
        ReasonCategory reasonCategory) {

    public boolean rejected() {
        return effect == Effect.REJECT;
    }
}
