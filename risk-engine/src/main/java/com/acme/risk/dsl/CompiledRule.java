package com.acme.risk.dsl;

import com.acme.risk.expr.SafeExpressions;

/** 编译产物：规则声明 + 已编译表达式 + 语义指纹。 */
public record CompiledRule(
        RuleSpec spec,
        SafeExpressions.Compiled expr,
        SafeExpressions.Compiled filter,
        String ruleHash) {

    public String id() {
        return spec.id();
    }

    public int priority() {
        return spec.priority();
    }
}
