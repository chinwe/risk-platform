package com.acme.risk.engine;

import java.util.List;

/**
 * 一次跳过。§7.2 把它放进决策对象是刻意的：
 * <b>"为什么没拦"比"为什么拦了"更难查</b>。没有 skips，排查只能靠猜。
 */
public record Skip(String ruleId, Reason reason, List<String> missing) {

    public enum Reason {
        /** when.event / when.filter 不匹配，这条规则与本次事件无关 */
        WHEN_NOT_MATCHED,
        /** 表达式为 false —— 全量记录，用于"阈值降一点会多拦多少"的调优计算 */
        EXPR_FALSE,
        /** 缺特征，规则跳过（不是当 0 处理） */
        FEATURE_MISSING,
        /** 表达式求值异常/超时，规则本次熔断 */
        BUDGET_EXCEEDED,
        /** 规则不在 active 状态 */
        NOT_ACTIVE,
        /** shadow：全量计算但不生效 */
        SHADOW,
        /** gray：租户不在灰度范围 */
        GRAY_EXCLUDED,
        /** suspended：临时放宽期 */
        SUSPENDED,
        /** 命中白名单，只跳过被点名的那几条规则 */
        WHITELIST_SKIP
    }

    public static Skip of(String ruleId, Reason reason) {
        return new Skip(ruleId, reason, List.of());
    }
}
