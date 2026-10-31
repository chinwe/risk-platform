package com.acme.risk.model;

/**
 * 对外暴露的唯一风险解释维度（§7.1）。
 * <p>刻意只有 5 个枚举值：够前端写文案，不足以反推规则。
 * 增加枚举值等于扩大信息面，必须走契约变更评审。
 */
public enum ReasonCategory {
    CREDENTIAL_RISK,
    DEVICE_RISK,
    VOLUME_RISK,
    GEO_RISK,
    POLICY
}
