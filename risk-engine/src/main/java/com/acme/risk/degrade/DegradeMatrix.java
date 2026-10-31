package com.acme.risk.degrade;

import com.acme.risk.model.RiskAction;

/**
 * 降级矩阵（§11.2）。按<b>动作分类</b>查表，不按具体动作名 —— 新增动作忘了补表的后果是降级期放行，
 * 而这个方向不可接受。
 * <p>最需要解释的一行是 ENTRY 在 D2 仍放行：登录的第二道闸是 MFA，MFA 不依赖风控。
 * 如果风控一挂就禁止登录，攻击者只要打挂风控就能让全平台下线（AT1-4.1 的极端形态）——
 * 那比被攻击更严重。
 */
public final class DegradeMatrix {

    /**
     * @param failClosed  是否直接拒绝
     * @param forceMfa    是否强制 MFA（放行但加摩擦）
     * @param needAudit   是否强制全量审计（降级期的行为必须可事后追溯）
     */
    public record Verdict(boolean failClosed, boolean forceMfa, boolean needAudit, String reason) {

        public static Verdict allow() {
            return new Verdict(false, false, false, "normal");
        }

        public boolean allowed() {
            return !failClosed;
        }
    }

    private DegradeMatrix() {}

    public static Verdict verdict(RiskAction action, DegradeState state) {
        if (state == DegradeState.NORMAL) {
            return Verdict.allow();
        }
        boolean d2 = state == DegradeState.D2;
        return switch (action) {
            // 入口类：放行 + 强制 MFA + 全量审计
            case ENTRY -> new Verdict(false, true, true,
                    d2 ? "D2: 登录放行但强制 MFA（风控不是安全底线，MFA 才是）"
                       : "D1: 登录放行 + 强制 MFA");
            // 只读类：可用性优先（7×24 场景），但全量审计
            case READ -> new Verdict(false, false, true,
                    d2 ? "D2: 只读放行 + 全量审计" : "D1: 只读放行 + 全量审计");
            // 写类：后果不可逆
            case WRITE -> new Verdict(true, false, true,
                    "写操作在降级期 fail-closed：配置错误的影响不可逆");
            // 敏感类：数据外带风险
            case SENSITIVE -> new Verdict(true, false, true,
                    "导出/跨租户/批量/分享在降级期 fail-closed：这是唯一不能「先放后审」的一类");
            // 设备接入：已在线设备保持，新接入拒绝
            case DEVICE_ACCESS -> d2
                    ? new Verdict(true, false, true, "D2: 新设备接入拒绝")
                    : new Verdict(false, false, true, "D1: 设备接入放行 + 增强审计");
        };
    }
}
