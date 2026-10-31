package com.acme.risk.model;

/**
 * 动作分类。降级矩阵（§11.2）按这个分类而非按具体动作字符串查表，
 * 否则新增一个动作时必然有人忘记在降级矩阵里补一行，结果是该动作在降级期被静默放行。
 */
public enum RiskAction {
    /** 入口类：登录、MFA、令牌刷新 */
    ENTRY,
    /** 只读类：播放、列表、查询 */
    READ,
    /** 写类：配置、成员、布防 */
    WRITE,
    /** 敏感类：导出、跨租户、批量、分享创建 */
    SENSITIVE,
    /** 设备接入类 */
    DEVICE_ACCESS;

    /**
     * 按动作名分类。用"包含敏感词"而不是精确枚举，是因为动作名由各业务服务自己定义，
     * 精确匹配会漏；漏的方向是"把敏感动作误判成只读"，即降级期放行导出 —— 这个方向不可接受。
     */
    public static RiskAction classify(String action) {
        if (action == null || action.isBlank()) {
            return WRITE;
        }
        String a = action.toLowerCase();
        if (a.equals("auth.login") || a.equals("auth.mfa") || a.equals("auth.token.refresh")) {
            return ENTRY;
        }
        if (a.contains("export") || a.contains("batch") || a.contains("download")
                || a.contains("cross_tenant") || a.contains("share:create")
                || a.contains("bulk") || a.contains("dump")) {
            return SENSITIVE;
        }
        if (a.startsWith("device:provision") || a.startsWith("device:register")
                || a.startsWith("device:credential")) {
            return DEVICE_ACCESS;
        }
        if (a.contains(":play") || a.contains(":view") || a.contains(":list")
                || a.contains(":query") || a.contains(":get") || a.contains(":read")) {
            return READ;
        }
        return WRITE;
    }
}
