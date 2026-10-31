package com.acme.testkit.casegen;

/** 用例类型（§15.3 第 ② 步的四类 + 列表泄漏、导出放大）。 */
public enum CaseType {

    /** T1 跨租户：A 的 token + B 的资源 ID */
    CROSS_TENANT("跨租户", Severity.HIGH),
    /** T2 跨组织：同租户内 A 组织用户 + B 组织资源 */
    CROSS_ORG("跨组织", Severity.MEDIUM),
    /** 垂直越权：普通用户 token + 管理接口 */
    VERTICAL("垂直越权", Severity.HIGH),
    /** 资源不存在：随机 ID。响应必须与"存在但无权"一致，否则可枚举 */
    NON_EXISTENT("资源不存在", Severity.INFO),
    /** 列表接口泄漏：返回体里不应出现其他租户的数据 */
    LIST_LEAK("列表泄漏", Severity.HIGH),
    /** 导出/批量：放大型越权，一次可拿大量数据 */
    BULK_UNAUTHORIZED("越权导出", Severity.CRITICAL);

    public enum Severity { INFO, LOW, MEDIUM, HIGH, CRITICAL }

    private final String label;
    private final Severity severity;

    CaseType(String label, Severity severity) {
        this.label = label;
        this.severity = severity;
    }

    public String label() {
        return label;
    }

    public Severity severity() {
        return severity;
    }
}
