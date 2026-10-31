package com.acme.testkit.scan;

import java.util.List;

/**
 * 一个"资源类接口"的静态描述（扫描产物，不是运行时反射）。
 *
 * @param pathVars   路径变量名，如 cameraId / orgId。空表示列表型接口。
 * @param kind       由路径关键词推断的接口类别，决定用例严重级别
 * @param sourceLine 源码行号——报告里必须能点回源码，否则开发不会修
 */
public record EndpointSpec(
        String httpMethod,
        String fullPath,
        List<String> pathVars,
        String controller,
        String methodName,
        String sourceFile,
        int sourceLine,
        Kind kind) {

    public enum Kind {
        /** 单资源详情：{id} 型 */
        DETAIL,
        /** 列表：越权最隐蔽（返回了别人的数据但前端不展示） */
        LIST,
        /** 导出/下载：放大型越权，一次可拿大量数据 */
        EXPORT,
        /** 批量操作：一次可改多条 */
        BATCH,
        /** 分享链接：外扩型越权 */
        SHARE
    }

    public String display() {
        return httpMethod + " " + fullPath;
    }

    public boolean hasVars() {
        return !pathVars.isEmpty();
    }
}
