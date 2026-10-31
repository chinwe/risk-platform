package com.acme.testkit.casegen;

import com.acme.testkit.scan.EndpointSpec;

/**
 * 一条可执行用例。
 *
 * @param asTokenB true 表示用 tokenB 发请求（用于"两个租户互打"的双向验证）
 */
public record TestCase(
        String id,
        EndpointSpec endpoint,
        CaseType type,
        String httpMethod,
        String path,
        String tokenRole,
        String expectation,
        String body) {

    public static TestCase of(String id, EndpointSpec ep, CaseType type, String path,
                              String tokenRole, String expectation) {
        return new TestCase(id, ep, type, ep.httpMethod(), path, tokenRole, expectation, null);
    }

    public TestCase withBody(String b) {
        return new TestCase(id, endpoint, type, httpMethod, path, tokenRole, expectation, b);
    }

    public String display() {
        return id + " [" + type.label() + "] " + httpMethod + " " + path;
    }
}
