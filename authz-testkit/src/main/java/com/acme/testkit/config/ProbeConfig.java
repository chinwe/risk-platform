package com.acme.testkit.config;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * 探测配置：谁的身份、拿谁的资源、期望什么状态码。
 * <p>刻意把"两个账号、两套资源 ID"做成显式配置，而不是让工具自己猜：
 * 越权测试最容易做成"看起来跑了 200 个用例，其实全在用一个租户的数据"，结论全假阳性。
 */
public final class ProbeConfig {

    /** 同一类资源在两个租户下的 ID。own 属于 tokenA 的租户，other 属于 tokenB 的租户。 */
    public record IdPair(String own, String other) {
        public static IdPair of(String own, String other) {
            return new IdPair(own, other);
        }
    }

    private final String baseUrl;
    private final String tokenHeader;
    private final String tokenA;
    private final String tokenB;
    private final Map<String, IdPair> resources;
    private final String nonexistentId;
    private final String otherTenantMarker;
    private final Set<Integer> denyStatuses;
    private final int timeoutMs;

    private ProbeConfig(Builder b) {
        this.baseUrl = b.baseUrl;
        this.tokenHeader = b.tokenHeader;
        this.tokenA = b.tokenA;
        this.tokenB = b.tokenB;
        this.resources = Map.copyOf(b.resources);
        this.nonexistentId = b.nonexistentId;
        this.otherTenantMarker = b.otherTenantMarker;
        this.denyStatuses = Set.copyOf(b.denyStatuses);
        this.timeoutMs = b.timeoutMs;
    }

    public String baseUrl() {
        return baseUrl;
    }

    public String tokenHeader() {
        return tokenHeader;
    }

    public String tokenA() {
        return tokenA;
    }

    public String tokenB() {
        return tokenB;
    }

    public Map<String, IdPair> resources() {
        return resources;
    }

    public IdPair idFor(String pathVar) {
        return resources.get(pathVar);
    }

    public String nonexistentId() {
        return nonexistentId;
    }

    public String otherTenantMarker() {
        return otherTenantMarker;
    }

    public Set<Integer> denyStatuses() {
        return denyStatuses;
    }

    public int timeoutMs() {
        return timeoutMs;
    }

    public static Builder builder(String baseUrl) {
        return new Builder(baseUrl);
    }

    public static final class Builder {
        private final String baseUrl;
        private String tokenHeader = "Authorization";
        private String tokenA = "";
        private String tokenB = "";
        private final Map<String, IdPair> resources = new LinkedHashMap<>();
        private String nonexistentId = "nonexistent_00000000";
        private String otherTenantMarker = "";
        private Set<Integer> denyStatuses = Set.of(403, 404);
        private int timeoutMs = 5000;

        private Builder(String baseUrl) {
            this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        }

        public Builder tokenHeader(String h) {
            this.tokenHeader = h;
            return this;
        }

        public Builder tokens(String a, String b) {
            this.tokenA = a;
            this.tokenB = b;
            return this;
        }

        public Builder resource(String pathVar, String own, String other) {
            this.resources.put(pathVar, IdPair.of(own, other));
            return this;
        }

        public Builder nonexistentId(String id) {
            this.nonexistentId = id;
            return this;
        }

        public Builder otherTenantMarker(String marker) {
            this.otherTenantMarker = marker;
            return this;
        }

        public Builder denyStatuses(Integer... codes) {
            this.denyStatuses = Set.of(codes);
            return this;
        }

        public Builder timeoutMs(int ms) {
            this.timeoutMs = ms;
            return this;
        }

        public ProbeConfig build() {
            return new ProbeConfig(this);
        }
    }
}
