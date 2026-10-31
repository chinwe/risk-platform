package com.acme.risk.model;

/** 决策主体。tenantId 必填：风控的所有基线都按租户隔离，缺租户的决策无法解释也无法回放。 */
public record Subject(String type, String id, String tenantId) {

    public Subject {
        if (type == null || type.isBlank()) {
            throw new IllegalArgumentException("subject.type required");
        }
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("subject.id required");
        }
        if (tenantId == null || tenantId.isBlank()) {
            throw new IllegalArgumentException("subject.tenantId required");
        }
    }

    public static Subject user(String id, String tenantId) {
        return new Subject("user", id, tenantId);
    }
}
