package com.acme.risk.degrade;

/** 降级三态（§11.1）。NORMAL / D1（特征降级）/ D2（引擎不可用）。 */
public enum DegradeState {
    NORMAL,
    D1,
    D2;

    public boolean degraded() {
        return this != NORMAL;
    }
}
