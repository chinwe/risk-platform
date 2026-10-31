package com.acme.risk.degrade;

/**
 * 降级状态机（§11.1、§11.3）。
 * <p>与 AuthZ 的降级共用同一套状态语义 —— 不是省代码，是为了避免"两个降级系统互相不知道"：
 * 真实场景是 AuthZ 在只读宽限、风控也在 D1，两者叠加才是真正危险的时候，
 * 共享状态机才能让"双重降级"自动升级为"敏感动作全禁"。
 * <p>这里实现的是<b>时间窗判定</b>：进入条件是"持续 N 毫秒不健康"，退出条件是"持续 M 毫秒健康"。
 * 没有持续判定，一次抖动就会来回横跳，前端横幅会闪。
 */
public final class DegradeStateMachine {

    /**
     * @param d2MaxMillis D2 硬上限（默认 30 分钟）。到点不恢复说明是持续性故障，
     *                    此时不能再靠"降级放行"维持业务，必须触发更高级的决策。
     */
    public record Policy(double errorRateThreshold, long p99ThresholdMs, long enterHoldMs,
                         long recoverHoldMs, long d1ToD2Ms, long d2MaxMillis) {

        public static Policy standard() {
            return new Policy(0.05, 50, 30_000, 120_000, 600_000, 30 * 60_000L);
        }

        public static Policy fastForTest() {
            return new Policy(0.05, 50, 10, 20, 50, 200);
        }
    }

    private final Policy policy;
    private DegradeState state = DegradeState.NORMAL;
    private long since;
    private long unhealthySince = -1;
    private long healthySince = -1;
    private boolean hardCapEscalated;

    public DegradeStateMachine(Policy policy) {
        this.policy = policy;
        this.since = 0;
    }

    /**
     * 输入一次健康信号。
     *
     * @param deciderAvailable 决策服务是否可用（不可用直接 D2）
     */
    public synchronized DegradeState onSignal(boolean deciderAvailable, double errorRate, long p99Millis, long now) {
        boolean healthy = deciderAvailable
                && errorRate <= policy.errorRateThreshold()
                && p99Millis <= policy.p99ThresholdMs();

        if (healthy) {
            healthySince = healthySince < 0 ? now : healthySince;
            unhealthySince = -1;
        } else {
            unhealthySince = unhealthySince < 0 ? now : unhealthySince;
            healthySince = -1;
        }

        switch (state) {
            case NORMAL -> {
                if (!deciderAvailable) {
                    transition(DegradeState.D2, now);
                } else if (!healthy && now - unhealthySince >= policy.enterHoldMs()) {
                    transition(DegradeState.D1, now);
                }
            }
            case D1 -> {
                if (!deciderAvailable) {
                    transition(DegradeState.D2, now);
                } else if (healthy && now - healthySince >= policy.recoverHoldMs()) {
                    transition(DegradeState.NORMAL, now);
                } else if (!healthy && now - since >= policy.d1ToD2Ms()) {
                    transition(DegradeState.D2, now);
                }
            }
            case D2 -> {
                if (healthy && now - healthySince >= policy.recoverHoldMs()) {
                    transition(DegradeState.D1, now);
                }
            }
        }

        if (state == DegradeState.D2 && now - since > policy.d2MaxMillis()) {
            hardCapEscalated = true;
        }
        return state;
    }

    private void transition(DegradeState next, long now) {
        if (next == state) {
            return;
        }
        this.state = next;
        this.since = now;
        this.hardCapEscalated = false;
    }

    public synchronized DegradeState state() {
        return state;
    }

    public synchronized long since() {
        return since;
    }

    public synchronized boolean hardCapEscalated() {
        return hardCapEscalated;
    }

    /** 演练开关：三态必须可手动切换，否则"降级路径"从来没被真实执行过。 */
    public synchronized void force(DegradeState target, long now) {
        transition(target, now);
    }

    public DegradeMatrix.Verdict verdictFor(String action, long now) {
        DegradeMatrix.Verdict v = DegradeMatrix.verdict(com.acme.risk.model.RiskAction.classify(action), state);
        if (hardCapEscalated() && v.allowed() && !v.forceMfa()) {
            return new DegradeMatrix.Verdict(v.failClosed(), v.forceMfa(), true,
                    v.reason() + "；D2 已超硬上限，审计等级提升");
        }
        return v;
    }
}
