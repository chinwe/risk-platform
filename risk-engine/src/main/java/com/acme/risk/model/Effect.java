package com.acme.risk.model;

/**
 * 决策效果。强度递增，聚合时取最强。
 * <p>顺序不是随意排的：PASS &lt; CHALLENGE &lt; REVIEW &lt; REJECT。
 * "REVIEW" 比 "CHALLENGE" 重，因为 REVIEW 意味着要人工介入（挂起 24h），
 * 而不是让用户点一下滑块就继续。
 */
public enum Effect {
    PASS(0),
    CHALLENGE(1),
    REVIEW(2),
    REJECT(3);

    private final int strength;

    Effect(int strength) {
        this.strength = strength;
    }

    public int strength() {
        return strength;
    }

    public boolean atLeast(Effect other) {
        return this.strength >= other.strength;
    }

    public static Effect strongest(Effect a, Effect b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return a.strength >= b.strength ? a : b;
    }
}
