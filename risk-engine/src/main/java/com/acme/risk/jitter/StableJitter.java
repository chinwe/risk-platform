package com.acme.risk.jitter;

import java.util.Objects;

/**
 * 阈值抖动（§6.4.2，控制点 C-02）。
 * <p>核心不是"抖动"，是"<b>按 sid 稳定</b>抖动"：
 * <ul>
 *   <li>每次随机 → 同一正常用户在挑战/通过之间反复横跳，体验崩塌；</li>
 *   <li>不抖动 → 攻击者拿一个账号二分几次就能标定阈值，之后卡在阈值下沿，规则彻底失效；</li>
 *   <li>按 sid 稳定 → 不同用户阈值略有差异，同一用户始终一致。要标定，必须用大量账号统计分布。</li>
 * </ul>
 * 哈希必须是确定性的：String.hashCode 由规范定义，Objects.hash 也由规范定义，
 * 因此不同 JVM、不同节点算出的抖动因子一致——否则同一个会话打到不同副本会看到不同阈值，
 * 等于把"稳定抖动"退化成"随机抖动"。
 */
public final class StableJitter {

    private final double pct;

    public StableJitter(double pct) {
        if (pct < 0 || pct > 0.5) {
            throw new IllegalArgumentException("jitter pct must be within [0, 0.5]");
        }
        this.pct = pct;
    }

    public static StableJitter standard() {
        return new StableJitter(0.05);
    }

    /** [-100, 100] 的稳定桶号。 */
    public int bucket(String sid, String ruleId) {
        return Math.floorMod(Objects.hash(sid == null ? "" : sid, ruleId == null ? "" : ruleId), 201) - 100;
    }

    /** 抖动因子 ∈ [1-pct, 1+pct]。 */
    public double factor(String sid, String ruleId) {
        return 1.0 + (bucket(sid, ruleId) / 100.0) * pct;
    }

    public double effectiveThreshold(double base, String sid, String ruleId) {
        return base * factor(sid, ruleId);
    }

    public double pct() {
        return pct;
    }
}
