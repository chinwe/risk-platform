package com.acme.risk.dsl;

import com.acme.risk.model.Effect;
import com.acme.risk.model.ReasonCategory;

import java.util.List;
import java.util.Map;

/**
 * 规则声明（YAML 的 Java 映射，§6.2）。
 * <p>刻意保留 {@code raw}：规则的指纹（ruleHash）必须基于原始 YAML 树而不是反序列化后的对象，
 * 否则改一个注释、调一个字段顺序都会改变指纹，导致"规则没变但版本变了"，回放对比失去意义。
 *
 * @param onMissing 缺特征时的显式策略：null（默认跳过）/ "challenge"（高敏场景）。没有这个开关，
 *                  实现者会自己拿主意，而默认写法通常是"当 0 处理"——导出场景下这就是漏放。
 * @param jitter    阈值是否参与 ±5% 稳定抖动。开启后表达式里的阈值比较必须用 jgte/jgt/jlte/jlt。
 */
public record RuleSpec(
        String id,
        String name,
        int version,
        String status,
        String owner,
        List<String> threats,
        String desc,
        String whenEvent,
        String whenFilter,
        List<String> features,
        String expr,
        int priority,
        int score,
        Effect decision,
        boolean shortCircuit,
        List<Map<String, Object>> actions,
        boolean minDenominatorCheck,
        int evidenceRequired,
        String onMissing,
        ReasonCategory category,
        boolean jitter,
        boolean allowLiterals,
        List<TestCase> tests,
        Map<String, Object> raw) {

    /** 规则自带用例。kind ∈ hit / miss / boundary / real。active 规则至少要有 hit + miss + boundary。 */
    public record TestCase(String name, String kind, Map<String, Object> given, String expect) {}

    public boolean active() {
        return "active".equals(status);
    }

    public boolean shadow() {
        return "shadow".equals(status);
    }
}
