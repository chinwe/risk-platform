package com.acme.risk.dsl;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * 编译后的规则集。
 * <p>排序是确定性的：priority 升序，同优先级按 id。不这样排，"同优先级"就成了实现细节，
 * 而短路的规则依赖顺序 —— 顺序不确定 = 同一事件在不同副本上得到不同决策。
 */
public record RuleSet(String version, List<CompiledRule> rules) {

    public RuleSet {
        List<CompiledRule> sorted = new ArrayList<>(rules);
        sorted.sort(Comparator.comparingInt(CompiledRule::priority).thenComparing(CompiledRule::id));
        rules = List.copyOf(sorted);
    }

    public static RuleSet of(String version, List<CompiledRule> rules) {
        return new RuleSet(version, rules);
    }

    /** 规则集指纹：所有规则语义哈希的顺序拼接，用于"两次发布是否真的变了"。 */
    public String fingerprint() {
        StringBuilder sb = new StringBuilder();
        rules.forEach(r -> sb.append(r.ruleHash()));
        return RuleLoader.sha256(sb.toString());
    }

    public List<CompiledRule> ordered() {
        return rules;
    }

    public int size() {
        return rules.size();
    }
}
