package com.acme.risk.store;

import com.acme.risk.engine.EvalInput;
import com.acme.risk.engine.EvaluationResult;
import com.acme.risk.engine.FeatureSnapshot;
import com.acme.risk.engine.RuleEngine;
import com.acme.risk.model.Decision;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 决策回放（§9.7，ADR-R1）。这是"能否在 5 分钟内定位一次误判"的分水岭。
 * <p>回放能成立的前提在别处已经付过代价：<b>决策必须是纯函数</b>。
 * 只要有任何一个特征来自"当前状态"而不是"快照"，回放就不可能一致，
 * 而这恰恰是大多数风控系统"看起来能回放、实际对不上"的根因。
 */
public final class ReplayService {

    public record ReplayResult(boolean consistent, String replayRuleSetVersion,
                               EvaluationResult replayed, List<String> diffs) {}

    private final RuleEngine engine;

    public ReplayService(RuleEngine engine) {
        this.engine = engine;
    }

    @SuppressWarnings("unchecked")
    public ReplayResult replay(Decision d) {
        Map<String, Object> payload = (Map<String, Object>) d.eventSnapshot().getOrDefault("payload", Map.of());
        String sid = String.valueOf(d.eventSnapshot().getOrDefault("sid", ""));

        EvalInput in = new EvalInput(d.eventType(), payload, Map.of(), sid,
                d.subject().tenantId(), d.subject().id(),
                FeatureSnapshot.of(d.featureSnapshot()), d.decidedAtMillis());

        EvaluationResult r = engine.evaluate(in);
        List<String> diffs = new ArrayList<>();
        if (r.effect() != d.result().effect()) {
            diffs.add("effect: " + d.result().effect() + " -> " + r.effect());
        }
        if (r.score() != d.result().score()) {
            diffs.add("score: " + d.result().score() + " -> " + r.score());
        }
        List<String> before = d.result().hits().stream().map(h -> h.ruleId()).toList();
        List<String> after = r.hits().stream().map(h -> h.ruleId()).toList();
        if (!before.equals(after)) {
            diffs.add("hits: " + before + " -> " + after);
        }
        boolean sameRuleSet = engine.ruleSet().version().equals(d.ruleSetVersion());
        if (!sameRuleSet) {
            diffs.add("规则集版本不同：" + d.ruleSetVersion() + " -> " + engine.ruleSet().version()
                    + "（差异可能来自规则变更而非引擎缺陷）");
        }
        return new ReplayResult(diffs.isEmpty(), engine.ruleSet().version(), r, List.copyOf(diffs));
    }
}
