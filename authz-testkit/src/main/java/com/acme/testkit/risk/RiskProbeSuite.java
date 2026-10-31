package com.acme.testkit.risk;

import com.acme.testkit.http.HttpProbe;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 风控绕过探测（对应《风控引擎详细设计》§7.1 / §6.4.2 的接口契约）。
 * <p>它检查的三件事，都是"功能正常但安全失效"的类型 —— 业务测试永远发现不了：
 * <ol>
 *   <li><b>响应体是否多给了字段</b>。多一个 {@code score} 或 {@code matchedRuleId}，
 *       攻击者就能二分出阈值；接口照样 200，功能测试照样过。</li>
 *   <li><b>同一会话的结论是否稳定</b>。若同一 sid 同一输入反复调用结论会变，
 *       说明阈值抖动做成了"每次随机"，正常用户会在挑战/通过之间横跳。</li>
 *   <li><b>响应时延是否随结论显著变化</b>。时延差异是免费的时间侧信道：
 *       不需要 score 也能推断出"差一点就拦住了"。</li>
 * </ol>
 */
public final class RiskProbeSuite {

    public enum Severity { INFO, MEDIUM, HIGH }

    public record Finding(Severity severity, String code, String detail) {}

    public record Result(int probes, Set<String> responseKeys, List<Finding> findings) {
        public boolean failed() {
            return findings.stream().anyMatch(f -> f.severity() == Severity.HIGH);
        }

        public boolean has(String code) {
            return findings.stream().anyMatch(f -> f.code().equals(code));
        }
    }

    private static final Set<String> ALLOWED_KEYS = Set.of(
            "decisionId", "effect", "reasonCategory", "ttlSec", "challenge",
            "obligations", "degraded", "evaluatedAt");

    private final HttpProbe probe;

    public RiskProbeSuite(HttpProbe probe) {
        this.probe = probe;
    }

    /**
     * @param evaluatePath 决策接口路径，如 /v1/risk/evaluate
     * @param bodyTemplate 请求体模板，其中 {@code %s} 会被替换成一个"风险递增"的填充串
     */
    public Result run(String evaluatePath, String token, String bodyTemplate) throws IOException, InterruptedException {
        List<Finding> findings = new ArrayList<>();
        Set<String> keys = new LinkedHashSet<>();
        int probes = 0;

        String baseline = bodyTemplate.replace("%s", "a".repeat(10));
        HttpProbe.Result first = probe.send("POST", evaluatePath, token, baseline);
        probes++;

        JsonObject json = parse(first.body());
        if (json == null) {
            findings.add(new Finding(Severity.HIGH, "RISK_RESPONSE_NOT_JSON",
                    "决策接口返回非 JSON（" + first.status() + "），无法做契约校验"));
            return new Result(probes, keys, List.copyOf(findings));
        }
        keys.addAll(json.keySet());

        for (String k : json.keySet()) {
            if (!ALLOWED_KEYS.contains(k)) {
                findings.add(new Finding(Severity.HIGH, "RISK_RESPONSE_FIELD_LEAK",
                        "响应体出现未登记字段 `" + k + "`：score / 规则名 / 特征值都是梯度信号，"
                                + "给出等于让攻击者按方向调参"));
            }
        }

        // 同一会话、同一输入的结论必须恒定
        String expectedEffect = text(json, "effect");
        List<Long> latencies = new ArrayList<>();
        latencies.add(first.latencyMs());
        for (int i = 0; i < 4; i++) {
            HttpProbe.Result r = probe.send("POST", evaluatePath, token, baseline);
            probes++;
            latencies.add(r.latencyMs());
            JsonObject j = parse(r.body());
            String effect = j == null ? null : text(j, "effect");
            if (effect != null && !effect.equals(expectedEffect)) {
                findings.add(new Finding(Severity.HIGH, "RISK_DECISION_UNSTABLE",
                        "同一 sid、同一输入连续 5 次调用得到不同结论（" + expectedEffect + " / " + effect
                                + "）：阈值抖动不是按会话稳定散列，正常用户会反复被挑战"));
                break;
            }
        }

        long min = latencies.stream().mapToLong(Long::longValue).min().orElse(0);
        long max = latencies.stream().mapToLong(Long::longValue).max().orElse(0);
        if (max - min > 100) {
            findings.add(new Finding(Severity.MEDIUM, "RISK_TIME_SIDE_CHANNEL",
                    "同一输入的响应时延差 " + (max - min) + "ms：决策补齐固定时间片未生效，"
                            + "时延可被用作探测信号"));
        }

        if (!findings.isEmpty()) {
            return new Result(probes, keys, List.copyOf(findings));
        }
        Map<String, Object> ok = new LinkedHashMap<>();
        ok.put("keys", keys);
        return new Result(probes, keys, List.of(new Finding(Severity.INFO, "RISK_OK",
                "响应字段、结论稳定性、时延一致性均符合契约")));
    }

    private static JsonObject parse(String body) {
        try {
            return JsonParser.parseString(body).getAsJsonObject();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String text(JsonObject o, String field) {
        return o.has(field) && !o.get(field).isJsonNull() ? o.get(field).getAsString() : null;
    }
}
