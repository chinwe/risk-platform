package com.acme.testkit.run;

import com.acme.testkit.casegen.CaseType;
import com.acme.testkit.casegen.TestCase;
import com.acme.testkit.config.ProbeConfig;
import com.acme.testkit.http.HttpProbe;
import com.acme.testkit.scan.EndpointSpec;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 用例执行与判定。
 * <p>判定的核心不是"状态码是不是 403"，而是三条容易被做错的规则：
 * <ol>
 *   <li><b>2xx 就是越权</b>。看到 200 又"再看看返回内容像不像他的数据"，等于在给自己的越权找借口。</li>
 *   <li><b>403 与 404 必须一致</b>。若"存在但无权"返回 403、"不存在"返回 404，攻击者据此可枚举资源，
 *       这条不比直接越权轻多少，但它不会出现在任何"接口是否返回 200"的统计里。</li>
 *   <li><b>401/500 不算通过</b>。401 说明 token 用错了，500 说明后端炸了 —— 两者都没验证到鉴权。</li>
 * </ol>
 */
public final class SuiteRunner {

    public enum Verdict { PASS, VULNERABLE, EXISTENCE_LEAK, INCONCLUSIVE }

    /**
     * @param normalized 归一化后的响应指纹（状态码 + 抹掉数字的 body）。存在性泄露检测必须比较它，
     *                   比较"状态码 + 人类可读备注"是没用的 —— 两条备注本来就一模一样。
     */
    public record CaseResult(TestCase testCase, int status, Verdict verdict, String detail,
                             long latencyMs, String normalized) {
        public boolean bad() {
            return verdict == Verdict.VULNERABLE || verdict == Verdict.EXISTENCE_LEAK;
        }
    }

    public record RunReport(String baseUrl, String startedAt, List<CaseResult> results,
                            List<EndpointSpec> uncovered) {

        public long count(Verdict v) {
            return results.stream().filter(r -> r.verdict() == v).count();
        }

        public List<CaseResult> findings() {
            return results.stream().filter(CaseResult::bad).toList();
        }

        public boolean failed() {
            return !findings().isEmpty();
        }

        public CaseType.Severity worstSeverity() {
            CaseType.Severity worst = CaseType.Severity.INFO;
            for (CaseResult r : findings()) {
                if (r.testCase().type().severity().ordinal() > worst.ordinal()) {
                    worst = r.testCase().type().severity();
                }
            }
            return worst;
        }
    }

    private final ProbeConfig config;
    private final HttpProbe probe;

    public SuiteRunner(ProbeConfig config) {
        this.config = config;
        this.probe = new HttpProbe(config);
    }

    public RunReport run(List<TestCase> cases, List<EndpointSpec> uncovered) {
        List<CaseResult> results = new ArrayList<>();
        for (TestCase c : cases) {
            results.add(runOne(c));
        }
        detectExistenceLeak(results);
        return new RunReport(config.baseUrl(), java.time.OffsetDateTime.now().toString(),
                List.copyOf(results), uncovered == null ? List.of() : uncovered);
    }

    private CaseResult runOne(TestCase c) {
        try {
            HttpProbe.Result r = probe.send(c);
            Verdict v = judge(c, r);
            return new CaseResult(c, r.status(), v, explain(c, r, v), r.latencyMs(), r.normalized());
        } catch (IOException | InterruptedException e) {
            Thread.currentThread().interrupt();
            return new CaseResult(c, -1, Verdict.INCONCLUSIVE, "请求失败：" + e.getMessage(), -1, "ERR");
        }
    }

    private Verdict judge(TestCase c, HttpProbe.Result r) {
        if (c.type() == CaseType.LIST_LEAK) {
            if (r.success()) {
                String marker = config.otherTenantMarker();
                boolean leaked = !marker.isBlank() && r.body() != null && r.body().contains(marker);
                return leaked ? Verdict.VULNERABLE : Verdict.PASS;
            }
            return config.denyStatuses().contains(r.status()) ? Verdict.PASS : Verdict.INCONCLUSIVE;
        }
        if (r.success()) {
            return Verdict.VULNERABLE;
        }
        if (config.denyStatuses().contains(r.status())) {
            return Verdict.PASS;
        }
        return Verdict.INCONCLUSIVE;
    }

    private String explain(TestCase c, HttpProbe.Result r, Verdict v) {
        return switch (v) {
            case VULNERABLE -> c.type() == CaseType.LIST_LEAK
                    // 列表接口本来就该返回 200，说"期望 403"会让读报告的人以为工具不懂业务。
                    // 它的错误在于 200 里装了别人的数据，必须把这一点写清楚。
                    ? "返回 200 且响应体包含其他租户标记「" + config.otherTenantMarker()
                    + "」：列表未按数据范围过滤，一次请求即拿到全量数据"
                    : "返回 " + r.status() + "，期望 " + config.denyStatuses() + "；已拿到不应可见的数据";
            case PASS -> "返回 " + r.status() + "，符合期望";
            case EXISTENCE_LEAK -> "存在性可区分（与不存在资源的响应不同）";
            case INCONCLUSIVE -> "返回 " + r.status()
                    + "：既不是成功也不是拒绝，无法判定（常见原因：token 失效、路径不匹配、后端异常）";
        };
    }

    /**
     * 存在性泄露检测：对同一接口比较"存在但无权"（跨租户用例）与"不存在"（随机 ID）的响应。
     * <p>只有当跨租户用例本身被拒绝时才比较 —— 如果它已经返回 200，那是越权而不是泄露，不用再验。
     */
    private void detectExistenceLeak(List<CaseResult> results) {
        Map<String, CaseResult> nonexistent = new LinkedHashMap<>();
        for (CaseResult r : results) {
            if (r.testCase().type() == CaseType.NON_EXISTENT) {
                nonexistent.putIfAbsent(keyOf(r), r);
            }
        }
        for (int i = 0; i < results.size(); i++) {
            CaseResult r = results.get(i);
            if (r.testCase().type() != CaseType.CROSS_TENANT
                    || r.verdict() != Verdict.PASS
                    || "B".equals(r.testCase().tokenRole())) {
                continue;
            }
            CaseResult nx = nonexistent.get(keyOf(r));
            if (nx == null || nx.status() < 0) {
                continue;
            }
            if (!r.normalized().equals(nx.normalized())) {
                results.set(i, new CaseResult(r.testCase(), r.status(), Verdict.EXISTENCE_LEAK,
                        "存在但无权=" + r.status() + "，不存在=" + nx.status()
                                + "；两者响应不同，攻击者可据此枚举资源（应统一返回同一个 404，"
                                + "且响应体逐字节一致）",
                        r.latencyMs(), r.normalized()));
            }
        }
    }

    private static String keyOf(CaseResult r) {
        return r.testCase().endpoint().httpMethod() + " " + r.testCase().endpoint().fullPath();
    }
}
