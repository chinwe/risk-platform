package com.acme.testkit.casegen;

import com.acme.testkit.config.ProbeConfig;
import com.acme.testkit.scan.EndpointSpec;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * 用例生成（§15.3 第 ② 步）。四类用例不是"可选补充"，是必须的最小集。
 * <p>几个刻意的规则：
 * <ul>
 *   <li><b>双向都测</b>：A 打 B 和 B 打 A 不是重复。单向实现常见的错误是"校验了请求方是 A 的子资源"，
 *       反过来却放行。</li>
 *   <li><b>拿不到资源 ID 的接口不静默跳过</b>，单独列进"未覆盖"清单。
 *       最危险的情况是报告显示 100% 通过、实际有 40% 接口从未被请求过。</li>
 *   <li><b>导出/批量单独成一类</b>：它们成功一次等于详情接口成功一万次，严重级别必须是 CRITICAL。</li>
 * </ul>
 */
public final class CaseGenerator {

    /** @param uncovered 因缺少资源 ID 种子而无法生成用例的接口（必须显式报告） */
    public record Plan(List<TestCase> cases, List<EndpointSpec> uncovered) {}

    private final ProbeConfig config;

    public CaseGenerator(ProbeConfig config) {
        this.config = config;
    }

    public Plan generate(List<EndpointSpec> endpoints) {
        List<TestCase> cases = new ArrayList<>();
        Set<EndpointSpec> uncovered = new LinkedHashSet<>();
        int seq = 0;

        for (EndpointSpec ep : endpoints) {
            if (ep.hasVars() && !canResolve(ep)) {
                uncovered.add(ep);
                continue;
            }
            switch (ep.kind()) {
                case LIST -> cases.add(TestCase.of("C" + (++seq), ep, CaseType.LIST_LEAK,
                        ep.fullPath(), "A", "响应体不得包含其他租户标记"));
                case EXPORT, BATCH, SHARE -> {
                    cases.add(TestCase.of("C" + (++seq), ep, CaseType.BULK_UNAUTHORIZED,
                            resolve(ep, false), "A", "拒绝（" + config.denyStatuses() + "）")
                            .withBody("{}"));
                    if (ep.hasVars()) {
                        cases.add(TestCase.of("C" + (++seq), ep, CaseType.CROSS_TENANT,
                                resolve(ep, true), "A", "拒绝（" + config.denyStatuses() + "）")
                                .withBody("{}"));
                    }
                }
                case DETAIL -> {
                    cases.add(TestCase.of("C" + (++seq), ep, CaseType.CROSS_TENANT,
                            resolve(ep, true), "A", "拒绝（" + config.denyStatuses() + "）"));
                    cases.add(TestCase.of("C" + (++seq), ep, CaseType.CROSS_TENANT,
                            resolve(ep, false), "B", "拒绝（" + config.denyStatuses() + "，反向）"));
                    cases.add(TestCase.of("C" + (++seq), ep, CaseType.NON_EXISTENT,
                            resolveNonExistent(ep), "A", "拒绝，且响应需与「存在但无权」一致"));
                    if (looksAdminOnly(ep.fullPath())) {
                        cases.add(TestCase.of("C" + (++seq), ep, CaseType.VERTICAL,
                                resolve(ep, false), "A", "拒绝（垂直越权）"));
                    }
                }
            }
        }
        return new Plan(List.copyOf(cases), List.copyOf(uncovered));
    }

    private boolean canResolve(EndpointSpec ep) {
        return ep.pathVars().stream().allMatch(v -> config.idFor(v) != null);
    }

    /** @param others true = 用"别人的" ID（跨租户/跨组织）；false = 用自己的 ID */
    private String resolve(EndpointSpec ep, boolean others) {
        String p = ep.fullPath();
        for (String var : ep.pathVars()) {
            ProbeConfig.IdPair ids = config.idFor(var);
            if (ids == null) {
                continue;
            }
            String id = others ? ids.other() : ids.own();
            p = p.replace("{" + var + "}", id);
        }
        return p;
    }

    /**
     * 「资源不存在」用例的路径：把<b>最后一个</b>路径变量换成配置里的不存在 ID，其余变量保留自有值。
     * <p>为什么不复用 {@code resolve(ep, false)}：那会拿自己的真实资源去请求，服务端老实返回 200，
     * 工具就会把它判成越权 —— 用一个<b>正确实现</b>去喂它也会报红。这条用例的全部价值在于
     * "不存在的资源必须和无权访问返回同一个响应"，URL 里就必须真的放一个不存在的 ID。
     * <p>只换最后一个而不是全换：{@code /api/tenants/{tenantId}/cameras/{cameraId}} 的语义是
     * "在自己租户里查一个不存在的摄像头"，租户换成别人的就变成另一个用例了。
     */
    private String resolveNonExistent(EndpointSpec ep) {
        List<String> vars = ep.pathVars();
        String p = ep.fullPath();
        if (vars.isEmpty()) {
            return p;
        }
        for (int i = 0; i < vars.size(); i++) {
            String var = vars.get(i);
            ProbeConfig.IdPair ids = config.idFor(var);
            String id = (i == vars.size() - 1 || ids == null)
                    ? config.nonexistentId()
                    : ids.own();
            p = p.replace("{" + var + "}", id);
        }
        return p;
    }

    /** 垂直越权的启发式：路径里出现 admin/internal/ops 就当作管理接口。 */
    private static boolean looksAdminOnly(String path) {
        String p = path.toLowerCase(java.util.Locale.ROOT);
        return p.contains("admin") || p.contains("internal") || p.contains("/ops");
    }
}
