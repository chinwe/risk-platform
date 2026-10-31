package com.acme.testkit;

import com.acme.testkit.casegen.CaseGenerator;
import com.acme.testkit.config.ProbeConfig;
import com.acme.testkit.demo.DemoAssets;
import com.acme.testkit.mock.MockTargetServer;
import com.acme.testkit.run.Report;
import com.acme.testkit.run.SuiteRunner;
import com.acme.testkit.scan.AnnotationScanner;
import com.acme.testkit.scan.EndpointSpec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 端到端验证：证明这个工具<b>真的能抓到问题</b>，而不是"跑了 200 个用例全绿"。
 * <p>靶机上埋了三个缺陷、两个正确实现。测试同时断言"抓到了三个"和"没有把正确的判成错的"——
 * 只断言前者，会把"一律报错"的假实现也放过。
 */
class EndToEndTest {

    @TempDir
    Path tmp;

    private static ProbeConfig config(String baseUrl) {
        return ProbeConfig.builder(baseUrl)
                .tokens(MockTargetServer.TOKEN_A, MockTargetServer.TOKEN_B)
                .resource("cameraId", MockTargetServer.CAM_A, MockTargetServer.CAM_B)
                .resource("tenantId", "t_A", "t_B")
                .resource("orgId", MockTargetServer.ORG_A, MockTargetServer.ORG_B)
                .otherTenantMarker("t_B")
                .timeoutMs(3000)
                .build();
    }

    @Test
    @DisplayName("靶机上的三个缺陷全部被抓到，两个正确实现没有被误报")
    void detectsPlantedBugs() throws Exception {
        Path src = DemoAssets.extractTo(tmp.resolve("app"));
        try (MockTargetServer server = new MockTargetServer(false)) {
            server.start();
            ProbeConfig cfg = config(server.baseUrl());

            List<EndpointSpec> eps = AnnotationScanner.scan(src);
            CaseGenerator.Plan plan = new CaseGenerator(cfg).generate(eps);
            assertEquals(11, plan.cases().size());
            assertTrue(plan.uncovered().isEmpty());

            SuiteRunner.RunReport report = new SuiteRunner(cfg).run(plan.cases(), plan.uncovered());

            // 缺陷 1：详情接口不校验归属
            assertTrue(report.results().stream().anyMatch(r ->
                            r.testCase().endpoint().fullPath().equals("/api/cameras/{cameraId}")
                                    && r.verdict() == SuiteRunner.Verdict.VULNERABLE),
                    "未抓到详情接口越权：" + summary(report));

            // 缺陷 2：403 / 404 可区分
            assertTrue(report.results().stream().anyMatch(r ->
                            r.testCase().endpoint().fullPath().equals("/api/orgs/{orgId}/channels")
                                    && r.verdict() == SuiteRunner.Verdict.EXISTENCE_LEAK),
                    "未抓到存在性泄露：" + summary(report));

            // 缺陷 3：列表接口不做范围过滤
            assertTrue(report.results().stream().anyMatch(r ->
                            r.testCase().endpoint().fullPath().equals("/api/cameras")
                                    && r.verdict() == SuiteRunner.Verdict.VULNERABLE),
                    "未抓到列表泄漏：" + summary(report));

            // 正确实现不得误报
            assertTrue(report.results().stream()
                            .filter(r -> r.testCase().endpoint().fullPath()
                                    .equals("/api/tenants/{tenantId}/cameras/{cameraId}"))
                            .allMatch(r -> r.verdict() == SuiteRunner.Verdict.PASS),
                    "正确实现被误报：" + summary(report));
            assertTrue(report.results().stream()
                            .filter(r -> r.testCase().endpoint().fullPath().equals("/api/video/export"))
                            .allMatch(r -> r.verdict() == SuiteRunner.Verdict.PASS),
                    "导出接口被误报：" + summary(report));

            assertEquals(1, Report.exitCode(report), "有 HIGH 级问题必须让 CI 失败");
            assertTrue(Report.toMarkdown(report).contains("不通过"));
        }
    }

    @Test
    @DisplayName("报告落盘：markdown 给人看，json 给 CI 消费")
    void writesReports() throws Exception {
        Path src = DemoAssets.extractTo(tmp.resolve("app2"));
        Path out = tmp.resolve("report");
        try (MockTargetServer server = new MockTargetServer(false)) {
            server.start();
            ProbeConfig cfg = config(server.baseUrl());
            CaseGenerator.Plan plan = new CaseGenerator(cfg).generate(AnnotationScanner.scan(src));
            SuiteRunner.RunReport report = new SuiteRunner(cfg).run(plan.cases(), plan.uncovered());

            Report.write(report, out);

            assertTrue(Files.exists(out.resolve("authz-report-latest.md")));
            assertTrue(Files.exists(out.resolve("authz-report-latest.json")));
            String json = Files.readString(out.resolve("authz-report-latest.json"));
            assertTrue(json.contains("\"verdict\""));
            assertTrue(json.contains("\"source\""));
        }
    }

    private static String summary(SuiteRunner.RunReport r) {
        StringBuilder sb = new StringBuilder("\n");
        r.results().forEach(c -> sb.append(c.testCase().display()).append(" -> ")
                .append(c.verdict()).append(" / ").append(c.status()).append('\n'));
        return sb.toString();
    }

    @Test
    @DisplayName("没有 token 时所有用例都是无法判定，不能被当成通过")
    void noTokenIsInconclusiveNotPass() throws Exception {
        Path src = DemoAssets.extractTo(tmp.resolve("app3"));
        try (MockTargetServer server = new MockTargetServer(false)) {
            server.start();
            ProbeConfig cfg = ProbeConfig.builder(server.baseUrl())
                    .tokens("Bearer wrong", "Bearer wrong2")
                    .resource("cameraId", MockTargetServer.CAM_A, MockTargetServer.CAM_B)
                    .build();
            CaseGenerator.Plan plan = new CaseGenerator(cfg).generate(AnnotationScanner.scan(src));
            SuiteRunner.RunReport report = new SuiteRunner(cfg).run(plan.cases(), plan.uncovered());

            assertFalse(report.failed(), "401 不应被算作越权");
            assertTrue(report.count(SuiteRunner.Verdict.INCONCLUSIVE) > 0,
                    "401 必须落进「无法判定」，不能算通过");
        }
    }
}
