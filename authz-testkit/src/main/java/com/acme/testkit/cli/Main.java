package com.acme.testkit.cli;

import com.acme.testkit.casegen.CaseGenerator;
import com.acme.testkit.config.ProbeConfig;
import com.acme.testkit.demo.DemoAssets;
import com.acme.testkit.http.HttpProbe;
import com.acme.testkit.mock.MockTargetServer;
import com.acme.testkit.risk.RiskProbeSuite;
import com.acme.testkit.run.Report;
import com.acme.testkit.run.SuiteRunner;
import com.acme.testkit.scan.AnnotationScanner;
import com.acme.testkit.scan.EndpointSpec;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 命令行入口。
 * <pre>
 * 扫描并探测：
 *   --src &lt;源码目录&gt; --base-url &lt;url&gt; --token-a &lt;t&gt; --token-b &lt;t&gt;
 *   [--resource cameraId=camA1:camB1]...   [--other-marker t_B]
 *   [--report-dir build/authz-report]      [--risk-path /v1/risk/evaluate]
 *
 * 演示（内置靶机，含 3 个故意埋的缺陷）：
 *   --demo
 * </pre>
 * 退出码：0 通过 / 1 发现 HIGH 及以上 / 2 参数或执行错误。CI 里直接接这个码即可。
 */
public final class Main {

    private Main() {}

    public static void main(String[] args) {
        int code;
        try {
            code = execute(args);
        } catch (Exception e) {
            System.err.println("执行失败：" + e.getMessage());
            code = 2;
        }
        System.exit(code);
    }

    public static int execute(String[] args) throws Exception {
        if (args.length == 0 || has(args, "--help") || has(args, "-h")) {
            usage();
            return 2;
        }
        if (has(args, "--demo")) {
            return demo();
        }

        Map<String, String> o = parse(args);
        String src = require(o, "src");
        String baseUrl = require(o, "base-url");

        ProbeConfig.Builder builder = ProbeConfig.builder(baseUrl)
                .tokens(o.getOrDefault("token-a", ""), o.getOrDefault("token-b", ""))
                .timeoutMs(Integer.parseInt(o.getOrDefault("timeout-ms", "5000")));
        if (o.containsKey("token-header")) {
            builder.tokenHeader(o.get("token-header"));
        }
        if (o.containsKey("other-marker")) {
            builder.otherTenantMarker(o.get("other-marker"));
        }
        if (o.containsKey("nonexistent-id")) {
            builder.nonexistentId(o.get("nonexistent-id"));
        }
        if (o.containsKey("deny-statuses")) {
            // 有的系统用 401 表达"无权"（严格说是错的，但存量系统里很常见）。
            // 允许改判定口径，但不允许把 200 加进来 —— 那是把工具变成橡皮章。
            List<Integer> codes = new ArrayList<>();
            for (String s : o.get("deny-statuses").split(",")) {
                String t = s.strip();
                if (t.isEmpty()) {
                    continue;
                }
                int code = Integer.parseInt(t);
                if (code >= 200 && code < 300) {
                    throw new IllegalArgumentException("--deny-statuses 不能包含 2xx：" + code);
                }
                codes.add(code);
            }
            builder.denyStatuses(codes.toArray(Integer[]::new));
        }
        for (String spec : resources(args)) {
            // 形如 cameraId=cam_A1:cam_B1
            int eq = spec.indexOf('=');
            int colon = spec.indexOf(':');
            if (eq < 0 || colon < eq) {
                throw new IllegalArgumentException("--resource 格式应为 name=own:other，实际 " + spec);
            }
            builder.resource(spec.substring(0, eq).strip(),
                    spec.substring(eq + 1, colon).strip(), spec.substring(colon + 1).strip());
        }

        ProbeConfig config = builder.build();
        return runSuite(config, Path.of(src), Path.of(o.getOrDefault("report-dir", "build/authz-report")),
                o.get("risk-path"), o.get("risk-body"));
    }

    public static int runSuite(ProbeConfig config, Path sourceRoot, Path reportDir,
                               String riskPath, String riskBody) throws Exception {
        List<EndpointSpec> endpoints = AnnotationScanner.scan(sourceRoot);
        System.out.println("扫描到资源类接口 " + endpoints.size() + " 个");
        if (endpoints.isEmpty()) {
            System.out.println("未扫描到任何接口：检查 --src 是否指向业务源码根目录");
            return 2;
        }

        CaseGenerator.Plan plan = new CaseGenerator(config).generate(endpoints);
        System.out.println("生成用例 " + plan.cases().size() + " 条，未覆盖接口 "
                + plan.uncovered().size() + " 个");

        SuiteRunner.RunReport report = new SuiteRunner(config).run(plan.cases(), plan.uncovered());
        Report.write(report, reportDir);

        System.out.println(Report.toMarkdown(report));
        System.out.println("报告已写入 " + reportDir.toAbsolutePath());

        if (riskPath != null) {
            String body = riskBody != null ? riskBody
                    : "{\"requestId\":\"probe\",\"event\":{\"payload\":{\"note\":\"%s\"}}}";
            RiskProbeSuite.Result r = new RiskProbeSuite(new HttpProbe(config))
                    .run(riskPath, config.tokenA(), body);
            System.out.println("\n## 风控决策接口探测\n");
            r.findings().forEach(f -> System.out.println("- [" + f.severity() + "] " + f.code() + "：" + f.detail()));
            if (r.failed()) {
                System.out.println("\n结论：决策接口存在 HIGH 级问题，拦截发布。");
                return 1;
            }
        }

        return Report.exitCode(report);
    }

    /** 演示：内置靶机 + 内置示例工程，一次跑完看输出。 */
    public static int demo() throws Exception {
        Path source = DemoAssets.extractTo(Files.createTempDirectory("authz-demo-src"));
        try (MockTargetServer server = new MockTargetServer(true)) {
            server.start();
            ProbeConfig config = ProbeConfig.builder(server.baseUrl())
                    .tokens(MockTargetServer.TOKEN_A, MockTargetServer.TOKEN_B)
                    .resource("cameraId", MockTargetServer.CAM_A, MockTargetServer.CAM_B)
                    .resource("tenantId", "t_A", "t_B")
                    .resource("orgId", MockTargetServer.ORG_A, MockTargetServer.ORG_B)
                    .otherTenantMarker("t_B")
                    .build();
            return runSuite(config, source, Path.of("build/authz-report"),
                    "/v1/risk/evaluate", null);
        }
    }

    // ── 参数解析 ──

    private static Map<String, String> parse(String[] args) {
        Map<String, String> m = new LinkedHashMap<>();
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (!a.startsWith("--")) {
                continue;
            }
            String key = a.substring(2);
            if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                m.put(key, args[++i]);
            } else {
                m.put(key, "true");
            }
        }
        return m;
    }

    private static boolean has(String[] args, String flag) {
        for (String a : args) {
            if (a.equals(flag)) {
                return true;
            }
        }
        return false;
    }

    private static List<String> resources(String[] args) {
        List<String> out = new ArrayList<>();
        for (int i = 0; i < args.length - 1; i++) {
            if (args[i].equals("--resource")) {
                out.add(args[i + 1]);
            }
        }
        return out;
    }

    private static String require(Map<String, String> o, String key) {
        String v = o.get(key);
        if (v == null || v.isBlank()) {
            throw new IllegalArgumentException("缺少参数 --" + key);
        }
        return v;
    }

    private static void usage() {
        System.out.println("""
                越权 / 风控绕过自动化探测

                用法一（接入业务工程）：
                  --src <源码目录> --base-url <url> --token-a <租户A令牌> --token-b <租户B令牌>
                  [--token-header Authorization] [--resource cameraId=cam_A1:cam_B1]...
                  [--other-marker t_B] [--deny-statuses 403,404] [--nonexistent-id <不存在的ID>]
                  [--report-dir build/authz-report]
                  [--risk-path /v1/risk/evaluate] [--risk-body <JSON 模板，含 %s 占位>]

                用法二（内置靶机演示，无需任何外部依赖）：
                  --demo

                退出码：0 通过；1 存在 HIGH/CRITICAL；2 参数或执行错误
                """);
    }
}
