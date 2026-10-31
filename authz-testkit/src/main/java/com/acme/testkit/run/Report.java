package com.acme.testkit.run;

import com.acme.testkit.casegen.CaseType;
import com.acme.testkit.scan.EndpointSpec;
import com.google.gson.GsonBuilder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 报告输出。为什么要 markdown + json 两份：
 * markdown 是给人看的（贴进评审或 issue），json 是给 CI / 看板消费的。
 * 只有 json 的报告没人读，只有 markdown 的报告没法做趋势对比。
 * <p>"未覆盖接口"必须出现在报告首屏。一个显示 100% 通过、但 40% 接口从未被请求的报告，
 * 比没有报告更危险 —— 它会让人以为已经测过了。
 */
public final class Report {

    private Report() {}

    public static String toMarkdown(SuiteRunner.RunReport r) {
        StringBuilder sb = new StringBuilder();
        sb.append("# 越权探测报告\n\n");
        sb.append("- 目标：").append(r.baseUrl()).append('\n');
        sb.append("- 时间：").append(r.startedAt()).append('\n');
        sb.append("- 用例：").append(r.results().size())
                .append("（通过 ").append(r.count(SuiteRunner.Verdict.PASS))
                .append(" / 越权 ").append(r.count(SuiteRunner.Verdict.VULNERABLE))
                .append(" / 存在性泄露 ").append(r.count(SuiteRunner.Verdict.EXISTENCE_LEAK))
                .append(" / 无法判定 ").append(r.count(SuiteRunner.Verdict.INCONCLUSIVE)).append("）\n");
        sb.append("- 结论：").append(r.failed()
                ? "**不通过**（最高级别 " + r.worstSeverity() + "）"
                : "通过").append("\n\n");

        if (r.failed()) {
            sb.append("## 发现的问题\n\n");
            sb.append("| 级别 | 类型 | 接口 | 状态 | 说明 |\n|---|---|---|---|---|\n");
            for (SuiteRunner.CaseResult c : r.findings()) {
                sb.append("| ").append(c.testCase().type().severity())
                        .append(" | ").append(c.testCase().type().label())
                        .append(" | `").append(c.testCase().endpoint().display()).append("`")
                        .append(" | ").append(c.status())
                        .append(" | ").append(c.detail()).append(" |\n");
            }
            sb.append('\n');
        }

        sb.append("## 未覆盖接口（没有可用资源 ID 种子，未生成用例）\n\n");
        if (r.uncovered().isEmpty()) {
            sb.append("无。\n\n");
        } else {
            sb.append("| 接口 | 源码位置 | 原因 |\n|---|---|---|\n");
            for (EndpointSpec ep : r.uncovered()) {
                sb.append("| `").append(ep.display()).append("` | ")
                        .append(ep.sourceFile()).append(':').append(ep.sourceLine())
                        .append(" | 路径变量 ").append(ep.pathVars()).append(" 缺少种子 |\n");
            }
            sb.append('\n');
        }

        sb.append("## 全部用例\n\n");
        sb.append("| # | 类型 | 接口 | 身份 | 状态 | 判定 | 耗时 |\n|---|---|---|---|---|---|---|\n");
        for (SuiteRunner.CaseResult c : r.results()) {
            sb.append("| ").append(c.testCase().id())
                    .append(" | ").append(c.testCase().type().label())
                    .append(" | `").append(c.testCase().httpMethod()).append(' ')
                    .append(c.testCase().path()).append('`')
                    .append(" | ").append(c.testCase().tokenRole())
                    .append(" | ").append(c.status())
                    .append(" | ").append(c.verdict())
                    .append(" | ").append(c.latencyMs()).append("ms |\n");
        }
        sb.append('\n');
        sb.append("> 判定口径：2xx 即越权；403/404 视为拒绝；401/500 记为无法判定（不计为通过）。\n");
        return sb.toString();
    }

    public static String toJson(SuiteRunner.RunReport r) {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("baseUrl", r.baseUrl());
        root.put("startedAt", r.startedAt());
        root.put("passed", !r.failed());
        root.put("worstSeverity", r.worstSeverity().name());
        root.put("total", r.results().size());
        root.put("vulnerable", r.count(SuiteRunner.Verdict.VULNERABLE));
        root.put("existenceLeak", r.count(SuiteRunner.Verdict.EXISTENCE_LEAK));
        root.put("inconclusive", r.count(SuiteRunner.Verdict.INCONCLUSIVE));
        root.put("uncovered", r.uncovered().stream().map(EndpointSpec::display).toList());

        List<Map<String, Object>> cases = new ArrayList<>();
        for (SuiteRunner.CaseResult c : r.results()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", c.testCase().id());
            m.put("type", c.testCase().type().name());
            m.put("severity", c.testCase().type().severity().name());
            m.put("method", c.testCase().httpMethod());
            m.put("path", c.testCase().path());
            m.put("asIdentity", c.testCase().tokenRole());
            m.put("status", c.status());
            m.put("verdict", c.verdict().name());
            m.put("detail", c.detail());
            m.put("source", c.testCase().endpoint().sourceFile() + ":" + c.testCase().endpoint().sourceLine());
            cases.add(m);
        }
        root.put("cases", cases);
        return new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create().toJson(root);
    }

    public static void write(SuiteRunner.RunReport r, Path outDir) throws IOException {
        Files.createDirectories(outDir);
        String stamp = OffsetDateTime.now().toString().replace(':', '-');
        Files.writeString(outDir.resolve("authz-report-" + stamp + ".md"),
                toMarkdown(r), StandardCharsets.UTF_8);
        Files.writeString(outDir.resolve("authz-report-" + stamp + ".json"),
                toJson(r), StandardCharsets.UTF_8);
        Files.writeString(outDir.resolve("authz-report-latest.md"), toMarkdown(r), StandardCharsets.UTF_8);
        Files.writeString(outDir.resolve("authz-report-latest.json"), toJson(r), StandardCharsets.UTF_8);
    }

    /** CI 门禁：有 CRITICAL/HIGH 就退出码 1；只有 MEDIUM 及以下可通过但输出警告。 */
    public static int exitCode(SuiteRunner.RunReport r) {
        CaseType.Severity w = r.worstSeverity();
        if (w == CaseType.Severity.CRITICAL || w == CaseType.Severity.HIGH) {
            return 1;
        }
        return 0;
    }
}
