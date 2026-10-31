package com.acme.risk.dsl;

import com.acme.risk.catalog.FeatureCatalog;
import com.acme.risk.catalog.ThreatCatalog;
import com.acme.risk.expr.ExprException;
import com.acme.risk.expr.Functions;
import com.acme.risk.expr.SafeExpressions;
import com.acme.risk.model.Effect;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * 编译流水线（§6.3.1）六步：
 * <pre>
 * ① schema 校验        ② 语义校验        ③ 静态门禁
 * ④ 类型推断          ⑤ 生成指纹        ⑥ 单测覆盖检查
 * </pre>
 * <p>为什么门禁要做在编译期而不是 code review：评审会漏，而且漏的方向不对称——
 * 一条硬编码后门的规则，评审时看起来和正常规则一模一样。
 * <p>为什么一次报全部问题：改一个报一个会让规则作者来回七八趟，最后他就不改了。
 */
public final class RuleCompiler {

    /** 硬编码字面量：正是内部人开后台的写法（AT3-1.1）。 */
    private static final Pattern UID_LITERAL = Pattern.compile("'u_\\d{3,}'|\"u_\\d{3,}\"");
    private static final Pattern PHONE_LITERAL = Pattern.compile("(?<![0-9])1[3-9]\\d{9}(?![0-9])");
    private static final Pattern IPV4_LITERAL = Pattern.compile("(?<![\\d.])(\\d{1,3}\\.){3}\\d{1,3}(?![\\d.])");
    private static final Pattern SN_LITERAL = Pattern.compile("'[A-Z0-9]{12,}'");
    private static final Pattern BIG_NUMBER = Pattern.compile("(?<![\\w.])\\d{5,}(?![\\w.])");

    /** 裸阈值比较：jitter 开启时不允许，必须走 jgte/jgt/jlte/jlt。 */
    private static final Pattern BARE_THRESHOLD = Pattern.compile("(>=|<=|(?<![!<>])=|<|>)\\s*-?\\d");

    /** 嵌套量词：ReDoS 的典型形态，(a+)+$ 输入 30 字符即可打满 CPU。 */
    private static final Pattern NESTED_QUANTIFIER = Pattern.compile("\\([^()]{0,80}[+*]\\)\\s*[+*{]");

    /** 允许的处置动作类型（§8.1 的 13 个动作的一个子集，新增动作必须改这里）。 */
    private static final Set<String> ACTION_TYPES = Set.of(
            "challenge", "suspend_action", "alert", "notify", "create_ticket",
            "revoke_ticket", "freeze_account", "force_logout", "require_mfa",
            "rate_limit", "block_ip", "quarantine_device", "require_approval");

    private static final Set<String> STATUSES = Set.of(
            "draft", "shadow", "gray", "active", "suspended", "deprecated");

    private static final Set<String> EXPR_EXTRA_VARS = Set.of("payload", "context", "sid", "tenant");
    private static final Set<String> FILTER_VARS = Set.of("payload", "context");

    private final SafeExpressions expr;

    public RuleCompiler(SafeExpressions expr) {
        this.expr = expr;
    }

    public RuleSet compileAll(String version, List<RuleSpec> specs) {
        List<CompiledRule> ok = new ArrayList<>();
        List<String> problems = new ArrayList<>();
        for (RuleSpec s : specs) {
            try {
                ok.add(compile(s));
            } catch (RuleCompileException e) {
                problems.addAll(e.problems());
            }
        }
        if (!problems.isEmpty()) {
            throw new RuleCompileException(problems);
        }
        return RuleSet.of(version, ok);
    }

    public CompiledRule compile(RuleSpec s) {
        List<String> p = new ArrayList<>();
        String id = s.id() == null ? "<no-id>" : s.id();

        // ① schema
        if (blank(s.id())) {
            p.add(err("E_SCHEMA", id, "id 必填"));
        }
        if (blank(s.name())) {
            p.add(err("E_SCHEMA", id, "name 必填"));
        }
        if (!STATUSES.contains(s.status())) {
            p.add(err("E_STATUS_INVALID", id, "status=" + s.status() + " 不在 " + STATUSES));
        }
        if (s.priority() < 0 || s.priority() > 999) {
            p.add(err("E_PRIORITY_RANGE", id, "priority 必须 0–999，实际 " + s.priority()));
        }
        if (s.score() < 0 || s.score() > 100) {
            p.add(err("E_SCORE_RANGE", id, "score 必须 0–100，实际 " + s.score()));
        }
        if (s.decision() == null) {
            p.add(err("E_SCHEMA", id, "decision 必须是 PASS/CHALLENGE/REVIEW/REJECT"));
        }
        if (blank(s.whenEvent())) {
            p.add(err("E_SCHEMA", id, "when.event 必填"));
        }
        if (s.onMissing() != null && !Set.of("challenge", "pass").contains(s.onMissing())) {
            p.add(err("E_ON_MISSING_INVALID", id, "on_missing 只能是 challenge/pass，实际 " + s.onMissing()));
        }

        // ② 语义
        if (s.threats().isEmpty()) {
            p.add(err("E_THREAT_EMPTY", id, "必须引用至少一个威胁编号（否则无法判断这条规则该不该存在）"));
        }
        for (String t : s.threats()) {
            if (!ThreatCatalog.exists(t)) {
                p.add(err("E_THREAT_UNKNOWN", id, "威胁编号 " + t + " 不存在于威胁字典"));
            }
        }
        for (String f : s.features()) {
            if (FeatureCatalog.find(f).isEmpty()) {
                p.add(err("E_FEATURE_UNKNOWN", id, "特征 " + f + " 不在特征字典"));
            } else if (!FeatureCatalog.isActive(f)) {
                p.add(err("E_FEATURE_INACTIVE", id,
                        "特征 " + f + " 状态非 active：引用下线特征会让规则静默永不命中"));
            }
        }
        if (s.decision() == Effect.REJECT && s.evidenceRequired() < 2) {
            p.add(err("E_EVIDENCE_INSUFFICIENT", id,
                    "REJECT 需 evidence_required >= 2（C-09：单一维度证据不得封号），实际 " + s.evidenceRequired()));
        }
        gateActions(s, id, p);

        // ③ 静态门禁 + ④ 类型推断（表达式级）
        Set<String> allowedVars = new LinkedHashSet<>(s.features());
        allowedVars.addAll(EXPR_EXTRA_VARS);
        SafeExpressions.Compiled ce = gateExpr(s.expr(), "expr", s, id, p, allowedVars);
        SafeExpressions.Compiled cf = s.whenFilter() == null
                ? null
                : gateExpr(s.whenFilter(), "when.filter", s, id, p, FILTER_VARS);

        // ⑥ 单测覆盖
        if (s.active()) {
            Set<String> kinds = new LinkedHashSet<>();
            s.tests().forEach(t -> kinds.add(t.kind()));
            for (String required : List.of("hit", "miss", "boundary")) {
                if (!kinds.contains(required)) {
                    p.add(err("E_TESTS_INSUFFICIENT", id,
                            "active 规则缺少 " + required + " 用例（自动生成 3 类骨架，人工补 5 个真实用例）"));
                }
            }
        }

        if (!p.isEmpty()) {
            throw new RuleCompileException(p);
        }

        // ⑤ 指纹
        String hash = RuleLoader.semanticHash(s.raw());
        return new CompiledRule(s, ce, cf, hash);
    }

    // ────────────────────────── 动作门禁 ──────────────────────────

    private void gateActions(RuleSpec s, String id, List<String> p) {
        boolean hasAlert = false;
        for (Map<String, Object> action : s.actions()) {
            if (action.size() != 1) {
                p.add(err("E_ACTION_SHAPE", id, "动作必须形如 { 动作名: { 参数 } }，实际键集 " + action.keySet()));
                continue;
            }
            String type = action.keySet().iterator().next();
            if (!ACTION_TYPES.contains(type)) {
                p.add(err("E_ACTION_UNKNOWN", id, "未登记的处置动作 " + type));
                continue;
            }
            Object paramsRaw = action.get(type);
            Map<?, ?> params = paramsRaw instanceof Map<?, ?> m ? m : Map.of();

            switch (type) {
                case "challenge", "require_mfa" -> {
                    if (!positive(params.get("ttl"))) {
                        p.add(err("E_ACTION_NO_TTL", id, type + " 必须带 ttl（秒），否则挑战凭证永不失效"));
                    }
                }
                case "suspend_action", "rate_limit" -> {
                    String d = params.get("duration") == null ? null : String.valueOf(params.get("duration"));
                    if (d == null || parseDurationMinutes(d) <= 0) {
                        p.add(err("E_ACTION_NO_EXPIRY", id, type + " 必须带可解析的 duration（如 15m/24h）"));
                    } else if (parseDurationMinutes(d) > 24 * 60) {
                        p.add(err("E_ACTION_TOO_LONG", id, type + " 的 duration 超过 24h，临时处置不允许长于 24h"));
                    }
                }
                case "alert" -> {
                    hasAlert = true;
                    if (params.get("dedup") == null) {
                        p.add(err("E_ALERT_NO_DEDUP", id, "alert 必须带 dedup 窗口（C-10：防告警风暴）"));
                    }
                }
                default -> {
                    // 其余动作不强制到期时间，但必须显式声明是否可撤销
                }
            }
        }
        if (hasAlert && s.actions().size() == 1 && s.decision() != null && s.decision().atLeast(Effect.REVIEW)) {
            p.add(err("E_ACTION_ONLY_ALERT", id, "REVIEW/REJECT 只有告警动作，没有任何约束效果"));
        }
    }

    private static boolean positive(Object o) {
        if (o instanceof Number n) {
            return n.doubleValue() > 0;
        }
        return false;
    }

    static long parseDurationMinutes(String d) {
        String s = d.strip().toLowerCase();
        try {
            if (s.endsWith("m")) {
                return Long.parseLong(s.substring(0, s.length() - 1));
            }
            if (s.endsWith("h")) {
                return Long.parseLong(s.substring(0, s.length() - 1)) * 60;
            }
            if (s.endsWith("s")) {
                return Math.max(1, Long.parseLong(s.substring(0, s.length() - 1)) / 60);
            }
            if (s.endsWith("d")) {
                return Long.parseLong(s.substring(0, s.length() - 1)) * 1440;
            }
            return Long.parseLong(s);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    // ────────────────────────── 表达式门禁 ──────────────────────────

    private SafeExpressions.Compiled gateExpr(String src, String label, RuleSpec s, String id,
                                              List<String> p, Set<String> allowedVars) {
        if (src == null || src.isBlank()) {
            p.add(err("E_SCHEMA", id, label + " 缺失"));
            return null;
        }
        SafeExpressions.Compiled c;
        try {
            c = expr.compile(src);
        } catch (ExprException e) {
            p.add(err("E_SYNTAX", id, label + " 编译失败：" + e.getMessage()));
            return null;
        }

        for (String f : c.functions()) {
            if (!Functions.NAMES.contains(f)) {
                p.add(err("E_FUNCTION_NOT_ALLOWED", id, label + " 调用白名单外函数 " + f));
            }
        }
        // seq.* 只作为 `x in [...]` 的翻译目标存在。作者直接写 seq.* 一律拒绝：
        // Aviator 的 seq 模块里还有 map/filter 等会引入闭包的能力，只放行 seq.list 是不够的。
        if (src.contains("seq.")) {
            p.add(err("E_FUNCTION_NOT_ALLOWED", id,
                    label + " 直接调用了 seq.*（请用 `x in [a, b]`，翻译层会生成受控的构造）"));
        }
        for (String v : c.variables()) {
            if (!allowedVars.contains(v)) {
                p.add(err("E_VAR_UNDECLARED", id, label + " 引用未声明字段 " + v
                        + "（隐式依赖会让规则在特征变更后静默失效）"));
            }
        }

        literalGate(src, label, s, id, p);
        typeGate(src, label, s, id, p);
        regexGate(src, label, id, p);
        return c;
    }

    private void literalGate(String src, String label, RuleSpec s, String id, List<String> p) {
        if (s.allowLiterals()) {
            return;
        }
        if (UID_LITERAL.matcher(src).find()) {
            p.add(err("E_HARDCODED_UID", id, label + " 含硬编码用户 ID（AT3-1.1：给某个账号开后门的典型写法）"));
        }
        if (PHONE_LITERAL.matcher(src).find()) {
            p.add(err("E_HARDCODED_LITERAL", id, label + " 含硬编码手机号"));
        }
        if (IPV4_LITERAL.matcher(src).find()) {
            p.add(err("E_HARDCODED_LITERAL", id, label + " 含硬编码 IP（IP 会变，硬编码只对攻击者有利）"));
        }
        if (SN_LITERAL.matcher(src).find()) {
            p.add(err("E_HARDCODED_LITERAL", id, label + " 含疑似硬编码设备序列号"));
        }
        if (BIG_NUMBER.matcher(src).find()) {
            p.add(err("E_HARDCODED_LITERAL", id,
                    label + " 含 5 位以上数字字面量（确认无后门后可设 allow_literals: true）"));
        }
        if (s.jitter() && BARE_THRESHOLD.matcher(src).find()) {
            p.add(err("E_JITTER_BYPASS", id,
                    label + " 用了裸阈值比较，但 jitter 开启：必须改用 jgte/jgt/jlte/jlt，否则阈值可被二分标定"));
        }
    }

    private void typeGate(String src, String label, RuleSpec s, String id, List<String> p) {
        for (String f : s.features()) {
            FeatureCatalog.Type t = FeatureCatalog.typeOf(f);
            if (t == null) {
                continue;
            }
            if (t == FeatureCatalog.Type.NUMBER) {
                Pattern ptn = Pattern.compile("\\b" + Pattern.quote(f) + "\\s*(==|!=|>=|<=|>|<)\\s*'");
                if (ptn.matcher(src).find()) {
                    p.add(err("E_TYPE_MISMATCH", id, label + " 把数值特征 " + f + " 与字符串比较"));
                }
            } else if (t == FeatureCatalog.Type.BOOL) {
                Pattern ptn = Pattern.compile("\\b" + Pattern.quote(f) + "\\s*(>=|<=|>|<)\\s*\\d");
                if (ptn.matcher(src).find()) {
                    p.add(err("E_TYPE_MISMATCH", id, label + " 把布尔特征 " + f + " 参与大小比较"));
                }
            }
        }
    }

    private void regexGate(String src, String label, String id, List<String> p) {
        // 只检查 matches() 里的字面量正则；动态拼接正则本身就该被禁止
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("matches\\(\\s*[^,]+,\\s*'([^']*)'\\s*\\)")
                .matcher(src);
        while (m.find()) {
            String re = m.group(1);
            if (NESTED_QUANTIFIER.matcher(re).find()) {
                p.add(err("E_REDOS_REGEX", id, label + " 正则含嵌套量词（AT3-1.3）：" + re));
                continue;
            }
            try {
                // 用 RE2 校验<b>作者写的</b>正则：RE2 不接受的能力（反向引用、环视）一律不许用，
                // 因为它们正是 ReDoS 的载体。注意：本类自身的门禁正则用 java.util.regex，
                // 因为需要环视，而 RE2 不支持 —— 门禁正则的模式是固定的，不存在被用户控制的风险。
                com.google.re2j.Pattern.compile(re);
            } catch (com.google.re2j.PatternSyntaxException e) {
                p.add(err("E_REGEX_REJECTED", id, label + " 正则不被 RE2 接受：" + re));
            }
        }
    }

    private static String err(String code, String id, String msg) {
        return "[" + code + "] " + id + ": " + msg;
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}
