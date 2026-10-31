package com.acme.risk.dsl;

import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

/**
 * 规则加载：YAML → {@link RuleSpec}。
 * <p>三个细节是为了"配置必须是确定的"：
 * <ul>
 *   <li>{@code allowDuplicateKeys=false}：重复键默认会静默前者覆盖后者。规则里出现两个 {@code expr}，
 *       作者以为改的是上面那个、实际生效的是下面那个，这类问题排查成本极高。</li>
 *   <li>只读 {@link SafeConstructor}，禁止 YAML 里写 {@code !!java...} 标签构造任意对象。</li>
 *   <li>指纹用<b>语义哈希</b>（排序键后重新序列化）而不是原文哈希：改注释、调字段顺序不应变更版本号，
 *       否则回放对比会全是噪音。</li>
 * </ul>
 */
public final class RuleLoader {

    private RuleLoader() {}

    public static List<RuleSpec> loadAll(Path dir) throws IOException {
        List<RuleSpec> specs = new ArrayList<>();
        try (Stream<Path> s = Files.list(dir)) {
            List<Path> files = s.filter(p -> p.getFileName().toString().endsWith(".yaml")
                            || p.getFileName().toString().endsWith(".yml"))
                    .sorted()
                    .toList();
            for (Path f : files) {
                specs.add(load(f));
            }
        }
        return specs;
    }

    public static RuleSpec load(Path file) throws IOException {
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            Map<String, Object> m = read(r);
            return fromMap(m);
        }
    }

    public static RuleSpec loadFromString(String yamlText) {
        return fromMap(read(new java.io.StringReader(yamlText)));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> read(Reader r) {
        LoaderOptions opts = new LoaderOptions();
        opts.setAllowDuplicateKeys(false);
        opts.setMaxAliasesForCollections(10);
        Yaml yaml = new Yaml(new SafeConstructor(opts));
        Object o = yaml.load(r);
        if (!(o instanceof Map)) {
            throw new IllegalArgumentException("规则文件必须是 YAML 对象");
        }
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    public static RuleSpec fromMap(Map<String, Object> m) {
        Map<String, Object> when = asMap(m.get("when"));

        List<Map<String, Object>> actions = new ArrayList<>();
        Object act = m.get("action");
        if (act instanceof List<?> l) {
            for (Object o : l) {
                actions.add(asMap(o));
            }
        }

        List<RuleSpec.TestCase> tests = new ArrayList<>();
        if (m.get("tests") instanceof List<?> l) {
            for (Object o : l) {
                Map<String, Object> t = asMap(o);
                tests.add(new RuleSpec.TestCase(
                        str(t.get("name")),
                        str(t.get("kind")),
                        asMap(t.get("given")),
                        str(t.get("expect"))));
            }
        }

        return new RuleSpec(
                str(m.get("id")),
                str(m.get("name")),
                intOr(m.get("version"), 1),
                strOr(m.get("status"), "draft"),
                strOr(m.get("owner"), "risk-team"),
                strList(m.get("threats")),
                strOr(m.get("desc"), ""),
                str(when.get("event")),
                str(when.get("filter")),
                strList(m.get("features")),
                trim(str(m.get("expr"))),
                intOr(m.get("priority"), -1),
                intOr(m.get("score"), -1),
                parseEffect(str(m.get("decision"))),
                boolOr(m.get("short_circuit"), false),
                List.copyOf(actions),
                boolOr(m.get("min_denominator_check"), true),
                intOr(m.get("evidence_required"), 0),
                str(m.get("on_missing")),
                parseCategory(str(m.get("category"))),
                boolOr(m.get("jitter"), true),
                boolOr(m.get("allow_literals"), false),
                List.copyOf(tests),
                m);
    }

    /** 语义哈希：键排序后序列化再 sha256。用于规则集版本与回放对比。 */
    public static String semanticHash(Object tree) {
        StringBuilder sb = new StringBuilder();
        canonical(tree, sb, 0);
        return sha256(sb.toString());
    }

    @SuppressWarnings("unchecked")
    private static void canonical(Object o, StringBuilder sb, int depth) {
        if (o == null) {
            sb.append("~");
            return;
        }
        if (o instanceof Map<?, ?> m) {
            sb.append('{');
            Map<String, Object> sorted = new TreeMap<>((Map<String, Object>) m);
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                sb.append(e.getKey()).append(':');
                canonical(e.getValue(), sb, depth + 1);
                sb.append(',');
            }
            sb.append('}');
            return;
        }
        if (o instanceof List<?> l) {
            sb.append('[');
            for (Object e : l) {
                canonical(e, sb, depth + 1);
                sb.append(',');
            }
            sb.append(']');
            return;
        }
        sb.append(o.getClass().getSimpleName()).append('#').append(o);
    }

    public static String sha256(String s) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // ── 小工具 ──

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        if (o instanceof Map<?, ?> m) {
            Map<String, Object> r = new LinkedHashMap<>();
            m.forEach((k, v) -> r.put(String.valueOf(k), v));
            return r;
        }
        return new LinkedHashMap<>();
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    private static String strOr(Object o, String dft) {
        return o == null ? dft : String.valueOf(o);
    }

    private static String trim(String s) {
        return s == null ? null : s.strip();
    }

    private static int intOr(Object o, int dft) {
        if (o instanceof Number n) {
            return n.intValue();
        }
        if (o == null) {
            return dft;
        }
        try {
            return Integer.parseInt(String.valueOf(o).strip());
        } catch (NumberFormatException e) {
            return dft;
        }
    }

    private static boolean boolOr(Object o, boolean dft) {
        if (o instanceof Boolean b) {
            return b;
        }
        return o == null ? dft : Boolean.parseBoolean(String.valueOf(o));
    }

    private static List<String> strList(Object o) {
        if (o instanceof List<?> l) {
            List<String> r = new ArrayList<>();
            l.forEach(e -> r.add(String.valueOf(e)));
            return List.copyOf(r);
        }
        return List.of();
    }

    private static com.acme.risk.model.Effect parseEffect(String s) {
        if (s == null) {
            return null;
        }
        try {
            return com.acme.risk.model.Effect.valueOf(s.strip().toUpperCase());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static com.acme.risk.model.ReasonCategory parseCategory(String s) {
        if (s == null) {
            return com.acme.risk.model.ReasonCategory.POLICY;
        }
        try {
            return com.acme.risk.model.ReasonCategory.valueOf(s.strip().toUpperCase());
        } catch (IllegalArgumentException e) {
            return com.acme.risk.model.ReasonCategory.POLICY;
        }
    }
}
