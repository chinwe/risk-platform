package com.acme.risk.expr;

import com.acme.risk.jitter.StableJitter;
import com.googlecode.aviator.AviatorEvaluatorInstance;
import com.googlecode.aviator.runtime.function.AbstractFunction;
import com.googlecode.aviator.runtime.type.AviatorBoolean;
import com.googlecode.aviator.runtime.type.AviatorObject;
import com.googlecode.aviator.runtime.type.AviatorRuntimeJavaType;
import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;

import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.function.BiPredicate;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * 函数白名单（§6.3）。<b>没有注册的函数在编译期就不存在</b>——不是运行时拒绝，是编译不过。
 * <p>两个刻意的取舍：
 * <ul>
 *   <li><b>没有 {@code any}/{@code all}</b>。它们需要 lambda，而 lambda 特性已关闭（能构造闭包就能绕过白名单）。
 *       白名单里放一个实际不可用的函数，比不放更糟：评审时看着"支持"，上线才发现编译不过。</li>
 *   <li><b>{@code now()} 不是真实时钟</b>，取的是本次决策的固定时刻（{@link EvalContext}）。
 *       若用 System.currentTimeMillis()，同一份快照回放会得到不同结果，ADR-R1"决策可回放"直接失效。</li>
 * </ul>
 */
public final class Functions {

    /** 允许在规则里出现的全部函数名。新增函数必须同时改这里、实现、以及 §6.3 文档表格。 */
    public static final Set<String> NAMES = Set.of(
            "abs", "min", "max", "ceil", "floor", "round",
            "size", "contains",
            "startsWith", "endsWith", "equalsIgnoreCase", "matches",
            "now", "hourOfDay", "dayOfWeek", "minutesBetween",
            "distanceKm", "sameProvince",
            "isNull", "coalesce",
            "jgte", "jgt", "jlte", "jlt",
            // 仅作为 `x in [a, b]` 的翻译目标存在，作者不应直接写 seq.* ：
            // Aviator 没有数组字面量，翻译层必须落到一个具体构造函数上。
            "seq.list");

    private static final ZoneId ZONE = ZoneId.of("Asia/Shanghai");

    private Functions() {}

    /**
     * 注意取值方式：统一用 {@code arg.getValue(env)}，不能用 {@code FunctionUtils.getJavaObject}。
     * 后者的前提是参数为 JavaType，而<b>字面量</b>（如 {@code jgte(x, 5)} 里的 5）传进来是 AviatorLong，
     * 直接抛 "ClassCastException: &lt;Long, 5&gt; is not a javaType"。
     * 这个坑只在"函数的参数写成字面量"时出现，所以最容易被漏测。
     */
    public static void register(AviatorEvaluatorInstance inst, StableJitter jitter) {
        // 数学
        put(inst, fn1("abs", v -> Math.abs(num(v, "abs"))));
        put(inst, fn2("min", (a, b) -> Math.min(num(a, "min"), num(b, "min"))));
        put(inst, fn2("max", (a, b) -> Math.max(num(a, "max"), num(b, "max"))));
        put(inst, fn1("ceil", v -> Math.ceil(num(v, "ceil"))));
        put(inst, fn1("floor", v -> Math.floor(num(v, "floor"))));
        put(inst, fn1("round", v -> (double) Math.round(num(v, "round"))));

        // 集合
        put(inst, fn1("size", Functions::size));
        put(inst, pred2("contains", Functions::contains));

        // 字符串
        put(inst, pred2("startsWith", (a, b) -> str(a).startsWith(str(b))));
        put(inst, pred2("endsWith", (a, b) -> str(a).endsWith(str(b))));
        put(inst, pred2("equalsIgnoreCase", (a, b) -> str(a).equalsIgnoreCase(str(b))));
        put(inst, pred2("matches", Functions::re2Matches));

        // 时间（now 取决策时刻，保证可回放）
        put(inst, fn0("now", () -> EvalContext.current() == null
                ? throwNoCtx()
                : (double) EvalContext.current().nowMillis()));
        put(inst, fn1("hourOfDay", v -> (double) toZdt(v).getHour()));
        put(inst, fn1("dayOfWeek", v -> (double) toZdt(v).getDayOfWeek().getValue()));
        put(inst, fn2("minutesBetween", (a, b) -> Math.abs(toMillis(a) - toMillis(b)) / 60000.0));

        // 地理
        put(inst, fn4("distanceKm", Functions::distanceKm));
        put(inst, pred2("sameProvince", (a, b) -> provinceOf(str(a)).equals(provinceOf(str(b)))));

        // 空值
        put(inst, pred1("isNull", v -> v == null));
        put(inst, fn2("coalesce", (a, b) -> a != null ? a : b));

        // 抖动阈值比较：阈值来自 (sid, ruleId) 稳定散列，不是字面量
        put(inst, jitterCmp("jgte", jitter, (v, t) -> v >= t));
        put(inst, jitterCmp("jgt", jitter, (v, t) -> v > t));
        put(inst, jitterCmp("jlte", jitter, (v, t) -> v <= t));
        put(inst, jitterCmp("jlt", jitter, (v, t) -> v < t));
    }

    // ────────────────────────── 实现细节 ──────────────────────────

    /**
     * 注册一个白名单函数。先 {@code removeFunction} 再 {@code addFunction}，不要直接 add。
     * <p>原因：{@code min} / {@code max} / {@code now} 是 Aviator 内置函数，直接 add 会打一条
     * {@code [Aviator WARN] The function 'xxx' is already exists, but is replaced with new one}。
     * 这条警告是<b>预期行为</b>——我们确实要覆盖它们（{@code now()} 必须取决策固定时刻，
     * 内置的取系统时钟，回放会不一致）。但每次建沙箱都刷几十行警告，会把真正该看的告警淹掉。
     */
    private static void put(AviatorEvaluatorInstance inst, com.googlecode.aviator.runtime.type.AviatorFunction fn) {
        inst.removeFunction(fn.getName());
        inst.addFunction(fn);
    }

    private static double num(Object o, String fn) {
        if (o == null) {
            throw new ExprException("E_FEATURE_NULL", fn + "() 收到 null：缺特征应在规则层跳过，不应走到求值");
        }
        if (o instanceof Number n) {
            return n.doubleValue();
        }
        try {
            return Double.parseDouble(String.valueOf(o));
        } catch (NumberFormatException e) {
            throw new ExprException("E_TYPE_MISMATCH", fn + "() 需要数值，实际是 " + o.getClass().getSimpleName());
        }
    }

    private static String str(Object o) {
        if (o == null) {
            throw new ExprException("E_FEATURE_NULL", "字符串函数收到 null");
        }
        return String.valueOf(o);
    }

    private static long toMillis(Object o) {
        if (o instanceof Number n) {
            return n.longValue();
        }
        try {
            return Instant.parse(String.valueOf(o)).toEpochMilli();
        } catch (RuntimeException e) {
            throw new ExprException("E_TYPE_MISMATCH", "无法解析时间：" + o);
        }
    }

    private static ZonedDateTime toZdt(Object o) {
        return Instant.ofEpochMilli(toMillis(o)).atZone(ZONE);
    }

    private static int size(Object o) {
        if (o == null) {
            return 0;
        }
        if (o instanceof Collection<?> c) {
            return c.size();
        }
        if (o instanceof Map<?, ?> m) {
            return m.size();
        }
        return String.valueOf(o).length();
    }

    private static boolean contains(Object a, Object b) {
        if (a == null) {
            return false;
        }
        if (a instanceof Collection<?> c) {
            return c.contains(b);
        }
        if (a instanceof Map<?, ?> m) {
            return m.containsKey(b);
        }
        return String.valueOf(a).contains(String.valueOf(b));
    }

    /** RE2 语法：线性时间，无回溯。这是防 ReDoS 的最后一道，编译期还要再扫一遍嵌套量词。 */
    private static boolean re2Matches(Object input, Object regex) {
        if (input == null) {
            return false;
        }
        try {
            Pattern p = Pattern.compile(String.valueOf(regex));
            return p.matcher(String.valueOf(input)).find();
        } catch (PatternSyntaxException e) {
            throw new ExprException("E_REGEX_REJECTED", "正则不被 RE2 接受：" + e.getMessage());
        }
    }

    private static double distanceKm(Object lat1, Object lon1, Object lat2, Object lon2) {
        double la1 = Math.toRadians(num(lat1, "distanceKm"));
        double lo1 = Math.toRadians(num(lon1, "distanceKm"));
        double la2 = Math.toRadians(num(lat2, "distanceKm"));
        double lo2 = Math.toRadians(num(lon2, "distanceKm"));
        double dLa = la2 - la1;
        double dLo = lo2 - lo1;
        double h = Math.sin(dLa / 2) * Math.sin(dLa / 2)
                + Math.cos(la1) * Math.cos(la2) * Math.sin(dLo / 2) * Math.sin(dLo / 2);
        return 2 * 6371.0 * Math.asin(Math.min(1.0, Math.sqrt(h)));
    }

    /** 省份归一：取"省/自治区/市"之前的部分。不追求精确，只用于"是否跨省"这类粗判。 */
    private static String provinceOf(String geo) {
        int i = geo.indexOf('省');
        if (i > 0) {
            return geo.substring(0, i);
        }
        int j = geo.indexOf('市');
        if (j > 0) {
            return geo.substring(0, j);
        }
        return geo;
    }

    private static Double throwNoCtx() {
        throw new ExprException("E_NO_EVAL_CONTEXT", "now() 必须在决策上下文内调用");
    }

    // ────────────────────────── 包装器 ──────────────────────────

    private static AbstractFunction fn0(String name, java.util.function.Supplier<Object> op) {
        return new AbstractFunction() {
            @Override
            public String getName() {
                return name;
            }

            @Override
            public AviatorObject call(Map<String, Object> env) {
                return AviatorRuntimeJavaType.valueOf(op.get());
            }
        };
    }

    private static AbstractFunction fn1(String name, Function<Object, Object> op) {
        return new AbstractFunction() {
            @Override
            public String getName() {
                return name;
            }

            @Override
            public AviatorObject call(Map<String, Object> env, AviatorObject a) {
                return AviatorRuntimeJavaType.valueOf(op.apply(a.getValue(env)));
            }
        };
    }

    private static AbstractFunction fn2(String name, BiFunction<Object, Object, Object> op) {
        return new AbstractFunction() {
            @Override
            public String getName() {
                return name;
            }

            @Override
            public AviatorObject call(Map<String, Object> env, AviatorObject a, AviatorObject b) {
                return AviatorRuntimeJavaType.valueOf(
                        op.apply(a.getValue(env), b.getValue(env)));
            }
        };
    }

    private static AbstractFunction fn4(String name, QuadFn op) {
        return new AbstractFunction() {
            @Override
            public String getName() {
                return name;
            }

            @Override
            public AviatorObject call(Map<String, Object> env, AviatorObject a, AviatorObject b,
                                      AviatorObject c, AviatorObject d) {
                return AviatorRuntimeJavaType.valueOf(op.apply(
                        a.getValue(env), b.getValue(env),
                        c.getValue(env), d.getValue(env)));
            }
        };
    }

    private static AbstractFunction pred1(String name, Predicate<Object> op) {
        return new AbstractFunction() {
            @Override
            public String getName() {
                return name;
            }

            @Override
            public AviatorObject call(Map<String, Object> env, AviatorObject a) {
                return op.test(a.getValue(env)) ? AviatorBoolean.TRUE : AviatorBoolean.FALSE;
            }
        };
    }

    private static AbstractFunction pred2(String name, BiPredicate<Object, Object> op) {
        return new AbstractFunction() {
            @Override
            public String getName() {
                return name;
            }

            @Override
            public AviatorObject call(Map<String, Object> env, AviatorObject a, AviatorObject b) {
                return op.test(a.getValue(env), b.getValue(env))
                        ? AviatorBoolean.TRUE : AviatorBoolean.FALSE;
            }
        };
    }

    private static AbstractFunction jitterCmp(String name, StableJitter jitter, BiPredicate<Double, Double> cmp) {
        return new AbstractFunction() {
            @Override
            public String getName() {
                return name;
            }

            @Override
            public AviatorObject call(Map<String, Object> env, AviatorObject a, AviatorObject b) {
                EvalContext.Ctx ctx = EvalContext.current();
                if (ctx == null) {
                    // 不静默按未抖动阈值比较：那等于"抖动被悄悄关掉"，是最难发现的一类失效
                    throw new ExprException("E_NO_EVAL_CONTEXT", name + "() 缺少 (sid, ruleId) 上下文");
                }
                double value = num(a.getValue(env), name);
                double base = num(b.getValue(env), name);
                double effective = jitter.effectiveThreshold(base, ctx.sid(), ctx.ruleId());
                return cmp.test(value, effective) ? AviatorBoolean.TRUE : AviatorBoolean.FALSE;
            }
        };
    }

    @FunctionalInterface
    private interface QuadFn {
        Object apply(Object a, Object b, Object c, Object d);
    }

    static List<String> names() {
        return NAMES.stream().sorted().toList();
    }
}
