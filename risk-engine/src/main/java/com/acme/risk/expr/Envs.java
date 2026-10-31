package com.acme.risk.expr;

import java.util.Collection;
import java.util.Map;

/**
 * env 类型守卫。
 * <p>这道校验看起来多余（env 是我们自己构造的），但它挡住的是<b>属性访问糖</b>的滥用：
 * Aviator 允许 {@code payload.x} 这种写法，当 x 是 Map 时安全，当 x 是任意对象时会走反射 getter。
 * 一旦有人把实体类（或反序列化出来的任意对象）塞进 payload，属性糖就成了反射入口。
 * 所以：env 只允许"数据"，不允许"对象"。
 */
public final class Envs {

    private static final int MAX_DEPTH = 8;

    private Envs() {}

    public static void assertSafe(Map<String, Object> env) {
        if (env == null) {
            throw new ExprException("E_ENV_NULL", "env must not be null");
        }
        for (Map.Entry<String, Object> e : env.entrySet()) {
            check(e.getValue(), e.getKey(), 0);
        }
    }

    private static void check(Object v, String path, int depth) {
        if (depth > MAX_DEPTH) {
            throw new ExprException("E_ENV_TOO_DEEP", "env nested too deep at " + path);
        }
        if (v == null || v instanceof String || v instanceof Number || v instanceof Boolean
                || v instanceof Character || v instanceof Enum<?>) {
            return;
        }
        if (v instanceof Map<?, ?> m) {
            for (Map.Entry<?, ?> e : m.entrySet()) {
                if (!(e.getKey() instanceof String k)) {
                    throw new ExprException("E_ENV_TYPE_FORBIDDEN",
                            "non-string key at " + path + " -> " + e.getKey());
                }
                check(e.getValue(), path + "." + k, depth + 1);
            }
            return;
        }
        if (v instanceof Collection<?> c) {
            int i = 0;
            for (Object o : c) {
                check(o, path + "[" + (i++) + "]", depth + 1);
            }
            return;
        }
        throw new ExprException("E_ENV_TYPE_FORBIDDEN",
                "forbidden env value type at " + path + ": " + v.getClass().getName()
                        + "（只允许 String/Number/Boolean/Map/Collection，防止属性访问糖走反射）");
    }
}
