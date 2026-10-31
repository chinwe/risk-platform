package com.acme.risk.expr;

/**
 * 求值上下文。为什么不直接把这些塞进 env：
 * <p>塞进 env 意味着规则表达式能读到并<b>写</b>它们（env 是普通 Map），
 * 一条规则就能改掉别的规则看到的 sid，抖动随之失效。
 * ThreadLocal 让"当前是谁在求值"对表达式不可见，只对内置函数可见。
 *
 * @param nowMillis 本次决策的固定时刻。now() 取它而不是真实时钟 —— 否则同一份快照回放会得到不同结果。
 */
public final class EvalContext {

    public record Ctx(String sid, String ruleId, String tenantId, long nowMillis) {}

    private static final ThreadLocal<Ctx> CURRENT = new ThreadLocal<>();

    private EvalContext() {}

    public static void set(Ctx ctx) {
        CURRENT.set(ctx);
    }

    public static void clear() {
        CURRENT.remove();
    }

    public static Ctx current() {
        return CURRENT.get();
    }
}
