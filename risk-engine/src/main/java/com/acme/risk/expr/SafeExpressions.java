package com.acme.risk.expr;

import com.acme.risk.jitter.StableJitter;
import com.googlecode.aviator.AviatorEvaluator;
import com.googlecode.aviator.AviatorEvaluatorInstance;
import com.googlecode.aviator.EvalMode;
import com.googlecode.aviator.Expression;
import com.googlecode.aviator.Feature;
import com.googlecode.aviator.Options;

import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * 沙箱表达式（§6.3，控制点 C-13）。三项硬化，缺一不可：
 * <ol>
 *   <li>关闭 {@code new} / {@code use} / 静态方法 / 静态字段 / 模块 / lambda / 赋值 / 循环，允许类集合置空；</li>
 *   <li>只注册白名单函数，未注册函数在<b>编译期</b>就不存在；</li>
 *   <li>执行预算：单次求值 10 ms 超时、循环上限 1000（循环特性已被关掉，这一项是双保险）。</li>
 * </ol>
 * 另外两条容易被忽略但同等重要：
 * <ul>
 *   <li>{@code EVAL_MODE=INTERPRETER}：不走 ASM 代码生成。少一条"生成字节码"的路径，就少一类逃逸面。</li>
 *   <li>解释器而非编译模式下，{@link Expression#getVariableNames()} / {@code getFunctionNames()}
 *       可以拿到静态依赖，编译期门禁因此能真做，而不是靠正则猜。</li>
 * </ul>
 */
public final class SafeExpressions {

    public static final int EVAL_TIMEOUT_MS = 10;
    public static final int MAX_LOOP_COUNT = 1000;

    /** 编译产物 + 静态依赖，供编译期门禁核对。 */
    public record Compiled(String source, Expression expression, Set<String> variables, Set<String> functions) {}

    private final AviatorEvaluatorInstance instance;

    public SafeExpressions(StableJitter jitter) {
        AviatorEvaluatorInstance inst = AviatorEvaluator.newInstance();

        Set<Feature> features = new HashSet<>(Feature.getCompatibleFeatures());
        features.removeAll(Set.of(
                Feature.NewInstance,
                Feature.Use,
                Feature.Module,
                Feature.StaticMethods,
                Feature.StaticFields,
                Feature.Lambda,
                Feature.Fn,
                Feature.ForLoop,
                Feature.WhileLoop,
                Feature.Assignment,
                Feature.Let,
                Feature.LexicalScope,
                Feature.ExceptionHandle,
                Feature.InternalVars,
                Feature.StringInterpolation));

        inst.setOption(Options.FEATURE_SET, features);
        // 允许类集合必须是"空集"，不能是"null 即默认"。默认值在升级版本时可能变宽。
        inst.setOption(Options.ALLOWED_CLASS_SET, Collections.<Class<?>>emptySet());
        inst.setOption(Options.ASSIGNABLE_ALLOWED_CLASS_SET, Collections.<Class<?>>emptySet());
        inst.setOption(Options.EVAL_MODE, EvalMode.INTERPRETER);
        inst.setOption(Options.EVAL_TIMEOUT_MS, EVAL_TIMEOUT_MS);
        inst.setOption(Options.MAX_LOOP_COUNT, MAX_LOOP_COUNT);
        inst.setOption(Options.NIL_WHEN_PROPERTY_NOT_FOUND, true);
        inst.setOption(Options.TRACE_EVAL, false);
        // 未注册函数：直接抛，绝不允许返回 nil —— 返回 nil 会让整条规则变成 false，规则静默失效
        inst.setFunctionMissing((name, env, args) -> {
            throw new ExprException("E_FUNCTION_NOT_ALLOWED", "函数不在白名单：" + name);
        });

        Functions.register(inst, jitter);
        this.instance = inst;
    }

    public Compiled compile(String source) {
        if (source == null || source.isBlank()) {
            throw new ExprException("E_SYNTAX", "表达式为空");
        }
        // 先过方言翻译层：and/or/in → &&/||/contains，并把换行折成空格。
        // 这两件事都在这里做，规则作者与门禁都只看 DSL 写法，不需要知道底层引擎的方言。
        String normalized = ExprTranslator.toAviator(source);
        try {
            Expression e = instance.compile(normalized, false);
            return new Compiled(normalized, e, Set.copyOf(e.getVariableNames()), Set.copyOf(e.getFunctionNames()));
        } catch (ExprException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new ExprException("E_SYNTAX", "表达式编译失败：" + rootMessage(e), e);
        }
    }

    /**
     * 求值。返回布尔。
     * <p>异常分类很重要：超时（E_TIMEOUT）和求值错误（E_EVAL）在规则层都要"跳过该规则"，
     * 但监控上必须分开计数——超时持续上升说明有人在做 ReDoS 或表达式写得太重，
     * 求值错误上升说明规则引用了一个永远为 null 的特征。
     */
    public boolean evalBoolean(Compiled compiled, Map<String, Object> env) {
        Envs.assertSafe(env);
        EvalContext.Ctx ctx = EvalContext.current();
        if (ctx == null) {
            throw new ExprException("E_NO_EVAL_CONTEXT", "求值必须在 EvalContext 内进行");
        }
        try {
            Object r = compiled.expression().execute(env);
            if (r instanceof Boolean b) {
                return b;
            }
            throw new ExprException("E_NOT_BOOLEAN", "表达式返回非布尔值：" + r);
        } catch (ExprException e) {
            throw e;
        } catch (com.googlecode.aviator.exception.TimeoutException e) {
            throw new ExprException("E_TIMEOUT",
                    "求值超时 > " + EVAL_TIMEOUT_MS + "ms，规则应被熔断：" + rootMessage(e), e);
        } catch (RuntimeException e) {
            ExprException inner = find(e);
            if (inner != null) {
                throw inner;
            }
            throw new ExprException("E_EVAL", "求值失败：" + rootMessage(e), e);
        }
    }

    private static ExprException find(Throwable t) {
        Throwable c = t;
        int guard = 0;
        while (c != null && guard++ < 10) {
            if (c instanceof ExprException ee) {
                return ee;
            }
            c = c.getCause();
        }
        return null;
    }

    private static String rootMessage(Throwable t) {
        Throwable c = t;
        int guard = 0;
        while (c.getCause() != null && c.getCause() != c && guard++ < 10) {
            c = c.getCause();
        }
        return c.getClass().getSimpleName() + ": " + c.getMessage();
    }
}
