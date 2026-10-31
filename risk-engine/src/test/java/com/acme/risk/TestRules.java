package com.acme.risk;

import com.acme.risk.dsl.RuleCompiler;
import com.acme.risk.dsl.RuleLoader;
import com.acme.risk.dsl.RuleSet;
import com.acme.risk.dsl.RuleSpec;
import com.acme.risk.expr.SafeExpressions;
import com.acme.risk.jitter.StableJitter;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** 测试夹具：从 classpath 读规则，编译成 RuleSet。 */
public final class TestRules {

    public static final List<String> FILES = List.of("R-01.yaml", "R-02.yaml", "R-03.yaml", "R-04.yaml");

    private TestRules() {}

    public static String resource(String path) {
        try (InputStream in = TestRules.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IllegalStateException("resource not found: " + path);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public static List<RuleSpec> specs() {
        List<RuleSpec> specs = new ArrayList<>();
        for (String f : FILES) {
            specs.add(RuleLoader.loadFromString(resource("/rules/" + f)));
        }
        return specs;
    }

    public static SafeExpressions expressions() {
        return new SafeExpressions(StableJitter.standard());
    }

    public static RuleSet ruleSet() {
        return new RuleCompiler(expressions()).compileAll("rs_test_001", specs());
    }

    /** 只编译指定规则（用于隔离用例）。 */
    public static RuleSet one(String file) {
        RuleSpec spec = RuleLoader.loadFromString(resource("/rules/" + file));
        return new RuleCompiler(expressions()).compileAll("rs_test_one", List.of(spec));
    }
}
