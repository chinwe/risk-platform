package com.acme.risk.dsl;

import java.util.List;

/**
 * 编译期门禁失败。一次抛出<b>全部</b>问题而不是第一个：
 * 规则作者改一次就能全改完，否则会陷入"改一个报一个"的往返。
 */
public class RuleCompileException extends RuntimeException {

    private final List<String> problems;

    public RuleCompileException(List<String> problems) {
        super("规则编译失败：" + problems.size() + " 项\n  - " + String.join("\n  - ", problems));
        this.problems = List.copyOf(problems);
    }

    public List<String> problems() {
        return problems;
    }

    public boolean has(String code) {
        return problems.stream().anyMatch(p -> p.startsWith("[" + code + "]"));
    }
}
