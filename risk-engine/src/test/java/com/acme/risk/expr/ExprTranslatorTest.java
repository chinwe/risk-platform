package com.acme.risk.expr;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** 方言翻译层：必须避开字符串字面量，否则规则会静默永不命中。 */
class ExprTranslatorTest {

    @Test
    @DisplayName("and/or 转成 &&/||，多行折叠为单行")
    void translatesBooleanKeywords() {
        assertEquals("a > 1 && b > 2", ExprTranslator.toAviator("a > 1 and b > 2"));
        assertEquals("a > 1 || b > 2", ExprTranslator.toAviator("a > 1 or b > 2"));
        assertEquals("a > 1 && (b > 2 || c > 3)",
                ExprTranslator.toAviator("a > 1\n  and (b > 2\n  or c > 3)"));
    }

    @Test
    @DisplayName("in 列表转成 contains([...], x)")
    void translatesInList() {
        assertEquals("contains(seq.list('idc', 'proxy'), asn_type)",
                ExprTranslator.toAviator("asn_type in ['idc', 'proxy']"));
    }

    @Test
    @DisplayName("字符串字面量里的 and 不能被替换（真实事故点）")
    void doesNotTouchStringLiterals() {
        assertEquals("brand == 'brand'", ExprTranslator.toAviator("brand == 'brand'"));
        assertEquals("payload.g == 'sand'", ExprTranslator.toAviator("payload.g == 'sand'"));
        assertEquals("x == 'or' && y == 1", ExprTranslator.toAviator("x == 'or' and y == 1"));
    }

    @Test
    @DisplayName("null 转成 nil（Aviator 不认 null 字面量）")
    void translatesNull() {
        assertEquals("sms_verify_ratio != nil", ExprTranslator.toAviator("sms_verify_ratio != null"));
    }

    @Test
    @DisplayName("not 转成 !")
    void translatesNot() {
        assertEquals("!(a > 1)", ExprTranslator.toAviator("not (a > 1)"));
    }

    @Test
    @DisplayName("已经是 Aviator 语法的表达式原样通过")
    void passthrough() {
        assertEquals("a > 1 && b > 2", ExprTranslator.toAviator("a > 1 && b > 2"));
    }
}
