package com.acme.risk.expr;

/**
 * DSL 方言 → Aviator 方言的翻译层。
 * <p>为什么需要这一层：设计文档里的规则写法是<b>自然语言风格</b>
 * （{@code and} / {@code or} / {@code in}），而 Aviator 5.4.3 只认 {@code &&} / {@code ||}，
 * 且<b>不支持 {@code in} 运算符</b>。实测结论（不是推测）：
 * <pre>
 * a > 1 and b > 2     → SyntaxError: unexpect token '1'
 * a in ['x']          → SyntaxError: unexpect token 'a'
 * </pre>
 * 有两条路：让规则作者写 {@code &&} / {@code contains(...)}，或者在编译期翻译。
 * 选翻译，因为规则作者是风控运营而不是 Java 工程师，{@code in} 也更接近他们口头描述规则的方式。
 * <p>实现上用<b>逐字符扫描</b>而不是正则：
 * <ul>
 *   <li>翻译必须避开字符串字面量。规则里到处是 {@code 'idc'}、{@code 'brand'}：无脑替换会把
 *       {@code 'brand'} 改成 {@code 'br&&'}，得到一个永不匹配的条件 —— 这类 bug 表现为
 *       "规则就是不命中"，排查成本极高。</li>
 *   <li>{@code in} 的右侧列表<b>本身就含引号</b>（{@code ['idc','proxy']}），
 *       所以"先按引号切段再替换"的做法行不通，必须先识别出整个列表再改写。</li>
 * </ul>
 */
public final class ExprTranslator {

    private ExprTranslator() {}

    public static String toAviator(String dsl) {
        if (dsl == null) {
            return null;
        }
        // 换行折叠：DSL 里的多行是排版，不是语句分隔
        String flat = dsl.replaceAll("\\s*\\n\\s*", " ").strip();
        StringBuilder out = new StringBuilder(flat.length() + 16);
        int i = 0;
        boolean inString = false;

        while (i < flat.length()) {
            char c = flat.charAt(i);

            if (c == '\'') {
                inString = !inString;
                out.append(c);
                i++;
                continue;
            }

            if (!inString) {
                if (keywordAt(flat, i, "in")) {
                    int j = skipSpaces(flat, i + 2);
                    if (j < flat.length() && flat.charAt(j) == '[') {
                        int end = listEnd(flat, j);
                        if (end > j) {
                            String list = flat.substring(j, end + 1);
                            int idStart = trailingIdentifierStart(out);
                            if (idStart >= 0) {
                                String ident = out.substring(idStart).strip();
                                String elements = list.substring(1, list.length() - 1).strip();
                                out.setLength(idStart);
                                // Aviator 没有数组字面量，列表要写成 seq.list(...)
                                out.append("contains(seq.list(").append(elements).append("), ")
                                        .append(ident).append(')');
                                i = end + 1;
                                continue;
                            }
                        }
                    }
                }
                if (keywordAt(flat, i, "and")) {
                    out.append("&&");
                    i += 3;
                    continue;
                }
                if (keywordAt(flat, i, "or")) {
                    out.append("||");
                    i += 2;
                    continue;
                }
                if (keywordAt(flat, i, "null")) {
                    // Aviator 用 nil 表示空值，写 null 会报 "illegal identifier"
                    out.append("nil");
                    i += 4;
                    continue;
                }
                if (keywordAt(flat, i, "not")) {
                    out.append('!');
                    i = skipSpaces(flat, i + 3);
                    continue;
                }
            }

            out.append(c);
            i++;
        }
        return out.toString();
    }

    private static boolean keywordAt(String s, int at, String kw) {
        if (!s.startsWith(kw, at)) {
            return false;
        }
        int before = at - 1;
        int after = at + kw.length();
        if (before >= 0 && isIdentChar(s.charAt(before))) {
            return false;
        }
        return after >= s.length() || !isIdentChar(s.charAt(after));
    }

    private static int skipSpaces(String s, int from) {
        int i = from;
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) {
            i++;
        }
        return i;
    }

    /** 从 '[' 起找到配对的 ']'，期间跳过字符串字面量（列表元素本身带引号）。 */
    private static int listEnd(String s, int open) {
        boolean inString = false;
        int depth = 0;
        for (int i = open; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\'') {
                inString = !inString;
                continue;
            }
            if (inString) {
                continue;
            }
            if (c == '[') {
                depth++;
            } else if (c == ']') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    /** out 末尾那个标识符的起始下标（跳过尾部空格）；没有则 -1。 */
    private static int trailingIdentifierStart(StringBuilder out) {
        int end = out.length() - 1;
        while (end >= 0 && Character.isWhitespace(out.charAt(end))) {
            end--;
        }
        if (end < 0 || !isIdentChar(out.charAt(end))) {
            return -1;
        }
        int start = end;
        while (start >= 0 && isIdentChar(out.charAt(start))) {
            start--;
        }
        return start + 1;
    }

    private static boolean isIdentChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '.';
    }
}
