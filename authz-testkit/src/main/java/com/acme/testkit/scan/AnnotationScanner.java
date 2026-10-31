package com.acme.testkit.scan;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * 从源码枚举"资源类接口"（§15.3 第 ① 步）。
 * <p>为什么扫源码而不是扫运行时：运行时枚举需要跑起来 + 拿 token + 知道所有路由，
 * 而 CI 里最可靠的信号源是源码本身。代价是看不到动态注册的路由（如网关转发），
 * 这一点在报告里如实标注为"未覆盖"，不假装扫全了。
 * <p>为什么不用反射扫注解：骨架不依赖 Spring，且在 CI 里编译整个业务工程代价高。
 * 纯文本扫描的取舍是"可能多扫到注释里的示例"，所以报告里带行号，人工一眼可核对。
 */
public final class AnnotationScanner {

    private static final Pattern MAPPING = Pattern.compile(
            "@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\\b");

    private static final Pattern PATH_VAR = Pattern.compile("\\{(\\w+)}");
    private static final Pattern QUOTED = Pattern.compile("\"([^\"]*)\"");
    private static final Pattern CLASS_DECL = Pattern.compile("\\b(class|interface)\\s+(\\w+)");

    private AnnotationScanner() {}

    public static List<EndpointSpec> scan(Path sourceRoot) throws IOException {
        List<EndpointSpec> out = new ArrayList<>();
        try (Stream<Path> files = Files.walk(sourceRoot)) {
            List<Path> javaFiles = files
                    .filter(p -> p.toString().endsWith(".java"))
                    .sorted()
                    .toList();
            for (Path f : javaFiles) {
                out.addAll(scanFile(sourceRoot, f));
            }
        }
        return out;
    }

    static List<EndpointSpec> scanFile(Path root, Path file) throws IOException {
        String text = Files.readString(file, StandardCharsets.UTF_8);
        List<EndpointSpec> out = new ArrayList<>();

        Matcher classMatcher = CLASS_DECL.matcher(text);
        int classAt = text.length();
        String className = "Unknown";
        if (classMatcher.find()) {
            classAt = classMatcher.start();
            className = classMatcher.group(2);
        }

        // 类级 @RequestMapping：只认类声明之前的那一个
        String basePath = "";
        Matcher m = MAPPING.matcher(text);
        while (m.find() && m.start() < classAt) {
            if ("RequestMapping".equals(m.group(1))) {
                String path = firstQuoted(text, m.end());
                if (path != null) {
                    basePath = trimSlash(path);
                }
                break;
            }
        }

        m = MAPPING.matcher(text);
        while (m.find()) {
            if (m.start() < classAt) {
                continue;
            }
            String ann = m.group(1);
            String method = httpMethodOf(ann);
            String sub = firstQuoted(text, m.end());
            String full = join(basePath, trimSlash(sub == null ? "" : sub));
            if (full.isBlank()) {
                continue;
            }
            List<String> vars = new ArrayList<>();
            Matcher vm = PATH_VAR.matcher(full);
            while (vm.find()) {
                vars.add(vm.group(1));
            }
            int line = lineOf(text, m.start());
            out.add(new EndpointSpec(method, full, List.copyOf(vars), className,
                    methodNameAt(text, m.start()), relativize(root, file), line, kindOf(full, vars)));
        }
        return out;
    }

    private static EndpointSpec.Kind kindOf(String path, List<String> vars) {
        String p = path.toLowerCase(Locale.ROOT);
        if (p.contains("export") || p.contains("download")) {
            return EndpointSpec.Kind.EXPORT;
        }
        if (p.contains("batch") || p.contains("bulk")) {
            return EndpointSpec.Kind.BATCH;
        }
        if (p.contains("share")) {
            return EndpointSpec.Kind.SHARE;
        }
        return vars.isEmpty() ? EndpointSpec.Kind.LIST : EndpointSpec.Kind.DETAIL;
    }

    private static String httpMethodOf(String annotation) {
        return switch (annotation) {
            case "GetMapping" -> "GET";
            case "PostMapping" -> "POST";
            case "PutMapping" -> "PUT";
            case "DeleteMapping" -> "DELETE";
            case "PatchMapping" -> "PATCH";
            default -> "GET";
        };
    }

    /** 取注解括号里的第一个字符串字面量；无括号或无字面量返回 null。 */
    private static String firstQuoted(String text, int from) {
        int i = skipSpaces(text, from);
        if (i >= text.length() || text.charAt(i) != '(') {
            return null;
        }
        int end = matchingParen(text, i);
        if (end < 0) {
            return null;
        }
        Matcher q = QUOTED.matcher(text.substring(i, end));
        return q.find() ? q.group(1) : null;
    }

    private static String methodNameAt(String text, int annotationStart) {
        int paren = text.indexOf(')', annotationStart);
        int brace = text.indexOf('{', Math.max(paren, annotationStart));
        if (brace < 0) {
            return "?";
        }
        Matcher id = Pattern.compile("(\\w+)\\s*\\(").matcher(text.substring(brace, Math.min(text.length(), brace + 120)));
        return id.find() ? id.group(1) : "?";
    }

    private static int matchingParen(String s, int open) {
        int depth = 0;
        boolean inString = false;
        for (int i = open; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '"' && (i == 0 || s.charAt(i - 1) != '\\')) {
                inString = !inString;
            }
            if (inString) {
                continue;
            }
            if (c == '(') {
                depth++;
            } else if (c == ')') {
                depth--;
                if (depth == 0) {
                    return i;
                }
            }
        }
        return -1;
    }

    private static int skipSpaces(String s, int from) {
        int i = from;
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) {
            i++;
        }
        return i;
    }

    private static int lineOf(String text, int index) {
        int line = 1;
        for (int i = 0; i < index && i < text.length(); i++) {
            if (text.charAt(i) == '\n') {
                line++;
            }
        }
        return line;
    }

    private static String relativize(Path root, Path file) {
        try {
            return root.relativize(file).toString();
        } catch (IllegalArgumentException e) {
            return file.getFileName().toString();
        }
    }

    private static String join(String base, String sub) {
        String b = trimSlash(base);
        String s = trimSlash(sub);
        if (b.isEmpty()) {
            return "/" + s;
        }
        if (s.isEmpty()) {
            return "/" + b;
        }
        return "/" + b + "/" + s;
    }

    private static String trimSlash(String s) {
        String r = s == null ? "" : s.strip();
        while (r.startsWith("/")) {
            r = r.substring(1);
        }
        while (r.endsWith("/")) {
            r = r.substring(0, r.length() - 1);
        }
        return r;
    }
}
