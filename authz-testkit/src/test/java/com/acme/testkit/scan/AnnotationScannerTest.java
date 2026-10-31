package com.acme.testkit.scan;

import com.acme.testkit.demo.DemoAssets;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 源码枚举（§15.3 第 ① 步）：路径拼接、路径变量提取、类别推断。 */
class AnnotationScannerTest {

    @TempDir
    static Path tmp;

    private static List<EndpointSpec> endpoints;

    @BeforeAll
    static void scan() throws Exception {
        Path dir = DemoAssets.extractTo(tmp.resolve("app"));
        endpoints = AnnotationScanner.scan(dir);
    }

    @Test
    @DisplayName("五个控制器全部被扫到，且类级 @RequestMapping 与方法路径正确拼接")
    void findsAllEndpoints() {
        Map<String, EndpointSpec> byPath = endpoints.stream()
                .collect(Collectors.toMap(EndpointSpec::display, Function.identity()));

        assertTrue(byPath.containsKey("GET /api/cameras/{cameraId}"), byPath.keySet().toString());
        assertTrue(byPath.containsKey("GET /api/tenants/{tenantId}/cameras/{cameraId}"), byPath.keySet().toString());
        assertTrue(byPath.containsKey("GET /api/orgs/{orgId}/channels"), byPath.keySet().toString());
        assertTrue(byPath.containsKey("GET /api/cameras"), byPath.keySet().toString());
        assertTrue(byPath.containsKey("POST /api/video/export"), byPath.keySet().toString());
        assertEquals(5, endpoints.size());
    }

    @Test
    @DisplayName("路径变量按出现顺序提取")
    void extractsPathVariables() {
        EndpointSpec ep = endpoints.stream()
                .filter(e -> e.fullPath().equals("/api/tenants/{tenantId}/cameras/{cameraId}"))
                .findFirst().orElseThrow();
        assertEquals(List.of("tenantId", "cameraId"), ep.pathVars());
    }

    @Test
    @DisplayName("类别推断：详情/列表/导出各不相同")
    void infersKind() {
        assertEquals(EndpointSpec.Kind.DETAIL, kindOf("/api/cameras/{cameraId}"));
        assertEquals(EndpointSpec.Kind.LIST, kindOf("/api/cameras"));
        assertEquals(EndpointSpec.Kind.EXPORT, kindOf("/api/video/export"));
    }

    @Test
    @DisplayName("报告必须带源码位置，否则开发不知道该改哪一行")
    void carriesSourceLocation() {
        for (EndpointSpec ep : endpoints) {
            assertTrue(ep.sourceFile().endsWith(".java"), ep.sourceFile());
            assertTrue(ep.sourceLine() > 0, ep.display());
            assertTrue(ep.controller() != null && !ep.controller().isBlank());
        }
    }

    private EndpointSpec.Kind kindOf(String path) {
        return endpoints.stream().filter(e -> e.fullPath().equals(path))
                .findFirst().orElseThrow().kind();
    }
}
