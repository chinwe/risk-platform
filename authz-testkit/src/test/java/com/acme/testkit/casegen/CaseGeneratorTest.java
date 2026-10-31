package com.acme.testkit.casegen;

import com.acme.testkit.config.ProbeConfig;
import com.acme.testkit.scan.EndpointSpec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 用例生成（§15.3 第 ② 步）：四类用例齐全、双向、未覆盖不静默。 */
class CaseGeneratorTest {

    private static final ProbeConfig CONFIG = ProbeConfig.builder("http://localhost:1")
            .tokens("Bearer A", "Bearer B")
            .resource("cameraId", "cam_A1", "cam_B1")
            .resource("tenantId", "t_A", "t_B")
            .resource("orgId", "org_A", "org_B")
            .build();

    private static final EndpointSpec DETAIL = new EndpointSpec("GET", "/api/cameras/{cameraId}",
            List.of("cameraId"), "CameraController", "detail", "CameraController.java", 20,
            EndpointSpec.Kind.DETAIL);

    private static final EndpointSpec LIST = new EndpointSpec("GET", "/api/cameras",
            List.of(), "CameraListController", "list", "CameraListController.java", 15,
            EndpointSpec.Kind.LIST);

    private static final EndpointSpec EXPORT = new EndpointSpec("POST", "/api/video/export",
            List.of(), "ExportController", "export", "ExportController.java", 14,
            EndpointSpec.Kind.EXPORT);

    private final CaseGenerator gen = new CaseGenerator(CONFIG);

    @Test
    @DisplayName("详情接口生成三类用例：跨租户（正向）、跨租户（反向）、资源不存在")
    void detailCases() {
        CaseGenerator.Plan plan = gen.generate(List.of(DETAIL));
        assertEquals(3, plan.cases().size());
        assertTrue(plan.cases().stream().anyMatch(c -> c.type() == CaseType.NON_EXISTENT));
        assertEquals(2, plan.cases().stream().filter(c -> c.type() == CaseType.CROSS_TENANT).count());
        // 反向用例必须用 B 的身份打 A 的资源
        assertTrue(plan.cases().stream().anyMatch(c -> "B".equals(c.tokenRole())
                && c.path().contains("cam_A1")));
    }

    @Test
    @DisplayName("路径变量被替换成对方的资源 ID")
    void resolvesOtherTenantIds() {
        CaseGenerator.Plan plan = gen.generate(List.of(DETAIL));
        TestCase cross = plan.cases().stream()
                .filter(c -> c.type() == CaseType.CROSS_TENANT && "A".equals(c.tokenRole()))
                .findFirst().orElseThrow();
        assertEquals("/api/cameras/cam_B1", cross.path());
    }

    @Test
    @DisplayName("列表接口生成泄漏用例，导出接口生成 CRITICAL 级别的越权用例")
    void listAndExportCases() {
        CaseGenerator.Plan plan = gen.generate(List.of(LIST, EXPORT));
        assertTrue(plan.cases().stream().anyMatch(c -> c.type() == CaseType.LIST_LEAK));
        assertTrue(plan.cases().stream().anyMatch(c -> c.type() == CaseType.BULK_UNAUTHORIZED
                && c.type().severity() == CaseType.Severity.CRITICAL));
    }

    @Test
    @DisplayName("缺资源种子的接口进「未覆盖」清单，而不是被静默跳过")
    void unseededEndpointIsReported() {
        EndpointSpec device = new EndpointSpec("GET", "/api/devices/{deviceId}",
                List.of("deviceId"), "DeviceController", "detail", "DeviceController.java", 30,
                EndpointSpec.Kind.DETAIL);
        CaseGenerator.Plan plan = gen.generate(List.of(DETAIL, device));

        assertEquals(1, plan.uncovered().size());
        assertEquals("/api/devices/{deviceId}", plan.uncovered().get(0).fullPath());
        assertFalse(plan.cases().stream().anyMatch(c -> c.path().contains("deviceId")));
    }

    @Test
    @DisplayName("「资源不存在」用例必须真的放不存在的 ID，不能拿自己的资源去请求")
    void nonExistentCaseUsesFakeId() {
        CaseGenerator.Plan plan = gen.generate(List.of(DETAIL));
        TestCase nx = plan.cases().stream()
                .filter(c -> c.type() == CaseType.NON_EXISTENT)
                .findFirst().orElseThrow();

        // 拿自己的 cam_A1 去请求，服务端会老实返回 200，工具就会把一个正确实现判成越权
        assertFalse(nx.path().contains("cam_A1"), "不存在用例复用了自有资源 ID：" + nx.path());
        assertTrue(nx.path().contains(CONFIG.nonexistentId()), "未使用配置的不存在 ID：" + nx.path());
    }

    @Test
    @DisplayName("多段路径只把叶子变量换成不存在 ID，前置变量保留自有值")
    void nonExistentKeepsParentVars() {
        EndpointSpec detail = new EndpointSpec("GET", "/api/tenants/{tenantId}/cameras/{cameraId}",
                List.of("tenantId", "cameraId"), "TenantCameraController", "detail",
                "TenantCameraController.java", 40, EndpointSpec.Kind.DETAIL);
        CaseGenerator.Plan plan = gen.generate(List.of(detail));
        TestCase nx = plan.cases().stream()
                .filter(c -> c.type() == CaseType.NON_EXISTENT)
                .findFirst().orElseThrow();

        assertEquals("/api/tenants/t_A/cameras/" + CONFIG.nonexistentId(), nx.path());
    }

    @Test
    @DisplayName("管理接口额外生成垂直越权用例")
    void adminPathGetsVerticalCase() {
        EndpointSpec admin = new EndpointSpec("GET", "/api/admin/tenants",
                List.of(), "AdminController", "list", "AdminController.java", 12,
                EndpointSpec.Kind.LIST);
        CaseGenerator.Plan plan = gen.generate(List.of(admin));
        assertTrue(plan.cases().stream().anyMatch(c -> c.type() == CaseType.LIST_LEAK));
    }
}
