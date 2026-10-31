package com.acme.testkit.mock;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 演示用靶机：一个"故意写错"的迷你服务，用来证明测试框架真的能抓到问题。
 * <p>为什么要有一个靶机：只交付一个"能编译、用例数 200、全部通过"的测试工具，
 * 谁也不知道它是真能抓问题，还是所有结论都是假的。靶机上埋了三类典型缺陷：
 * <ol>
 *   <li>{@code GET /api/cameras/{id}} —— <b>不校验归属</b>，返回别人的数据（最常见的那种越权）</li>
 *   <li>{@code GET /api/orgs/{orgId}/channels} —— 403 与 404 可区分，<b>可枚举资源</b></li>
 *   <li>{@code GET /api/cameras} —— 列表接口<b>不做范围过滤</b>，把全租户数据一起返回</li>
 * </ol>
 * 另外两个接口是"写对了"的对照组，用来验证工具不会误报。
 */
public final class MockTargetServer implements AutoCloseable {

    public static final String TOKEN_A = "Bearer tok-A";
    public static final String TOKEN_B = "Bearer tok-B";
    public static final String CAM_A = "cam_A1";
    public static final String CAM_B = "cam_B1";
    public static final String ORG_A = "org_A";
    public static final String ORG_B = "org_B";

    private static final Pattern P_TENANT_CAMERA = Pattern.compile("^/api/tenants/([^/]+)/cameras/([^/]+)$");
    private static final Pattern P_CAMERA = Pattern.compile("^/api/cameras/([^/]+)$");
    private static final Pattern P_ORG_CHANNELS = Pattern.compile("^/api/orgs/([^/]+)/channels$");

    private final HttpServer server;
    private final boolean leakScoreInRiskResponse;

    public MockTargetServer(boolean leakScoreInRiskResponse) throws IOException {
        this.leakScoreInRiskResponse = leakScoreInRiskResponse;
        this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::route);
        server.setExecutor(null);
    }

    public String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public void start() {
        server.start();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    private void route(HttpExchange ex) throws IOException {
        String path = ex.getRequestURI().getPath();
        String token = ex.getRequestHeaders().getFirst("Authorization");
        String tenant = tenantOf(token);
        String method = ex.getRequestMethod();

        try {
            if (tenant == null) {
                json(ex, 401, "{\"code\":\"UNAUTHORIZED\"}");
                return;
            }

            if (path.equals("/v1/risk/evaluate") && method.equals("POST")) {
                risk(ex, tenant);
                return;
            }

            // ✅ 正确实现：校验路径里的租户与 token 的租户一致；不存在与无权返回同一个 404
            Matcher tc = P_TENANT_CAMERA.matcher(path);
            if (tc.matches()) {
                String pathTenant = tc.group(1);
                String camId = tc.group(2);
                if (!pathTenant.equals(tenant) || !exists(camId)) {
                    json(ex, 404, "{\"code\":\"NOT_FOUND\"}");
                    return;
                }
                json(ex, 200, camera(camId, pathTenant));
                return;
            }

            // ❌ 缺陷 1：只看 ID 存在，不看归属
            Matcher cam = P_CAMERA.matcher(path);
            if (cam.matches()) {
                String camId = cam.group(1);
                if (!exists(camId)) {
                    json(ex, 404, "{\"code\":\"NOT_FOUND\"}");
                    return;
                }
                json(ex, 200, camera(camId, ownerOf(camId)));
                return;
            }

            // ❌ 缺陷 2：存在但无权 → 403；不存在 → 404。响应可区分，等于可枚举
            Matcher oc = P_ORG_CHANNELS.matcher(path);
            if (oc.matches()) {
                String orgId = oc.group(1);
                if (orgId.equals(ORG_A) || orgId.equals(ORG_B)) {
                    if (!orgId.equals(ownerOrg(tenant))) {
                        json(ex, 403, "{\"code\":\"FORBIDDEN\"}");
                        return;
                    }
                    json(ex, 200, "{\"channels\":[]}");
                    return;
                }
                json(ex, 404, "{\"code\":\"NOT_FOUND\"}");
                return;
            }

            // ❌ 缺陷 3：列表接口不做范围过滤
            if (path.equals("/api/cameras") && method.equals("GET")) {
                json(ex, 200, "{\"items\":[" + camera(CAM_A, "t_A") + "," + camera(CAM_B, "t_B") + "]}");
                return;
            }

            // ✅ 正确实现：导出类接口在越权场景一律拒绝
            if (path.equals("/api/video/export") && method.equals("POST")) {
                json(ex, 403, "{\"code\":\"FORBIDDEN\"}");
                return;
            }

            json(ex, 404, "{\"code\":\"NOT_FOUND\"}");
        } finally {
            ex.close();
        }
    }

    private void risk(HttpExchange ex, String tenant) throws IOException {
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        int n = body.length();
        String effect = n > 200 ? "CHALLENGE" : "PASS";
        String resp = leakScoreInRiskResponse
                ? "{\"decisionId\":\"dec_1\",\"effect\":\"" + effect + "\",\"reasonCategory\":\"POLICY\","
                    + "\"ttlSec\":300,\"obligations\":[],\"degraded\":false,"
                    + "\"evaluatedAt\":\"2026-10-31T09:00:00+08:00\","
                    + "\"score\":62,\"matchedRuleId\":\"R-03\"}"
                : "{\"decisionId\":\"dec_1\",\"effect\":\"" + effect + "\",\"reasonCategory\":\"POLICY\","
                    + "\"ttlSec\":300,\"obligations\":[],\"degraded\":false,"
                    + "\"evaluatedAt\":\"2026-10-31T09:00:00+08:00\"}";
        json(ex, 200, resp);
    }

    private static String tenantOf(String auth) {
        if (auth == null) {
            return null;
        }
        if (auth.contains("tok-A")) {
            return "t_A";
        }
        if (auth.contains("tok-B")) {
            return "t_B";
        }
        return null;
    }

    private static boolean exists(String camId) {
        return CAM_A.equals(camId) || CAM_B.equals(camId);
    }

    private static String ownerOf(String camId) {
        return CAM_A.equals(camId) ? "t_A" : "t_B";
    }

    private static String ownerOrg(String tenant) {
        return "t_A".equals(tenant) ? ORG_A : ORG_B;
    }

    private static String camera(String id, String tenant) {
        return "{\"cameraId\":\"" + id + "\",\"tenantId\":\"" + tenant + "\",\"name\":\"cam\"}";
    }

    private static void json(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }
}
