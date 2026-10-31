package com.acme.testkit.http;

import com.acme.testkit.casegen.TestCase;
import com.acme.testkit.config.ProbeConfig;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * 黑盒探测器。只用 JDK HttpClient，不引第三方库 ——
 * 这个工具要能贴进任何工程的 CI，多一个依赖就多一个"装不上"的理由。
 * <p>响应归一化（{@link Result#normalized()}）是存在性泄露检测的关键：
 * "资源不存在"和"存在但无权"的响应必须<b>逐字节等价</b>，归一化时只抹掉会自然变化的数字，
 * 不能抹掉 ID 形态本身 —— 抹多了会把真实的泄露差异也一起抹平，测试变成永远通过。
 */
public final class HttpProbe {

    public record Result(int status, String body, long latencyMs) {

        public boolean success() {
            return status >= 200 && status < 300;
        }

        public String normalized() {
            String b = body == null ? "" : body
                    .replaceAll("\\d+", "#")
                    .replaceAll("\\s+", " ")
                    .strip()
                    .toLowerCase(java.util.Locale.ROOT);
            return status + "|" + b;
        }
    }

    private final ProbeConfig config;
    private final HttpClient client;

    public HttpProbe(ProbeConfig config) {
        this.config = config;
        this.client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(config.timeoutMs()))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public Result send(TestCase c) throws IOException, InterruptedException {
        String token = "B".equals(c.tokenRole()) ? config.tokenB() : config.tokenA();
        return send(c.httpMethod() == null ? "GET" : c.httpMethod(), c.path(), token, c.body());
    }

    /** 底层请求，供风控探测套件等服务使用（它不走"资源越权"的用例模型）。 */
    public Result send(String method, String path, String token, String body)
            throws IOException, InterruptedException {
        String url = config.baseUrl() + path;

        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofMillis(config.timeoutMs()))
                .header(config.tokenHeader(), token)
                .header("Accept", "application/json");

        HttpRequest.BodyPublisher publisher = body == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(body);
        if (body != null) {
            b.header("Content-Type", "application/json");
        }
        b.method(method, publisher);

        long start = System.nanoTime();
        HttpResponse<String> resp = client.send(b.build(), HttpResponse.BodyHandlers.ofString());
        long ms = (System.nanoTime() - start) / 1_000_000;
        return new Result(resp.statusCode(), resp.body(), ms);
    }
}
