# risk-platform (Go 云原生微服务版)

将 `chinwe/risk-platform` 改造为 Go 云原生微服务架构，完整保留原仓库的 27+ 条规则编译期门禁、降级优先矩阵、白名单脱敏视图、确定性阈值抖动与黑盒越权探测能力，并将运行时全面云原生化。

## 核心改造亮点

| 维度 | 原 Java 骨架 | Go 云原生版 |
|---|---|---|
| 规则表达式沙箱 | Aviator (`SafeExpressions` 剥离 15 特性) | **`cel-go`**（非图灵完备、RE2 线性正则、`cel.CostLimit(10000)`） |
| 规则编译与热更新 | 启动期静态加载 | 启动期 Fail-Fast 阻断 + 运行期 `SIGHUP` **`atomic.Pointer[RuleSet]` 无锁热切换** |
| 阈值抖动 (`StableJitter`) | `Objects.hash(sid, ruleId)` | 精确复刻 Java 32-bit 确定性哈希，保障多副本与 Java/Go 灰度双跑一致 |
| 滑动窗口 | 内存环形数组 | 保留内存单测实现 + 内置生产级 Redis Cluster Lua（10s 分桶 Hash + 1m HLL） |
| 服务形态与可观测性 | 无 HTTP/K8s 封装 | 独立 HTTP 微服务（`/v1/risk/evaluate`、`/v1/risk/replay`、`/healthz`、`/readyz`、`/metrics`、W3C `traceparent`、K8s 优雅停机） |
| 越权探测 (`authz-probe`) | Fat JAR + 正则文本扫描 | 静态编译单二进制 CLI + **`go/parser` AST 常量折叠扫描**（兼容 Spring 注解） |

## 快速开始

```bash
# 1. 运行全量竞态检测单测（含 R-01~R-04 规则自测、编译门禁、逃逸拦截、降级、回放与越权探测）
make test

# 2. 启动 risk-service 微服务
make run

# 3. 运行 authz-probe 内置靶机演示（命中 3 个越权/泄露缺陷，返回退出码 1）
make demo
```

## HTTP 接口示例

```bash
curl -s -X POST http://localhost:8080/v1/risk/evaluate \
  -H 'Content-Type: application/json' \
  -d '{
    "requestId": "req-001",
    "idempotencyKey": "idem-001",
    "subjectType": "user",
    "subjectId": "u_1001",
    "tenantId": "t_A",
    "action": "auth.login",
    "eventType": "auth.login",
    "sid": "sid-001",
    "payload": {"result": "fail"},
    "features": {
      "login_fail_accounts_ip24": 20,
      "did_account_cnt_7d": 3,
      "asn_type": "broadband"
    }
  }'
```

## K8s 部署

镜像构建与部署清单位于 `deploy/Dockerfile`（Distroless 静态二进制）及 `deploy/k8s/deployment.yaml`（含 `GOMEMLIMIT`、`startupProbe`、`readinessProbe`、`preStop` 优雅停机与 HPA）。
