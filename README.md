# risk-platform (Go 云原生风控与认证安全平台)

`github.com/chinwe/risk-platform` 是面向安防 VSaaS 与多租户业务的 Go 云原生风险决策微服务与认证安全工具链，提供毫秒级在线风险决策（`risk-service`）、离线批量回放与 CI 门禁（`risk-replay`）以及黑盒越权探测（`authz-probe`）。

详细分层架构、主决策时序、全部 31 项编译期门禁错误码、多租户策略分层、灰度热加载、外部适配层、SSF 信号与部署规范请参阅 **[详细架构设计文档 (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)**。

## 核心能力（PR #1 – #10）

| 能力域 | 核心实现 |
|---|---|
| **CEL 安全规则引擎与编译期门禁** | `cel-go` 非图灵完备沙箱（线性 RE2、`cel.CostLimit(10000)`）、31 项启动期 Fail-Fast 编译门禁（含人脸核验非生物替代合规门禁、防硬编码、防 ReDoS、内嵌 `hit`/`miss`/`boundary` 自测）与精确复刻 Java `Objects.hash` 的确定性阈值抖动（`StableJitter`） |
| **降级优先矩阵与白名单脱敏** | 严格按 `Idempotency -> Degrade -> FeatureFetch -> PolicyRouter` 编排；五类动作降级矩阵（`ENTRY`/`READ`/`WRITE`/`SENSITIVE`/`DEVICE_ACCESS`）与时间窗迟滞状态机；`DecisionView` 严格白名单外发，结构上隔离内部得分、命中规则与特征快照 |
| **登录后纵深防御与特征回退** | 内置 `R-01`~`R-08` 覆盖撞库、短信轰炸、异地 ATO、导出异常、DBSC/JA4 会话重放（`R-05`）、OAuth Device Code 钓鱼（`R-06`）、账号找回 AAL 降级（`R-07`）与 Agentic AI 工具调用防护（`R-08`）；支持 `FallbackDefault` / `FallbackChallenge` / `FallbackPass` 三级特征缺失回退 |
| **安防 VSaaS 多租户策略分层** | 支持 `consumer`/`pro_installer`/`enterprise` 租户层级与租户级单层覆写（如 `R-01-PRO` 覆写 `R-01`），按 `tenant_id > tenant_tier > priority > rule_id` 裁决，并强制 `compliance_floor` 合规底线不可削弱 |
| **灰度/影子路由与无锁热加载** | `PolicyRouter` 支持 `primary_only` / `shadow` / `canary` 三模式与 SHA-256 确定性分桶；影子评估对主规则计数器零污染；`SIGHUP` 双规则集全量校验后通过 `atomic.Pointer` 无锁切换，失败保留旧快照 |
| **零新增依赖外部适配层** | 纯 Go 标准库 RESP2 TCP Redis 滑动窗口特征适配器（10s 分桶 Hash Lua + L1 缓存 + 滚动错误率/P99 降级反馈）与异步有界 JSONL 审计存储（`SIGTERM` 优雅刷盘） |
| **OpenID SSF 信号接收** | `POST /v1/signals/ssf` 支持 RFC 8417/8935 Push Delivery（HS256 SET 验签、`iss`/`aud`/`iat` 校验、`jti` 防重放去重与 5 类 CAEP 事件处置路由） |
| **离线批量回放与越权探测 CLI** | `risk-replay` 消费线上 JSONL 审计日志执行双跑确定性校验与 `newRejectRate`/`newChallengeRate`/`iFCR` CI 门禁；`authz-probe` 通过 Go AST 常量折叠 + Spring 注解扫描实施跨租户、列表泄露与存在性泄露探测 |
| **全链路验证与 E2E 自动化测试** | `scripts/verify.sh` 6 道验证门禁 + `test/e2e/e2e_test.go` 8 个真实回环 TCP / 进程级黑盒 E2E 测试套件 |

## 快速开始

```bash
# 1. 运行全量 6 道验证门禁（go vet / arch_check / race 单测 / 真实 HTTP / authz-probe / risk-replay）
make verify

# 2. 运行全量竞态检测测试（含单元与 E2E）
make test

# 3. 单独运行进程级 E2E 自动化测试套件（含真实 TCP RESP2、Shadow/Canary/SIGHUP、SSF、JSONL->Replay 闭环）
make e2e

# 4. 启动 risk-service 在线微服务（默认监听 :8080）
make run

# 5. 运行 authz-probe 内置靶机演示（检出 3 个越权/泄露缺陷，返回退出码 1）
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
    "tenantTier": "consumer",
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

## 容器化与 K8s 部署

镜像构建与部署清单位于 `deploy/Dockerfile`（Distroless nonroot 静态二进制）及 `deploy/k8s/deployment.yaml`（含 `GOMEMLIMIT=400MiB`、`startupProbe`/`readinessProbe`/`livenessProbe`、`preStop` 优雅停机与 HPA），详见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#8-api-契约cli-参数prometheus-指标与部署要点)。
