# risk-platform (Go 云原生风控与认证安全平台)

`github.com/chinwe/risk-platform` 是面向安防 VSaaS 与多租户业务的 Go 云原生风险决策微服务与认证安全工具链，提供毫秒级在线风险决策（`risk-service`）、离线批量回放与 CI 门禁（`risk-replay`）以及黑盒越权探测（`authz-probe`）。

详细分层架构、主决策时序、全部 22 条内置规则、31 项编译期门禁错误码、28 个 HTTP 契约、16 类 Redis Cluster 键空间、25 项 Prometheus 指标、TLA+ 形式化验证与部署规范请参阅 **[详细架构与系统设计文档 (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)**（由 `make doc-check` 在 CI 中自动防漂移校验）。

## 核心能力（PR #1 – #28）

| 能力域 | 核心实现 |
|---|---|
| **CEL 安全规则引擎与编译期门禁** | `cel-go` 非图灵完备沙箱（线性 RE2、`cel.CostLimit(10000)`）、31 项启动期 Fail-Fast 编译门禁（含人脸核验非生物替代、防硬编码、防 ReDoS、内嵌 `hit`/`miss`/`boundary` 自测）与精确复刻 Java `Objects.hash` 的确定性阈值抖动（`StableJitter`） |
| **降级优先矩阵、跨 Pod 协调与 TLA+ 形式化验证** | 严格按 `Idempotency -> Degrade -> FeatureFetch -> PolicyRouter` 编排；五类动作降级矩阵与时间窗迟滞状态机；单键 Redis Lua 分布式租约与防复活跨 Pod 手动解除收敛（由 `.agents/skills/verify-degrade-formal/` 经 TLC `v1.7.4` 穷举 36,984 状态验证）；`DecisionView` 严格白名单脱敏 |
| **有界/分布式决策幂等与跨 Pod Replay** | 本机有界幂等与 FIFO `MemoryDecisionStore`（防长跑 OOM）；多副本 `SET NX EX` 决策幂等收敛（`risk:decide:idemp:{tenant}:{key}`）与 `TieredDecisionStore` 跨 Pod `/v1/risk/replay`（回源 Redis 且不重复写 JSONL 审计） |
| **22 条规则与六大纵深安全子域** | 覆盖撞库/短信轰炸/异地 ATO/导出异常（`R-01`–`R-04`）、W3C DBSC 会话绑定与 PoP（`R-05`）、OAuth Device Code 与找回降级（`R-06`–`R-07`）、AI Agent OBO 委托链与 HITL 审批（`R-08`/`R-13`）、VSaaS 设备/NVR 与跨租户 Space 隔离/偷窥防御（`R-09`–`R-10`/`R-17`–`R-18`）、OpenID SSF/JWKS 信号反写与事件总线（`R-11`–`R-12`）、注册漏斗/双槽位零明文 OTP/动态滑块（`R-14`–`R-15`）及双轨设备指纹防克隆（`R-16`） |
| **安防 VSaaS 多租户策略分层** | 支持 `consumer`/`pro_installer`/`enterprise` 租户层级与租户级单层覆写（`R-01-PRO`、`R-09-PRO`、`R-10-PRO`、`R-18-PRO`），按 `tenant_id > tenant_tier > priority > rule_id` 裁决，并强制 `compliance_floor` 合规底线不可削弱 |
| **灰度/影子路由、无锁热加载与控制面** | `PolicyRouter` 支持 `primary_only`/`shadow`/`canary` 与 SHA-256 确定性分桶；影子评估对主计数器零污染；`SIGHUP` 双规则集 `atomic.Pointer` 无锁热加载；独立端口 `AdminServer` 配合 `risk:policy:routing` 单调 `Revision` 跨 Pod 收敛 |
| **Redis Cluster 适配层与异步 JSONL 审计** | 官方 `rueidis v1.0.80` 原生 Cluster 路由与 `EVALSHA` 缓存；10s 分桶滑动窗口 Hash Lua 与 1m 分桶 HLL 去重基数；实时事件摄入 `POST /v1/events/ingest`；异步有界 JSONL 审计存储（`SIGTERM` + `-shutdown-drain-delay` 优雅排空） |
| **离线批量回放与黑盒越权探测 CLI** | `risk-replay` 消费线上 JSONL 审计日志执行双跑确定性校验与 `newRejectRate`/`newChallengeRate`/`iFCR` CI 门禁；`authz-probe` 通过 Go AST 常量折叠 + Spring 注解扫描实施跨租户、列表泄露与存在性泄露探测 |
| **全链路验证、文档门禁与 E2E 自动化** | `scripts/verify.sh` 6 道验证门禁 + `scripts/doc_check.sh` 文档防漂移门禁 + `make bench` 基准门禁 + `test/e2e/e2e_test.go` 23 个进程级黑盒 E2E 测试套件 |

## 快速开始

```bash
# 1. 运行全量 6 道验证门禁（go vet / arch_check + doc_check / race 单测 / 真实 HTTP / authz-probe / risk-replay）
make verify

# 2. 单独校验架构不变量与详细设计文档同步
make doctor
make doc-check

# 3. 单独运行 23 个进程级 E2E 自动化测试套件（含双副本 Redis Cluster 协议、跨 Pod 幂等/回放/降级/路由收敛）
make e2e

# 4. 运行多副本降级协调器 TLA+ 形式化验证与代码级穷举检查
bash .agents/skills/verify-degrade-formal/scripts/check.sh

# 5. 启动 risk-service 在线微服务（默认监听 :8080）
make run

# 6. 运行 authz-probe 内置靶机演示（检出 3 个越权/泄露缺陷，返回退出码 1）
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
