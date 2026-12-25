# risk-platform 详细架构与系统设计文档

本文档是 `github.com/chinwe/risk-platform`（Go 云原生风险决策与认证安全平台）的**唯一权威详细设计文档**，覆盖 PR #1–#28 全部演进内容。文中所有包路径、规则 ID、编译错误码、HTTP 端点、Redis 键空间、CLI 参数、环境变量、Prometheus 指标与 E2E 场景均与当前代码库严格一致，并由 `scripts/doc_check.sh`（接入 `make doctor` / `make verify`）在 CI 中自动防漂移校验。

---

## 1. 系统定位、六边形分层架构与强制不变量

`risk-platform` 面向安防 VSaaS 与多租户云原生业务，提供毫秒级在线风险决策微服务（`cmd/risk-service`）、离线批量回放与 CI 变更门禁工具（`cmd/risk-replay`）以及黑盒越权探测工具（`cmd/authz-probe`）。

系统采用**六边形 / 清洁分层架构**，将 11 个纯领域内核与传输层、外部 I/O 适配层彻底解耦。全仓库直接第三方依赖严格锁定为 3 项：`github.com/google/cel-go`（`v0.24.1`）、`gopkg.in/yaml.v3`（`v3.0.1`）与 `github.com/redis/rueidis`（`v1.0.80`）；其余 HTTP 路由、Prometheus 指标直方图、JSONL 异步审计、JWKS 拉取、ES256/RS256/HS256 验签与 Go AST 扫描均基于 Go 标准库零依赖实现。

```mermaid
graph TD
    subgraph Entrypoints["入口层 (cmd/)"]
        RS["cmd/risk-service<br/>在线风控与安全治理微服务"]
        RR["cmd/risk-replay<br/>离线批量回放与 iFCR 门禁 CLI"]
        AP["cmd/authz-probe<br/>黑盒越权探测 CLI"]
    end

    subgraph TransportAndAdapters["传输层、编排层与外部适配层 (internal/)"]
        HTTP["internal/server<br/>数据面 HTTP + 隔离控制面 AdminServer"]
        SVC["internal/service<br/>RiskDecideService + TieredDecisionStore"]
        MET["internal/metrics<br/>无锁延迟直方图 Histogram"]
        REDIS["internal/adapter/redis<br/>rueidis Cluster + Lua + L1 缓存"]
        AUDIT["internal/adapter/audit<br/>异步有界 JSONL 审计存储"]
        JWKS["internal/adapter/jwks<br/>防 DoS 冷却 JWKS 拉取与缓存"]
        PROBE["internal/probe<br/>Go AST + Spring 注解越权探测"]
    end

    subgraph DomainKernel["11 个纯领域内核 (Zero net/http, os/exec, database/sql)"]
        ENG["internal/engine<br/>CEL 沙箱 / 31项门禁 / PolicyRouter / Replay"]
        DEG["internal/degrade<br/>迟滞状态机 / 降级矩阵 / 跨副本协调器"]
        FEAT["internal/feature<br/>滑动窗口 / 1m HLL / 事件摄入器"]
        SSF["internal/ssf<br/>RFC 8417/8935 SET 验签 / CAEP&RISC"]
        DBSC["internal/dbsc<br/>W3C DBSC ES256/RS256 PoP 会话绑定"]
        AGOV["internal/agentgov<br/>AI Agent OBO 委托链与 HITL 审批"]
        REG["internal/regfunnel<br/>注册漏斗 / 双槽位零明文 OTP / 滑块豁免"]
        DFP["internal/devicefp<br/>双轨设备指纹模糊合并与克隆分叉检测"]
        SPG["internal/spaceguard<br/>VSaaS 跨租户 Space 隔离与 PRO 临时授权"]
        CAT["internal/catalog<br/>61 活跃特征字典与 25 威胁编号目录"]
        MOD["internal/model<br/>领域模型与 DecisionView 严格白名单"]
    end

    RS --> HTTP & SVC & REDIS & AUDIT & JWKS & ENG & DEG & FEAT & SSF & DBSC & AGOV & REG & DFP & SPG
    RR --> ENG & MOD
    AP --> PROBE

    HTTP --> SVC & ENG & FEAT & SSF & DBSC & AGOV & REG & DFP & SPG & MET
    SVC --> ENG & DEG & FEAT & SSF & DBSC & AGOV & REG & DFP & SPG & MOD
    REDIS --> DEG & FEAT & SSF & DBSC & AGOV & REG & DFP & SPG & SVC & MET
    AUDIT --> MOD
    JWKS --> SSF
    ENG --> CAT & MOD
    DEG --> MOD
```

### 架构不变量（由 `scripts/arch_check.sh` 与 `scripts/doc_check.sh` 强制校验）

| 约束维度 | 适用范围 | 强制不变量 | 违背后果 |
|---|---|---|---|
| 纯领域内核解耦 | `internal/{catalog,model,degrade,engine,feature,ssf,dbsc,agentgov,regfunnel,devicefp,spaceguard}` | 禁止导入 `net/http`、`os/exec`、`database/sql` | `arch_check.sh` 阻断 |
| 适配层单向依赖 | `internal/adapter/...` | 禁止反向导入 `internal/server` 或 `cmd/...` | `arch_check.sh` 阻断 |
| 确定性哈希约束 | `internal/engine` (`jitter.go`, `router.go`) | 禁止导入 `hash/maphash`（进程随机种子破坏多副本与回放一致性） | `arch_check.sh` 阻断 |
| 外部契约白名单 | `internal/model/model.go` (`DecisionView`) | 禁止在 `DecisionView` 中暴露 `score`、`hits`、`featureSnapshot`、`ruleName`、`cohort`、`shadow`、`tenantTier` | `arch_check.sh` 与 E2E 阻断 |
| 最小直接依赖白名单 | `go.mod` | 直接依赖仅限 `cel-go`、`yaml.v3`、`rueidis` | `arch_check.sh` 阻断 |
| 决策管线顺序 | `internal/service/decide.go` | 严格按 `Idempotency -> Degrade -> FeatureFetch -> PolicyRouter` 执行 | 单测与 E2E 阻断 |
| 规则与热加载安全 | `internal/engine/compiler.go`, `router.go` | 启动 Fail-Fast；`SIGHUP` 全量门禁通过后 `atomic.Pointer` 原子切换，失败保留旧快照 | 启动退出 / `reload{outcome="rejected"}` |
| 代码注释纪律 | `internal/`, `cmd/`, `test/` | 禁止 `// Phase N`、`// Step N` 等过程旁白注释 | `arch_check.sh` 阻断 |
| 验证地图与文档防漂移 | `skills/verify-risk-platform/features/`, `docs/ARCHITECTURE.md` | 特性索引双向对齐；全部规则、HTTP 路由、CLI 参数、指标、E2E 用例须与本文档保持同步 | `arch_check.sh` / `doc_check.sh` 阻断 |

---

## 2. 主决策执行链路、有界/分布式幂等与跨 Pod 回放

### 主链路时序图

`RiskDecideService.Evaluate`（`internal/service/decide.go`）严格按 **`Idempotency -> Degrade -> FeatureFetch -> PolicyRouter`** 四阶段编排，确保幂等命中零规则求值、降级态不击穿下游特征源、单次特征拉取失败即时切入安全降级：

```mermaid
sequenceDiagram
    autonumber
    participant C as 调用方 (Gateway / IdP)
    participant H as HTTPServer (/v1/risk/evaluate)
    participant S as RiskDecideService
    participant I as IdempCache (本机有界 + Redis SET NX EX)
    participant D as degrade.Coordinator
    participant F as FeatureProvider (Redis/Window)
    participant R as PolicyRouter (atomic.Pointer)
    participant T as TieredDecisionStore (Local + Redis)

    C->>H: POST /v1/risk/evaluate (+ traceparent)
    H->>S: Evaluate(ctx, req, nowMs)
    alt 1. Idempotency 命中 (按 tenantId 隔离)
        S->>I: 先查本机有界缓存，未命中查 Redis (25ms, fail-open)
        I-->>S: 命中白名单 DecisionView (回填本机缓存)
        S-->>H: 直接返回缓存 DecisionView
    else 2. 检查分布式降级状态
        S->>D: State() = Strongest(local, manual, cluster)
        alt D1 或 D2 降级态
            S->>T: Save(Decision{Degraded: true})
            S->>I: PutDecisionIfAbsent (SET NX EX 收敛)
            S-->>H: 返回降级 DecisionView
        else NORMAL 正常态
            S->>F: 3. Fetch(fetchCtx, req)
            alt 特征拉取失败 / 超时
                S->>T: Save(Decision{Degraded: true, DegradeState: "D1"})
                S->>I: PutDecisionIfAbsent
                S-->>H: 返回 D1 降级 DecisionView
            else 特征快照就绪
                S->>R: 4. Evaluate(EvalInput)
                R-->>S: RouteResult (Live + 可选 Shadow)
                S->>T: Save(完整 Decision -> Local + Redis 25ms fail-open)
                S->>I: PutDecisionIfAbsent (仅写 DecisionView 白名单)
                S-->>H: 返回 DecisionView
            end
        end
    end
    H-->>C: 200 OK (application/json)
```

### 有界内存防护、跨 Pod 决策幂等与跨 Pod Replay

- **副本防碰撞 `DecisionID`**：`RiskDecideService.SetReplicaID` 将 `-replica-id` 清洗并嵌入决策号（`dec_<nowMs>_<replicaTag>_<seq>`），杜绝多副本同毫秒内决策 ID 在 Redis 冲突。
- **本机有界幂等缓存与内存存储**：
  - `RiskDecideService` 本地幂等表受 `-decision-idemp-max-entries`（默认 `10000`）与 `-decision-idemp-ttl`（默认 `10m`）双重约束，按 `(tenantId, idempotencyKey)` 租户隔离；超限时先清过期条目再淘汰最小序列号最旧项（`risk_decide_idemp_total{outcome="evicted"}`）。
  - 默认 `MemoryDecisionStore` 采用 FIFO 有界淘汰（`DefaultMaxMemoryDecisions = 10000`，`NewBoundedMemoryDecisionStore`），杜绝无 `-audit-jsonl` 时的长跑内存泄漏。
- **跨 Pod `SET NX EX` 决策幂等收敛**：启用 `-redis-addr` 时自动注入 `redis.DecisionStore`（键 `risk:decide:idemp:{<tenant>}:<key>`，单键 Cluster 安全）。本机未命中时以 `25ms` 超时查 Redis 并回填本机缓存；写入采用 `PutDecisionIfAbsent`（`SET ... EX ... NX` + 竞争失败时 `GET` 赢家），确保并发落到不同 Pod 的同键请求收敛为同一个白名单 `DecisionView`；Redis 异常时 fail-open 退回本机缓存并计入 `risk_decide_idemp_total{outcome="remote_error"}`。
- **分层存储 `TieredDecisionStore` 与跨 Pod Replay**：
  - `Save` 先写本地（内存或 `audit.JSONLDecisionStore`）再以 `25ms` 超时 fail-open 写 Redis `risk:decision:{<decisionID>}`（TTL `-decision-store-ttl`，默认 `24h`）。
  - `Get`（服务 `POST /v1/risk/replay`）先查本地，未命中以 `200ms` 超时回源 Redis，且**绝不回写本地存储**，保证跨 Pod 回放不会向 `-audit-jsonl` 追加重复审计行。

---

## 3. 五类动作降级矩阵、多副本协调器与形式化验证

### 动作分类与五类降级优先矩阵

`model.ClassifyAction`（`internal/model/model.go`）将业务动作归类为 5 种 `RiskAction`，降级期由 `degrade.MatrixVerdict`（`internal/degrade/degrade.go`）给出确定性处置：

| 动作类别 (`RiskAction`) | 动作匹配规则 (`ClassifyAction`) | `NORMAL` | `D1`（轻度降级 / 单次特征失败） | `D2`（重度降级 / 决策器不可用） |
|---|---|---|---|---|
| `ENTRY` | `auth.login`, `auth.mfa`, `auth.token.refresh`, `session.refresh` | 正常评估 | `CHALLENGE`（`challenge={type:mfa,method:default}`, `obligations=[full_audit, force_mfa]`） | `CHALLENGE`（强制 MFA，风控不是安全底线，MFA 才是） |
| `READ` | 包含 `:play`, `:view`, `:list`, `:query`, `:get`, `:read` | 正常评估 | `PASS`（只读放行 + `full_audit`） | `PASS`（只读放行 + `full_audit`） |
| `WRITE` | 默认兜底（含空字符串或未匹配写动作） | 正常评估 | `REJECT`（Fail-Closed + `full_audit`） | `REJECT`（Fail-Closed + `full_audit`） |
| `SENSITIVE` | `auth.recovery`, `auth.mfa.reset`, `oauth.device_code`, `oauth.consent`, `agent.tool_call`，或含 `export`/`batch`/`download`/`cross_tenant`/`share:create`/`bulk`/`dump` | 正常评估 | `REJECT`（Fail-Closed + `full_audit`） | `REJECT`（Fail-Closed + `full_audit`） |
| `DEVICE_ACCESS` | 前缀 `device:provision`, `device:register`, `device:credential`, `device.provision`, `device.register`, `device.credential` | 正常评估 | `PASS`（设备接入放行 + `full_audit`） | `REJECT`（Fail-Closed + `full_audit`） |

### 迟滞降级状态机（`degrade.StateMachine`）

默认策略 `degrade.StandardPolicy()` 采用时间窗迟滞防抖与 D2 硬上限升级：

- **健康判定**：`deciderAvailable == true` 且 `errorRate <= 0.05`（5%）且 `p99Ms <= 50ms`。
- **进入降级**：`!deciderAvailable` 时立即跃迁至 `D2`；否则在 `NORMAL` 下持续不健康满 `EnterHoldMs = 30s` 进入 `D1`。
- **升级与硬上限**：`D1` 下持续不健康满 `D1ToD2Ms = 600s`（10m）升级至 `D2`；`D2` 下持续不健康满 `D2MaxMillis = 30m` 置位 `HardCapEscalated() == true`。
- **恢复正常**：`D1` 或 `D2` 下持续健康满 `RecoverHoldMs = 120s` 恢复 `NORMAL` 并重置硬上限标记。

### 多副本分布式降级协调器与跨 Pod 手动解除收敛（`degrade.Coordinator`）

```mermaid
stateDiagram-v2
    [*] --> NORMAL
    NORMAL --> D1: 本地持续不健康 >= 30s / 收到集群 D1 租约
    NORMAL --> D2: decider不可用 / 运维 SetManual(D2) / 收到集群 D2 租约
    D1 --> D2: 持续不健康 >= 10m / 升级租约
    D2 --> D1: 跨 Pod 运维降档 SetManual(D1) + SyncOnce 收敛
    D1 --> NORMAL: 本地持续健康 >= 120s 且集群租约归零
    D2 --> NORMAL: 本地持续健康 >= 120s / 跨 Pod SetManual(NORMAL) + SyncOnce 收敛
```

- **有效状态合并**：`Coordinator.State()` 计算 `StrongestState(StrongestState(local, activeManual), activeCluster)`，确保集群同步或手动清除绝不削弱本机故障态；Redis 不可达时，缓存的 `clusterState` 超过 `clusterUntilMs` 后自动失效回落至本机状态。
- **单键原子租约 Lua（`internal/adapter/redis/degrade_lease.go`）**：使用单键 Hash `risk:degrade:leases` 存储各副本与 `admin:manual` 的 `level:expireMs`，每次 `SyncLease` 原子完成写入/删除、淘汰过期项并返回全集群最大等级。
- **跨 Pod 手动解除防复活机制（PR #28 形式化验证修复）**：
  - `manualOpMu` 串行化同 Pod 的 `SetManual` 调用，递增单调 `manualGen`；仅当 `SyncLease("admin:manual", ...)` 成功落盘 Redis 后才置位 `manualSynced = true`。
  - 后台 `SyncOnce` 不再无条件将本机 `manualState` 回写到 `admin:manual`；相反，当 `c.manualGen == startGen`（避免覆盖在途并发 `SetManual`）且 `c.manualSynced == true` 且 Redis 返回的 `clusterState < manualState` 时，自动清除陈旧的本机 `manualState`，使「Pod A 设 `D2` → Pod B 清 `NORMAL`（或降档 `D1`）」场景下全集群在一个同步周期内一致收敛。

### TLA+ 形式化验证保证（`.agents/skills/verify-degrade-formal/`）

仓库内置项目级形式化验证技能 `.agents/skills/verify-degrade-formal/`，基于 SHA-256 锁定的 **TLC `v1.7.4`**（`specs/DegradeCoordinator.tla` + `/statechart` 视图 `specs/DegradeCoordinator.view.mjs`）与 Go 真实代码穷举校验器（`scripts/verify_code_props.go`），一键命令 `bash .agents/skills/verify-degrade-formal/scripts/check.sh` 校验：

| 验证不变量 | 含义 | 覆盖状态空间 |
|---|---|---|
| `TypeOK` & `NoDeadlock` | 类型域与无死锁活性 | 36,984 去重状态（生成 299,785 状态） |
| `LocalDegradeNeverWeakened` | 任意副本有效降级态不弱于本机 `StateMachine` | 全部 TLA+ 状态 + Go 全组合穷举 |
| `FailClosedUnderDegrade` | 降级期 `WRITE`/`SENSITIVE` 恒 `REJECT`、`ENTRY` 强制 MFA、`D2` 阻断 `DEVICE_ACCESS` | 全部 TLA+ 状态 + Go 全 `(RiskAction, State)` 穷举 |
| `ExpiredClusterCacheFallsBackToLocal` | 集群租约缓存过期且无活跃手动覆写时干净回落本机态 | 全部 TLA+ 状态 + Go 过期回归校验 |
| `ManualClearNotResurrected` | 任意 Pod 清除 `admin:manual` 为 `NORMAL` 后，其他 Pod 绝不复活该租约且同步收敛 | 全部 TLA+ 状态 + 双副本 Go 实码回放 |

---

## 4. CEL 安全规则引擎、编译期门禁与多租户策略分层

### DSL 翻译、沙箱边界与确定性抖动

- **DSL 预处理器（`internal/engine/translator.go`）**：`TranslateDSL` 在跳过字符串字面量的前提下，将 `and`/`or`/`not` 转为 `&&`/`||`/`!`，并将 `jgt/jgte/jlt/jlte(a, b)` 改写为 4 参数调用 `jgt/jgte/jlt/jlte(a, b, __sid__, __rule_id__)`，使编译后的 `cel.Program` 保持完全不可变与无锁并发复用。
- **沙箱边界（`internal/engine/cel_env.go`）**：非图灵完备，无循环、无反射、无系统调用；仅开放白名单函数 `jgt`/`jgte`/`jlt`/`jlte`/`max`/`min`/`abs`/`ceil`/`floor`/`round`/`coalesce`/`contains`/`re_matches`（线性 RE2）；运行期强制 `cel.CostLimit(10_000)` 与 `cel.InterruptCheckFrequency(100)`，外层 `safeEval` 隔离 panic 为单规则 `circuit`。
- **确定性阈值抖动（`internal/engine/jitter.go`）**：默认 `StandardJitter()` 抖动幅度 `pct = 0.05`（±5%），精确复刻 Java 32-bit `String.hashCode` 与 `Objects.hash(sid, ruleId)` 映射至 `[-100, 100]`，既对抗黑产试探固定边界又保障多副本与回放 100% 确定性。
- **规则心跳检测（`internal/engine/heartbeat.go`）**：`RuleHeartbeat` 提供窗口命中基线跌落监控接口，用于防范特征断流导致的静默失效。

### 特征目录与缺失回退优先级

特征字典（`internal/catalog/catalog.go`）统一登记 **61 个 `ACTIVE` 特征**、**1 个 `DEPRECATED` 特征**（`legacy_ip_reputation`）以及 **25 个威胁编号**（`AT1-*`、`AT2-*`、`AT3-*`）。运行期遇到特征缺失或为 `nil` 时按三级优先级回退：

1. **`FallbackDefault`**：特征配置为 `default_value`（如 `dbsc_bound=false`、`dpop_bound=false`、`oauth_app_verified=false`、`dev_mtls_cert_valid=false`、`agent_hitl_approved=false`、`reg_captcha_required=true`、`dev_clone_suspected=false`、`space_cross_tenant=false`）且规则未显式声明 `on_missing: challenge` 时，注入默认值继续求值。
2. **`FallbackChallenge`**：规则声明 `on_missing: challenge` 或特征配置为 `challenge`（如 `login_fail_accounts_ip24`、`geo_velocity_kmh`、`daily_export_minutes`、`dev_rebind_owner_changed`）时，跳过该规则记 `outcome="fallback"`；非 `shadow` 规则将决策提升至至少 `CHALLENGE` 并附加 `feature_fallback_challenge` obligation（缺 challenge 动作时自动补齐 `{type: "mfa", method: "default"}`）。
3. **`FallbackPass`**：其余特征缺失按 `feature_missing_pass` 跳过并记 `outcome="skip"`。

### 全量内置规则清单（`configs/rules/*.yaml`，共 22 条）

| 规则 ID | 规则名称 | 监听事件 | 状态 | 优先级 | 决策 | 威胁编号 | 核心检测逻辑与作用域 |
|---|---|---|---|---|---|---|---|
| `R-01` | `CRED_STUFFING_BURST` | `auth.login` (`payload.result == 'fail'`) | `active` | 100 | `REJECT` | `AT1-2.1`, `AT1-1.3` | 全局基线：同 /24 段失败账号 >=5 且（同设备 >=3 账号或 IDC/代理 ASN），`short_circuit: true` |
| `R-01-PRO` | `CRED_STUFFING_BURST_PRO_INSTALLER` | `auth.login` (`payload.result == 'fail'`) | `active` | 100 | `CHALLENGE` | `AT1-2.1`, `AT1-1.3` | `pro_installer` 覆写 `R-01`：阈值放宽至 >=15 账号且（>=10 设备账号或 IDC/代理），提供 `[passkey, totp]` 替代核验 |
| `R-02` | `SMS_BOMB` | `auth.sms_send` | `active` | 90 | `CHALLENGE` | `AT1-3.2`, `AT1-2.2` | 单号高频、同 IP 多号码批量或“只发不验”（`sms_verify_ratio != null && < 0.1`） |
| `R-03` | `ATO_NEW_DEVICE_GEO` | `auth.login` (`payload.result == 'success'`) | `active` | 80 | `CHALLENGE` | `AT1-3.1`, `AT1-2.3` | 账号年龄 >72h 且新设备 + 高速位移（>800 km/h）或 IDC/代理 ASN |
| `R-04` | `EXPORT_VOLUME_ANOMALY` | `video.export` | `shadow` | 70 | `REVIEW` | `AT1-3.2` | 当日导出时长超 `max(120, role_p99_export_minutes * 3)` 相对基线 |
| `R-05` | `SESSION_COOKIE_REPLAY` | `session.refresh` | `active` | 95 | `REJECT` | `AT1-5.1` | 未绑定 DBSC 且会话期 IP/ASN 与 JA4 同时漂移（防 Infostealer 重放） |
| `R-06` | `OAUTH_DEVICE_CODE_PHISHING` | `oauth.consent` | `active` | 92 | `REJECT` | `AT1-5.2` | OAuth Device Code 授权流 + 未认证应用 + 高危权限范围 |
| `R-07` | `RECOVERY_AAL_DOWNGRADE` | `auth.recovery` | `active` | 96 | `REJECT` | `AT1-5.3` | `AAL2`/`AAL3` 高保障账号在找回恢复流程发生保障等级降级 |
| `R-08` | `AGENT_UNBOUND_SENSITIVE_CALL` | `agent.tool_call` | `active` | 85 | `CHALLENGE` | `AT1-5.4` | Agent 调用敏感工具且未获 HITL 审批时，未绑定 DPoP 或 1m 调用 >=20 触发 `step_up_approval` |
| `R-09` | `DEVICE_CREDENTIAL_STUFFING` | `device.credential_auth` (`payload.result == 'fail'`) | `active` | 95 | `REJECT` | `AT2-1.1`, `AT2-1.2` | 全局基线：单 SN 凭证失败 >=10 且（同 IP 不同 SN >=5 或 IDC/代理 ASN），`short_circuit: true` + `block_ip` |
| `R-09-PRO` | `DEVICE_CREDENTIAL_STUFFING_PRO_INSTALLER` | `device.credential_auth` (`payload.result == 'fail'`) | `active` | 95 | `CHALLENGE` | `AT2-1.1`, `AT2-1.2` | `pro_installer` 覆写 `R-09`：放宽至 >=30 失败且（>=20 不同 SN 或 IDC/代理），触发 `webauthn` (`[totp, sms]`) |
| `R-10` | `NVR_DEVICE_PROVISION_HIJACK` | `device.provision` | `active` | 90 | `CHALLENGE` | `AT2-2.1` | 全局基线：无有效 mTLS 硬件证书时的跨主重绑或 10m 绑定尝试 >=15 |
| `R-10-PRO` | `NVR_DEVICE_PROVISION_PRO_INSTALLER` | `device.provision` | `active` | 90 | `CHALLENGE` | `AT2-2.1` | `pro_installer` 覆写 `R-10`：批量装维阈值放宽至 >=80，同时保留无 mTLS 跨主重绑挑战 |
| `R-11` | `SSF_ACCOUNT_COMPROMISED` | `session.refresh` | `active` | 99 | `REJECT` | `AT1-5.1`, `AT1-5.3` | OpenID RISC `account-compromised` 反写信号且未绑定 DBSC 时短路阻断并强制登出 |
| `R-12` | `SSF_SESSION_REVOCATION_CHALLENGE` | `session.refresh` | `active` | 94 | `CHALLENGE` | `AT1-5.1` | OpenID SSF/CAEP 会话撤销或凭证变更反写信号（非 RISC 失陷）触发强 MFA |
| `R-13` | `AGENT_DELEGATION_VIOLATION` | `agent.tool_call` | `active` | 97 | `REJECT` | `AT1-5.4` | AI Agent OBO 委托链越权提权（`agent_scope_escalated`）或委托深度 >3 跳短路阻断 |
| `R-14` | `REG_SMS_STAGE_BYPASS` | `auth.reg_sms_send` | `active` | 98 | `REJECT` | `AT1-3.2`, `AT1-2.2` | 注册串行漏斗防绕过：缺少有效 `regStageToken` 或 IP/设备漂移直接发送注册短信即阻断 |
| `R-15` | `REG_CAPTCHA_REQUIRED` | `auth.reg_email_send` | `active` | 92 | `CHALLENGE` | `AT1-3.2` | 注册发码动态滑块校验：首发、>=2 次重发或环境漂移且未过滑块触发 `captcha` 挑战（首重发同环境豁免） |
| `R-16` | `DEVICE_CLONE_DETECTED` | `auth.login` | `active` | 99 | `REJECT` | `AT1-5.1`, `AT1-5.2` | 双轨终端指纹检测到单调计数器回滚或短窗多硬件锚点克隆分叉时短路阻断 |
| `R-17` | `SPACE_CROSS_TENANT_ACCESS_VIOLATION` | `video.live_view` | `active` | 99 | `REJECT` | `AT2-3.1` | VSaaS 跨租户访问实时视频或隐私控制缺少有效客户临时 PRO 授权时短路阻断 |
| `R-18` | `VIDEO_BULK_CAMERA_SNOOPING` | `video.live_view` | `active` | 93 | `CHALLENGE` | `AT2-3.2` | 全局基线：10m 访问 >=15 台不同摄像头 SN 或跨租户关闭隐私遮罩触发高强度挑战 |
| `R-18-PRO` | `VIDEO_BULK_CAMERA_SNOOPING_PRO_INSTALLER` | `video.live_view` | `active` | 93 | `CHALLENGE` | `AT2-3.2` | `pro_installer` 覆写 `R-18`：多路装维放宽至 >=40 台不同摄像头，保留跨租户隐私遮罩关闭挑战 |

### 编译期门禁错误码全表（`internal/engine/compiler.go`，共 31 项）

| 错误码 | 校验维度 | 触发条件 |
|---|---|---|
| `E_SCHEMA` | 基础 Schema | `id`/`name`/`when.event`/`expr` 为空，或 `decision` 非 `PASS`/`CHALLENGE`/`REVIEW`/`REJECT` |
| `E_STATUS_INVALID` | 状态枚举 | `status` 不在 `{draft, shadow, gray, active, suspended, deprecated}` 中 |
| `E_PRIORITY_RANGE` | 优先级范围 | `priority` 超出 `[0, 999]` |
| `E_SCORE_RANGE` | 分值范围 | `score` 超出 `[0, 100]` |
| `E_ON_MISSING_INVALID` | 缺失策略 | `on_missing` 非空且不为 `challenge`/`pass` |
| `E_SCOPE_INVALID` | 多租户作用域 | `scope.tenant_tiers` 含非法层级或 `scope.tenant_ids` 含空白租户 ID |
| `E_OVERRIDE_UNSCOPED` | 覆写作用域 | 声明 `overrides_rule` 但 `scope` 为空（全局规则禁止覆写其他规则） |
| `E_OVERRIDE_TARGET_MISSING` | 覆写目标合法性 | `overrides_rule` 指向自身、目标不存在、目标本身是覆写规则（禁止链式覆写）或目标非全局基线规则 |
| `E_OVERRIDE_EVENT_MISMATCH` | 覆写事件一致 | 覆写规则与目标规则的 `when.event` 不一致 |
| `E_COMPLIANCE_FLOOR_OVERRIDE` | 合规底线保护 | 试图对 `compliance_floor: true` 的基线规则降级或停用（`suspended`/`deprecated`/`draft`） |
| `E_THREAT_EMPTY` | 威胁追溯 | `threats` 为空（必须关联至少一个威胁编号） |
| `E_THREAT_UNKNOWN` | 威胁字典 | 引用了 `internal/catalog` 未登记的威胁编号 |
| `E_FEATURE_UNKNOWN` | 特征字典 | `features` 引用了未登记特征 |
| `E_FEATURE_INACTIVE` | 特征生命周期 | `features` 引用了非 `ACTIVE`（如 `DEPRECATED`/`DRAFT`）特征 |
| `E_EVIDENCE_INSUFFICIENT` | 多维证据（C-09） | `decision == REJECT` 但 `evidence_required < 2` |
| `E_ACTION_SHAPE` | 动作结构 | 单条 `action` 映射包含的动作键数量不等于 1 |
| `E_ACTION_UNKNOWN` | 动作白名单 | 动作键不在 13 种允许动作集合中 |
| `E_ALERT_NO_DEDUP` | 告警去重 | `alert` 动作缺少 `dedup` 去重窗口 |
| `E_ACTION_NO_TTL` | 挑战有效期 | `challenge` 动作缺少 `ttl` |
| `E_COMPLIANCE_FACE_SOLE_METHOD` | 生物识别合规 | `challenge.type` 为 `face`/`liveness`/`biometric_face`/`face_recognition` 时 `alternatives` 缺非生物替代方式 |
| `E_ACTION_NO_EXPIRY` | 惩戒有效期 | `suspend_action`/`freeze_account`/`block_ip`/`rate_limit` 缺少 `duration` 或 `ttl` |
| `E_ACTION_ONLY_ALERT` | 拒绝动作有效性 | `decision == REJECT` 时动作列表仅包含 `alert`/`notify` |
| `E_ACTION_TOO_LONG` | 表达式长度 | `expr` 或 `when.filter` 超过 2000 字符 |
| `E_HARDCODED_UID` | 防硬编码 | 表达式中硬编码 `u_\d{3,}` 用户 ID |
| `E_HARDCODED_LITERAL` | 防硬编码 | 表达式中硬编码手机号、IPv4 地址或 12 位以上设备 SN |
| `E_REDOS_REGEX` | 正则防回溯 | 表达式包含嵌套量词模式（ReDoS 风险） |
| `E_FUNCTION_NOT_ALLOWED` | 函数白名单 | 调用 `seq.*` 或未注册/不匹配重载的函数 |
| `E_VAR_UNDECLARED` | 变量作用域 | `expr` 引用未在 `features` 声明的变量，或 `when.filter` 引用非允许上下文变量 |
| `E_SYNTAX` | 语法解析 | CEL 编译语法错误 |
| `E_JITTER_BYPASS` | 防抖动绕过 | 对 `TypeNumber` 数值特征使用裸 `>`/`>=`/`<`/`<=`，必须改用 `jgt`/`jgte`/`jlt`/`jlte` |
| `E_TESTS_INSUFFICIENT` | 内嵌自测门禁 | `active` 规则缺少 `hit`/`miss`/`boundary` 三类用例，或零抖动沙箱执行结果与 `expect` 不符 |

### 多租户 B/C 端策略分层（`RuleScope` + `resolveOverrides`）

- 支持 `consumer`、`pro_installer`、`enterprise` 三类 `TenantTier` 及精确 `tenant_ids` 作用域（同时配置取交集）。
- 仅允许单层覆写（子规则 → 全局基线规则）；多条命中时按 **`tenant_id` 精确匹配 > `tenant_tier` 层级 > `priority` 降序 > `rule_id` 字典序升序** 裁决唯一胜出者，被覆写基线记录内部 `overridden_by:<winnerRuleID>` 跳过且绝不泄露至 `DecisionView`。
- 基线标记 `compliance_floor: true` 后，任何子规则均不可削弱其决策强度（`PASS(0) < CHALLENGE(1) < REVIEW(2) < REJECT(3)`）或停用。

---

## 5. 灰度/影子路由、`atomic.Pointer` 无锁热加载与跨副本收敛

- **三模式路由（`internal/engine/router.go`）**：`PolicyRouter` 通过 `atomic.Pointer[PolicySnapshot]` 无锁切换 `primary_only`、`shadow`（同步影子对比且 `recordCounters=false` 零污染主计数器）与 `canary`（基于 `SHA-256(tenantID+"\x00"+subjectID)` 前 4 字节对 `10000` 取模确定性分桶，可选 `-shadow-non-canary`）。
- **`SIGHUP` 双规则集热加载（`cmd/risk-service/main.go`）**：全量重新编译 Primary 与 Candidate 目录，任一门禁失败均保留旧快照并记 `risk_policy_reload_total{outcome="rejected"}`，全部通过后原子 `Swap`。
- **隔离控制面与跨副本路由同步（`internal/server/admin.go`, `internal/adapter/redis/policy_routing_store.go`）**：
  - `AdminServer` 仅监听独立 `-admin-addr`（数据面 `/admin/*` 返回 `404`），以 `crypto/subtle.ConstantTimeCompare` 校验 Bearer Token。
  - `PUT /admin/v1/policy/routing` 与幂等 `POST /admin/v1/policy/rollback` 在本地原子切换后，将带单调 `Revision` 与 `UpdatedAt` 的 `PolicyRoutingState` 写入 Redis 单键 `risk:policy:routing`（失败 fail-open 并在响应标记 `clusterSynced: false`）；新扩容与存量副本按 `-policy-sync-interval`（默认 `2s`）轮询 `router.ApplyRoutingState` 实现全集群收敛。

---

## 6. 业务安全纵深闭环子域设计

### 6.1 实时事件摄入、10s 分桶滑动窗口与 1m 分桶 HLL（`internal/feature`）

- **`POST /v1/events/ingest`**：经 `ValidateIngestEvent` 拦截键分隔符 `:` 与空白注入（防 Redis 键注入），默认 `delta=1`（`[1, 1000]`）；支持并发背压信号量 `-ingest-max-inflight`（默认 `64`，饱和返回 `429` + `Retry-After: 1`）与跨副本 `SET NX EX` 幂等去重（`risk:ingest:idemp:{<tenant>}:<eventId>`，故障 fail-open 回退有界本机表）。写路径与读路径降级状态机解耦，写失败返回 `503` 不误触发决策降级。
- **统一窗口与 HLL 注册表（`internal/feature/window_registry.go`）**：
  - **10s 分桶 Hash 计数**：`auth.login` -> `login_fail_cnt_uid`(5m)、`sms.send`/`auth.sms_send` -> `sms_send_cnt_phone`(1h)、`video.play` -> `ticket_issue_cnt_uid`(1h)、`agent.tool_call` -> `agent_tool_call_cnt_1m`(1m)、`device.credential_auth` -> `dev_cred_fail_sn`(10m)、`device.provision` -> `dev_bind_attempt_cnt_uid`(10m)、`video.live_view` -> `video_live_view_cnt_10m`(10m)、默认兜底 -> `deny_cnt_uid`(5m)。
  - **1m 分桶 HLL 去重基数**：`auth.login` -> `login_fail_accounts_ip24`(1h, payload `ip24`/`ip`)、`sms.send`/`auth.sms_send` -> `sms_distinct_phone_ip`(1h, `ip`)、`device.credential_auth` -> `dev_cred_fail_distinct_sn_ip`(10m, `ip`)、`video.live_view` -> `video_distinct_cam_uid_10m`(10m, `operatorId`/`subjectId`)。写后立即失效 L1 缓存实现读后写立即可见。

### 6.2 OpenID SSF 信号接收、JWKS 验签与反写闭环（`internal/ssf`, `internal/adapter/jwks`）

- **纯标准库非对称验签与防 DoS JWKS**：`AsymmetricVerifier` 仅允许 `RS256`（RSA 模数 >= 2048 bit）与 `ES256`（P-256 IEEE P1363），拒绝 `alg=none`/算法混淆/`use != "sig"`；`jwks.Provider` 支持 `-ssf-jwks-url`（1MB/3s）与 `-ssf-jwks-file`，默认缓存 `5m` 且未知 `kid` 强制 `30s` 冷却防击穿；仅配 `-ssf-hmac-secret` 时兼容 `HS256Verifier`。
- **RFC 8417/8935 校验与防重放**：校验 `application/secevent+jwt`、256KB 上限、签名、`iss`/`aud`/`iat`（±300s）、跨副本 `SET NX EX` `jti` 防重放（`risk:ssf:jti:<jti>`，重复幂等返回 `202`）。
- **CAEP / RISC 路由与实时反写**：CAEP 5 类事件写 `caep_challenge`（驱动 `R-12` `CHALLENGE`），RISC `account-compromised`/`account-credential-change-required` 写 `risc_compromised`（驱动 `R-11` `REJECT`）；Redis `risk:ssf:{tenant}:{subject}` 通过 Lua 单调保强写入并在读路径**绕过 2s L1 缓存实时生效**；同时经有界队列 `AsyncEventBusSink`（容量 `1024`，满载非阻塞丢弃）扇出 `RevocationEvent` 至 `-ssf-eventbus-jsonl` 或自定义 `EventPublisher`。

### 6.3 W3C DBSC 硬件会话绑定与 PoP（`internal/dbsc`）

- 纯标准库实现 `ES256`/`RS256` Proof-of-Possession JWT 验签、RFC 7638 JWK Thumbprint、32 字节单次防重放挑战 `nonce`（`-dbsc-challenge-ttl` 默认 `2m`）与会话绑定（`-dbsc-ttl` 默认 `24h`）。
- 提供 `POST /v1/auth/dbsc/{challenge,register,verify,revoke}`；绑定状态在 `redis.FeatureProvider.Fetch` 中**绕过 2s L1 缓存实时解析**并注入 `dbsc_bound`（驱动 `R-05`、`R-11`）。

### 6.4 AI Agent OBO 委托链治理与 HITL 审批（`internal/agentgov`）

- `ValidateDelegationChain` 对 `payload.delegationChain` 强制执行单调权限衰减（子跳 `scopes` 必须为父跳子集，否则 `agent_scope_escalated=true`）、最大深度 `-agent-max-delegation-depth`（默认 `3`）及每跳过期校验，越界触发 `R-13`（`REJECT`）。
- `Governor` 管理 `PENDING -> APPROVED | DENIED` 工单（`-agent-hitl-ttl` 默认 `5m`），拦截 `approverId == subjectId` 自审批（`403 self_approval_forbidden`）与非法状态跃迁（`409 invalid_transition`）；每次 `agent.tool_call` 实时注入 `agent_delegation_depth`、`agent_scope_escalated`、`agent_hitl_approved`（不写入 L1 缓存），闭合 `R-08` `CHALLENGE -> PASS` 闭环。

### 6.5 注册反滥用串行漏斗、双槽位零明文 OTP 与动态滑块豁免（`internal/regfunnel`）

- 基于 `HMAC-SHA256` + `crypto/subtle` 零明文存储目标与 OTP（`-reg-otp-pepper`）；重发原子移位 `currHash -> prevHash`（60s 双槽位宽限期），累计 5 次错码即焚返 `429 otp_burned`。
- 邮箱核销后签发绑定 `ip24`/`deviceId` 的阶段令牌 `rst_*`（`-reg-stage-ttl` 默认 `10m`）；`SendSession` 仅在首次重发且邮箱/IP24/设备未漂移时免滑块，其余均要求滑块。实时注入 `reg_stage_valid` 与 `reg_captcha_required` 驱动 `R-14`（`REJECT`）与 `R-15`（`CHALLENGE`）。

### 6.6 双轨终端设备指纹模糊合并与克隆分叉检测（`internal/devicefp`）

- `ScoreSimilarity` 对 `PopJKT`(50)、`SMBIOSHash`(20)、`DiskSNHash`(15)、`MachineGUIDHash`(15)、`GPUHash`(10) 加权打分（默认阈值 `-devicefp-merge-threshold=0.70`），单盘更换等良性硬件变更无感合并至同一 `deviceId`。
- 对同一 `PopJKT` 检测单调计数器回滚（`counter_rollback`）与短窗（`-devicefp-fork-window=30m`）内 >=2 个核心硬件锚点分叉（`hardware_fork`），触发克隆锁定并实时注入 `dev_clone_suspected` / `dev_fp_similarity` 驱动 `R-16`（`REJECT`）。

### 6.7 VSaaS 视频面跨租户 Space 隔离与批量偷窥防御（`internal/spaceguard`）

- `Manager` 管理客户临时 PRO 安装商授权（`grant_*`，默认 TTL `-space-grant-ttl=2h`），在 `Assess` 中校验跨租户标识、`granteeTenantId`、授权有效期/吊销状态、`scopes`（`live_view` / `privacy_control`）及 `allowedCameraSns` 白名单。
- 联动 `video.live_view` 10m 窗口与 1m HLL（`video_distinct_cam_uid_10m`）实时驱动 `R-17`（无授权跨租户阻断）及 `R-18` / `R-18-PRO`（批量偷窥与隐私遮罩关闭挑战）。

---

## 7. 外部适配层与 Redis Cluster 键空间契约

### 官方 `rueidis` Cluster 客户端与 L1 健康反馈（`internal/adapter/redis`）

- **连接与路由（`client.go`）**：封装 `github.com/redis/rueidis`（`v1.0.80`），解析逗号分隔 `REDIS_ADDR` 种子节点自动发现 `CLUSTER SLOTS`、透明处理 `-MOVED`/`-ASK`、auto-pipelining 与 RESP3/RESP2 协商（`DisableCache: true`）；Lua 脚本按内容缓存 `*rueidis.Lua` 自动优先 `EVALSHA` 并在 `-NOSCRIPT` 时降级 `EVAL`；惰性建连保障 Redis 启动暂不可达时仍可 fail-open 启动。
- **L1 缓存与健康反馈（`provider.go`）**：单源读超时默认 `15ms`，窗口计数器 L1 缓存默认 `2s`（按 `tenantId|subjectId|eventType`），维护 32 样本环形健康窗实时计算错误率与 P99 回调 `degrade.StateMachine.OnSignal`；**安全关键状态（`SSFSignals`、`DBSCStore`、`AgentGov`、`RegFunnel`、`DeviceFP`、`SpaceGuard`）绕过 L1 实时查询**。

### Redis Key Schema 与 Cluster 槽位安全总表（共 16 类键）

所有多键 Lua 脚本均由 `internal/adapter/redis/cluster_safety_test.go` 静态 AST 校验禁止动态 `..` 拼接未声明键，并强制多键共享 `{hash_tag}`；跨槽索引查询统一在 Go 侧按单键扇出并惰性清理过期成员：

| 业务域 | Redis Key 模板 | 数据结构 / 操作 | 默认 TTL | Cluster 安全性 |
|---|---|---|---|---|
| 滑动窗口计数 | `risk:win:{tenant}:{subject}:{featureKey}` | Hash + Lua (`RedisBucketedHashIncrLua`) | `window + 2*bucket` | 单键安全 |
| HLL 去重基数 | `risk:hll:{tenant:group:featureKey}:{bucket}` | HLL + Lua (`PFADD`/`PFCOUNT`) | `window + 2*bucket` | 同 `{tenant:group:featureKey}` 同槽 |
| 分布式降级租约 | `risk:degrade:leases` | Hash + Lua (`RedisDegradeLeaseSyncLua`) | `>=60s`（成员级 `expireMs`） | 单键安全 |
| 分布式路由同步 | `risk:policy:routing` | String JSON (`GET`/`SET`) | 持久 | 单键安全 |
| 决策幂等缓存 | `risk:decide:idemp:{tenant}:{key}` | String JSON (`SET EX NX`/`GET`) | `10m` (`-decision-idemp-ttl`) | 单键 + `{tenant}` 哈希标签 |
| 跨 Pod 回放快照 | `risk:decision:{decisionID}` | String JSON (`SET EX`/`GET`) | `24h` (`-decision-store-ttl`) | 单键 + `{decisionID}` 哈希标签 |
| 事件摄入幂等 | `risk:ingest:idemp:{tenant}:{eventID}` | String (`SET EX NX`) | `10m` | 单键 + `{tenant}` 哈希标签 |
| SSF SET 防重放 | `risk:ssf:jti:{jti}` | String (`SET EX NX`) | `1h` | 单键安全 |
| SSF 信号反写 | `risk:ssf:{tenant}:{subject}` | Hash + Lua（单调保强） | `30m` (`-ssf-signal-ttl`) | 单键安全 |
| DBSC 挑战 / 绑定 | `risk:dbsc:chal:{tenant}:{session}:{nonce}` / `risk:dbsc:sess:{tenant}:{session}` | String + Lua 原子消费/读写 | `2m` / `24h` | 单键安全 |
| Agent HITL 工单/索引 | `risk:agent:hitl:{tenant}:{id}` / `risk:agent:hitl:idx:{tenant}:{subj}:{tool}:{argsHash}` | String + Set（Go 侧单键扇出） | `5m` (`-agent-hitl-ttl`) | 同 `{tenant}` 同槽 |
| 注册 OTP/令牌/会话 | `risk:reg:otp:{tenant}:{ch}:{hash}` / `risk:reg:stage:{tenant}:{tok}` / `risk:reg:sess:{tenant}:{tok}` | Hash/String + 单键 Lua | `5m` / `10m` / `10m` | 单键安全 |
| 设备指纹档案/倒排 | `risk:devfp:prof:{tenant}:{deviceID}` / `risk:devfp:idx:{tenant}:{slot}:{val}` | String + Set（Go 侧单键扇出） | `30d` | 单键安全 |
| Space 临时授权/索引 | `risk:space:grant:{custTenant}:{id}` / `risk:space:grant:idx:{custTenant}:{space}:{grantee}` | String + Set（Go 侧单键扇出） | `2h` (`-space-grant-ttl`) | 同 `{custTenant}` 同槽 |

### 异步有界 JSONL 审计存储（`internal/adapter/audit/jsonl_store.go`）

- 同步维护有界内存 FIFO 索引（默认 `10000` 条），异步投递至有界队列（默认 `1024`）由单后台 goroutine 经 64KB `bufio.Writer` 追加落盘；满载非阻塞丢弃（`risk_audit_write_total{outcome="dropped"}`）绝不拖慢主链路；`SIGTERM`/`SIGINT` 时 `Close(ctx)` 排空队列并 `fsync`。

---

## 8. 离线批量回放与黑盒越权探测工具链

### 离线批量回放与 CI 门禁（`cmd/risk-replay`, `internal/engine/batch_replay.go`）

- 直接消费 `-audit-jsonl` 产出的 `model.Decision` JSONL，对比 Baseline 与 Candidate 两套规则集，每条样本在 Candidate 上连续双跑验证确定性（`deterministic`），输出 `total`、`changed`、`transitions`、`newRejectRate`、`newChallengeRate`、`ifcr`、Active/Shadow 规则命中增量及微秒级 P50/P95/P99 延迟。
- **退出码契约**：`0`（门禁通过且确定性一致）、`1`（超阈值或非确定性）、`2`（参数/I/O/JSONL/编译错误）。

### 黑盒越权探测 CLI（`cmd/authz-probe`, `internal/probe/probe.go`）

- 双语言源码路由发现：Go `go/parser` AST 常量折叠提取 `HandleFunc`/`Handle` + Java Spring `@*Mapping` 注解扫描，自动标记 `export`/`batch`/`share` 为 `HighRisk`（`CRITICAL`）。
- 三类缺陷判定：`LIST_LEAK`（2xx 集合含 `--other-marker`）、`CROSS_TENANT`（Tenant A 访问 Tenant B 返回 2xx）、`EXISTENCE_LEAK`（403/404 归一化响应指纹不一致）。内置 `--demo` 靶机（3 缺陷 + 2 安全接口）；退出码 `0` 通过、`1` 检出 HIGH/CRITICAL、`2` 执行/配置错误。

---

## 9. 完整接口契约、CLI 参数与 Prometheus 指标字典

### 数据面 HTTP API（`internal/server/http.go`，共 23 个端点）

所有接口均透传 W3C `traceparent` 响应头；`/v1/risk/*` 请求体上限 `1MB`，`/v1/events/ingest` 与 `/v1/signals/ssf` 上限 `256KB`，其余安全子域写接口上限 `64KB`。

| 方法与路径 | 所属子域 | 成功状态码 | 核心功能与约束 |
|---|---|---|---|
| `POST /v1/risk/evaluate` | 在线决策 | `200 OK` | 返回严格白名单 `DecisionView`（含跨 Pod 幂等与降级矩阵） |
| `POST /v1/risk/replay` | 单笔回放 | `200 OK` | 传 `{"decisionId":"..."}`；本地未命中回源 Redis；未找到 `404` |
| `POST /v1/events/ingest` | 实时特征写路径 | `200 OK` | 滑动窗口/HLL 累加、键注入校验(`400`)、背压(`429`+`Retry-After: 1`)、写错(`503`) |
| `POST /v1/signals/ssf` | OpenID SSF | `202 Accepted` | `application/secevent+jwt`；未启用 `501`；验签/校验失败 `400` RFC 8935 错误 |
| `POST /v1/auth/dbsc/challenge` | W3C DBSC | `200 OK` | 签发单次 32 字节防重放挑战 `nonce` |
| `POST /v1/auth/dbsc/register` | W3C DBSC | `200 OK` | 校验 ES256/RS256 PoP 并绑定会话公钥拇指指纹，即时失效 L1 缓存 |
| `POST /v1/auth/dbsc/verify` | W3C DBSC | `200 OK` | 校验已绑定会话的新鲜 PoP 证明（密钥不匹配 `401`） |
| `POST /v1/auth/dbsc/revoke` | W3C DBSC | `200 OK` | 吊销会话 DBSC 绑定并即时失效 L1 缓存 |
| `POST /v1/agent/approvals` | Agent HITL | `200 OK` | 创建 `PENDING` 人工审批工单（绑定 `subjectId`/`toolName`/`argsHash`） |
| `POST /v1/agent/approvals/approve` | Agent HITL | `200 OK` | 人工审批通过（自审批 `403`，重复跃迁 `409`，过期 `410`） |
| `POST /v1/agent/approvals/deny` | Agent HITL | `200 OK` | 人工拒绝审批工单（自审批 `403`，非法状态跃迁 `409`） |
| `GET /v1/agent/approvals/{id}` | Agent HITL | `200 OK` | 按 `tenantId` 查询审批工单详情（未找到 `404`） |
| `POST /v1/auth/reg/otp/issue` | 注册反滥用漏斗 | `200 OK` | 签发双槽位零明文 OTP 与动态滑块/冷却决策（冷却期 `429`） |
| `POST /v1/auth/reg/otp/verify` | 注册反滥用漏斗 | `200 OK` | 双槽位常量时间核销 OTP（邮箱核销签发 `regStageToken`；5 次错码 `429 otp_burned`） |
| `POST /v1/auth/reg/stage/consume` | 注册反滥用漏斗 | `200 OK` | 单次核销 `regStageToken` 并校验 `ip24`/`deviceId` 绑定 |
| `POST /v1/device/fingerprint/resolve` | 设备指纹防克隆 | `200 OK` | 槽位加权模糊合并建档并实时检测计数器回滚/硬件锚点分叉 |
| `GET /v1/device/fingerprint/{id}` | 设备指纹防克隆 | `200 OK` | 查询设备指纹档案及克隆标记（未找到 `404`） |
| `POST /v1/space/grants` | VSaaS Space 隔离 | `200 OK` | 签发客户临时 PRO 安装商跨租户授权（支持 `scopes` 与摄像头 SN 白名单） |
| `POST /v1/space/grants/revoke` | VSaaS Space 隔离 | `200 OK` | 即时吊销临时安装商授权并触发后续访问阻断 |
| `GET /v1/space/grants/{id}` | VSaaS Space 隔离 | `200 OK` | 查询授权详情与有效状态（未找到 `404`） |
| `GET /healthz` | 存活探针 | `200 OK` | 返回 `{"status":"ok"}` |
| `GET /readyz` | 就绪探针 | `200 OK` / `503` | 优雅停机置 `not_ready`；开启 `-readyz-check-redis` 时 500ms `Ping` 探测 |
| `GET /metrics` | Prometheus | `200 OK` | OpenMetrics `text/plain; version=0.0.4; charset=utf-8` |

### 控制面 Admin HTTP API（`internal/server/admin.go`，共 5 个端点）

独立监听 `-admin-addr`（绝不挂载于数据面），强制校验 `Authorization: Bearer <admin-token>`（失败 `401`），请求体上限 `64KB`：

| 方法与路径 | 用途 | 成功状态码 | 关键约束 |
|---|---|---|---|
| `GET /admin/v1/policy/routing` | 查询策略路由快照 | `200 OK` | 返回 `RoutingStateView`（含 `revision`、`canaryBasisPoints`） |
| `PUT /admin/v1/policy/routing` | 在线无锁切换路由模式与灰度比例 | `200 OK` | 写本地并持久化 `risk:policy:routing`（响应含 `clusterSynced`） |
| `POST /admin/v1/policy/rollback` | 一键幂等回退 `primary_only` | `200 OK` | 重置灰度比例并保留已加载 Candidate，同步持久化至集群 |
| `GET /admin/v1/degrade` | 查询分布式降级协调状态 | `200 OK` | 返回 `CoordinatorStatus`（`effectiveState`/`localState`/`clusterState`/`manualState`/`clusterSynced`） |
| `PUT /admin/v1/degrade` | 触发、降档或解除集群手动降级 | `200 OK` | `ttlSec` `[0, 86400]`（默认 `300`）；任意 Pod 置 `NORMAL` 删 Redis 租约并全集群收敛 |

### 全量 CLI 参数与环境变量

#### `cmd/risk-service`（共 41 项）

| CLI Flag | 环境变量回退 | 默认值 | 说明 |
|---|---|---|---|
| `-addr` | — | `:8080` | 数据面 HTTP 监听地址 |
| `-admin-addr` | `ADMIN_ADDR` | `""` | 控制面 Admin HTTP 监听地址（非空时 `-admin-token` 必填） |
| `-admin-token` | `ADMIN_TOKEN` | `""` | 控制面 Bearer Token（启用 `-admin-addr` 时为空 Fail-Fast） |
| `-rules-dir` | — | `./configs/rules` | 主规则 YAML 目录 |
| `-rule-version` | — | `v1.0.0` | 初始主规则集版本 |
| `-candidate-rules-dir` | `CANDIDATE_RULES_DIR` | `""` | 候选规则 YAML 目录（`shadow`/`canary` 必填） |
| `-candidate-version` | `CANDIDATE_VERSION` | `candidate-v1` | 候选规则集版本 |
| `-routing-mode` | `ROUTING_MODE` | `primary_only` | 初始路由模式：`primary_only` / `shadow` / `canary` |
| `-canary-pct` | `CANARY_PCT` | `0` | 灰度比例 `0..100` |
| `-shadow-non-canary` | `SHADOW_NON_CANARY` | `false` | `canary` 模式下非灰度流量同步影子评估 |
| `-ssf-hmac-secret` | `SSF_HMAC_SECRET` | `""` | SSF HS256 验签密钥（兼容模式） |
| `-ssf-jwks-url` | `SSF_JWKS_URL` | `""` | SSF 非对称 RS256/ES256 JWKS 拉取 URL |
| `-ssf-jwks-file` | `SSF_JWKS_FILE` | `""` | SSF 静态 JWKS JSON 文件路径 |
| `-ssf-jwks-cache-ttl` | `SSF_JWKS_CACHE_TTL` | `5m` | JWKS 缓存 TTL（必须 `> 0`） |
| `-ssf-signal-ttl` | `SSF_SIGNAL_TTL` | `30m` | SSF 反写信号保留 TTL（必须 `> 0`） |
| `-ssf-eventbus-jsonl` | `SSF_EVENTBUS_JSONL` | `""` | SSF 异步 `RevocationEvent` JSONL 输出路径 |
| `-ssf-issuers` | — | `""` | 逗号分隔的允许 SSF Issuer 白名单 |
| `-ssf-audience` | — | `https://risk-service.local/v1/signals/ssf` | 期望 SSF SET Audience |
| `-dbsc-ttl` | `DBSC_TTL` | `24h` | DBSC 会话绑定 TTL |
| `-dbsc-challenge-ttl` | `DBSC_CHALLENGE_TTL` | `2m` | DBSC 单次挑战 nonce TTL |
| `-agent-max-delegation-depth` | `AGENT_MAX_DELEGATION_DEPTH` | `3` | AI Agent OBO 委托链最大跳数 |
| `-agent-hitl-ttl` | `AGENT_HITL_TTL` | `5m` | AI Agent HITL 人工审批工单 TTL |
| `-reg-otp-pepper` | `REG_OTP_PEPPER` | `""` | 注册零明文 OTP 的 HMAC-SHA256 服务端 pepper |
| `-reg-stage-ttl` | `REG_STAGE_TTL` | `10m` | 注册 Email→SMS 阶段令牌 TTL |
| `-reg-otp-ttl` | `REG_OTP_TTL` | `5m` | 注册验证码有效期 TTL |
| `-devicefp-merge-threshold` | `DEVICEFP_MERGE_THRESHOLD` | `0.70` | 双轨终端指纹模糊合并相似度阈值 `(0, 1]` |
| `-devicefp-fork-window` | `DEVICEFP_FORK_WINDOW` | `30m` | 设备克隆硬件锚点分叉检测时间窗 |
| `-space-grant-ttl` | `SPACE_GRANT_TTL` | `2h` | 客户临时 PRO 安装商跨租户授权默认 TTL |
| `-redis-addr` | `REDIS_ADDR` | `""` | Redis 单机或逗号分隔 Cluster 种子节点地址 |
| `-redis-password` | `REDIS_PASSWORD` | `""` | Redis `AUTH` 密码 |
| `-replica-id` | `REPLICA_ID` | `hostname-pid` | 副本标识（用于降级租约与 `DecisionID` 防碰撞） |
| `-degrade-sync-interval` | `DEGRADE_SYNC_INTERVAL` | `2s` | Redis 分布式降级租约后台同步周期（必须 `> 0`） |
| `-degrade-lease-ttl` | `DEGRADE_LEASE_TTL` | `10s` | Redis 分布式降级租约 TTL（必须 `> 0`） |
| `-policy-sync-interval` | `POLICY_SYNC_INTERVAL` | `2s` | Redis 分布式策略路由后台同步周期（必须 `> 0`） |
| `-readyz-check-redis` | `READYZ_CHECK_REDIS` | `false` | `/readyz` 是否探活 Redis（500ms `Ping`） |
| `-ingest-max-inflight` | `INGEST_MAX_INFLIGHT` | `64` | 事件摄入最大在途并发写数（满载 `429`） |
| `-decision-idemp-max-entries` | `DECISION_IDEMP_MAX_ENTRIES` | `10000` | 本机决策幂等缓存最大条目数（必须 `> 0`） |
| `-decision-idemp-ttl` | `DECISION_IDEMP_TTL` | `10m` | 决策幂等缓存 TTL（同步用于本机与 Redis `SET NX EX`） |
| `-decision-store-ttl` | `DECISION_STORE_TTL` | `24h` | Redis 跨副本回放决策快照 TTL（必须 `> 0`） |
| `-audit-jsonl` | `AUDIT_JSONL` | `""` | 异步 JSONL 决策审计落盘路径 |
| `-shutdown-drain-delay` | `SHUTDOWN_DRAIN_DELAY` | `0s` | `SIGTERM` 将 `/readyz` 置 `503` 后等待 K8s Endpoints 摘除的排空延迟 |

#### `cmd/risk-replay`（7 项）与 `cmd/authz-probe`（8 项）

- **`cmd/risk-replay`**：`--input`（必填）、`--baseline`（必填）、`--candidate`（必填）、`--max-new-reject-rate`（`0.005`）、`--max-new-challenge-rate`（`0.05`）、`--format`（`markdown`/`json`）、`--output`（`""`）。
- **`cmd/authz-probe`**：`--demo`（`false`）、`--src`（`""`）、`--base-url`（`""`）、`--token-a` / `--token-b`（`""`）、`--resource`（可重复 `param=valA:valB`）、`--other-marker`（`t_B`）、`--report-dir`（`""`）。

### Prometheus 指标全表（共 25 项）

| 指标名 | 类型 | 标签 | 来源组件 |
|---|---|---|---|
| `risk_rule_eval_total` | Counter | `rule_id`, `outcome` (`hit`/`miss`/`skip`/`circuit`/`shadow`/`fallback`) | `internal/engine/engine.go` |
| `risk_policy_route_total` | Counter | `cohort` (`primary`/`canary`), `version` | `internal/engine/router.go` |
| `risk_shadow_eval_total` | Counter | `outcome` (`match`/`diff`), `primary_version`, `shadow_version` | `internal/engine/router.go` |
| `risk_shadow_diff_total` | Counter | `from`, `to`, `primary_version`, `shadow_version` | `internal/engine/router.go` |
| `risk_policy_reload_total` | Counter | `outcome` (`success`/`rejected`) | `internal/engine/router.go` |
| `risk_admin_routing_change_total` | Counter | `action` (`update`/`rollback`), `outcome` (`success`/`rejected`/`unauthorized`) | `internal/server/admin.go` |
| `risk_admin_degrade_change_total` | Counter | `outcome` (`success`/`rejected`/`unauthorized`) | `internal/server/admin.go` |
| `risk_degrade_state` | Gauge | `state` (`NORMAL`/`D1`/`D2`) | `internal/degrade/coordinator.go` |
| `risk_degrade_sync_total` | Counter | `outcome` (`ok`/`error`) | `internal/degrade/coordinator.go` |
| `risk_decide_idemp_total` | Counter | `outcome` (`local_hit`/`remote_hit`/`remote_error`/`evicted`) | `internal/service/decide.go` |
| `risk_decision_store_total` | Counter | `source` (`redis`), `outcome` (`saved`/`save_error`/`hit`/`miss`/`get_error`) | `internal/adapter/redis/decision_store.go` |
| `risk_ssf_signals_total` | Counter | `event_type`, `outcome` (`accepted`/`duplicate`/`rejected`) | `internal/ssf/ssf.go` |
| `risk_ssf_jwks_fetch_total` | Counter | `outcome` (`hit`/`miss_refresh`/`cooldown_skip`/`error`) | `internal/adapter/jwks/provider.go` |
| `risk_ssf_eventbus_total` | Counter | `outcome` (`published`/`dropped`/`error`) | `internal/ssf/sink.go` |
| `risk_feature_fetch_total` | Counter | `source` (`redis`), `outcome` (`hit`/`cache_hit`/`error`) | `internal/adapter/redis/provider.go` |
| `risk_audit_write_total` | Counter | `outcome` (`written`/`dropped`/`error`) | `internal/adapter/audit/jsonl_store.go` |
| `risk_event_ingest_total` | Counter | `outcome` (`accepted`/`duplicate`/`invalid`/`saturated`/`error`) | `internal/feature/ingest.go` |
| `risk_dbsc_ops_total` | Counter | `op` (`challenge`/`register`/`verify`/`revoke`/`replay_blocked`/`invalid`) | `internal/dbsc/dbsc.go` |
| `risk_agent_gov_total` | Counter | `op` (`chain_ok`/`chain_escalated`/`chain_depth_exceeded`/`hitl_requested`/`hitl_approved`/`hitl_denied`/`hitl_matched`) | `internal/agentgov/gov.go` |
| `risk_regfunnel_ops_total` | Counter | `op` (`otp_issued`/`otp_verified`/`otp_failed`/`otp_burned`/`stage_issued`/`stage_valid`/`stage_rejected`/`captcha_exempt`/`captcha_required`) | `internal/regfunnel/funnel.go` |
| `risk_devicefp_ops_total` | Counter | `op` (`created`/`matched`/`merged`/`clone_counter_rollback`/`clone_hardware_fork`/`assessed_clone`) | `internal/devicefp/fp.go` |
| `risk_spaceguard_ops_total` | Counter | `op` (`grant_created`/`grant_revoked`/`cross_tenant_allowed`/`cross_tenant_denied`/`privacy_denied`) | `internal/spaceguard/guard.go` |
| `risk_evaluate_duration_seconds` | Histogram | `le` (12 档 0.1ms~1.0s + `+Inf`) | `internal/server/http.go` |
| `risk_feature_fetch_duration_seconds` | Histogram | `le` (12 档 0.1ms~1.0s + `+Inf`) | `internal/adapter/redis/provider.go` |
| `risk_event_ingest_duration_seconds` | Histogram | `le` (12 档 0.1ms~1.0s + `+Inf`) | `internal/feature/ingest.go` |

---

## 10. 生产部署、质量门禁与文档同步维护规范

### 容器化与 K8s 生产部署要点（`deploy/Dockerfile`, `deploy/k8s/deployment.yaml`）

- **镜像与资源**：多阶段静态编译（`CGO_ENABLED=0 -trimpath -ldflags="-s -w"`），运行于 `gcr.io/distroless/static-debian12:nonroot`；配置 `requests: 250m/256Mi`、`limits: 1000m/512Mi`、`GOMEMLIMIT=400MiB` 与 HPA `3..12` 副本（目标 CPU 65%）。
- **探针与优雅排空**：`startupProbe`/`readinessProbe` 探 `/readyz`，`livenessProbe` 探 `/healthz`；收到 `SIGTERM` 立即置 `/readyz` 为 `503`，等待 `-shutdown-drain-delay` 让 K8s Endpoints 完成摘除后，再优雅关闭 HTTP/Admin 服务、排空 SSF 事件总线与 JSONL 审计刷盘并关闭 Redis 连接。

### 性能基准回归门禁（`make bench` / `scripts/bench_gate.sh`）

在 `internal/engine/bench_test.go` 上执行 5 轮 `-benchmem` 基准测试（加载真实 `configs/rules` 覆盖 `R-01`、`R-01-PRO` 覆写、`PolicyRouter` Shadow 与 Canary 50% 分桶），写入 `.verify/bench-evidence.json` 并校验中位数延迟与内存分配上限。

### 黑盒 E2E 自动化测试矩阵（`test/e2e/e2e_test.go`，共 23 大场景）

`make e2e`（`go test -race -v ./test/e2e/...`）在 `TestMain` 中将三大真实二进制编译至 `.verify/e2e_bin`（退出自动清理），通过真实回环 TCP 与子进程信号覆盖全部 23 个端到端场景：

| 测试用例 | 验证范围 |
|---|---|
| `TestE2E_LiveRedisFeatureFetchAndDegradeTransition` | 进程内 TCP RESP2 服务器 + 实时特征拉取 + 错误注入触发降级与防泄漏 |
| `TestE2E_MultiTenantProInstallerLayering` | 默认/C 端命中 `R-01` (`REJECT`) vs `pro_installer` 走 `R-01-PRO` 放行/挑战 + 防泄漏 |
| `TestE2E_PolicyShadowCanaryAndSIGHUPHotReload` | `shadow` 零污染、`SIGHUP` 失败保留旧快照与成功切换、`canary 50%` 确定性分桶 |
| `TestE2E_IdempotencyAndSingleDecisionReplay` | 单实例同 `idempotencyKey` 幂等返回 + `POST /v1/risk/replay` 一致性回放 |
| `TestE2E_SSFSignalPushDelivery` | HS256 SET 推送 `202`、`jti` 去重、篡改签名 `400 authentication_failed`、错误 `Content-Type` |
| `TestE2E_AuditJSONLToRiskReplayCLIGate` | `SIGTERM` 刷盘 JSONL -> `risk-replay` CLI 退出码 `0`/`1`/`2` 全链路 |
| `TestE2E_AuthzProbeCLIDemo` | `authz-probe --demo` 退出码 `1` 并检出 `VULNERABLE` 与 `EXISTENCE_LEAK` |
| `TestE2E_PostLoginDefenseAndFallbackSemantics` | 登录后规则 `R-05`~`R-08` 与 `FallbackDefault`/`FallbackChallenge` 三级回退 |
| `TestE2E_AdminPolicyRoutingAndRollback` | 控制面端口隔离（数据面 `404`）、Bearer `401`、在线灰度与幂等回滚 |
| `TestE2E_EventIngestClosedLoopAndRedis` | 内存与 Redis 模式下事件摄入、L1 缓存失效、读后写翻转 `R-08` 与直方图指标 |
| `TestE2E_VSaaSDeviceNVRRiskClosedLoop` | `device.credential_auth`/`device.provision` 实时摄入 -> `R-09`/`R-10` 与 PRO 覆写闭环 |
| `TestE2E_DistributedDegradeCoordinatorAndAdmin` | 双副本共享 Redis 租约：Replica A 设 `D2` 传播至 Replica B -> **Replica B 跨 Pod 清除 `NORMAL`** 后双副本收敛且跨多轮同步不复活 |
| `TestE2E_HLLCardinalityIngestAndEvaluate` | 1m HLL 去重基数写入与 `payload.ip24`/`ip` 解析驱动 `R-01`/`R-09` 闭环 |
| `TestE2E_SSFAsymmetricJWKSAndSignalReverseLoop` | `httptest` JWKS `ES256`/`RS256` 验签、CAEP/RISC 反写驱动 `R-12`/`R-11` 与异步事件总线 JSONL |
| `TestE2E_DBSCBindingAndSessionReplayClosedLoop` | DBSC ES256 PoP 绑定、单次挑战防重放与 `dbsc_bound` 驱动 `R-05` `REJECT -> PASS -> REJECT` |
| `TestE2E_AgentDelegationChainAndHITLApprovalClosedLoop` | Agent OBO 越权/超深 `R-13` (`REJECT`)、防自审批 `403` 与人工审批翻转 `R-08` `CHALLENGE -> PASS` |
| `TestE2E_RegistrationFunnelOTPAndCaptchaExemptionClosedLoop` | 注册 `R-14`/`R-15`、双槽位宽限期 OTP、IP 漂移拦截与 5 次错码即焚（`429`） |
| `TestE2E_DeviceFingerprintFuzzyMergeAndCloneDetection` | 双轨指纹单盘更换模糊合并与计数器回滚/硬件分叉触发 `R-16` (`REJECT`) |
| `TestE2E_VSaaSVideoSpaceGuardAndBulkSnoopingClosedLoop` | 临时 PRO 授权 `R-17` 生命周期、隐私遮罩权限与 20 路摄像头 HLL 触发 `R-18` vs `R-18-PRO` |
| `TestE2EGracefulShutdownEndpointsDrainDelay` | `-shutdown-drain-delay` 下 `SIGTERM` 立即 `/readyz=503`、`/healthz=200` 并在排空后优雅退出 `0` |
| `TestE2E_DistributedPolicyRoutingSyncAndRollback` | 双副本 `risk:policy:routing` 在线切换 `canary 100%` 与 `rollback` 全集群收敛 |
| `TestE2E_ReadyzRedisCheck` | `-readyz-check-redis=true` 下 Redis 正常返 `200`、断连摘流返 `503` |
| `TestE2E_DistributedDecisionIdempotencyAndCrossPodReplay` | 双副本跨 Pod 决策幂等（`remote_hit`→`local_hit`）、跨 Pod Replay 一致且不重复写 JSONL 与本机有界淘汰 |

### 文档防漂移维护规范（`scripts/doc_check.sh`）

为防止架构与详细设计文档随代码演进再次滞后，仓库通过 **`scripts/doc_check.sh`**（已接入 `make doc-check`、`scripts/arch_check.sh` 与 `make verify` Gate 2）在每次变更时自动执行 5 项一致性校验：

1. **规则清单对齐**：`configs/rules/*.yaml` 中每一条规则 ID 必须在本文档中登记。
2. **HTTP 路由对齐**：`internal/server/http.go` 与 `internal/server/admin.go` 注册的全部端点必须在本文档中登记。
3. **CLI 参数对齐**：`cmd/risk-service/main.go` 声明的全部 Flag 必须在本文档中登记。
4. **Prometheus 指标对齐**：`internal/` 中发射的全部 `risk_*` Counter/Gauge/Histogram 指标名必须在本文档中登记。
5. **E2E 场景对齐**：`test/e2e/e2e_test.go` 中全部 `TestE2E*` 场景必须在本文档中登记。

任何 PR 新增或调整上述契约时，须同步更新本文档并通过 `make doc-check` / `make verify` 方可合入。
