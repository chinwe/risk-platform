# risk-platform 详细架构设计文档

本文档描述 `github.com/chinwe/risk-platform`（Go 云原生风险决策与认证安全平台）的整体分层架构、主决策链路、编译期门禁、多租户策略分层、灰度与无锁热加载、外部适配层、离线回放门禁、OpenID SSF 信号接收、黑盒越权探测及生产部署规范。文中所有包路径、规则 ID、错误码、CLI 参数、环境变量与 Prometheus 指标均与当前代码库严格一致。

---

## 1. 系统定位与分层架构

`risk-platform` 面向安防 VSaaS 及多租户云原生业务，提供毫秒级在线风险决策服务（`cmd/risk-service`）、离线批量回放与 CI 变更门禁（`cmd/risk-replay`）以及黑盒越权探测工具（`cmd/authz-probe`）。

系统采用**六边形 / 清洁分层架构**，将纯领域内核与传输层、外部 I/O 适配层彻底解耦，全仓库仅直接依赖 `github.com/google/cel-go` 与 `gopkg.in/yaml.v3`，所有 HTTP 路由、RESP2 TCP 客户端、JSONL 异步审计、SSF/JWS 验签与 AST 扫描均基于 Go 标准库实现。

```mermaid
graph TD
    subgraph Entrypoints["入口层 (cmd/)"]
        RS["cmd/risk-service<br/>在线风控微服务"]
        RR["cmd/risk-replay<br/>离线批量回放 CLI"]
        AP["cmd/authz-probe<br/>黑盒越权探测 CLI"]
    end

    subgraph TransportAndAdapters["传输层与外部适配层 (internal/)"]
        HTTP["internal/server<br/>HTTP/Metrics/Health/Trace"]
        SVC["internal/service<br/>RiskDecideService 编排"]
        REDIS["internal/adapter/redis<br/>RESP2 TCP + L1 缓存 + 健康反馈"]
        AUDIT["internal/adapter/audit<br/>异步有界 JSONL 审计存储"]
        PROBE["internal/probe<br/>Go AST + Spring 注解越权探测"]
    end

    subgraph DomainKernel["纯领域内核 (Zero HTTP / Exec / SQL)"]
        ENG["internal/engine<br/>CEL 沙箱 / 编译器 / 规则引擎 / PolicyRouter / Replay"]
        DEG["internal/degrade<br/>迟滞状态机与五类动作降级矩阵"]
        SSF["internal/ssf<br/>RFC 8417/8935 SET 验签与 CAEP 路由"]
        FEAT["internal/feature<br/>滑动窗口与 Redis Lua 脚本"]
        CAT["internal/catalog<br/>特征字典与威胁编号目录"]
        MOD["internal/model<br/>领域模型与 DecisionView 白名单"]
    end

    RS --> HTTP
    RS --> SVC
    RS --> REDIS
    RS --> AUDIT
    RS --> ENG
    RS --> DEG
    RS --> SSF

    RR --> ENG
    RR --> MOD
    AP --> PROBE

    HTTP --> SVC
    HTTP --> ENG
    HTTP --> SSF
    SVC --> ENG
    SVC --> DEG
    SVC --> MOD
    REDIS --> DEG
    REDIS --> FEAT
    REDIS --> SVC
    AUDIT --> MOD

    ENG --> CAT
    ENG --> MOD
    DEG --> MOD
```

### 架构不变量（由 `scripts/arch_check.sh` 强制校验）

| 约束维度 | 适用范围 | 强制不变量 | 违背后果 |
|---|---|---|---|
| 纯领域内核解耦 | `internal/catalog`, `internal/model`, `internal/degrade`, `internal/engine`, `internal/feature`, `internal/ssf` | 禁止导入 `net/http`、`os/exec`、`database/sql` | `arch_check.sh` 失败，CI 阻断 |
| 确定性哈希约束 | `internal/engine` (`jitter.go`, `router.go`) | 禁止导入 `hash/maphash`（进程随机种子会破坏多副本与 Java/Go 双跑一致性） | `arch_check.sh` 失败，CI 阻断 |
| 外部契约白名单 | `internal/model/model.go` (`DecisionView`) | 禁止在 `DecisionView` 中声明 `score`、`hits`、`featureSnapshot`、`ruleName` 等内部字段；`tenantTier`、`scope`、`cohort`、`shadow` 亦不进入外发 JSON | `arch_check.sh` 与 E2E 泄漏断言阻断 |
| 零新增第三方依赖 | `go.mod` | 除 `cel-go` 与 `yaml.v3` 外，所有外部适配层与工具链仅使用 Go 标准库 | 代码审查与依赖审计阻断 |
| 决策管线顺序 | `internal/service/decide.go` | 严格执行 `Idempotency -> Degrade -> FeatureFetch -> RuleEngine/PolicyRouter` | 单测与 E2E 降级断言失败 |
| 多租户与热加载安全 | `internal/engine/compiler.go`, `engine.go`, `router.go` | 启动期 Fail-Fast；`SIGHUP` 热加载全量编译通过后经 `atomic.Pointer` 原子切换，失败保留旧快照 | 启动退出 / `reload{outcome="rejected"}` |

---

## 2. 主决策执行链路与降级优先矩阵

### 主链路时序图

`RiskDecideService.Evaluate`（`internal/service/decide.go`）严格按照 **`Idempotency -> Degrade -> FeatureFetch -> PolicyRouter`** 顺序执行，确保幂等命中零额外开销、降级态不触发下游雪崩、单次特征拉取失败即时走安全降级。

```mermaid
sequenceDiagram
    autonumber
    participant C as 调用方 (Gateway / IdP)
    participant H as HTTPServer (/v1/risk/evaluate)
    participant S as RiskDecideService
    participant D as degrade.StateMachine
    participant F as FeatureProvider (Redis/Static)
    participant R as PolicyRouter (atomic.Pointer)
    participant A as DecisionStore (JSONL/Memory)

    C->>H: POST /v1/risk/evaluate (+ traceparent)
    H->>S: Evaluate(ctx, req, nowMs)
    alt 1. Idempotency 命中 (TTL 10m)
        S-->>H: 直接返回缓存 DecisionView
    else 2. 检查 Degrade 状态
        S->>D: State()
        alt D1 或 D2 降级态
            S->>S: buildDegradedDecision(MatrixVerdict)
            S->>A: Save(Decision{Degraded: true})
            S-->>H: 返回降级 DecisionView
        else NORMAL 正常态
            S->>F: 3. Fetch(fetchCtx, req)
            alt 特征拉取失败 / 超时
                S->>S: buildDegradedDecision(StateD1)
                S->>A: Save(Decision{Degraded: true, DegradeState: "D1"})
                S-->>H: 返回 D1 降级 DecisionView
            else 特征快照就绪
                S->>R: 4. Evaluate(EvalInput)
                R-->>S: RouteResult (Live + 可选 Shadow)
                S->>A: Save(完整 Decision 快照含 FeatureSnapshot/Cohort/Shadow)
                S->>S: 写入幂等缓存 + toWhitelistView 白名单脱敏
                S-->>H: 返回 DecisionView
            end
        end
    end
    H-->>C: 200 OK (application/json)
```

### 动作分类与五类降级优先矩阵

`model.ClassifyAction`（`internal/model/model.go`）将业务动作归类为 5 种 `RiskAction`，降级期由 `degrade.MatrixVerdict`（`internal/degrade/degrade.go`）给出确定性处置：

| 动作类别 (`RiskAction`) | 动作匹配规则 (`ClassifyAction`) | `NORMAL` | `D1`（轻度降级 / 单次特征失败） | `D2`（重度降级 / 决策器不可用） |
|---|---|---|---|---|
| `ENTRY` | `auth.login`, `auth.mfa`, `auth.token.refresh`, `session.refresh` | 正常评估 | `CHALLENGE`（强制 MFA：`challenge={type:mfa,method:default}`, `obligations=[full_audit, force_mfa]`） | `CHALLENGE`（强制 MFA，风控不是安全底线，MFA 才是） |
| `READ` | 包含 `:play`, `:view`, `:list`, `:query`, `:get`, `:read` | 正常评估 | `PASS`（只读放行 + `full_audit`） | `PASS`（只读放行 + `full_audit`） |
| `WRITE` | 默认兜底（含空字符串或未匹配写动作） | 正常评估 | `REJECT`（Fail-Closed + `full_audit`） | `REJECT`（Fail-Closed + `full_audit`） |
| `SENSITIVE` | `auth.recovery`, `auth.mfa.reset`, `oauth.device_code`, `oauth.consent`, `agent.tool_call`，或含 `export`/`batch`/`download`/`cross_tenant`/`share:create`/`bulk`/`dump` | 正常评估 | `REJECT`（Fail-Closed + `full_audit`） | `REJECT`（Fail-Closed + `full_audit`） |
| `DEVICE_ACCESS` | 前缀 `device:provision`, `device:register`, `device:credential`, `device.provision`, `device.register`, `device.credential` | 正常评估 | `PASS`（设备接入放行 + `full_audit`） | `REJECT`（Fail-Closed + `full_audit`） |

### 迟滞降级状态机 (`degrade.StateMachine`)

默认策略 `degrade.StandardPolicy()` 采用时间窗迟滞防抖动与 D2 硬上限升级：

- **健康判定条件**：`deciderAvailable == true` 且 `errorRate <= 0.05`（5%）且 `p99Ms <= 50ms`。
- **进入降级**：`!deciderAvailable` 时立即跃迁至 `D2`；否则在 `NORMAL` 下持续不健康满 `EnterHoldMs = 30s` 进入 `D1`。
- **升级至 D2**：在 `D1` 下持续不健康满 `D1ToD2Ms = 600s`（10 分钟）升级至 `D2`。
- **D2 硬上限告警**：在 `D2` 下持续不健康满 `D2MaxMillis = 30m` 置位 `HardCapEscalated() == true`。
- **恢复正常**：在 `D1` 或 `D2` 下持续健康满 `RecoverHoldMs = 120s` 恢复 `NORMAL` 并重置硬上限标记。

---

## 3. 规则引擎、CEL 沙箱、确定性抖动与编译期门禁

### DSL 翻译与 CEL 安全沙箱

- **DSL 预处理器（`internal/engine/translator.go`）**：`TranslateDSL` 在跳过字符串字面量的前提下，将可读性关键字 `and`/`or`/`not` 转换为 `&&`/`||`/`!`，并自动把 `jgt/jgte/jlt/jlte(a, b)` 改写为 4 参数形式 `jgt/jgte/jlt/jlte(a, b, __sid__, __rule_id__)`，使编译后的 `cel.Program` 保持完全不可变与无锁并发复用。
- **沙箱边界（`internal/engine/cel_env.go`）**：
  - 非图灵完备，无循环、无反射、无系统调用。
  - 白名单函数：`jgt`、`jgte`、`jlt`、`jlte`、`max`、`min`、`abs`、`ceil`、`floor`、`round`、`coalesce`、`contains`、`re_matches`（Go 标准库线性时间 RE2）。
  - 执行期硬限：`cel.CostLimit(10_000)`、`cel.InterruptCheckFrequency(100)`，外层 `safeEval` 捕获任何 panic 并隔离为单规则 `circuit` 跳过。
- **确定性阈值抖动（`internal/engine/jitter.go`）**：
  - 默认 `StandardJitter()` 抖动幅度 `pct = 0.05`（±5%，合法区间 `[0, 0.5]`）。
  - `Bucket(sid, ruleID)` 精确复刻 Java 32-bit `String.hashCode` 与 `Objects.hash(sid, ruleId)`，映射到 `[-100, 100]`，计算 `EffectiveThreshold = base * (1 + bucket/100 * pct)`，对抗攻击者探测固定阈值边界，同时确保多副本与回放 100% 确定性。
- **规则心跳检测（`internal/engine/heartbeat.go`）**：`RuleHeartbeat` 监控窗口内规则命中数相对期望基线的跌落比例（`< floorRatio` 触发 `HeartbeatAlert`），防止特征断流或错误规则导致的静默失效。

### 特征目录与缺失回退优先级

特征字典（`internal/catalog/catalog.go`）统一登记 49 个 `ACTIVE` 特征（含 `dev_bind_attempt_cnt_uid`、`dev_rebind_owner_changed`、`dev_mtls_cert_valid`、`ssf_session_revoked`、`ssf_account_compromised` 以及 `agent_delegation_depth`、`agent_scope_escalated`、`agent_hitl_approved`）、1 个 `DEPRECATED` 特征（`legacy_ip_reputation`）以及 23 个威胁编号（`AT1-*`、`AT2-*`、`AT3-*`）。规则运行期遇到 `in.Features[fKey]` 缺失或为 `nil` 时，按以下优先级处理：

1. **特征级默认值注入（`FallbackDefault`）**：若特征配置为 `default_value`（如 `dbsc_bound=false`、`dpop_bound=false`、`oauth_app_verified=false`、`dev_mtls_cert_valid=false`）**且**规则未显式声明 `on_missing: challenge`，则向求值上下文注入 `FallbackValue` 继续执行表达式。
2. **挑战降级（`FallbackChallenge`）**：若规则声明 `on_missing: challenge` **或**特征配置为 `challenge`（如 `login_fail_accounts_ip24`、`geo_velocity_kmh`、`daily_export_minutes`、`dev_rebind_owner_changed`），则跳过该规则并记入 `outcome="fallback"`；若规则非 `shadow`，将本次决策提升至至少 `CHALLENGE` 并附加 `feature_fallback_challenge` obligation（无显式 challenge 动作时自动补齐 `{type: "mfa", method: "default"}`）。
3. **默认放行跳过（`FallbackPass`）**：其余特征缺失按 `feature_missing_pass` 跳过并记入 `outcome="skip"`。

### 内置规则清单（`configs/rules/*.yaml`）

| 规则 ID | 规则名称 | 监听事件 | 状态 | 优先级 | 决策 | 威胁编号 | 核心检测逻辑与作用域 |
|---|---|---|---|---|---|---|---|
| `R-01` | `CRED_STUFFING_BURST` | `auth.login` (`payload.result == 'fail'`) | `active` | 100 | `REJECT` | `AT1-2.1`, `AT1-1.3` | 全局基线：同 /24 段失败账号 >=5 且（同设备 >=3 账号或 IDC/代理 ASN），`short_circuit: true` |
| `R-01-PRO` | `CRED_STUFFING_BURST_PRO_INSTALLER` | `auth.login` (`payload.result == 'fail'`) | `active` | 100 | `CHALLENGE` | `AT1-2.1`, `AT1-1.3` | `scope.tenant_tiers: [pro_installer]` 覆写 `R-01`：阈值放宽至 >=15 账号且（>=10 设备账号或 IDC/代理），提供 `[passkey, totp]` 替代核验 |
| `R-02` | `SMS_BOMB` | `auth.sms_send` | `active` | 90 | `CHALLENGE` | `AT1-3.2`, `AT1-2.2` | 单号高频、同 IP 多号码批量或“只发不验”（`sms_verify_ratio != null && < 0.1`） |
| `R-03` | `ATO_NEW_DEVICE_GEO` | `auth.login` (`payload.result == 'success'`) | `active` | 80 | `CHALLENGE` | `AT1-3.1`, `AT1-2.3` | 账号年龄 >72h 且新设备 + 高速位移（>800 km/h）或 IDC/代理 ASN |
| `R-04` | `EXPORT_VOLUME_ANOMALY` | `video.export` | `shadow` | 70 | `REVIEW` | `AT1-3.2` | 当日导出时长超 `max(120, role_p99_export_minutes * 3)` 相对基线 |
| `R-05` | `SESSION_COOKIE_REPLAY` | `session.refresh` | `active` | 95 | `REJECT` | `AT1-5.1` | 未绑定 DBSC 且会话期 IP/ASN 与 JA4 指纹同时漂移（防 Infostealer 重放） |
| `R-06` | `OAUTH_DEVICE_CODE_PHISHING` | `oauth.consent` | `active` | 92 | `REJECT` | `AT1-5.2` | OAuth Device Code 授权流 + 未认证应用 + 高危权限范围 |
| `R-07` | `RECOVERY_AAL_DOWNGRADE` | `auth.recovery` | `active` | 96 | `REJECT` | `AT1-5.3` | `AAL2`/`AAL3` 高保障账号在找回恢复流程中发生保障等级降级 |
| `R-08` | `AGENT_UNBOUND_SENSITIVE_CALL` | `agent.tool_call` | `active` | 85 | `CHALLENGE` | `AT1-5.4` | Agentic AI 调用敏感工具且未获人工 HITL 审批（`not agent_hitl_approved`）时，未绑定 DPoP 或 1 分钟调用次数 >=20 触发 `step_up_approval` |
| `R-09` | `DEVICE_CREDENTIAL_STUFFING` | `device.credential_auth` (`payload.result == 'fail'`) | `active` | 95 | `REJECT` | `AT2-1.1`, `AT2-1.2` | 全局基线：单 SN 凭证失败 >=10 且（同 IP 不同 SN >=5 或 IDC/代理 ASN），`short_circuit: true` + `block_ip` |
| `R-09-PRO` | `DEVICE_CREDENTIAL_STUFFING_PRO_INSTALLER` | `device.credential_auth` (`payload.result == 'fail'`) | `active` | 95 | `CHALLENGE` | `AT2-1.1`, `AT2-1.2` | `scope.tenant_tiers: [pro_installer]` 覆写 `R-09`：阈值放宽至 >=30 失败且（>=20 不同 SN 或 IDC/代理），触发 `webauthn` (`[totp, sms]`) |
| `R-10` | `NVR_DEVICE_PROVISION_HIJACK` | `device.provision` | `active` | 90 | `CHALLENGE` | `AT2-2.1` | 全局基线：无有效 mTLS 硬件证书时的跨主重绑或 10m 绑定尝试 >=15，触发 `webauthn` (`[totp, sms]`) |
| `R-10-PRO` | `NVR_DEVICE_PROVISION_PRO_INSTALLER` | `device.provision` | `active` | 90 | `CHALLENGE` | `AT2-2.1` | `scope.tenant_tiers: [pro_installer]` 覆写 `R-10`：批量装维阈值放宽至 >=80，同时保留无 mTLS 跨主重绑挑战 |
| `R-11` | `SSF_ACCOUNT_COMPROMISED` | `session.refresh` | `active` | 99 | `REJECT` | `AT1-5.1`, `AT1-5.3` | OpenID RISC `account-compromised` 反写信号触发且未绑定 DBSC 时立即阻断刷新并强制登出，`short_circuit: true` |
| `R-12` | `SSF_SESSION_REVOCATION_CHALLENGE` | `session.refresh` | `active` | 94 | `CHALLENGE` | `AT1-5.1` | OpenID SSF/CAEP 会话撤销或凭证变更反写信号（非 RISC 失陷）触发强 MFA (`webauthn`/`[totp, sms]`) |
| `R-13` | `AGENT_DELEGATION_VIOLATION` | `agent.tool_call` | `active` | 97 | `REJECT` | `AT1-5.4` | AI Agent OBO 委托链发生越权提权（`agent_scope_escalated == true`）或委托深度超过 3 跳（`jgt(agent_delegation_depth, 3.5)`），直接阻断并吊销票据，`short_circuit: true` |

### 编译期门禁错误码全表（`internal/engine/compiler.go`）

所有规则在启动期与 `SIGHUP` 热加载期均须通过 `RuleCompiler.CompileAll` 全量静态与沙箱自测门禁：

| 错误码 | 校验维度 | 触发条件 |
|---|---|---|
| `E_SCHEMA` | 基础 Schema | `id`/`name`/`when.event`/`expr` 为空，或 `decision` 非 `PASS`/`CHALLENGE`/`REVIEW`/`REJECT` |
| `E_STATUS_INVALID` | 状态枚举 | `status` 不在 `{draft, shadow, gray, active, suspended, deprecated}` 中 |
| `E_PRIORITY_RANGE` | 优先级范围 | `priority` 超出 `[0, 999]` |
| `E_SCORE_RANGE` | 分值范围 | `score` 超出 `[0, 100]` |
| `E_ON_MISSING_INVALID` | 缺失策略 | `on_missing` 非空且不为 `challenge`/`pass` |
| `E_SCOPE_INVALID` | 多租户作用域 | `scope.tenant_tiers` 含非法层级或 `scope.tenant_ids` 含空白租户 ID |
| `E_OVERRIDE_UNSCOPED` | 覆写作用域 | 声明了 `overrides_rule` 但 `scope` 为空（全局规则禁止覆写其他规则） |
| `E_OVERRIDE_TARGET_MISSING` | 覆写目标合法性 | `overrides_rule` 指向自身、目标不存在、目标本身是覆写规则（禁止链式覆写）或目标非全局基线规则 |
| `E_OVERRIDE_EVENT_MISMATCH` | 覆写事件一致 | 覆写规则与目标规则的 `when.event` 不一致 |
| `E_COMPLIANCE_FLOOR_OVERRIDE` | 合规底线保护 | 试图对 `compliance_floor: true` 的基线规则进行决策降级或停用（`suspended`/`deprecated`/`draft`） |
| `E_THREAT_EMPTY` | 威胁追溯 | `threats` 为空（必须关联至少一个威胁编号） |
| `E_THREAT_UNKNOWN` | 威胁字典 | 引用了 `internal/catalog` 未登记的威胁编号 |
| `E_FEATURE_UNKNOWN` | 特征字典 | `features` 引用了未登记特征 |
| `E_FEATURE_INACTIVE` | 特征生命周期 | `features` 引用了非 `ACTIVE`（如 `DEPRECATED`/`DRAFT`）特征 |
| `E_EVIDENCE_INSUFFICIENT` | 多维证据（C-09） | `decision == REJECT` 但 `evidence_required < 2` |
| `E_ACTION_SHAPE` | 动作结构 | 单条 `action` 映射包含的动作键数量不等于 1 |
| `E_ACTION_UNKNOWN` | 动作白名单 | 动作键不在 13 种允许动作集合中 |
| `E_ALERT_NO_DEDUP` | 告警去重 | `alert` 动作缺少 `dedup` 去重窗口 |
| `E_ACTION_NO_TTL` | 挑战有效期 | `challenge` 动作缺少 `ttl` |
| `E_COMPLIANCE_FACE_SOLE_METHOD` | 生物识别合规 | `challenge.type` 为 `face`/`liveness`/`biometric_face`/`face_recognition` 时，`alternatives` 缺少非生物替代核验方式 |
| `E_ACTION_NO_EXPIRY` | 惩戒有效期 | `suspend_action`/`freeze_account`/`block_ip`/`rate_limit` 缺少 `duration` 或 `ttl` |
| `E_ACTION_ONLY_ALERT` | 拒绝动作有效性 | `decision == REJECT` 时动作列表仅包含 `alert`/`notify` |
| `E_ACTION_TOO_LONG` | 表达式长度 | `expr` 或 `when.filter` 超过 2000 字符 |
| `E_HARDCODED_UID` | 防硬编码 | 表达式中硬编码 `u_\d{3,}` 用户 ID |
| `E_HARDCODED_LITERAL` | 防硬编码 | 表达式中硬编码手机号、IPv4 地址或 12 位以上设备 SN |
| `E_REDOS_REGEX` | 正则防回溯 | 表达式包含嵌套量词模式（ReDoS 风险） |
| `E_FUNCTION_NOT_ALLOWED` | 函数白名单 | 调用 `seq.*` 或未注册/不匹配重载的函数 |
| `E_VAR_UNDECLARED` | 变量作用域 | `expr` 引用未在 `features` 中声明的变量，或 `when.filter` 引用非允许上下文变量 |
| `E_SYNTAX` | 语法解析 | CEL 编译语法错误 |
| `E_JITTER_BYPASS` | 防抖动绕过 | 对 `TypeNumber` 数值特征使用裸 `>`/`>=`/`<`/`<=` 比较，必须改用 `jgt`/`jgte`/`jlt`/`jlte` |
| `E_TESTS_INSUFFICIENT` | 内嵌自测门禁 | `active` 规则缺少 `hit`/`miss`/`boundary` 三类用例，或零抖动沙箱执行用例报错/结果与 `expect` 不符 |

---

## 4. 安防 VSaaS 多租户与 B/C 端策略分层

安防 VSaaS 同时服务 C 端家庭用户与 B 端 PRO 安装商 / 企业客户：安装商单台设备或单网段常集中维护数十个客户账号，直接复用 C 端撞库阈值会导致严重误杀。平台在引擎内核中原生实现多租户分层模型：

- **租户层级（`model.TenantTier`）**：支持 `consumer`、`pro_installer`、`enterprise`；请求未传 `tenantTier` 时默认仅匹配全局基线规则。
- **作用域匹配（`RuleScope`）**：`tenant_tiers` 与 `tenant_ids` 均为空表示全局基线规则；两者同时配置时取交集（AND）。
- **单层覆写与优先级裁决（`resolveOverrides`）**：
  - 覆写仅允许单层（子规则 -> 全局基线规则），禁止链式覆写。
  - 当多条作用域匹配的子规则同时覆写同一基线规则时，按 **`tenant_id` 精确租户 > `tenant_tier` 层级 > `priority` 降序 > `rule_id` 字典序升序** 选出唯一胜出者。
  - 被覆写的基线规则跳过执行，在内部 `Skips` 中记录 `overridden_by:<winnerRuleID>` 并递增 `risk_rule_eval_total{outcome="skip"}`。
- **合规底线不可削弱**：基线规则标记 `compliance_floor: true` 后，任何租户/层级覆写都不得降低其决策强度（`PASS(0) < CHALLENGE(1) < REVIEW(2) < REJECT(3)`）或将其停用，编译期直接以 `E_COMPLIANCE_FLOOR_OVERRIDE` 拒绝加载。
- **典型落盘案例**：同一组突发登录特征（`login_fail_accounts_ip24=20, did_account_cnt_7d=3, asn_type="broadband"`），C 端（空或 `consumer`）命中 `R-01` 返回 `REJECT`；B 端 `pro_installer` 走 `R-01-PRO` 放行 `PASS`；当 `did_account_cnt_7d=12` 越过 B 端阈值时返回 `CHALLENGE` 并下发 `[passkey, totp]` 替代核验，且外部响应严格不泄露 `tenantTier` 或 `R-01-PRO`。

---

## 5. 策略灰度、Shadow 影子评估与 `atomic.Pointer` 无锁热加载

`PolicyRouter`（`internal/engine/router.go`）持有 `atomic.Pointer[PolicySnapshot]`，在一次无锁指针读取内锁定当前请求所见的完整路由视图（Primary + Candidate + Mode + CanaryBasisPoints + ShadowNonCanary）：

- **三种路由模式（`RoutingMode`）**：
  - `primary_only`：100% 流量走 Primary 规则集（默认）。
  - `shadow`：100% 线上决策来自 Primary，同时使用 Candidate 规则集同步执行影子评估并对比 `Effect` / `ReasonCategory` 差异。
  - `canary`：按 `DeterministicBucket(tenantID, subjectID, sid)` 确定性分桶，桶号 `< CanaryBasisPoints`（`round(canaryPct * 100)`，范围 `0..10000`）进入 `canary` 队列由 Candidate 做出线上决策；其余进入 `primary` 队列（若开启 `-shadow-non-canary`，非灰度流量同步执行影子评估）。
- **确定性分桶算法**：优先对 `tenantID + "\x00" + subjectID`（两者皆空时退化为 `sid`）计算 `SHA-256`，取大端前 4 字节对 `10000` 取模。同一主体重试与多副本 Pod 路由结果完全一致。
- **主计数器零污染**：影子评估调用 `evaluateWith(snap.Candidate, in, false)`，`recordCounters = false` 确保主规则集的 `risk_rule_eval_total` 不会被影子流量翻倍污染；影子对比结果仅计入 `risk_shadow_eval_total`、`risk_shadow_diff_total` 并写入内部审计记录 `Decision.Shadow`，不进入外部 `DecisionView`。
- **`SIGHUP` 双规则集无锁热加载**：收到 `SIGHUP` 后，`cmd/risk-service` 重新读取并编译 Primary（及已配置的 Candidate）目录；仅当全部规则通过编译期门禁后，才调用 `Router.Swap` 原子切换指针并记录 `risk_policy_reload_total{outcome="success"}`。任一读取或门禁失败均记录 `outcome="rejected"`，保持 `/readyz` 健康与旧快照持续服务。
- **运行时策略路由控制面（`internal/server/admin.go`）**：配置 `-admin-addr` 与 `-admin-token` 后在独立端口启动 `AdminServer`（绝不挂载到数据面 `HTTPServer`），通过 `crypto/subtle.ConstantTimeCompare` 校验 Bearer Token，提供 `GET`/`PUT /admin/v1/policy/routing` 动态调整模式与灰度比例及幂等 `POST /admin/v1/policy/rollback` 一键原子回退 `primary_only`（保留已加载 `Candidate`），变更均记录结构化审计日志与 `risk_admin_routing_change_total` 指标。

---

## 6. 外部适配层与回放闭环

### Redis 滑动窗口特征适配器（`internal/adapter/redis`）

- **官方 `rueidis` 客户端（`client.go`）**：基于 `github.com/redis/rueidis`（`v1.0.80`）封装，支持单机与原生 Redis/Valkey Cluster（多播/种子节点自动发现 `CLUSTER SLOTS`、`-MOVED`/`-ASK` 路由、auto-pipelining、RESP3 协商与 RESP2 自动降级），建连默认超时 `500ms`，并支持启动期惰性重连与 fail-open。
- **10s 分桶 Hash Lua 与 1m 分桶 HLL Lua（`internal/feature/sliding_window.go`）**：执行 `RedisBucketedHashIncrLua` 聚合滑动窗口计数并惰性清理过期桶，避免突发流量下 ZSET 内存膨胀；使用 `RedisHLLWindowAddLua`（`PFADD` + `EXPIRE` + `PFCOUNT`）与 `RedisHLLWindowCountLua`（只读 `PFCOUNT`）统计 1 分钟分桶 HyperLogLog 去重基数。`HLLBucketKeys` 通过 `{tenantID:group:featureKey}` Redis Cluster Hash Tag 确保同组所有时间桶落入同一槽位。
- **统一窗口注册表（`internal/feature/window_registry.go`）**：读写路径共享 `feature.LookupWindowSpec` 与 `feature.WindowKey`（`risk:win:{tenant}:{subject}:{featureKey}`）：
  - `auth.login` -> `login_fail_cnt_uid`（`bucket=10s, window=300s`）
  - `sms.send` / `auth.sms_send` -> `sms_send_cnt_phone`（`bucket=10s, window=3600s`）
  - `video.play` -> `ticket_issue_cnt_uid`（`bucket=10s, window=3600s`）
  - `agent.tool_call` -> `agent_tool_call_cnt_1m`（`bucket=10s, window=60s`）
  - `device.credential_auth` -> `dev_cred_fail_sn`（`bucket=10s, window=600s`）
  - `device.provision` -> `dev_bind_attempt_cnt_uid`（`bucket=10s, window=600s`）
  - 其他事件默认 -> `deny_cnt_uid`（`bucket=10s, window=300s`）
- **L1 缓存与健康反馈**：单源超时默认 `15ms`，本地 L1 缓存默认 `CacheTTL = 2s`（按 `tenantId|subjectId|eventType` 缓存）；内部维护 32 样本环形健康窗口（`HealthWindow = 32`），每次远程拉取后实时计算错误率与 P99 延迟并回调 `degrade.StateMachine.OnSignal`。
- **分布式降级协调器与单键原子租约（`internal/degrade/coordinator.go`, `internal/adapter/redis/degrade_lease.go`）**：`degrade.Coordinator` 合并本机 `StateMachine`、运维手动覆写（`admin:manual`）与集群租约状态（`StrongestState` 取最高降级等级），并通过 `redis.DegradeLeaseStore` 执行单键 Hash Lua（`risk:degrade:leases`）原子写入/清理租约并惰性淘汰过期成员；Redis 不可用时缓存租约到期自动退回本机状态机，不阻塞在线决策。

### 实时事件摄入与滑动窗口写路径（`internal/feature/ingest.go`, `internal/adapter/redis/ingestor.go`）

- **读写闭环与双后端支持**：`POST /v1/events/ingest` 通过 `feature.Ingestor` 实时累加 10s 分桶滑动窗口计数，补齐在线评估（`R-02`、`R-08` 等）的实时事件写路径：
  - **Redis 模式（`-redis-addr`）**：`redis.WindowBackend` 执行 `RedisBucketedHashIncrLua`（`incr=delta`），写成功后立即调用 `redis.FeatureProvider.Invalidate(tenantID, subjectID, eventType)` 清除对应 L1 缓存条目，确保紧随其后的 `POST /v1/risk/evaluate` 立即可见最新计数。
  - **单机内存模式（未配置 `-redis-addr`）**：`feature.MemoryWindowStore` 实现与 Lua 完全一致的 10s 分桶与过期淘汰语义，配合 `service.WindowFeatureProvider` 仅在计数 `> 0` 时注入特征（并允许请求显式 `features` 覆盖，保持 `FallbackPolicy` 100% 兼容）。
  - **HLL 去重基数读写闭环**：`IngestEvent` 支持可选 `distinctGroup`/`distinctMember`，`POST /v1/events/ingest` 根据 `LookupHLLSpec` 写入 `auth.login`（`login_fail_accounts_ip24`）、`sms.send`/`auth.sms_send`（`sms_distinct_phone_ip`）与 `device.credential_auth`（`dev_cred_fail_distinct_sn_ip`）的 1m HLL 桶并按 `distinctGroup` 失效 L1 缓存；`FeatureProvider.Fetch` 在 `payload` 携带 `ip24`/`ip` 时自动查询 HLL 基数，缺失时保持 `FallbackChallenge` 行为不变。
- **校验与幂等去重**：`ValidateIngestEvent` 强制校验必填字段、拒绝 `tenantId`/`subjectId` 中的 `:` 与空白字符（防止 Redis 键分隔符注入），默认 `delta=1` 并限定 `[1, 1000]`；`Ingestor` 维护有界 TTL 幂等表（默认 `10m` / `10000` 键，超限时优先淘汰过期项再淘汰最旧项），后端写入失败不入幂等表以便安全重试。
- **有界背压与故障隔离**：通过非阻塞信号量（`-ingest-max-inflight`，默认 `64`）与写超时（默认 `50ms`）控制并发写入，饱和时立即返回 `429 Too Many Requests` 与 `Retry-After: 1`；`redis.WindowBackend` 与读路径 `degrade.StateMachine` 彻底解耦，写路径错误仅返回 `503` 而不会误触发主决策链路降级。

### 异步 JSONL 审计存储（`internal/adapter/audit/jsonl_store.go`）

- **双通道设计**：同步写入有界内存索引（默认 `MaxMemoryRecords = 10000`，FIFO 淘汰）支撑 `POST /v1/risk/replay` 实时单笔回放；异步投递至有界写队列（默认 `QueueSize = 1024`），由单后台 goroutine 经 64KB `bufio.Writer` 顺序追加落盘。
- **非阻塞保护与优雅刷盘**：写队列满载或已关闭时采用非阻塞丢弃并计入 `risk_audit_write_total{outcome="dropped"}`，确保审计 I/O 抖动绝不拖慢主决策链路；进程收到 `SIGTERM`/`SIGINT` 后调用 `Close(ctx)` 排空队列并执行 `fsync`。

### 离线批量回放与 CI 门禁（`cmd/risk-replay`, `internal/engine/batch_replay.go`）

`risk-replay` 直接消费 `risk-service -audit-jsonl` 产出的 `model.Decision` JSONL，对比 Baseline 与 Candidate 两套规则集：

- **确定性双跑校验**：每条历史决策在 Candidate 引擎上连续求值两次，若 `Effect`、`Score` 或命中 `RuleID` 序列不一致则置 `deterministic = false`。
- **核心变更指标**：统计总样本数 `total`、变更数 `changed`、状态迁移分布 `transitions`、新增拒绝率 `newRejectRate`、新增挑战率 `newChallengeRate`、综合拦截变化率 `ifcr = (newRejectCount + newChallengeCount) / total`、Active/Shadow 规则命中增量及候选引擎 P50/P95/P99 微秒延迟。
- **退出码契约**：
  - `0`：门禁全部通过且 `deterministic == true`。
  - `1`：超出 `--max-new-reject-rate` / `--max-new-challenge-rate` 阈值或非确定性。
  - `2`：参数非法、输入文件读取失败、JSONL 解析错误或规则编译门禁失败。

---

## 7. OpenID SSF 信号接收与黑盒越权探测

### OpenID SSF Push Delivery、非对称 JWKS 验签与反写闭环（`internal/ssf/`, `internal/adapter/jwks/`）

`POST /v1/signals/ssf` 实现 RFC 8417（Security Event Token）与 RFC 8935（Push Delivery），并打通在线风控反写与异步事件总线扇出：

- **纯标准库非对称验签与防 DoS JWKS 缓存**：
  - `ssf.AsymmetricVerifier`（`internal/ssf/jwks.go`）严格仅允许 `RS256`（强制 RSA 模数 `>= 2048` bit）与 `ES256`（P-256 64 字节原始 IEEE P1363 `r||s` 签名），直接拒绝 `alg=none`、`HS256` 算法混淆或 `use != "sig"` 密钥；仅配置 `-ssf-hmac-secret` 时保留 `HS256Verifier` 兼容模式。
  - `jwks.Provider`（`internal/adapter/jwks/provider.go`）支持 `-ssf-jwks-url`（1MB 响应上限、3s 超时）与 `-ssf-jwks-file`，按 `kid` 缓存 `CacheTTL`（默认 `5m`）；遇到未知 `kid` 时执行 `RefreshCooldown`（默认 `30s`）防 DoS 冷却保护，避免恶意随机 `kid` 击穿 IdP JWKS 端点。
- **安全校验链**：强制 `Content-Type: application/secevent+jwt`、请求体上限 `256KB` -> JWS 验签 -> `jti`/`iss`/`events` 非空校验 -> `AllowedIssuers` 白名单校验 -> `ExpectedAudience` 校验 -> `iat` 时钟偏移校验（默认 `MaxSkewSec = 300s`）-> `jti` 防重放去重（默认 `JTITTLSec = 3600s`，重复事件幂等返回 `202 Accepted` 并计入 `outcome="duplicate"`）。
- **CAEP / RISC 事件路由与信号分级**：

| SSF 事件 URI | 触发处置动作 (`ActionType`) | 反写信号等级 (`SignalLevel`) |
|---|---|---|
| `caep/.../session-revoked` | `force_logout`, `revoke_ticket` | `caep_challenge` |
| `caep/.../credential-change` | `force_logout`, `revoke_ticket` | `caep_challenge` |
| `caep/.../token-claims-change` | `revoke_ticket` | `caep_challenge` |
| `caep/.../assurance-level-change` | `require_mfa` | `caep_challenge` |
| `caep/.../device-compliance-change` | `current_status == "not-compliant"` 时 `force_logout`，否则 `require_mfa` | `caep_challenge` |
| `risc/.../account-compromised` | `force_logout`, `revoke_ticket` | `risc_compromised` |
| `risc/.../account-credential-change-required` | `force_logout`, `require_mfa` | `risc_compromised` |

- **同步反写闭环（`SignalStoreSink` -> `POST /v1/risk/evaluate`）**：`SignalStore`（单机 `ssf.MemorySignalStore` 或 Redis `redis.SSFSignalStore` 键 `risk:ssf:{tenant}:{subject}` Lua 单调保强写入）在 TTL（`-ssf-signal-ttl`，默认 `30m`）内单调保留最高风险等级，写后即时失效 `session.refresh`/`auth.login`/`device.provision` L1 缓存；`FeatureProvider.Fetch` 自动注入 `ssf_session_revoked` / `ssf_account_compromised`，使紧随其后的 `session.refresh` 命中 `R-12`（`CHALLENGE`）或 `R-11`（`REJECT`）。
- **异步事件总线扇出（`AsyncEventBusSink`）**：有界队列（默认容量 `1024`，满载非阻塞丢弃并计入 `dropped`）由单后台 worker 投递 `RevocationEvent` 至 Kafka-ready `EventPublisher` 接口（支持 `-ssf-eventbus-jsonl` 落盘，优雅停机时 `Close(ctx)` 排空）。
- **RFC 8935 错误响应**：校验失败返回 HTTP `400` 与 `{"err":"...","description":"..."}`（错误码：`invalid_request`、`authentication_failed`、`invalid_issuer`、`invalid_audience`）；未配置 `-ssf-hmac-secret`/`-ssf-jwks-url`/`-ssf-jwks-file` 时返回 HTTP `501`（`not_configured`）。

### 黑盒越权探测 CLI（`cmd/authz-probe`, `internal/probe/probe.go`）

- **双语言源码路由发现**：使用 Go 标准库 `go/parser` 遍历 AST 提取 `HandleFunc`/`Handle` 路由（支持包级字符串常量折叠与 `+` 拼接），并兼容扫描 Java Spring `@GetMapping`/`@PostMapping`/`@PutMapping`/`@DeleteMapping`/`@PatchMapping` 注解；自动将包含 `export`/`batch`/`share` 的路径标记为 `HighRisk`（升级为 `CRITICAL`）。
- **三类核心缺陷判定**：
  - `LIST_LEAK`：集合接口以 Tenant A 身份请求，若 2xx 响应体包含他租户标记（`--other-marker`）判为 `VULNERABLE`。
  - `CROSS_TENANT`：Tenant A 访问 Tenant B 资源返回 2xx 判为 `VULNERABLE`。
  - `EXISTENCE_LEAK`：Tenant A 访问 Tenant B 资源与访问不存在资源（`nonexistent_999999`）虽均返回 403/404，但归一化响应指纹（状态码 + 脱敏数字正文前 120 字节）不一致，判为存在性泄露。
- **内置靶机与退出码**：`authz-probe --demo` 启动内置测试靶机（含 3 个植入缺陷与 2 个安全接口）；退出码 `0` 表示通过，`1` 表示发现 `HIGH`/`CRITICAL` 缺陷，`2` 表示执行或参数错误。

---

## 8. API 契约、CLI 参数、Prometheus 指标与部署要点

### HTTP API 一览（`internal/server/http.go`）

所有接口均透传 W3C `traceparent` 响应头；`/v1/risk/*` 请求体上限 `1MB`，`/v1/signals/ssf` 上限 `256KB`。

| 方法与路径 | 用途 | 成功状态码 | 关键约束 |
|---|---|---|---|
| `POST /v1/risk/evaluate` | 在线风险决策 | `200 OK` | 返回严格白名单 `DecisionView`（含 `decisionId`, `effect`, `reasonCategory`, `ttlSec`, `challenge`, `obligations`, `degraded`, `evaluatedAt`） |
| `POST /v1/risk/replay` | 单笔决策即时回放 | `200 OK` | 传 `{"decisionId":"..."}`；未找到返回 `404` |
| `POST /v1/events/ingest` | 实时事件摄入（滑动窗口计数写入） | `200 OK` | 幂等去重、键注入校验（`400`）、有界背压（`429` + `Retry-After: 1`）、后端不可用（`503`） |
| `POST /v1/signals/ssf` | OpenID SSF/CAEP 信号推送接收 | `202 Accepted` | 须 `Content-Type: application/secevent+jwt`；未启用返回 `501`，校验失败返回 `400` |
| `GET /healthz` | 存活探针 | `200 OK` | 返回 `{"status":"ok"}` |
| `GET /readyz` | 就绪探针 | `200 OK` / `503` | 优雅停机阶段置为 `not_ready` 返回 `503` |
| `GET /metrics` | Prometheus OpenMetrics 暴露 | `200 OK` | `text/plain; version=0.0.4; charset=utf-8` |

#### 控制面 Admin API（`internal/server/admin.go`，独立监听 `-admin-addr`，不挂载于数据面）

所有控制面接口均强制校验 `Authorization: Bearer <admin-token>`（常量时间比对，失败返回 `401 {"error":"unauthorized"}`），请求体上限 `64KB`：

| 方法与路径 | 用途 | 成功状态码 | 关键约束 |
|---|---|---|---|
| `GET /admin/v1/policy/routing` | 查询当前策略路由快照状态 | `200 OK` | 返回 `RoutingStateView`（`mode`, `primaryVersion`, `candidateVersion`, `hasCandidate`, `canaryBasisPoints`, `canaryPct`, `shadowNonCanary`） |
| `PUT /admin/v1/policy/routing` | 运行时无锁切换路由模式与灰度比例 | `200 OK` | 支持 `canaryPct` (`0..100`) 或 `canaryBasisPoints` (`0..10000`) 二选一；非法模式/越界/缺候选集返回 `400` |
| `POST /admin/v1/policy/rollback` | 一键幂等回退至 `primary_only` | `200 OK` | 可选 `{"actor","reason"}` 请求体；重置 `canaryBasisPoints=0`、`shadowNonCanary=false` 且保留 `Candidate` |
| `GET /admin/v1/degrade` | 查询本机与集群分布式降级协调状态 | `200 OK` | 返回 `CoordinatorStatus`（`effectiveState`, `localState`, `clusterState`, `manualState`, `manualExpiresAt`, `hardCapEscalated`, `replicaId`, `clusterSynced`）；未配置协调器返回 `501` |
| `PUT /admin/v1/degrade` | 手动触发或解除集群降级演练（`D1`/`D2`/`NORMAL`） | `200 OK` | `ttlSec` 默认 `300`、上限 `86400`；置 `NORMAL` 立即删除 Redis `admin:manual` 租约并全副本恢复，非法状态/越界返回 `400` |

### CLI 参数与环境变量

#### `cmd/risk-service`

| CLI Flag | 环境变量回退 | 默认值 | 说明 |
|---|---|---|---|
| `-addr` | — | `:8080` | HTTP 监听地址 |
| `-admin-addr` | `ADMIN_ADDR` | `""` | 控制面策略路由 Admin HTTP 监听地址（非空时必须同时配置 `-admin-token`） |
| `-admin-token` | `ADMIN_TOKEN` | `""` | 控制面 Admin API Bearer Token（启用 `-admin-addr` 时必填，空值启动 Fail-Fast） |
| `-rules-dir` | — | `./configs/rules` | 主规则 YAML 目录 |
| `-rule-version` | — | `v1.0.0` | 初始主规则集版本 |
| `-candidate-rules-dir` | `CANDIDATE_RULES_DIR` | `""` | 候选规则 YAML 目录（`shadow`/`canary` 必填） |
| `-candidate-version` | `CANDIDATE_VERSION` | `candidate-v1` | 候选规则集版本 |
| `-routing-mode` | `ROUTING_MODE` | `primary_only` | 路由模式：`primary_only` / `shadow` / `canary` |
| `-canary-pct` | `CANARY_PCT` | `0` | 灰度比例 `0..100` |
| `-shadow-non-canary` | `SHADOW_NON_CANARY` | `false` | `canary` 模式下对非灰度流量同时跑影子评估 |
| `-ssf-hmac-secret` | `SSF_HMAC_SECRET` | `""` | SSF HS256 验签密钥（非空即启用 `/v1/signals/ssf`） |
| `-ssf-issuers` | — | `""` | 逗号分隔的允许 SSF Issuer 白名单 |
| `-ssf-audience` | — | `https://risk-service.local/v1/signals/ssf` | 期望 SSF SET Audience |
| `-redis-addr` | `REDIS_ADDR` | `""` | Redis TCP 地址，支持逗号分隔 Cluster 种子节点（非空即启用 Redis 特征适配层） |
| `-redis-password` | `REDIS_PASSWORD` | `""` | Redis `AUTH` 密码 |
| `-replica-id` | `REPLICA_ID` | `hostname-pid` | 多副本分布式降级租约成员标识 |
| `-degrade-sync-interval` | `DEGRADE_SYNC_INTERVAL` | `2s` | Redis 分布式降级租约后台同步周期（必须 `> 0`） |
| `-degrade-lease-ttl` | `DEGRADE_LEASE_TTL` | `10s` | Redis 分布式降级租约存活时间（必须 `> 0`） |
| `-ingest-max-inflight` | `INGEST_MAX_INFLIGHT` | `64` | 事件摄入最大并发在途写入数（必须 `> 0`，满载返回 `429`） |
| `-decision-idemp-max-entries` | `DECISION_IDEMP_MAX_ENTRIES` | `10000` | 本地决策幂等缓存最大条目数（必须 `> 0`，超限先清过期再淘汰最旧） |
| `-decision-idemp-ttl` | `DECISION_IDEMP_TTL` | `10m` | 决策幂等缓存 TTL（必须 `> 0`，同步用于本机与 Redis `SET NX EX`） |
| `-decision-store-ttl` | `DECISION_STORE_TTL` | `24h` | Redis 跨副本回放决策快照 TTL（必须 `> 0`） |
| `-audit-jsonl` | `AUDIT_JSONL` | `""` | 异步 JSONL 决策审计落盘路径 |
| `-shutdown-drain-delay` | `SHUTDOWN_DRAIN_DELAY` | `0s` | `SIGTERM` 将 `/readyz` 置为 `503` 后等待 K8s Endpoints 摘除的排空延迟 |

#### `cmd/risk-replay`

| CLI Flag | 默认值 | 说明 |
|---|---|---|
| `--input` | 必填 | `model.Decision` JSONL 输入文件路径 |
| `--baseline` | 必填 | 基线规则目录 |
| `--candidate` | 必填 | 候选规则目录 |
| `--max-new-reject-rate` | `0.005` | 允许最大新增拒绝率（`<0` 禁用） |
| `--max-new-challenge-rate` | `0.05` | 允许最大新增挑战率（`<0` 禁用） |
| `--format` | `markdown` | 输出格式：`markdown` 或 `json` |
| `--output` | `""` | 可选 JSON 报告落盘路径 |

#### `cmd/authz-probe`

| CLI Flag | 默认值 | 说明 |
|---|---|---|
| `--demo` | `false` | 启动内置靶机运行演示（3 缺陷 + 2 安全接口） |
| `--src` | `""` | 待扫描源码目录（Go AST + Spring 注解） |
| `--base-url` | `""` | 目标 Staging 环境基址 |
| `--token-a` / `--token-b` | `""` | 租户 A / 租户 B Bearer Token |
| `--resource` | 可重复 | 资源种子对 `param=valA:valB` |
| `--other-marker` | `t_B` | 列表泄露检测的他租户标记 |
| `--report-dir` | `""` | 可选输出 `report.md` 与 `report.json` 的目录 |

### Prometheus 指标全表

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
| `risk_ssf_signals_total` | Counter | `event_type`, `outcome` (`accepted`/`duplicate`/`rejected`) | `internal/ssf/ssf.go` |
| `risk_ssf_jwks_fetch_total` | Counter | `outcome` (`hit`/`miss_refresh`/`cooldown_skip`/`error`) | `internal/adapter/jwks/provider.go` |
| `risk_ssf_eventbus_total` | Counter | `outcome` (`published`/`dropped`/`error`) | `internal/ssf/sink.go` |
| `risk_feature_fetch_total` | Counter | `source` (`redis`), `outcome` (`hit`/`cache_hit`/`error`) | `internal/adapter/redis/provider.go` |
| `risk_audit_write_total` | Counter | `outcome` (`written`/`dropped`/`error`) | `internal/adapter/audit/jsonl_store.go` |
| `risk_decide_idemp_total` | Counter | `outcome` (`local_hit`/`remote_hit`/`remote_error`/`evicted`) | `internal/service/decide.go` |
| `risk_decision_store_total` | Counter | `source` (`redis`), `outcome` (`saved`/`save_error`/`hit`/`miss`/`get_error`) | `internal/adapter/redis/decision_store.go` |
| `risk_evaluate_duration_seconds` | Histogram | `le` (12 档 0.1ms~1.0s + `+Inf`) | `internal/server/http.go` (`internal/metrics/histogram.go`) |
| `risk_feature_fetch_duration_seconds` | Histogram | `le` (12 档 0.1ms~1.0s + `+Inf`) | `internal/adapter/redis/provider.go` (`internal/metrics/histogram.go`) |
| `risk_event_ingest_total` | Counter | `outcome` (`accepted`/`duplicate`/`invalid`/`saturated`/`error`) | `internal/feature/ingest.go` |
| `risk_event_ingest_duration_seconds` | Histogram | `le` (12 档 0.1ms~1.0s + `+Inf`) | `internal/feature/ingest.go` (`internal/metrics/histogram.go`) |
| `risk_dbsc_ops_total` | Counter | `op` (`challenge`/`register`/`verify`/`revoke`/`replay_blocked`/`invalid`) | `internal/dbsc/dbsc.go` |
| `risk_agent_gov_total` | Counter | `op` (`chain_ok`/`chain_escalated`/`chain_depth_exceeded`/`hitl_requested`/`hitl_approved`/`hitl_denied`/`hitl_matched`) | `internal/agentgov/gov.go` |
| `risk_regfunnel_ops_total` | Counter | `op` (`otp_issued`/`otp_verified`/`otp_failed`/`otp_burned`/`stage_issued`/`stage_valid`/`stage_rejected`/`captcha_exempt`/`captcha_required`) | `internal/regfunnel/funnel.go` |
| `risk_devicefp_ops_total` | Counter | `op` (`created`/`matched`/`merged`/`clone_counter_rollback`/`clone_hardware_fork`/`assessed_clone`) | `internal/devicefp/fp.go` |

### 性能基准回归门禁（`make bench` / `scripts/bench_gate.sh`）

`make bench` 在 `internal/engine/bench_test.go` 上执行 5 轮 `-benchmem` 基准测试（加载真实 `configs/rules` 覆盖 `R-01`、`R-01-PRO` 覆写、`PolicyRouter` Shadow 与 Canary 50% 分桶），统计各用例 `ns/op`、`B/op` 与 `allocs/op` 的中位数及最小/最大区间，写入 `.verify/bench-evidence.json` 并强制校验中位数延迟与分配上限门禁。

### E2E 自动化测试矩阵（`test/e2e/e2e_test.go`）

`make e2e`（`go test -race -v ./test/e2e/...`）在 `TestMain` 中将三大真实二进制一次性编译至仓库内 `.verify/e2e_bin`（退出自动清理），通过真实回环 TCP 与子进程信号覆盖 12 大端到端场景：

| 测试用例 | 验证范围 |
|---|---|
| `TestE2E_LiveRedisFeatureFetchAndDegradeTransition` | 进程内真实 TCP RESP2 服务器（`AUTH`/`PING`/`EVAL`）+ 实时特征拉取 + 错误注入触发降级（`SENSITIVE` fail-closed、`ENTRY` 强制 MFA）+ 白名单防泄漏 + `risk_feature_fetch_total` |
| `TestE2E_MultiTenantProInstallerLayering` | 默认/C 端命中 `R-01` (`REJECT`)、B 端 `pro_installer` 走 `R-01-PRO` 放行 (`PASS`) 及高突发 `CHALLENGE`（含 `passkey`/`totp` 替代方式）+ 防泄漏 |
| `TestE2E_PolicyShadowCanaryAndSIGHUPHotReload` | `shadow` 路由差值指标与主计数器零污染、`SIGHUP` 非法规则拒绝保留旧快照且 `/readyz=200`、恢复规则热加载成功、`canary 50%` 确定性分桶 |
| `TestE2E_IdempotencyAndSingleDecisionReplay` | 相同 `idempotencyKey` 幂等返回同 `decisionId` 与 `effect` + `POST /v1/risk/replay` 一致性回放 |
| `TestE2E_SSFSignalPushDelivery` | HS256 SET 推送 `202`、同 `jti` 重复推送 `202` + `duplicate` 指标、篡改签名 `400 authentication_failed`、错误 `Content-Type` `400 invalid_request` |
| `TestE2E_AuditJSONLToRiskReplayCLIGate` | 多类在线决策经 `SIGTERM` 优雅落盘 JSONL -> `risk-replay` 同规则集退出 `0`、收紧候选规则超阈值退出 `1`、缺失输入退出 `2` |
| `TestE2E_AuthzProbeCLIDemo` | 真实 `authz-probe --demo` 二进制退出码 `1` 并输出 `VULNERABLE` 与 `EXISTENCE_LEAK` 缺陷报告 |
| `TestE2E_PostLoginDefenseAndFallbackSemantics` | 登录后纵深规则 `R-05`~`R-08` 实时评估 + `FallbackDefault`（`dbsc_bound` 缺省注入）与 `FallbackChallenge`（`login_fail_accounts_ip24` 缺失升级挑战） |
| `TestE2E_AdminPolicyRoutingAndRollback` | 数据面 `/admin/*` 返回 `404` 隔离、控制面无 Token `401`、Bearer 鉴权在线切换 `canary 100%` 即时生效、幂等 `rollback` 瞬时恢复 `primary_only` 与 `risk_admin_routing_change_total` 指标 |
| `TestE2E_EventIngestClosedLoopAndRedis` | 单机内存模式与有状态 Redis TCP 模式下 `POST /v1/events/ingest` 幂等累加、L1 缓存即时失效、读后写触发 `R-08` 从 `PASS` 翻转为 `CHALLENGE`（`DEVICE_RISK`）及 `/metrics` 计数与直方图断言 |
| `TestE2E_VSaaSDeviceNVRRiskClosedLoop` | `device.credential_auth` / `device.provision` 实时摄入累加滑动窗口 -> `R-09`/`R-10` 消费端拦截挑战 vs `R-09-PRO`/`R-10-PRO` 安装商覆写放行（零白名单泄漏）及 `dev_mtls_cert_valid` 缺省值 / `dev_rebind_owner_changed` `FallbackChallenge` 闭环 |
| `TestE2E_DistributedDegradeCoordinatorAndAdmin` | 双副本 `risk-service` 共享有状态 RESP2 `risk:degrade:leases` 租约哈希 -> Replica A `PUT /admin/v1/degrade` 切入 `D2` 后 Replica B 自动同步并对 `oauth.consent` fail-closed（`REJECT` + `degraded: true`），恢复 `NORMAL` 后双副本恢复 `PASS` 与 `risk_degrade_state`/`risk_admin_degrade_change_total` 断言 |
| `TestE2E_HLLCardinalityIngestAndEvaluate` | 单机内存模式与有状态 RESP2 TCP 模式下 `POST /v1/events/ingest` `distinctGroup`/`distinctMember` 1m HLL 写入与去重 -> `POST /v1/risk/evaluate` 从 `payload.ip24`/`ip` 解析基数，不传合成特征即可触发 `R-01`（`PASS -> REJECT`）与 `R-09`（`PASS -> REJECT`）闭环 |
| `TestE2E_DBSCBindingAndSessionReplayClosedLoop` | `POST /v1/auth/dbsc/{challenge,register,verify,revoke}` ES256 PoP 绑定、单次挑战防重放、错误密钥 `401`、`dbsc_bound` 自动解析驱动 `R-05` `REJECT -> PASS -> REJECT` 闭环及 `risk_dbsc_ops_total` 指标断言 |
| `TestE2E_SSFAsymmetricJWKSAndSignalReverseLoop` | `httptest` JWKS 服务器提供 `ES256`/`RS256` 公钥 -> 推送 CAEP `session-revoked` 与 RISC `account-compromised` SET -> `POST /v1/risk/evaluate` (`session.refresh`) 即时触发 `R-12` (`CHALLENGE`) 与 `R-11` (`REJECT`)、`alg=none`/无效签名返回 `400 authentication_failed`、异步 JSONL `RevocationEvent` 落盘与 `risk_ssf_jwks_fetch_total`/`risk_ssf_eventbus_total` 指标断言 |
| `TestE2E_AgentDelegationChainAndHITLApprovalClosedLoop` | AI Agent OBO 越权提权与 4 跳超限触发 `R-13` (`REJECT`)、合法衰减链敏感调用触发 `R-08` (`CHALLENGE`)、`POST /v1/agent/approvals` 建单、自审批 `403` 拦截、人工审批通过后同调用翻转 `PASS` 及 `risk_agent_gov_total` 指标断言 |
| `TestE2E_RegistrationFunnelOTPAndCaptchaExemptionClosedLoop` | `auth.reg_sms_send` 无令牌触发 `R-14` (`REJECT`)、`auth.reg_email_send` 首发/首重发豁免/二次重发驱动 `R-15` (`CHALLENGE -> PASS -> CHALLENGE`)、双槽位宽限期旧码核销签发 `regStageToken`、IP 漂移拦截、5 次错码即焚（`429 otp_burned`）及 `risk_regfunnel_ops_total` 指标断言 |
| `TestE2E_DeviceFingerprintFuzzyMergeAndCloneDetection` | `POST /v1/device/fingerprint/resolve` 基线建档、单盘更换模糊合并（`merged=true`、`auth.login` `PASS`）、单调计数器回滚（`counter_rollback`）与短窗多硬件锚点分叉（`hardware_fork`）触发 `R-16` (`REJECT`, `DEVICE_RISK`) 及 `risk_devicefp_ops_total` 指标断言 |
| `TestE2E_VSaaSVideoSpaceGuardAndBulkSnoopingClosedLoop` | `video.live_view` 跨租户无授权触发 `R-17` (`REJECT`)、`POST /v1/space/grants` 签发临时 PRO 安装商授权后翻转 `PASS`、`privacyMaskOff` 缺 `privacy_control` 权限触发 `R-17` (`REJECT`)、`POST /v1/events/ingest` 20 台不同摄像头 HLL 触发 `R-18` (`CHALLENGE`) 而 `pro_installer` 走 `R-18-PRO` (`PASS`)、`POST /v1/space/grants/revoke` 即时吊销回落 `REJECT` 及 `risk_spaceguard_ops_total` 指标断言 |
| `TestE2EGracefulShutdownEndpointsDrainDelay` | `-shutdown-drain-delay=600ms` 下发送 `SIGTERM`，验证 `/readyz` 立即返回 `503`、`/healthz` 在排空窗口内保持 `200`，并在延迟结束后进程以 `0` 状态码优雅退出 |
| `TestE2E_DistributedDecisionIdempotencyAndCrossPodReplay` | 双副本 `risk-service` 共享有状态 RESP2 服务器：Pod A 评估 `R-01` (`REJECT`) -> Pod B 相同 `idempotencyKey`（携带无害特征）跨 Pod 命中 Redis 返回相同 `decisionId`（`remote_hit` -> `local_hit`）、Pod B 对 Pod A 的 `decisionId` 执行 `POST /v1/risk/replay` 返回 `consistent: true` 且不向 Pod B `-audit-jsonl` 重复写盘，Pod A 超出 `-decision-idemp-max-entries` 触发有界淘汰 |


### W3C DBSC 会话绑定与 PoP 闭环（`internal/dbsc`, `internal/adapter/redis/dbsc_store.go`）

- **纯内核 PoP 验证（`internal/dbsc`）**：使用 Go 标准库实现 W3C DBSC `ES256`/`RS256` Proof-of-Possession JWT 验签、RFC 7638 JWK Thumbprint（`Thumbprint`）、32 字节 `crypto/rand` 单次挑战 `nonce`（默认 TTL 2 分钟，`ConsumeChallenge` 原子消费防重放）及线程安全 `MemoryStore`。
- **Redis 原子存储（`internal/adapter/redis/dbsc_store.go`）**：通过 Lua 脚本原子执行挑战写入/消费（`risk:dbsc:chal:{tenant}:{session}:{nonce}`）与会话绑定/查询/吊销（`risk:dbsc:sess:{tenant}:{session}`，默认 TTL 24 小时，支持 `-dbsc-ttl` / `-dbsc-challenge-ttl`）。
- **HTTP 端点与特征闭环**：`POST /v1/auth/dbsc/{challenge,register,verify,revoke}` 管理硬件密钥绑定并在绑定/吊销后即时失效 L1 特征缓存；`WindowFeatureProvider` 与 `redis.FeatureProvider` 自动根据 `sid` / `payload.sessionId` 解析 `dbsc_bound` 注入 `POST /v1/risk/evaluate`（驱动 `R-05`、`R-11`）。

### AI Agent OBO 委托链治理与 HITL 人工审批闭环（`internal/agentgov`, `internal/adapter/redis/agent_approval.go`）

- **纯内核 OBO 委托链校验（`internal/agentgov`）**：`ValidateDelegationChain` 对 `payload.delegationChain` 强制执行单调权限衰减（子跳 `scopes` 必须是父跳严格子集，否则置位 `agent_scope_escalated=true`）、最大委托深度限制（默认 `-agent-max-delegation-depth=3`）与每跳过期校验，命中 `R-13`（`AGENT_DELEGATION_VIOLATION`）时短路阻断（`REJECT`）。
- **HITL 人工二次审批状态机与防自审批**：`Governor` 管理 `PENDING -> APPROVED | DENIED` 审批工单生命周期（默认 `-agent-hitl-ttl=5m`），拒绝 `approverId == subjectId` 的自审批（`403 self_approval_forbidden`）及重复状态跃迁（`409 invalid_transition`），并在审批后主动失效 L1 `agent.tool_call` 缓存。
- **Redis 原子存储（`internal/adapter/redis/agent_approval.go`）**：通过共享 `{tenant}` hash tag 维护工单键 `risk:agent:hitl:{tenant}:{approvalID}` 与批准索引集合 `risk:agent:hitl:idx:{tenant}:{subject}:{tool}:{argsHash}`（TTL 自动对齐 `expiresAt - nowSec`），`FindApproved` 在 Go 侧通过 `SMEMBERS`/`GET`/`SREM` 检索并清理过期条目。
- **HTTP 端点与特征闭环**：提供 `POST /v1/agent/approvals`、`POST /v1/agent/approvals/{approve,deny}` 与 `GET /v1/agent/approvals/{id}`；`WindowFeatureProvider` 与 `redis.FeatureProvider` 在每次 `agent.tool_call` 评估时实时调用 `AssessToolCall` 注入 `agent_delegation_depth`、`agent_scope_escalated`、`agent_hitl_approved`（不将单次 OBO 链缓存到 L1），闭合 `R-08` `CHALLENGE -> PASS` 闭环并暴露 `risk_agent_gov_total` 指标。

### 注册反滥用串行漏斗、双槽位零明文 OTP 与动态滑块豁免（`internal/regfunnel`, `internal/adapter/redis/regfunnel_store.go`）

- **纯内核双槽位零明文 OTP 与错码即焚（`internal/regfunnel`）**：使用 Go 标准库 `crypto/hmac` + `crypto/sha256` + `crypto/subtle` 实现 `HashTarget`/`HashOTP`（Redis 与内存均零明文存储）；重发时原子将未过期 `currHash` 移入 `prevHash`（默认 60s 宽限期），校验采用常量时间比对，单目标累计 5 次错误立即销毁并返 `429 otp_burned`（`ErrOTPBurned`）。
- **串行漏斗阶段令牌与动态滑块状态机**：邮箱 OTP 核销后签发绑定 `ip24`/`deviceId` 的 `StageToken`（`rst_*`，默认 `-reg-stage-ttl=10m`）；`SendSession` 维护分级冷却（30s/60s/120s）与动态滑块豁免策略——仅在 `SendCount == 1` 且邮箱/IP24/设备未漂移时免滑块，其余情况均要求滑块。
- **Redis 原子 Lua 存储（`internal/adapter/redis/regfunnel_store.go`）**：维护 `risk:reg:otp:{tenant}:{channel}:{targetHash}`、`risk:reg:stage:{tenant}:{token}`、`risk:reg:sess:{tenant}:{token}`，提供原子双槽位移位、原子校验消费与 5 次即焚。
- **规则与 HTTP 闭环**：新增 `R-14`（`REG_SMS_STAGE_BYPASS`，`auth.reg_sms_send` 缺令牌或环境漂移短路 `REJECT`）与 `R-15`（`REG_CAPTCHA_REQUIRED`，`auth.reg_email_send` 动态滑块 `CHALLENGE`）；开放 `POST /v1/auth/reg/otp/issue`、`POST /v1/auth/reg/otp/verify`、`POST /v1/auth/reg/stage/consume`，支持 `-reg-otp-pepper`/`-reg-stage-ttl`/`-reg-otp-ttl`，`WindowFeatureProvider` 与 `redis.FeatureProvider` 每次实时计算 `reg_stage_valid` 与 `reg_captcha_required`（不写 L1 缓存），并暴露 `risk_regfunnel_ops_total` 指标。

### 双轨终端设备指纹模糊合并与克隆分叉检测（`internal/devicefp`, `internal/adapter/redis/devicefp_store.go`）

- **纯内核槽位加权模糊合并与克隆检测（`internal/devicefp`）**：`ScoreSimilarity` 对 `PopJKT`(50)、`SMBIOSHash`(20)、`DiskSNHash`(15)、`MachineGUIDHash`(15)、`GPUHash`(10) 计算加权相似度，默认合并阈值 `-devicefp-merge-threshold=0.70`（`DEVICEFP_MERGE_THRESHOLD`），支持单硬盘更换等良性升级无感合并至同一 `deviceId`；同时对同一 `PopJKT` 强制执行两类克隆分叉检测——单调计数器回滚（`counter_rollback`）与短窗（`-devicefp-fork-window=30m` / `DEVICEFP_FORK_WINDOW`）内 2 个及以上核心硬件锚点分叉（`hardware_fork`），触发后锁定 `CloneFlagged` 状态（默认 30m TTL）。
- **Redis 单键 Cluster 兼容存储（`internal/adapter/redis/devicefp_store.go`）**：维护档案键 `risk:devfp:prof:{tenant}:{deviceID}` 与槽位倒排集合键 `risk:devfp:idx:{tenant}:{slot}:{value}`（`pop`/`smbios`/`disk`/`mguid`，TTL 30 天），全部采用 Go 侧单键 `SET`/`GET`/`SADD`/`SMEMBERS`/`SREM` 操作（无跨槽 Lua），避免 Redis Cluster `CROSSSLOT`。
- **规则与 HTTP 闭环**：新增 `R-16`（`DEVICE_CLONE_DETECTED`，`auth.login` 命中 `dev_clone_suspected == true` 短路 `REJECT`，`DEVICE_RISK`）；开放 `POST /v1/device/fingerprint/resolve` 与 `GET /v1/device/fingerprint/{id}`；`WindowFeatureProvider` 与 `redis.FeatureProvider` 实时读取 `payload.deviceId`/`payload.did`/`payload.deviceFingerprint` 调用 `Assess` 注入 `dev_clone_suspected` 与 `dev_fp_similarity`，并暴露 `risk_devicefp_ops_total` 指标。

### VSaaS 视频面跨租户 Space 隔离与批量偷窥防御（`internal/spaceguard`, `internal/adapter/redis/space_grant_store.go`）

- **纯内核跨租户 Space 隔离与临时 PRO 安装商授权（`internal/spaceguard`）**：`Manager` 与 `MemoryStore` 管理客户临时 PRO 安装商授权（`grant_*`，默认 TTL `-space-grant-ttl=2h` / `SPACE_GRANT_TTL`），在 `Assess` 中校验主体租户与 `targetTenantId` 是否跨租户、授权是否存在且未过期/未吊销、`granteeTenantId` 匹配、`scopes` 覆盖（`live_view` / `privacy_control`）以及 `allowedCameraSns` 白名单。
- **Redis Cluster 兼容存储（`internal/adapter/redis/space_grant_store.go`）**：通过共享 `{customerTenant}` hash tag 维护授权键 `risk:space:grant:{customerTenant}:{grantID}` 与索引集合 `risk:space:grant:idx:{customerTenant}:{spaceID}:{granteeSubjectID}`，在 Go 侧通过 `SMEMBERS`/`GET`/`SREM` 检索活跃授权并清理过期/吊销条目。
- **视频面 HLL 偷窥防御、规则与 HTTP 闭环**：在 `internal/feature/window_registry.go` 注册 `video.live_view` 10m 滑动窗口（`video_live_view_cnt_10m`）与 1m 分桶 10m HLL（`video_distinct_cam_uid_10m`，按 `operatorId`/`subjectId` 聚合不同 `cameraSn`）；新增 `R-17`（`SPACE_CROSS_TENANT_ACCESS_VIOLATION`，无有效授权短路 `REJECT`）、`R-18`（`VIDEO_BULK_CAMERA_SNOOPING`，`>= 15` 台不同摄像头或跨租户关闭隐私遮罩 `CHALLENGE`）及 `R-18-PRO`（`pro_installer` 租户层级将批量阈值提升至 `40`）；开放 `POST /v1/space/grants`、`POST /v1/space/grants/revoke`、`GET /v1/space/grants/{id}` 并暴露 `risk_spaceguard_ops_total` 指标。

### K8s 生产部署与 Redis Cluster 兼容要点（`deploy/Dockerfile`, `deploy/k8s/deployment.yaml`, `internal/adapter/redis/client.go`）

- **容器镜像**：多阶段静态编译（`CGO_ENABLED=0 -trimpath -ldflags="-s -w"`），运行镜像采用 `gcr.io/distroless/static-debian12:nonroot`，最小攻击面运行 `risk-service` 与 `authz-probe`。
- **资源与 GC 调优**：`requests: 250m CPU / 256Mi`，`limits: 1000m CPU / 512Mi`，显式配置 `GOMEMLIMIT=400MiB` 防止容器 OOMKill。
- **探针与优雅停机 Endpoints 排空延迟**：`startupProbe`/`readinessProbe` 探测 `/readyz`，`livenessProbe` 探测 `/healthz`；进程收到 `SIGTERM` 后立即调用 `srv.SetReady(false)` 将 `/readyz` 置为 `503`，若配置了 `-shutdown-drain-delay` / `SHUTDOWN_DRAIN_DELAY` 则先等待该排空窗口让 K8s kube-proxy/Ingress 完成 Service Endpoint 摘除，再执行 `httpSrv.Shutdown(ctx)`、JSONL 审计刷盘与 `redisClient.Close()`。
- **官方 `rueidis`（`v1.0.80`）Cluster 客户端、`EVALSHA` 与惰性建连（`internal/adapter/redis/client.go`）**：通过 `parseSeedAddrs` 解析逗号分隔的 `REDIS_ADDR` 种子节点并传入 `rueidis.ClientOption.InitAddress`，由 `rueidis` 原生完成 `CLUSTER SLOTS` 拓扑发现、`-MOVED`/`-ASK` 路由、auto-pipelining 与 RESP3 协商（RESP2 自动降级，`DisableCache: true`）；Lua 脚本按脚本内容缓存 `*rueidis.Lua`（`rueidis.NewLuaScript`），自动优先 `EVALSHA` 并在 `-NOSCRIPT` 时透明降级 `EVAL`；`NewClient` 采用惰性建连/重连语义，确保 Redis 启动期暂不可达时仍可 fail-open 启动并在恢复后自动连通。
- **Redis Cluster 槽位安全门禁（`internal/adapter/redis/cluster_safety_test.go`）**：多键 Lua 脚本统一声明 `KEYS[1]`/`KEYS[2]` 并共享 `{hash_tag}`，禁止在 Lua 内使用 `..` 动态拼接未声明的 Redis 键；多槽索引查询统一在 Go 侧按单键扇出并清理过期成员。
- **P1 多副本分布式一致性（`risk:policy:routing`、`SET NX EX`、实时吊销绕过 L1、`/readyz` Redis 探活）**：
  - **分布式路由同步（`internal/adapter/redis/policy_routing_store.go`, `internal/server/admin.go`, `cmd/risk-service/main.go`）**：`PUT /admin/v1/policy/routing` 与 `POST /admin/v1/policy/rollback` 在本地原子切换后，将带单调 `Revision` 与 `UpdatedAt` 的 `PolicyRoutingState` 写入 Redis 单键 `risk:policy:routing`（写入失败 fail-open 并在响应中标记 `clusterSynced: false`）；新扩容 Pod 启动时执行一次 `Load`，并通过 `-policy-sync-interval` / `POLICY_SYNC_INTERVAL`（默认 `2s`）后台轮询 `router.ApplyRoutingState` 收敛所有副本。
  - **跨副本 `SET NX EX` 幂等与防重放（`internal/adapter/redis/idemp_store.go`, `internal/feature/ingest.go`, `internal/ssf/ssf.go`）**：`IdempStore` 通过单键 `SET <key> 1 EX <ttlSec> NX` 实现 `feature.IdempotencyStore`（`risk:ingest:idemp:{<tenant>}:<eventId>`）与 `ssf.ReplayStore`（`risk:ssf:jti:<jti>`），在多副本间对事件采集与 SSF SET `jti` 去重防重放，并在 Redis 瞬态故障时自动 fail-open 回退至本地内存映射。
  - **实时 SSF 与 DBSC 吊销绕过 2s L1 缓存（`internal/adapter/redis/provider.go`）**：将 `SSFSignals`（`applySSF`）与 `DBSCStore`（`applyDBSC`）从 2s L1 窗口计数器缓存中剥离，在 L1 命中与未命中路径上均实时查询并叠加至克隆特征映射，消除跨 Pod 吊销最多 2s 的生效延迟。
  - **可选 `/readyz` Redis 连通性检查（`internal/server/http.go`, `cmd/risk-service/main.go`）**：新增 `-readyz-check-redis` / `READYZ_CHECK_REDIS`（默认 `false` 保持既有 fail-open 语义），开启后 `/readyz` 在确认未处于优雅停机排空状态的前提下，以 `500ms` 超时执行 `redisClient.Ping`，失败时返回 `503` 摘除流量。
- **有界本地幂等、跨 Pod 决策幂等与跨 Pod Replay（`internal/service/decide.go`, `internal/adapter/redis/decision_store.go`）**：
  - **有界内存与租户隔离**：`RiskDecideService` 本地幂等表与默认 `MemoryDecisionStore` 均实施有界容量上限（`-decision-idemp-max-entries` 默认 `10000`、`MemoryDecisionStore` 默认 `10000` FIFO），超限时先清过期条目再淘汰最旧项，杜绝长跑内存增长；幂等键按 `(tenantId, idempotencyKey)` 隔离并支持副本标识防碰撞的 `DecisionID`（`dec_<ms>_<replicaTag>_<seq>`）。
  - **跨 Pod `SET NX EX` 决策幂等与 `TieredDecisionStore` 回放**：启用 `-redis-addr` 时自动装配单键 Cluster 安全的 `redis.DecisionStore`——通过 `risk:decide:idemp:{<tenant>}:<key>`（`SET ... EX ... NX` + `GET` 并发赢家收敛，严格仅存 `DecisionView` 白名单 JSON）实现多副本共享决策幂等并回填本地缓存；通过 `TieredDecisionStore` 组合本地存储（内存或 JSONL 审计）与 Redis `risk:decision:{<decisionID>}`（TTL `-decision-store-ttl` 默认 `24h`），写入时 fail-open 同步写远端、回放查询时本地未命中回源 Redis 且不回写本地（避免重复追加 JSONL 审计），暴露 `risk_decide_idemp_total` 与 `risk_decision_store_total` 指标。
- **弹性伸缩与指标抓取**：HPA 配置 `3..12` 副本（目标 CPU 利用率 `65%`），Pod Annotation 自动对接 Prometheus 抓取 `:8080/metrics`。
