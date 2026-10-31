# risk-platform

安全风控体系的两块可运行骨架。配套设计文档见资料库《安防监控 SaaS 安全风控体系设计 v1.2》与《风控引擎详细设计 v1.0》。

| 模块 | 定位 | 状态 |
|---|---|---|
| `risk-engine` | 风控规则引擎：Aviator 沙箱硬化 + 规则编译门禁 + 决策聚合 + 降级 + 回放 | 68 个测试全绿 |
| `authz-testkit` | 越权 / 风控绕过自动化探测：扫接口 → 生成用例 → 黑盒探测 → 出报告 | 17 个测试全绿 |

```
mvn test          # 全量，85 个测试
mvn -q package    # 产出 authz-testkit/target/authz-testkit-0.1.0-SNAPSHOT.jar
```

---

## 一、先看它能干什么（30 秒）

```
java -jar authz-testkit/target/authz-testkit-0.1.0-SNAPSHOT.jar --demo
```

内置靶机上故意埋了 3 个缺陷，一次跑完的输出：

```
扫描到资源类接口 5 个
生成用例 11 条，未覆盖接口 0 个

- 用例：11（通过 7 / 越权 3 / 存在性泄露 1 / 无法判定 0）
- 结论：**不通过**（最高级别 HIGH）

| 级别 | 类型 | 接口 | 状态 |
| HIGH | 跨租户 | GET /api/cameras/{cameraId} | 200 |
| HIGH | 列表泄漏 | GET /api/cameras | 200 |
| HIGH | 跨租户 | GET /api/orgs/{orgId}/channels | 403 |
```

三个缺陷对应三种最常见的写法错误：详情接口只查 ID 不查归属、列表接口忘了范围过滤、403 与 404 可区分导致可枚举资源。另外两个接口写对了，报告里是 PASS —— **不误报**和**能抓到**同等重要，只验前者会把「一律报错」的假实现也放过。

---

## 二、risk-engine：接入业务工程

### 2.1 最小接线

引擎本身是纯函数内核，不依赖 Spring、不碰数据库、不做 I/O。接入只需三步：

```java
// 1) 启动时编译一次（不要每次决策都编译）
SafeExpressions sandbox = new SafeExpressions(StableJitter.standard());
RuleCompiler compiler = new RuleCompiler(sandbox);
List<RuleSpec> specs = RuleLoader.loadAll(Path.of("config/rules"));
RuleSet rules = compiler.compileAll("2026-10-31", specs);   // 抛 RuleCompileException = 拒绝启动

// 2) 组装决策服务：引擎 + 特征 + 降级 + 留痕
RuleEngine engine = new RuleEngine(rules, sandbox);
RiskDecideService svc = new RiskDecideService(engine, featureProvider, degradeStateMachine, decisionStore);

// 3) 决策时只拿白名单视图
DecisionView view = svc.evaluate(req);   // 绝不含 score / 规则名 / 特征值
```

规则编译失败**必须让服务起不来**。让一条写错的规则进生产，它不会报错，只会永远返回 false —— 静默失效的规则比没有这条规则更危险。

### 2.2 规则长什么样

```yaml
id: R-01
name: CRED_STUFFING_BURST
version: 4
status: active              # active / shadow / gray / suspended
threats: [AT1-2.1, AT1-1.3] # 必须能在威胁清单里查到
expr: |
  jgte(login_fail_accounts_ip24, 5)
  and (jgte(did_account_cnt_7d, 3) or asn_type in ['idc', 'proxy'])
priority: 100
score: 75
decision: REJECT
category: CREDENTIAL_RISK
evidence_required: 2        # 单一维度证据不得封号（C-09）
action:
  - challenge: { type: slider_captcha, ttl: 300 }
  - suspend_action: { action: auth.login, duration: 15m, scope: ip24 }
  - alert: { channel: security_oncall, level: P2, dedup: 10m }
tests:
  - { name: 分散撞库, kind: hit, given: { login_fail_accounts_ip24: 20, did_account_cnt_7d: 3, asn_type: broadband }, expect: REJECT }
  - { name: 学校 NAT, kind: miss, given: { login_fail_accounts_ip24: 5, did_account_cnt_7d: 1, asn_type: broadband }, expect: PASS }
```

### 2.3 表达式方言

规则里写的是 DSL，不是 Aviator 原生语法。翻译层（`ExprTranslator`）逐字符扫描，会跳过字符串字面量：

| DSL | 编译后 | 说明 |
|---|---|---|
| `a and b` / `a or b` / `not a` | `&&` / `\|\|` / `!` | Aviator 不认识 and/or/not |
| `x in [a, b]` | `contains(seq.list(a, b), x)` | Aviator 没有数组字面量 |
| `x != null` | `x != nil` | `null` 在 Aviator 里是非法标识符 |

**作者只写 DSL，不需要知道底层引擎。** 门禁同时拒绝作者直接调用 `seq.*`（`seq` 模块还带 map/filter 等闭包能力，是绕过白名单的口子）。

### 2.4 编译期门禁（27 条）

规则不是「写完上线看效果」，是「编译不过就进不来」。每条门禁对应一个真实事故：

| 错误码 | 拦的是什么 |
|---|---|
| `E_THREAT_UNKNOWN` / `E_THREAT_EMPTY` | 规则不挂威胁编号 —— 半年后没人知道它为什么存在，没人敢删 |
| `E_FEATURE_UNKNOWN` / `E_FEATURE_INACTIVE` | 引用了不存在的特征，或已 DEPRECATED 的特征（会永远取到 null） |
| `E_EVIDENCE_INSUFFICIENT` | 单特征就判 REJECT —— 学校 NAT 会把整个年级封掉 |
| `E_HARDCODED_UID` / `E_HARDCODED_LITERAL` | 规则里写死某个 uid 或某个 IP，等于开后门 |
| `E_JITTER_BYPASS` | 用 `> 5` 而非 `jgte(x, 5)` —— 固定阈值可被精确试探 |
| `E_REDOS_REGEX` / `E_REGEX_REJECTED` | 嵌套量词（`(a+)+`）；正则必须能被 RE2/J 编译（线性时间） |
| `E_FUNCTION_NOT_ALLOWED` | 调用白名单外函数，或直接写 `seq.*` |
| `E_VAR_UNDECLARED` | 表达式用了 `features` 里没声明的变量 —— 拼写错误会静默变 null |
| `E_TESTS_INSUFFICIENT` | 缺 hit / miss / boundary 任一用例，或声明的 expect 与实跑不符 |
| `E_ALERT_NO_DEDUP` / `E_ACTION_NO_EXPIRY` / `E_ACTION_NO_TTL` | 告警不带去重、封禁/挑战不带过期 —— 一次误判能放大成全局故障 |
| `E_ACTION_ONLY_ALERT` | `decision: REJECT` 但 action 只有 alert，等于只记了个日志 |

其余：`E_SCHEMA` `E_STATUS_INVALID` `E_SYNTAX` `E_PRIORITY_RANGE` `E_SCORE_RANGE` `E_ACTION_SHAPE` `E_ACTION_UNKNOWN` `E_ACTION_TOO_LONG` `E_ON_MISSING_INVALID` `E_TYPE_MISMATCH`。

编译一次抛**全部**问题，不是遇到第一个就停 —— 改一条规则要来回 20 次才能通过的门禁，作者会绕过它。

### 2.5 沙箱硬化

```java
features.removeAll(Set.of(NewInstance, Use, Module, StaticMethods, StaticFields,
        Lambda, Fn, ForLoop, WhileLoop, Assignment, Let, LexicalScope,
        ExceptionHandle, InternalVars, StringInterpolation));
inst.setOption(Options.ALLOWED_CLASS_SET, emptySet());   // 必须是空集，不是 null
inst.setOption(Options.EVAL_MODE, EvalMode.INTERPRETER);  // 不走 ASM 代码生成
inst.setOption(Options.EVAL_TIMEOUT_MS, 10);
inst.setOption(Options.MAX_LOOP_COUNT, 1000);
inst.setFunctionMissing((name, env, args) -> { throw ... });  // 绝不返回 nil
```

`setFunctionMissing` 返回 nil 会让整条表达式变成 false —— 又是静默失效。

`RuleCompilerGateTest` 里跑了 12 条真实逃逸 payload（`new java.io.File(...)`、`Class.forName`、`use java.lang.Runtime`、lambda、`seq.map` 等），全部编译期拒绝。

---

## 三、authz-testkit：接入存量系统

### 3.1 三步法

```
① 扫描   从源码里扫 Spring 注解，枚举全部资源类接口（含源码行号）
② 生成   每个接口生成四类用例：跨租户（双向）/ 垂直 / 资源不存在 / 列表泄漏
         导出、批量、分享类额外生成 CRITICAL 级用例
③ 探测   用两套 token 真发请求，按状态码与响应指纹判定
```

```bash
java -jar authz-testkit.jar \
  --src    ./src/main/java \
  --base-url https://staging.example.com \
  --token-a "$TOKEN_TENANT_A" --token-b "$TOKEN_TENANT_B" \
  --resource cameraId=cam_A1:cam_B1 \
  --resource tenantId=t_A:t_B \
  --other-marker t_B \
  --risk-path /v1/risk/evaluate \
  --report-dir build/authz-report
```

`--resource` 可以给多次。**给不出 ID 种子的接口不会静默跳过**，会单独列进报告的「未覆盖接口」——最危险的情况是报告显示 100% 通过、实际有 40% 接口从未被请求过。

### 3.2 判定口径

| 观察到的现象 | 判定 | 为什么 |
|---|---|---|
| 2xx（跨租户/垂直/不存在用例） | VULNERABLE | 看到 200 又「再看看返回内容像不像他的数据」，是在给越权找借口 |
| 403 / 404 | PASS | 默认拒绝集，可用 `--deny-statuses` 改 |
| 「存在但无权」与「不存在」响应不同 | EXISTENCE_LEAK | 不比状态码就知道资源存在，可枚举 |
| 401 / 500 / 连接失败 | INCONCLUSIVE | **不算通过**。401 说明 token 错了，500 说明后端炸了，两者都没验证到鉴权 |

存在性泄露比较的是**归一化响应指纹**（状态码 + 抹掉数字的 body），不是「状态码 + 人写的备注」—— 两条备注本来就一模一样，那样比永远相等。

### 3.3 退出码

| 码 | 含义 |
|---|---|
| 0 | 通过 |
| 1 | 存在 HIGH 或 CRITICAL |
| 2 | 参数错误 / 扫描不到接口 / 执行失败 |

---

## 四、CI 门禁

```yaml
name: security-gate
on: [pull_request]
jobs:
  risk-platform:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with: { java-version: '21', distribution: 'temurin' }
      - run: mvn -B test                    # 85 个测试，含 12 条沙箱逃逸
      - run: mvn -B -pl authz-testkit -am package -DskipTests

      # 1) 规则门禁：写错一条规则，PR 红
      - run: mvn -B -pl risk-engine test -Dtest=RuleCompilerGateTest

      # 2) 越权探测：打 staging，发现 HIGH 直接拦
      - name: authz probe
        env:
          TOKEN_A: ${{ secrets.STAGING_TOKEN_A }}
          TOKEN_B: ${{ secrets.STAGING_TOKEN_B }}
        run: |
          java -jar authz-testkit/target/authz-testkit-*.jar \
            --src ./src/main/java --base-url "$STAGING_URL" \
            --token-a "$TOKEN_A" --token-b "$TOKEN_B" \
            --resource cameraId=$CAM_A:$CAM_B --other-marker t_B \
            --report-dir build/authz-report

      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: authz-report, path: build/authz-report }
```

两条门禁的性质不同：规则门禁是**静态**的（不出网、秒级、每次 PR 都跑），越权探测是**动态**的（要环境、要 token、跑在 staging）。前者应该卡在 required checks 上，后者可以只在 nightly 和发布前跑。

---

## 五、已知限制

- **A1 分区表 DDL 未实测**：`PRIMARY KEY` 必须包含分区列（MySQL `ERROR 1503`），本仓库不含 DDL，见设计文档 §10.1.8 的五项自检清单与 A19 断言。
- **`authz-testkit` 只做黑盒探测**：它证明「现在放行了」，不证明「为什么放行」。定位根因要看 PDP 决策日志。
- **`--src` 扫描是纯文本匹配**：正则表达式拼出来的动态路径（`@GetMapping(BASE + "/{id}")`）扫不到，这类接口要靠 `--resource` 手工补。
- **`now()` 取决策固定时刻**，不做真实时钟；需要「现在几点」的规则（如夜间禁登录）请用特征传入，而不是在表达式里取时间。
- **票据签名、审计落库、PDP 本体不在本仓库**：这三块属于认证与权限域，本仓库只消费其输出（`Subject`、`FeatureSnapshot`）。

---

## 六、目录

```
risk-engine/
  src/main/java/com/acme/risk/
    dsl/        RuleSpec / RuleLoader / RuleCompiler（27 条门禁）/ RuleSet
    expr/       SafeExpressions（沙箱）/ ExprTranslator（方言）/ Functions（24 个白名单）/ Envs
    engine/     RuleEngine（纯函数内核）/ FeatureSnapshot / EvaluationResult
    degrade/    DegradeStateMachine（NORMAL → D1 → D2）/ DegradeMatrix
    api/        RiskDecideService（幂等 / 降级先于规则 / 白名单视图）
    heartbeat/  RuleHeartbeat（规则心跳，跌破基线 50% 告警）
    store/      DecisionStore / ReplayService（回放一致性）
  src/main/resources/rules/   R-01 ~ R-04 示例规则

authz-testkit/
  src/main/java/com/acme/testkit/
    scan/       AnnotationScanner（扫 Spring 注解）
    casegen/    CaseGenerator（四类用例 + 未覆盖清单）
    http/       HttpProbe（JDK HttpClient，响应归一化）
    run/        SuiteRunner（判定）/ Report（markdown + json）
    risk/       RiskProbeSuite（响应字段白名单 / 决策稳定性 / 时延侧信道）
    mock/       MockTargetServer（埋 3 个缺陷的靶机）
    cli/        Main（--src / --demo）
```
