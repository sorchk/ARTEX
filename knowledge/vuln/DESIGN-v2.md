# 漏洞知识包 v2 修订说明（DESIGN v2）

- 版本：v2｜状态：设计稿，代码未落地｜日期：2026-12-07
- 与 v1 的关系：[DESIGN.md](DESIGN.md) 保留不动。本文是**问题清单 + 修订方案 + 验收标准**；与 v1 冲突处以本文为准。
- 范围：`knowledge/vuln/` 的判定层、求值语义、grants 闭环、调度、校验器；新增**能力台账表**、**任务级启用开关**、**知识包编写 SKILL**。
- 不变的约束：v1 的旁路原则（没有知识包 / 知识包损坏时，行为与今天完全一致）；不改 `record_fact` 的必填 schema、不加 `exploration_nodes` 的状态枚举。
- **本次破例**：v1 的「零 DDL」原则被打破 —— 新增 2 张表 + 1 个 tasks 列。理由见 §0 的 D4 / D5。

本文所有「证据」都对照 ARTEX 当前代码核验过（提交 `2e92317` 之后的工作区状态）。

---

## 0. 决策记录

| # | 决策 | 结论 | 理由 | 影响 |
|---|---|---|---|---|
| D1 | `unknown_version_policy: probe` 时版本 UNKNOWN 怎么办 | **视为满足**，并给候选打 `version_unknown` 标记 | v1 的 §4 说「仍探测，只打标记」，§5.3 求值算法却说 UNKNOWN→parked，两处冲突；bladex 18 条全是 probe，而 BladeX 版本按其文件头自认「常常拿不到」，照 v1 算法整个包长期停在探版本 | 假阳增多，靠 `success_criteria` 兜住；意图里必须写明「版本未知，成功标准需自证」 |
| D2 | `entry.grants` 由谁授予 | **由代码在「该 surface 下存在 confirmed finding」时授予**，授予结果落 `cap_grants` 台账表 | v1 §5.3 的能力集只从 fact 计算，grants 来自「测成」，但谁判 `success_criteria`、finding 如何带 surface_id、代码在哪一步授予都没写，闭环最关键一步无法实现 | 授予路径确定、可审计；模型不能口头声明自己拿到了能力 |
| D3 | host 类能力是否允许 asset+host 双授予 | **不允许**，保持严格 `host_ref` | 双授予会让同机多实例串味；容器场景的断链改由 planner gap 补齐 | 拿不到 `host_ref` 一律判不满足，并向 planner 注入「补资产 ip」的 gap |
| D4 | 是否新增能力台账表 | **新增**（推翻 v1 §8.1 的零 DDL 原则） | 冷图折叠（`agent/coldgraph.go:97` 的 `foldableKind` 含 fact/intent）会让「每轮从 fact 纯函数重算能力集」回退；pinned fact 方案要改折叠路径且会让图体积持续增长。台账表把能力变成可查询的一等数据 | 新增 DDL（§2.4）；归档/恢复、任务删除级联都要跟着改 |
| D5 | 任务是否可开关漏洞知识包 | **可开关**，新建任务时设置、任务详情页可随时修改 | 知识包是增强而非必需；同一套部署里有的任务需要它、有的不需要；开关让「装不装都一样」从部署级细化到任务级，也是评测对照组的前提 | `tasks.vuln_knowledge_enabled` 一列 + 三处接口改动（§2.10） |
| D6 | 是否提供「让 AI 编写知识包」的 SKILL | **提供**，且规范约束是 SKILL 的主体 | 知识包是纯数据，人写和 AI 写没有本质区别；但 AI 写最容易踩的坑是「引用了词表里没有的能力」「grants 没有 probe 支撑」「exclude 缺失」——这些会让包校验失败或运行期落不了能力 | 新增 `skills/vuln-knowledge-authoring/SKILL.md`（§2.11）；必须先有校验器才能落地 |

---

## 0.1 需求变更记录

| 时间 | 需求 | 落点 |
|---|---|---|
| 2026-12-07 17:22 | 分析 knowledge/vuln，找问题与增强点，先出设计不改代码 | 本文 §1 |
| 2026-12-07 17:36 | 决策：probe 语义、grants 由 confirmed finding 触发 | D1、D2 |
| 2026-12-07 17:49 | **新增需求 1**：能力台账表；新建任务与任务详情可修改是否启用漏洞知识包 | D4、D5、§2.4、§2.10 |
| 2026-12-07 17:49 | **新增需求 2**：增加让 AI 编写漏洞知识库的 SKILL，必须包含编写规范约束，防止写完没法用、会落能力 | D6、§2.11 |
| 2026-12-07 22:10 | **阶段 5 落地修订**（实现期发现设计前提不成立，据实修订） | §2.3、§2.6、§3 |
| 2026-12-08 00:58 | **阶段 6 落地修订**：新增第三张表 `knowledge_round_metrics`（每轮度量一行），并把「过授候选」定为一类可导出的误判信号；度量只写开关打开的任务（关闭时 DB 里一行都不落），因此开关开/关两组的对比天然是「有度量行 vs 无度量行」 | §2.9、§3 |
| 2026-12-08 10:00 | **真机 A/B 复核修订**（三处实现缺陷据实修订）：parked 展示按 entry 聚合（原按 (entry,scope) 重复，3 个资产时 planner 只看得到 4 个不同利用面）；测败利用面加 3 轮冷却 + 指纹门槛（原每轮原样重建）；能力台账闭环加宽松授予兜底（原 `success_criteria` 是可选字段，模型不填 → `cap_grants` 永远 0 行，主线从未跑通） | §2.3、§2.6、§2.9、§3 |

---

## 1. 问题清单

### 1.1 P0：会导致增强不生效或误判

#### P0-1 否定式误判（RE2 无环视 + 否定句是常态输入）

- 现象：`signals.yaml` 的 `match` 会被否定句命中。例：`sig_svc_admin_console` 的 `可访问` 会被「控制台不可访问」命中；`sig_net_outbound_http` 的 `收到` 会被「我方监听器未收到」命中；`sig_info_source_code` 的 `下载到` 会被「未能下载到」命中；`sig_info_config_file` 完全没有 `exclude`。
- 证据：`knowledge/vuln/signals.yaml`；`agent/tools.go:1379-1394` 的 `record_fact` 工具描述明确要求 worker 把「端口关闭 / 参数不可注入 / 未发现登录入口」这类**否定结论也写成 observed 事实**（`:1385`）。也就是说否定句不是异常输入，而是被提示词鼓励的常态输入。
- 后果：误授 `net.outbound_http` → log4j RCE 假 armed；误授 `info.config_file` → 连带 `file.read` 链条。
- 修订：见 §2.1「否定守卫」；`exclude` 改为必填。

#### P0-2 `confidence` 不可信，「只认 observed」这条第一原则无法执行

- 现象：`record_fact` 把 `confidence` 原样写进 payload，没有白名单。
- 证据：`agent/tools.go:1346-1355`（payload 组装，`:1353-1355` 原样写入）；`agent/blackboard_inheritance_test.go:215` 的 fixture 里甚至出现 `confidence="verified"`；fact 节点 state 硬编码 `"confirmed"`（`agent/tools.go:1367`）。
- 后果：判定层输入的可信度未知，v1 §2 的第一条原则（只认 `confidence=observed`）当前不可强制执行。
- 修订：服务端白名单 `observed`/`inferred`，未知值降级为 `inferred`；signals 侧统计非 observed 事实数作为健康指标。

#### P0-3 基础前置正则过窄

- 现象：`net.http_service` 只认 `HTTP\s*[0-9]{3}\s*(响应|返回|状态码)|返回\s*HTTP\s*[0-9]{3}|响应码\s*[:：]\s*[0-9]{3}`；`auth.session_user` 只认「登录成功 / 登录后返回 token」；`auth.session_admin` 要求「以管理员身份登录」，与 bladex 越权路径（先有普通会话再提权）形态不匹配。
- 后果：bladex 18 条里 14 条以 `net.http_service` 为 `all_of` 前置，「接口返回 200」「拿到 Blade-Auth Token」这类最常见措辞全部落空 → 整个包实际长期 parked。
- 修订：见 §2.1「资产结构化信号」（用 `assets` 字段派生，正则降为补充）。

#### P0-4 `unknown_version_policy` 没有实现位置

- 现象：README §4 写「probe = 仍然探测，但候选打上 `version_unknown` 标记」，§5.3 求值算法写「version UNKNOWN → parked」。bladex 18 条全是 `probe`。
- 后果：按现行算法，bladex 包几乎永远停在「探版本」，增强等于没装。
- 修订：见 D1 与 §2.2。

#### P0-5 `grants` 的授予路径没有定义

- 现象：v1 §5.3 的能力集只从 fact 计算，而 `grants` 来自「测成」；`success_criteria` 是自然语言、引擎无法自动判定；`report_finding` 如何携带 `surface_id`、代码在哪一步授予，文档都没写。
- 后果：闭环最关键的一步无法实现，链条断在第一次提权之后。
- 修订：见 D2 与 §2.3。

#### P0-6 版本 FALSE 是终态，但版本提取不可靠

- 现象：两段版本补 0（`1.4` → `1.4.0` < `1.4.197`）；prerelease 后缀剥离；`version_patterns` 可能抓到别的组件的版本号。v1 §10.5 只覆盖「提取失败即 UNKNOWN」，没覆盖「提取到错误/截断版本」。
- 后果：一次误提取就永久 n/a 且不可恢复——这是 v1 §10.3 承认的「假阴不可发现」的最坏形态。
- 修订：版本必须带来源与原文；两段 / 带非数字后缀 / 多条冲突 / 仅单条低置信一律判 UNKNOWN；**n/a 不再是终态**，见 §2.2。

#### P0-7 host 作用域在 ARTEX 里没有实体

- 现象：`assets.type` 只有 `root_domain/ip/subdomain/app/service/endpoint`，没有 host 表；而 `exec.cmd` / `file.read` / `file.write` 全是 host scope。
- 证据：`db/schema.sql:40` 起的 assets 表定义。
- 后果：链条最容易断的地方恰好没有实现定义；容器 / 多实例场景还会跨服务串味。
- 修订：见 D3 与 §2.5。

### 1.2 P1：会导致召回打折，但不至于整体失效

| # | 问题 | 证据 | 修订 |
|---|---|---|---|
| P1-1 | 冷图折叠会让能力回退 | `agent/coldgraph.go:97` 的 `foldableKind` 含 `KindIntent`/`KindFact`；`agent/compaction.go:389/468` 把 fact 与已结 intent 折进 digest（digest 的 body 是 LLM 摘要）。「每轮从 fact 纯函数重算能力集」在折叠后必然丢能力，且不能对摘要跑正则 | §2.4 能力台账表 |
| P1-2 | 死词表能力 | 53 条能力里只有约 34 条有 signals 规则；其余里只有 `net.internal_reach` 等少数被 `entry.grants` 覆盖，净剩约 17 条无任何授予来源（清单见附录 A）。`validate.py` 不检查这一点 | 校验项 1、2 |
| P1-3 | `grants` 过度授予 | `bladex_designer_xxe` 的成功标准只证明「外带请求或回显本地文件」，却授 `exec.cmd@host`；`bladex_notice_stored_xss` 只是「存储侧未转义」却授 `auth.session_admin@asset`；`bladex_import_user_noauthz` 授 `auth.session_admin` 但 probe s4 才确认角色 | §2.3 收敛规则 + 校验项 6 |
| P1-4 | 循环前置 | `bladex_jwt_signkey_forge` 要求 `auth.jwt_sign_key@asset`，而该能力只有 `sig_auth_jwt_sign_key`（「JWT 签名密钥已拿到」）能授——必须先知道密钥才排这条候选，而 s1 本身就是「取得签名密钥」 | 改为 `net.http_service` + `info.source_code`/`info.config_file` 之一；校验项 2 能自动抓出这类问题 |
| P1-5 | 无优先级、无预算 | 18 条同时 armed、固定优先级 60（v1 §7.3 的 `ts.AddIntent(payload,60,...)`），每轮 18 个意图 | §2.6 |
| P1-6 | 语义重叠 entry 重复探测 | 三条 SQL 注入都在列表接口上做注入；五条越权都是「改 ID」；包内没有 `overlaps`/`supersedes`/`probe_group` | §2.6 `probe_group` |
| P1-7 | 测败即永久排除 | 去重只靠 `surface_id`（v1 §7.2 `IntentBySurface`），一次失败后再也不排，即使之后版本被确认或新增了能力 | §2.6 重试策略 |
| P1-8 | `none_of` 无人使用 | `log4j_jndi_rce` 把 `net.outbound_http` 放 `all_of`，出网被封时不会自动落到 `log4j_jndi_local`；缺 any_of 形态表达「出网或本地」 | 改 `log4j_jndi_rce` 为 any_of 形态或补一条 none_of 规则 |
| P1-9 | `capabilities.yaml` 的 `grants`/`granted_by` 无消费方 | 文件头注释称 `grants` 是「常见来源提示（写给 planner 看）」，实际填的是「注入类 playbook」这类泛化文字；DESIGN.md §4.1 表格却写 `grants` = 无。引擎侧也没有读取方 | 要么删掉，要么真的拿来做「missing → 怎么拿」（§2.7 的 planner 注入）；本文按后者设计 |

### 1.3 P2：文档与校验器自身的问题

- `examples/walkthrough.md` 与实际文件不一致：它写 `jdbc_url_init_runscript` 的 `all_of` 是 `info.version@asset`，`playbooks/h2.yaml` 实际是 `all_of=[]`（版本靠 `requires.version` 表达）；它写 CVE-2021-42392 区间 `>=1.4.197 <2.0.206`，`vulns/sample.jsonl` 实际是 `>=1.1.0 <=2.0.204`。
- `README.md` / `DESIGN.md` 全文未提 bladex；统计数字停在「playbook 2 个 / 利用面 6 个」，现在是 3 个 playbook、h2 3 + log4j 3 + bladex 18 = 24 个 entry。
- `bladex_feign_user_create` 注释写「5.x 的改造把 Feign 接口以 @RestController 暴露」，`version` 却写 `[">=4.0.0 <5.0.0"]`。
- `validate.py` 的 `_range_bounds` 用闭区间统一表达 `<`/`<=`/`=`，边界版本（如正好 `2.0.206`）会被算进交集；只验区间字符串可解析，不验两段版本误比、不验 `grants` 是否有 probe 支撑、不验 `success_criteria` 是否可判定。

---

## 2. 修订方案

### 2.1 判定层（signals）

**断言优先、正则兜底。** `record_fact` 增加可选字段 `assertions`：

```
assertions: [{cap_id, scope, scope_ref, evidence_quote, polarity}]
```

代码校验 `evidence_quote` 必须是该 fact 原文（`summary`/`detail`/`evidence` 拼接）的子串，校验通过即直接授予，跳过正则。这正是 v1 §5.5 推荐的混合形态，但把「LLM 抽取 + 代码校验」提前到 fact 落库时做，而不是在求值时再调一次模型。`assertions` 是可选字段，不改 `record_fact` 的必填 schema。

**否定守卫。** 把 `summary+detail+evidence` 按分句切开（中英文句号、分号、换行），只在命中 `match` 的那个分句里查否定前缀，窗口 12 字符：

```
未 不 无法 未能 没有 失败 超时 拒绝 不可 无响应 filtered refused denied timeout
```

`exclude` 同样限定在同一分句，避免「执行成功但后续某步失败」被整体否决。`exclude` 改为必填（校验项 3）。

**confidence 白名单。** `record_fact` 服务端只接受 `observed`/`inferred`，其他值（含 `verified`）降级为 `inferred`；signals 统计非 observed 事实数作为健康指标。

**资产结构化信号（新增信号来源，权重高于 fact 正则）。** `assets` 表已有结构化字段（`db/schema.sql:40` 起；`open_ports` 的 `service` 在落库时自动回填，见 `db/assets.go:404`）：

| 资产字段 | 派生能力 |
|---|---|
| `service_type='http'` + `status_code` | `net.http_service@asset` |
| `open_ports[].service` | `svc.*`（ssh / rdp / smb / jdbc / admin-console / debug） |
| `auth[]` | `auth.session_user` / `auth.session_admin` / `auth.api_key` / `auth.jwt_sign_key` |
| `params[]`（endpoint） | `input.query_param` / `input.path_param` / `input.json_body` / `input.header` / `input.cookie` |
| `technologies[]` | `info.banner@asset` / `info.version@asset` |
| `ip` / `bound_domains` | host_ref 推导（§2.5） |

**intelligence 信号。** `task_intelligence`（`db/intelligence.go`）有 `kind=credential/lead/sensitive_data`、严格 `confidence` 白名单（`:64-104`）与指纹去重（`:120-139`）。规则：`kind=credential` 且 `confidence=verified` 且 `status` 非 `invalid`/`dismissed` → `auth.password_known`，并按内容形态授 `auth.session_user`/`auth.session_admin`。这是目前完全没被用上的高质量来源。

### 2.2 版本与求值

**版本证据结构**（每条版本事实必须带）：

```
{product, version_string, source_fact_id, raw_quote, confidence}
```

**UNKNOWN 判定条件**（任一满足即 UNKNOWN）：两段版本（`1.4`）；带非数字后缀（`1.4.197.Final` 之外的 `beta`/`rc`/`SNAPSHOT` 等）；多条证据互相冲突；只有单条低置信证据。

**三值语义（修订后）：**

| 版本证据状态 | `probe` 策略 | `skip` 策略 |
|---|---|---|
| 确证且落在区间内 | 满足 | 满足 |
| 确证且落在区间外 | n/a：记录证据 fact id，出现新的版本证据时复活 | 同左 |
| UNKNOWN | 满足 + `version_unknown` 标记 | parked，注入探版本 gap |
| 完全没有版本证据 | 满足 + `version_unknown` 标记 | parked，注入探版本 gap |

**n/a 不再是终态。** n/a 记录「当时依据哪条版本证据判的」；只要出现新的版本证据（不同原文或不同 `source_fact_id`）就重算。这一条同时兜住了「两段版本被补 0」和「正则抓错组件」两类误判。

**探版本 gap 限流。** 按资产合并去重，每资产每轮至多 1 条。

**修订后的求值五步**（替换 v1 §5.3）：

1. 能力集 = 本轮 fact 的实时判定（断言优先，正则过否定守卫）∪ **台账表 `cap_grants` 中 `state='active'` 的行** ∪ 资产结构化信号 ∪ intelligence 信号。
2. 对每个 entry 求 `all_of`：任一 cap 为 FALSE → parked（cap 的 FALSE 是暂态）；`none_of` 命中 → n/a（记录证据）。
3. 求 `any_of`：全部为 FALSE → parked；含 UNKNOWN → parked 并把「怎么拿」交给 planner。
4. 求 `version`：按上表；`probe` + UNKNOWN → 满足并打 `version_unknown`。
5. 全部满足 → armed 候选，进入 §2.6 调度。

**能力集不再需要「未折叠 fact」这个前提**：台账表让授予结果独立于图的折叠状态，实时判定那一路仍读 fact（折叠丢的是「尚未授予的证据」，不丢已授予的能力）。

### 2.3 grants 闭环

- **授予触发点**：**finding 登记成功**时（`agent/tools.go` 的 `addFinding` 拿到 `RecordedFinding` 之后），由 agent 层调用 db 层的批量授予接口。判定条件三件套，缺一不授予：
  1. 该 finding 的 `intent_id` 指向的 intent 节点**带 `surface_id`**（普通 planner 意图不带 → 直接跳过，不影响普通漏洞）；
  2. `surface_id` 能在知识包里解析出 entry；
  3. worker 填的 `success_criteria` **命中该 entry 的某一条 `success_criteria`**（归一化后子串比对；空或不命中 → 不授予）。
- **撤销触发点**：finding **状态变更**时，唯一生产入口是 `SetFindingStatusTx`（`db/notification.go`；`server/server.go` 的 `patchFinding` 与复测结论都走它）：
  - `false_positive` / `duplicate` / `ignored` → 若此前已 `active`，置 `state='revoked'` 并记 `revoked_at`（不物理删除，保留审计）。
  - 其余状态（`pending` / `in_progress` / `confirmed` / `resolved` / `fixed` / `risk_accepted`）不动台账。`risk_accepted` 是「漏洞为真、风险已接受」，能力来源仍然成立。
  - 撤销失败**不阻断**状态流转（台账是增强能力，不能因为它把漏洞状态卡住），只记一行日志。
- **归因链**：`finding.intent_id` → intent 节点 `payload.surface_id` → entry → `entry.grants`。`surface_id` 在建意图时写入，worker 不能改。intent 不存在或 `surface_id` 缺失 → 跳过授予（普通 finding 不受影响）。
- **授予结果**：写 `cap_grants` 行（§2.4），**不再**写 pinned fact。
- **`success_criteria` 的判定者**：worker 在 `report_finding` 时填「满足的是 `success_criteria` 的哪一条」（引用原文片段）；**代码负责「原文片段确实属于该 entry 的判据」这一层机械校验**，是否真的满足由 retester（`agent/retester.go`）复核。
- **收敛过度授予**：规则是「`grants` 的每条能力必须能在该 entry 的某个 probe 步骤或 `success_criteria` 里找到对应验证」，由校验项 6 强制。据此需要修改的 entry 见附录 B。
- **修订说明（2026-12-07，阶段 5 落地）**：本节初稿写的是「`status` 变为 `confirmed` → 写入台账」。落地核验发现全仓**唯一**把 `findings.status` 写成 `confirmed` 的路径是人工 PATCH（`server/server.go` 的 `patchFinding` → `SetFindingStatusWithNotify`），复测只写 `fixed`，`RecordFindingTx` 建 finding 时 `status` 走表默认 `pending` —— **自动流程永远不会产生 `confirmed`**，挂在 `confirmed` 上等于整个 grants 闭环永不触发。故授予前移到「登记成功 + intent 带 `surface_id` + 判据命中」，撤销仍挂状态流转（人工把漏洞判为不成立时收回能力）。语义上更准：能力来源是「这个漏洞确实被打出来了」，而不是「有人点了确认」。

### 2.4 能力台账表（新增 DDL）

**为什么需要它。** 冷图折叠（`agent/coldgraph.go:97` 的 `foldableKind` 含 `KindIntent`/`KindFact`；`agent/compaction.go:389/468` 把 fact 与已结 intent 折进 digest）会让「每轮从 fact 纯函数重算能力集」在折叠后回退。台账表把「已获得的能力」从图的派生结果变成一等数据，从而：

- 抗折叠：折叠与否不影响已授予的能力；
- 可查询：能力集可以直接 `SELECT`，不必每轮全量重跑正则；
- 可审计：每条授予都能追到 finding、surface、entry 与时刻；
- 可度量：误判/漏判统计（§2.9）有了落点。

**表结构**（追加到 `db/schema.sql` 末尾，沿用该文件既有的 `CREATE TABLE IF NOT EXISTS` + `ALTER ... ADD COLUMN IF NOT EXISTS` + 显式 CHECK 风格）：

```sql
-- 漏洞知识包的能力台账：某任务在某资产/主机上已获得的能力。
-- 只由代码写入（grants 授予），模型不能直接声明自己拿到了能力。
CREATE TABLE IF NOT EXISTS cap_grants (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    cap            TEXT NOT NULL,              -- capabilities.yaml 的 id，如 exec.cmd
    scope          TEXT NOT NULL CHECK (scope IN ('asset','host','network','origin')),
    scope_ref      BIGINT NOT NULL DEFAULT 0,  -- asset: assets.id；host: 主机标识；network/origin: 0
    surface_id     TEXT NOT NULL DEFAULT '',  -- product/entry；非 grants 来源时为空
    source_finding_id BIGINT REFERENCES findings(id) ON DELETE SET NULL,
    source_fact_id    BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    state          TEXT NOT NULL DEFAULT 'active'
                   CHECK (state IN ('active','revoked')),
    granted_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at     TIMESTAMPTZ,
    note           TEXT NOT NULL DEFAULT ''
);
-- 同一任务下同一次授予只留一条：重复 confirmed 不产生新行。
CREATE UNIQUE INDEX IF NOT EXISTS uq_cap_grants_one
    ON cap_grants(task_id, cap, scope, scope_ref, surface_id);
CREATE INDEX IF NOT EXISTS idx_cap_grants_task ON cap_grants(task_id, state);
CREATE INDEX IF NOT EXISTS idx_cap_grants_ref  ON cap_grants(task_id, scope, scope_ref);
```

**版本证据表**（§2.2 的 n/a 复活需要「当时依据哪条证据」，同样落库，否则折叠后证据会丢）：

```sql
CREATE TABLE IF NOT EXISTS surface_version_evidence (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    product       TEXT NOT NULL,
    version       TEXT NOT NULL,              -- 归一化后的三段版本
    raw_quote     TEXT NOT NULL,              -- 原文片段，用于人工复核
    source_fact_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    confidence    TEXT NOT NULL DEFAULT 'observed'
                  CHECK (confidence IN ('observed','inferred')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_surface_version_task ON surface_version_evidence(task_id, product, created_at DESC);
```

**必须同步修改的既有代码**（缺一处就会静默丢数据）：

| 位置 | 现状 | 需要的改动 |
|---|---|---|
| `db/task_archives.go:576-604` | 归档查询是**显式表名白名单** | 加入 `cap_grants` 与 `surface_version_evidence` 两条查询，否则归档丢能力 |
| `db/task_archives_restore.go:315-338` | `restoreTaskStub` 用 `json_populate_record(NULL::tasks,...)`，tasks 新列自动带上 | 无需改（但需确认恢复路径会插入这两张表的行） |
| `db/tasks.go:773-858` | 任务删除走 `DELETE FROM tasks`，`ON DELETE CASCADE` 生效 | 无需改；确认没有绕过外键的批量删除 |
| `db/findings.go:928` | `DeleteFindingsByTask` 物理删除 findings | `source_finding_id` 的 `ON DELETE SET NULL` 生效，台账行保留但失去归因 —— 接受（任务删除时整表级联） |

**刻意不落库的东西**：armed / parked / n/a 仍然是纯函数结果，不建表（沿用 v1 §7.1 的判断，否则要维护状态迁移）。

### 2.5 作用域与 host_ref

- `host_ref` 推导：`asset.ip` 非空 → 同一 `type=ip` 资产；无 `ip` 的 endpoint 沿 `url` → `service` → `ip` 逐级回溯；`bound_domains` 不参与 host 推导。
- 拿不到 `host_ref` → host scope 的 cap 一律判**不满足**（不是 UNKNOWN），并向 planner 注入「补资产 ip」的 gap。
- 不做 asset+host 双授予（D3）。
- 台账里 `scope='host'` 的 `scope_ref` 存推导出的主机标识；拿不到时不写这一行（改由 gap 驱动补齐），避免写入一个无法比较的引用。

### 2.6 调度

- **优先级** = 基准 60 + 严重度加成（critical +15 / high +8）+ 成本惩罚（需凭据 −5）+ `version_unknown` −3。
  - 「需凭据」判定：该 entry 的 `requires` 里出现 `auth.session_admin` / `auth.session_user` / `auth.password_known` / `auth.api_key` / `auth.jwt_sign_key` 这类依赖已登录身份或密钥的门槛。
  - **两套刻度**（阶段 5 落地时澄清）：上面这套 60+ 的刻度只用于**判定层内部**给 armed 候选排序；探索图里的意图 `priority` 字段是 0–10 档（planner 自建意图默认 5）。代码建 armed 意图时做一次映射：critical→10、high→9、medium→8、low→7、其余→7。理由：利用面意图应优先于普通 planner 意图，但不能突破 0–10 档的语义。
- **预算**：每资产每轮最多 3 条 armed 意图；全局上限取剩余 worker 预算与 8 的较小值。
- **重叠去重**：entry 增加可选 `probe_group`（纯 yaml 字段，零 DDL）。同组只排最高优先级的一条，测败后轮换到同组下一条。
  - **作用域是「同一资产内」**（阶段 5 落地时修正）：初稿的表述可能被实现成全局去重，那是错的 —— A 资产用掉的组会把 B 资产上同组的条目一并压制掉。正确语义：去重键 = (资产, 组)；一条 entry 声明多个组时，只有**它声明的所有组都已被占用**才跳过。
- **重试**：surface 测败后进入冷却（默认 3 轮），且仅当「能力集哈希或版本证据发生变化」时才允许重排，避免无变化重复消耗。
- **建意图的落地位置**（阶段 5 落地时确定）：在 `agent/planner.go` 的 `Plan` 内、构造 situational **之前**建。理由有二：worker 循环会通过 `Frontier(20)` + `ClaimIntent` 自动领取 priority 高的意图，不需要额外唤醒机制；而 planner 必须在自己的 `graphOverview` 之前就看到这些意图，否则它会重复建同类意图（planner 的硬底线是「只要没有 open/running 意图就必须产出意图」，看不到就会自己造一条）。意图 `origin` 记为 `surface`，与 planner 自建意图（`origin="planner"`）区分。

### 2.7 校验器新增 8 项

1. 每条能力至少有一个授予来源（signal 或某 `entry.grants`）——能抓出死词表。
2. 被 entry 引用但无授予来源的能力 → 报错（能抓出 jwt 循环前置）。
3. `exclude` 必填。
4. 否定式启发式：`match` 含「可访问 / 收到 / 成功 / 下载到 / 读到 / 拿到」这类可被否定前缀触发的词，且 `exclude` 未覆盖 → warn。
5. 版本正则只捕获两段版本 → warn。
6. `grants` 的每条能力必须能在该 entry 的 probe / `success_criteria` 文本中找到对应验证 → 否则报错。
7. 区间检查：同 product 的区间不得重叠（除非显式 `allow_overlap`）；`<X` 与 `<=X` 边界混用告警。
8. `probe_group` 引用的 entry 必须存在。

### 2.8 旁路保证（不可退让）

- **任务开关关闭**（`vuln_knowledge_enabled=false`）→ surface 层整体 no-op：不注入任何 situational、不建任何意图、不读台账、不改任何 prompt，行为与今天完全一致。这是默认状态。
- 知识包不可用（目录缺失 / 解析失败 / 校验不通过）→ 即使开关打开，也 no-op，日志一行说明原因。
- 单条 entry 解析失败只丢那一条，不影响其余。
- `assertions` 可选；老任务的行为不变。
- 台账表为空 = 没有授予过能力，求值自然回到「只有实时判定」，不会凭空多出能力。
- 不使用 `blocked`（已被 LLM 配额占用，planner 会无脑重派）与 `hint`（只有 active/consumed 两态），沿用 v1 §8.2/§8.3 的判断。

### 2.9 度量

v1 §10.3 承认「假阳可发现、假阴不可发现」。没有度量就无法收敛，因此：

- 每轮记录 armed / parked / n/a 计数与 `version_unknown` 占比。
- **漏判信号**：worker 通过普通路径自行拿到了某能力，而 signal 未授予 → 记一条「漏判候选」，用于反推 signals 缺口。
- **误判信号**：某能力授予后连续 N 轮没有任何 entry 因此 armed，或授予它的 finding 最终被判 `false_positive`（台账里对应 `state='revoked'`，可直接 `SELECT` 统计）。
- n/a 复核：`surface_version_evidence` 里留有原文与 fact id，抽样人工核对区间。

**落地补充（2026-12-08，阶段 6 完成后回填）**：

- 「过授候选」是本节第二类误判信号的落地形式 —— **拿到了某能力，但没有任何 entry 需要它**（孤儿授权）。判定只比 cap id，不比 scope：cap id 不出现在任何 entry 的 `Requires.AllOf` / `Requires.AnyOf` 任一分支里即算孤儿。scope 与 requirement 正交，比 scope 只会引入噪声。
- 「连续 N 轮没有 entry 因此 armed」这条没有做成在线状态机，而由**每轮的 armed 计数**与**孤儿授权**两个可导出的数字承担：某能力被授予却在每轮的 armed 集合里找不到落点，它就会以孤儿授权的形式出现在 `detail` 里。
- 「授予它的 finding 最终被判 `false_positive`」由台账状态承担：`cap_grants.state='revoked'` 即被收回，`CountRevokedGrants` 每轮记一次。
- 度量的三个口径（落地时定）：计数单位是 **(entry, scope) 对**；`VersionUnknownRatio` 的分母是 **Armed + Parked**（版本未知只影响本来可能被测的面）；n/a 复核的原文来自版本证据的 `raw_quote` + `source_fact_id`，随每轮 `detail` 一起落库。

### 2.10 任务级启用开关

**语义**：`tasks.vuln_knowledge_enabled`（默认 `false`）是任务级的知识包总开关。它与「知识包是否存在」是两个独立条件，**两者都满足才启用**：

| 开关 | 知识包目录 | 结果 |
|---|---|---|
| false | 任意 | surface 层整段 no-op（不注入态势、不建意图、不读台账） |
| true | 缺失 / 全部损坏 | 同上，行为与今天完全一致；日志一行说明原因 |
| true | 可用 | 启用 |

**默认值为 `false` 的理由**：旁路原则要求「没装知识包时行为与今天完全一致」。默认关可以让存量任务、自动化评测、以及任何未显式选择的任务都保持原行为；需要增强的任务显式打开。这也天然形成 A/B 对照组（同一部署里开关不同的任务可直接对比）。

**改动清单**（每处都已核对现有代码）：

| 位置 | 现状 | 改动 |
|---|---|---|
| `db/schema.sql` tasks 表 | `coverage_enabled` 等开关列都在表定义 + `ALTER ... ADD COLUMN IF NOT EXISTS` 双写 | 加 `vuln_knowledge_enabled BOOLEAN NOT NULL DEFAULT false` |
| `db/tasks.go:65` | `CoverageEnabled bool` 在 `Task` 结构里 | 加 `VulnKnowledgeEnabled bool` |
| `db/tasks.go:431` | `taskCols` 是显式列清单 | 加 `COALESCE(vuln_knowledge_enabled,false)` |
| `db/tasks.go:435-442` | `scanTask` 的 Scan 顺序与 `taskCols` 严格对应 | 同步加一个目标 |
| `db/tasks.go:195-212` | `TaskCreateOptions.CoverageEnabled *bool`（nil=默认） | 加 `VulnKnowledgeEnabled *bool` |
| `db/tasks.go:478-513` | `TaskPatch` + `UpdateTask` 的 CASE/COALESCE 更新 | 加 `VulnKnowledgeEnabled *bool` 与 `vuln_knowledge_enabled = COALESCE($N, ...)` |
| `server/server.go:1827` | `createTaskReq.CoverageEnabled *bool` | 加 `VulnKnowledgeEnabled *bool` |
| `server/task_metadata.go:26-45` | `updateTaskMetadata` 的请求结构与「至少提供一个字段」校验 | 加 `vuln_knowledge_enabled`，并纳入 `:42` 的非空判断 |
| `server/dto.go:71` | `CoverageEnabled bool` 在 `TaskDTO` | 加同名字段 |
| `server/manager.go:1248-1254` | `UpdateTaskMetadata` 把变更同步进内存 `taskLifecycleState` | 加一行同步 |
| `web/src/lib/types.ts:74` | `coverage_enabled?: boolean` | 加 `vuln_knowledge_enabled?: boolean` |
| `web/src/lib/api.ts:505, 527` | `createTask` 的入参与 payload | 加 `vulnKnowledgeEnabled` |
| `web/src/lib/api.ts:557-560` | `updateTask` 的入参类型 | 加 `vuln_knowledge_enabled?: boolean` |
| `web/src/app/(main)/function/tasks/page.tsx:4212-4222` | 新建任务抽屉里的 `coverage-enabled` 复选框 | 加一个同形态的复选框 |
| `web/src/app/(main)/function/tasks/detail/page.tsx:231-304` | `TaskWorkerControl` 是任务详情页里「Popover + 保存」的现成形态 | 加一个 `TaskVulnKnowledgeToggle`（Switch + 即时保存） |
| `db/task_archives_restore.go:122-128` | 归档时的 `UPDATE tasks SET ...` 是**显式列清单** | 加 `vuln_knowledge_enabled=false`（归档即视为不需要增强） |
| `db/task_archives.go:576-604` | 归档查询白名单 | 新增的两张表要加进去（见 §2.4） |

**运行时读取**：与 `CoverageEnabled` 同形态 —— `db/task_scope.go:288-296` 有一个 `CoverageEnabled(taskID)` 读法；照此加一个 `VulnKnowledgeEnabled(taskID)`（查询失败/无行 → `false`，fail closed 到「不启用」，因为误启用的代价大于误关闭）。`agent/planner.go:371`、`agent/worker.go:360` 处按同样方式注入 surface 层。

**即时生效**：开关改动后下一轮 planner 即生效（armed/parked 本来就是纯函数，不落库）；台账表保留不清空 —— 关闭开关后台账仍在，重新打开时能力集立刻恢复，不会因为中途关闭而丢进度。

### 2.11 让 AI 编写知识包的 SKILL

**为什么需要。** 知识包是纯数据，人写和 AI 写没有本质区别。但 AI 写最容易踩的坑恰好是校验器查不出或只在运行期暴露的那几类，写完「能校验通过」却「落不了能力」：

- `requires` 引用了词表里不存在的能力 id（校验项 5 能抓，但 AI 容易先写 playbook 再补词表）。
- `grants` 授了 probe 根本没验证过的能力（校验项 6 能抓，但 AI 倾向于「打通了就给大能力」）。
- `match` 写得过宽 / 缺 `exclude`（校验项 3、4 只能 warn）。
- 正则写成 YAML 折叠标量，折行引入字面空格（校验器查不出语义坑）。
- 版本区间写错，或把区间挂在 entry 级而不是 CVE 级（v1 附录 B 记录过三次真实错误）。
- 循环前置：要求一个只有「测成之后」才有的能力。

**落点**：`skills/vuln-knowledge-authoring/SKILL.md`（ARTEX 的 skill 加载见 `server/assembly.go:42` 的 `skill.LoadDir(skillDir)`；格式由 `norma/skill` 解析，frontmatter 只认 `name` / `description` / `license` / `compatibility` / `whenToUse` / `mcps`，所以约束必须写在正文里）。

**SKILL 的主体必须是规范约束，不是示例。** 建议结构：

| 节 | 内容 | 性质 |
|---|---|---|
| 0 边界 | 只写知识包数据；不碰 Go 代码、不改校验器；不确定的事实标 TODO 而不是编 CVE 号 | 硬约束 |
| 1 五步顺序 | 认产品 → 认能力 → 写利用面 → 登记漏洞 → 校验（v1 §9） | 硬约束 |
| 2 能力词表纪律 | id 稳定只增不改；新能力必须同时给出「怎么被一条事实证实」的 `granted_by`；同作用域严格包含才写 `implies` | 硬约束 |
| 3 signals 纪律 | `match`/`exclude` 必须单行；`exclude` 必填且只写明确否定词；`evidence_required` 默认 true；每条规则写完用 3~5 句真实措辞自测 `re.search` | 硬约束 + 自测 |
| 4 playbook 纪律 | `requires.version` 必填；`probe[].expect` 必须可观测；`grants` 的每条能力必须能在 probe 或 `success_criteria` 里找到验证；`success_criteria` 全真才算成功 | 硬约束 |
| 5 两条版本线 | surface 区间 vs CVE 区间；区间跟着 CVE 号走，不跟着利用面走；禁止 entry 级 `affected_versions` | 硬约束 |
| 6 禁止清单 | 循环前置；凭版本/CVE 直接当漏洞；`grants` 给未经证实的能力；把密钥/凭据值写进知识包 | 硬约束 |
| 7 交付前自检 | 跑 `python3 knowledge/vuln/validate.py --strict`；逐条核对禁止清单；列出「不确定项」而不是猜 | 硬约束 |
| 8 最小示例 | 一个产品的完整四件套（capabilities 增量 / signals / playbook / jsonl），可直接复制改名 | 参考 |

**SKILL 与校验器的分工**：校验器管「机器可查的错误」（引用完整性、区间交集、grants 有 probe 支撑、`exclude` 必填）；SKILL 管「机器查不出的语义坑」（正则折行、否定式误判、循环前置、expect 是否可观测）。两者缺一不可 —— 只有 SKILL 没有校验器，约束会被遗忘；只有校验器没有 SKILL，AI 会反复试错。

**前置依赖**：SKILL 引用了校验项 1–8，所以**阶段 0 必须先完成**（§3）。在阶段 0 落地前，SKILL 只能写 v1 已有的 15 项检查。

**写入方式**：与其它 skill 一致，用 `create_skill` / `write_skill_file`（`server/platform_tools.go:83-145`）或直接落盘；属于「让 AI 写数据」的 skill，不需要 MCP。

---

## 3. 实施阶段与验收标准

| 阶段 | 内容 | 验收标准 | 风险 | 状态（2026-12-07） |
|---|---|---|---|---|
| 0 | 只改文档与校验器：修 walkthrough / README / DESIGN 的不一致与陈旧统计；实现校验项 1–8；统一 `unknown_version_policy` 语义 | `python3 knowledge/vuln/validate.py` 零错误；死词表能力数为 0；文档中的 playbook / entry / 能力计数与文件一致 | 极低 | ✅ 完成 |
| 1 | 判定层加固（仍不接引擎）：否定守卫、`exclude` 必填、`confidence` 白名单、资产结构化信号、intelligence 信号、收敛过度 grants、修 jwt 循环前置 | 否定守卫单测覆盖「不可访问 / 未收到 / 未能下载到」三类；给定真实任务的 fact+assets 快照，能力集与人工标注一致 | 低；只改知识包与 `record_fact` 的可选字段 | ✅ 完成 |
| 2 | **写 SKILL**：`skills/vuln-knowledge-authoring/SKILL.md`（§2.11 的八节结构） | 用该 SKILL 让 AI 写一个新产品（如 tomcat 或 struts2），产物过 `validate.py --strict`；并在正文里逐条覆盖「禁止清单」 | 低；依赖阶段 0 的校验项 | ✅ 完成（653 行） |
| 3 | **DDL + 任务开关**：加 `cap_grants` / `surface_version_evidence` 两张表与 `tasks.vuln_knowledge_enabled` 列；改 §2.4 与 §2.10 的代码清单；归档/恢复同步 | 开关关闭的任务行为与今天逐字节一致（可对拍）；开关打开且台账为空时行为与关闭时一致；归档再恢复后台账行数不丢 | 中；要动 schema 与 15 处代码，务必逐条对 §2.4/§2.10 的表 | ✅ 完成（后端 + 前端） |
| 4 | 只注入态势，不建意图：把 parked 的 missing 连同「怎么拿」（`granted_by`）注入 planner situational | planner 确实去补能力而不是硬闯；parked 条目在 2 轮内转 armed 的比例可统计 | 中；可能与 planner 现有配额策略冲突 | ✅ 完成（`agent/knowledge.go` 434 行 + 测试全绿） |
| 5 | 自动建 armed 意图 + 闭环：surface_id 去重、grants 授予（写台账）、优先级与预算、`probe_group`、重试策略 | 每条 `cap_grants` 行都能追到 finding 与 surface_id；同资产同轮 armed ≤ 3；无同 `probe_group` 重复；`false_positive` 后台账转 `revoked` | 中高；首次真正改变 worker 行为 | ✅ 完成（三流并行落地，详见下） |
| 6 | 度量与回归 | 漏判 / 误判候选可导出；n/a 复核有记录；开关开/关两组任务的对比可统计 | 低 | ✅ 完成（两流并行落地，详见下） |

**阶段 3 与阶段 4/5 的关系**：DDL 与开关是独立的一块，可以与阶段 4 并行；但阶段 5 的 grants 授予必须等阶段 3 落地（要写台账）。阶段 2 可以随时做，只依赖阶段 0。

**阶段 5 的三流并行拆分**（文件集互斥，故可同时开工；跨流共用的编译期契约桩由主控先行落盘）：

| 流 | 独占目录 | 交付 |
|---|---|---|
| A | `db/` | `findings.success_criteria` 列（含 `findingSelectCols` / `scanFindings` 同步）；`SetFindingStatusTx` 内的台账撤销钩子；`revokeGrantsForFindingTx`；批量授予的事务接口 |
| B | `surface/` | `probe_group` 去重作用域改为「同资产内」+ 多组语义；priority 成本惩罚（需凭据 −5）；`Candidate` 的稳定读取入口（`SurfaceID` / `ProbeSteps` / `AssetScope`） |
| C | `agent/` + `server/` | 暴露 armed 候选；自动建 armed 意图（含去重、预算、两套优先级刻度的映射、payload 结构）；`report_finding` 的 `success_criteria` 入参（开关关闭时 schema 逐字节不变）；授予闭环 |

契约桩（主控先落，三流共用，避免并行互等编译）：`db.RecordFindingInput.SuccessCriteria`、`surface.Pack.SurfaceID / EntryBySurfaceID / GrantsFor`、`db.DB.GrantCapabilities / AssetStore.GrantCapabilities / AssetStore.RevokeGrantsForFinding`。

**阶段 5 落地结果**（2026-12-07，三流全部交付并汇合验证）：

| 流 | 落地内容 |
|---|---|
| A（`db/`） | `findings.success_criteria` 列（DDL + `findingSelectCols` / `scanFindings` 同步）；`SetFindingStatusTx` 内的台账撤销钩子（用 SAVEPOINT 隔离，撤销失败不阻断状态流转）；`revokeGrantsForFindingTx`；`validateGrant` / `shouldRevokeGrants` 纯函数 + 表驱动单测；批量授予的事务接口 |
| B（`surface/`） | `probe_group` 去重作用域改为「同一资产内」+ 多组语义（声明的所有组都占用才跳过）；`priority` 成本惩罚（需凭据 −5，能力清单常量化）；`Candidate` 的稳定读取入口（`SurfaceID` / `ProbeSteps` / `AssetScope`）；`FindEntryByName` / `EntriesForProduct` |
| C（`agent/`） | 暴露 armed 候选（随 5s TTL 缓存）；自动建 armed 意图（去重、每资产 ≤3 / 全局 ≤8、两套优先级刻度映射、payload 结构、`origin="surface"`）；`report_finding` 的 `success_criteria` 入参（开关关闭时 schema 逐字节不变，有 golden 比对）；授予闭环（判据双向子串命中才授予） |

**主控在汇合后补的三处修正**：

1. **撤销不再用 DDL 触发器**。流 A 最初为「旧归档恢复撞 `success_criteria` NOT NULL」加了一个 `BEFORE INSERT` 触发器。改为在 Go 侧 `db/finding_traffic_archive.go` 的 `normalizeArchivedFindingVersions` 里补空串 —— 与 `remark` / `evidence_version` 走同一处，是仓库对该问题的既有解法，不为单个 INSERT 路径在 DDL 侧开特例。回归测试：`db/finding_traffic_archive_test.go` 的 `TestFindingSuccessCriteriaLegacyArchiveDefault`（真库跑「删掉整列模拟旧归档 → 恢复 → 断言空串」）。
2. **在飞意图改为按状态全量枚举**。`ListByKind(kind, 500)` 只取最近 500 条节点，长任务里更老的 open 利用面意图会被漏掉 → 同一 (资产, surface) 被重复建。新增 `db.ExplorationStore.ListByKindAndStates(kind, states, limit)`（不限条数、按 state 过滤）并加索引 `idx_expnodes_state(exploration_id, kind, state)`；`agent` 侧改用它。
3. **`Candidate.SurfaceID()` 与 `Pack.SurfaceID` 口径统一**。无 pack 的候选原本返回裸 entry id，与台账里记的 `product/entry` 分叉 —— 同一个利用面会被记成两个名字。改为按 entry 的 `Product` 派生，两条路径必然一致。

**阶段 6 的两流并行拆分**（同样文件集互斥）：

| 流 | 独占目录 | 交付 |
|---|---|---|
| D | `surface/` + `db/` | `EvalResult` 增 `FiredSignals` / `AssertionGranted`；`surface.Pack.Metrics`（计数、漏判候选、过授候选、n/a 复核记录）；新表 `knowledge_round_metrics` + 归档恢复接线；`KnowledgeToggleComparison` |
| E | `agent/` | 每轮采集与落库；`Detail` 明细组装（漏判/过授/n-a/版本证据四段）；planner 每轮落一行；开关关闭时不落任何一行 |

**阶段 6 落地结果**（2026-12-08，两流交付并汇合验证）：

| 项 | 落地内容 |
|---|---|
| 判定层 | `surface/metrics.go`：`MissedSignal`（漏判候选：断言拿到了能力、而该能力有 signal 规则却一条没命中 → signals.yaml 有缺口）、`OrphanGrant`（过授候选：能力拿到了但没有任何 entry 需要它）、`NARecord`（n/a 面与原因，供人工核对版本区间）；`Pack.Metrics` 计数单位是 **(entry, scope) 对**，不受展示用 `summaryMax*` 截断影响，`VersionUnknownRatio` 分母 = Armed + Parked |
| 数据层 | 新表 `knowledge_round_metrics`（每轮一行：计数 + 候选计数 + `detail` JSONB 明细）；`RecordKnowledgeRoundMetrics` 的轮次由数据库分配（`MAX(round)+1`）；`CountRevokedGrants`（台账里被收回的授权 = 误判信号）；`KnowledgeToggleComparison`（按 `tasks.vuln_knowledge_enabled` 分组聚合 armed/parked/n-a/漏洞数/confirmed 漏洞数/候选总数）；归档与恢复同步接线，恢复时换新 `task_id`，行数不丢 |
| agent 层 | planner 每轮落一行度量；`Detail` 四段固定存在（`missed_signals` / `orphan_grants` / `na_records` / `versions`），空时序列化成 `[]`；`versions` 段保留版本原文 `raw_quote` 与 `source_fact_id`，这是 n/a 人工复核要的原文来源；**开关关闭时连采集都不做（不读事实、不落库、不打日志）** |
| 导出 | `GET /api/tasks/{id}/knowledge/metrics`（逐轮明细 + 汇总）；`GET /api/knowledge/comparison`（开关开/关两组对比） |

**主控在汇合后补的两处修正**：

1. **任务开关回读不到**。`server/manager.go` 的 `updateLifecycle` 把生命周期状态写回 `Task` 普通字段时，漏了 `VulnKnowledgeEnabled` —— 于是 PATCH 把开关打开后，`GET /api/tasks/{id}` 仍回报 `false`，前端复选框会弹回关闭态。补上 `t.VulnKnowledgeEnabled = state.VulnKnowledgeEnabled`（回归测试在 `server/task_knowledge_metrics_test.go`）。
2. **归档默认值钩子**。`db/task_archives_restore.go` 的恢复走 `json_populate_recordset`（缺列写 NULL、绕过 SQL DEFAULT），所以给 `knowledge_round_metrics` 加 NOT NULL 列时，老归档恢复会撞约束。已按仓库既有模式留好 `knowledgeRoundMetricsDefaults()` 钩子并写明兼容点。

### 2026-12-08 真机 A/B 复核与三处修订

用本机真实引擎跑开关开/关对照任务（同一目标 `http://127.0.0.1:9099`，BladeX 4.2.0 演示靶标），暴露三处「代码写了但主线没跑通」的缺陷，已全部修复并提交：

| 缺陷 | 真机现象 | 修订 |
|---|---|---|
| **能力台账闭环从未触发**（致命） | 开关开的任务按知识包利用面打出了 critical 漏洞（未鉴权建号端点），但 `report_finding` 的 `success_criteria` 是可选字段，模型没填 → 严格判据核对失败 → `cap_grants` 全程 0 行 → 「补齐能力解锁更深利用面」这条主线从没跑通过 | 三处修复：① `renderIntentTask` 把该利用面的成功判据原文写进 worker prompt，schema 描述改为强指令；② worker 没抄判据但 finding 确实来自该 surface 意图时，代码仍授予（note 打「宽松授予」标记）；填了却抄错仍拒绝；③ 度量 Detail 新增 `loose_grants` 段，让门禁是否真的在用可查 |
| **测败利用面每轮重建** | 意图 46 进入 `exhausted` 后，下一轮立刻原样重建同名 53；61 `done` 后又建出 68，worker 对着同一个打不通的面反复消耗预算 | 兑现 §2.6 的冷却承诺：在飞无条件阻止；`done/blocked/exhausted` 冷却 3 轮，且需指纹（能力集 + 版本证据）变化才允许重排；旧意图豁免。指纹与冷却判定是纯函数，21 个用例覆盖 |
| **parked 提示重复** | 3 个资产上同一 `parked` 利用面被写 3–6 遍，`summaryMaxParked=12` 的上限被重复项吃掉，planner 实际只看到 4 个不同的面 | `Summarize` 改为按 entry 聚合：一个面一条、scope 取 missing 最少者、Missing 去重、已 armed 的不进 parked；新增 `Summary.MissingCaps`（能力并集）保住 worker 词表，度量口径不受影响 |

**A/B 旁路复核结论**：开关开的任务有 3 条 `origin='surface'` 的利用面意图、有 `knowledge_round_metrics` 行；开关关的任务这两项始终为 0 —— 旁路成立（关闭时连一行度量都不落）。`cap_grants` 的端到端闭环在单测层已验证（`TestGrantFromFindingWritesLooseGrantWhenCriteriaAreNotQuoted` 等 3 个用例），真机端到端因演示期 LLM 网关 503 未完成最终确认，待网关恢复后补验。

> 附：**「planner prompt 69KB 膨胀」是错误归因**。实测 `llm_records`：开关开的任务 planner prompt 平均 32.8KB，开关关的平均 16.9KB，但同为开关开的 task3 是 32.8KB、task5 是 76.9KB —— 体积随轮次与探索图规模增长为主因，与开关无必然关系（开关开的 task3 反而小于开关关的 task1 的 43.7KB）。parked 重复的缺陷是**信息密度**问题（同一面重复 3–6 次），不是体积问题；上面的修订修的是密度。

---

## 附录 A：无授予来源的能力（待校验项 1 确认）

`net.dns_resolve`、`net.dns_control`、`info.env`、`input.path_param`、`input.header`、`input.cookie`、`input.json_body`、`input.xml_body`、`input.file_upload`、`input.expression`、`input.template`、`db.list_tables`、`file.list_dir`、`exec.jvm_deser`、`crypto.key_material`、`crypto.hash_crackable`、`svc.debug_port`。

说明：53 条能力中约 34 条有 signals 规则；其余里 `net.internal_reach` 等少数被 `entry.grants` 覆盖。**权威清单以校验项 1 的输出为准**，上表是人工核对结果。

## 附录 B：需要修改的 playbook entry

| entry | 问题 | 修订 |
|---|---|---|
| `bladex_designer_xxe` | 成功标准只证明「外带或回显」却授 `exec.cmd@host` | 删掉 `exec.cmd@host`，或补一条真正验证命令执行的 probe 步骤 |
| `bladex_notice_stored_xss` | 「存储侧未转义」却授 `auth.session_admin@asset` | 删掉该 grant |
| `bladex_import_user_noauthz` | 授 `auth.session_admin`，但 probe s4 才确认角色 | 拆成两条 entry，或把 grant 限定为 s4 之后 |
| `bladex_jwt_signkey_forge` | 循环前置 `auth.jwt_sign_key` | 前置改为 `net.http_service` + `info.source_code`/`info.config_file` 之一 |
| `bladex_feign_user_create` | 注释写 5.x、区间写 `<5.0.0` | 核对后统一 |
| `log4j_jndi_rce` | `net.outbound_http` 放 `all_of`，出网被封时不降级 | 改 any_of 形态，或补 `none_of: net.no_egress` 的降级路径到 `log4j_jndi_local` |
| `h2` 三条 / `bladex` 18 条 | 全部依赖精确版本 | 依赖 D1（probe 语义）而非改区间 |

## 附录 C：涉及的代码位置

| 位置 | 事实 | 修订动作 |
|---|---|---|
| `agent/tools.go:1330-1338` | `factItem` 结构含 summary/detail/evidence/confidence | 增加可选 `assertions` |
| `agent/tools.go:1346-1355` | payload 组装，`confidence` 原样写入 | 加白名单 |
| `agent/tools.go:1367` | `AddNode(db.KindFact, payload, 5, "confirmed", ...)` | 不变 |
| `agent/tools.go:1379-1394` | `record_fact` 描述要求把否定结论写成 observed fact | 判定层必须能处理否定句 |
| `agent/worker.go:312` | 意图 payload 全文原样进入 worker prompt（裸 JSON） | surface 步骤应放在 `summary` 字段 |
| `agent/worker.go:360` | `as.CoverageEnabled(taskID)` 的注入形态 | 照此加 `VulnKnowledgeEnabled` |
| `db/exploration.go:220` | `AddIntent(payload, priority, anchors, origin)` | 调度优先级与预算接入点 |
| `db/schema.sql:40` 起 | assets 表结构与 `type` 枚举（无 host 实体） | 资产结构化信号、host_ref 推导 |
| `db/assets.go:404` | `AppendIPPort` 自动回填 `service` | `svc.*` 派生依据 |
| `db/schema.sql:1176` 起 | findings 表含 `node_id` / `status` | grants 归因链 |
| `db/intelligence.go:64-104, 120-139` | confidence 白名单与指纹去重 | intelligence 信号依据 |
| `db/notification.go:483` | `SetFindingStatusTx` 是 finding 状态变更的唯一生产入口 | **grants 授予挂这里** |
| `db/findings.go:928` | `DeleteFindingsByTask` 物理删除 findings | 台账 `source_finding_id` 走 `ON DELETE SET NULL` |
| `db/task_archives.go:576-604` | 归档查询是**显式表名白名单** | 加入两张新表，否则归档丢能力 |
| `db/task_archives_restore.go:122-128` | 归档时 `UPDATE tasks SET ...` 是显式列清单 | 加 `vuln_knowledge_enabled=false` |
| `db/task_archives_restore.go:315-338` | `restoreTaskStub` 用 `json_populate_record(NULL::tasks,...)` | tasks 新列自动带上，无需改 |
| `db/tasks.go:65` / `:195-212` / `:431-442` / `:478-513` | `Task` / `TaskCreateOptions` / `taskCols`+`scanTask` / `TaskPatch`+`UpdateTask` | 各加一个 `vuln_knowledge_enabled`（§2.10） |
| `db/task_scope.go:288-296` | `CoverageEnabled(taskID)` 读法 | 照此加 `VulnKnowledgeEnabled`（fail closed → false） |
| `server/server.go:1827` | `createTaskReq.CoverageEnabled *bool` | 加 `VulnKnowledgeEnabled *bool` |
| `server/server.go:2816` | `patchFinding` 调 `SetFindingStatusWithNotify` | grants 授予的自然触发点 |
| `server/task_metadata.go:26-45` | 请求结构与「至少提供一个字段」校验 | 加字段并纳入 `:42` 的非空判断 |
| `server/dto.go:71` | `TaskDTO.CoverageEnabled` | 加同名新字段 |
| `server/manager.go:1248-1254` | `UpdateTaskMetadata` 同步内存 `taskLifecycleState` | 加一行 |
| `server/assembly.go:42` | `skill.LoadDir(skillDir)` 加载 skills | 新 SKILL 自动被识别 |
| `server/platform_tools.go:83-145` | `create_skill` / `write_skill_file` | 写新 SKILL 的现成工具 |
| `agent/coldgraph.go:97` | `foldableKind` 含 intent / fact | **不再需要改**（台账表取代 pinned 方案） |
| `agent/compaction.go:389, 468` | fact 与已结 intent 折进 digest | **不再需要改** |
| `agent/planner.go:371, 389` | coverage 注入与 situational 注入点 | 开关注入 + parked missing 注入 |
| `agent/retester.go` | finding 复核 | `success_criteria` 的实际判定者 |
| `web/src/lib/types.ts:74` / `api.ts:505,527,557-560` | 前端类型与 `createTask` / `updateTask` | 加 `vuln_knowledge_enabled` |
| `web/src/app/(main)/function/tasks/page.tsx:4212-4222` | 新建任务抽屉的 coverage 复选框 | 加同形态复选框 |
| `web/src/app/(main)/function/tasks/detail/page.tsx:231-304` | `TaskWorkerControl`（Popover + 保存） | 加 `TaskVulnKnowledgeToggle` |

## 附录 D：未采纳的方案

| 方案 | 不采纳理由 |
|---|---|
| host 类能力 asset+host 双授予 | 同机多实例串味；改由 planner gap 补齐（D3） |
| pinned fact 抗折叠（原 D4 方案） | 要改 `coldgraph`/`compaction` 的折叠路径，且图体积持续增长；台账表更直接（D4 已改为建表） |
| 用 `blocked` 节点状态表达 parked | 已被 LLM 配额占用，planner 会无脑重派（v1 §8.2） |
| 用 `hint` 节点表达 parked | 只有 active/consumed 两态（v1 §8.3） |
| 把 armed / parked / n/a 落库 | 会引入状态迁移与漂移；保持纯函数（v1 §7.1）。只有「已授予的能力」与「版本证据」落库 |
| 求值时调 LLM 判定能力 | 成本与不确定性高；改为 fact 落库时的断言 + 代码校验（§2.1） |
| 把 digest 的 body 喂给正则 | body 是 LLM 摘要，不可信且会误判 |
| 任务开关默认 `true` | 违背「没装知识包时行为与今天完全一致」的旁路原则；默认关可保住存量行为并形成对照组（D5） |
| 把 SKILL 的规范写进 `description` frontmatter | `norma/skill` 只把 `description` 当 when-to-use，约束必须写在正文（§2.11） |
