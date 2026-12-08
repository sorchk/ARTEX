# 漏洞利用面编排机制（Vulnerability Surface Orchestration）

> 让 ARTEX 具备：**发现目标有某产品某版本 → 自动召回已知漏洞 → 逐个判定攻击面 → 不满足则挂起 → 其他漏洞凑齐前置后自动激活测试**。
>
> 本文是这套机制的完整设计与实现说明，单文件自洽，不依赖阅读其它文档。
>
> 版本：v1 ｜ 状态：设计定稿，代码未落地 ｜ 关联目录：`knowledge/vuln/`

---

## 目录

- [1. 问题](#1-问题)
- [2. 核心结论：三层模型](#2-核心结论三层模型)
- [3. 总体架构](#3-总体架构)
- [4. 数据规格](#4-数据规格)
- [5. 求值算法](#5-求值算法)
- [6. 判定实现的选择](#6-判定实现的选择)
- [7. 调度、挂起与激活](#7-调度挂起与激活)
- [8. 工程改动清单](#8-工程改动清单)
- [9. 目录位置与热更新](#9-目录位置与热更新)
- [10. 边界与风险](#10-边界与风险)
- [11. 校验](#11-校验)
- [12. 实施顺序与验收](#12-实施顺序与验收)
- [附录 A：能力词表全量](#附录-a能力词表全量)
- [附录 B：CVE 区间校正记录](#附录-bcve-区间校正记录)
- [附录 C：术语表](#附录-c术语表)

---

## 1. 问题

### 1.1 需求原话

> 已经知道的漏洞有很多，都写一个 skill 太多了不现实吧。有没有办法让你发现服务器有哪些软件或框架时，可以根据名称和版本获取已知漏洞列表，然后逐个漏洞检查攻击面，攻击面不满足则挂起，在获得其他漏洞凑齐这个漏洞的攻击面时再激活测试这个漏洞。

### 1.2 为什么「每个漏洞一个 skill」不可行

| 维度 | 数量级 | 说明 |
|---|---|---|
| CVE 编号 | 10 万+ | NVD 每年新增 2 万以上 |
| 产品（含框架/中间件/组件） | 10 万+ | |
| **能力（本方案词表）** | **约 60** | 攻击面的原子单位，几乎不增长 |
| **利用面（本方案 playbook）** | **60 ~ 150** | 真正要写的东西，一个产品 2~4 条 |

skill 是**常驻提示词**，几十个 skill 会把上下文吃光，而且和 ARTEX 既有的「不准凭版本/CVE 匹配报漏洞」纪律（见 `agent/promptcatalog.go:54,69`、`agent/worker.go:235`）直接冲突——skill 越是把「CVE-xxx 怎么打」写死，模型越倾向于「版本命中就当漏洞」。

### 1.3 真正要回答的三个问题

1. 这个产品这个版本**有没有**已知漏洞？（召回）
2. 打这个漏洞**需要什么前置**？现在**满足了吗**？（判定）
3. 前置不满足时，**怎么记住它**并在将来**自动接上**？（编排）

第 1 个问题靠数据（CVE 快照），第 2 个问题靠规则（能力求值），第 3 个问题靠调度（armed / parked 双态）。**三者必须分开**，混在一起就会退化成「CVE 驱动」。

---

## 2. 核心结论：三层模型

### 2.1 三层，触发单位是中间那层

```
┌─────────────────────────────────────────────────────────────┐
│ 第 3 层  漏洞编号 (CVE)          10 万+    ← 数据，只用于归因  │
│          CVE-2022-23221 / CVE-2018-10054 / …                │
│          带自己的 affected_versions 区间                     │
├─────────────────────────────────────────────────────────────┤
│ 第 2 层  利用面 (surface)        60~150   ← 规则，触发单位    │
│          h2/sql_alias_exec                                  │
│          h2/jdbc_url_init_runscript                         │
│          log4j2/log4j_jndi_rce                              │
│          带 requires（前置）+ probe（怎么打）+ grants（打完给什么）│
├─────────────────────────────────────────────────────────────┤
│ 第 1 层  能力 (capability)       约 60    ← 词表，判定原子     │
│          db.query_read / input.jdbc_url / exec.cmd / …      │
│          带 scope（asset / host / network / origin）         │
└─────────────────────────────────────────────────────────────┘
```

**触发单位是「产品 × 利用面」，不是 CVE。** 理由：

- 多个 CVE 常常共用同一条攻击路径。CVE-2021-44228 / 45046 / 45105 都走 log4j 的 JNDI lookup，写一条 `log4j2/log4j_jndi_rce` 就够；为每个编号各写一份探测步骤是纯浪费。
- 反过来，一个 CVE 可能有多条路径（比如 H2 的 INIT=RUNSCRIPT 既能从应用侧 JDBC URL 注入触发，也能在已有命令执行后二次触发），一条 playbook entry 装不下。
- 有些高危**根本不是 CVE**。H2 的 `INIT=RUNSCRIPT` 是官方文档里的合法特性，厂商不认为它是漏洞，但它就是能 RCE。以 CVE 为单位组织，这类「设计即能力」的路径永远进不来。

### 2.2 能力是「可观测的授权」，不是「推测的路径」

能力的定义只有一条硬要求：**能被一条事实证实**。

- ✅ `db.query_read`：「执行 SELECT 1 返回 1」——可观测。
- ❌ 「可能有 SQL 注入」——这是推测，不是能力。推测只能写成 `confidence=inferred` 的事实，不参与判定。
- ✅ `exec.cmd`：「`id` 回显 uid=0(root)」——可观测。
- ❌ 「用了 Struts2 所以可能 RCE」——推测。

这条要求直接决定了**假阴优于假阳**的取向（见 §10.3）。

### 2.3 作用域不是布尔值

同一台机器上跑两个 H2 实例时，A 实例的 SQL 执行权**不能**满足 B 实例候选的前置。所以每个能力实例是三元组：

```
(cap, scope, scope_ref)
db.query_read @ asset:7        ← 资产 7 上拿到了读权限
exec.cmd      @ host:10.0.0.5  ← 主机 10.0.0.5 上拿到了命令执行
```

| scope | scope_ref 是什么 | 用途 |
|---|---|---|
| `asset` | 资产 id | 默认，最严格 |
| `host` | 主机 id（资产的所属主机） | 「同一台机器上」的能力可以跨资产复用 |
| `network` | 不比较 | 出网、DNS 之类网络侧能力 |
| `origin` | 不比较 | 我方侧条件（如「我方有公网监听器」） |

`implies` 只表达**同作用域严格包含**：`svc.jdbc_exposed implies net.tcp_open`，意思是「JDBC 暴露在 asset:7 → 顺带证明 asset:7 的 TCP 开着」，绝不会跨资产。

### 2.4 两条版本线，务必分清

这是本项目落地时踩过的最大的一个坑。

| | **surface 区间** | **CVE 区间** |
|---|---|---|
| 位置 | `entry.requires.version.ranges` | `vulns/*.jsonl` 每条记录自己的 `affected_versions` |
| 含义 | 这个**利用面**在哪些版本存在 | 这个**编号**在哪些版本被认定受影响 |
| 谁用 | 候选排队（要不要测） | 报告归因（写不写这个 CVE 号） |
| 例子 | H2 的 `INIT=RUNSCRIPT` 特性 ≥1.4.197 一直存在 | CVE-2022-23221 只覆盖 `<2.0.206` 与 `>=2.1.0 <2.1.210` |

两者会**分叉**：2.1.210 之后 H2 的 `INIT=RUNSCRIPT` 特性照样在（surface 成立），但 CVE-2022-23221 不再适用（CVE 不成立）。这时候该报的是「产品特性被误用」，不能硬套编号。

**结论：区间跟着 CVE 号走，不跟着利用面走。** 早期版本把区间挂在 entry 级、多个 CVE 共用一个合并区间，直接导致 §附录 B 里记录的三个事实性错误。

---

## 3. 总体架构

### 3.1 五段链路

知识包只占中间三段，两端是 ARTEX 既有能力。

```
worker 探索 ──► 事实(fact) ──► [signals 判定] ──► 能力集 + 指纹
                                                    │
                                  [playbooks 求值] ◄─┘
                                        │
                        ┌───────────────┴───────────────┐
                        ▼                               ▼
                   armed（就绪）                    parked（挂起）
                        │                               │
                   生成利用意图                    缺的能力 → 给 planner
                        │                               │
                        └───── worker 实测 ──────────────┘
                                  │
                      成功 → report_finding + 授予新能力
                                  │
                          重算 → parked 里的候选可能转 armed
```

### 3.2 关键性质：装不装都一样

| 状态 | ARTEX 行为 |
|---|---|
| 知识目录不存在 | 调度器整段短路，与安装前**完全一致** |
| 目录存在但为空 | 同上 |
| 单个 YAML 语法错误 | 跳过该文件，其余照常 |
| 全部文件损坏 | 视为空包，任务继续跑 |

所以这个目录可以随时增删，不会有「半装状态」。这条性质是刻意的，理由见 §10.4。

### 3.3 依赖面：零

| 依赖 | 状态 |
|---|---|
| 网络 | **无**。知识包整个目录离线可用 |
| 外部服务 / MCP | **无**。不依赖任何漏洞情报服务 |
| 数据库 DDL | **无**。能力状态不落库 |
| 新增 Go 依赖 | 一个（`gopkg.in/yaml.v3`，已在 go.mod 里作为间接依赖） |

对比一下：早期方案把求值器放外部漏洞库、ARTEX 每轮调 `surface_match`，结果是外部服务挂了整个闭环停摆。**静态知识与使用方必须同仓**——否则词表加了新能力而求值器不认识，会静默算错，这类错误比服务不可用更危险。

---

## 4. 数据规格

知识包根目录 `knowledge/vuln/`：

```
knowledge/vuln/
├── capabilities.yaml        能力词表（53 条，全局共用）
├── signals.yaml             判定规则（产品指纹 + 能力绑定）
├── playbooks/
│   ├── h2.yaml              一个产品一个文件
│   ├── log4j.yaml
│   └── bladex.yaml
├── vulns/
│   ├── sample.jsonl         已知漏洞离线快照，一行一条（h2 / log4j2 / struts2 / tomcat）
│   └── bladex.jsonl         同上（bladex / springblade）
├── examples/
│   └── walkthrough.md       端到端演算，验证语义
├── CHECKS.md                校验项契约：判定口径的唯一定义
├── validate.py              离线校验器（21 项：既有 13 + 新增 8）
└── README.md                格式规范
```

当前规模（以 `python3 knowledge/vuln/validate.py` 的输出为准）：**能力 53 条 / playbook 3 个 / 利用面 24 个**（h2 3 条、log4j2 3 条、bladex 18 条）。

> **本文是 v1 设计稿**。问题清单与修订方案见 [DESIGN-v2.md](DESIGN-v2.md)，校验口径见 [CHECKS.md](CHECKS.md)。
> v1 的目录树、统计数字与 §5.2/§5.3 的版本语义已按新设计更新（bladex 补充、版本 n/a 不再是终态、
> `unknown_version_policy` 的求值位置），其余内容保留为历史设计记录。

### 4.1 `capabilities.yaml` — 能力词表

```yaml
version: 1
capabilities:
  - id: db.query_read
    name: 数据库查询执行权
    category: db
    scopes: [asset, host]
    implies: []
    granted_by: "成功执行 SELECT 并看到结果"
    grants: []
    negative: false
```

| 字段 | 语义 |
|---|---|
| `id` | `域.小写名`，稳定不变。语义变更时**新增一条**并给旧的加 `deprecated: true` |
| `name` | 人读名称 |
| `category` | 分组：net（含 svc）/ auth / info / input / db / file / exec / crypto |
| `scopes` | 该能力允许出现在哪些作用域 |
| `implies` | 同作用域下被它严格包含的能力（`db.query_write implies db.query_read`） |
| `granted_by` | 判定依据的描述。**这是给人看的判定说明书，不是代码** |
| `grants` | 无 |
| `negative` | 否定能力（如 `net.no_egress` 表示「确认无出网」），用 `none_of` 判定 |

六条设计原则（写在文件头部，此处复述）：

1. **原子性**：能力 ≠ 漏洞名 ≠ 产品名。「能执行 SQL」和「H2 的 CREATE ALIAS」是两回事。
2. **可观测性**：必须能被一条事实证实。
3. **作用域**：`asset` / `host` / `network` / `origin`，作用域不同就是不同能力实例。
4. **否定能力入表**：`net.no_egress` 这类「确认没有」也是能力，用 `none_of` 判定。
5. **implies 只表达同作用域严格包含**，不表达相关性。
6. **id 稳定**：只增不改语义，废弃用 `deprecated: true` 保留条目。

### 4.2 `signals.yaml` — 判定规则

回答「这条事实证据了什么能力」。

```yaml
version: 1

techs:                                    # 产品指纹
  - product: h2
    name_patterns: ['(?i)\bH2\b', '(?i)h2database', '(?i)org\.h2\.']
    version_patterns: ['(?i)\bH2\s*v?(\d+\.\d+(?:\.\d+)?)']
    grants: [info.banner@asset, info.version@asset]

caps:                                     # 能力判定
  - id: sig_db_query_read
    cap: db.query_read
    scope: asset
    match:
      - '(?i)(SELECT\s+\d+\s*(执行|返回|成功)|查询\s*成功.*(返回|结果|行))'
    exclude:
      - '(?i)(无法查询|查询失败|权限不足|no\s+privilege)'
    fields: [summary, detail, evidence]
    evidence_required: true
    note: >-
      只认真正的查询结果回显。报错里出现 SELECT 关键字不算。
```

| 字段 | 语义 |
|---|---|
| `id` | 规则 id，`sig_` 前缀 |
| `cap` | 授予哪个能力 |
| `scope` | 该规则产出记录的作用域 |
| `match` | 正则列表，**任一命中即成立** |
| `exclude` | 正则列表，任一命中则**否决**本次授予 |
| `fields` | 在事实的哪些字段里找（summary / detail / evidence） |
| `evidence_required` | 是否要求 evidence 字段非空 |
| `note` | 判定说明 |

六条判定原则：

1. **只认 `confidence=observed` 的事实**。`inferred` 既不授予，也不反向否定。
2. **命中即成立**，多规则并集。
3. **`exclude` 挡否定式结论**。「SQL 注入点不存在」不能算拿到 `db.query_read`。写 exclude 只写**明确否定词**，不写「失败」——「上次失败这次成功」是正常的。
4. **`scope_ref` 由事实的资产锚点决定**，不在规则里写死：`scope=asset` → 每个锚定资产 id；`scope=host` → 资产所属主机；`network`/`origin` → 锚定资产或我方。
5. **宁可漏判不可误判**。见 §10.3 的代价分析。
6. **正则方言是 Go RE2**：不支持环视 `(?=)` / `(?<=)`，不支持反向引用。校验器会检查。

认出产品本身就授予能力：`h2` → `info.banner@asset` + `info.version@asset`。这样「H2 1.4.200」这条事实自动带上版本能力，后续版本判定与 requires 求值都直接可用。

### 4.3 `playbooks/<product>.yaml` — 利用面

```yaml
product: h2
product_aliases: [h2database, h2 database, h2db]

entries:
  - entry: sql_alias_exec
    name: H2 CREATE ALIAS 执行系统命令
    surface: rce
    cves: [CVE-2018-10054]            # 只引用编号，区间在 vulns/ 里
    severity_hint: critical
    unknown_version_policy: probe      # probe | skip

    requires:
      all_of:  [{cap: db.query_read, scope: asset}]
      any_of:  []
      none_of:  []
      version: {product: h2, ranges: [">=1.4.197"]}

    detect:                            # 给模型的线索提示，不是判定依据
      - "存在 SQL 执行入口（应用自身的查询功能、报错注入点、H2 Console）"

    probe:                             # 写给 worker 的执行步骤
      - id: s1
        title: 确认 SQL 执行通道
        action: "执行 SELECT 1 确认通道可用，并读取 H2VERSION() 拿到版本"
        expect: "返回 1，且能读出 H2 版本号"

    success_criteria:                  # 全真才算触发成功，才允许 report_finding
      - "命令输出真实回显到会话中"
      - "重复执行可复现"

    grants: [{cap: exec.cmd, scope: host}]   # 打完授予什么，闭环枢纽

    evidence_template: |
      - 执行通道：…
      - Payload：…
      - 回显证据：…

    references:
      - https://www.h2database.com/html/commands.html
```

| 字段 | 语义 |
|---|---|
| `entry` | 产品内唯一，构成 `surface_id = product/entry`，用于去重 |
| `surface` | `rce` / `sqli` / `file_read` / `file_write` / `auth_bypass` / `info_leak` / `deser` / `dos` / `ssrf` / `other` |
| `cves` | 交叉引用编号，区间不在这里重复 |
| `unknown_version_policy` | 版本未知时：`probe`（仍探测并标注）/ `skip`（不排队） |
| `requires` | 前置条件表达式，见 §5 |
| `detect` | 指纹线索，给人/给模型看的判定提示 |
| `probe[].expect` | **必须可观测**：「我方监听器收到 GET /p.sql」可观测；「目标执行了命令」不可观测（它假设了成功） |
| `success_criteria` | 全真才算成功。这是「召回 ≠ 漏洞」纪律的**数据层落点** |
| `grants` | 测成后授予的能力，是闭环枢纽 |

### 4.4 `vulns/*.jsonl` — 已知漏洞离线快照

一行一条 JSON：

```json
{"cve":"CVE-2022-23221","product":"h2","aliases":["h2database"],"affected_versions":["<2.0.206",">=2.1.0 <2.1.210"],"severity":"critical","surface":"rce","summary":"H2 Console 在 JDBC URL 含 IGNORE_UNKNOWN_SETTINGS=TRUE;FORBID_CREATION=FALSE;INIT=RUNSCRIPT 时可远程执行代码","refs":["https://nvd.nist.gov/vuln/detail/CVE-2022-23221"],"playbook_entry":"jdbc_url_init_runscript"}
```

| 字段 | 语义 |
|---|---|
| `cve` | 主键 |
| `product` | 对应 playbooks 的 `product` |
| `aliases` | 指纹别名 |
| `affected_versions` | **该编号**的区间。列表元素之间是 **OR**，分支内空格分隔是 **AND** |
| `severity` | 严重级别 |
| `surface` | 利用面类型 |
| `summary` | 一句话描述，给人看 |
| `refs` | 参考链接 |
| `playbook_entry` | 对应 entry；**为 `null` 表示尚未编写利用面** |

**`playbook_entry: null` 是刻意留的。** 这演示了召回与利用是两层：

- 召回层知道这个产品这个版本有已知漏洞 → 报告里要提
- 但没有 playbook 就没有可执行的探测步骤 → 不排队、不生成意图

这比「有 CVE 就报漏洞」诚实。例子：CVE-2017-5638（Struts2 OGNL）、CVE-2019-0232（Tomcat Ghostcat）都登记了但 entry 为 null；CVE-2021-45105 是 log4j 的**递归 DoS**，不是 RCE，所以 `surface: dos` 且 entry 为 null。

**为什么是文件而不是实时查库**：运行时零网络、零外部进程。代价是覆盖面依赖人工维护快照；需要更广覆盖时，把 NVD/OSV 的导出结果按同样格式追加进 `vulns/` 即可，格式不变。

---

## 5. 求值算法

### 5.1 `requires` 表达式语法

```yaml
requires:
  all_of:  [clause, ...]         # 全部满足
  any_of:  [[clause, ...], ...]  # 任一组的组内全部满足即通过（组间 OR）
  none_of: [clause, ...]         # 全部不满足
  version:                       # 版本条件，与上面三组并列、独立判定
    product: h2
    ranges: [">=1.4.197"]        # 列表元素 OR，分支内 AND

# clause 语法
- {cap: db.query_read, scope: asset}    # cap 必填，scope 可选（省略 = 任意作用域）
```

### 5.2 三值语义（关键）

判定结果不是布尔，是三种状态：

| 条件类型 | TRUE（满足） | FALSE（不满足） | UNKNOWN（信息不足） |
|---|---|---|---|
| **cap 条件** | 该能力被授予 → 继续 | **暂态**：挂起 parked，等其它能力凑齐后重算 | 缺前置 → 挂起 parked |
| **version 条件** | 版本落入区间 → 该编号适用 | `n/a`：不排队，但**记录证据来源**，出现新的版本证据时复活重算 | 按 `unknown_version_policy`：`probe` → 视为满足并打 `version_unknown` 标记；`skip` → parked 并把「探版本」作为缺口交给 planner |

差别全在 **FALSE 的性质**：

- cap 的 FALSE 是**暂时的**。`db.query_read` 今天没拿到，明天可能就有了——所以挂起，等条件变化后自动重新求值。这正是「凑齐攻击面再激活」。
- version 的 FALSE **不排队但不是永久墓碑**。目标跑 2.1.220 而 CVE-2022-23221 只到 2.1.210，这条 CVE 对这个目标**当前**不成立，所以不占候选队列；但它要记住「当时是依据哪条版本证据判的」，因为**版本提取会出错**（两段版本补 0、`version_patterns` 抓到别的组件、prerelease 后缀被剥离）。一次误提取若直接永久排除，就是「假阴不可发现」的最坏形态。因此 `n/a` 必须留证据引用并允许复活。

**版本 UNKNOWN 按策略分支**（这是 `unknown_version_policy` 存在的意义）：

| 版本证据状态 | `probe`（默认） | `skip` |
|---|---|---|
| 确证且落在区间内 | 满足 | 满足 |
| 确证且落在区间外 | `n/a`（可复活） | 同左 |
| UNKNOWN（两段版本 / 非数字后缀 / 多条冲突 / 单条低置信） | 满足 + `version_unknown` 标记 | parked，注入「探版本」gap |
| 完全没有版本证据 | 满足 + `version_unknown` 标记 | parked，注入「探版本」gap |

选 `probe` 的理由：版本区间写错最多浪费一次探测（`success_criteria` 仍把关，不会产生假漏洞报告），而让整个产品包因为拿不到版本长期停在 parked 等于增强没装。BladeX 18 条 entry 全是 `probe`，而其版本按 playbook 文件头自认「常常拿不到」——若按「UNKNOWN → parked」处理，整个包会长期停在探版本。

**探版本 gap 限流**：按资产合并去重，每资产每轮至多 1 条，否则同一产品的 18 个 entry 会各产出一条把 planner 的探索预算占满。

### 5.3 求值算法（纯函数，无 LLM）

```
Eval(entry, assetID, facts, capIndex) -> (state, missing)

1. 取该资产上所有 confidence=observed 的 fact
2. 用 signals 把 fact 文本转成能力授予集 {(cap, scope, scope_ref)}
3. 对授予集做 implies 传递闭包展开
4. 对 requires 的每个 clause 判三值：
     scope 省略      → 授予集里有该 cap 即 TRUE，否则 UNKNOWN
     scope: asset    → 有 (cap, asset, assetID) 即 TRUE；无则 UNKNOWN
     scope: host     → 有 (cap, host, 该资产所属主机) 即 TRUE；
                       资产→主机映射缺失 → FALSE（判不满足，宁可挂起不误激活）
     scope: network  → 同 scope 即可，scope_ref 不比较
     scope: origin   → 同上
5. all_of：任一 FALSE → FALSE；任一 UNKNOWN → UNKNOWN；全 TRUE → TRUE
   any_of：某组全 TRUE → TRUE；全部组含 FALSE → FALSE；其余 → UNKNOWN
   none_of：任一 TRUE → FALSE；全部 UNKNOWN → UNKNOWN；其余 → TRUE
6. version 条件独立判三值，按 unknown_version_policy 分支：
     确证在区间内  → TRUE
     确证在区间外  → n/a（记录证据 fact id，可复活）
     UNKNOWN/无证据 → probe: TRUE + version_unknown 标记
                      skip : UNKNOWN（parked + 注入「探版本」gap，限流每资产每轮 1 条）
7. 合并：
   任一 FALSE（cap）        → parked，missing 列出缺的能力
   version n/a              → 不排队（记录证据来源，出现新版本证据时复活重算）
   全 TRUE 且 version 满足   → armed（version_unknown 时带标记，意图里写明「成功标准需自证」）
   其余                      → parked，missing 列出缺项
```

### 5.4 判定输入可以换，求值不能换

第 2 步「把 fact 转成能力授予集」是**唯一可以替换成 LLM** 的环节。第 3~7 步永远是纯代码。理由见 §6。

---

## 6. 判定实现的选择

「signals 的正则能不能换成 LLM 来判？」能，但不该全换。

| 判定实现 | 漏判（措辞变体） | 误判（脑补／过宽） | 确定性与可审计 | 调用成本 | LLM 不可用时 |
|---|---|---|---|---|---|
| **纯正则 signals**（当前实现） | 高——worker 写的是自然语言自由文本，措辞穷举不完。`examples/walkthrough.md` 里 `sig_svc_jdbc_exposed` 第 1 轮就漏判了（「H2 1.4.200 暴露，9092 端口开放」不含「JDBC 端口」字样） | 中——正则过宽就会命中；否定式误命中只能靠 `exclude` 逐条列否定词，而否定词空间是无穷的（「不可达」「未开放」「超时」「拒绝」「过滤」…漏一个就是误判） | **强**——纯数据，可 diff、可版本化、可回放、可审 | 近零 | 仍可用（唯一路径） |
| **纯 LLM 判定** | 低——语义理解是它的强项 | 中高——无证据约束时会脑补（报错里出现 `SELECT` 就判 `db.query_read` 成立） | 弱——同输入两次判定可能不同，要靠缓存才幂等；判定依据是模型自己说的话，人无法复核 | 高——每条 fact 一次调用 | **判定链直接断在 LLM 配额上** |
| **混合（推荐演进方向）** | 低——只有正则未命中的 fact 才走 LLM | 低——LLM 给出的断言必须带 `evidence_quote`，代码校验 quote ∈ fact 原文，不实即丢弃 | 中——缓存后同一 fact 永不重判，可复现 | 中——只对「可能相关」的 fact 批量调用，且结果缓存 | **降级到正则，闭环不破** |

### 6.1 混合方案的具体形状

```
fact（自由文本）
  │
  ├─→ 正则快筛：signals.yaml 的所有 caps 规则按 cap 分组跑一遍
  │      命中 → 授予该 cap（带 evidence_required 校验）
  │      未命中 → 进 LLM 候选池
  │
  ├─→ LLM 抽取（批量，一次调多条 fact）：
  │      输出 [{cap, scope, evidence_quote, confidence}]
  │
  ├─→ 证据校验（纯代码）：
  │      quote ∈ fact.summary + detail + evidence ?
  │      否 → 丢弃该断言（脑补防线）
  │      是 → 授予该 cap
  │
  └─→ 授予集 → §5 的三值求值 → TRUE / FALSE / UNKNOWN
```

三条约束：

1. **LLM 只做抽取，不做判定。**「这条事实是否授予 `db.query_read`」最终由代码判定，模型只是把散文切成结构化断言。
2. **断言必须带证据。** 没有 `evidence_quote` 的断言一律丢弃——没有证据的断言本身就是模型的猜测。
3. **缓存优先。** 同一 fact 不重复调用。fact 是不可变节点，`fact id + 模型标识 + 提示版本` 即可做缓存键，判定结果因此幂等。

### 6.2 为什么现在先不上 LLM

- **纯正则的漏判目前代价可控。** 漏判导致候选没被排队 → 该利用面不被自动测试 → 但旁路设计下，模型自己想到这条路径照样会测。漏判损失的是「自动化覆盖率」，不是「能不能测」。
- **误判的代价更大，但能被 evidence 校验压住。** 误判导致候选被错误排队 → 浪费一轮探测。`success_criteria` 仍然把关，不会产生假漏洞报告。所以严重性是「浪费」而非「错误结论」。
- **引入 LLM 会把知识包从「零网络零外部依赖」变成「依赖 LLM 可用」。** 这与整个设计基线（§3.3、§9）冲突：知识包装上就要能用，LLM 配额耗尽时能力判定不能跟着断。

结论：**先把纯正则做完整，把「规则覆盖不到」的样本收集起来**（每条漏判记一条），等样本攒够、看清真实措辞分布，再决定要不要加 LLM 抽取层。加 LLM 是纯增量：正则命中的部分不受影响，只多一个兜底通道。

### 6.3 混合方案要改的东西

- `signals.yaml` 增加可选的 `llm_hint` 字段（描述该能力容易用什么词描述），**可选**，缺省不影响。
- 新增 `agent/surface/llm.go`：批量抽取 + 缓存 + 证据校验。
- 求值器不变，只在第 2 步把「signals 判定」换成「signals 判定 ∪ LLM 抽取校验后结果」。
- 仍然零 DDL。LLM 调用复用 ARTEX 既有 provider 链，失败即降级。

---

## 7. 调度、挂起与激活

### 7.1 armed / parked 不落库

这是本设计最重要的一条工程决策：

> **armed 与 parked 不是状态，是 `(能力集 × 指纹)` 的纯函数结果。**

每轮规划前重算一次，不写任何表。好处：

| 好处 | 说明 |
|---|---|
| 零 DDL | 不需要新表、不需要迁移、不触碰 `exploration_nodes` 的状态枚举 |
| 天然自愈 | 事实被补充、被纠正、被删除，下一轮结果自动正确，不存在「状态漂移」 |
| 可回放 | 给定同一批 fact，结果完全确定，可离线复现任何一次调度决策 |
| 无并发问题 | 没有「parked 队列的两份副本谁对」的问题 |

代价是每轮多做一次全量求值。量级：几十条 fact × 上百个 entry，纯内存正则 + 比较，毫秒级。

### 7.2 去重靠 `surface_id`，不靠状态

已经测过的利用面不能被重复排队。做法是在 intent 的 payload 里记录 `surface_id`，建意图前查一遍：

```go
// 新增 db/exploration.go（约 15 行）
// SELECT 1 FROM exploration_nodes
//  WHERE exploration_id=$1 AND kind='intent'
//    AND payload->>'surface_id' = $2
//    AND state <> 'deleted' LIMIT 1
func (s *ExplorationStore) IntentBySurface(surfaceID string) (int64, bool, error)
```

为什么不用 intent id 记录？因为 ARTEX 的意图是**软删除**（`db/exploration.go:409`，`state='deleted'` + `delete_reason`），id 不复用但节点还在；用 payload 里的字符串标识比用 id 可靠，且跨任务、跨会话都能对上。

### 7.3 armed 意图由代码直接建，不经 LLM

```go
// 调度器算出 armed 后，直接写意图节点
payload := map[string]any{
    "summary":    entry.Name,
    "surface_id": product + "/" + entry.Entry,
    "surface":    entry.Surface,
    "cves":       appropriateCVEs,      // 只带版本命中的编号
    "probe":      entry.Probe,          // 完整探测步骤
    "why":        "能力前置已满足：" + strings.Join(satisfied, ", "),
}
ts.AddIntent(payload, 60, []int64{assetID}, "surface")
```

**worker 会原样看到 intent payload 全文**（`agent/worker.go:312`）：

```
【你领到的意图（本次唯一任务：只做这一条、只产生事实、做完即停）】：
{"surface_id":"h2/sql_alias_exec","surface":"rce","cves":["CVE-2018-10054"],
 "probe":[{"id":"s1","title":"确认 SQL 执行通道","action":"...","expect":"..."}], ...}
意图 id: 137（写回 record_fact / report_finding 时传它）
```

所以 playbook 的探测步骤能**精确落到执行者**，不经过 planner 的二次转述。确定性来自代码，不是来自提示词。

### 7.4 反向利用：parked 不是死等

parked 候选的 `missing` 列表注入 planner 的态势描述（`agent/planner.go:389` 的 `situational`），变成探索目标：

```
【知识包态势】
已就绪（可直接测）：
  - h2/sql_alias_exec  前置齐备（db.query_read@asset:7）
挂起（缺前置，如需突破请优先补齐）：
  - h2/jdbc_url_init_runscript  缺 input.jdbc_url@asset:7、exec.cmd@host:10.0.0.5
  - log4j2/log4j_jndi_rce       缺 input.log_message@asset:9
```

于是 planner 会去别处找 JDBC URL 的注入点、找日志写入点。**「凑齐攻击面」这件事本身就成了探索目标。**

### 7.5 闭环演算（H2 实例）

资产 7（`http://10.0.0.5:8080`），主机 10.0.0.5。

**第 1 轮** — worker 记录事实：

```
summary: H2 1.4.200 数据库暴露，9092 端口开放可连接
```

→ signals：`sig_net_tcp_open` 授予 `net.tcp_open@asset:7`；`techs.h2` 认出产品，授予 `info.banner@asset:7` + `info.version@asset:7`，并解析出 `1.4.200`。
（注意：`sig_svc_jdbc_exposed` 这轮**没命中**——summary 里没有「JDBC 端口」字样。这是真实的漏判，见 §10.3。）

**第 2 轮** — worker 记录：

```
summary: 通过应用查询接口执行 SELECT 1 成功，已获取 SQL 执行权限
evidence: SELECT 1 → 1
```

→ `sig_db_query_read` 授予 `db.query_read@asset:7`。

**第 3 轮求值**：

| surface_id | 结果 | 原因 |
|---|---|---|
| `h2/sql_alias_exec` | **armed** | `db.query_read@asset:7` 满足；version `1.4.200` ∈ `>=1.4.197` |
| `h2/sql_file_access` | **armed** | 同上 |
| `h2/jdbc_url_init_runscript` | **parked** | 缺 `input.jdbc_url@asset:7`、`exec.cmd@host:10.0.0.5` |

同一个指纹同时激活多条利用面——这正是「触发单位是产品 × 利用面」的意义，不是挑一条最著名的 CVE 就完事。

**第 4 轮** — worker 完成 `sql_alias_exec` 的 probe s2：

```
CREATE ALIAS SHELLEXEC AS $$ ... $$;
CALL SHELLEXEC('id')
→ uid=0(root) gid=0(root)
```

`success_criteria` 满足 → `report_finding`；entry 的 `grants` 生效 → 授予 `exec.cmd@host:10.0.0.5`。

**重算** → `h2/jdbc_url_init_runscript` 的 `any_of` 第二组 `{cap: exec.cmd, scope: host}` 现在满足 → **parked 转 armed**。

**「凑齐攻击面后再激活」的闭环在纸面走通。**

---

## 8. 工程改动清单

零 DDL。八个改动点，总计约 800 行新增代码。

| # | 文件 | 改动 | 规模 |
|---|---|---|---|
| A1 | `config/config.go` | 新增 `KnowledgeDir()`，复用 `SkillDir()` 的三级优先模式（`:118-125`），但**不** `MkdirAll` | ~15 行 |
| A2 | `agent/surface/corpus.go` | 新建：解析四类文件、构建能力索引、签名热重载 | ~260 行 |
| A3 | `agent/surface/eval.go` | 新建：三值求值器、`implies` 闭包、三段版本比较 | ~150 行 |
| A4 | `agent/surface/signals.go` | 新建：正则判定，`match` / `exclude` / `evidence_required` | ~120 行 |
| A5 | `agent/surface/scheduler.go` | 新建：收集事实 → 求值 → 分 armed/parked → 建意图 / 产出态势文本 | ~180 行 |
| A6 | `db/exploration.go` | 新增 `IntentBySurface(surfaceID)` 按 payload 查重 | ~15 行 |
| A7 | `agent/planner.go` | `:389` 的 `situational` 追加知识包态势；`Plan()` 入口跑一次调度 | ~25 行 |
| A8 | `server/system_backup.go` | `:254` 的备份遍历加入 knowledge 目录 | ~5 行 |
| — | `go.mod` | `gopkg.in/yaml.v3` 从间接依赖提为直接依赖 | 1 行 |

### 8.1 刻意不改的东西

| 不改 | 原因 |
|---|---|
| `record_fact` 工具 schema | 让 worker 自报 `caps` 会把知识库内容写进提示词和工具 schema，装/卸知识库就改变模型行为，旁路不纯 |
| fact payload 结构 | 同上。判定靠 signals 从自由文本里读，fact 保持原样 |
| `exploration_nodes` 状态枚举 | 不复用 `blocked`（那是 LLM 配额专用，见 §8.2） |
| 数据库 schema | 零 DDL |

### 8.2 为什么不用 `blocked` 状态

ARTEX 已有 `blocked` 状态和 `ReopenIntentsByBlockedReason(reason)` 批量重开机制，看起来正好能用。**不能用**，原因：

1. `blocked` 的语义已经被占用：`db/task_context.go:562` 与 `:569` 是 **LLM 配额耗尽专用**，`server/engine.go:1276`、`server/manager.go:1454`、`server/server_mgmt.go:1947` 都围绕它。
2. planner 的提示词明确要求对 `blocked` 意图「看 trace 后**直接重派同方向**」（`agent/planner.go:307,331`）。如果我们把「缺前置」的候选标成 blocked，planner 会无脑重派，形成无限重派。
3. `blocked` 是**节点状态**，一旦落库就要维护状态迁移；而 armed/parked 是纯函数结果，不该落库（§7.1）。

### 8.3 为什么不用 hint 承载

`hint` 节点的状态只有 `active` / `consumed`，且全仓没有任何代码地方把 hint 置为 `consumed`。它表达不了「已激活 / 已测试 / 缺前置」这三态，语义不够。

---

## 9. 目录位置与热更新

### 9.1 位置

复用 `SkillDir()` 的成熟模式（`config/config.go:132-154`）：

```
env ARTEX_KNOWLEDGE_DIR  >  config.json 的 knowledge_dir  >  BaseDir()/knowledge/vuln
```

这里的目录是**知识包根目录**（vuln 层本身），不是 `knowledge` 父目录：该目录下直接放着 `capabilities.yaml`、`signals.yaml`、`playbooks/`、`vulns/`，由 `surface.Load(dir)` 直接读取。指到父层会导致读取 `capabilities.yaml` 失败而整体静默失效。

**与 `SkillDir()` 的一处刻意差异：不调用 `MkdirAll`。** `SkillDir()` 会主动建目录，因为 skills 缺失意味着功能不可用。knowledge 缺失只意味着「没有增强」，所以保持缺失，让「未安装」和「装了但空」在日志里是同一件事。

### 9.2 热更新

用**签名轮询**，不引入 fsnotify 依赖：

- 每轮 planner 前扫描知识目录，算签名 = 所有文件的 `(相对路径, mtime, size)` 排序后的哈希。
- 签名与上次一致 → 复用已解析的 corpus（零解析开销）。
- 签名变化 → 重新解析；单文件解析失败只跳过该文件，并在日志里报一行。
- 解析结果整体替换，不做增量合并（避免「新旧规则混用」的中间态）。

调参热更新、产品知识补充都可以直接改文件，不需要重启 ARTEX。

---

## 10. 边界与风险

### 10.1 能提升什么

| 提升 | 机制 |
|---|---|
| **覆盖广度** | 同一个指纹激活多条利用面，不是挑一条最著名的 CVE 就完事 |
| **前置准确度** | 版本过时的候选被自动排除，不会浪费时间 |
| **后期接续** | 前置后到的候选自动激活，不需要人工重提 |
| **可审计** | 为什么这个利用面被排队/没被排队，可以逐条回溯到具体 fact 与具体规则 |

### 10.2 不能提升什么

- **渗透深度**：通用 Web 漏洞（SQLi、XSS、SSRF 的具体绕过）、多步逻辑链、WAF 绕过、0day。知识包覆盖的是「已知产品的已知利用面」，深度攻防仍然靠模型现场推理。
- **0day**：这是「已知集合」之外的负资产，本机制对 0day 完全没有帮助。
- **业务逻辑漏洞**：没有产品版本，没有 playbook，进不来。

### 10.3 最大风险：前置误判导致假阴

判定不可避免会有错，两个方向的代价**不对称**：

| 方向 | 后果 | 能否被发现 |
|---|---|---|
| **假阳**（不该排队却排队了） | 浪费一轮探测 | 能。`success_criteria` 会挡住，报告不会出错 |
| **假阴**（该排队却挂起了） | 该利用面永远不被自动测试，**悄悄消失** | **不能**。没人会去查「本来应该有什么候选」 |

所以整套设计的取向是：

1. **判定只做建议，不做门禁。** parked 只影响**排序**，不否决任何原有路径。模型自己想到的利用路径永远不受知识包影响——这是「旁路增强」的核心含义。
2. **不确定时偏向允许尝试并记录理由。** 唯独 `scope=host` 映射缺失这一种情况例外（宁可挂起），因为那种情况下误激活的成本明确高于漏判。
3. **`inferred` 事实全程不参与激活。** 只提示 planner 去补齐。

### 10.4 召回 ≠ 漏洞

这条纪律在 ARTEX 已有文字版本（`agent/promptcatalog.go:54,69`「把版本号/CVE 命中当漏洞」是自欺模式；`agent/worker.go:235`「严禁把仅凭版本/CVE 匹配推断的东西当已确认漏洞上报」），知识包要给它**数据层的对应物**：

| 层 | 输出 | 是否算漏洞 |
|---|---|---|
| 召回层（vulns jsonl 匹配） | 「这个版本有 N 条已知编号」 | **不算**。只是候选 |
| 调度层（求值 armed） | 「这个利用面前置齐备，可以测」 | **不算**。只是待测任务 |
| 执行层（worker 实测） | probe 全部成功 + `success_criteria` 全真 | **算**。这时才 `report_finding` |

`success_criteria` 就是这条纪律的数据落点：写死「全真才算成功」，模型就没有「差不多成功了吧」的空间。

### 10.5 已知局限

| 局限 | 现状 | 缓解 |
|---|---|---|
| signals 正则漏判 | 存在（§7.5 第 1 轮实例） | 旁路设计使漏判不致命；将来加 LLM 抽取层 |
| CVE 快照靠人工维护 | 会过时 | 按 NVD/OSV 导出格式追加；校验器保证格式与交叉引用正确 |
| 版本号提取靠正则 | 版本写法千奇百怪（`1.4.200-beta`、`v1.4.200`、`1.4.200.1`） | 三段比较器忽略 prerelease 后缀；两段/带非数字后缀/多条冲突一律判 UNKNOWN；**提取到错误版本时 `n/a` 可复活**（见 §5.2），不会一次误提取就永久排除 |
| 复合产品（Spring Boot + 内嵌 Tomcat + H2） | 指纹识别可能只认出最外层 | 允许多个产品同时命中，每个产品独立求值 |

---

## 11. 校验

```bash
python3 knowledge/vuln/validate.py --dir knowledge/vuln
# 输出（当前数据）：
#   能力 53 条 / playbook 3 个 / 利用面 24 个 / 错误 N / 警告 N
#   授予来源缺失 N 条 / 前置悬空 N 条 / 前置循环（仅直接循环）N 条 / 缺 exclude N 条 /
#   否定守卫不足 N 条 / 版本正则两段 N 条 / grants 无支撑 N 条 / 区间问题 N 条 /
#   probe_group 失效 N 条
```

（`--dir` 可省略，默认就是 `knowledge/vuln`。）

**判定口径的唯一定义在 [CHECKS.md](CHECKS.md)** —— 校验器实现它、signals/playbooks 数据按它写、SKILL 按它教 AI 写，三者必须一致。

**共 21 项：既有 13 项（编号与语义不变）+ 新增 8 项（14–21）。**

既有 13 项：

| # | 检查 | 类型 |
|---|---|---|
| 1 | capabilities.yaml 的 `implies` 指向存在的 id | 自洽 |
| 2 | `implies` 无环 | 自洽 |
| 3 | 能力 id 格式合法（`domain.lowercase`） | 自洽 |
| 4 | `scopes` 取值合法 | 自洽 |
| 5 | playbook 引用的每个 cap 都在词表里 | 跨文件 |
| 6 | clause 的 scope 必须在被引用能力的 `scopes` 内 | 跨文件 |
| 7 | `grants` 的 cap/scope 同样校验 | 跨文件 |
| 8 | entry id 在产品内唯一、`surface` 取值合法 | 自洽 |
| 9 | `requires.version` 必须存在（product + 非空 ranges）且可解析；entry 级 `affected_versions` 若存在则告警「已废弃」 | 结构 |
| 10 | signals 引用的 cap 存在、scope 合法、`match`/`exclude` 正则可编译 | 跨文件 |
| 11 | signals 的 `techs.grants` 同样校验 | 跨文件 |
| 12 | vulns 每行合法 JSON、必填字段齐、区间可解析、CVE 不重复登记 | 结构 |
| 13 | vulns 的 `playbook_entry`（字符串或字符串数组）若非空必须在对应 playbook 里存在；playbook entry 引用的每个 CVE 必须在 vulns 里登记且 product 一致；**该 CVE 的区间与 entry 的 `requires.version.ranges` 必须有交集** | 交叉引用 |

第 13 项里的「区间交集」是这套校验里最有价值的一条：它把「CVE 挂错利用面」这种人工维护错误变成机器可发现的错误。实测把 `sql_alias_exec` 的 ranges 改成 `>=2.5.0`：

```
ERROR h2#sql_alias_exec: CVE CVE-2018-10054 的受影响区间 ['=1.4.197']
与利用面存在区间 ['>=2.5.0'] 无交集（区间写错，或该 CVE 与本利用面无关）
```

新增 8 项（详见 CHECKS.md）：

| # | 检查 | 级别 |
|---|---|---|
| 14 | 每条能力至少有一个授予来源（`caps[]` / `techs[].grants` / 任一 entry.grants） | error |
| 15 | entry 的 requires 前置悬空或**直接**循环（只能抓直接循环，语义循环靠 SKILL 禁止清单） | error |
| 16 | signals 每条 `caps[]` 规则必须有非空 `exclude` | error |
| 17 | 否定守卫覆盖：`match` 含触发词时 `exclude` 必须覆盖对应否定词 | warn |
| 18 | `techs[].version_patterns` 的捕获组 1 必须三段必需 | warn |
| 19 | `entry.grants` 每条能力需在 probe / success_criteria / detect 文本里有支撑词 | error |
| 20 | 区间问题：20a 同 entry 内重叠 error；20b 同 product 混用 `<X`/`<=X` warn；20c 同 product 跨 entry 的 surface 区间重叠 warn；非数字后缀 warn | error / warn |
| 21 | `probe_group` 引用必须存在 | error |

**warn 不阻塞**：默认模式下 warn 只打印、不影响退出码；只有 `--strict` 才升级为 error。跨 entry 的 surface 区间重叠（20c）会产出几十条 warn —— 这是正常的真实信号，`probe_group` 是解药，**不要为了压数字去改区间**。

---

## 12. 实施顺序与验收

### 12.1 五步顺序

| 步 | 内容 | 产出 | 验收 |
|---|---|---|---|
| 1 | `corpus.go` + `eval.go` + 单测 | 能加载知识包、能算出三值结果 | 用现有 `h2.yaml` / `log4j.yaml` / `bladex.yaml` 当夹具，单测覆盖 §7.5 全部四轮跑法 |
| 2 | `config.go` 的 `KnowledgeDir` + 签名热重载 | 目录缺失时零行为变化 | 删掉整目录跑一遍全流程，行为与今天一致 |
| 3 | `signals.go` + `scheduler.go` | 能从事实算出 armed/parked | 注入 §7.5 的 fact 序列，断言出同样的 armed/parked 表 |
| 4 | 接 `planner.go`（先只注入态势，不自动建意图） | planner 能看到「已就绪 / 挂起」 | 日志里能看到态势文本；模型确实去补缺失能力 |
| 5 | armed 自动建意图 | 完整闭环 | H2 的 `sql_alias_exec` 端到端自动跑通至 `report_finding` |

**第 4 步与第 5 步分开上线**，是为了在「自动建意图」这个有副作用的动作之前，先确认判定本身准不准。第 4 步只读不写，出错最多是提示词里有噪音；第 5 步写图，出错的代价大得多。

### 12.2 端到端验收样例

最小可验证路径：**H2 的 `sql_alias_exec`**

```
给定：目标存在 H2 1.4.200 + 应用侧 SQL 执行入口
期望：
  1. 第 1、2 轮 fact 写入后，求值得 sql_alias_exec = armed
  2. 自动生成一条 intent，payload 含 surface_id 与 4 个 probe 步骤
  3. worker 收到 payload 后按 probe 执行，CREATE ALIAS 成功回显 id
  4. success_criteria 全真 → report_finding（vulnclass=rce）
  5. grants 生效 → exec.cmd@host 进入能力集
  6. 重算 → jdbc_url_init_runscript 由 parked 转 armed
禁止：
  - 任何情况下凭「版本 1.4.200 命中 CVE-2018-10054」直接 report_finding
  - 同日重复生成同一 surface_id 的 intent
```

---

## 附录 A：能力词表全量

53 条，8 个 category（`svc.*` 三条归在 `net` 下）。

| 域 | 能力 |
|---|---|
| **net**（11） | `net.tcp_open` `net.http_service` `net.outbound_http` `net.dns_resolve` `net.dns_control` `net.reverse_connect` `net.internal_reach` `net.no_egress`（否定）<br>`svc.jdbc_exposed`(→net.tcp_open) `svc.admin_console`(→net.http_service) `svc.debug_port`(→net.tcp_open) |
| **auth**（5） | `auth.session_user` `auth.session_admin`(→auth.session_user) `auth.api_key` `auth.password_known` `auth.jwt_sign_key` |
| **info**（7） | `info.version` `info.banner` `info.source_code` `info.config_file`(→file.read) `info.env` `info.db_schema` `info.error_trace` |
| **input**（11） | `input.query_param` `input.path_param` `input.header` `input.cookie` `input.json_body` `input.xml_body` `input.file_upload` `input.jdbc_url` `input.expression` `input.template` `input.log_message` |
| **db**（8） | `db.query_read` `db.query_write`(→db.query_read) `db.ddl` `db.create_function`(→db.ddl) `db.exec_cmd` `db.file_read` `db.file_write` `db.list_tables`(→db.query_read) |
| **file**（5） | `file.read` `file.write` `file.upload` `file.list_dir` `file.exec` |
| **exec**（4） | `exec.cmd` `exec.jvm_reflection` `exec.jvm_deser` `exec.script_eval` |
| **crypto**（2） | `crypto.key_material` `crypto.hash_crackable` |

---

## 附录 B：CVE 区间校正记录

落地时用 NVD REST API 2.0（`configurations.cpeMatch` 的 `versionStartIncluding` / `versionEndIncluding` / `versionEndExcluding`）逐条核对，发现早期样例三处硬错，根因都是「区间挂在 entry 级而非 CVE 级」：

| 错误 | 真相 | 后果 |
|---|---|---|
| `log4j_jndi_rce` 三个 CVE 共用一个区间 `>=2.0-beta9 <2.15.0` | 44228 是 `<2.15.0`；45046 是 `<2.16.0`；45105 是 `<=2.16.0` | 合并后 **2.15.0 这个最该报的版本反被排除** |
| `sql_alias_exec` 挂 `CVE-2022-45868` | 那是 H2 Console `-webAdminPassword` 口令明文（`<2.1.215` / `>=2.2.0 <2.2.220`），与 CREATE ALIAS 无关。CREATE ALIAS RCE 正确编号是 **CVE-2018-10054**（H2 1.4.197） | 报告归因错误 |
| `sql_file_access` 挂 `CVE-2021-42392` | 那是 `JdbcUtils.getConnection` 的 JNDI 问题，不是文件读写 | 报告归因错误 |
| `CVE-2021-45105` 标为 `surface: rce` | 它是 log4j 的**递归 DoS**（CVSS 5.9），不是 RCE | 严重级别与类型都错 |

校正后 `vulns/sample.jsonl` 9 条（区间支持多分支 OR）：

| CVE | 产品 | 区间 | surface | entry |
|---|---|---|---|---|
| CVE-2021-42392 | h2 | `>=1.1.0 <=2.0.204` | rce | null（受害者侧 JNDI） |
| CVE-2022-23221 | h2 | `<2.0.206` ／ `>=2.1.0 <2.1.210` | rce | `jdbc_url_init_runscript` |
| CVE-2022-45868 | h2 | `<2.1.215` ／ `>=2.2.0 <2.2.220` | rce | null（Console 口令） |
| CVE-2018-10054 | h2 | `=1.4.197` | rce | `sql_alias_exec` |
| CVE-2021-44228 | log4j2 | `>=2.0.1 <2.3.1` ／ `>=2.4.0 <2.12.2` ／ `>=2.13.0 <2.15.0` | rce | `log4j_jndi_rce` |
| CVE-2021-45046 | log4j2 | `>=2.0.1 <2.12.2` ／ `>=2.13.0 <2.16.0` | rce | `log4j_jndi_rce` |
| CVE-2021-45105 | log4j2 | `>=2.0.0 <2.3.1` ／ `>=2.4.0 <2.12.3` ／ `>=2.13.0 <=2.16.0` | **dos** | null |
| CVE-2017-5638 | struts2 | `>=2.2.3 <2.3.32` ／ `>=2.5.0 <2.5.10.1` | rce | null |
| CVE-2019-0232 | tomcat | `>=7.0.0 <=7.0.93` ／ `>=8.5.0 <=8.5.39` ／ `>=9.0.1 <=9.0.17` | rce | null |

**教训：区间跟着 CVE 号走，不跟着利用面走。** 利用面只引用编号。要改区间就改一条 jsonl，改一处。

---

## 附录 C：术语表

| 术语 | 定义 |
|---|---|
| **能力 (capability)** | 一个可观测的授权，三元组 `(cap, scope, scope_ref)`。约 60 条，全局共用 |
| **利用面 (surface)** | 一个产品的**一条**具体攻击路径，含前置、探测步骤、成功后授予的能力。触发单位 |
| **surface_id** | `product/entry`，利用面的唯一标识，用于去重 |
| **armed** | 前置齐备、可立即测试。纯函数结果，不落库 |
| **parked** | 前置不齐、挂起等待。纯函数结果，不落库。缺什么会注入 planner 态势 |
| **n/a** | 版本条件终态不满足，永久排除 |
| **observed** | 事实的置信度：亲眼看到。只有它参与能力判定 |
| **inferred** | 事实的置信度：推测。不参与判定，只提示补齐 |
| **grants** | 利用面测成后授予的新能力，闭环枢纽 |
| **两条版本线** | surface 区间（决定要不要测）与 CVE 区间（决定归因哪个编号），会分叉 |

---

## 相关文件

| 文件 | 作用 |
|---|---|
| `knowledge/vuln/README.md` | 知识包格式规范（写数据时看这份） |
| `knowledge/vuln/capabilities.yaml` | 能力词表 |
| `knowledge/vuln/signals.yaml` | 判定规则 |
| `knowledge/vuln/playbooks/*.yaml` | 利用面 |
| `knowledge/vuln/vulns/*.jsonl` | 漏洞快照 |
| `knowledge/vuln/examples/walkthrough.md` | 端到端演算 |
| `knowledge/vuln/validate.py` | 校验器 |
