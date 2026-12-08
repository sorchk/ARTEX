# 漏洞知识包 (Vulnerability Knowledge Pack) — 样例与格式规范

本目录是 ARTEX 漏洞候选调度器的**知识来源**，是一份可直接使用的完整样例。
它不含任何执行代码，只描述四件事：

1. 有哪些**能力**（手上能做什么）
2. 如何从探索事实里**判定**拿到了这些能力
3. 哪些**产品 × 利用面**存在，各自需要哪些前置条件、怎么测
4. **已知漏洞清单**（离线快照）

```
knowledge/vuln/
├── capabilities.yaml       # 根层基线词表：能力的定义（名词）
├── signals.yaml            # 根层基线词表：从事实文本识别能力与产品指纹（谓词）
├── bladex/                 # 一个产品一个目录
│   ├── playbook.yaml       #   必需：该产品的利用面(entry)清单
│   └── vulns.jsonl         #   可选：该产品的已知漏洞离线快照
├── h2/
│   ├── playbook.yaml
│   └── vulns.jsonl
├── log4j2/                 # 目录名 == playbook 里的 product 字段值
│   ├── playbook.yaml
│   └── vulns.jsonl
├── struts2/                # 只有 CVE、没有利用面 → stub playbook（entries: []）
│   ├── playbook.yaml
│   └── vulns.jsonl
├── tomcat/                 # 同上
│   ├── playbook.yaml
│   └── vulns.jsonl
├── examples/
│   └── walkthrough.md      # 端到端演算：一个 H2 任务怎么走完的
├── tests/                  # 校验器与迁移等价性的单元测试
├── CHECKS.md               # 校验项契约：判定口径的唯一定义
└── validate.py             # 内部一致性校验器（21 项）
```

当前规模（`python3 knowledge/vuln/validate.py` 的输出为准）：**能力 53 条 / playbook 5 个 / 利用面 25 个**（bladex 19 条、h2 3 条、log4j2 3 条；struts2 与 tomcat 只有已知漏洞记录、暂无利用面）。

配套阅读顺序：先看 `README.md`（规范），再看 `examples/walkthrough.md`（演算）。

**这套机制的整体设计与工程改动清单见同目录的 `DESIGN.md`** —— 本文件只讲「怎么写数据」，`DESIGN.md` 讲「为什么这么设计、代码怎么接」。

**修订说明见 `DESIGN-v2.md`**（问题清单 + 修订方案 + 验收标准），**校验口径见 `CHECKS.md`**（校验器、signals/playbooks 数据、SKILL 三者共用同一份定义）。与本文冲突处以后两者为准。

---

## 0. 这个包在整体架构里的位置

ARTEX 的调度链路是五段，知识包只占中间三段：

```
worker 探索 ──► 事实(fact) ──► [signals 判定] ──► 能力集 + 指纹
                                                      │
                                    [playbooks 求值] ◄─┘
                                          │
                          ┌───────────────┴───────────────┐
                          ▼                               ▼
                     armed(就绪)                      parked(挂起)
                          │                               │
                    生成利用意图                     缺的能力→给 planner
                          │                               │
                          └───── worker 实测 ──────────────┘
                                    │
                        成功 → report_finding + 授予新能力
                                    │
                            重算 → parked 里的候选可能转 armed
```

知识包**不参与**的部分：任务调度、资产发现、事实的采集、报告生成。这些是 ARTEX 原有能力。

### 关键性质：装不装都一样

- 目录不存在 → 调度器整段短路，ARTEX 行为与安装前完全一致。
- 目录存在但为空 → 同上。
- 单个文件 YAML 语法错误 → 跳过该文件，其余照常。
- 全部文件损坏 → 视为空包，任务继续跑。

所以这个目录可以随时增删，不会有「半装状态」。

---

## 0.5 目录布局：分层布局与老布局

### 分层布局（当前）

包的根层放**基线词表**，每个产品一个**产品目录**：

```
knowledge/vuln/
├── capabilities.yaml          # 根层基线：能力词表
├── signals.yaml               # 根层基线：判定规则
├── <产品>/
│   ├── playbook.yaml          # 必需：该产品的利用面清单
│   ├── vulns.jsonl            # 可选：该产品的已知漏洞快照
│   ├── capabilities.yaml      # 可选：覆盖根层基线能力词表
│   └── signals.yaml           # 可选：覆盖根层基线判定规则
├── .drafts/                   # 点开头的目录一律不参与加载（草稿区）
├── tests/                     # 包根允许存在的非产品容器目录
└── examples/
```

**目录名 == playbook 里的 `product` 字段值**（大小写敏感，不做归一化）。加载器用目录名当产品键（覆盖文件查找、被作废产品的利用面撤销、CVE 归属都按目录名走），所以两者不一致会让利用面归属与覆盖文件查找错位 —— **不一致会被直接拒绝**：加载器记 `product_load_failed`、校验器报 ERROR（检查项 25）。老包里 `playbooks/log4j.yaml` 的 `product` 是 `log4j2`，迁过来目录就得叫 `log4j2/`。

产品目录里的 `capabilities.yaml` / `signals.yaml` 是**对根层基线的覆盖**：文件里出现的条目替换基线里的同 id 条目，基线里没有的 id 视为该产品的私有能力。覆盖必须声明（校验项 22–24，详见 `CHECKS.md`）。

### 包根允许存在的非产品容器目录

分层加载器把包根的**每一个**非 `.` 开头、非容器白名单的一级目录都当产品目录。包根允许存在几个**确知不是产品**的容器目录，**加载器与校验器共用同一份白名单**（Go 在 `surface/packlayer.go` 的 `packContainerDirs`，Python 在 `validate.py` 的 `PACK_CONTAINER_DIRS`，两份名单内容必须一致，有跨语言交叉校验）：

| 目录 | 用途 |
|---|---|
| `playbooks/`、`vulns/` | 老布局的两个容器目录（迁移前的残留，迁移后应当被删掉） |
| `tests/` | 校验器与迁移等价性的单元测试 |
| `examples/` | 端到端演算文档 |
| `__pycache__/` | Python 跑过之后留下的字节码目录 |

白名单是白名单，不是「只认含 `playbook.yaml` 的目录」那种宽松做法：**白名单外的目录缺 `playbook.yaml` 照样报 `product_load_failed`** —— 「产品目录丢了 playbook.yaml」必须显式炸出来，不能变成静默丢包。

### 老布局（仍然受支持）

```
knowledge/vuln/
├── capabilities.yaml
├── signals.yaml
├── playbooks/<任意名>.yaml
└── vulns/<任意名>.jsonl
```

老布局**仍然能被加载**（`surface.Load()` 会嗅探布局），只是产品归属按 playbook 的 `product` 字段走、CVE 不按产品拆分。新增数据一律用分层布局；老布局只作为兼容读取路径存在。

### 迁移

从老布局迁到分层布局用：

```bash
bash scripts/migrate_knowledge_layout.sh knowledge/vuln
```

归位规则按**文件内容里的 `product` 字段**，不按文件名：`playbooks/<任意名>.yaml` → `<product>/playbook.yaml`；`vulns/<任意名>.jsonl` 按每条记录的 `product` 字段拆进各产品的 `vulns.jsonl`；只有 CVE 记录、没有 playbook 的产品会补一份 `entries: []` 的 stub playbook（不编造利用面）。

脚本是幂等的：已经是分层布局时打印「跳过」并以 0 退出；目标文件已存在且内容与迁移结果不一致时报冲突并以非 0 退出，**绝不覆盖**。

---

## 1. capabilities.yaml — 能力词表

回答「有哪些能力」。见文件头注释，核心约定：

### id 稳定

`db.exec_cmd` 一旦发布就不再改语义。废弃的能力加 `deprecated: true` 并保留条目——历史事实里记录过的能力 id 仍然要有参照物，否则那些事实变成无法解释的垃圾数据。

### 作用域不是布尔

每条能力都带 `scopes`，取值 `asset` / `host` / `network` / `origin`：

| scope | 含义 | 例子 |
|---|---|---|
| `asset` | 只在这个资产上成立 | 这个 Web 服务有 SQL 注入 |
| `host` | 在该资产所属主机上成立 | 宿主机上能执行命令 |
| `network` | 从该资产出发的网络可达性 | 从这台机器能扫到内网 |
| `origin` | 从攻击者位置出发 | 我方有可控的 DNS |

**A 资产上的 `db.query_read` 不能满足 B 资产的同名需求**——这是求值时按资产隔离判定的原因（见 §4）。

### implies 表达严格包含

```
svc.jdbc_exposed implies net.tcp_open     # 端口开着，TCP 自然通
db.query_write  implies db.query_read      # 能写就能读
auth.session_admin implies auth.session_user
```

求值时做传递闭包。这样 playbook 里不必写「既要能连 TCP 又要 JDBC 暴露」这种冗余条件。

**同作用域内**的蕴含才是合法的。`file.read`（host）不蕴含 `db.query_read`（asset）——那不是包含关系。

### negative 能力入表

`net.no_egress` 是「出网被封」这种**缺失型**能力，单独入表，用 `none_of` 表达：

```yaml
requires:
  all_of: []
  any_of: []
  none_of:
    - {cap: net.no_egress, scope: asset}
```

比在 playbook 正文里写一句「如果出网被封就跳过」更可判定——后者只有人能读懂，引擎读不懂。

---

## 2. signals.yaml — 判定规则

回答「怎么从事实文本看出拿到了能力」。这是本样例里最需要解释的部分。

### 为什么需要它

调度器是确定性代码，它不能理解中文。事实长这样：

```json
{"summary": "H2 1.4.200 的 9092 端口开放，确认可以执行 SQL", "detail": "...", "evidence": "...", "confidence": "observed"}
```

要从这段文本推出「这个资产上有了 `db.query_read`、`svc.jdbc_exposed`、`info.version`」，需要一个可执行的映射。这就是 signals。

### 结构

```yaml
techs:            # 产品指纹：认出「是什么产品、什么版本」
  - product: h2
    name_patterns: [...]       # 任一命中 → 产品存在
    version_patterns: [...]    # 任一命中 → 捕获组 1 是版本号
    grants: [...]              # 认出来即授予的能力

caps:             # 能力判定
  - id: sig_db_query_read
    cap: db.query_read
    scope: asset
    match: '(?i)(SELECT\s+1\s*(成功|返回|正常)|...)'
    exclude: '(?i)(SQL\s*注入\s*(不存在|不成立)|...)'
    fields: [summary, detail, evidence]   # 默认即此
    evidence_required: true
    note: 为什么要这么写
```

### 八条判定原则

**1. 只认 observed 事实。**
`confidence=inferred` 的事实既不授予能力，也不产生反向否定。理由：inferred 是模型的推测，用它去激活漏洞会把幻觉变成攻击流量。这与 `agent/promptcatalog.go:69` 的纪律一致。

**2. 命中判定是正则匹配。**
规则命中事实的某个字段即成立。一条事实命中多条规则 → 授予多条能力（并集）。

**3. exclude 挡否定式结论。**
这是最容易写错的地方。「SQL 注入点不存在」如果只靠 `match` 里的 `SQL`，会被误判成拿到了 `db.query_read`。所以每条可能撞上否定表述的规则都要配 exclude：

```yaml
- id: sig_db_query_read
  match:   '(?i)(SELECT\s+1\s*(成功|返回)|已获取\s*SQL\s*执行权限)'
  exclude: '(?i)(SQL\s*注入\s*(不存在|不成立|不可用|未发现)|未发现\s*注入点)'
```

**写 exclude 的规矩**：只写明确的否定词，不要写「失败」这种宽泛词。否则「SQL 执行成功但后续某步失败」会被整个排除掉。

`exclude` 是**必填**字段（校验项 16）：只写 `match` 不写 `exclude` 的规则，遇到否定结论会误授能力。

**4. scope_ref 由事实的资产锚点决定，规则里不写死。**

| scope | scope_ref 取值 |
|---|---|
| `asset` | 该事实锚定的每个资产 id |
| `host` | 这些资产所属的主机（资产→主机映射缺失则不授予） |
| `network` | 该事实锚定的资产 |
| `origin` | 我方，不绑定资产 |

一条事实锚定多个资产时，`scope=asset` 会对每个锚定资产各授予一次。

**5. 宁可漏判，不可误判。**
漏判 → 候选保持 parked，等下一条事实补上。
误判 → 直接产生攻击流量。
所以规则的门槛应当偏高。样例里 `evidence_required: true` 是默认写法。

**6. 正则方言是 Go RE2。**
无反向引用、无环视。`python3 knowledge/vuln/validate.py` 会预检语法。

**7. `match` / `exclude` 必须写成单行。**
用 YAML 折叠标量（`>-`）把正则拆成多行时，YAML 会把换行折成**一个空格**，而那个空格是正则里的字面空格——每个分支末尾因此多要求一个空格，本该命中的事实会全部落空。校验器只查语法，查不出这类语义坑，所以：

- 拆行时用单行（可以很长），或用双引号标量 + 行尾 `\` 续行（不引入空格）；
- 写完拿 3～5 句真实措辞的样本句跑一遍 `re.search`，确认能命中、且否定句被 `exclude` 挡住。

`signals.yaml` 里的 `sig_input_jdbc_url` 就是踩过这个坑的实例（折行版让「JDBC 连接串可控」永远匹配不上）。

**8. 否定守卫按分句判定。**
Go RE2 没有环视，所以「控制台**不**可访问」里的 `可访问` 照样会命中 `match`。运行时的否定守卫按下面的规则兜住它：

- 把 `summary+detail+evidence` 按**分句**切开（中英文句号、分号、换行）；
- 只在**命中 `match` 的那个分句**里查否定前缀，窗口 12 字符；
- `exclude` 同样限定在同一分句，避免「执行成功但后续某步失败」被整体否决。

否定词表（固定，不随规则变）：

```
未 不 无法 未能 没有 失败 超时 拒绝 不可 无响应 filtered refused denied timeout
```

**为什么必须按分句**：整条事实拼接后判定的话，任一处出现否定词就会否决整次授予 —— 而 `record_fact` 的提示词明确鼓励把「端口关闭 / 参数不可注入」这类否定结论写成 `observed` 事实，否定句是常态输入，不是异常。

校验项 17 是这条原则的**静态近似**：它只检查「`match` 含触发词（可访问 / 收到 / 成功 / 下载到 / 读到 / 拿到）时 `exclude` 是否覆盖了对应否定词」（映射表见 `CHECKS.md` §4）。静态只能提示，运行时才真正拦截。

### techs 的 grants

认出产品本身就授予能力：`h2` → `info.banner@asset` + `info.version@asset`。这样「H2 1.4.200」这条事实自动带上版本能力，后续 `affected_versions` 判定和 `requires` 求值都直接可用。

---

## 3. `<产品>/vulns.jsonl` — 已知漏洞离线快照

回答「这个产品+版本有没有已知漏洞」。格式是一行一条 JSON：

```json
{
  "cve": "CVE-2022-23221",
  "product": "h2",
  "aliases": ["h2database"],
  "affected_versions": ["<2.0.206", ">=2.1.0 <2.1.210"],
  "severity": "critical",
  "surface": "rce",
  "summary": "H2 Console 在 JDBC URL 含 IGNORE_UNKNOWN_SETTINGS=TRUE;FORBID_CREATION=FALSE;INIT=RUNSCRIPT 时可远程执行代码",
  "refs": ["https://nvd.nist.gov/vuln/detail/CVE-2022-23221"],
  "playbook_entry": "jdbc_url_init_runscript"
}
```

### 字段语义

| 字段 | 作用 |
|---|---|
| `cve` | 漏洞编号，主键 |
| `product` | 对应 playbooks 里的 `product` 值 |
| `aliases` | 指纹匹配时的别名（"h2database"、"log4j-core"…） |
| `affected_versions` | **该 CVE 编号**的受影响区间。列表元素之间是 **OR**（任一分支命中即适用），分支内空格分隔是 AND。多个分支是常态——log4j2 的 2.0.x / 2.4–2.12.x / 2.13+ 是三条互不相连的线 |
| `severity` | 严重级别 |
| `surface` | 利用面类型，与 playbook 的 `surface` 同枚举 |
| `summary` | 一句话描述，给人看 |
| `refs` | 外部参考链接 |
| `playbook_entry` | 对应的 playbook entry id。**支持字符串或字符串数组**（一个 CVE 对应多条利用面时用数组）；`null` / `""` / `[]` 都表示尚未编写利用面 |

### `playbook_entry` 的两种写法

```jsonl
{"cve":"CVE-2018-10054", ..., "playbook_entry":"sql_alias_exec"}
{"cve":"CVE-2025-70982", ..., "playbook_entry":["bladex_import_user_noauthz","bladex_import_user_role_escalation"]}
```

- 数组形式用于「一个 CVE 对应多条利用面」——例如一条 entry 拆成「未授权写入」+「导入即提权」。
- 校验器按集合语义去重，任一 id 在对应产品 playbook 里不存在即 error（校验项 13）。
- 数组元素必须都是字符串；整体不是字符串/数组/ null 时报 error，不静默丢弃。

### 区间必须按 CVE 逐条维护

这是本包踩过的一个真坑，早期版本把三个 CVE 合并成一个 entry 级区间，结果：

- `log4j_jndi_rce` 挂着 CVE-2021-44228 / 45046 / 45105，三个编号的区间其实各不相同（`<2.15.0` / `<2.16.0` / `<=2.16.0`），合并成一个区间后，2.15.0 这个最该报的版本反而被排除。
- `sql_alias_exec` 挂着 CVE-2022-45868，那是 H2 Console 的 `-webAdminPassword` 口令明文问题（`<2.1.215`），跟 CREATE ALIAS 毫无关系；CREATE ALIAS RCE 的正确编号是 **CVE-2018-10054**（H2 1.4.197）。
- `sql_file_access` 挂着 CVE-2021-42392，那是 `JdbcUtils.getConnection` 的 JNDI 问题，也不是文件读写。

结论：**区间跟着 CVE 号走，不跟着利用面走**。利用面只引用编号。要改区间就改这一条 jsonl，改一处。

### 区间的开闭语义必须严格

`<X` 是**开**上界（不含 X），`<=X` 是**闭**上界（含 X），`>X` 开下界，`>=X` 闭下界，`=X` 闭单点。校验器的重叠判定严格区分开闭，否则边界版本会被算错：

| 区间 A | 区间 B | 是否重叠 | 原因 |
|---|---|---|---|
| `<2.0.206` | `>=2.0.206` | **否** | 开上界不含 `2.0.206`，闭下界含它，两者无公共点 |
| `<=2.0.206` | `>=2.0.206` | 是 | 边界版本同时属于两者 |
| `<=2.0.205` | `>=2.0.206` | **否** | 旧实现的闭区间近似会误判为重叠 |
| `=1.4.197` | `>1.4.197` | **否** | 单点等于开下界，不含 |

同一 product 混用 `<X` 与 `<=X` 会被校验项 20b 告警——边界版本在不在区间内应该由格式决定，而不是靠约定。

带非数字后缀的区间（`>=1.4.197.Final` / `<2.0-beta9`）不参与重叠判定，单独告警（20b）：三段比较器处理不了它们，勉强比较会给出假结论。

### `playbook_entry: null` 是刻意留的

CVE-2021-5638（Struts2 OGNL）、CVE-2019-0232（Tomcat Ghostcat）在样例里都没有 playbook entry。这演示了**召回与利用是两层**：

- 召回层知道这些产品版本有已知漏洞 → 报告里要提
- 但没有 playbook 就没有可执行的探测步骤 → 不排队、不生成意图

这比「有 CVE 就报漏洞」诚实。样例里 H2 有 3 条 CVE 覆盖 3 个 entry，Log4j2 有 3 条 CVE 但只覆盖 2 个 entry（`log4j_jndi_lookup` 和 `log4j_jndi_local` 共用 CVE-2021-44228）。

### 为什么是文件而不是实时查库

运行时零网络、零外部进程、零 MCP。知识包整个目录可以离线分发、可以塞进容器镜像、可以审计。

代价是 CVE 覆盖面依赖人工维护快照。需要更广覆盖时，把 NVD/OSV 的导出结果按同样格式追加进对应产品的 `vulns.jsonl` 即可，格式不变。

---

## 4. `<产品>/playbook.yaml` — 利用面

回答「怎么打、需要什么前置、测成之后给什么」。一个产品一个目录，目录里的 `playbook.yaml` 内含多个 entry。

### entry 字段速查

```yaml
product: h2                      # 产品标识，与同目录 vulns.jsonl 的 product 对应
product_aliases: [h2database]   # 指纹别名
entries:
  - entry: sql_alias_exec        # 产品内唯一，用作 surface_id
    name: H2 CREATE ALIAS 执行系统命令
    surface: rce                 # rce|sqli|file_read|file_write|auth_bypass|info_leak|deser|dos|ssrf|other
    cves: [CVE-2018-10054]       # 只引用编号；区间在同目录 vulns.jsonl 里，不在这里重复
    severity_hint: critical
    unknown_version_policy: probe   # 版本未知时：probe(仍探测并标注) | skip
    requires:
      all_of: [{cap: db.query_read, scope: asset}]
      any_of: []
      none_of: []
      version:                       # 版本条件：利用面在哪些版本存在
        product: h2
        ranges: [">=1.4.197"]
    detect: [...]                # 指纹线索（给人/给模型看的判定提示）
    probe:                       # 探测步骤，写给 worker
      - {id: s1, title: ..., action: ..., expect: ...}
    success_criteria: [...]      # 全真才算触发成功 → 才允许 report_finding
    grants: [...]                # 测成后授予的能力（每条必须有 probe 支撑，见下）
    probe_group: [entry_a, entry_b]  # 可选：重叠去重分组（同组只排最高优先级的一条）
    evidence_template: |         # report_finding 的证据骨架
    references: [...]
```

### 关键点

**`entry` 是 surface_id 的来源。** 调度器用 `product/entry` 作为利用面的唯一标识，已测过的不会重复排队。ARTEX 的 intent 软删除后 id 不复用（`db/exploration.go:389`），所以用 payload 里的字符串标识比用 intent id 可靠。

**`grants` 的每条能力必须有 probe 支撑（校验项 19）。** 规则：授予的每个能力 id，必须能在该 entry 的 `probe[].title/action/expect`、`success_criteria[]`、`detect[]` 文本里找到对应验证词（关键词表见 `CHECKS.md` §6）。`grants` 是解锁后续候选的枢纽，授了没验证过的能力会污染整条链的置信度。

**`probe_group` 是重叠去重机制（校验项 21）。** 语义重叠的 entry（例如三条都在列表接口上做 SQL 注入、五条都是「改 ID 越权」）放进同一组：同组只排最高优先级的一条，测败后轮换到下一条。支持两种写法：

- 列表形式 `probe_group: [entry_a, entry_b]` —— 每个被引用 entry id 必须存在于同一 playbook 文件；
- 命名形式 `probe_group: group_name` —— 若文件顶层有 `probe_groups:` 映射，组名必须是其中一个键；没有映射则视为合法（组名仅用于调度层分组）。

### 两条版本线，务必分清

| | surface 区间 | CVE 区间 |
|---|---|---|
| 位置 | `entry.requires.version.ranges` | `<产品>/vulns.jsonl` 每条记录自己的 `affected_versions` |
| 含义 | 这个**利用面**在哪些版本存在 | 这个**编号**在哪些版本被认定受影响 |
| 谁用 | 候选排队（要不要测） | 报告归因（写不写这个 CVE 号） |
| 例子 | H2 的 `INIT=RUNSCRIPT` 特性 ≥1.4.197 一直存在 | CVE-2022-23221 只覆盖 `<2.0.206` 与 `>=2.1.0 <2.1.210` |

两者会**分叉**：2.1.210 之后 H2 的 INIT=RUNSCRIPT 特性照样在（surface 成立），但 CVE-2022-23221 不再适用（CVE 不成立）。这时候该报的是「产品特性被误用」，不能硬套编号。

**版本区间用 semver 风格字符串。** 分支内空格分隔是 AND；列表元素之间是 OR。仓库里没有 semver 库，引擎侧手写一个三段比较器即可（`major.minor.patch` 三段，忽略 prerelease 后缀）。**开闭必须严格区分**（`<X` 不含 X，`<=X` 含 X），详见 §3「区间的开闭语义必须严格」。

**同一 entry 的 ranges 内部不得重叠（校验项 20a）。** 例外：一条无上界的宽区间（`>=1.0.0`）包住另一条窄区间（`>=2.0.0 <3.0.0`）是 OR 语义下的「兜底 + 特例」写法，冗余但合法，只 warn；两条**都有明确上界**且彼此相交才是自相矛盾，报 error。

**`unknown_version_policy` 决定版本未知时怎么办。**

| 策略 | 版本 UNKNOWN 或完全无证据时 | 适用场景 |
|---|---|---|
| `probe`（默认） | **视为满足**，候选打 `version_unknown` 标记继续排队；意图里写明「版本未知，成功标准需自证」；同时仍把「探版本」交给 planner（每资产每轮至多 1 条） | 版本难拿但利用面值得一试的产品（如 BladeX：前端静态资源不带版本号） |
| `skip` | parked，并把「探版本」作为缺口交给 planner | 版本拿不到就不该试的利用面 |

选 `probe` 的理由：版本区间写错最多浪费一次探测（`success_criteria` 仍然把关，不会产生假漏洞报告），而让整个产品包因为拿不到版本长期停在 parked，等于增强没装。完整的求值语义见 §5。

**`probe` 每步有 `action` 和 `expect`。** `expect` 必须**可观测**——「我方监听器收到来自目标的 GET /p.sql」是可观测的，「目标执行了命令」不是（它假设了成功）。

**`success_criteria` 是 playbook 层的「召回≠漏洞」落点。** 全为真才算触发成功，才允许 `report_finding`。这条纪律在 `agent/promptcatalog.go:54,69` 有文字版本，这里是它的数据版本。

**`grants` 是闭环的枢纽。** 测成之后授予的新能力会解锁其它 entry。样例里：

```
H2 sql_alias_exec 成功 ──► grants: exec.cmd@host
                              │
                              ▼
              H2 jdbc_url_init_runscript 的 any_of 分支之一
              （{cap: exec.cmd, scope: host}）被满足
```

**`detect` 是给模型的提示，不是判定依据。** 判定由 signals 做的。`detect` 帮助 worker 确认「这个产品确实在」，避免凭版本号脑补。

---

## 5. requires 表达式与求值算法

```
requires:
  all_of:  [clause, ...]        # 全部满足
  any_of:  [[clause, ...], ...] # 任一组的组内全部满足即通过（组间 OR）
  none_of: [clause, ...]        # 全部不满足
  version:                      # 版本条件：与上面三组并列，独立判定
    product: h2
    ranges: [">=1.4.197"]       # 列表元素 OR，分支内 AND
```

clause 语法：

```yaml
- {cap: db.query_read, scope: asset}    # cap 必填，scope 可选（省略 = 任意作用域）
```

### 求值算法（纯函数，无 LLM）

1. 取该候选绑定资产上所有 `confidence=observed` 的 fact。
2. 用 signals 判定这些 fact 授予的能力，收集授予集合 `(cap, scope, scope_ref)`。
3. 对每个 clause 判定「是否被授予」：
   - `scope` 省略 → 授予集合里存在该 cap 即可。
   - `scope: asset` → 授予记录 scope=asset **且** scope_ref == 候选资产 id。
   - `scope: host` → 授予记录 scope=host **且** scope_ref == 候选资产所属主机 id。资产→主机映射缺失时判为**不满足**——宁可挂起也不误激活。
   - `scope: network` / `origin` → 同 scope 即可，scope_ref 不参与比较。
4. `implies` 传递闭包：授予集合对 implies 关系展开。
5. `all_of` / `any_of` / `none_of` 按上述语义合取。
6. `version` 条件独立判定（**按 `unknown_version_policy` 分支**，见下表）：
   - 版本确证且落在 `ranges` 任一分支内 → TRUE；
   - 版本确证且不在任何分支内 → FALSE（`n/a`，**但不是终态**：记录当时的版本证据 fact id，出现新的版本证据就复活重算）；
   - 版本 UNKNOWN（两段版本 / 带非数字后缀 / 多条证据冲突 / 只有单条低置信证据）或**完全没有版本证据**：
     - `unknown_version_policy: probe` → **视为满足**，候选打上 `version_unknown` 标记，意图里必须写明「版本未知，成功标准需自证」；
     - `unknown_version_policy: skip` → parked，并把「探版本」作为缺口交给 planner（**每资产每轮至多 1 条**，按资产合并去重）。

### 版本条件的三值语义（按策略分支）

| 版本证据状态 | `probe` 策略 | `skip` 策略 |
|---|---|---|
| 确证且落在区间内 | 满足 | 满足 |
| 确证且落在区间外 | `n/a`：记录证据 fact id，出现新的版本证据时复活 | 同左 |
| UNKNOWN（两段版本 / 非数字后缀 / 多条冲突 / 单条低置信） | 满足 + `version_unknown` 标记 | parked，注入「探版本」gap |
| 完全没有版本证据 | 满足 + `version_unknown` 标记 | parked，注入「探版本」gap |

### 判定是建议，不是门禁

挂起（parked）只影响**排序**，不否决任何原有路径。模型自己想到的利用路径永远不受知识包影响——这是「旁路增强」的核心含义。

不确定时的默认倾向是**偏向允许尝试并记录理由**。理由见 §7 的风险分析。

### 条件分两类：cap 条件与 version 条件

`requires` 里除 all_of/any_of/none_of 之外，还有一条独立的 `version` 条件。两者语义不同，判定结果也不同：

| 条件类型 | TRUE（满足） | FALSE（不满足） | UNKNOWN（信息不足） |
|---|---|---|---|
| **cap 条件**（能力前置） | 该能力被授予 → 继续 | **暂态**：挂起 parked，等其它能力凑齐后重算 | 缺前置 → 挂起 parked |
| **version 条件**（版本落在受影响区间） | 版本落入区间 → 该编号适用 | `n/a`：不排队，但**记录证据来源**，出现新的版本证据时复活重算 | 按 `unknown_version_policy`：`probe` → 满足并打 `version_unknown` 标记；`skip` → parked 并注入「探版本」gap |

关键差别在于 FALSE 的性质：

- cap 的 FALSE 是**暂时的**。`db.query_read` 今天没拿到，明天可能就有了——所以挂起，等条件变化后自动重新求值（这正是「凑齐攻击面再激活」）。
- version 的 FALSE **不排队但不是永久墓碑**。目标跑的是 2.1.220 而 CVE-2022-23221 只到 2.1.210，那这条 CVE 对这个目标**当前**不成立，所以不占候选队列；但它要记住「当时是依据哪条版本证据判的」，因为**版本提取会出错**：

  - 两段版本被补 0（`1.4` → `1.4.0` < `1.4.197`）；
  - `version_patterns` 抓到别的组件的版本号；
  - prerelease 后缀被剥离（`1.4.197.Final`）。

  一次误提取若直接永久排除，就是「假阴不可发现」的最坏形态——没人会知道漏了什么。所以 `n/a` 必须留证据引用并允许复活：只要出现新的版本证据（不同原文或不同 `source_fact_id`）就重算。

于是版本条件天然回答了「这个漏洞是不是真的适用于这台机器」。它不是一个能力（能力描述「具备什么」，版本条件描述「是什么版本」），而是与能力并列的一种**判定输入**。把它统一进 requires 表达式语言的好处是：调度器只需一套三值判定逻辑，cap 与 version 都返回 TRUE/FALSE/UNKNOWN。

### version 条件的 UNKNOWN 该做什么

版本未知时的处理**取决于 `unknown_version_policy`**（这正是这个字段存在的意义 —— `probe` 是「宁可多探一次」，`skip` 是「拿不到版本就不排」）：

**`probe`（默认）**：不阻塞排队。候选带 `version_unknown` 标记进入测试，由 `success_criteria` 独立把关。这样「版本区间写错」最多浪费一次探测，不会产生假漏洞报告，也不会让整个产品包因为拿不到版本而长期停在 parked。

```
候选 H2#sql_alias_exec
  version 条件: UNKNOWN（未拿到 H2 版本）
  → 仍然 armed，打 version_unknown 标记
  → 意图里写明「版本未知，成功标准需自证」
  → 同时仍把「探版本」作为缺口交给 planner（限流：每资产每轮至多 1 条）
  → worker 拿到版本 → fact 写入 → 重新求值 → 标记摘掉，TRUE 或 n/a 落定
```

**`skip`**：版本未知直接不排队，把「探版本」作为缺口交给 planner：

```
候选 H2#sql_alias_exec
  version 条件: UNKNOWN（未拿到 H2 版本）
  缺: 探明 H2 版本
  → planner situational 收到「缺探版本」，生成一个「指纹 H2 版本」的意图
  → worker 拿到版本 → fact 写入 → 重新求值 → TRUE 或 n/a 落定
```

**探版本 gap 限流**：按资产合并去重，每资产每轮至多 1 条 —— 否则同一产品的 18 个 entry 会各产出一条「探版本」，把 planner 的探索预算占满。

两条路径都靠 `success_criteria` 与 `report_finding` 兜底（见 §4）：版本区间写错最多浪费一次探测，不会产生假漏洞报告。

### 求值结果是纯函数，但判定输入可以换

求值算法（§5 五步）本身不含任何模型调用，它是纯代码。但**第 2 步「用 signals 判定这些 fact 授予的能力」是可以替换的**——这一步决定判定输入的质量。三种实现的取舍见下节。

---

## 5.5 判定实现：纯正则 / 纯 LLM / 混合

「signals 的正则能不能换成 LLM 来判？」——能，但不该全换。判定链的**求值**始终是纯代码（§5），可换的只是**第 2 步：把事实文本变成能力授予集**。

| 判定实现 | 漏判（措辞变体） | 误判（脑补／过宽） | 确定性与可审计 | 调用成本 | LLM 不可用时 |
|---|---|---|---|---|---|
| **纯正则 signals**（当前实现） | 高——worker 写的是自然语言自由文本，措辞穷举不完。`examples/walkthrough.md` 里 `sig_svc_jdbc_exposed` 第 1 轮就漏判了（「H2 1.4.200 暴露，9092 端口开放」不含「JDBC 端口」字样） | 中——正则过宽就会命中；否定式误命中只能靠 `exclude` 逐条列否定词，而否定词的空间是无穷的（「不可达」「未开放」「超时」「拒绝」「过滤」……漏一个就是误判） | **强**——纯数据，可 diff、可版本化、可回放、可审 | 近零 | 仍可用（唯一路径） |
| **纯 LLM 判定** | 低——语义理解是它的强项 | 中高——无证据约束时会脑补（报错里出现 `SELECT` 就判 `db.query_read` 成立） | 弱——同输入两次判定可能不同，要靠缓存才幂等；且判定依据是模型自己说的话，人无法复核 | 高——每条 fact 一次调用，fact 是几十到几百条量级 | **判定链直接断在 LLM 配额上** |
| **混合（推荐）** | 低——只有正则未命中的 fact 才走 LLM | 低——LLM 给出的断言必须带 `evidence_quote`，代码校验 quote ∈ fact 原文，不实即丢弃 | 中——缓存后同一 fact 永不重判，可复现；缓存键 = fact id + 模型 + 提示版本 | 中——只对「可能相关」的 fact 批量调用，且结果缓存 | **降级到正则，闭环不破** |

### 混合方案的具体形状

```
fact（自由文本）
  │
  ├─→ 正则快筛：signals.yaml 里所有 caps 规则按 cap 分组跑一遍
  │      命中 → 授予该 cap（带 evidence_required 校验）
  │      未命中 → 进 LLM 候选池
  │
  ├─→ LLM 抽取（批量，一次调多条 fact）：
  │      输出 [{cap, scope, evidence_quote, confidence}]
  │      断言必须带 evidence_quote
  │
  ├─→ 证据校验（纯代码）：
  │      quote ∈ fact.summary + detail + evidence ?
  │      否 → 丢弃该断言（脑补防线）
  │      是 → 授予该 cap
  │
  └─→ 授予集 → §5 的五步纯函数求值 → TRUE / FALSE / UNKNOWN
```

三条约束：

1. **LLM 只做抽取，不做判定。** 「这条事实是否授予 `db.query_read`」最终由代码判定，模型只是把散文切成结构化断言。判定链因此保持可复现。
2. **断言必须带证据。** 这是防脑补的关键——没有 `evidence_quote` 的断言一律丢弃。没有证据的断言本身就是模型的猜测。
3. **缓存优先。** 同一 fact 不重复调用。fact 是不可变节点，fact id + 模型标识 + 提示版本即可做缓存键，判定结果因此幂等。

### 为什么现在先不上 LLM

三个理由，按重要性排：

- **纯正则的漏判目前代价可控。** 漏判导致候选没被排队 → 该利用面不被自动测试 → 但旁路设计下，模型自己想到这条路径照样会测。漏判损失的是「自动化覆盖率」，不是「能不能测」。
- **误判的代价更大，但两者都能被 evidence 校验压住。** 误判导致候选被错误排队 → 浪费一轮探测。而 `success_criteria` 仍然把关，不会产生假漏洞报告。所以严重性是「浪费」而非「错误结论」。
- **引入 LLM 会把知识包从「零网络零外部依赖」变成「依赖 LLM 可用」。** 这与整个设计基线（§0、§6）冲突：知识包装上就要能用，LLM 配额耗尽时能力判定不能跟着断。

结论：**先把纯正则做完整，把「规则覆盖不到」的样本收集起来**（每条漏判都记一条），等样本攒够、看清真实的措辞分布，再决定要不要加 LLM 抽取层。加 LLM 是纯增量：正则命中的部分不受影响，只多一个兜底通道。

### 混合方案要改的东西

对现有结构影响很小：

- `signals.yaml` 增加可选的 `llm_hint` 字段（描述该能力容易用什么词描述，供 LLM 抽取时作提示），**可选**，缺省不影响。
- 新增 `agent/surface/llm.go`：批量抽取 + 缓存 + 证据校验。
- 求值器不变（§5 五步），只在第 2 步把「signals 判定」换成「signals 判定 ∪ LLM 抽取校验后结果」。
- 仍然零 DDL。LLM 调用复用 ARTEX 既有的 LLM 通道（`server/engine.go` 的 provider 链），失败即降级。

---

## 6. 目录位置与热更新

### 位置

复用 `SkillDir()` 的成熟模式（`config/config.go:132-154`）：

```
env ARTEX_KNOWLEDGE_DIR  >  config.json 的 knowledge_dir  >  BaseDir()/knowledge/vuln
```

这里的目录是**知识包根目录**（vuln 层本身），不是 `knowledge` 父目录：该目录下直接放着 `capabilities.yaml`、`signals.yaml` 与各产品目录，由 `surface.Load(dir)` 直接读取。指到父层会导致读取 `capabilities.yaml` 失败而整体静默失效。

**与 `SkillDir()` 的一处刻意差异：不调用 `MkdirAll`。** `SkillDir()` 会主动建目录，因为 skills 缺失意味着功能不可用。knowledge 缺失只意味着「没有增强」，所以保持缺失，让「未安装」和「装了但空」在日志里是同一件事。

### 热更新

用**签名轮询**，不引入 fsnotify 依赖：

- 每轮 planner 前扫描知识目录，算签名 = 所有文件的 `(相对路径, mtime, size)` 排序后的哈希。
- 签名与上次一致 → 复用已解析的 corpus。
- 签名变了 → 重新解析，只重解析变化的部分（整包重解析也可以，几十个文件的开销可以忽略）。

于是：改一个 playbook 的 YAML，下一轮规划立刻生效，不需要重启 ARTEX。

---

## 7. 能提升什么，不能提升什么

### 能提升

- **覆盖广度**：一个指纹确认能同时激活多条利用面，而不是只挑最著名的那条 CVE。
- **前置准确度**：版本区间能挡住过时的候选；前置条件能挡住明显跑不通的尝试。
- **链式利用的接续**：前期拿到的能力被显式记录，后期具备时能自动接上。

### 不能提升

- **渗透深度**：通用 Web 漏洞（逻辑缺陷、越权组合）、深度利用链、WAF 绕过、0day。0day 本质上是「已知集合之外的负资产」——知识包越完备，这个盲区越明显但越无法弥补。
- **模型自身的判断力**：playbook 的 `probe` 是步骤模板，执行中的临场判断仍在模型手里。

### 最大风险：前置误判导致假阴

- 假阳（把不该试的当候选）→ 人工能过滤，代价是时间和流量。
- 假阴（该试的没试）→ **直接消失**，没人会知道漏了什么。

所以判定只做建议不做门禁，且不确定时偏向允许尝试。

---

## 8. 校验

```bash
python3 knowledge/vuln/validate.py --dir knowledge/vuln
```

**判定口径的唯一定义在 `CHECKS.md`** —— 校验器实现它、signals/playbooks 数据按它写、SKILL 按它教 AI 写，三者必须一致。口径变更先改 `CHECKS.md`，再改实现与数据。

`--strict` 把 warn 升级为 error。退出码：0 = 全通过；1 = 有错误（strict 时有警告也算）；2 = 用法/环境问题。

### 既有 13 项（编号与语义不变）

1. capabilities.yaml 自身的引用完整性（implies 指向存在的 id）
2. implies 无环
3. 能力 id 格式合法（`domain.lowercase`）
4. scopes 取值合法
5. playbook 中引用的每个 cap 都存在于词表
6. playbook 的 clause scope 必须在被引用能力的 scopes 内
7. grants 里的 cap/scope 同样校验
8. entry id 在产品内唯一、surface 取值合法
9. `requires.version` 必须存在（product + 非空 ranges），每条 range 可解析；entry 级 `affected_versions` 若存在则告警「已废弃」
10. **signals.yaml**：引用的 cap 存在、scope 合法、match/exclude 正则可编译
11. **signals.yaml**：techs 的 grants 同样校验
12. **`<产品>/vulns.jsonl`**：每行合法 JSON、必填字段齐、affected_versions 可解析、CVE 不重复登记
13. **交叉引用**：vulns 里的 `playbook_entry`（字符串或字符串数组）若非空，必须在对应产品的 playbook 里存在；playbook entry 引用的每个 CVE 必须在 vulns 里登记，且 product 一致；该 CVE 的 `affected_versions` 与 entry 的 `requires.version.ranges` 必须**有交集**——没交集说明区间写错，或这个 CVE 根本不属于这个利用面

第 13 项里的「区间交集」是这套校验里最有价值的一条：它把「CVE 挂错利用面」这种人工维护错误变成机器可发现的错误。早期样例里 `sql_alias_exec` 挂着 CVE-2022-45868（H2 Console 口令问题）就是这么被抓出来的。

### 新增 8 项（14–21）

| 编号 | 检查 | 级别 | 数据来源 |
|---|---|---|---|
| 14 | 每条能力至少有一个授予来源（signals 规则或任一 entry.grants） | error | capabilities × (signals ∪ playbooks) |
| 15 | entry 的 requires 前置悬空（无任何来源）或**直接**循环（唯一来源是自身 grants） | error | playbooks × signals × playbooks |
| 16 | signals 每条 `caps[]` 规则必须有非空 `exclude` | error | signals |
| 17 | 否定守卫覆盖：`match` 含触发词时 `exclude` 必须覆盖对应否定词 | warn | signals |
| 18 | `techs[].version_patterns` 只能产出两段版本 | warn | signals |
| 19 | `entry.grants` 每条能力需在 probe / success_criteria / detect 文本里有支撑词 | error | playbooks |
| 20 | 区间问题：20a 同 entry 内区间重叠 error；20b 同 product 在 vulns 混用 `<X` 与 `<=X` warn；20c 同 product 多 entry 区间重叠 warn；非数字后缀 warn | error / warn | playbooks × vulns |
| 21 | `probe_group` 引用必须存在 | error | playbooks |

### 分层布局新增 5 项（22–26）

| 编号 | 检查 | 级别 | 数据来源 |
|---|---|---|---|
| 22 | 覆盖声明缺失：产品覆盖文件里的 id 必须在 `overrides` 里声明 | error | 分层包 × 覆盖文件 |
| 23 | 覆盖影响面：被覆盖能力的影响面含声明方以外的产品时必须放行（`allow_cross_product: true` + 非空 `reason`） | error | 分层包 × 有效词表 |
| 24 | 私有能力跨产品引用：产品私有能力只能被声明它的产品引用 | error | 分层包 × 有效词表 |
| 25 | 产品身份唯一口径：`<产品>/playbook.yaml` 的 `product` 字段必须与目录名完全一致（大小写敏感） | error | 分层包 × 目录名 |
| 26 | entry 证据字段（`sources`）：至少 1 条来源；每条的 `url` 非空、`kind` 在 `vendor_advisory`/`cve_db`/`blog`/`poc_repo` 之内、`fetched_at` 可解析为 ISO8601 | error / warn | 分层包 × `entries[].sources` |

22–24 只在分层布局下跑，25、26 同理（老布局无目录名可比、输出需逐字节不变）。详见 `CHECKS.md` §11–§15。

**26 的迁移期口径**：entry **完全没写 `sources` 键**只告警（待补证据），**写了但不合法**才报错。
存量基线包的 entry 还没有 `sources` 这个字段（Go 侧这一轮才加），判错等于用一条新检查否掉全部
存量数据。缺 `verified: true` 的来源同样只告警（待核）—— 证据在、只是还没人工核对过。
计数键 `missing_evidence`（每条 entry 记一次）。

**14 抓的是「死词表」**：能力词表里躺着一批永远不会被授予的能力，它们让 `requires` 永远判不满足，也让词表看起来比实际能力面大。

**15 的能力边界（重要）**：只能抓**直接循环** —— 某能力的唯一授予来源是某个 entry 的 grants，而该 entry 的 requires 又引用这个能力。像 `bladex_jwt_signkey_forge` 要求 `auth.jwt_sign_key` 这种**语义循环**（该能力其实有 signal 来源，按规则不算循环，但业务上仍是死锁）机器检不出来，只能靠 SKILL 的禁止清单约束。校验器在循环计数为 0 时会打印这条提示，避免「零错误」被误读成「没有循环前置」。详见 `CHECKS.md` §2。

**19 是「过度授予」的主闸门**：`grants` 授了 probe 根本没验证过的能力，会让下游把没拿到的东西当成拿到了。关键词表见 `CHECKS.md` §6（逐字定义，不要自行增删）。

**20 的开闭区间语义**：`<X` 是**开**上界（不含 X），`<=X` 是**闭**上界（含 X），`>X` 开下界，`>=X` 闭下界，`=X` 闭单点。重叠判定必须区分开闭 —— 否则边界版本（如正好 `2.0.206`）会被算进交集。带非数字后缀的区间（`>=1.4.197.Final`）不参与重叠判定，单独告警。

### 校验器查不出的东西

- **正则的语义问题**：折行引入的字面空格、措辞覆盖不足、误命中否定句。这类问题只能靠样本句自测，规矩见 §2 判定原则第 7 条。
- **语义循环前置**：见上面第 15 项的能力边界。

新增产品后跑一次，避免「引用了不存在的 cap」这种到运行时才发现的错误。

---

## 9. 扩展这个知识包的顺序

1. **认产品** → 在 `signals.yaml` 的 `techs` 里加指纹规则（name_patterns / version_patterns）。
2. **认能力** → 在 `signals.yaml` 的 `caps` 里加判定规则；如果词表里没有对应能力，先在 `capabilities.yaml` 加。
3. **写利用面** → 在包根建 `<产品>/` 目录，里面放 `playbook.yaml`，每个利用面一个 entry（目录名 == `product` 字段值）。
4. **登记漏洞** → 在同一个 `<产品>/` 目录里建 `vulns.jsonl`，追加该产品的 CVE 记录，`playbook_entry` 指向 entry id；还没写利用面的先填 `null`；一个 CVE 对应多条利用面时写成字符串数组。
5. **校验** → `python3 knowledge/vuln/validate.py --dir knowledge/vuln`。

五步都是纯数据操作，不碰代码。**让 AI 写知识包时用 `skills/vuln-knowledge-authoring/SKILL.md`** —— 它把上面这些规矩写成硬约束（含机器查不出的语义坑），避免「校验能过但落不了能力」。
