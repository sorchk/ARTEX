---
name: vuln-knowledge-authoring
description: 编写或修改 ARTEX 漏洞知识包（knowledge/vuln/ 下的 capabilities.yaml、signals.yaml、<产品>/playbook.yaml、<产品>/vulns.jsonl）时加载。约束写出的知识包既过服务端校验（零 error），又真能在渗透测试中「落能力」——覆盖能力词表纪律、signals 正则与否定守卫、playbook 前置与 grants 闭环、entry 证据来源、版本线串位等查不出的语义坑。用户要求加产品/漏洞知识、写利用面、补 signals 规则、登记 CVE、扩充能力词表时使用。
whenToUse: 需要改动 knowledge/vuln/ 下任何数据文件时；需要新增产品指纹（techs）、判定信号（caps）、利用面（playbook entry）、漏洞快照（jsonl）时；排查知识包「校验能过但落不了能力」时。
---

# 漏洞知识包编写规范（vuln-knowledge-authoring）

面向 ARTEX 的 `knowledge/vuln/` 知识包。它是**纯数据**：能力词表 + 判定信号 + 利用面 playbook + 漏洞快照，
由 `validate.py` 校验（技能内带只读副本，规范源在 `knowledge/vuln/validate.py`，见 §0.1）。引擎在渗透测试中用「产品版本 + 已观测事实」算出能力集，
再由能力集决定**哪些利用面可打**。

## 分工原则：校验器管机器可查的错，SKILL 管机器查不出的语义坑

| 谁 | 管什么 |
|---|---|
| `validate.py`（+ `CHECKS.md` 定义的 14–30 项） | 引用完整性、id 格式、区间交集、`exclude` 必填、`grants` 有 probe 支撑、区间风格混用、`probe_group` 失效 |
| 本 SKILL | 正则折行引入字面空格、否定式误判、循环前置、`expect` 是否真的可观测、`grants` 是否过度授予、两条版本线是否串位 |

**校验通过 ≠ 能用。** 一个过了 `--strict` 的知识包仍可能因为 `match` 写成折叠标量而永不命中、
因为 `requires` 是循环前置而永远 parked。因此写完之后必须做 §7 的「正则在真实措辞上自测」。

校验项编号以 `knowledge/vuln/CHECKS.md` 为**唯一定义**。本 SKILL 引用检查编号时与 CHECKS.md 严格一致；
口径若要改，先改 CHECKS.md，再改实现与数据。

本技能目录内带了两份**只读副本**（见 §0.1）：`references/CHECKS.md` 与 `scripts/validate.py`，
它们是规范源的逐字节快照，存在的唯一目的是让本技能能脱离 ARTEX 源码树单独分发。
副本**不参与口径定义**——两份不一致时，一律以规范源 `knowledge/vuln/` 下的同名文件为准。

---

## 0. 边界（硬约束）

1. **只写知识包数据。** 允许改动的文件仅限：
   - `knowledge/vuln/capabilities.yaml`（根层基线词表）
   - `knowledge/vuln/signals.yaml`（根层基线判定规则）
   - `knowledge/vuln/<产品>/playbook.yaml`（该产品的利用面清单）
   - `knowledge/vuln/<产品>/vulns.jsonl`（该产品的已知漏洞快照）
   - `knowledge/vuln/<产品>/capabilities.yaml`（该产品对根层基线词表的覆盖，**可选**）
   - `knowledge/vuln/<产品>/signals.yaml`（该产品对根层基线判定规则的覆盖，**可选**）

   `<产品>` 是产品目录名，**必须等于 playbook 里的 `product` 字段值**（大小写敏感，不归一化）。
   加载器用目录名当产品键，两者不一致会让利用面归属与覆盖文件查找错位；
   而且**不一致会被直接拒绝**：Go 加载器记一条 `product_load_failed` 并跳过整个产品包，
   Python 校验器报 ERROR「product 字段 … 与产品目录名 … 不一致」。两边口径一致，不许蒙混。

   其余一律不动：**Go 代码**（`agent/`、`server/` 等）、`knowledge/vuln/validate.py`、
   `knowledge/vuln/CHECKS.md`、`knowledge/vuln/README.md`、`knowledge/vuln/DESIGN*.md`、
   数据库 schema（`db/schema.sql`）、以及其它并行流正在改的其它知识包文件。
   需要改校验器语义时，**只写进报告交给维护者**，不要自己改 `validate.py` 让校验通过。

   **目录布局**：知识包是**分层布局**——根层放基线 `capabilities.yaml` / `signals.yaml`，
   每个产品一个目录 `<产品>/`，目录里放 `playbook.yaml`（必需）、`vulns.jsonl`（可选）、
   `capabilities.yaml` / `signals.yaml`（覆盖，可选）。
   **不要**在包根下新建 `playbooks/` 或 `vulns/` 这两个老布局容器目录——
   它们是迁移前的残留，加载器会跳过它们，里面写的东西**既不加载也不报错**（静默丢失）。
   老布局（`playbooks/*.yaml` + `vulns/*.jsonl`）只作为兼容读取路径存在，新增数据一律用分层布局。

   **本技能目录里的两份副本同样是只读的**：`skills/vuln-knowledge-authoring/scripts/validate.py`
   与 `skills/vuln-knowledge-authoring/references/CHECKS.md`。它们由 `scripts/sync_pack.sh`
   从规范源同步，**禁止手改**。要改口径或改实现 → 先改规范源 → 再跑
   `bash skills/vuln-knowledge-authoring/scripts/sync_pack.sh` 刷新副本。

2. **不确定的事实标 TODO，绝不编造。**
   - 不确定某个 CVE 号 → 不写编号。利用面照写，`cves: []`，`summary` 里写「产品特性被误用，无对应 CVE」。
   - 不确定版本区间 → 写进交付说明的「不确定项」清单，不要猜一个区间糊过去。
   - 不确定某能力是否已被授予 → 写成 `requires` 的前置，不要直接写进 `grants`。
   - CVE 号只允许来自 NVD / 厂商公告原文，写进 `refs`。**不许自造 CVE 号、不许套用相似编号。**

3. **禁止把密钥 / 凭据值写进知识包。** 知识包会被下发到每个 worker，是通用知识，不是本次任务的战果。
   - `signals.yaml` 的 `match` 里不得出现任何真实口令、token、cookie、私钥、API key 字面量。
   - `<产品>/playbook.yaml` 的 `probe[].action`、`evidence_template` 里一律用占位符：
     `<attacker_host>`、`<port>`、`<UNIQUE_MARKER>`、`<target_ip>`、`<version_or_unknown>`。
   - `evidence_template` 描述**证据长什么样**，不描述**这次拿到了什么值**。
   - 唯一例外是「判定密钥材料是否存在」这类信号的正则（如 `-----BEGIN ... PRIVATE KEY-----`）——
     它匹配的是**格式**，不是密钥值。

4. **不要把本次任务的目标写进知识包。** 知识包写通用规则与通用利用面；
   具体目标的 IP、端口、路径、版本写在 fact / finding 里，不写在知识包里。

5. **本 agent 没有 Bash，不能执行任何命令。** 不能跑 `python3`、不能跑 `bash`、
   不能 cat/grep、不能自己起进程。因此：
   - **写**只走 `knowledge_draft_write`（只能写 `<PACK_ROOT>/.drafts/<产品>/` 下的
     `playbook.yaml` / `vulns.jsonl` / `capabilities.yaml` / `signals.yaml`）；
   - **读基线**只走 `knowledge_pack_read`；
   - **看草稿**只走 `knowledge_draft_list`；
   - **校验**只走服务端接口 `POST /api/knowledge/drafts/{id}/validate`。
   - `scripts/validate_pack.sh` / `scripts/sync_pack.sh` 是**给人用**的脚本（离线环境、
     维护者刷新副本时用），**不是**本 agent 的工具；不要在回答里建议用户去跑它们来替代
     服务端校验，也不要假装自己跑过。

---

## 0.1 依赖与定位（技能自带副本，但知识包数据不在技能里）

```
skills/vuln-knowledge-authoring/
├── SKILL.md                 # 本文件
├── references/CHECKS.md     # ← knowledge/vuln/CHECKS.md  的只读副本（口径）
├── scripts/validate.py      # ← knowledge/vuln/validate.py 的只读副本（实现）
├── scripts/pack_root.sh     # 知识包根目录解析（与 config.KnowledgeDir() 同序）
├── scripts/validate_pack.sh # 人工/离线兜底：优先服务端接口，回退跑副本（显式传 --dir/--base）
└── scripts/sync_pack.sh     # 维护者工具：规范源 → 副本（--check 只查漂移不写入）
```

**副本 vs 规范源**

- 副本存在的唯一目的：让本技能可单独分发（zip 上传、部署版 ARTEX）。
- 口径的唯一定义仍是 `<PACK_ROOT>/CHECKS.md`；实现的唯一定义仍是 `<PACK_ROOT>/validate.py`。
- 副本必须与规范源**逐字节一致**；不一致时以规范源为准，并跑 `scripts/sync_pack.sh` 刷新。
- 副本**不含任何知识包数据**（capabilities / signals / playbooks / vulns 都在 PACK_ROOT 里）。
  副本只是校验器：它能校验**任何一个**内容合规的知识包，不只是规范源那一份。
- 本 SKILL 正文里说的「`CHECKS.md` §N」= `references/CHECKS.md`（副本）= `knowledge/vuln/CHECKS.md`（规范源），
  两份内容一致；写报告时引用编号即可，不必写路径。

**知识包根目录 `<PACK_ROOT>` 的解析顺序**（与 `config/config.go` 的 `KnowledgeDir()` 一致）：

1. 环境变量 `ARTEX_KNOWLEDGE_DIR`
2. `config.json` 的 `knowledge_dir` 字段
3. `<BaseDir>/knowledge/vuln`（BaseDir = 二进制/项目根，即技能目录的上两级）

**校验（服务端接口 —— 本 agent 唯一可用的校验方式）**：

```
POST /api/knowledge/drafts/{id}/validate
```

服务端在**知识包自己的目录**里跑校验器，且只认规范源 `<PACK_ROOT>/validate.py` 这一个位置——
技能目录里那份校验器**不参与**服务端校验——把 errors / warnings 回传给你：

- **零 error** → 可以交给用户采纳；
- **有 error** → 按 `CHECKS.md` 的口径**改数据**，再请求一次校验；
- **warning** → 逐条读一遍：要么补数据，要么在交付说明里解释为什么可以接受。
  **不要**为了压 warning 数字去改数据（`CHECKS.md` §0 有明确告诫）。

请求校验时的草稿 id 用 `knowledge_draft_list` 拿到的那个 id。

**离线 / 人工兜底**（给有 shell 权限的人用，**不是**本 agent 的流程）：

```
bash "${SKILL_DIR}/scripts/validate_pack.sh"
```

该脚本优先调服务端接口；拿不到 JWT / 接口未就绪时回退到
`python3 <PACK_ROOT>/validate.py --dir <draft> --base <PACK_ROOT> --strict`。
`--strict` 只属于这条**离线**路径 —— 走服务端接口时不要操心它。
`${SKILL_DIR}` 由 harness 在注入技能时展开成技能目录的绝对路径；只有这个脚本
在 `<PACK_ROOT>/validate.py` 缺失时会退到技能内的只读副本，服务端没有这层兜底。

**知识包没装时**：脚本 exit=2 并打印处理方式。此时**停止并报告**，不要猜路径、不要改校验器、
不要从别处拷一份数据来凑。

---

## 0.2 分层布局速查（写之前先对一遍目录）

知识包是**分层布局**：根层是**基线**，每个产品一个**产品目录**。

```
knowledge/vuln/
├── capabilities.yaml          # 根层基线：能力词表
├── signals.yaml               # 根层基线：判定规则
├── <产品>/
│   ├── playbook.yaml          # 必需：该产品的利用面清单
│   ├── vulns.jsonl            # 可选：该产品的已知漏洞快照
│   ├── capabilities.yaml      # 可选：覆盖根层基线能力词表
│   └── signals.yaml           # 可选：覆盖根层基线判定规则
├── tests/                     # 包根允许存在的非产品容器目录（加载器白名单跳过）
├── examples/
└── __pycache__/               # 同上
```

**五条硬纪律**：

1. **目录名 == playbook 的 `product` 字段值**（大小写敏感，不归一化）。加载器拿目录名当产品键，
   两者不一致会让利用面归属与覆盖文件查找错位；**不一致会被拒绝**（加载器记
   `product_load_failed` 跳过整个产品包，校验器报 ERROR），不许靠「反正能加载」蒙混。
2. **产品目录里 `playbook.yaml` 必需**；`vulns.jsonl` 缺失＝该产品没有 CVE，不是错误。
3. **不要新建 `playbooks/`、`vulns/`**（老布局容器）。加载器按白名单跳过它们，
   里面写的东西**既不加载也不报错** —— 静默丢失。
4. **产品目录里的 `capabilities.yaml` / `signals.yaml` 是「覆盖」，不是「另起一套」**：
   文件里出现的条目替换基线里的同 id 条目；基线里没有的 id = 该产品的**私有能力**；
   文件里没提到的基线能力**照常继承**。覆盖必须声明（校验项 22–24，见 `CHECKS.md` §11–13）。
5. **每条利用面都要有证据来源（校验项 26，见 `CHECKS.md` §15）**：
   `entries[].sources` 至少 1 条，每条含非空 `url`、合法 `kind`、ISO8601 的 `fetched_at`；
   `verified: true` 表示**人工核对过原文**，没核对就写 `false`（只告警）。

**覆盖声明的最小写法**：

```yaml
# knowledge/vuln/<产品>/capabilities.yaml
version: 1
overrides:
  - id: exec.cmd          # 必须与下面被改的条目 id 一致
    reason: 本产品的 exec.cmd 判定依据不同（无 shell 回显）
    # 影响面里有别的产品时，还必须加：
    # allow_cross_product: true
capabilities:
  - id: exec.cmd          # 与基线不同的完整定义
    ...
```

- 改了基线条目却**没在 `overrides` 里声明** → 校验项 22 报错，该产品包被拒绝。
- 声明了 `reason` 为空 → 视同没声明。
- 被覆盖的能力**别的产品也在引用** → 必须加 `allow_cross_product: true` + 非空 `reason`（校验项 23）。
- 覆盖文件里**基线没有的 id** = 私有能力，只能被本产品引用（校验项 24）。

**「逐字段相同」不算漂移**：只调整 `scopes` / `implies` 的顺序不算改语义，不需要声明。
完整的六状态判定口径见 `CHECKS.md` §11（覆盖声明缺失）、§12（覆盖影响面）、§13（私有能力跨产品引用）。

---

## 1. 写作流程（六步，工具驱动 —— 本 agent 没有 Bash）

**先说清楚前提**：**本 agent 没有 Bash，不能执行任何命令** —— 不能跑 `python3`、不能跑
`bash`、不能 cat/grep、不能自己起进程。所有落盘与校验都只能走**工具**：

| 用途 | 工具 | 说明 |
|---|---|---|
| 读基线词表 | `knowledge_pack_read` | 读 `capabilities.yaml` / `signals.yaml` 等基线内容，用来对齐 id、scope、已有能力 |
| 写草稿 | `knowledge_draft_write` | **唯一**的写入口；只能写 `<PACK_ROOT>/.drafts/<产品>/` 下的 `playbook.yaml` / `vulns.jsonl` / `capabilities.yaml` / `signals.yaml` |
| 看草稿 | `knowledge_draft_list` | 列出当前草稿（哪些产品、哪些文件、行数），确认上一轮写进去了 |
| 请求校验 | `POST /api/knowledge/drafts/{id}/validate` | 让服务端跑校验器并回传 errors / warnings |

顺序即依赖。跳步的典型症状是「校验报引用了不存在的 id」。

| 步 | 动作 | 用什么 | 落在哪个文件 | 完成标志 |
|---|---|---|---|---|
| 1 | **读基线**：看清现有能力 id、scope、已有 signals 规则 | `knowledge_pack_read` | —（只读） | 知道新能力该叫什么、挂在哪个 scope |
| 2 | **认产品与能力**：产品指纹、版本提取规则、新能力登记 | `knowledge_draft_write` | `.drafts/<产品>/signals.yaml`、`.drafts/<产品>/capabilities.yaml` | `name_patterns` 能认出该产品；`version_patterns` 能提取**三段**版本；每条新能力都有 `granted_by` |
| 3 | **写利用面**：可打的面、前置、探测步骤、授予什么、**证据来源** | `knowledge_draft_write` | `.drafts/<产品>/playbook.yaml` | `requires` 全部可获得、无循环；`grants` 每条都有 probe 支撑；每条 entry 都有 `sources` |
| 4 | **登记漏洞**：CVE 与版本区间的归属 | `knowledge_draft_write` | `.drafts/<产品>/vulns.jsonl` | 每行一个 CVE 对象；`affected_versions` 与 entry 区间有交集 |
| 5 | **请求校验** | `POST /api/knowledge/drafts/{id}/validate` | — | 服务端回传 **零 error**；有 error 就按 `CHECKS.md` 修**数据**再重新校验 |
| 6 | **用户采纳** | 用户操作 | 从草稿落到 `<产品>/` | 由用户决定采纳哪份草稿；**不要**自行把草稿搬进知识包 |

**流程的两条硬要求**（不管流程怎么变，这两条不变）：

1. **证据必须带来源 URL 与检索日期**。每条利用面都要在 `sources` 里写出**打开过的**来源原文地址
   （`url`）与**检索日期**（`fetched_at`）；核对过原文才写 `verified: true`。
   只有 URL 没有日期，等于没人能复核这条利用面是从哪来的（校验项 26，见 §4.1.1）。
2. **引用 CVE 必须核对编号，不得编造**。CVE 号只能来自 NVD / 厂商公告原文；
   **不许自造编号、不许套用相似编号、不许凭记忆写**。不确定就不写编号
   （`cves: []`，`summary` 里写明「产品特性被误用，无对应 CVE」），并在交付说明的
   「不确定项」里列出来。

顺序理由：

- **1 在 2 之前**：先知道词表里已有什么，才知道新能力该叫什么、能不能复用已有 cap。
- **2 在 3 之前**：先写 playbook 再补词表，会引用到词表里不存在的能力 id。
- **4 在 5 之前**：交叉引用检查要求 `entry.cves` 已在 jsonl 登记、且 `jsonl.playbook_entry` 指向存在的 entry。
- **5 在 6 之前**：校验不通过的东西不许进知识包。

**可以并行做的是同一产品内的多条 entry**；但同一文件内先写 `requires`/`probe`/`grants`/`sources`，再补 `evidence_template`/`references`。

**关于草稿目录**：草稿写在 `<PACK_ROOT>/.drafts/<产品>/` 下（点开头的目录永远是草稿区，不是产品目录）。
`knowledge_draft_write` 只接受这四个文件名；写别的东西会被工具拒绝 —— 这是有意的护栏，
不是限制你的表达力。

**关于校验失败**：服务端校验会把 error / warning 回传给你。**改数据，不要改校验器**：
口径在 `CHECKS.md` 里，改口径是维护者的活。

---

## 2. 能力词表纪律（capabilities.yaml）

### 2.1 id 稳定、只增不改语义

- id 格式：`^[a-z][a-z0-9]*\.[a-z0-9_]+$`，域前缀表示能力域：
  `net.`（网络可达/出网）、`svc.`（服务形态）、`auth.`（身份态）、`info.`（信息获取）、
  `input.`（可控输入点）、`db.`（数据库能力）、`file.`（文件能力）、`exec.`（执行能力）、`crypto.`（密码学）。
- **id 一旦发布就是稳定标识**：历史 fact 里的 `caps` 字段会引用它。语义要改，就**新增一个 id**，
  老 id 加 `deprecated: true` 并**保留条目**（删除会让历史事实失去参照）。
- 语义微调（例：把「能写文件」改成「能写任意路径」）属于**改语义**，也要新 id。

### 2.2 原子性

一个能力 = 一种「手上的手段」。

- 正例：`db.exec_cmd`、`input.expression`、`exec.cmd`、`svc.admin_console`
- 反例（不要这样写）：`h2_rce`、`struts2_ssti`、`log4j_jndi` —— 这些是**利用面（playbook entry）**，不是能力。
- 能力 id 里**不许出现产品名或漏洞名**。产品差异走 `<产品>/playbook.yaml` 的 `requires` 表达。

### 2.3 每条新能力必须能回答「怎么被一条事实证实」

`granted_by` 写的是**判定依据**（看到什么才算拿到了这个能力），不是推测路径。

- ✅ `granted_by: "对该 URL 发起请求拿到 HTTP 状态码与响应体"`
- ❌ `granted_by: "可能有 Web 服务"` —— 无法被一条事实证伪。

同时必须写全：

| 字段 | 纪律 |
|---|---|
| `name` | 中文名，面向人 |
| `category` | 能力域，与 id 前缀一致 |
| `scopes` | 该能力**可能**被授予的作用域子集：`asset` / `host` / `network` / `origin`。写全了，后面 `grants` 才能用对作用域 |
| `implies` | 同作用域内的**严格更强**手段；没有就 `[]` |
| `granted_by` | 见上，必填 |
| `grants` | 「常见来源提示」，写给 planner 看；**不是**判定依据 |
| `negative` | 缺失/受限型能力（如 `net.no_egress`）置 `true`，用 `none_of` 判定 |

### 2.4 `implies` 的严格包含判据

写 `A implies B` 之前，逐条确认：

1. **同作用域**：B 的作用域集合必须与 A 一致。跨作用域不写 implies（A@host 不蕴含 A@asset）。
2. **严格包含**：A 的**每一条**授予路径都必须蕴含 B。反例：`svc.admin_console implies net.http_service` 成立
   （能访问控制台必然有 HTTP 响应）；但 `exec.cmd implies db.query_read` 不成立（反了，也不是包含）。
3. **不写等价**：A 与 B 等价时只写一个 id。
4. **不写「常常一起」**：出现概率不是包含关系。蕴含在求值时闭包展开，写错会整片授予。

### 2.5 能力不能是死词表（校验项 14）

**每条能力至少有一个授予来源**，二选一：

- `signals.yaml` 的 `caps[]` 里存在一条规则，其 `cap` 等于该 id；**或**
- 任一 playbook entry 的 `grants[]` 里出现该 id。

没有来源的能力 = 死词表能力：它让 `requires` 永远判不满足，也让词表看起来比实际能力面大。

- 新加的能力如果**暂时**既没有 signals 规则也没有任何 entry 授予它 → **不要写进词表**，
  等有来源了再写。宁可词表小，不要死词表。
- 反过来，词表里已有的能力若确实拿不到，补一条 signals 规则或补一个 entry 的 `grants`；
  实在拿不到且不再使用，就 `deprecated: true`。

---

## 3. signals 纪律（signals.yaml）

`signals.yaml` 是**判定规则**（动词），`capabilities.yaml` 是**词表**（名词）。分开的理由：
换一批正则（适配不同任务措辞）不必碰词表，词表也能被不同来源复用。

### 3.1 `match` / `exclude` 必须单行（校验器查不出的坑）

**禁止使用 YAML 折叠标量 `>-` / `>` 写正则。** YAML 会把源码里的换行折成**一个字面空格**，
而这个空格会原样进正则，导致本该命中的事实**全部落空**（校验器只查正则语法，查不出这类语义坑）。

```yaml
# ✅ 正确：单行 + 引号包裹
match: '(?i)(端口\s*[0-9]+\s*(开放|open|可连接))'
exclude: '(?i)(关闭|拒绝|filtered|timeout|超时|不可达|未开放)'

# ❌ 错误：折叠标量把换行折成字面空格
match: >-
  (?i)(端口\s*[0-9]+\s*
  (开放|open))
```

`note` 字段**可以**用 `>-`（它是说明文字，不参与匹配）。

### 3.2 `exclude` 必填（校验项 16）

每条 `caps[]` 规则都必须有**非空** `exclude`。理由：`record_fact` 的提示词明确要求 worker
把「端口关闭 / 参数不可注入 / 未发现登录入口」这类**否定结论也写成 observed 事实**，
否定句是常态输入。只写 `match` 不写 `exclude`，否定句会直接误授能力。

### 3.3 exclude 只写明确否定词

- ✅ 该写的：`未` / `不` / `无法` / `不可` / `没能` / `未发现` / `被拒绝` / `超时` / `关闭` / `被过滤`
- ❌ 不该写的：`失败` 这类宽泛词 —— 「SQL 执行成功但后续某步失败」会被整个排除掉。

### 3.4 否定守卫：`match` 触发词 ↔ `exclude` 必须覆盖的否定词（校验项 17）

`match` 里出现下列词时，`exclude` 必须覆盖对应的否定词（CHECKS.md §4 的映射表，原样照抄）：

| 触发词 | `exclude` 必须覆盖的否定词之一 |
|---|---|
| 可访问 | 未 / 不 / 无法 / 不可 |
| 收到 | 未 / 不 / 没 / 无 |
| 成功 | 未 / 不 / 没 / 无 |
| 下载到 | 未 / 不 / 没 / 无法 / 未能 |
| 读到 | 未 / 不 / 没 / 无法 / 未能 |
| 拿到 | 未 / 不 / 没 / 无法 / 未能 |

实现上 exclude 里出现该行任一否定词即可（子串匹配，不要求紧邻）。校验项 17 是 **warn**，
但它挡的是「误授 `net.outbound_http` → log4j RCE 假 armed」这类 P0 事故，按 warn 也要清零。

### 3.5 exclude 不得自伤（共享子串）

`exclude` 的每个分支**不得与 `match` 的正向分支共享子串**。踩过的坑：

- `match` 含「无需登录」，`exclude` 写「需登录」 → 正向句「无需登录」被自己的 exclude 否决。
- `match` 含 `FILE_READ\s*读到`，`exclude` 写 `FILE_READ\s*(未|不|无法)?\s*(读到|失败)` → 同样自伤。

规则：**exclude 分支若包含 match 的正向词，必须带否定/相反标记前缀**（`未` / `不` / `无` / `被` / `失败` / `关闭` / `超时`），
否则删掉该分支。改完必须拿正向句自测，确认 exclude 不误伤。

### 3.6 分句边界与否定守卫的作用域

否定守卫在代码里按「**分句内、命中词前 12 字符窗口**」实现（DESIGN-v2 §2.1）。因此：

- `exclude` 必须与正向词**同一分句内可相邻**。跨分句的 exclude 挡不住也误伤不到，属于无效声明。
- `match` 里的无界 `.*` 会被分句边界截断，**不能**用来跨分句串联两段语义。
  有界写法：`[^，。；\n]{0,40}`。
- 命中词前 12 字符窗口之外出现的否定词挡不住 —— 所以否定词要**贴着**正向词写。

### 3.7 正则方言与其它字段

- 方言是 **Go RE2**：无反向引用、无环视（`(?=)` / `(?!)` / `(?<=)`）。校验器会查语法，但语义坑要自己负责。
- `evidence_required` **默认 true**。只有当这条能力**确定**能从不含证据的文字里判定时才置 false；
  置 true 时 `fields` 必须含 `evidence`，否则规则永远不可能满足。
- `fields` 只能取 `summary` / `detail` / `evidence`。**默认不要写 `fields`**（默认全字段匹配），
  只在「这条信号必须来自证据字段」时才收紧。
- `cap` 必须存在于 `capabilities.yaml`；`scope` 必须在该能力的 `scopes` 里。
- `techs[].version_patterns` 的捕获组**必须三段** `(\d+\.\d+\.\d+)`（校验项 18）。
  写成 `(\d+\.\d+(?:\.\d+)?)` 这类「第三段可选」会让两段版本被补 0（`1.4` → `1.4.0`），
  与 `>=1.4.197` 比较后得出「不在区间内」的**假阴性**，而版本判否是终态排除 —— 一次误提取就永久丢面。
- `techs[].name_patterns` 不要写得太宽。「宽到能认出别人」会让 `product` 认错，
  然后把版本区间套到不相干的产品上。

### 3.8 每条规则写完必须做「真实措辞自测」

拿 3~5 句**真实任务里会出现的措辞**（正向句 + 否定句）跑一遍 `re.search`：

```python
import re
match   = r'(?i)(控制台|console|管理后台)\s*(路径)?\s*(可访问|未授权|无需登录|无需鉴权)'
exclude = r'(?i)(不\s*可访问|无法\s*访问|未能\s*访问|不可达|未\s*开放|不存在|访问\s*(被)?(拒绝|失败)|需要\s*(登录|鉴权)|返回\s*(401|403))'

pos = ['管理后台 /h2-console 可访问，无需登录', 'console 路径未授权访问，返回了控制台页面']
neg = ['控制台不可访问', '管理后台无法访问，返回 401', '后台需要登录，访问被拒绝']

assert all(re.search(match, s) for s in pos), '正向句漏判'
assert not any(re.search(exclude, s) for s in pos), 'exclude 自伤，误杀了正向句'
assert all(not re.search(match, s) or re.search(exclude, s) for s in neg), '否定句未被挡住'
```

验收口径：

- 每条正向句必须命中 `match`；
- 每条正向句**不得**被 `exclude` 命中（自伤）；
- 每条否定句要么不命中 `match`，要么被 `exclude` 命中。

---

## 4. playbook 纪律（<产品>/playbook.yaml）

### 4.1 entry 的必备结构

```yaml
product: <product>
product_aliases: [<别名...>]

entries:
  - entry: <稳定 id>            # 稳定标识，同 product 内唯一
    name: <中文名>
    surface: <rce|sqli|file_read|file_write|auth_bypass|info_leak|deser|dos|ssrf|other>
    cves: [<CVE-...>]          # 没有就 []
    severity_hint: <critical|high|medium|low>
    requires: {...}
    unknown_version_policy: probe
    detect: [...]               # 提示线索，不是判定依据
    probe: [...]                # 探测步骤
    success_criteria: [...]     # 全真才算成功
    grants: [...]               # 测成之后授予的能力
    evidence_template: |
      ...
    references: [...]
    sources:                    # 证据来源（校验项 26），至少 1 条
      - url: https://…          # 来源原文地址（必填、非空）
        fetched_at: "2026-01-15"  # 检索日期（ISO8601）
        kind: vendor_advisory   # vendor_advisory | cve_db | blog | poc_repo
        verified: true          # 人工核对过原文才写 true；没核对写 false
```

### 4.1.1 证据来源 `sources`（校验项 26 —— 机器可查）

**每条 entry 必须给出至少 1 条证据来源**，`sources` 的四个字段一次写全：

| 字段 | 要求 | 写错的后果 |
|---|---|---|
| `url` | 必填、非空。指向**来源原文**（厂商公告页 / NVD 条目 / 文章 / PoC 仓库） | error |
| `kind` | 只能是 `vendor_advisory` / `cve_db` / `blog` / `poc_repo` | error |
| `fetched_at` | 检索日期，ISO8601（`2026-01-15` 或 `2026-01-15T10:00:00Z`） | error |
| `verified` | 人工核对过原文才写 `true`；没核对写 `false` 或不写 | warn（待核） |

- **没有 `sources` 键** → warn（待补证据，存量 entry 还没这个字段）；**写了却是空的或不合规** → error。
- `references` 是给人读的补充链接，**不能替代** `sources` —— 后者才是机器可查的那份。
- `verified: true` 的前提是**你真的打开过原文**：公告里确实有这条利用面、CVE 号与受影响版本对得上。
  没核对过就写 `false`：warn 是在提醒你，写假的 `true` 是污染数据。
- 证据必须带**来源 URL 与检索日期**两样东西：只有 URL 没有日期，半年后没人说得清当时看到的是什么。

### 4.2 `requires` 纪律

- **`requires.version` 必填**：`product` + `ranges` 都要写（缺 product / ranges 为空 / 区间无法解析 → 校验器报 error）。
  `unknown_version_policy` 通常写 `probe`：版本未知时引擎会继续探测，并把缺口记成 `info.version@asset`。
  **不要**为了「先放行」而写一个宽区间（例如 `>=0.0.0`）—— 那等于放弃版本这一维度。
- **子项用 mapping 形式**（仓库现状，CHECKS.md 正文里的 `cap@scope` 只是简写）：

  ```yaml
  requires:
    all_of:
      - cap: db.query_read
        scope: asset
    any_of:
      - {cap: input.jdbc_url, scope: asset}
    none_of: []
    version:
      product: h2
      ranges: [">=1.4.197"]
  ```

  `scope` 省略表示任意作用域。`cap` 必须在词表里存在；`scope` 必须在该能力的 `scopes` 内。
- **`none_of` 是排除项不是前置**，它不参与前置检查（校验项 15），但也不是「随便写」：
  写明确的缺失型能力（如 `net.no_egress`）。

### 4.3 禁止循环前置（校验项 15 —— 语义坑）

**前置不能是「只有这条利用面测成之后才有的能力」。**

- 机器能抓的两种形态（校验项 15）：
  - **悬空**：该 cap 既没有任何 signals 规则覆盖，也没有任何 entry 的 `grants` 覆盖 → error（永远 parked）。
  - **循环**：该 cap 的**唯一**授予来源就是本 entry 自己的 `grants` → error。
- **机器抓不到的形态（必须自己判断）**：某能力的授予来源**不止**本 entry，但仍然是「测这条才拿得到」——
  例如 `bladex_jwt_signkey_forge` 要求 `auth.jwt_sign_key`，而 `bladex_signkey_leak` 也要同一个能力，
  机器看不出「两条 entry 互为前提」。判据：**如果这条 entry 自己就是拿到该能力的主要途径之一，
  就不许把它当前置**，改用更早的能力（`net.http_service` + `info.source_code` / `info.config_file` 之类）。
- 自查方法：对 `requires` 里每个 cap 问一句 —— **「在跑这条利用面之前，我凭什么已经拿到了它？」**
  答不上来就是循环前置。

### 4.4 `probe[].expect` 必须可观测

`expect` 写**能被观测到的事实**，不写主观判断。

- ✅ 「我方监听器收到来自目标主机的 GET /p.sql 请求」
- ✅ 「返回 id 命令输出（uid=...）；若报 'Cannot run program javac' 则说明是 JRE，转 s3」
- ❌ 「可能可以利用」「疑似成功」「看情况」

每个 probe 步骤要有 `id` / `title` / `action` / `expect`。`action` 里**不写真实凭据**（用占位符）。

### 4.5 `success_criteria` 全真才算成功

- 写成可判定的句子集合，**全部**为真才算利用成功。
- 至少有一条是**归因到目标侧**的判据（内容一致 / 唯一标记回显 / 我方收到回连），
  另加一条**隔离判据**（用随机不存在的路径或必失败的命令重跑，确认不成立）以排除我方网络/代理造成的假阳性。
- 否定结论也要能判定（如「隔离用例失败」）。

### 4.6 `grants` 每条能力都必须有 probe 支撑（校验项 19）

`grants` 里的每条能力，必须能在**本 entry** 的 `probe[].action` / `probe[].title` / `probe[].expect` /
`success_criteria[]` / `detect[]` 文本中找到对应验证（关键词映射表见 CHECKS.md §6，命中任一即算有支撑）。
摘几个高频的：

```
exec.cmd          → 执行 / 命令 / cmd / whoami / id / 回显
file.read         → 读取 / 文件 / 内容 / cat
file.write        → 写入 / 落盘 / 文件 / outfile
db.query_read     → 查询 / select / 注入 / sql
net.outbound_http → 外带 / 回连 / 我方收到 / 主动
info.version      → 版本 / version
svc.admin_console → 控制台 / console / 后台
```

**语义侧更严**：关键词命中只是下限。`grants` 授的每条能力都必须**真的被某一步 probe 验证过**。
三个反例（都是真实踩过的）：

- 成功标准只证明「外带请求或回显本地文件」，却授 `exec.cmd@host` → 删掉，或补一条真正验证命令执行的 probe。
- 「存储侧未转义」就授 `auth.session_admin@asset` → 删掉该 grant。
- 授了 `auth.session_admin`，但角色要到 probe s4 才确认 → 拆成两条 entry，或把 grant 限定在 s4 之后。

**`grants` 里不许出现本 entry `requires` 用到的能力**（那既是循环前置，也是自证）。

**作用域要对**：`file.read` 的作用域是 `host`（文件在主机上），`svc.admin_console` 是 `asset`。
授错作用域会让下游在另一个作用域上误判「已具备」。

### 4.7 一个 entry 一个利用面

**一个 CVE 硬塞多个利用面到一个 entry 是禁止的。** 判定标准：两个利用面的 `requires` 不同、
或 `probe` 步骤不同、或 `grants` 不同 → 拆成多个 entry。

- 同一 CVE 的两个不同利用面 → 两个 entry，各自 `cves: [同一CVE]`。
- 一个 entry 覆盖同一 CVE 的一整条攻击链 → 那是「一个利用面」，可以。

### 4.8 其它

- **`probe_group` 引用必须存在（校验项 21）**：列表形式 `probe_group: [entry_a, entry_b]` 里
  每个 entry id 必须存在于同一 playbook 文件；命名形式 `probe_group: group_name` 要求该文件顶层有
  `probe_groups:` 映射且组名是其中一个键（文件没有该映射时命名形式视为合法）。
  用途：版本区间重叠的多个 entry（校验项 20c warn）用 `probe_group` 标注「同组只排最高优先级的一条」。
- **禁止 entry 级 `affected_versions`**：区间只写在 `<产品>/vulns.jsonl`（见 §5）。
- `detect[]` 是**提示**不是判定依据 —— 不要把判据只写在 `detect` 里。
- `evidence_template` 用占位符写**证据形态**，不写真实值。

---

## 5. 两条版本线（最容易串位的地方）

### 5.1 两线定义

| 线 | 写在哪 | 含义 | 用途 |
|---|---|---|---|
| **A. surface 区间** | `<产品>/playbook.yaml` → `entry.requires.version.ranges` | 这个**利用面**在哪些版本存在 | 候选排队（这个面能不能打） |
| **B. CVE 区间** | `<产品>/vulns.jsonl` → 每行的 `affected_versions` | 某个 **CVE 编号**在哪些版本被认定受影响 | 报告归因（挂不挂这个 CVE 号） |

A 成立而 B 不成立 → 这是「产品特性被误用」型发现：**照样要测、照样要报，只是不挂 CVE 号**。

### 5.2 区间跟着 CVE 号走，不跟着利用面走

- 同一个 CVE 的 `affected_versions` 写在 **jsonl 那条记录**里。
- 利用面存在 ≠ 该 CVE 成立。例：H2 `INIT=RUNSCRIPT` 特性在 `>=1.4.197` 一直存在（surface 区间），
  而 CVE-2022-23221 只覆盖 `<2.0.206` 与 `>=2.1.0 <2.1.210`（CVE 区间）。
- **禁止在 entry 上写 `affected_versions`** —— 校验器会报「已废弃」的告警。

### 5.3 开闭区间语义与风格统一

- `<X` 是**开区间**上界（**不含** X）；`<=X` 是**闭区间**上界（含 X）。
  `>X` 开下界、`>=X` 闭下界、`=X` 闭区间单点。
- **同一 product 统一风格（校验项 20b，warn）**：不要 `>=1.4.197` 与 `<=2.0.204` 混着写。
  边界版本到底在不在区间内，应该由**格式**决定，而不是靠约定。
  选定一种风格后，同 product 的所有 jsonl 记录都按它写。
- **同一 entry 内区间不得重叠（校验项 20a，error）**：同一利用面同时声称覆盖两段相交版本，语义不可能同时成立。
- **多 entry 之间区间重叠是合法的（校验项 20c，warn）**：一个版本可以同时受多个 CVE 影响。
  用 `probe_group` 或拆分产品线来消解 warn。

### 5.4 版本比较的前提

- 所有区间都是**三段版本**（`1.4.197`）。两段版本被引擎补 0 后与区间比较会得出假阴性。
- 区间里出现非数字后缀（如 `>=1.4.197.Final`）无法精确比较 —— 不要这样写；写不出来就在「不确定项」里列出。
- 抽取到的版本必须能定位到来源产品，别把别的组件的版本号当成目标产品的版本。

---

## 6. 禁止清单（逐条核对）

| # | 禁止 | 为什么 | 正确做法 |
|---|---|---|---|
| 1 | **循环前置**：要求一个只有「测成之后」才有的能力 | 候选永远排在拿到自己之后 → 永远 parked | 改用更早的能力做前置（校验项 15 + 人工判读） |
| 2 | **凭版本/CVE 直接当漏洞**：仅因「版本落在区间内」就写成一个漏洞 | 落在区间 ≠ 可利用；会把不存在的利用面排进队列 | 版本只做**候选过滤**；可利用性由 `probe` 证明 |
| 3 | **`grants` 给未经证实的能力** | 下游把没拿到的东西当成拿到了 → 链条提前崩 | 只授 probe 真正验证过的能力（校验项 19） |
| 4 | **把密钥/凭据值写进知识包** | 知识包会下发到所有 worker，等于泄露 | 一律用占位符；正则只匹配**格式**不匹配值 |
| 5 | **一个 CVE 硬塞多个利用面到一个 entry** | `requires`/`probe`/`grants` 混在一起，无法判定哪部分成立 | 拆成多个 entry，各自挂同一个 CVE |
| 6 | **`match`/`exclude` 用 YAML 折叠标量 `>-`** | 换行折成字面空格 → 正则永不命中 | 单行 + 引号包裹 |
| 7 | **`exclude` 只写「失败」这类宽泛词** | 「执行成功但后续某步失败」被整个排除 | 只写明确否定词（未/不/无法/被拒/超时/关闭） |
| 8 | **`exclude` 与 `match` 正向分支共享子串** | 正向句被自己的 exclude 否决 | 加否定前缀或删掉该分支；正向句自测 |
| 9 | **entry 级 `affected_versions`** | 区间串位；校验器报废弃告警 | 区间只写 jsonl；entry 只写 `requires.version.ranges` |
| 10 | **改 `id` 的语义 / 删除 id** | 历史 fact 的 `caps` 失去参照 | 新增 id + 老 id `deprecated: true` |
| 11 | **改 `validate.py` 让校验通过** | 掩盖真问题 | 报告给维护者，SKILL/CHECKS 与实现对齐 |
| 12 | **为「放行」写超宽区间**（如 `>=0.0.0`） | 版本维度失效 | 区间写不出来就列进「不确定项」 |
| 13 | **在知识包里写本次任务的具体目标**（IP/端口/真实版本/真实 token） | 知识包是通用知识，不是战果 | 写在 fact / finding 里 |
| 14 | **凭记忆写 `sources`**（来源 URL、检索日期、来源内容靠编） | 假证据比没证据更坏：它让后来人以为这条利用面有据可依 | 只写打开过的来源；核对过原文才 `verified: true`，没核对写 `false` |
| 15 | **编造 / 套用相似 CVE 编号** | 编号错了会污染漏洞快照与检索线索 | 只用 NVD / 厂商公告里的原编号；不确定就不写 |

---

## 7. 交付前自检

### 7.1 请求服务端校验

```
POST /api/knowledge/drafts/{id}/validate
```

（`{id}` 用 `knowledge_draft_list` 拿到的草稿 id。）

- **必须零 error。** 校验回传的 warning 要**逐条读过**：要么补数据，要么在交付说明里解释。
- 若输出里出现新检查项（14–21：授予来源 / 前置悬空循环 / exclude 必填 / 否定守卫 / 版本正则三段 /
  grants 支撑 / 区间重叠与风格 / probe_group 失效），按 `CHECKS.md` 对应条目修**数据**，
  不要改校验器。
- 分层布局还多跑四项（22–25：覆盖声明缺失 / 覆盖影响面 / 私有能力跨产品引用 / 产品身份唯一口径），
  以及 26（entry 证据字段 `sources`）。这些**只在分层布局下运行**，报错位置形如
  `tomcat/capabilities.yaml:capabilities[i]`、`tomcat/playbook.yaml`、`tomcat/playbook.yaml#entries[0].sources[0]`，
  按这个路径定位。
- 26 的口径：entry 缺 `sources` 键只告警（待补证据），**写了但不合法**才报错；
  缺 `verified: true` 也只告警（待核）。详见 `CHECKS.md` §15。
- 20c（跨 entry 的 surface 区间重叠）会产生一批 warn，CHECKS.md §0 说明这是**正常的真实信号**：
  不要为了压 warn 数字去改区间数据，也不要改校验器。
- 报错位置形如 `signals.yaml:caps[sig_svc_admin_console].exclude` —— 按这个路径定位。
- 本 agent 没有 Bash，**不要**建议用 `scripts/validate_pack.sh` 代替服务端校验；
  那个脚本是给有 shell 权限的人 / 离线环境用的兜底。

### 7.2 正则在真实措辞上自测（校验器查不出）

对**每条新增/修改的** `caps[]` 规则跑 §3.8 的三段断言：正向命中 / exclude 不自伤 / 否定被挡。
同时确认 `match` 与 `exclude` 在文件里是**单行**。

### 7.3 逐条核对禁止清单

对着 §6 的 15 条逐条打勾，不靠记忆。

### 7.4 交叉引用自查

- 新增 capability → 有授予来源（signals 规则 or entry `grants`）？（校验项 14）
- 新增 entry → `requires` 的每个 cap 都有来源且不是自己 grants 的唯一来源？（校验项 15）
- 新增 entry → `cves` 里的每个 CVE 已在 `<产品>/vulns.jsonl` 登记，且 product 一致？
- 新增/修改 jsonl 行 → `playbook_entry` 指向的 entry 存在？
- 新增/修改 entry → `requires.version.ranges` 与该 CVE 的 `affected_versions` **有交集**（无交集 → 交叉引用 error）？

### 7.5 列出「不确定项」，而不是猜

交付说明里必须有一节「不确定项」，逐条写：

- 哪些版本区间没把握（附上你看到的原文依据）；
- 哪些利用面没找到 CVE 号（写明「产品特性被误用，无对应 CVE」）；
- 哪些 probe 的 `expect` 需要实测校准。

不确定项写成 TODO 留在交付说明里，**不要**猜一个值填进知识包。

### 7.6 交付形态

- 只提交本次涉及的知识包数据文件；不顺手改其它文件。
- 交付说明写清：改了哪些文件、每个文件为什么改、校验器输出、不确定项清单。

---

## 8. 最小示例：一个产品的完整四件套（可直接复制改名）

下面以 **tomcat 的 AJP Ghostcat** 为例，走完 §1 的六步。示例字段全部来自仓库现状
（`capabilities.yaml` / `signals.yaml` / `tomcat/playbook.yaml` / `tomcat/vulns.jsonl`），
可复制后改名直接用。

> **本例的四个文件落在哪里**：能力词表与 signals 增量写在**根层基线**
> （`knowledge/vuln/capabilities.yaml` / `knowledge/vuln/signals.yaml`）；
> 利用面与漏洞快照写在**产品目录** `knowledge/vuln/tomcat/` 下
> （`playbook.yaml` / `vulns.jsonl`）。

### 8.1 能力词表增量（`capabilities.yaml`）

`tomcat` 的产品指纹与 `info.banner` / `info.version` 已在 `signals.yaml` 的 `techs[]` 里，
所以本例只需要新增一条**能力**（原子、不含产品名）：

```yaml
  - id: svc.ajp_service_exposed
    name: AJP 服务端口对外暴露
    category: svc
    scopes: [asset, network]
    implies: [net.tcp_open]
    granted_by: "对 AJP 端口（默认 8009）完成 TCP 连接并读到 AJP 协议响应包"
    grants: "Tomcat AJP 类文件包含与命令执行 playbook"
```

要点：

- `implies: [net.tcp_open]` —— 同作用域（asset/network）内的严格更强手段：能完成 AJP 握手必然端口已连通。
- `granted_by` 写的是**一条事实**（连上并读到 AJP 响应包），不是推测。
- 新能力必须同时有授予来源 —— 见 8.2。

### 8.2 signals 规则增量（`signals.yaml` → `caps[]`）

```yaml
  - id: sig_svc_ajp_exposed
    cap: svc.ajp_service_exposed
    scope: asset
    match: '(?i)(AJP\s*(端口|服务|端点)\s*(暴露|开放|可连接|未\s*鉴权)|8009\s*端口[^，。；\n]{0,20}AJP|AJP\s*握手\s*(成功|已完成))'
    exclude: '(?i)(AJP\s*(端口|服务)?\s*(关闭|被过滤|不可达)|端口\s*(关闭|被过滤|filtered|不可达)|连接\s*(被)?(拒绝|超时)|AJP\s*(握手)?\s*(失败|未\s*建立|无\s*响应))'
    evidence_required: true
    note: >-
      AJP 服务暴露。判定依据是「AJP 握手拿到协议响应包」，不是「8009 端口开着」。
      exclude 覆盖「关闭 / 被过滤 / 不可达 / 连接被拒或超时 / 握手失败或未建立」。
```

要点：

- `match` / `exclude` **单行**（`note` 才可以用 `>-`）。
- `exclude` 里覆盖了「成功」的否定式（`未\s*建立`）→ 满足校验项 17 对触发词「成功」的否定词要求。
- `exclude` 各分支都带否定/相反标记（关闭 / 被过滤 / 不可达 / 拒绝 / 超时 / 失败 / 未建立 / 无响应），
  与 `match` 的正向分支不共享子串 → 不会自伤。
- `match` 里用有界 `[^，。；\n]{0,20}` 而不是 `.*`。
- `evidence_required: true`，且没写 `fields`（默认全字段）。

### 8.3 利用面（`tomcat/playbook.yaml`）

```yaml
product: tomcat
product_aliases: [apache tomcat]

entries:

  - entry: tomcat_ajp_ghostcat
    name: Tomcat AJP Ghostcat 文件包含与命令执行
    surface: rce
    cves: [CVE-2019-0232]
    severity_hint: critical

    # 前置：目标对外暴露 AJP 端口。
    # 这条前置由 sig_svc_ajp_exposed 授予，不是本 entry 自己 grants 出来的
    # → 不构成循环前置（校验项 15）。
    requires:
      all_of:
        - cap: svc.ajp_service_exposed
          scope: asset
      any_of: []
      none_of: []
      # surface 区间：这个利用面在哪些版本存在。
      version:
        product: tomcat
        ranges: [">=7.0.0 <=7.0.93", ">=8.5.0 <=8.5.39", ">=9.0.1 <=9.0.17"]
    unknown_version_policy: probe

    detect:
      - "8009 端口开放且 AJP 握手成功"
      - "Server 响应头含 Apache-Coyote/ 或报错栈含 org.apache.coyote"

    probe:
      - id: s1
        title: 确认 AJP 端口与 Tomcat 版本
        action: "连接 8009 端口完成 AJP 握手并读取响应；用 Server 响应头或报错栈确认 Tomcat 版本"
        expect: "AJP 握手返回协议响应包，并拿到 Tomcat 版本字符串"
      - id: s2
        title: 读取受保护文件
        action: "发送 AJP CPacket 请求包，body 指向 /WEB-INF/web.xml（先读 server.xml 拿到 Tomcat secret），路径穿越尝试 ..%2f"
        expect: "响应体中出现目标文件内容（XML 文本），且内容与真实文件一致"
      - id: s3
        title: 落地命令执行
        action: "把 AJP 请求 body 换成 WEB-INF/web.xml 中配置的可写 JSP 路径，写入含本次唯一标记的 JSP，再访问该 JSP"
        expect: "访问该 JSP 的响应中出现本次唯一标记"
      - id: s4
        title: 隔离确认
        action: "用一个随机不存在的 Tomcat secret 重跑一次 AJP 请求"
        expect: "请求被拒绝且无文件内容返回"

    success_criteria:
      - "读回的文件内容与目标真实文件一致（含唯一标记）"
      - "命令执行得到回显，且隔离用例失败"

    # 只授 probe 真正验证过的能力：
    #   file.read  ← s2 验证（文件/内容）
    #   exec.cmd  ← s3 验证（命令/执行/回显）
    grants:
      - cap: file.read
        scope: host
      - cap: exec.cmd
        scope: host

    # 证据来源（校验项 26）：至少 1 条，url 非空、kind 合法、fetched_at 是 ISO8601。
    # verified: true 表示「人工打开过原文核对过」；没核对就写 false（只告警）。
    sources:
      - url: "https://nvd.nist.gov/vuln/detail/CVE-2019-0232"
        fetched_at: "2026-01-15"
        kind: cve_db
        verified: true
      - url: "https://github.com/0x727/CVE-2019-0232"
        fetched_at: "2026-01-15"
        kind: poc_repo
        verified: false

    evidence_template: |
      AJP 端口: <target_ip>:8009
      Tomcat 版本: <version_or_unknown>
      读取路径: /WEB-INF/web.xml
      内容片段: <前几行>
      执行验证: <UNIQUE_MARKER> 回显于 <jsp_path>

    references:
      - https://nvd.nist.gov/vuln/detail/CVE-2019-0232
      - https://github.com/0x727/CVE-2019-0232
```

要点：

- `requires.version` 必填，且用的是 **surface 区间**。
- `requires` 的前置 `svc.ajp_service_exposed` 由 signals 规则授予 → 不是悬空，也不是循环。
- `grants` 不含 `requires` 用到的能力；每条都在 probe 文本里能找到验证词（校验项 19）。
- `success_criteria` 两条全真才算成功，其中一条是隔离判据。
- `evidence_template` 全是占位符，没有真实 secret / 真实响应内容。
- `sources` 是**机器可查**的那份证据：每条 entry 至少 1 条，四个字段写全；
  `references` 是给人读的补充链接，不能替代 `sources`。

### 8.4 漏洞快照（`tomcat/vulns.jsonl`，一行一个 JSON 对象）

```json
{"cve":"CVE-2019-0232","product":"tomcat","aliases":["apache tomcat"],"affected_versions":[">=7.0.0 <=7.0.93",">=8.5.0 <=8.5.39",">=9.0.1 <=9.0.17"],"severity":"critical","surface":"rce","summary":"Tomcat AJP Ghostcat 文件包含与代码执行（Windows + enableCmdOnlyArguments 默认开启）","refs":["https://nvd.nist.gov/vuln/detail/CVE-2019-0232"],"playbook_entry":"tomcat_ajp_ghostcat"}
```

要点：

- 一行一个 JSON 对象，字段与 `tomcat/vulns.jsonl` 现状一致：
  `cve` / `product` / `aliases` / `affected_versions` / `severity` / `surface` / `summary` / `refs` / `playbook_entry`。
- `affected_versions` 是 **CVE 区间**，与 entry 的 surface 区间（本例重合，因为该利用面只在受影响版本存在）分开维护。
- `playbook_entry` 指向 8.3 里存在的 entry id；**还没写利用面的 CVE 写 `null`**（表示「尚未编写利用面」，不是「无漏洞」）。
- 同一 product 的区间风格统一：本例全用 `<=`（与 tomcat 现有记录一致），不要混入 `<`（校验项 20b）。

### 8.5 四件套的依赖关系（回看 §1）

```
signals.yaml  techs[tomcat]  ──识别产品/版本──▶  info.version@asset
        │                                              │
        └─ caps[sig_svc_ajp_exposed] ──授予────────────┤
                                                       ▼
capabilities.yaml  svc.ajp_service_exposed ◀──requires── tomcat/playbook.yaml
                                                       │  (tomcat_ajp_ghostcat)
tomcat/vulns.jsonl  CVE-2019-0232 ──区间匹配──▶ 候选排队
                                                       │
                              probe s2/s3 成功 ──grants──▶ file.read@host, exec.cmd@host
```

改完请求一次服务端校验：

```
POST /api/knowledge/drafts/{id}/validate
```

（`{id}` 用 `knowledge_draft_list` 拿到的草稿 id。必须零 error；本 agent 没有 Bash，
不需要也不能自己跑校验脚本。）
