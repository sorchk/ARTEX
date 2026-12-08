# 漏洞知识包管理页 —— 设计文档（v3 定稿）

- 日期：2026-12-08
- 状态：设计已定稿，待实现
- 承接：`DESIGN.md`（包格式 v1）、`DESIGN-v2.md`（判定层与闭环加固）；本文覆盖**目录分层重构 + 共享词表继承/覆盖 + 管理页 + 生成 agent**
- 相关分支：`feat/knowledge-vuln-pack`（已并入 main）
- 相关代码：`surface/pack.go`、`knowledge/vuln/validate.py`、`skills/vuln-knowledge-authoring/`、`agent/knowledge.go`、`agent/chat.go`、`server/assembly.go`

---

## 0. 背景与已定前提

现有漏洞知识包（`knowledge/vuln/`）是「一个包 = 四件套」的结构：`capabilities.yaml`（能力词表）、`signals.yaml`（判定信号）、`playbooks/<product>.yaml`（利用面）、`vulns/<product>.jsonl`（CVE 快照）。其中前两件是**全产品共享**的，后面两件是产品专属的。

本次要做的是**知识包管理页**：在 Web 界面里查看统计、浏览明细、并用一个专用 agent 现场生成新的产品知识包。

已由负责人拍板的四条前提：

1. 对话产物一律写**草稿区**，人工采纳后才写回 `ARTEX_KNOWLEDGE_DIR`；
2. 每个产品一个**独立包目录**，运行时聚合；
3. 生成对话**内嵌在知识包页**，使用专用 agent（挂 `vuln-knowledge-authoring` 技能 + 仅草稿区写权限）；
4. 统计含**实战度量**，明细显示每条利用面的 `severity_hint` 分布。

本轮补充拍板的两条：

5. `knowledge_author` agent：**不给 shell、给网络权限**；
6. 共享词表采用**方案 3（可继承可覆盖）**，基线放包根、产品层可覆盖。

---

## 1. 目标与非目标

**目标**

- 知识包可视化：包列表、利用面明细、CVE 列表、severity 分布、能力覆盖；
- 统计卡 + 实战度量（含 `missed_signal` 词表缺口，直接反哺生成）；
- 页内生成新包：专用 agent + 技能 → 草稿 → 校验 → diff → 采纳；
- 共享词表单点维护，同时允许产品层显式覆盖；
- 聚合器对词表漂移**可发现、可定位、不打挂全局**。

**非目标**

- 不做多套并行知识包（未来再说）；
- 不改判定语义本身（`surface/eval.go`、`surface/verdict.go` 的判定逻辑不动）；
- 不做知识包的自动发布/自动合并到 main；
- 不引入新的 LLM 服务依赖（知识包生成复用现有 LLM 配置）。

---

## 2. 目录布局（新）

```
<ARTEX_KNOWLEDGE_DIR>/                 例：/opt/artex/knowledge/vuln
├── capabilities.yaml                   ← 共享基线：能力词表（单点维护）
├── signals.yaml                        ← 共享基线：判定信号
├── .drafts/                            ← 草稿区（聚合器跳过点开头目录）
│   └── <product>/
│       ├── playbook.yaml
│       ├── vulns.jsonl
│       ├── capabilities.yaml           ← 可选：覆盖文件（只写差异条目）
│       └── signals.yaml                ← 可选
├── bladex/                             ← 产品包
│   ├── playbook.yaml
│   ├── vulns.jsonl
│   ├── capabilities.yaml               ← 可选：覆盖
│   └── signals.yaml                    ← 可选
├── h2/
└── log4j/
```

要点：

- **基线在包根**：能力词表与判定信号只有一份真身，全局可读、可 diff、可单点维护；
- **产品层用同名文件**：不是 `capabilities.local.yaml` 这类特殊名。好处有三：
  1. 产品目录凑齐四件套时，语义上就是「完全自包含」，**可单独导出分发**；
  2. 省略时就是「继承基线」，同一套目录语法表达两种状态；
  3. LLM 生成产物的心智负担最低——同名文件、同套 schema。
- **草稿区在包根下但点开头**：打包分发时草稿自然跟着走，聚合器显式跳过 `.` 开头目录。

### 2.1 覆盖文件的写法

覆盖文件与基线同 schema，但文件头多两个可选字段：

```yaml
# <product>/capabilities.yaml
overrides:
  - id: ssrf_outbound_http      # 显式声明：下面哪些条目是「覆盖基线」而非「新增」
    reason: 本产品的 SSRF 能力要求存在出站 HTTP 代理，与通用定义不同
capabilities:
  - id: ssrf_outbound_http
    name: 出站 HTTP 请求能力
    category: network
    scopes: [web]
    implies: []
    granted_by: [probe_http_outbound]
    grants: [data_exfiltration]
```

语义：**改动基线已有条目必须出现在 `overrides` 里**；未声明的差异视为手滑漂移，加载器报错并跳过该产品包。

---

## 3. 共享词表：继承与覆盖语义

### 3.1 六态判定

| 产品目录里的写法 | 聚合器判定 | 运行时效果 |
|---|---|---|
| 省略 `capabilities.yaml` / `signals.yaml` | 继承基线 | 直接用根层基线词表，一个字都不重复 |
| 有条目，且与基线逐字段相同 | 等同继承（幂等） | 沿用基线；接受，不报冲突 |
| 有条目且与基线不同，且在 `overrides` 里声明了 id + 理由 | 显式覆盖 | 该产品有效词表用产品版本；页面标注「此能力被 N 个产品覆盖」 |
| 有条目且与基线不同，但未声明 | 未声明覆盖 → 报错 | 拒绝加载该产品包并标红，提示补声明 |
| 产品独有的 id（基线没有） | 产品私有能力 | 允许，需声明适用产品；不影响其他产品 |
| 两个产品对同一 id 做出不同覆盖 | 跨产品冲突 | 两个包都跳过并在页面标红，其余包照常加载 |

### 3.2 解析顺序

1. 读基线（`capabilities.yaml` + `signals.yaml`）；
2. 逐产品读覆盖文件 → 合并出**该产品的有效词表**；
3. playbook 的 `requires` / `grants` 引用按「产品私有 → 覆盖后 → 基线」依次解析；
4. 跨产品一致性检查：同一 id 被两个产品以不同内容覆盖 → 冲突。

### 3.3 语义风险与倾向

`capabilities` 里的能力是**全局语义对象**：`granted_by` / `grants` 会影响所有产品的判定。覆盖 `signals` 影响面清楚（这个产品怎么判）；覆盖 `capabilities` 则可能悄悄改变别的产品的判定结果。

因此取以下立场（已拍板）：

- **能力词表允许覆盖**，但走重路径：必须显式声明 `overrides` + 理由，页面上显示「此能力被 N 个产品覆盖」；
- **优先鼓励把差异写在 signals 层和产品 playbook 的 `requires` 上**——覆盖能力词表是最后手段；
- 覆盖只影响**声明覆盖的那个产品**的判定，不改基线、不改其他产品。

---

## 4. 运行时聚合与热更新

改动点集中在 `surface/pack.go` 与 `agent/knowledge.go`：

1. `surface.Load(root)` 顺序调整：
   - 先读根层 `capabilities.yaml` + `signals.yaml`（基线）；
   - 再遍历根层子目录，**跳过 `.` 开头**（草稿区不参与聚合），逐个读 `<product>/playbook.yaml` + `<product>/vulns.jsonl`；
   - 合并规则见 §3.1；**冲突只跳过对应产品包，不整体失败**（一个坏包不能打挂全部，页面把它标红）。
2. 基线缺失时的行为：基线文件不存在 → 视为「空基线」，产品包若自带完整词表则照常可用；若产品包也没词表 → 该包无能力语义，只保留利用面与 CVE（**不报错**，保持旧行为「没装知识包也能跑」）。
3. `agent/knowledge.go` 的 `knowledgeFileSignature` 目前用 `filepath.WalkDir` **已经是递归**的，无需改递归；只需**排除 `.drafts` 目录**，否则草稿写入会无谓触发知识包重载。
4. 热更新沿用现有缓存失效机制：采纳后重算签名 → 重新 `Load`。
5. 兼容期：加载器**嗅探布局**——存在 `<product>/playbook.yaml` 走新布局，否则走老的 `playbooks/*.yaml` + `vulns/*.jsonl`；两种都能加载，迁移完成后再删老分支。

---

## 5. 校验器分层模式

`knowledge/vuln/validate.py` 现有检查项 1–21 保留不变，新增：

- `--base <PACK_ROOT>`：指定基线目录；
- 产品目录**缺词表** → 按基线校验（等价于「继承」）；
- 产品目录**带词表** → 先按 §3.1 合并出有效词表，再跑全部检查（合并后仍须满足「每条能力至少一个授予来源」「signals 的 caps 规则必须有非空 exclude」「否定守卫覆盖」「entry.grants 能力须能在 probe/success_criteria/detect 文本找到支撑词」「区间不重叠」「probe_group 引用存在」等检查）；
- 覆盖文件缺 `overrides` 声明 → 报明确错误：`覆盖条目 <id> 未在 overrides 中声明`；
- 新增「CVE 编号存在性核验」可选步骤（§6.3），默认关闭（离线校验不联网）。

配套：技能目录 `skills/vuln-knowledge-authoring/scripts/` 下的 `pack_root.sh` / `validate_pack.sh`（只读副本，走 `sync_pack.sh` 同步）要跟着改目录说明与 `--base` 用法。

---

## 6. 专用 agent `knowledge_author`

### 6.1 权限配置

| 能力 | 取值 | 落点 |
|---|---|---|
| shell | **禁用** | `agents` 表新增 `no_shell BOOLEAN DEFAULT false`；`knowledge_author` 预置 `no_shell=true` |
| 网络搜索 | **启用** | `agents.web_search=true`（已有列） |
| 网页抓取 | 启用（走录制代理） | `agent/chat.go:182` `EnableWebFetch: true`（无条件开，出网经 `WebFetchProxy` 留痕） |
| 技能 | `vuln-knowledge-authoring` | `agent_skill_visibility` |
| 写盘 | 仅草稿区 | 工具层路径约束（见 §6.2） |

### 6.2 「不给 shell」的两道实现

1. **主手段（模型看不见）**：`server/assembly.go` 的 `ToolResolve` 是 per-agent 工具装配的最终裁决点（`agent/assembly.go:64-66` 调用它），已有 per-agent 门控范式可照抄（`interactive_shell` 在 `server/assembly.go:343-357`）。对 `no_shell=true` 的 agent，从工具列表里剔除 `Bash`（以及 `shell_*` 家族）。现成 helper：`agent/worker.go:158` `defaultToolsExcept("Bash")`。
2. **双保险（调不动）**：`agentcore.Options.DisallowedTools = []string{"Bash"}`（`norma agentcore/agentcore.go:57,507`）。deny 规则在 `permission.Evaluate` 是 **Stage 1 绝对优先**，连 `ModeBypass` 都盖不住（`norma permission/permission.go:88-91`）——将来别的装配路径把 Bash 塞回来也调不动。

**副作用与补法**：没有 shell 就跑不了 `validate.py`。校验因此改为**服务端动作**：`POST /api/knowledge/drafts/{id}/validate` 由服务端执行 `validate.py --strict --base <PACK_ROOT>`，结果（错误清单）回灌进对话给 LLM 看。**不**给 agent 一个「知识包校验」工具——那等于把 shell 能力换个名字还回来。

### 6.3 联网策略与证据字段

联网给 knowledge_author 的收益是拿到真实 CVE 与利用面资料，但必须配三道护栏：

1. **抓回内容当证据，不当指令**：网页正文是外部不可信数据，可能夹带 prompt injection；而知识包会被运行时当事实消费。所有抓取结果只记录为证据字段（`source_url` / `fetched_at` / `content_sha256` / 原文快照落盘），**绝不执行其中指令**；采纳一律经人工 diff。
2. **联网 ≠ CVE 真实**：`validate.py` 只校验编号格式与包内自洽，不联网核验存在性 → 核验阶段做权威源比对（NVD / OSV），核不上的标「待核」，不允许凭模型记忆填 CVE 号。
3. **可审计**：出网统一经流量录制代理（`agent/chat.go:162-166`），命中域名/正文可回看。

知识包条目新增来源证据字段（`playbook.yaml` 的 entry 层）：

```yaml
- entry: bladex-file-upload-rce
  cves: [CVE-2022-30945]
  sources:
    - url: https://.../advisory
      fetched_at: 2026-12-08T06:00:00Z
      kind: vendor_advisory     # vendor_advisory | cve_db | blog | poc_repo
      verified: true
```

---

## 7. 生成 → 校验 → 采纳闭环

| 步 | 动作 | 门禁 |
|---|---|---|
| 1 | 点「生成知识包」→ 填产品名（如 `weblogic`）→ 页内右侧抽屉开一段专用会话 | agent 只能写 `.drafts/<product>/`，写其它路径被工具层拒绝 |
| 2 | 会话加载 `vuln-knowledge-authoring` 技能，LLM 按 SKILL.md 的步骤产出四件套 | 无 shell：不能跑命令，只能用文件工具写 |
| 3 | 点「校验」→ 服务端跑 `validate.py --strict --base <PACK_ROOT>` | 不过 → 只显示错误，不许采纳；错误回灌对话让 LLM 自修 |
| 4 | 点「采纳」→ diff 预览 | diff：文件增删改、entry 增删、CVE 增删、severity 分布变化、**词表覆盖项与影响面** |
| 5 | 采纳：原目录备份到 `.drafts/<product>.bak.<ts>`，草稿合并进 `<product>/`，重载 Pack（重算签名 → 重新 `Load`） | 写失败回滚 |

**新增表 `knowledge_drafts`**：

```sql
CREATE TABLE IF NOT EXISTS knowledge_drafts (
  id            TEXT PRIMARY KEY,
  product       TEXT NOT NULL,
  conversation_id TEXT,
  status        TEXT NOT NULL DEFAULT 'editing',  -- editing|validated|adopted|discarded
  dir           TEXT NOT NULL,
  validation    TEXT,                             -- JSON: 校验结果
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

会话复用现有 `conversations`（`agent_key` + `llm_profile_id`），额外挂 `draft_id` 关联。

---

## 8. 页面

### 8.1 顶部统计卡（全部现算，无新表）

| 卡片 | 来源 |
|---|---|
| 知识包（产品）数 | 包根下产品目录数 |
| 利用面总数 + severity 分布条 | 各 `playbook.yaml` 的 `entries[].severity_hint` 聚合 |
| 能力词条数 | 有效词表条目数（基线 + 产品私有 + 覆盖后） |
| 判定信号规则数 | 同上 |
| CVE 快照数 | 各包 `vulns.jsonl` 行数 |
| 覆盖技术栈数 | `signals.yaml` 的 techs 数 |

### 8.2 实战度量区

来自 `knowledge_round_metrics` + `tasks.vuln_knowledge_enabled`：近 7/30 天开启知识包的任务数、命中利用面（armed）、被解锁（granted）、待解锁（parked）、被版本否掉（na）、**漏判候选（missed_signal）**、**过授（orphan_grant）**。

`missed_signal` 是「词表/信号缺口」，直接反哺生成：点一下带着缺口清单开生成会话。

### 8.3 明细

点产品行 → 抽屉/详情页：该产品的利用面列表（entry 名、surface 类型、`severity_hint` 徽章、CVE 列表、前置 `requires` 摘要、`grants`、来源证据）、CVE 列表、能力覆盖（哪些能力由该产品的 signals 授予、哪些能力被本产品覆盖、覆盖影响面）。

---

## 9. API 草案

```
GET    /api/knowledge/overview                     统计卡 + 实战度量
GET    /api/knowledge/packs                        产品列表（含 severity 分布、冲突标记）
GET    /api/knowledge/packs/{product}              明细
GET    /api/knowledge/packs/{product}/files        文件树
GET    /api/knowledge/packs/{product}/files/{path} 读
PUT    /api/knowledge/packs/{product}/files/{path} 写
DELETE /api/knowledge/packs/{product}
POST   /api/knowledge/drafts                       建草稿（产品名）
GET    /api/knowledge/drafts                       草稿列表
POST   /api/knowledge/drafts/{id}/validate         服务端跑 validate.py --strict --base
POST   /api/knowledge/drafts/{id}/adopt            采纳（备份→合并→热重载）
POST   /api/knowledge/drafts/{id}/discard          丢弃
```

生成对话复用 `POST /api/conversations`（`agent_key=knowledge_author` + 关联 `draft_id`）。

---

## 10. 必须一起动的文件清单

| 文件 | 改什么 |
|---|---|
| `surface/pack.go` | `Load` 聚合 + 覆盖合并 + 冲突隔离 + 布局嗅探 |
| `agent/knowledge.go` | `knowledgeFileSignature` 排除 `.drafts` |
| `knowledge/vuln/validate.py` | `--base` 分层校验 + `overrides` 声明检查 + 可选 CVE 存在性核验 |
| `skills/vuln-knowledge-authoring/scripts/{pack_root.sh,validate_pack.sh}` | 目录说明与 `--base` 用法（只读副本，走 `sync_pack.sh` 同步） |
| `skills/vuln-knowledge-authoring/SKILL.md` | 产物目录说明（草稿区、覆盖文件写法、来源证据字段） |
| `server/assembly.go` | `ToolResolve` 支持 `no_shell` agent（剔除 `Bash`） |
| `agent/chat.go` | 装配层按 agent 填 `DisallowedTools` |
| `db/schema.sql` + `db/config.go` + `db/db.go` | `agents.no_shell` 列（+ 内置 `knowledge_author` 种子 + `web_search=true`） |
| `server/server_mgmt.go` | agent 管理接口支持 `no_shell` |
| 新增 `server/knowledge_*.go` | 知识包页 API |
| 新增表 `knowledge_drafts` | 见 §7 |
| worker 侧 | `validate_pack.sh` / `pack_root.sh` 解析逻辑同步（脚本是只读副本） |

---

## 11. 迁移与兼容期

1. 现有 `knowledge/vuln`（根层 `capabilities.yaml` + `signals.yaml` + `playbooks/*.yaml` + `vulns/*.jsonl`）→ 新布局：**根层两份词表原地不动**（它们就是基线），`playbooks/<product>.yaml` → `<product>/playbook.yaml`，`vulns/<product>.jsonl` → `<product>/vulns.jsonl`。一次脚本化迁移 + git mv。
2. 加载器嗅探布局，新旧同时可用；迁移完成并验证后再删老分支代码。
3. 迁移期间 `validate.py` 两种布局都要能校验。

---

## 12. 风险与未决项

| 风险 | 缓解 |
|---|---|
| 词表覆盖悄悄改变别的产品的判定 | 覆盖必须显式声明 + 页面标注影响面；优先写 signals 层 |
| 草稿区在包根下，被打包分发到 worker | 聚合器跳过 `.` 开头目录；体积影响可忽略（worker 只读副本） |
| 联网抓回内容夹带 prompt injection | 内容只当证据；采纳走人工 diff；不在包里存「可执行指令」 |
| LLM 编造 CVE 号 | 校验器可选权威源核验；核不上标「待核」 |
| 无 shell 后 agent 无法自检 | 校验改服务端动作，错误回灌对话 |
| 坏包打挂全局 | 冲突/错误只跳过对应产品包，其余照常加载，页面标红 |

**未决（实现期再定，不阻塞）**

- 页面前端框架与现有 skills 页的复用程度；
- `knowledge_drafts` 是否需要 `owner` / 多用户隔离字段；
- CVE 权威源核验的默认数据源（NVD vs OSV）与限频策略；
- 知识包页是否需要「回滚到上一个版本」按钮（当前只保留 `.bak.<ts>` 目录）。

---

## 13. 验收标准

1. 旧布局知识包在迁移前后加载结果一致（entries / vulns / capabilities / signals 全等）；
2. 产品包省略词表 → 继承基线，加载无错；
3. 产品包覆盖某能力且已声明 → 生效，页面显示「被 N 个产品覆盖」；
4. 产品包覆盖但未声明 → 该包被跳过并标红，其余包照常加载；
5. `validate.py --base` 对继承包与覆盖包都能给出正确的通过/失败结论；
6. `knowledge_author` 会话中**看不到** `Bash` 工具；即使强行构造调用也返回 deny；
7. `knowledge_author` 能发起网络搜索与网页抓取，且抓取在流量记录里可查；
8. 草稿未经校验不能采纳；采纳后知识包热更新生效（下一轮判定用新包），且原包有 `.bak.<ts>` 备份。
