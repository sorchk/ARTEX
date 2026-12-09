# 校验项契约（CHECKS）

> 本文件是 `validate.py` 的**判定口径唯一定义**。
> 校验器实现它、signals/playbooks 数据按它写、SKILL 按它教 AI 写。三者必须一致。
> 口径变更先改本文件，再改实现与数据。

---

## 0. 总览

现有 13 项检查保持编号不变，新增 **8 项**（编号 14–21）。`validate.py` 的 docstring 与 README §8 必须与本表一致。

| 编号 | 检查 | 级别 | 数据来源 |
|---|---|---|---|
| 14 | 每条能力至少有一个授予来源 | error | capabilities × (signals ∪ playbooks) |
| 15 | entry 的 requires 前置悬空或循环 | error | playbooks × signals × playbooks |
| 16 | `exclude` 必填 | error | signals |
| 17 | 否定守卫覆盖检查 | warn | signals |
| 18 | 版本正则只能捕获两段版本 | warn | signals |
| 19 | `grants` 每条能力需有 probe/success_criteria 支撑 | error | playbooks |
| 20 | 区间重叠与开闭区间混用 | error / warn | playbooks × vulns |
| 21 | `probe_group` 引用必须存在 | error | playbooks |

分层布局（`<product>/playbook.yaml` 存在即自动启用，判定规则见 §11）另有 **9 项**（编号 22–30，
27–29 是「同一个 id 只能有一个定义」的门禁，30 是「声明了就得有条目」），只在分层模式下生效。
老布局（`--layout legacy`）
**不跑**这九项，输出与引入分层支持之前逐字节一致。

| 编号 | 检查 | 级别 | 数据来源 |
|---|---|---|---|
| 22 | 覆盖声明缺失（改基线已有条目必须在 `overrides` 里声明） | error | `<product>/capabilities.yaml` × 根基线词表 |
| 23 | 覆盖影响面（被覆盖能力被声明方以外的产品引用） | error | 覆盖文件 × 各产品 playbook / signals |
| 24 | 私有能力跨产品引用 | error | 各产品有效词表 × 各产品 playbook / signals |
| 25 | 产品身份唯一口径（产品目录名 == playbook 的 `product` 字段） | error | `<product>/playbook.yaml` × 产品目录名 |
| 26 | entry 证据字段（`sources`） | error / warn | `<product>/playbook.yaml` 的 `entries[].sources` |
| 27 | 覆盖文件内部结构（同一文件里重复 id） | error | `<product>/capabilities.yaml` 的 `capabilities[]` |
| 28 | 跨产品口径冲突（同一 id 被两个产品改成不同内容） | error | 各产品 `capabilities.yaml` × 基线词表 |
| 29 | 技术规则越界声明（`<product>/signals.yaml` 里写别的产品的 tech） | error | `<product>/signals.yaml` 的 `techs[]` × 目录名 |
| 30 | 覆盖声明悬空（`<product>/signals.yaml` 的 `overrides` 声明了却没有对应条目） | error | `<product>/signals.yaml` 的 `overrides[]` × `caps[]` |

`--strict` 把 warn 升级为 error。**阶段 0 验收线是「零 error」**，warn 允许存在但每条都要有解释。

**warn 不阻塞**：默认模式下 warn 只打印、不影响退出码（退出码 0 = 无 error）；只有 `--strict` 才把 warn 当 error。跨 entry 的 surface 区间重叠（20c）会产出几十条 warn，这是**正常的真实信号** —— 跨 entry 重叠普遍存在，`probe_group` 是解药（见 §7）。**不要为了压 warn 数字去改区间数据。**

---

## 1. 检查 14：授予来源覆盖

**规则**：capabilities.yaml 中每条能力 `id`，至少满足其一：

- signals.yaml 的 `caps[]` 中存在某条规则，其 `cap` 字段等于该 id；
- signals.yaml 的 `techs[].grants[]` 中出现该 id（**认出产品即授予的能力**，如 `info.banner` / `info.version`）；
- 任一 playbook entry 的 `grants[]` 中出现该 id（`grants` 元素形如 `cap@scope`，比较 `cap` 部分）。

**级别**：error。**输出**：按 category 分组列出所有无来源的能力 id。

**必须把 `techs[].grants` 计入**：否则 `info.banner` 这类只在 techs 段授予的能力会被误报成死词表（实测曾把 18 条报成 17 条之外的假阳性）。

**理由**：能力词表里躺着一批永远不会被授予的「死词表能力」，它们让 `requires` 永远判不满足，也让词表看起来比实际能力面大。

**注意**：本检查只判定「有没有来源」，不判定「来源是否合理」。来源是否合理由检查 15 / 19 把关。

---

## 2. 检查 15：requires 前置悬空 / 循环

**规则**：对每个 entry 的 `requires.all_of` 与 `requires.any_of` 中引用的每个 `cap@scope`：

- **悬空**：该 cap 既没有任何 signals 规则覆盖，也没有任何 entry 的 `grants` 覆盖 → error（前置无法获得，entry 永远 parked）。
- **循环**：该 cap 的**唯一**授予来源就是本 entry 自己的 `grants` → error（自证循环，要求一个只有测成之后才有的能力）。

**级别**：error。

**注意**：`none_of` 里的 cap 是「排除项」，不是前置，**不参与本检查**。

**判定顺序**：先查悬空（无任何来源），再查循环（有来源但唯一来源是自己）。两者都不触发则通过。

### 能力边界：只能抓「直接循环」

本检查的循环判定是**纯静态的来源比对**，因此只能抓**直接循环**：

> 某能力的唯一授予来源是某个 entry 的 `grants`，而该 entry 的 `requires` 又引用这个能力。

**抓不出来的「语义循环」**：当该能力**另有 signals 规则来源**时，按上面的规则它「有来源」，
因此不会判为循环 —— 但业务上它可能仍然是循环前置。典型例子：

- `bladex_jwt_signkey_forge` 的 `requires` 要求 `auth.jwt_sign_key`；
- 而 `auth.jwt_sign_key` 有 signals 规则（`sig_auth_jwt_sign_key`「JWT 签名密钥已拿到」）；
- 于是按规则「有来源、非自身 grants」→ 判通过；
- 但该 entry 的 probe s1 本身就是「取得签名密钥」——**先有密钥才排队，排队才能拿到密钥**，
  业务上是死锁。

这类问题只能靠 SKILL 的禁止清单约束（「不要把 entry 自己的 probe 步骤产物写成它的 `requires` 前置」），
校验器无法自动发现。校验器的汇总输出会在前置循环计数为 0 时打印这条提示，避免「零错误」被误读成
「没有循环前置」。

**为什么不做传递闭包判定**：要抓语义循环，需要知道「这个 signal 授予的能力，是不是只有跑完
这条 entry 的 probe 才能拿到」——这是 probe 与 signal 之间的语义关系，静态检查拿不到；
若强行把「signal 授予的能力」都算作可独立获得，会把大量合法前置（`db.query_read` 之类）
误报成循环。宁可漏判不可误判，与本知识包的第一原则一致。

---

## 3. 检查 16：`exclude` 必填

**规则**：signals.yaml 每条 `caps[]` 规则必须有非空 `exclude` 字段。

**级别**：error。

**理由**：只写 `match` 不写 `exclude` 的规则，遇到「未收到」「未能下载到」「控制台不可访问」这类否定结论会误授能力。宁可漏判不可误判是本知识包的第一原则，`exclude` 是它的机器化落点。

---

## 4. 检查 17：否定守卫覆盖

**规则**：`match` 中出现下列「可被否定前缀触发」的词时，`exclude` 必须覆盖对应的否定词。

| 触发词 | `exclude` 必须覆盖的否定词之一 |
|---|---|
| 可访问 | 未 / 不 / 无法 / 不可 |
| 收到 | 未 / 不 / 没 / 无 |
| 成功 | 未 / 不 / 没 / 无 |
| 下载到 | 未 / 不 / 没 / 无法 / 未能 |
| 读到 | 未 / 不 / 没 / 无法 / 未能 |
| 拿到 | 未 / 不 / 没 / 无法 / 未能 |

**级别**：warn。

**实现**：逐触发词检查 `exclude` 字符串中是否出现该行任一否定词（子串匹配即可，不要求紧邻）。缺哪个触发词就单独报一条 warn，指名是哪个词没被挡住。

**理由**：否定守卫在代码里按「分句内、命中词前 12 字符窗口」实现（DESIGN-v2 §2.1）。本检查是它的静态近似——静态只能提示，运行时才真正拦截。

---

## 5. 检查 18：版本正则只捕获两段版本

**规则**：signals.yaml 每个 tech 的 `version_patterns[]`，其**捕获组 1 必须是三段版本且三段全部必需**，即形如 `(\d+\.\d+\.\d+)`。

**级别**：warn。

**实现**：**检查捕获组的正则文本结构**，不要拿样本串去 `search`。原因：所有 `version_patterns` 都要求产品名前缀（`\bh2\s*v?`、`tomcat `、`blade-…\.jar`），裸版本串（如 `1.4.197`）永远搜不到 —— 早期实现拿裸样本去 search，导致 12 条 pattern 全部被误报。

判定细则（只看捕获组 1，因为引擎按捕获组 1 取版本号）：

| 捕获组 | 是否合格 | 原因 |
|---|---|---|
| `(\d+\.\d+\.\d+)` | ✅ | 三段全部必需 |
| `(\d+\.\d+(?:\.\d+)?)` | ❌ | 第三段可选，可能只产出 `1.4` |
| `(\d+\.\d+)` | ❌ | 只有两段 |
| `(\d+(?:\.\d+)*)` | ❌ | 段数不定 |
| `(\d+\.\d+\.\d+)?` | ❌ | 整组可选，可能拿不到版本 |
| 没有捕获组 | ❌ | 引擎按捕获组 1 取版本，没有捕获组就拿不到版本 |

**理由**：两段版本被补 0（`1.4` → `1.4.0`）后与 `>=1.4.197` 比较会得出「不在区间内」的假阴性 —— 这是 v1 附录 B 记录过的真实错误。

---

## 6. 检查 19：`grants` 必须有 probe / success_criteria 支撑

**规则**：每个 entry 的 `grants[]` 中每条能力，必须能在该 entry 的 `probe[].expect`、`probe[].title`、`probe[].action`、`success_criteria[]`、`detect[]` 的文本中找到对应验证。

**关键词映射表**（能力 id → 命中任一即算有支撑）：

```
exec.cmd              → 执行 / 命令 / cmd / whoami / id / 回显
exec.jvm_reflection   → 反射 / reflection / invoke
exec.jvm_deser        → 反序列化 / deserialize
exec.script_eval      → 脚本 / 表达式 / eval
file.read             → 读取 / 文件 / 内容 / cat
file.write            → 写入 / 落盘 / 文件 / outfile
file.upload           → 上传 / 文件
file.exec             → 执行 / 命令
file.list_dir         → 目录 / 列目录
db.query_read         → 查询 / select / 注入 / sql
db.query_write        → 写入 / insert / update / sql
db.ddl                → ddl / create / 表 / alter
db.create_function    → create function / 函数
db.exec_cmd           → 命令 / 执行
db.file_read          → load_file / 文件
db.file_write         → into outfile / 写入 / 文件
db.list_tables        → 表名 / 库表
auth.session_user     → 登录 / 普通用户 / 用户态
auth.session_admin    → 管理员 / admin / 管理
auth.api_key          → api key / apikey / key
auth.password_known   → 凭据 / 密码 / 口令
auth.jwt_sign_key     → jwt / sign / 签名密钥 / 密钥
info.version          → 版本 / version
info.banner           → banner / 标志 / 标题
info.source_code      → 源码 / source
info.config_file      → 配置 / config / 配置文件
info.env              → 环境变量 / env
info.db_schema        → 表结构 / schema / 库表结构
info.error_trace      → 报错 / 堆栈 / trace / 异常栈
input.query_param     → 参数 / param / query
input.path_param      → 路径参数 / path
input.header          → 头 / header
input.cookie          → cookie
input.json_body       → json / 请求体
input.xml_body        → xml
input.file_upload     → 上传 / 文件
input.jdbc_url        → jdbc / 连接串
input.expression      → 表达式 / expression
input.template        → 模板 / template
input.log_message     → 日志 / log
net.tcp_open          → 端口 / 开放 / tcp
net.http_service      → http / 响应 / 200 / 页面
net.outbound_http     → 外带 / 回连 / 我方收到 / 主动
net.internal_reach    → 内网 / 内网地址 / 内网可达
net.no_egress         → 出网 / 出网受限 / 无法出网
net.dns_resolve       → dns / 解析
net.dns_control       → dns / 解析
svc.jdbc_exposed      → jdbc / 数据库端口
svc.admin_console     → 控制台 / console / 后台
svc.debug_port        → 调试端口 / debug
crypto.key_material   → 密钥 / 私钥 / salt / 材料
crypto.hash_crackable → 哈希 / hash / md5 / sha1
```

**级别**：error。

**理由**：这条是「过度授予」的主闸门。`grants` 授了 probe 根本没验证过的能力，会让下游把没拿到的东西当成拿到了。

---

## 7. 检查 20：区间重叠与开闭区间混用

分三个子项：

- **20a（error）**：同一个 entry 的 `requires.version.ranges` 内部区间互相重叠 → 报错（同一利用面同时声称覆盖两段相交版本，语义不可能同时成立）。
  - **例外**：一条无上界的宽区间（`>=1.0.0`）包住另一条窄区间（`>=2.0.0 <3.0.0`）是 OR 语义下的「兜底 + 特例」写法，冗余但合法，只 warn；只有两条**都有明确上界**且彼此相交才是自相矛盾。
- **20b（warn）**：同一 product 在 `vulns/*.jsonl` 中混用 `<X` 与 `<=X` 两种边界风格 → warn，提示统一风格（`<=2.0.204` 与 `>=1.4.197` 混用时，边界版本到底在不在区间内靠约定而不是靠格式）。
- **20c（warn）**：**同一 product、不同 entry 的 `requires.version.ranges`（surface 区间）有交集** → warn，列出重叠的 entry 对，提示用 `probe_group` 或拆分产品线区分。

**20c 为什么用 surface 区间而不是 `affected_versions`**：surface 区间（`entry.requires.version.ranges`）回答「这个利用面在哪些版本存在」，它重叠才意味着**同一个版本会被多条 entry 重复探测** —— 这正是 `probe_group` 去重机制（§8）的依据。CVE 区间（`vulns` 的 `affected_versions`）回答「这个编号在哪些版本受影响」，按「区间跟着 CVE 号走」原则本来就允许多个 entry 引用同一个 CVE，跨 entry 比较意义不大。

**20c 不作为 error**：不同利用面覆盖重叠版本是合法的（一个版本可以同时受多个 CVE 影响）。

**跨 entry 重叠普遍存在，`probe_group` 是解药。** 当前数据里 H2 三条 entry 都是 `>=1.4.197`、BladeX 的 4.8.x 有 4 条 entry，20c 会产出几十条 warn —— 这是**正常的真实信号**，不是数据错误。warn 不阻塞：只有 `--strict` 才把 warn 升级为 error。**不要为了压 warn 数字去改区间** —— 区间反映的是「利用面在哪些版本存在」这个客观事实，改区间只会制造假阴。真正要消除重复探测时，用 `probe_group` 把语义重叠的 entry 归组。

**级别**：见各子项。

**实现要点**：
- 区间解析必须区分开闭：`<X` 是**开区间**上界（不含 X），`<=X` 是**闭区间**上界（含 X），`>X` 开下界，`>=X` 闭下界，`=X` 闭区间单点。**原实现把 `<` 当闭区间，已修正。**
- 重叠判定：取 `max(lo)` 与 `min(hi)`，公共部分非空（`max(lo) < min(hi)`）即重叠；`max(lo) == min(hi)` 时公共部分至多一个点，需两边边界**都闭**才算重叠 —— 所以 `<2.0.206` 与 `>=2.0.206` **不重叠**（开上界 vs 闭下界），而 `<=2.0.206` 与 `>=2.0.206` 重叠。
- 无法解析的区间（如 `>=1.4.197.Final`）→ 不参与重叠判定，单独报 warn「区间含非数字后缀，无法精确比较」。

---

## 8. 检查 21：`probe_group` 引用必须存在

**规则**：`probe_group` 支持两种写法：

- **列表形式** `probe_group: [entry_a, entry_b]`：每个被引用 entry id 必须存在于同一 playbook 文件 → 否则 error。
- **命名形式** `probe_group: group_name`：若该 playbook 文件顶层存在 `probe_groups:` 映射，则 `group_name` 必须是其中一个键 → 否则 error；若文件没有 `probe_groups:` 映射，命名形式视为合法（组名仅用于调度层分组）。

**级别**：error。

**理由**：`probe_group` 是 DESIGN-v2 §2.6 的重叠去重机制（同组只排最高优先级的一条，测败后轮换）。引用不存在的 entry 会让去重静默失效。

---

## 9. 数据侧对应义务

| 检查 | 数据侧要做的事 |
|---|---|
| 14 | 每条能力要么有 signals 规则，要么有 entry `grants`；17 条死能力必须补 signals 规则或补 grants |
| 15 | `requires` 的前置必须可获得；`bladex_jwt_signkey_forge` 的 `auth.jwt_sign_key` 前置要改成可独立获得的能力（注意：本检查抓不出这种语义循环，见 §2 能力边界） |
| 16 | 23 条无 exclude 的 signals 规则全部补 `exclude` |
| 17 | 三条 P0 否定误判（`sig_svc_admin_console` / `sig_net_outbound_http` / `sig_info_source_code`）的 `match` 要改写，`exclude` 要覆盖上表否定词 |
| 18 | `techs[].version_patterns` 要能匹配三段版本 |
| 19 | `grants` 每条能力都要在 probe / success_criteria 文本里有对应验证词（关键词表见 §6） |
| 20 | entry 内区间不重叠；同 product 区间风格统一；重叠 entry 对用 `probe_group` 区分 |
| 21 | `probe_group` 引用的 entry 都要存在 |
| 22 | 产品覆盖文件里**每一条**与基线不同的能力，都必须在 `overrides` 里写 `{id, reason}`；`reason` 非空 |
| 23 | 被覆盖的能力若被别的产品引用，覆盖头要加 `allow_cross_product: true` + 非空 `reason`，或改成产品私有能力 |
| 24 | 私有能力只用在自己产品的 playbook / signals 里；别的产品要用的能力必须进基线词表 |

### `playbook_entry` 的两种写法

`vulns/*.jsonl` 的 `playbook_entry` 同时接受**字符串**与**字符串数组**，按集合语义去重：

```jsonl
{"cve":"CVE-2018-10054", ..., "playbook_entry":"sql_alias_exec"}
{"cve":"CVE-2025-70982", ..., "playbook_entry":["bladex_import_user_noauthz","bladex_import_user_role_escalation"]}
```

- 数组形式用于「一个 CVE 对应多条利用面」——例如一条 entry 拆成「未授权写入」+「导入即提权」。
- `null` / `""` / `[]` 都表示「尚未编写利用面」。
- 数组元素必须是字符串；含非字符串元素或整体不是字符串/数组时报 error（不静默丢弃）。
- 相关交叉引用（vulns → playbook 的存在性检查）按集合语义走，任一 id 不存在即 error。

---

## 10. 校验器实现约定

- 新检查编号 14–21，函数名 `check_grant_sources` / `check_entry_preconditions` / `check_exclude_present` / `check_negative_guard` / `check_version_pattern` / `check_grants_support` / `check_version_ranges` / `check_probe_group`。
- 分层布局的检查 22–24 由 `merge_capabilities` / `check_overrides` / `product_effective_table` / `validate_pack` 承担（见 §11–§13）。检查 26 由 `check_entry_sources` 承担（见 §15）。检查 27 由 `merge_capabilities` 承担、检查 28 由 `check_cross_product_conflicts` 承担、检查 29 由 `check_signals` 承担（见 §16–§18）。
- 每条检查独立函数，统一签名 `(path_or_obj, rep, ...) -> None`，通过 `rep.error(where, msg)` / `rep.warn(where, msg)` 报告。
- 报错位置（`where`）必须能定位到具体文件与键路径，例如 `signals.yaml:caps[sig_svc_admin_console].exclude`。
  分层模式下 `where` 用相对 PACK_ROOT（或 `--base`）的路径，例如 `alpha/playbook.yaml#entries[0]`、
  `beta/vulns.jsonl:3` —— 两个产品各有一份 `playbook.yaml`，不带产品前缀就分不清是哪一家。
  老布局保持只写文件名（`playbook.yaml#entries[0]`），输出逐字节不变。
- 汇总输出末尾追加一行：「授予来源缺失 N 条 / 前置悬空 N 条 / 前置循环（仅直接循环）N 条 / 缺 exclude N 条 / 否定守卫不足 N 条 / 版本正则两段 N 条 / grants 无支撑 N 条 / 区间问题 N 条 / probe_group 失效 N 条」。前置循环计数为 0 时额外打印一条提示，说明检查 15 只能抓直接循环（见 §2 能力边界）。
- 分层模式在上一行之后再追加一行：「覆盖未声明 N 条 / 覆盖影响面 N 条 / 私有能力跨产品 N 条」。老布局不打印这一行，保证 `--layout legacy` 的输出逐字节不变。
- 分层模式再追加一行：「证据不足（检查 26） N 条」（见 §15）。老布局不打印这一行。
- 分层模式的 22–24 汇总行继续往右追加：「覆盖结构无效 N 条 / 跨产品口径冲突 N 条」（检查 27/28，见 §16–§17）；检查 29 沿用 `override_undeclared` 计数键，不单列。
- `playbook_entry` 必须同时接受字符串与字符串数组（见 §9）。
- **不改动**既有 13 项检查的语义与编号。

---

## 11. 检查 22：覆盖声明缺失

**布局前提**：一级子目录里存在 `playbook.yaml` → 该目录是一个产品，走分层布局；老布局（`playbooks/*.yaml`）不跑本检查。点开头的目录（如草稿区 `.drafts/`）永远不是产品。

**包根的非产品容器目录**：包根允许存在几个**确知不是产品**的容器目录，加载器按白名单跳过它们，不把它们当产品目录：

| 目录 | 用途 |
|---|---|
| `playbooks/`、`vulns/` | 老布局的两个容器目录（迁移前的残留，迁移后应当被删掉） |
| `tests/` | 校验器与迁移等价性的单元测试 |
| `examples/` | 端到端演算文档 |
| `__pycache__/` | Python 跑过之后留下的字节码目录 |

校验器侧与加载器侧**共用同一份容器白名单**：Go 在 `surface/packlayer.go` 的 `packContainerDirs`，
Python 在 `validate.py` 的 `PACK_CONTAINER_DIRS`（两份名单内容必须一致，
`knowledge/vuln/tests/test_layered_layout.py` 有交叉校验）。加载器侧的**产品目录枚举**
（`surface/packimpact.go` 的 `productDirNames`）同样按白名单跳过容器目录，所以容器目录里的
覆盖文件既不参与覆盖检查，也不会把合法产品包打成跨产品冲突（`override_cross_product`）。
校验器侧的产品目录枚举（`validate.py` 的 `_product_dirs`）也跳过容器目录，
所以容器目录里的 `playbook.yaml` 不会被当成产品。

白名单是白名单，不是「只认含 `playbook.yaml` 的目录」那种宽松做法：**白名单外的目录缺 `playbook.yaml` 照样报 `product_load_failed`** ——「产品目录丢了 playbook.yaml」必须显式炸出来，不能变成静默丢包。

**覆盖文件**：`<pack_root>/<product>/capabilities.yaml`，形如

```yaml
version: 1
overrides:
  - id: exec.cmd          # 必须与下面被改的条目 id 一致
    reason: 本产品的 exec.cmd 判定依据不同（无 shell 回显）
capabilities:
  - id: exec.cmd
    ...                   # 与基线不同的完整定义
```

**规则**：覆盖文件里每一条 `capabilities[]` 按**六状态顺序**（顺序本身是语义）判定：

| 状态 | 条件 | 结果 |
|---|---|---|
| 1 产品私有能力 | id 不在基线词表里 | 允许，无需声明，直接进全局词表 |
| 2 等同继承 | 与基线条目**逐字段相同** | 允许，无需声明（用基线定义） |
| 3 显式覆盖 | 与基线不同，且 `overrides` 里声明了该 id（`reason` 非空） | 允许，用产品版本 |
| 4 未声明漂移 | 与基线不同，且没声明 | **error**（报错位置 `<product>/capabilities.yaml:capabilities[i]`），该产品包被拒绝 |
| 5 声明缺失 | `overrides` 声明了 id，但文件里没有该条目 | **error**（报错位置 `<product>/capabilities.yaml:overrides`），该产品包被拒绝 |
| 6 声明无效 | `overrides` 条目 `reason` 为空/空白（或缺 `id`） | 视为没声明：`reason` 为空的声明报 **error** 并按「未声明漂移」处理，同一个 id 只报一次 |

**「逐字段相同」的比对口径**（与 Go 加载器的 `capabilityContentEqual` 一致）：

- `id` / `name` / `category` / `negative` / `deprecated`：精确比较（**不去空格**）；
- `granted_by` / `grants`：各自去首尾空白后比较；
- `scopes` / `implies`：按**集合**比较（顺序无关、重复不计）。

所以「只是把 `scopes` 换了个顺序」**不算**漂移，不需要声明。

**继承语义**：产品目录里没有覆盖文件 ＝ 整份继承基线，有效词表就是基线，检查 22–24 对它不产生任何条目。

**基线缺失**：根目录没有 `capabilities.yaml` 时按空基线处理（不报错）；此时产品覆盖文件里的每条能力都是「产品私有能力」。

**级别**：error。**计数键**：`override_undeclared`。

---

## 12. 检查 23：覆盖影响面

**为什么有这条**：能力定义在运行时的查表是**全局**的，无法只对一个产品生效。所以允许覆盖，但必须让作者知道「这一改会影响谁」。采用「重路径 + 影响面门禁」：加载器算出被覆盖能力 id 的影响面集合，影响面含声明方以外的产品时，该产品包被跳过并标红 —— 除非覆盖头显式放行。

**影响面集合**（引用来源，与 Go 侧 `capabilityImpactSet` 一致）：

1. entry 的 `requires.all_of` / `any_of` / `none_of` 里的 `cap`；
2. entry 的 `grants[].cap`；
3. 能力定义 `implies` 链（含**上游闭包**：改一个能力会连带影响所有能推出它的更强能力）；
4. `granted_by` 里点到的 signal 所授予的能力（`granted_by` 里出现的 signal id → 该 signal 的 `cap`）；
5. `signals.techs[].grants[].cap`（按 tech 的 `product` 归属）。

**判定**：

- 影响面里只有声明方自己 → 不报（自产自用是正常覆盖）。
- **已作废的产品包不计入影响面**（合并失败的产品先出局，再做影响面判定）：坏包不该把健康产品的覆盖判红。
- 影响面里有别的产品 → **error**，报错位置 `<product>/capabilities.yaml:overrides`，消息里列出受影响产品。
- **放行条件**：该 id 的 `overrides` 条目同时满足 `allow_cross_product: true` **且** `reason` 非空。

> 注意：关键名是 `allow_cross_product`（plan 文本里出现过的 `allow_cross_project` 是笔误，代码只认 `allow_cross_product`）。

**级别**：error。**计数键**：`override_impact`。

---

## 13. 检查 24：私有能力跨产品引用

**私有能力**：出现在某产品有效词表里、但**不在基线词表**里的 id（即这个产品自己新增的能力）。

**规则**：私有能力只允许被**声明它的产品**的 playbook / signals 引用。别的产品的 entry / techs 引用它 → **error**，报错位置是被引用方之外的那个「引用方」：

- `<referencing_product>/playbook.yaml`：`引用了产品 X 的私有能力 cid`。

**与加载器的分工**：加载器会跳过**引用方**的产品包；校验器只报错，不执行跳过（校验器不改数据）。

**有效词表怎么算**：基线全集 ∪ 该产品覆盖文件里的私有 id ∪ 显式覆盖 id；没有覆盖文件的产品＝基线全集（此时它不可能新增私有能力）。

**级别**：error。**计数键**：`private_cap_shared`。

**产品级 signals 的 `product` 回落**：`<product>/signals.yaml` 里的 `techs[].product` 省略时按所属产品补齐（与 Go 侧 `if t.Product == "" { t.Product = product }` 一致），基线 `signals.yaml` 没有归属产品、仍必须显式写。补齐后的归属同时进入检查 23 的影响面，否则这批 `grants` 会让门禁静默失效。

**`implies` 环只报一次**：分层模式会把基线词表与各产品有效词表合成一张图再查一次，基线自身的环已由 `check_capabilities` 报过，合表那一次按「环的节点集合」去重，只报基线图里没有的新环（覆盖新增边引入的环照报）。

**分层模式下检查 1–21 的落地**（R2b）：按产品各跑一遍，能力存在性用该产品的有效词表；跨产品交叉检查（CVE 的 `playbook_entry` 是否存在、CVE 产品一致性）逐产品成立。检查 14 用「运行时的全局词表」＝基线 ∪ 各产品有效词表；`implies` 环在合表后只查一次，避免同一个基线问题按产品数重复报 N 次。

---

## 14. 检查 25：产品身份唯一口径

**规则**：分层布局里，产品身份**只有一个口径：产品目录名**。`<product>/playbook.yaml` 的
`product` 字段必须与目录名**完全一致**（大小写敏感、不归一化）。不一致 → **error**。

**为什么必须一致**：加载器用目录名当产品键（覆盖文件查找、被作废产品的利用面撤销、
CVE 归属都按目录名走）；playbook 字段若与目录名不同，两套口径会对不上，
出现「被判作废的产品包的利用面还留在包里」「CVE 记在 A 产品、利用面挂在 B 产品」这类错位。

**两边的落地**（口径必须一致）：

| 侧 | 行为 |
|---|---|
| Go 加载器（`surface/packlayer.go`） | 目录名与 `product` 字段不一致 → 记一条 `product_load_failed` issue（`Product`＝目录名），**整个产品包不加载**（利用面与 CVE 都不进包） |
| Python 校验器（`validate.py` 的 `check_playbook`） | 目录名与 `product` 字段不一致 → **error**（报错位置 `<product>/playbook.yaml`），文案含两个值 |

**老布局**（`playbooks/*.yaml`）没有目录名可比，**不跑本检查**：`product` 字段非空即可
（老布局里 `product` 就是产品键本身）。

**级别**：error。**计数键**：Go 侧计入 `product_load_failed`；Python 侧计入 `rep.errors`。

---

## 15. 检查 26：entry 证据字段（sources）

**作用域**：分层布局（`<product>/playbook.yaml`）下的**每条 entry**。老布局（`--layout legacy`）
**不跑**本检查 —— 老布局的输出必须与引入分层支持之前逐字节一致（R2c）。

**为什么要这条**：利用面（entry）是对外承诺的事实主张，没有来源就只是结论。知识包里的
每个利用面都必须能指回一份可核对的公开材料（厂商公告 / CVE 库 / 技术文章 / PoC 仓库），
并记下检索日期 —— 否则半年后没人说得清这条利用面是从哪来的、现在还成不成立。

**字段形状**（与 Go 侧 `EntrySource` 一一对应，YAML 键名相同）：

```go
type EntrySource struct {
    URL       string `yaml:"url" json:"url"`
    FetchedAt string `yaml:"fetched_at" json:"fetched_at"`
    Kind      string `yaml:"kind" json:"kind"` // vendor_advisory | cve_db | blog | poc_repo
    Verified  bool   `yaml:"verified" json:"verified"`
}
```

```yaml
sources:
  - url: "https://example.com/advisory"
    fetched_at: "2026-01-15"
    kind: vendor_advisory
    verified: true
```

**规则**：

| # | 规则 | 级别 | 报错位置 |
|---|---|---|---|
| 1 | entry 必须有 `sources`，且**至少 1 条** | **error** | `<product>/playbook.yaml#entries[i]` |
| 2 | 每条 source 的 `url` 必须非空（非空串） | **error** | `…#entries[i].sources[j]` |
| 3 | 每条 source 的 `kind` 必须在 `vendor_advisory` / `cve_db` / `blog` / `poc_repo` 之内 | **error** | `…#entries[i].sources[j]` |
| 4 | 每条 source 的 `fetched_at` 必须能解析为 ISO8601 | **error** | `…#entries[i].sources[j]` |
| 5 | 每条 source 必须带 `verified: true` | **warn**（待核） | `…#entries[i].sources[j]` |

**迁移期口径（规则 1 的例外，必须写清）**：

- **完全没写 `sources` 键** → **warn**，不是 error。
  理由：`sources` 是 Go 侧这一轮才加进 `Entry` 的字段，存量基线包里的 entry（当前 25 条）
  全都没有它。若把「没有 sources 键」判成 error，整包校验立刻对基线包报红，基线包被判为
  不合法 —— 那等于用一条新检查否掉全部存量数据，这既不是本检查的意图，也让「整包校验零 error」
  这条验收线永久失效。所以：**没写＝待补证据（warn），写了但不合法＝错（error）**。
- **写了 `sources` 但不是非空列表**（`sources: []`、`sources:` 空值、写成字符串）→ **error**。
  「声明了证据字段却拿不出证据」是硬错误，不能靠 warn 混过去。

> 与之配套：`--strict` 下 warn 也会变成错误。所以基线包**不要**用 `--strict` 判它合格；
> 数据侧补齐 `sources` 之前，用不带 `--strict` 的整包校验看 error 数。

**规则 5 为什么是 warn**：证据「在但没核对过」与证据「不在」是两种不同的问题。前者只需人工
点开来源确认一遍即可（告警里写「待核」），后者是作者压根没给来源（要补材料）。把两者都判成
error 会让 warn 这档失去意义；把前者判成 warn 则提醒了、又不阻塞流程。

**ISO8601 的接受范围**：接受 `2026-01-15`、`2026-01-15T10:00:00Z`、`2026-01-15T10:00:00+08:00`、
`2026-01-15 10:00:00.123`；**拒绝** `2026/01/15`、`20260115`、`2026-13-45`、`昨天`、空串、
非字符串。（Python 3.11+ 的 `date.fromisoformat` 会接受 `20260115` 这类基本格式，所以校验器
自己卡正则再验日历有效性。）

**失败示例**（会被判 error 的几种写法）：

```yaml
# ① 声明了却是空的 —— error：sources 必须是非空列表
entries:
  - entry: tomcat-1
    sources: []

# ② url 缺失 —— error：证据来源缺少 url（或 url 为空）
    sources:
      - fetched_at: "2026-01-15"
        kind: blog
        verified: true

# ③ kind 不在白名单里 —— error：kind 必须是 vendor_advisory / cve_db / blog / poc_repo 之一
    sources:
      - url: "https://example.com/x"
        fetched_at: "2026-01-15"
        kind: 论坛帖子
        verified: true

# ④ fetched_at 不是 ISO8601 —— error：fetched_at 必须是 ISO8601 时间
    sources:
      - url: "https://example.com/x"
        fetched_at: "2026/01/15"
        kind: blog
        verified: true
```

**修法**：给这条 entry 补上一条真实存在的证据来源，四个字段一次写全：

```yaml
    sources:
      - url: "https://www.apache.org/security/notices/CVE-2026-0001.html"
        fetched_at: "2026-01-15"
        kind: vendor_advisory
        verified: true
```

`verified: true` 的前提是**人工核对过**来源原文（公告里确实有这条利用面、版本号对得上）。
没核对过就写 `verified: false`（或干脆不写这个键）—— 校验器会报一条「待核」warn，
这比写一个假的 `verified: true` 好。

**级别**：规则 1–4 为 **error**，规则 5 为 **warn**。
**计数键**：`missing_evidence` —— **每条 entry 记一次**（一条 entry 里多个字段同时不合规也只记 1），
用来回答「还差多少条证据没补」。

---

## 16. 检查 27：覆盖文件内部结构（同一文件里重复 id）

**规则**：`<product>/capabilities.yaml` 的 `capabilities[]` 里，同一个 `id` **只能出现一次**。
出现两次以上 → **error**（报错位置 `<product>/capabilities.yaml:capabilities[i]`，`i` 是重复出现的那一条），
该产品包被拒绝。

**为什么**：合并是「按出现顺序后者覆盖前者」，重复 id 实际只有最后一条生效。作者以为两条都在
（比如先写一条 `scopes: [asset]`、再补一条 `scopes: [asset, host]`），采纳后才发现前一条早就没了 ——
和「手滑漂移」一样属于「静默地变成另一张词表」，必须炸出来。

**已由别处覆盖的两种结构错**（本检查不重复实现，见 §11 的六状态表与 `check_effective_capabilities`）：

| 结构错 | 谁报 |
|---|---|
| `capabilities[i]` 缺 `id` | 检查 22 的合并（`能力条目缺少 id`） |
| id 形状非法（不匹配 `^[a-z][a-z0-9]*\.[a-z0-9_]+$`） | `check_effective_capabilities` 的 `ID_RE` 校验 |

**与加载器的分工**：Go 侧（`surface/packmerge.go` 的 `capabilityOverrideProblems`）对这三种结构错
报 `override_malformed` issue，但**不改合并结果**（空 id 忽略、重复 id 后者胜、形状非法的条目照收）——
加载器宁可容忍也不愿意替作者改数据；拦在门口是校验器与写回接口的事（`PUT .../files/capabilities.yaml`
命中这三类内容直接 400）。

**级别**：error。**计数键**：`override_malformed`。

---

## 17. 检查 28：跨产品口径冲突

**规则**：同一个基线能力 id 被**两个以上产品**改成**不同内容**（逐字段比对口径见 §11）→ 每个冲突产品各报
**一条 error**，报错位置 `<product>/capabilities.yaml#<id>`。

- 只有一个产品改它 → 不报（正常覆盖，影响面由检查 23 管）。
- 两个产品改成**完全相同**的内容 → 不报（没有二义性，等于共同口径）。
- 合并已被拒绝的产品包不参与比较（检查 22 已经报过根因，别在坏包上叠错）。

**为什么**：能力查表是**全局**的，一个 id 只能有一个定义。两个产品给出两种定义时，加载器无法选，
只能把**这几个产品包一并作废**（Go 侧 `surface/packimpact.go` 的 `skipCrossProductConflicts`）。
校验器不红的话，作者会拿着绿色报告采纳，然后发现活包里少了几个产品 —— 这正是分层设计要避免的
「静默丢包」。

**`allow_cross_product` 不能豁免本检查**：那个标志豁免的是检查 23（「我知道这一改会影响别的产品」）。
这里的处境不是「影响面未知」，而是「同一个 id 有两个定义」，没有任何人能替作者选，
只能让作者二选一。Go 侧同样**不看**这个标志，两侧口径一致是刻意为之。

**与加载器的关系**：Go 侧报两条 `override_cross_product` issue 并把这两个产品包整体跳过；
校验器只报错、不改数据。

**级别**：error。**计数键**：`override_cross_product`。

---

## 18. 检查 29：技术规则越界声明

**规则**：`<product>/signals.yaml` 的 `techs[]` 里，`product` 字段省略时按所属产品补齐（见 §13），
但**显式写成别的产品** → **error**（报错位置 `<product>/signals.yaml#techs[i]`），
该条 tech 规则被丢弃。

基线 `signals.yaml`（`<pack_root>/signals.yaml`）没有归属产品，本来就是所有产品共用，
**不跑本检查**：那里写 `product: <某产品>` 是正确写法。

**为什么**：产品目录里的 signals 是「本产品的指纹」，写别人的产品名只有两种可能：抄错了，
或者想让 A 产品的包去改 B 产品的指纹。两种都必须停下。加载器在编译该条规则**之前**就丢弃它
（`surface/packsignal.go` 的 `mergeSignalOverrides`），所以两侧都会「这条规则不存在」。

**报错顺序是语义**：本检查必须排在 `name_patterns` 等字段检查**之前**。否则一个「抄错产品名、
又忘了写 `name_patterns`」的 tech 会被报成「缺少 name_patterns」，真正的错因（越界声明）被掩盖，
作者照着提示补了 `name_patterns` 还是不生效。评审复现过一个真实 fixture 就是这么被掩盖的。

**级别**：error。**计数键**：`override_undeclared`（与 Go 侧 `IssueOverrideUndeclared` 同名同类）。

---

## 19. 检查 30：覆盖声明悬空（signals 侧）

**规则**：`<product>/signals.yaml` 的 `overrides[]` 声明了某个 id，但同一文件的 `caps[]` 里
没有这条条目 → **error**（报错位置 `<product>/signals.yaml:overrides`），
该条声明被丢弃。

继承的表达方式是「别写」，不是「声明一条空的」。更常见的是删条目时忘了删声明。

**只查产品目录内的 signals.yaml**：基线 `signals.yaml`（`<pack_root>/signals.yaml`）里的
`overrides` 不是「产品覆盖声明」——Go 侧对基线根本不跑 `mergeSignalOverrides`
（那个函数只处理产品覆盖文件），两边必须一致。

**两条精度要求**（照 Go 侧 `surface/packsignal.go` 的 `mergeSignalOverrides`）：
- (a) `reason` 为空的声明**也要**算进来（Go 的 `declaredIDs` 收全部非空 id）；
- (b) 参考集只取 **`caps` 的 id**（Go 的 `inFile` 来自 `f.Caps`），**不掺** `techs` 的 id。

**为什么单列一条**：Go 加载器与 Python 校验器在这一条上曾经**口径不一致**——Go 报「声明了
却没有条目」，Python 不报，于是同一个知识包在两侧得到不同的结论。评审复现过一个真实
fixture（`tests/data/18b`）：Go 侧报 2 条 `override_undeclared`，Python 侧只报 1 条。
现在两侧由共享期望清单钉住（见 §21），改口径会有一边先红。

**级别**：error。**计数键**：`override_undeclared`（与 Go 侧 `IssueOverrideUndeclared` 同名同类）。

---

## 20. 两侧口径差距（Go-only / Python-only 诊断）

两个引擎不是同一份逻辑的两次实现：**Go 加载器**在运行时判定「这个产品包能不能进内存」，
**Python 校验器**在离线时判定「这份知识包写错了没有」。有些口径天然只属于一边，
下表把它们写明，避免下一个人把「一边报一边不报」当成 bug 去查半天。

| issue / 计数键 | 只有哪边 | 含义 | 为什么只在一边 |
|---|---|---|---|
| `signal_override_rejected` | **Go-only** | 产品级 signals 里覆盖基线 signal（无产品维度，会全局影响事实匹配）被拒：除非授予的是本产品私有能力，或在 `overrides` 里显式声明 `allow_cross_product` + 非空 `reason` | 这是**加载期策略**（阶段 4），依赖加载器才知道「这条 signal 在基线里」；离线校验器没有加载后的视图 |
| `override_undeclared`（`reason` 为空那条分支） | **Go-only** | 覆盖声明缺 `reason` → 视为未声明 | 同上：判据是「声明本身有没有背书」，只有加载器在合并时才算 |
| `product_load_failed` / `layout` | **Go-only** | playbook / vulns 读不了、目录像产品却缺 playbook.yaml | 加载期错误；Python 侧对应的是 YAML 解析失败（不单独计数） |
| `missing_evidence` | **Python-only** | entry 的 `sources` 证据不足（检查 26） | Go 加载器只把 `sources` 读进结构，**不判证据充分性**——那是内容审核，不是加载门禁 |
| `range_problem` / `probe_group_broken` 等 | **Python-only** | 区间重叠、probe_group 引用（检查 20 / 21） | 同上：这些是给作者看的告警，不影响包能否加载 |

**纪律**：Go-only 的口径**不得**被偷偷补进 Python（那是加载期策略），Python-only 的口径
**不得**被偷偷补进 Go（那是内容审核）。要改就是改本表。

---

## 21. 跨引擎口径对齐（共享期望清单）

`tests/data/*_expected.json` 是**两个引擎共用的期望清单**：Go 侧
`surface/packparity_test.go` 与 Python 侧 `tests/test_parity.py` 读同一份文件，
对同一份夹具包断言同样的结论。

```
knowledge/vuln/tests/data/18b_expected.json   ← 期望清单（唯一真相）
knowledge/vuln/tests/data/18b/                ← 夹具包（最小分层布局）
surface/packparity_test.go                     ← Go 侧读清单
knowledge/vuln/tests/test_parity.py            ← Python 侧读清单
```

**为什么**：18b 那次分歧之所以能整整活过一轮没人发现，就是因为两边各写各的断言、
从不对账。共享清单把「两个引擎对同一个包说什么」变成一条可执行的断言：
谁改了口径、或者两个引擎结论不一致，都有一边先红。

**新增夹具的做法**：在 `tests/data/` 下建夹具目录（夹具**不要**放进知识包根目录，
否则会被当成产品目录），在 `*_expected.json` 里写下期望的 `(产品, 口径, 消息片段)`，
然后两侧各加一条读同一份清单的断言。
