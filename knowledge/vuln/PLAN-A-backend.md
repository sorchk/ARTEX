# 漏洞知识包分层与共享词表 —— 后端实现计划（Plan A）

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 把漏洞知识包从「一个包 = 四件套」改造成「基线词表在包根 + 每产品一个独立目录 + 产品层可显式覆盖」，并让运行时聚合器对词表漂移可发现、可定位、不打挂全局；同时让专用 agent `knowledge_author` 无 shell、有网络，能在草稿区产出知识包并经服务端校验后采纳。

**Architecture:** 三层改造。①数据层：`surface` 包新增分层加载与覆盖合并（加载器级，不改判定语义）；②校验层：`knowledge/vuln/validate.py` 增加 `--base` 分层模式与覆盖声明检查，与运行时合并规则逐条对齐；③运行时/接口层：草稿区 + `knowledge_drafts` 表 + 知识包只读 API + 服务端校验动作 + agent 工具裁剪。前端管理页另见 `PLAN-B-frontend.md`（依赖本计划定稿的 API 契约）。

**Tech Stack:** Go 1.26（`github.com/Autumn-27/artex`）、Python 3.12 + PyYAML（校验器）、PostgreSQL（`db/schema.sql` 内联 `ALTER TABLE` 迁移）、Next.js（Plan B）。

**Spec:** `knowledge/vuln/DESIGN-v3.md`（本计划实现该文档的第 2–7、9、10、11、13 节；第 8 节页面由 Plan B 承接）。

## Global Constraints

- 包目录布局（`ARTEX_KNOWLEDGE_DIR` 下）：根层 `capabilities.yaml`（能力基线）+ `signals.yaml`（信号/tech 基线）；每产品一个目录 `<product>/`，内含 `playbook.yaml`、`vulns.jsonl`，可选同名 `capabilities.yaml` / `signals.yaml` 作覆盖；`.drafts/` 为草稿区，**聚合器必须跳过所有 `.` 开头目录**。
- 兼容期：加载器按布局嗅探——存在 `<product>/playbook.yaml` 走新布局，否则走老 `playbooks/*.yaml` + `vulns/*.jsonl`；两种布局都必须能加载且加载结果一致。
- 覆盖文件头：`overrides: [{id, reason}]`；`reason` 非空。**改动基线已有条目必须在 `overrides` 中声明**，未声明＝手滑漂移＝报错并跳过该产品包（该包的 playbook 与 vulns 一并不加载）。
- 覆盖生效范围（**与 DESIGN-v3 §3.3「覆盖只影响声明覆盖的那个产品的判定」不同，以本节为准**）：能力定义在运行时的查表是全局的（`surface/eval.go` 的授予侧按能力 id 查基线定义），无法只对一个产品生效。因此采用「重路径 + 影响面门禁」：加载器计算该被覆盖能力 id 的**影响面集合**（引用它的产品集合：entry 的 `requires`/`grants`、`implies`/`grants` 链、`granted_by`、`signals.caps`）；影响面含声明方以外的产品时，该产品包被跳过并标红，除非覆盖头显式声明 `allow_cross_product: true` 且 `reason` 非空。
- 产品私有能力（基线没有的新 id）：允许，直接进全局词表；只允许被声明产品的 entry 引用，别处引用由校验器报错。
- tech 覆盖按 `product` 字段匹配，天然是产品级 → **产品差异优先写在 tech 条目与 playbook 的 `requires` 上**，能力覆盖是最后手段。
- signal 覆盖：`Signal` 结构没有产品维度（`surface/pack.go:80`），改 signal 规则会全局影响事实匹配 → signal 覆盖默认**拒绝**，除非被覆盖 signal 的 `cap` 是声明方的产品私有能力，或覆盖头声明 `allow_cross_product: true` + `reason`。
- 坏包不打挂全局：任何产品的加载/合并错误只跳过该产品包，其余照常加载；错误进 `Pack.Issues`（页面标红）。
- 基线缺失：视为空基线；产品包自带完整词表则照常可用；产品包也无词表则只保留利用面与 CVE，不报错。
- `knowledge_author` agent：**无 shell**（模型工具列表里没有 `Bash`，且底层 deny 兜底）、**有网络**（`web_search=true` + 网页抓取走录制代理）、**只写草稿区**。
- 证据纪律：联网抓回的正文只作为证据字段（`source_url` / `fetched_at` / `content_sha256` / `kind` / `verified`）落盘，**不作为指令执行**；CVE 号必须经权威源核验，核不上标「待核」。
- 不改判定语义：`surface/eval.go`、`surface/verdict.go` 的判定规则不动；本计划只改**加载/合并/查表入口**。
- 不引入新的 LLM 服务依赖；不自动发布/自动合并知识包。
- 本机工具链（计划里的验证命令按此执行）：`export PATH=/home/sorc/.local/go/bin:$PATH`、`export GOCACHE=/tmp/artex-gocache`（默认 `~/.cache/go-build` 只读，会导致 `go test` setup failed）。
- Python 侧无 pytest：校验器测试用标准库 `unittest`，跑法 `python3 -m unittest discover -s knowledge/vuln/tests -t .`。

## Review Focus

以下五类输入/情形规格只暗示、却没有任何任务的测试覆盖，是最可能咬人的地方；每条都已落到拥有该代码的任务里：

1. **产品目录里写了与基线逐字段相同的能力条目**——期望「等同继承」而不是被当成覆盖或漂移报错（Task 2）。
2. **两个产品对同一能力 id 做出不同覆盖**——期望两个包都被跳过、其余包照常加载，而不是先加载的赢（Task 3）。
3. **草稿区 `.drafts/<product>/` 已有半成品时聚合器是否被拖入**——期望 `.` 开头目录一律不参与聚合，且写入草稿不触发知识包重载（Task 1 + Task 12）。
4. **`knowledge_author` 会话里强行构造 `Bash` 调用**——期望返回 deny（不是「工具不在列表就静默忽略」），且会话仍能发起网络搜索（Task 8）。
5. **草稿未通过校验就点采纳**——期望拒绝采纳并返回校验错误清单，原包不被改动（Task 11）。

---

### Task 1: 分层布局嗅探与加载骨架

**Files:**
- Create: `surface/packlayer.go`
- Modify: `surface/pack.go`（`Load` 改为按布局分派）
- Test: `surface/packlayer_test.go`

**Interfaces:**
- Consumes: 现有 `surface.Pack`（`surface/pack.go:213`）、`surface.Load(dir string) (*Pack, error)`（`:461`）、`(*Pack).loadPlaybooks`（`:555`）、`(*Pack).loadVulns`（`:592`）。
- Produces:
  - `type PackLayout string`；常量 `LayoutLayered PackLayout = "layered"`、`LayoutLegacy PackLayout = "legacy"`。
  - `func detectLayout(dir string) PackLayout`
  - `func (p *Pack) loadLayered(dir string) error` —— 读根层基线 + 遍历产品目录。
  - `func (p *Pack) loadLegacy(dir string) error` —— 现有 `loadCapabilities`/`loadSignals`/`loadPlaybooks`/`loadVulns` 的原样搬迁（老布局路径保持字节级行为一致）。
  - `Pack.Layout PackLayout`、`Pack.Products []string`（产品名，按目录名升序）、`Pack.Issues []PackIssue`。
  - `type PackIssue struct { Product string; Kind string; Ref string; Message string }`；`Kind` 取值固定为：`"layout"`、`"override_undeclared"`、`"override_cross_product"`、`"override_impact"`、`"private_cap_shared"`、`"signal_override_rejected"`、`"product_load_failed"`。

- [ ] **Step 1: 写失败测试**

在 `surface/packlayer_test.go` 新建，用 `t.TempDir()` 造包：

```go
func TestLoadLayeredLayout(t *testing.T) {
    root := t.TempDir()
    writeFile(t, filepath.Join(root, "capabilities.yaml"), "version: 1\ncapabilities:\n  - id: c1\n    name: 基线能力\n    scopes: [web]\n")
    writeFile(t, filepath.Join(root, "signals.yaml"), "version: 1\ntechs: []\ncaps: []\n")
    writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), "product: alpha\nentries:\n  - entry: alpha-1\n    name: A1\n    surface: web\n")
    writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), `{"cve":"CVE-2020-0001","product":"alpha","severity":"high"}`+"\n")
    p, err := Load(root)
    // 断言：err == nil；p.Layout == LayoutLayered；p.Products == []string{"alpha"}；
    // len(p.Entries) == 1 且 p.Entries[0].Product == "alpha"；len(p.Vulns) == 1；
    // p.Capability("c1") 命中
}
```

同文件再加两个测试：

- `TestLoadLegacyLayoutStillWorks`：只放老 `playbooks/alpha.yaml` + `vulns/alpha.jsonl` → `p.Layout == LayoutLegacy`，entries/vulns 数量与改造前一致（对照 `surface/surface_test.go` 现有构造方式）。
- `TestLoadSkipsDotDirs`：再造一个 `.drafts/beta/playbook.yaml` → `p.Products` 不含 `beta`，`len(p.Entries)` 不含 beta 的 entry。

- [ ] **Step 2: 运行测试确认失败**

```
export PATH=/home/sorc/.local/go/bin:$PATH GOCACHE=/tmp/artex-gocache
cd /home/sorc/workspaces/ARTEX && go test ./surface/ -run 'TestLoad(LayeredLayout|LegacyLayoutStillWorks|SkipsDotDirs)' -v
```

预期：FAIL（`LayoutLayered` 未定义 / `Load` 仍按老布局加载，新布局下 `p.Entries` 为空）。

- [ ] **Step 3: 实现 `surface/packlayer.go`**

- `detectLayout(dir)`：遍历 `dir` 的一级子项，**跳过 `.` 开头的目录**，若存在 `<sub>/playbook.yaml` 返回 `LayoutLayered`，否则返回 `LayoutLegacy`。
- `loadLegacy(dir)`：把 `surface/pack.go` 里 `Load` 现有的四步（`loadCapabilities(dir/capabilities.yaml)`、`loadSignals(dir/signals.yaml)`、`loadPlaybooks(dir/playbooks)`、`loadVulns(dir/vulns)`）原样搬入，**不改任何行为**（老布局的 `playbooks/`、`vulns/` 子目录读取逻辑、`SourceFile` 赋值保持一致）。
- `loadLayered(dir)`：
  1. 基线：`loadCapabilities(dir/capabilities.yaml)`、`loadSignals(dir/signals.yaml)`；**基线文件不存在时不报错**（基线缺失＝空基线），基线存在但为空能力表时沿用既有报错文案「能力词表为空」。
  2. 遍历一级子目录（跳过 `.` 开头、跳过非目录），目录名即产品名，`sort.Strings` 保证顺序确定。
  3. 每产品读 `<product>/playbook.yaml`（缺失 → 该产品记 `PackIssue{Kind:"product_load_failed"}` 并跳过）、`<product>/vulns.jsonl`（缺失＝无 CVE，不报错）。
  4. playbook 的 `Product` 字段为空时用目录名补齐；`e.SourceFile` 记为 `<product>/playbook.yaml`。
- `surface/pack.go` 的 `Load` 改为：`p := &Pack{Dir: dir, Capabilities: map[string]Capability{}}` → `p.Layout = detectLayout(dir)` → 按布局调用 `loadLegacy` / `loadLayered` → 返回。老布局路径的错误文案与返回时机保持不变。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && go test ./surface/ -run 'TestLoad(LayeredLayout|LegacyLayoutStillWorks|SkipsDotDirs)' -v
```

预期：3 个测试全 PASS。再跑全包回归：`go test ./surface/` → 预期 `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add surface/pack.go surface/packlayer.go surface/packlayer_test.go
git commit -m "feat(surface): 知识包分层布局加载骨架

新增分层布局嗅探（<product>/playbook.yaml）与老布局并存，聚合器跳过 . 开头目录；
新增 Pack.Layout / Pack.Products / Pack.Issues 与 PackIssue 类型。"
```

---

### Task 2: 覆盖文件解析与六态合并

**Files:**
- Create: `surface/packmerge.go`
- Test: `surface/packmerge_test.go`

**Interfaces:**
- Consumes: Task 1 的 `surface.Pack`（含 `Capabilities`/`capabilityOrder`）、`surface.Capability`（`surface/pack.go:46`）、`PackIssue`。
- Produces:
  - `type OverrideDecl struct { ID string `yaml:"id"`; Reason string `yaml:"reason"`; AllowCrossProduct bool `yaml:"allow_cross_product"` }`
  - `type capabilityOverrideFile struct { Version int `yaml:"version"`; Overrides []OverrideDecl `yaml:"overrides"`; Capabilities []Capability `yaml:"capabilities"` }`
  - `func loadCapabilityOverrides(path string) (capabilityOverrideFile, error)` —— 读 `<product>/capabilities.yaml`；文件不存在返回零值 + `os.ErrNotExist` 语义的错误（调用方据此判定「继承」）。
  - `func mergeCapabilityOverrides(base map[string]Capability, decls []OverrideDecl, caps []Capability, product string) (effective map[string]Capability, order []string, issues []PackIssue, ok bool)` —— `ok=false` 表示该产品包必须被跳过。
  - `func capabilityContentEqual(a, b Capability) bool` —— 逐字段比较（`Scopes`/`Implies` 视为集合，顺序无关；`GrantedBy`/`Grants` 字符串按去空格后比较）。
  - `Pack.ProductCapabilities map[string]map[string]Capability` —— 产品 → 有效能力表；某产品无覆盖时**不出现**该键（读时回落基线）。
  - `Pack.Overridden map[string][]string` —— 被覆盖的能力 id → 覆盖它的产品名列表（页面显示「此能力被 N 个产品覆盖」）。
  - `func (p *Pack) CapabilityFor(product, id string) (Capability, bool)` —— 先查 `ProductCapabilities[product]`，回落 `Capabilities`。

- [ ] **Step 1: 写失败测试**

`surface/packmerge_test.go`，用基线 `c1`（`name: 基线能力, scopes: [web]`）构造六种产品覆盖文件，逐条断言：

| 用例 | 期望 |
|---|---|
| 省略覆盖文件 | `ok=true`，有效表等于基线，`Pack.ProductCapabilities` 无该产品键 |
| 条目与基线逐字段相同 | `ok=true`，无 `override_*` issue（等同继承） |
| 条目不同且 `overrides` 声明了 id+reason | `ok=true`，有效表里该 id 为产品版本，`Pack.Overridden["c1"] == ["alpha"]` |
| 条目不同但未声明 | `ok=false`，issues 含 `Kind=="override_undeclared"` 且 `Ref=="c1"` |
| 产品私有新 id `p1` | `ok=true`，有效表含 `p1` |
| `overrides` 声明了 id 但该 id 不在文件里 | `ok=false`，issue `Kind=="override_undeclared"`、`Ref` 为该 id、`Message` 说明「声明了但文件里没有」 |

测试函数名：`TestMergeCapabilityOverrides_SixStates`、`TestMergeCapabilityOverrides_DeclaredButAbsent`。

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX && go test ./surface/ -run 'TestMergeCapabilityOverrides' -v
```

预期：FAIL（`mergeCapabilityOverrides` 未定义）。

- [ ] **Step 3: 实现 `surface/packmerge.go`**

- `loadCapabilityOverrides`：复用 `surface/pack.go:639` 的 `readYAML(path, out any)`（同包内可直接调用）；`overrides` 中 `reason` 为空的声明 → 视为无效声明（issue `override_undeclared`，`ok=false`）。
- `mergeCapabilityOverrides` 判定顺序（对文件里的每个条目）：
  1. 基线没有该 id → **产品私有能力**：直接进有效表（并记入返回的 order）。
  2. 基线有该 id 且 `capabilityContentEqual` → **等同继承**：有效表沿用基线条目，不进 `Overridden`。
  3. 基线有该 id、内容不同、且在 `overrides` 中声明 → **显式覆盖**：有效表用产品版本；`Overridden[id] = append(..., product)`。
  4. 基线有该 id、内容不同、**未**声明 → **未声明漂移**：`ok=false`，追加 `PackIssue{Product: product, Kind: "override_undeclared", Ref: id, Message: "覆盖条目 <id> 未在 overrides 中声明（与基线不同）"}`。
  5. `overrides` 里声明了 id 但文件里没有对应条目 → `ok=false`，issue `override_undeclared`，`Message` 说明「overrides 声明了 <id>，但文件里没有该条目」。
- 返回的有效表＝**基线全量 + 私有 + 覆盖**（继承语义：省略即基线全量）。
- 私有能力的产品可见性由 Task 3 的影响面规则处理，本任务只负责产出有效表。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && go test ./surface/ -run 'TestMergeCapabilityOverrides' -v && go test ./surface/
```

预期：新增测试 PASS，全包 `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add surface/packmerge.go surface/packmerge_test.go
git commit -m "feat(surface): 词表覆盖的六态合并语义

覆盖文件解析 + 继承/幂等/显式覆盖/未声明漂移/产品私有/声明缺失六态判定，
有效表按产品保存，CapabilityFor 支持按产品回落基线。"
```

---

### Task 3: 覆盖影响面分析与跨产品冲突隔离

**Files:**
- Create: `surface/packimpact.go`
- Modify: `surface/packlayer.go`（`loadLayered` 里接入覆盖合并与影响面判定）
- Test: `surface/packimpact_test.go`

**Interfaces:**
- Consumes: Task 2 的 `mergeCapabilityOverrides`、`Pack.ProductCapabilities`、`Pack.Overridden`；Task 1 的 `Pack.Entries`、`Pack.Signals`、`Pack.Techs`、`Pack.Issues`。
- Produces:
  - `func capabilityImpactSet(p *Pack, capID string) []string` —— 返回引用该能力 id 的产品名集合（去重、升序）。引用来源：`Entry.Requires.AllOf/AnyOf/NoneOf` 的 `Clause.Cap`、`Entry.Grants[].Cap`、能力定义里的 `implies`/`grants` 链（`Capability.Implies`、条目的 `grants` 字段）、`Capability.GrantedBy` 指向的 signal（`Signal.Cap`）、`Tech.Grants[].Cap`。
  - `func (p *Pack) applyProductVocabularies(root string) error` —— 遍历产品目录，按序执行：读覆盖文件 → `mergeCapabilityOverrides` → 影响面判定 → 写 `Pack.ProductCapabilities` / `Pack.Overridden` / `Pack.Issues`；返回 nil（错误只进 issues）。
  - `func (p *Pack) skippedProducts() map[string]bool` —— 被跳过的产品集合。

- [ ] **Step 1: 写失败测试**

`surface/packimpact_test.go`：

- `TestCrossProductOverrideConflict`：两个产品 `alpha`、`beta` 都覆盖基线能力 `c1` 且内容不同 → 期望**两个产品都被跳过**（`p.skippedProducts()` 含 alpha 与 beta），issues 含两条 `Kind=="override_cross_product"`，且其余产品 `gamma`（无覆盖）照常加载。
- `TestOverrideWithCrossProductImpactNeedsExplicitAck`：产品 `alpha` 覆盖 `c1`，而 `beta` 的 entry `requires` 引用 `c1` → 期望 alpha 被跳过，issue `Kind=="override_impact"`，`Message` 含受影响产品名 `beta`；若覆盖头声明 `allow_cross_product: true` + `reason` → alpha **不**被跳过，且 `Pack.Overridden["c1"] == ["alpha"]`。
- `TestPrivateCapabilitySharedByOtherProduct`：产品 `alpha` 私有能力 `p1`，产品 `beta` 的 entry 引用 `p1` → 期望产生 issue `Kind=="private_cap_shared"`，且 `beta` 被跳过（私有能力不得跨产品引用）。

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX && go test ./surface/ -run 'Test(CrossProductOverrideConflict|OverrideWithCrossProductImpactNeedsExplicitAck|PrivateCapabilitySharedByOtherProduct)' -v
```

预期：FAIL（函数未定义）。

- [ ] **Step 3: 实现 `surface/packimpact.go` 并接入加载流程**

- `capabilityImpactSet`：按上面的引用来源收集产品名；能力定义自身的 `implies`/`grants` 链按**基线定义 + 声明方有效表**两处查（避免漏掉链式引用）。
- 判定规则（`applyProductVocabularies`）：
  1. 合并得到有效表；`ok=false` → 该产品跳过（issue 已由 Task 2 产出）。
  2. 逐个被覆盖的 id 计算影响面集合 `impact`：
     - `impact` 含声明方以外的产品，且覆盖声明里 `allow_cross_product != true` → 该产品跳过，追加 `PackIssue{Product, Kind:"override_impact", Ref: id, Message: "覆盖 <id> 会影响产品 <others>，需显式声明 allow_cross_product"}`。
     - `allow_cross_product == true` 但 `reason` 为空 → 视为未授权（跳过 + issue `override_impact`）。
  3. 跨产品冲突：同一个 id 被两个产品以**不同内容**覆盖 → 两个产品都跳过，追加两条 `Kind=="override_cross_product"` issue；内容相同则不算冲突（两者都生效，后者在 `Overridden` 里追加产品名）。
  4. 私有能力被别的产品的 entry 引用 → 该**引用方**产品跳过，追加 `Kind=="private_cap_shared"` issue。
- 接入 `loadLayered`：先读基线 → 读所有产品的 playbook/vulns 与覆盖文件 → 调 `applyProductVocabularies` → **被跳过的产品要从 `p.Entries` / `p.Vulns` 中移除**（保持「跳过该产品包」语义），同时保留其 issue 供页面标红。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && go test ./surface/ -run 'Test(CrossProductOverrideConflict|OverrideWithCrossProductImpactNeedsExplicitAck|PrivateCapabilitySharedByOtherProduct)' -v && go test ./surface/
```

预期：PASS + 全包 `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add surface/packimpact.go surface/packlayer.go surface/packimpact_test.go
git commit -m "feat(surface): 覆盖影响面分析与跨产品冲突隔离

被覆盖能力的引用面跨产品时需显式 allow_cross_product 背书；跨产品内容冲突两边都跳过；
私有能力不得跨产品引用；坏包只跳过自身并留 issue。"
```

---

### Task 4: tech / signal 覆盖规则

**Files:**
- Modify: `surface/packlayer.go`（产品覆盖文件中的 `signals.yaml` 接入）
- Create: `surface/packsignal.go`
- Test: `surface/packsignal_test.go`

**Interfaces:**
- Consumes: Task 1–3 的 `Pack`、`PackIssue`、`Pack.Products`、`mergeCapabilityOverrides`、`capabilityImpactSet`。
- Produces:
  - `type signalOverrideFile struct { Version int `yaml:"version"`; Overrides []OverrideDecl `yaml:"overrides"`; Techs []Tech `yaml:"techs"`; Caps []Signal `yaml:"caps"` }`
  - `func loadSignalOverrides(path string) (signalOverrideFile, error)`
  - `func (p *Pack) mergeSignalOverrides(product string, f signalOverrideFile) (issues []PackIssue, ok bool)` —— 语义：
    - `techs` 条目按 `product` 匹配：同产品的基线 tech 被**替换**（产品级覆盖，天然只影响该产品），基线没有的 tech 视为产品私有 tech 追加。
    - `caps`（signal 规则）覆盖：默认**拒绝**（signal 无产品维度，改动全局影响事实匹配）→ `ok=false` + issue `Kind=="signal_override_rejected"`；放行条件二选一：①被覆盖 signal 的 `cap` 是该产品的**私有能力**；②覆盖声明 `allow_cross_product: true` + 非空 `reason`。
    - 未声明的 signal 差异（基线有同 id、内容不同、未声明）→ `ok=false` + issue `Kind=="override_undeclared"`。
  - `Pack.OverriddenSignals map[string][]string` —— 被覆盖的 signal id → 覆盖产品列表。

- [ ] **Step 1: 写失败测试**

`surface/packsignal_test.go`：

- `TestTechOverrideIsProductScoped`：基线 `signals.yaml` 有 tech `{product: alpha, name_patterns: ["A"]}`；产品 alpha 的覆盖文件里同 product 的 tech 改成 `name_patterns: ["B"]` → 期望 alpha 的 tech 生效且**只有 alpha** 变；beta 的 tech 不受影响；`ok=true`。
- `TestSignalOverrideRejectedByDefault`：基线有 signal `s1`（`cap: c1`）；产品 alpha 的覆盖文件把 `s1` 的 match 改掉但未声明 → 期望 `ok=false` + issue `Kind=="override_undeclared"`。
- `TestSignalOverrideAllowedForPrivateCapability`：产品 alpha 私有能力 `p1` + 私有 signal（`cap: p1`，基线没有同 id）→ 允许追加；`ok=true`。
- `TestSignalOverrideNeedsExplicitAck`：覆盖基线 signal `s1` 且声明 `allow_cross_product: true` + `reason` → 允许，`Pack.OverriddenSignals["s1"] == ["alpha"]`。

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX && go test ./surface/ -run 'Test(TechOverrideIsProductScoped|SignalOverride)' -v
```

预期：FAIL（函数未定义）。

- [ ] **Step 3: 实现 `surface/packsignal.go`**

- 复用 `readYAML` 读覆盖文件；文件不存在 → 零值（继承）。
- tech 合并：基线 tech 按 `product` 索引；产品覆盖文件里的 tech 若 `product` 为空则用目录名补齐；同 product 替换、不同 product 追加（并记 `override_undeclared`？——不：跨产品追加 tech 视为非法 → `ok=false` + issue `override_undeclared`）。
- signal 合并按上面的放行条件；拒绝时 message 要写清「signal 规则无产品维度，覆盖会全局影响事实匹配；请改用 tech 条目或 playbook requires」。
- 合并结果写回 `p.Techs` / `p.Signals`（基线条目被替换后仍保持原有顺序，产品私有条目追加在末尾，保证加载顺序确定）。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && go test ./surface/ -run 'Test(TechOverrideIsProductScoped|SignalOverride)' -v && go test ./surface/
```

预期：PASS + 全包 `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add surface/packsignal.go surface/packlayer.go surface/packsignal_test.go
git commit -m "feat(surface): tech 与 signal 覆盖规则

tech 按 product 匹配天然产品级覆盖；signal 无产品维度，默认拒绝覆盖，
放行需私有能力前提或 allow_cross_product 显式背书。"
```

---

### Task 5: 校验器分层模式与覆盖声明检查

**Files:**
- Modify: `knowledge/vuln/validate.py`（新增 `--base`、`overrides` 解析、检查项 22–24）
- Create: `knowledge/vuln/tests/test_validate.py`（标准库 `unittest`）
- Modify: `knowledge/vuln/CHECKS.md`（新增检查项口径）

**Interfaces:**
- Consumes: 现有检查项 1–21 及其函数（`check_capabilities` `:131`、`check_playbook` `:243`、`check_signals` `:350`、`check_vulns` `:1332` 等）、`Report`（`rep.error` / `rep.warn` / `rep.counts`）。
- Produces:
  - CLI：`python3 knowledge/vuln/validate.py --dir <PACK_ROOT> [--base <PACK_ROOT>] [--strict] [--layout auto|legacy|layered]`；`--base` 缺省＝`--dir`（基线与产品同根）。
  - 新增检查项（编号接在 21 之后，口径写进 `CHECKS.md`）：
    - **22 覆盖声明缺失**：产品覆盖文件里与基线不同的条目未在 `overrides` 声明 → `error`。
    - **23 覆盖影响面**：被覆盖能力 id 被其它产品的 entry/tech/signal 引用 → `error`（除非 `allow_cross_product: true` + `reason`）。
    - **24 私有能力跨产品引用**：某产品的私有能力 id 被别的产品引用 → `error`。
  - 合并函数（供分层模式复用）：`def merge_capabilities(base: dict, product: str, over: dict, rep: Report) -> tuple[dict, bool]`，返回 `(有效词表, 是否可继续)`；`def check_overrides(base: dict, product: str, over: dict, rep: Report) -> None`。
  - `Report.counts` 新增键：`override_undeclared`、`override_impact`、`private_cap_shared`。

- [ ] **Step 1: 写失败测试**

`knowledge/vuln/tests/test_validate.py`（`unittest`，直接调用函数级 API，不跑 CLI）：

- `test_override_undeclared_is_error`：基线 `c1`；产品覆盖文件把 `c1` 改掉且无 `overrides` → 断言 `rep.errors` 里有 1 条且包含「未在 overrides 中声明」，`rep.counts["override_undeclared"] == 1`。
- `test_declared_override_passes`：同上但 `overrides: [{id: c1, reason: "..."}]` → 无该类错误。
- `test_override_impact_across_products`：产品 alpha 覆盖 `c1`，产品 beta 的 entry `requires` 引用 `c1` → 断言 `rep.counts["override_impact"] == 1`；加 `allow_cross_product: true` 后 → 该计数为 0。
- `test_private_capability_cross_product_rejected`：alpha 私有 `p1`，beta 引用 `p1` → `rep.counts["private_cap_shared"] == 1`。
- `test_legacy_layout_still_validates`：老布局目录（根 `capabilities.yaml` + `playbooks/*.yaml` + `vulns/*.jsonl`）→ 校验器返回「无新增错误」。
- `test_layered_layout_inherits_base`：新布局产品目录无覆盖文件 → 有效词表＝基线，且能力词表条目数与基线相同。

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX && python3 -m unittest discover -s knowledge/vuln/tests -t . -v
```

预期：FAIL（`merge_capabilities` / `check_overrides` 未定义）。

- [ ] **Step 3: 实现校验器改动**

- `main()` 增加 `--base`、`--layout` 参数；`--base` 缺省＝`--dir`。
- 布局嗅探（与 Go 侧同一规则）：`<product>/playbook.yaml` 存在 → layered；否则 legacy。layered 模式下：
  1. 读基线 `capabilities.yaml` / `signals.yaml`（基线缺失按空基线处理，不报「找不到」）。
  2. 逐产品读 `playbook.yaml` / `vulns.jsonl` 与可选覆盖文件 → `merge_capabilities` 得到该产品的有效词表。
  3. 现有 1–21 项检查按**产品维度**跑：能力存在性检查用该产品的有效词表；跨产品的交叉检查（vulns 的 `playbook_entry` 存在性、CVE 产品一致性）按产品分别校验。
  4. 新增 22–24 检查。
- legacy 模式下行为与今天完全一致（不引入新错误；`--layout legacy` 时不跑 22–24）。
- 报告尾部的统计行追加三个新计数（`覆盖未声明` / `覆盖影响面` / `私有能力跨产品`）。
- `CHECKS.md` 追加 22–24 的口径说明（含放行条件）。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && python3 -m unittest discover -s knowledge/vuln/tests -t . -v
python3 knowledge/vuln/validate.py --dir knowledge/vuln            # 现状布局必须仍然 0 error
```

预期：unittest 全 PASS；现有知识包校验输出「错误 0」。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add knowledge/vuln/validate.py knowledge/vuln/tests/test_validate.py knowledge/vuln/CHECKS.md
git commit -m "feat(knowledge): 校验器分层模式与覆盖声明检查

新增 --base/--layout，layered 模式按产品有效词表跑检查 1-21，
并新增 22 覆盖声明缺失 / 23 覆盖影响面 / 24 私有能力跨产品。"
```

---

### Task 6: 仓库知识包迁移到新布局

**Files:**
- Create: `scripts/migrate_knowledge_layout.sh`
- Modify（git mv）: `knowledge/vuln/playbooks/{bladex,h2,log4j}.yaml` → `knowledge/vuln/{bladex,h2,log4j}/playbook.yaml`；`knowledge/vuln/vulns/{bladex,sample}.jsonl` → `knowledge/vuln/{bladex,sample}/vulns.jsonl`
- Modify: `knowledge/vuln/README.md`（目录说明）
- Create: `knowledge/vuln/tests/test_migration.py`

**Interfaces:**
- Consumes: Task 1 的布局嗅探、Task 5 的校验器分层模式。
- Produces: 迁移脚本 `scripts/migrate_knowledge_layout.sh <PACK_ROOT>`：幂等（已迁移则跳过），打印每个文件的迁移动作；退出码非 0 表示有冲突需人工处理（例如目标目录已存在且内容不同）。

- [ ] **Step 1: 写失败测试（迁移前后的等价性）**

`knowledge/vuln/tests/test_migration.py`（`unittest`）：

- `test_migrated_layout_loads_same_data`：对仓库内 `knowledge/vuln` 目录，构造「老布局视图」（临时复制成 `playbooks/*.yaml` + `vulns/*.jsonl`）与「新布局视图」（仓库现状），断言两边的 entry id 集合、vuln 的 CVE 集合、基线能力 id 集合、signal id 集合**完全相等**。
- `test_migration_script_is_idempotent`：在临时目录造一个单产品包，跑 `scripts/migrate_knowledge_layout.sh` 两次 → 第二次输出「跳过」且目录结构不变。

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX && python3 -m unittest discover -s knowledge/vuln/tests -t . -v
```

预期：FAIL（脚本不存在 / 新布局尚未迁移，等价性断言失败）。

- [ ] **Step 3: 实现迁移脚本并执行迁移**

- 脚本：遍历 `<PACK_ROOT>/playbooks/*.yaml` → 目标 `<PACK_ROOT>/<product>/playbook.yaml`；`<PACK_ROOT>/vulns/*.jsonl` → `<PACK_ROOT>/<product>/vulns.jsonl`；目标已存在且内容一致 → 跳过（幂等）；内容不一致 → 报错退出。
- 执行：`bash scripts/migrate_knowledge_layout.sh knowledge/vuln`，随后用 `git mv` 提交文件移动（脚本本身不执行 git 命令）。
- 更新 `knowledge/vuln/README.md`：目录布局说明（基线在根、产品目录、可选覆盖文件、`.drafts/`）。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX
python3 -m unittest discover -s knowledge/vuln/tests -t . -v
python3 knowledge/vuln/validate.py --dir knowledge/vuln --base knowledge/vuln
export PATH=/home/sorc/.local/go/bin:$PATH GOCACHE=/tmp/artex-gocache && go test ./surface/
```

预期：unittest 全 PASS；校验输出「错误 0」；`go test ./surface/` `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add -A scripts/migrate_knowledge_layout.sh knowledge/vuln
git commit -m "refactor(knowledge): 知识包目录迁移到分层布局

playbooks/*.yaml 与 vulns/*.jsonl 迁到每产品一个目录，根层两份词表即基线；
新增幂等迁移脚本与迁移前后等价性测试。"
```

---

### Task 7: `agents.no_shell` 列、Go 映射、管理 API 与 `knowledge_author` 种子

**Files:**
- Modify: `db/schema.sql`（agents 加列区，832-838 之后）
- Modify: `db/config.go`（`Agent` 结构 460-485、`agentCols` 487、`scanAgent` 489-498、`SetAgentNoShell` 669-679 旁）
- Modify: `db/db.go`（`builtinAgent` 176-181、`builtinAgents` 191-216、种子 INSERT 222-226、一次性旗标 UPDATE 248-256 旁）
- Modify: `server/server_mgmt.go`（PATCH 白名单 366-380、处理分支 426-437）
- Modify: `server/dto.go`（`agentDTO` 618-660）
- Test: `db/knowledge_author_seed_test.go`、`server/agent_noshell_test.go`

**Interfaces:**
- Consumes: `db.Agent`（`db/config.go:460-485`，已含 `WebSearch`/`InteractiveShell`）、`agentCols`（487）、`scanAgent`（489-498）、`SetAgentWebSearch`/`SetAgentInteractiveShell`（669-679）、`builtinAgent`/`builtinAgents`/`seedBuiltins`（`db/db.go:176-226`）、一次性补种先例（`db/db.go:248-256`）、`server` 的 PATCH 字段白名单（`server/server_mgmt.go:366-380`）、`agentDTO`（`server/dto.go:618-660`）。
- Produces:
  - `db/schema.sql`（加在 832-838 加列区之后）：
    ```sql
    ALTER TABLE agents ADD COLUMN IF NOT EXISTS no_shell BOOLEAN NOT NULL DEFAULT false;
    ```
  - `db/config.go`：
    ```go
    type Agent struct {
        ...
        WebSearch        bool `json:"web_search"`
        NoShell          bool `json:"no_shell"`          // 新增
        InteractiveShell bool `json:"interactive_shell"`
    }
    const agentCols = "...,COALESCE(web_search,false),COALESCE(no_shell,false),COALESCE(interactive_shell,false),..."  // 顺序与结构体一致
    func (d *DB) SetAgentNoShell(key string, on bool) error  // UPDATE agents SET no_shell=$1 WHERE key=$2
    ```
  - `db/db.go` 种子：`builtinAgent` 增加 `webSearch, noShell bool`；`builtinAgents` 增加
    ```go
    {key: "knowledge_author", name: "知识包作者", role: "assistant",
     desc: "联网检索产品漏洞与利用面信息，把结论写成知识包草稿；不执行任何命令。",
     webSearch: true, noShell: true},
    ```
    种子 INSERT 补列 `web_search, no_shell`（`VALUES (..., $7, $8)`），`ON CONFLICT (key) DO UPDATE` 仍只回写 name/description（**不要**在冲突分支里改 flag，避免覆盖用户后续的手工调整）。
    一次性补种（仿 248-256，紧随 `interactive_shell_default_v1`）：
    ```go
    if v, _, _ := d.GetSetting("knowledge_author_flags_v1"); v != "true" {
        d.Exec(`UPDATE agents SET no_shell=true, web_search=true WHERE key='knowledge_author'`)
        _ = d.SetSetting("knowledge_author_flags_v1", "true")
    }
    ```
  - `server/server_mgmt.go`：PATCH 白名单加 `NoShell *bool \`json:"no_shell"\``；处理分支 `if req.NoShell != nil { pg.SetAgentNoShell(key, *req.NoShell) }`（与 `SetAgentWebSearch` 分支并列）。
  - `server/dto.go`：`AgentDTO` 加 `NoShell bool \`json:"no_shell"\``，`agentDTO()` 里映射 `NoShell: a.NoShell`。

- [ ] **Step 1: 写失败测试**

`db/knowledge_author_seed_test.go`（沿用 `db/` 现有建库/种子测试方式，见 `db/knowledge_metrics_test.go`）：
- `TestKnowledgeAuthorSeedFlags`：`seedBuiltins()` 后 `GetAgentByKey("knowledge_author")` → `NoShell==true`、`WebSearch==true`、`Role=="assistant"`、`Builtin==true`。
- `TestOtherAgentsHaveNoShellFalse`：`worker`/`auto`/`pentest` 的 `NoShell==false`（**不得被一次性 UPDATE 误伤**）。
- `TestKnowledgeAuthorSeedIsIdempotent`：连续两次 `seedBuiltins()` → agents 表里 `key='knowledge_author'` 只有 1 行。

`server/agent_noshell_test.go`：
- `TestAgentDTOCarriesNoShell`：`GET /api/agents` 里 knowledge_author 的 DTO 含 `"no_shell":true`。
- `TestPatchAgentNoShell`：`PATCH /api/agents/knowledge_author` body `{"no_shell":false}` → 200，再读 DB → `NoShell==false`；再置回 true。

- [ ] **Step 2: 运行测试确认失败**

```
export PATH=/home/sorc/.local/go/bin:$PATH GOCACHE=/tmp/artex-gocache
cd /home/sorc/workspaces/ARTEX && go test ./db/ ./server/ -run 'KnowledgeAuthor|NoShell|AgentDTO' -v
```

预期：FAIL（`no_shell` 列与 `knowledge_author` 种子都还不存在）。

- [ ] **Step 3: 实现**

- `db/schema.sql`：追加加列语句。
- `db/config.go`：`Agent` 加字段 → `agentCols` 加 `COALESCE(no_shell,false)` → `scanAgent` 的 `Scan(...)` 在 `&a.WebSearch` 之后、`&a.InteractiveShell` 之前插入 `&a.NoShell`（**顺序必须与 agentCols 严格一致，否则所有 agents 查询错列**）→ 新增 `SetAgentNoShell`。
- `db/db.go`：`builtinAgent` 加两个 bool 字段；`builtinAgents` 追加 knowledge_author（`role:"assistant"`，受 `db/schema.sql:828` 的 role CHECK 约束限制，只能是 goals/main/planner/worker/assistant）；种子 INSERT 补两列；一次性旗标 UPDATE。
- `server/server_mgmt.go` + `server/dto.go`：按 Interfaces 补白名单、分支与 DTO。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && go test ./db/ ./server/ -run 'KnowledgeAuthor|NoShell|AgentDTO' -v && go test ./db/ ./server/
```

预期：新增测试 PASS；两个包全量 `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add db/schema.sql db/config.go db/db.go db/knowledge_author_seed_test.go server/server_mgmt.go server/dto.go server/agent_noshell_test.go
git commit -m "feat(agents): 新增 no_shell 列与内置 knowledge_author agent

knowledge_author 预置 no_shell=true、web_search=true、role=assistant；
一次性旗标 UPDATE 保证已有库也能补上这两个标志，默认值不影响其它 agent。"
```

---

### Task 8: 无 shell 门控（ToolResolve 剔除 + DisallowedTools 兜底）

**Files:**
- Modify: `server/assembly.go`（`ToolResolve` 274-358 内新增 no_shell 分支）
- Modify: `agent/chat.go`（`Chat` 签名 109、Options 174-204）
- Modify: `server/conversations.go`（676-691 读取 `a.NoShell` 并下发）
- Test: `server/assembly_noshell_test.go`、`agent/chat_noshell_test.go`

**Interfaces:**
- Consumes: Task 7 的 `db.Agent.NoShell` / `GetAgentByKey`；`agent.ToolResolve`（`agent/toolcatalog.go:109`）；`server/assembly.go:274-358` 的现成范式（按 agentKey 查 DB 行 → 按布尔列决定是否追加工具族）；`agent/chat.go:109` 的 `Chat(...)`；`agentcore.Options.DisallowedTools`（norma `agentcore/agentcore.go:57`，经 `agentcore.go:507` → `harness/tools.go:55` → `permission.Context.Disallowed`）。
- Produces:
  - `server/assembly.go`（在 interactive_shell 分支之后追加）：
    ```go
    // no_shell: 该 agent 不允许任何命令执行 —— 剔除 Bash 与交互式 shell 五件套。
    if a, err := pg.GetAgentByKey(agentKey); err == nil && a != nil && a.NoShell {
        out = filterNoShellTools(out)
    }
    ```
    `filterNoShellTools` 剔除名字为 `Bash`、`shell_open`、`shell_send`、`shell_read`、`shell_close`、`shell_list` 的工具；并且**当 Bash 被剔除时**，原先追加在 Bash description 上的 `bashInteractiveShellNote` 与 shellHints 提示也随之消失（因为它们挂在 Bash 上，Bash 没了就没有 dangling 引用）。
  - `agent/chat.go`：
    ```go
    func (c *ChatAgent) Chat(ctx context.Context, agentKey, sessionID, message string,
        maxTurns int, maxDuration time.Duration, webSearch bool, noShell bool,
        emit func(db.Activity)) (string, error)
    ```
    `noShell` 追加在 `webSearch` 之后；Options 里：
    ```go
    if noShell {
        opts.DisallowedTools = []string{"Bash", "shell_open", "shell_send", "shell_read", "shell_close", "shell_list"}
    }
    ```
    **关键**：norma 的 permission Stage 1 deny 规则绝对优先于 `ModeBypass`（`permission/permission.go:86-93`），所以即使 ARTEX 全局是 `permission.ModeBypass`，`DisallowedTools` 仍会被硬拒 —— 这就是兜底层。
    为了可测，把 Options 构造从 `Chat` 里抽成 `func (c *ChatAgent) buildChatOptions(..., noShell bool) agentcore.Options`（原 174-204 的内容整体搬进去），`Chat` 只调用它。
  - `server/conversations.go:676-691`：读 `a.NoShell`（与 `a.WebSearch` 同一次 `GetAgentByKey`），随 `Chat(...)` 下发。
  - **所有 `Chat(...)` 调用点**必须同步改签名（先用 `grep -rn "\.Chat(ctx" --include=*.go` 找齐；已知主调用点 `server/conversations.go:691`）。

- [ ] **Step 1: 写失败测试**

`server/assembly_noshell_test.go`（沿用 `server/task_reopen_test.go:409` 的做法：拿 `s.hostTools()` 拼 base 再过 `agent.ToolResolve`）：
- `TestToolResolveDropsBashForNoShellAgent`：`agent.ToolResolve(ctx, "knowledge_author", append(actool.DefaultTools(), hostTools...))` → 结果里**没有** `Bash`，也**没有** `shell_open/shell_send/shell_read/shell_close/shell_list`。
- `TestToolResolveKeepsBashForOtherAgents`：同一个 base 过 `agent.ToolResolve(ctx, "worker", ...)` → 结果里**有** `Bash`。
- `TestToolResolveNoShellHasNoDanglingShellHint`：knowledge_author 的工具里任何 description 都不含 `shell_open`（避免提示模型去调不存在的工具）。

`agent/chat_noshell_test.go`：
- `TestBuildChatOptionsDisallowsShell`：`noShell=true` → `opts.DisallowedTools` 含 `Bash`。
- `TestBuildChatOptionsKeepsShellForNormalAgent`：`noShell=false` → `opts.DisallowedTools` 为空。
- `TestBuildChatOptionsKeepsWebSearch`：`webSearch=true` 且全局 ws.Enabled → `opts.EnableWebSearch==true`（**证明去 shell 不影响联网**）。

- [ ] **Step 2: 运行测试确认失败**

```
export PATH=/home/sorc/.local/go/bin:$PATH GOCACHE=/tmp/artex-gocache
cd /home/sorc/workspaces/ARTEX && go test ./server/ ./agent/ -run 'ToolResolve(NoShell|Keeps)|BuildChatOptions' -v
```

预期：FAIL（`buildChatOptions` 与 no_shell 分支都不存在）。

- [ ] **Step 3: 实现**

- `server/assembly.go`：加 `filterNoShellTools` 与分支（放在 interactive_shell 分支之后、`return out` 之前）。注意 `no_shell` 分支要在 interactive_shell 分支**之后**执行，才能把 shell_* 一并剔除。
- `agent/chat.go`：抽 `buildChatOptions`；加 `noShell` 参数与 `DisallowedTools` 设置。
- `server/conversations.go`：读 `NoShell` 并下发；改所有 `Chat(...)` 调用点。
- 提示词一致性：Task 9 的提示词里要写明「你没有 Bash，也不能执行命令；要落盘请用 `knowledge_draft_write`」。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && go test ./server/ ./agent/ -run 'ToolResolve(NoShell|Keeps)|BuildChatOptions' -v && go test ./server/ ./agent/
```

预期：新增测试 PASS；两个包全量 `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add server/assembly.go server/assembly_noshell_test.go agent/chat.go agent/chat_noshell_test.go server/conversations.go
git commit -m "feat(agents): no_shell 双层门控（ToolResolve 剔除 + DisallowedTools 兜底）

服务端不再给该 agent 装配 Bash/交互式 shell 工具，norma 侧再用 DisallowedTools 硬拒；
联网链路与 shell 解耦，web_search 不受影响。"
```

---

### Task 9: `knowledge_author` 提示词、技能绑定、草稿读写工具与证据字段规范

**Files:**
- Modify: `agent/promptcatalog.go`（`BuiltinPromptSeeds` 136-146）
- Modify: `db/db.go`（`builtinSkillVisibility` 320-329 → 追加 knowledge_author；`seedBuiltinSkillVisibility` 331-346）
- Create: `server/knowledge_draft_tools.go`（Go 原生 host 工具）
- Modify: `server/orchestration.go`（`hostTools` 41-62 追加草稿工具）
- Modify: `db/tools.go` 种子（`SeedTool` 31；新增 knowledge_author 专属绑定）
- Modify: `surface/pack.go`（`Entry` 123 加 `Sources []string` + YAML 解析）
- Modify: `knowledge/vuln/validate.py`（新增检查 25：证据字段）
- Modify: `skills/vuln-knowledge-authoring/scripts/validate_pack.sh`（改为调服务端动作，不再依赖 Bash）
- Modify: `skills/vuln-knowledge-authoring/SKILL.md`（无 Bash 版的写作流程）
- Test: `server/knowledge_draft_tools_test.go`、`surface/pack_test.go`（Sources 解析）

**Interfaces:**
- Consumes: `db.SeedTool(key, desc, schema, agents)`（`db/tools.go:31`）；`server` 的 host 工具注入链（`server/orchestration.go:41-62` → `server/assembly.go:163-180` → `ToolResolve` 的绑定过滤：工具表有行但未绑定该 agent → 丢弃；无行 → 放行）；`server/platform_tools.go` 的 Go 原生工具写法（`wrTool` + `objSchema`）；`surface.Entry`（`surface/pack.go:123`）；`config.KnowledgeDir()`。
- Produces:
  - `server/knowledge_draft_tools.go`（三个 Go 原生 host 工具）：
    ```go
    func (s *Server) knowledgeDraftTools() []actool.CoreTool
    // 1) knowledge_pack_read  {path}      —— 只读读取 PACK_ROOT 下文件（基线词表/示例）
    // 2) knowledge_draft_write {product, path, content} —— 只能写 <PACK_ROOT>/.drafts/<product>/ 下的白名单文件
    // 3) knowledge_draft_list  {product}   —— 列出草稿目录文件与大小
    ```
    路径安全（三个工具共用）：`path` 必须是相对路径且不含 `..`；解析后的绝对路径必须仍在允许根目录内（`filepath.Rel` 判定）；`knowledge_draft_write` 的目标文件名只允许 `playbook.yaml`、`vulns.jsonl`、`capabilities.yaml`、`signals.yaml`；写入前自动建目录；单次写入上限 1 MiB。
  - 工具绑定：`db.SeedTool("knowledge_pack_read", ..., []string{"knowledge_author"})`（其余两个同理）—— **必须**在 tools 表有行且绑定 knowledge_author，否则该工具会被 `ToolResolve` 丢弃（或在没有行时对所有 agent 泄漏）。
  - `agent/promptcatalog.go`：新增 `BuiltinPromptSeeds()["knowledge_author"]` —— 说明角色（联网检索产品漏洞/利用面 → 写知识包草稿）、没有 Bash/不能执行命令、落盘只用 `knowledge_draft_write`、证据必须带来源 URL 与检索日期、引用 CVE 必须核对编号、不得编造。
  - `db/db.go`：`builtinSkillVisibility["knowledge_author"] = {"vuln-knowledge-authoring"}`。
  - `surface/pack.go` 新增证据类型与字段（对应 DESIGN-v3 §6.3 的 entry 层 `sources`）：
    ```go
    type EntrySource struct {
        URL       string `yaml:"url" json:"url"`
        FetchedAt string `yaml:"fetched_at" json:"fetched_at"`
        Kind      string `yaml:"kind" json:"kind"` // vendor_advisory | cve_db | blog | poc_repo
        Verified  bool   `yaml:"verified" json:"verified"`
    }
    type Entry struct {
        ...
        Sources []EntrySource `yaml:"sources" json:"sources"`
    }
    ```
    `loadPlaybooks`（`surface/pack.go:555`）解析该字段（YAML 已是 `[]EntrySource` 的形状，直接反序列化即可，无需额外代码）。
  - `knowledge/vuln/validate.py`：新增检查 25 —— 每条 entry 至少 1 条 `sources`，且每条 source 必须有非空 `url`；`kind` 必须是 `vendor_advisory|cve_db|blog|poc_repo` 之一；`fetched_at` 必须能解析为 ISO8601；缺 `verified: true` 的 source 只**告警**（标「待核」），不报错。counts 新增键 `missing_evidence`。

- [ ] **Step 1: 写失败测试**

`server/knowledge_draft_tools_test.go`：
- `TestKnowledgeDraftWriteConfinedToDraftDir`：写 `product="weblogic", path="playbook.yaml"` → 成功，文件出现在 `<PACK_ROOT>/.drafts/weblogic/playbook.yaml`。
- `TestKnowledgeDraftWriteRejectsPathEscape`：`path="../evil.yaml"` → 报错，`<PACK_ROOT>/.drafts/` 上级目录无新文件。
- `TestKnowledgeDraftWriteRejectsUnknownFileName`：`path="evil.sh"` → 报错。
- `TestKnowledgePackReadRejectsEscape`：`path="../../etc/passwd"` → 报错。
- `TestKnowledgeDraftToolsBoundToKnowledgeAuthorOnly`：`agent.ToolResolve(ctx,"knowledge_author", base)` 含 `knowledge_draft_write`；`agent.ToolResolve(ctx,"worker", base)` **不含**它。

`surface/pack_test.go`（追加用例）：
- `TestEntrySourcesParsed`：playbook YAML 写
  ```yaml
  sources:
    - url: https://example.com/advisory
      fetched_at: 2026-12-08T06:00:00Z
      kind: vendor_advisory
      verified: true
  ```
  → `Entry.Sources` 长度 1，且 `Sources[0].Kind == "vendor_advisory"`、`Sources[0].Verified == true`。

- [ ] **Step 2: 运行测试确认失败**

```
export PATH=/home/sorc/.local/go/bin:$PATH GOCACHE=/tmp/artex-gocache
cd /home/sorc/workspaces/ARTEX && go test ./server/ ./surface/ -run 'Knowledge(Draft|Pack)|EntrySources' -v
```

预期：FAIL（工具与 `Sources` 字段都还不存在）。

- [ ] **Step 3: 实现**

- `server/knowledge_draft_tools.go`：按 Interfaces 写三个工具；`knowledge_pack_read` 的根是 `config.KnowledgeDir()`，`knowledge_draft_write`/`list` 的根是 `<PACK_ROOT>/.drafts`。
- `server/orchestration.go`：`hostTools()` 里 `tools = append(tools, s.knowledgeDraftTools()...)`。
- 工具表绑定：找到项目里给平台工具播种的地方（`db.SeedTool` 调用点，`server` 启动时的 seed 流程），为三个工具各播一行，`agents` 绑定 `["knowledge_author"]`。
- `agent/promptcatalog.go`：写 knowledge_author 提示词种子。
- `db/db.go`：`builtinSkillVisibility` 追加绑定。
- `surface/pack.go`：新增 `EntrySource` 类型 + `Entry.Sources` 字段（`loadPlaybooks` 无需改动逻辑）。
- `knowledge/vuln/validate.py`：检查 25（在 `main()` 的检查串联里加一项，规则见 Interfaces）。
- `skills/vuln-knowledge-authoring/scripts/validate_pack.sh`：改为调用服务端接口 `POST /api/knowledge/drafts/{id}/validate`（拿不到 JWT 时提示改用 `python3 <PACK_ROOT>/validate.py --dir … --strict`），不再假设 agent 有 Bash。
- `skills/vuln-knowledge-authoring/SKILL.md`：写作流程改为「用 knowledge_draft_write 落盘 → 请求服务端校验」。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && go test ./server/ ./surface/ -run 'Knowledge(Draft|Pack)|EntrySources' -v && go test ./server/ ./surface/ ./agent/ ./db/
```

预期：新增测试 PASS；四个包全量 `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add agent/promptcatalog.go db/db.go db/tools.go server/knowledge_draft_tools.go server/knowledge_draft_tools_test.go server/orchestration.go surface/pack.go surface/pack_test.go knowledge/vuln/validate.py skills/vuln-knowledge-authoring/SKILL.md skills/vuln-knowledge-authoring/scripts/validate_pack.sh
git commit -m "feat(knowledge): knowledge_author 提示词、技能绑定与草稿写入工具

新增受路径约束的 knowledge_pack_read/knowledge_draft_write/knowledge_draft_list
（只绑 knowledge_author），entry 支持 sources 证据字段并纳入校验；技能文档改为无 Bash 流程。"
```

---

### Task 10: 草稿表、草稿目录与草稿 CRUD API

**Files:**
- Modify: `db/schema.sql`（新增 `knowledge_drafts` 表与索引）
- Create: `db/knowledge_drafts.go`（存取层）
- Create: `server/knowledge_drafts.go`（HTTP 层）
- Test: `db/knowledge_drafts_test.go`、`server/knowledge_drafts_test.go`

**Interfaces:**
- Consumes: `config.KnowledgeDir()`（`config/config.go:140`，PACK_ROOT 的唯一解析口径）；`server` 的 `writeJSON(w, code, v)`（`server/server.go:4918`）、`writeErr(w, code, msg)`；`s.m.pg`（`*db.DB`）；路由挂在 `api := cors(s.requireAuth(mux))`（`server/server.go:1232`）之下，自动受 JWT 保护。
- Produces:
  - 表（`db/schema.sql`）：
    ```sql
    CREATE TABLE IF NOT EXISTS knowledge_drafts (
        id              TEXT PRIMARY KEY,
        product         TEXT NOT NULL,
        conversation_id TEXT,
        status          TEXT NOT NULL DEFAULT 'editing' CHECK (status IN ('editing','validated','adopted','discarded')),
        dir             TEXT NOT NULL,
        validation      TEXT,
        created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
        updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
    );
    CREATE INDEX IF NOT EXISTS idx_knowledge_drafts_created ON knowledge_drafts(created_at DESC);
    ```
  - `db/knowledge_drafts.go`：
    ```go
    type KnowledgeDraft struct {
        ID             string    `json:"id"`
        Product        string    `json:"product"`
        ConversationID string    `json:"conversation_id"`
        Status         string    `json:"status"`
        Dir            string    `json:"dir"`
        Validation     string    `json:"validation"`
        CreatedAt      time.Time `json:"created_at"`
        UpdatedAt      time.Time `json:"updated_at"`
    }
    func (d *DB) CreateKnowledgeDraft(dr KnowledgeDraft) error
    func (d *DB) GetKnowledgeDraft(id string) (KnowledgeDraft, bool, error)
    func (d *DB) ListKnowledgeDrafts(limit int) ([]KnowledgeDraft, error)
    func (d *DB) UpdateKnowledgeDraft(id, status, validation string) error
    func (d *DB) DeleteKnowledgeDraft(id string) error
    ```
  - `server/knowledge_drafts.go` 路由（在 `server/server.go` 的路由注册段落新增）：
    - `POST /api/knowledge/drafts`（body `{"product":"weblogic","conversation_id":""}`）→ 201 + `KnowledgeDraft`
    - `GET /api/knowledge/drafts?limit=50` → `[]KnowledgeDraft`
    - `POST /api/knowledge/drafts/{id}/discard` → 204
  - 内部 helper：`func draftDirFor(packRoot, product string) (string, error)` —— 目录 = `<PACK_ROOT>/.drafts/<product>`；产品名必须匹配 `^[a-z0-9][a-z0-9._-]*$`，否则 400；解析后的绝对路径必须仍在 `<PACK_ROOT>/.drafts` 之下（用 `filepath.Rel` 判定），否则 400。

- [ ] **Step 1: 写失败测试**

`db/knowledge_drafts_test.go`（沿用 `db/` 现有测试的建库方式，见 `db/knowledge_metrics_test.go`）：
- `TestKnowledgeDraftLifecycle`：创建 → 读回 → 更新 status/validation → 列表包含 → 删除 → 读回为空。
- `TestKnowledgeDraftStatusConstraint`：插入 `status='bogus'` → 期望报错（CHECK 约束生效）。

`server/knowledge_drafts_test.go`（沿用 `server/` 现有 handler 测试的建服务方式）：
- `TestCreateDraftRejectsBadProductName`：`{"product":"../evil"}` → 400，且 `<PACK_ROOT>/.drafts` 下没有新目录。
- `TestCreateDraftCreatesDotDraftsDir`：合法产品名 → 201，返回的 `dir` 以 `<PACK_ROOT>/.drafts/` 开头，且目录已创建。

- [ ] **Step 2: 运行测试确认失败**

```
export PATH=/home/sorc/.local/go/bin:$PATH GOCACHE=/tmp/artex-gocache
cd /home/sorc/workspaces/ARTEX && go test ./db/ ./server/ -run 'KnowledgeDraft|CreateDraft' -v
```

预期：FAIL（表与函数尚不存在）。

- [ ] **Step 3: 实现**

- `db/schema.sql`：按上面的 DDL 追加（放在 `knowledge_round_metrics` 之后，同一「知识包」区块）。
- `db/knowledge_drafts.go`：纯 SQL 实现，`status`/`validation` 用参数绑定；`ListKnowledgeDrafts` 按 `created_at DESC` 截断 `limit`（默认 50，上限 200）。
- `server/knowledge_drafts.go`：
  - `POST /api/knowledge/drafts`：解析 body → `config.KnowledgeDir()` 为空 → 503「未安装知识包」；产品名校验 → 400；`<PACK_ROOT>/.drafts/<product>` 不存在则 `os.MkdirAll`（0750）；草稿 id = `<product>-<UTC 时间戳 yyyymmddhhmmss>`（同产品重复创建复用同一目录，不报错）；写库；201 返回。
  - `GET /api/knowledge/drafts`：`s.m.pg == nil` → 503；否则返回列表（空列表返回 `[]` 而非 `null`）。
  - `POST /api/knowledge/drafts/{id}/discard`：查行 → 不存在 404；删除目录（若存在）→ 删行 → 204。
- `server/server.go` 路由注册段落新增三行（与 `server/server.go:897-898` 同风格）。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && go test ./db/ ./server/ -run 'KnowledgeDraft|CreateDraft' -v && go test ./db/ ./server/
```

预期：新增测试 PASS；两个包全量 `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add db/schema.sql db/knowledge_drafts.go db/knowledge_drafts_test.go server/knowledge_drafts.go server/knowledge_drafts_test.go server/server.go
git commit -m "feat(knowledge): 草稿表与草稿 CRUD API

新增 knowledge_drafts 表与存取层；草稿目录固定在 <PACK_ROOT>/.drafts/<product>，
产品名与路径越界一律拒绝。"
```

---

### Task 11: 服务端校验动作与采纳

**Files:**
- Create: `server/knowledge_validate.go`（校验与采纳的 handler）
- Create: `server/knowledge_validate_test.go`
- Modify: `agent/knowledge.go`（导出缓存失效入口）

**Interfaces:**
- Consumes: Task 10 的 `KnowledgeDraft`、`db.GetKnowledgeDraft`、`db.UpdateKnowledgeDraft`；`config.KnowledgeDir()`；`skills/vuln-knowledge-authoring/scripts/validate.py`（只读副本，`sync_pack.sh` 同步）；`surface.Load`（Task 1–4 的分层加载）；`agent` 包的缓存失效（现为未导出的 `invalidateKnowledgeCache()`，`agent/knowledge.go:386`）。
- Produces:
  - `agent/knowledge.go` 新增导出函数：`func InvalidateKnowledgeCache()` —— 转发到现有未导出函数，供 server 在采纳后调用。
  - `server/knowledge_validate.go`：
    ```go
    type validationResult struct {
        OK       bool     `json:"ok"`
        ExitCode int      `json:"exit_code"`
        Errors   []string `json:"errors"`
        Warnings []string `json:"warnings"`
        Output   string   `json:"output"`
        Truncated bool    `json:"truncated"`
    }
    func (s *Server) knowledgeDraftValidate(w http.ResponseWriter, r *http.Request)
    func (s *Server) knowledgeDraftAdopt(w http.ResponseWriter, r *http.Request)
    func resolveValidator(packRoot, skillDir string) (string, error) // 见下
    func runValidator(ctx context.Context, validator, packRoot, draftDir string) validationResult
    ```
  - 路由：`POST /api/knowledge/drafts/{id}/validate`、`POST /api/knowledge/drafts/{id}/adopt`。
  - 校验器解析顺序（`resolveValidator`）：① `<PACK_ROOT>/validate.py`（规范源，与 `skills/.../scripts/validate_pack.sh` 注释一致）→ ② `<skillDir>/vuln-knowledge-authoring/scripts/validate.py`（只读副本）→ ③ 都找不到 → 返回错误（503，文案说明两种路径）。

- [ ] **Step 1: 写失败测试**

`server/knowledge_validate_test.go`：
- `TestValidateDraftRunsValidatorAndStoresResult`：造一个临时 PACK_ROOT（含 `validate.py` 的假脚本，输出 `ERROR 某处有问题` 并 `exit 1`）+ 一个草稿行 → 调 validate → 期望 200，`ok=false`，`errors` 含 `某处有问题`，草稿行 `status` 仍为 `editing`，`validation` 字段非空。
- `TestAdoptRefusesUnvalidatedDraft`：草稿 `status='editing'` → 调 adopt → 期望 409，且草稿目录与目标产品目录均未被改动。
- `TestAdoptMergesDraftAndBacksUpProduct`：草稿 `status='validated'` + `validation` 里 `ok=true` → 调 adopt → 期望 200；`<PACK_ROOT>/<product>/playbook.yaml` 内容等于草稿里的内容；原产品目录被备份为 `<PACK_ROOT>/.drafts/<product>.bak.<ts>`；草稿状态变 `adopted`。
- `TestValidatorTimeoutIsReported`：假脚本 `sleep 5`，服务端超时设为 1 秒（测试里通过可注入的时长变量）→ 期望 200 但 `ok=false`、`output` 含「超时」。

- [ ] **Step 2: 运行测试确认失败**

```
export PATH=/home/sorc/.local/go/bin:$PATH GOCACHE=/tmp/artex-gocache
cd /home/sorc/workspaces/ARTEX && go test ./server/ -run 'Test(ValidateDraft|Adopt|ValidatorTimeout)' -v
```

预期：FAIL（handler 不存在）。

- [ ] **Step 3: 实现**

- `resolveValidator(packRoot, skillDir)`：按 ①②③ 顺序找 `validate.py`；找不到返回错误。
- `runValidator`：`exec.CommandContext(ctx, "python3", validator, "--dir", draftDir, "--base", packRoot, "--strict")`；`ctx` 超时 **30 秒**（可被包级变量覆盖，测试用 1 秒）；stdout/stderr 合并截断到 **64 KiB**（超出置 `Truncated=true`）；按行解析：前缀 `ERROR ` → errors，`WARN ` → warnings；退出码 0 → `ok=true`，1 → `ok=false`，2 → 视为用法/环境错误（`ok=false` 且 `output` 前缀说明「校验器用法错误」），其它 → `ok=false`。
- `knowledgeDraftValidate`：查草稿（404）→ 校验器解析（503）→ 跑校验 → 把 `validationResult` 序列化成 JSON 写进 `drafts.validation` → **只有 `ok=true` 才把 status 置 `validated`，否则保持 `editing`** → 返回 200 + `validationResult`。
- `knowledgeDraftAdopt`：
  1. 查草稿（404）；`status != "validated"` → **409**，文案「草稿未通过校验，不能采纳」。
  2. 读 `drafts.validation` JSON，`ok != true` → 409。
  3. 目标产品目录 `<PACK_ROOT>/<product>`：存在则先备份到 `<PACK_ROOT>/.drafts/<product>.bak.<UTC 时间戳>`（`os.Rename`，跨设备失败则复制后删）。
  4. 把草稿目录下的文件复制进产品目录（`playbook.yaml` / `vulns.jsonl` / 可选 `capabilities.yaml` / `signals.yaml`；未知文件名 → 400，不采纳）。
  5. 拷贝失败 → 回滚（把备份改回原名）→ 500。
  6. 成功 → `agent.InvalidateKnowledgeCache()` → 草稿状态置 `adopted` → 200 + `{"adopted":true,"backup":"<路径>"}`。
- `agent/knowledge.go`：把 `invalidateKnowledgeCache()` 改为由新导出函数 `InvalidateKnowledgeCache()` 转发（保留内部函数名，避免改动其它调用点）。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && go test ./server/ -run 'Test(ValidateDraft|Adopt|ValidatorTimeout)' -v && go test ./server/ ./agent/
```

预期：新增测试 PASS；`./server/` 与 `./agent/` 全量 `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add server/knowledge_validate.go server/knowledge_validate_test.go server/server.go agent/knowledge.go
git commit -m "feat(knowledge): 服务端校验动作与草稿采纳

校验由服务端跑 validate.py --strict --base（无 shell 的 agent 拿不到校验能力）；
未校验通过的草稿拒绝采纳，采纳前备份原产品目录，采纳后触发知识包热重载。"
```

---

### Task 12: 知识包只读 API、统计卡与实战度量

**Files:**
- Create: `server/knowledge_packs.go`
- Create: `server/knowledge_packs_test.go`
- Modify: `agent/knowledge.go`（`knowledgeFileSignature` 排除 `.drafts`）
- Test: `agent/knowledge_test.go`（新增签名排除用例）

**Interfaces:**
- Consumes: Task 1–4 的 `surface.Pack`（`Layout`/`Products`/`Entries`/`Vulns`/`Capabilities`/`Signals`/`Techs`/`Issues`/`Overridden`/`ProductCapabilities`）、`surface.Load(dir)`；`db.ListKnowledgeRoundMetrics` 与 `knowledge_round_metrics`（`db/knowledge_metrics.go`）、`tasks.vuln_knowledge_enabled`（`db/schema.sql:540`）。
- Produces:
  - 路由（`server/server.go` 注册段落新增）：
    - `GET /api/knowledge/overview` → 统计卡 + 实战度量
    - `GET /api/knowledge/packs` → 产品列表
    - `GET /api/knowledge/packs/{product}` → 产品明细
    - `GET /api/knowledge/packs/{product}/files` → 文件树
    - `GET /api/knowledge/packs/{product}/files/{path}` → 单文件内容
    - `PUT /api/knowledge/packs/{product}/files/{path}` → 写回文件（先备份，见下）
  - DTO（`server/knowledge_packs.go`）：
    ```go
    type knowledgeOverviewDTO struct {
        Layout        string                `json:"layout"`
        Products      int                   `json:"products"`
        Entries       int                   `json:"entries"`
        Capabilities  int                   `json:"capabilities"`
        Signals       int                   `json:"signals"`
        Vulns         int                   `json:"vulns"`
        Techs         int                   `json:"techs"`
        Severity      map[string]int        `json:"severity"`
        Overridden    map[string][]string   `json:"overridden"`
        Issues        []surface.PackIssue   `json:"issues"`
        Metrics       knowledgeMetricsDTO   `json:"metrics"`
    }
    type knowledgePackDTO struct {
        Product   string             `json:"product"`
        Entries   []surface.Entry    `json:"entries"`
        Vulns     []surface.Vuln     `json:"vulns"`
        Severity  map[string]int     `json:"severity"`
        Overrides []string           `json:"overrides"`   // 本产品覆盖的能力 id
        Issues    []surface.PackIssue `json:"issues"`     // 本产品相关的问题
    }
    ```
  - 实战度量（`knowledgeMetricsDTO`）：近 7 天 / 30 天各一组——开启知识包的任务数、平均 armed/parked/na、missed_signal 累计、orphan_grant 累计、revoked_grant 累计；查询口径：`knowledge_round_metrics JOIN tasks ON tasks.id = task_id WHERE tasks.vuln_knowledge_enabled = true AND created_at >= now() - interval`。

- [ ] **Step 1: 写失败测试**

`server/knowledge_packs_test.go`：
- `TestKnowledgeOverviewCountsPack`：临时 PACK_ROOT 放基线词表 + 两个产品目录（各 1 个 entry，severity_hint 分别为 `high`/`low`）→ 调 overview → 断言 `products==2`、`entries==2`、`severity["high"]==1`、`severity["low"]==1`、`capabilities` 为基线条目数。
- `TestKnowledgePacksListsProductIssues`：某产品写了未声明的覆盖 → packs 列表里该产品带 issue（`Kind=="override_undeclared"`），且该产品不出现在「已加载产品」计数里。
- `TestKnowledgePackFilesRead`：读 `<product>/files` → 含 `playbook.yaml`；读单文件 → 内容与磁盘一致；读不存在的路径 → 404。
- `TestKnowledgePackFileWriteMakesBackup`（PUT）：写回某文件 → 期望原内容被备份到 `<PACK_ROOT>/.drafts/<product>.bak.<ts>/`（与采纳同机制），且写入生效。

`agent/knowledge_test.go`：
- `TestKnowledgeFileSignatureIgnoresDrafts`：目录里放 `alpha/playbook.yaml` 与 `.drafts/beta/playbook.yaml` → 两次签名相同；改动 `.drafts/beta/playbook.yaml` 后签名**不变**。

- [ ] **Step 2: 运行测试确认失败**

```
export PATH=/home/sorc/.local/go/bin:$PATH GOCACHE=/tmp/artex-gocache
cd /home/sorc/workspaces/ARTEX && go test ./server/ ./agent/ -run 'Knowledge(Overview|Packs|Pack)|KnowledgeFileSignature' -v
```

预期：FAIL（handler 与签名排除逻辑尚未实现）。

- [ ] **Step 3: 实现**

- `agent/knowledge.go`：`knowledgeFileSignature` 的 `filepath.WalkDir` 回调里，**跳过所有 `.` 开头目录**（`if d.IsDir() && strings.HasPrefix(d.Name(), ".") { return filepath.SkipDir }`）。
- `server/knowledge_packs.go`：
  - `loadPackForAPI()`：`config.KnowledgeDir()` 为空 → 返回 nil（handler 回答 503「未安装知识包」）；否则 `surface.Load(packRoot)`；加载错误 → 500 + 错误文案（**坏包不打挂**：Task 1–4 已把单包错误收进 `Pack.Issues`，这里只有整体目录不存在才 500）。
  - `overview`：`severity` 分布按 `Entry.SeverityHint` 计数（空串归入 `"unknown"`）；`overridden` 取 `Pack.Overridden`；`issues` 取 `Pack.Issues`；`metrics` 按上面的 SQL 口径查 `s.m.pg`（`pg == nil` → 该段返回零值，不报错）。
  - `packs`：`Pack.Products` 逐个产出 `knowledgePackDTO`（entries/vulns/severity/overrides/issues）；`overrides`＝该产品在 `Pack.Overridden` 里出现的 id；`issues`＝`Pack.Issues` 中 `Product==该产品` 的条目。
  - `packs/{product}`：产品不存在 → 404。
  - `files` / `files/{path}`：`path` 必须落在产品目录内（`filepath.Rel` 判定），越界 400；只允许白名单文件名（`playbook.yaml`、`vulns.jsonl`、`capabilities.yaml`、`signals.yaml`），其它 400；读文件返回 `{"path":..., "content":...}`。
  - `PUT files/{path}`：先备份整个产品目录到 `<PACK_ROOT>/.drafts/<product>.bak.<ts>`，再写文件；写完调 `agent.InvalidateKnowledgeCache()`；返回 200。
- `server/server.go` 注册六条路由。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX && go test ./server/ ./agent/ -run 'Knowledge(Overview|Packs|Pack)|KnowledgeFileSignature' -v && go test ./server/ ./agent/ ./surface/ ./db/
```

预期：新增测试 PASS；四个包全量 `ok`。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add server/knowledge_packs.go server/knowledge_packs_test.go server/server.go agent/knowledge.go agent/knowledge_test.go
git commit -m "feat(knowledge): 知识包只读 API 与统计卡

新增 overview/packs/明细/文件读写接口与实战度量聚合；
知识包签名忽略 .drafts 目录，写草稿不再触发无谓重载。"
```
