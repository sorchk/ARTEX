# 漏洞知识包管理页 —— 前端实现计划（Plan B）

> **For agentic workers:** REQUIRED SUB-SKILL: Use subagent-driven-development (recommended) or executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 新增 `/function/knowledge` 知识包管理页：顶部统计卡 + 实战度量区 + 产品包列表 + 产品明细抽屉 + 草稿生成/校验/采纳闭环，并在 Agent 编辑器里暴露「无 shell」开关。

**Architecture:** 纯前端新增页，不改判定逻辑。页面数据全部来自 Plan A 定稿的只读/草稿 API（`/api/knowledge/*`），前端只做「读—展示—触发动作」。状态全部走局部 `useState` + `useCallback`（项目无 SWR/React Query），列表视图状态用 `lib/view-state.ts` 的持久化 hook。生成会话复用现有 `conversations` API 与 `FindingAutoChat` 那种「抽屉内开一段会话」的组件形态，但换成专用的 `knowledge_author` agent。

**Tech Stack:** Next.js 16（App Router、`"use client"`）、React 19、Tailwind v4 + shadcn 风格自研组件（`@/components/ui/*`）、i18next（`web/src/i18n/*-messages.ts` 模块化资源）、node:test（`*.test.cjs`，无 vitest/jest/playwright）。

**Spec:** `knowledge/vuln/DESIGN-v3.md`（本计划实现该文档第 8 节「页面」，并承接第 7 节闭环的前端部分）；后端契约见 `knowledge/vuln/PLAN-A-backend.md` 的 Task 10–12。

## Global Constraints

- **API 契约以 Plan A Task 12 为准**，本计划不得自行发明字段名。Plan A 未实现前，前端必须能优雅降级（接口 404/503 → 显示空态 + 错误提示，不崩）。
- 页面路径 `/function/knowledge`，导航 id `knowledge`，放在侧栏 group1「功能」末尾（`workspace` 之后）。
- i18n：所有可见文案必须走 `translate()`/`liveT()`，键域前缀 `knowledge.`（键名 camelCase）；**JSX 文本与字符串字面量里不得出现中文**（`web/src/i18n/i18n.test.cjs:119` 的断言会检查）。后端返回的中文字面量错误走 `localizedError`/`knowledgeError` 映射，不得直接渲染。
- **不新增 zustand store**；页面状态一律局部 `useState`；跨页保留的列表状态用 `lib/view-state.ts`（`usePersistedNumber` / `usePersistedString`）。
- 表格分页：后端分页用 `TablePagination`（`web/src/components/table-pagination.tsx`，页码 1-based）；前端内存分页用 `useClampPage`。
- 新页面**自动进入** `web/src/i18n/screen-pages.test.cjs` 的巡检范围（该测试用 `fs.readdirSync(main,{recursive:true})` 遍历所有 `page.tsx`）：SSR 渲染期不得访问 `window`/`localStorage`（所有持久化读写必须在 `useEffect` 里），英文态渲染结果不得含汉字，不得出现 `screen.<hash>` 键。
- `web/src/i18n/i18n.test.cjs` 的 `files` 数组新增本计划产出的页面文件后，这些文件同样受「键存在 + 无硬编码中文」检查。
- 组件库只用 `web/src/components/ui/*` 既有件（`Table`/`Sheet`/`Dialog`/`Card`/`Badge`/`Button`/`Tabs`/`Alert`/`Empty`/`Spinner`/`Switch`/`Input`/`Textarea`/`Select`/`Separator`），不引入新的 UI 依赖。
- **不新增前端依赖**：`@tanstack/react-table` 虽在 `package.json` 但全项目 0 引用，**不要**用它；表格继续手写 `Table` 组件。
- 前端测试用 `node:test`（`*.test.cjs` / `*.test.mjs`），跑法 `node --experimental-strip-types --test <file>`；不写 vitest/jest/playwright 用例。
- 演示模式（`NEXT_PUBLIC_MOCK=1`）下 `api.ts` 的 `http()` 会短路到 `mockHandle`，因此知识包相关端点必须在 `web/src/lib/mock/handler.ts` 有 mock 分支，否则演示站整页报错。
- Agent「无 shell」开关是**危险开关**：默认关闭，关闭时页面上必须有明确说明文案（该 agent 将无法执行任何命令）。
- **路径口径**：本计划里所有 `/home/sorc/workspaces/ARTEX/...` 一律指**当前 worktree**（`/home/sorc/workspaces/ARTEX/.agents/worktrees/feat-knowledge-vuln-layering`）；worktree 内没有 `web/node_modules`，已软链到主检出的 `web/node_modules`（git 忽略）。
- **测试跑法**：Task 1 已把 `src/lib/api-knowledge.test.cjs` 加进 `web/package.json` 的 `test:i18n` 脚本清单，标准流程会跑到它；本地也可用 `node --experimental-strip-types --test src/lib/api-knowledge.test.cjs` 单独跑。
- **错误映射统一走 `knowledgeError`**（`web/src/lib/knowledge-error.ts`，Task 1 产出）：503（且不是「校验器缺失」/「数据库未启用」这两种无关 503）→ `knowledge.notInstalled`；已知中文消息 → 对应 i18n 键；映射不到 → 透传原文。页面不得自己解析后端中文。页面要判断「未安装」时看**原始错误的 `status === 503`**，不要比对文案字符串。
- **screen-pages 巡检的附加约束**：新页面切到 zh-CN 后的渲染结果必须与英文态**不同**（`screen-pages.test.cjs` 断言 `assert.notEqual(chinese, english)`）⇒ 首屏就要有本地化文案（标题 + 加载提示），不能等数据回来才出字；切回英文须与首次英文渲染逐字一致。
- **侧栏条目文案走 i18n**：`getSidebarItems(t)` 渲染 `t(\`nav.${item.id}\`)` ⇒ Task 2 必须提供 `nav.knowledge`（中英各一），Task 8 条目里的中文 `title` 只是兜底字面量。

## 契约校正（2026-12-09，与 Plan A 落地代码逐字段核对）

Plan A 落地后，后端的 DTO 与本计划初稿里的 TS 接口**不一致**。本节是**权威契约**：下面各任务的描述里凡与本节冲突的字段名/形状，一律以本节为准。

来源（Go 侧实现，逐个读过，不是照初稿推的）：

- `server/knowledge_packs.go:63-232`——overview / packs / detail / files 的 DTO
- `server/knowledge_drafts.go:180-263`——草稿行与 CRUD
- `server/knowledge_validate.go:331-604`——校验与采纳的请求/响应
- `server/task_knowledge_metrics.go:13-103`——度量与开/关对比
- `db/knowledge_drafts.go:29-38`——草稿行字段
- 错误体统一是 `{"error": "<中文>"}`（`server/server.go:4974` 的 `writeErr`）；「未安装知识包」= **503**

### 与初稿的差异（逐条）

| 位置 | 初稿假设 | 实际契约 |
|---|---|---|
| overview 的产品数 | `products: number` | `products_loaded: number`（已加载）+ `products_total: number`（包内总数） |
| 产品列表 | `GET /knowledge/packs` 返回数组 | 返回对象 `{loaded, total, products: [...]}` |
| 产品条目的 entries | `entries: number`（计数） | `entries: KnowledgeEntry[]`（数组，长度即计数） |
| 产品条目的 CVE | `vuln_list` | `vulns` |
| 利用面字段 | 含 `requires`/`grants`/`evidence_template`/`references`/`sources` | **后端没有这些字段**，只有 `entry`/`name`/`surface`/`cves`/`severity_hint`/`product`/`source_file` |
| CVE 字段 | `cve/product/severity/summary/surface/refs` | `cve/product/severity/surface/summary/playbook_entry/affected_versions`（**没有** `refs`） |
| 度量时间窗 | `metrics.windows: [...]` | `metrics.window_7d` 与 `metrics.window_30d` 两个对象（字段 `tasks`/`rounds`/`avg_armed`/`avg_parked`/`avg_na`/`missed_signals`/`orphan_grants`/`revoked_grants`） |
| 开/关对比 | 挂在 `overview.metrics.comparison` | **overview.metrics 里没有 comparison**；对比在独立端点 `GET /knowledge/comparison` |
| 开/关对比组的字段名 | snake_case | 已修：`db.KnowledgeComparisonGroup` 与 `db.KnowledgeRoundMetrics` 原先没有 JSON 标签（Go 会吐 Go 字段名），现已补成 snake_case，并有 Go 测试盯住 |
| 文件清单 | `{path,size}[]` | `{product, files:[{path,size,editable}]}` |
| 文件写回 | — | `PUT /knowledge/packs/{product}/files/{path}`，请求体 `{content}`，响应 `{path,size,backup}`（backup 只是**目录名**） |
| 采纳响应 | `{adopted, backup}` | `{adopted: true, backup: "<目录名>"}`（一致） |
| 丢弃响应 | `{...}` | **204 无响应体**；目录被兄弟草稿共用时不删目录，带响应头 `X-Knowledge-Dir-Kept: 1` |
| 草稿状态 | editing/validated/adopted/discarded | **没有 discarded**（丢弃是删行）；实际只有 `editing`/`validated`/`adopted`，校验失败会把 `validated` 降回 `editing` 并清空旧报告 |
| 校验响应 | `{ok,exit_code,errors,warnings,output,truncated}` | 一致 |

### 权威 TS 类型（**替换** Task 1 Interfaces 里的那份）

```ts
export interface KnowledgeIssue {
  product: string;
  kind: string;
  ref: string;
  message: string;
}
export interface KnowledgeEntry {
  entry: string;
  name: string;
  surface: string;
  cves: string[];
  severity_hint: string;
  product: string;
  source_file: string;
}
export interface KnowledgeVuln {
  cve: string;
  product: string;
  severity: string;
  surface: string;
  summary: string;
  playbook_entry: string;
  affected_versions: string[];
}
export interface KnowledgePack {
  product: string;
  entries: KnowledgeEntry[];
  vulns: KnowledgeVuln[];
  severity: Record<string, number>;
  overrides: string[];
  issues: KnowledgeIssue[];
}
export interface KnowledgePacks {
  loaded: number;
  total: number;
  products: KnowledgePack[];
}
export interface KnowledgeWindowMetrics {
  tasks: number;
  rounds: number;
  avg_armed: number;
  avg_parked: number;
  avg_na: number;
  missed_signals: number;
  orphan_grants: number;
  revoked_grants: number;
}
export interface KnowledgeOverview {
  layout: string;
  products_loaded: number;
  products_total: number;
  entries: number;
  capabilities: number;
  signals: number;
  vulns: number;
  techs: number;
  severity: Record<string, number>;
  overridden: Record<string, string[]>;
  issues: KnowledgeIssue[];
  metrics: { window_7d: KnowledgeWindowMetrics; window_30d: KnowledgeWindowMetrics };
}
export interface KnowledgeComparisonGroup {
  tasks: number;
  rounds: number;
  avg_armed: number;
  avg_parked: number;
  avg_na: number;
  avg_version_unknown_ratio: number;
  avg_findings: number;
  avg_confirmed_findings: number;
  total_missed_signals: number;
  total_orphan_grants: number;
}
export interface KnowledgeComparison {
  enabled: KnowledgeComparisonGroup;
  disabled: KnowledgeComparisonGroup;
}
export interface KnowledgeDraft {
  id: string;
  product: string;
  conversation_id: string;
  status: "editing" | "validated" | "adopted";
  dir: string;
  validation: string;
  created_at: string;
  updated_at: string;
}
export interface KnowledgeValidationResult {
  ok: boolean;
  exit_code: number;
  errors: string[];
  warnings: string[];
  output: string;
  truncated: boolean;
}
```

### 错误处理口径

后端错误体是中文（`{"error": "未安装知识包"}`）。前端按仓库既有约定处理（`web/src/i18n/errors.ts` 的 `localizedError` 允许把服务端原文作为兜底）：

- **503** ⇒ 知识包未安装 ⇒ 显示 `knowledge.notInstalled`（**不能当成空数据展示成「0 个产品」**）；判断依据是原始错误的 `status === 503`（`knowledgeError` 的文案映射另有排除法）；
- 其它已知中文消息（如「草稿未通过校验，不能采纳」）⇒ 在 `knowledgeError(e, t)` 里按**状态码 + 已知消息**映射到 i18n 键，映射不到时透传原文；
- 校验结果里的 `errors`/`warnings` 是校验器输出（英文/中文混排），按原文展示，不进 i18n。

## Review Focus

规格只暗示、却容易被实现漏掉的五种情形；每条都已在下方任务里配了对应测试：

1. **后端尚未实现知识包 API（Plan A 未落地）**——期望页面显示「未安装 / 接口不可用」空态并给出错误提示，而不是白屏或 `undefined` 崩溃（Task 1）。
2. **演示模式（`NEXT_PUBLIC_MOCK=1`）打开知识包页**——期望看到 mock 数据而非报 404（Task 2）。
3. **知识包未安装（`config.KnowledgeDir()` 为空，后端返回 503）**——期望页面正常渲染统计卡骨架 + 「未安装知识包」提示，而不是把 503 当成空数据展示成「0 个产品」（Task 1）。
4. **某个产品包加载失败（有 issue）**——期望该产品在列表里**标红可见**并列出问题，其余产品照常展示（Task 3）。
5. **语言在页面打开时中途切换**——期望统计卡、表格表头、抽屉标题全部跟着切换，且轮询/事件回调里的文案用 `liveT` 而不是 `t`（Task 6）。

---

### Task 1: 知识包 API 客户端与类型定义

**Files:**
- Modify: `web/src/lib/types.ts`（新增知识包类型）
- Modify: `web/src/lib/api.ts`（新增 `api.knowledge*` 方法）
- Create: `web/src/lib/knowledge-error.ts`（知识包错误 → i18n 文案映射）
- Test: `web/src/lib/api-knowledge.test.cjs`

**Interfaces:**
- Consumes: `http<T>()`（`web/src/lib/api.ts:252`）、`get/post/put/patch/del`（`:362-370`）、`arr<T>()`（`:373`）、`ApiError`（`:241`）。
- ⚠️ **本任务下面的 TS 接口清单与 `api.knowledge*` 方法清单已被上面的「契约校正」取代**（初稿写于 Plan A 落地之前，字段名/形状与后端对不上）。实现时以「契约校正」一节的类型与方法为准：
  - `knowledgeOverview()` → `GET /knowledge/overview` → `KnowledgeOverview`；
  - `knowledgePacks()` → `GET /knowledge/packs` → `KnowledgePacks`（**对象**，含 `loaded`/`total`/`products`，不是数组）；
  - `knowledgePack(product)` → `GET /knowledge/packs/{product}` → `KnowledgePack`；
  - `knowledgeDrafts()` → `GET /knowledge/drafts` → `KnowledgeDraft[]`；
  - `knowledgeCreateDraft(product, conversationId?)` → `POST /knowledge/drafts`，体 `{product, conversation_id}`；
  - `knowledgeValidateDraft(id)` → `POST /knowledge/drafts/{id}/validate` → `KnowledgeValidationResult`；
  - `knowledgeAdoptDraft(id)` → `POST /knowledge/drafts/{id}/adopt` → `{adopted: boolean; backup: string}`；
  - `knowledgeDiscardDraft(id)` → `POST /knowledge/drafts/{id}/discard` → **204 无体**（`post<void>`）；
  - `knowledgeComparison()` → `GET /knowledge/comparison` → `KnowledgeComparison`；
  - 文件清单/读/写三个方法（`knowledgePackFiles`/`knowledgePackFile`）**本计划没有页面用**（没有文件编辑器 UI），**不实现**。
  - 所有 `knowledge*` 返回的数组都要过 `arr()`（Go 把 nil slice 序列化成 `null`）；`knowledgeOverview` 要把 `severity`/`overridden` 兜底成 `{}`、`issues` 兜底成 `[]`；**`metrics` 也要兜底**（Go 可能吐 `null`）：兜底成 `{ window_7d: 零值窗口, window_30d: 零值窗口 }`，零值窗口 = `tasks/rounds/avg_armed/avg_parked/avg_na/missed_signals/orphan_grants/revoked_grants` 全为 `0`。否则任何 `overview.metrics.window_7d` 访问都会崩。
   - **错误映射（Task 1 产出，Task 2 起统一用它）**：新建 `web/src/lib/knowledge-error.ts`，导出
     `export function knowledgeError(err: unknown, t: (key: string, opts?: Record<string, unknown>) => string): string`
     行为：`err` 是带 `status` 的 `ApiError` 且 `status === 503` ⇒ 返回 `t("knowledge.notInstalled")`（**排除法**：原文含「未找到校验器」或「数据库未启用」时属另外两种 503，透传原文）；否则按**状态码 + 已知中文消息**映射到 i18n 键（如「草稿未通过校验，不能采纳」→ `knowledge.drafts.adoptFailed` 之类）；映射不到时透传服务端原文（沿用 `web/src/i18n/errors.ts` 的 `localizedError` 兜底惯例）。**Task 2 起的所有任务都从 `@/lib/knowledge-error` 导入它，不得各自解析后端中文。**
- Produces（`web/src/lib/types.ts`）：上面「契约校正」一节的类型清单，原样加到文件末尾。

  ~~（初稿的 TS 接口清单已废弃：字段名与后端对不上。）~~


- [ ] **Step 1: 写失败测试**

`web/src/lib/api-knowledge.test.cjs`（照抄 `web/src/lib/api-notify.test.cjs:18-36` 的 `client(mock, payload)` 装载方式：读 `api.ts` 源码 → `ts.transpileModule` → `vm.runInNewContext` 注入 `require` stub（`@/lib/mock/enabled` → `{MOCK}`、`@/lib/mock/handler` → `{mockHandle}`）、`process.env={}`、`fetch` stub）：

```js
test("knowledge overview tolerates null collections from the Go serializer", async () => {
  const api = client(false, {
    layout: "layered",
    products_loaded: 1,
    products_total: 2,
    entries: 2,
    capabilities: 3,
    signals: 4,
    vulns: 5,
    techs: 6,
    severity: null,
    overridden: null,
    issues: null,
    metrics: null,
  });
  const overview = await api.knowledgeOverview();
  assert.deepEqual(overview.severity, {});
  assert.deepEqual(overview.overridden, {});
  assert.deepEqual(overview.issues, []);
});

test("knowledge packs list keeps its object shape and never returns a null product list", async () => {
  const api = client(false, { loaded: 0, total: 0, products: null });
  const packs = await api.knowledgePacks();
  assert.deepEqual(packs.products, []);
  assert.equal(packs.total, 0);
});

test("knowledge errors map a missing knowledge pack to the not-installed message", () => {
  // knowledgeError 在 @/lib/knowledge-error，映射 503 → knowledge.notInstalled，其余透传原文。
  const t = (key) => (key === "knowledge.notInstalled" ? "未安装知识包" : key);
  assert.equal(knowledgeError({ status: 503 }, t), "未安装知识包");
  assert.equal(knowledgeError({ status: 500, message: "别的错" }, t), "别的错");
});
```

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX/web && node --experimental-strip-types --test src/lib/api-knowledge.test.cjs
```

预期：FAIL（`api.knowledgeOverview` 未定义 → TypeError）。

- [ ] **Step 3: 实现**

- `web/src/lib/types.ts`：把「契约校正」一节的类型清单原样加到文件末尾（文件是唯一 types 文件）。
- `web/src/lib/api.ts`：把「契约校正」一节列的 9 个 `knowledge*` 方法加进 `export const api = {…}`，并在文件顶部 import 新类型（`import type { … } from "@/lib/types";` — 注意 `api.ts` 现有类型 import 是具名的，补进已有 import 语句）。
- 归一化位置：`knowledgeOverview` 用 `.then()` 把 `severity`/`overridden` 兜底成 `{}`、`issues` 兜底成 `[]`、`metrics` 兜底成 `{ window_7d: 零值窗口, window_30d: 零值窗口 }`；`knowledgePacks` 把 `products` 兜底成 `[]`（保留 `loaded`/`total`）；`knowledgeDrafts` 用 `.then((r) => arr(r))`。
- `web/src/lib/knowledge-error.ts`：新建，导出 `knowledgeError(err, t)`（行为见 Interfaces）。测试文件里直接 `require("@/lib/knowledge-error")` 之外的相对路径不便加载时，可以在 `api-knowledge.test.cjs` 里照 `api-notify.test.cjs` 的 `vm.runInNewContext` 装载法把 `knowledge-error.ts` 一起转译加载。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX/web && node --experimental-strip-types --test src/lib/api-knowledge.test.cjs
```

预期：3 个测试 PASS（两个知识包归一化 + 一个 `knowledgeError` 映射）。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add web/src/lib/types.ts web/src/lib/api.ts web/src/lib/knowledge-error.ts web/src/lib/api-knowledge.test.cjs
git commit -m "feat(web): 知识包只读与草稿 API 客户端

新增 knowledgeOverview/knowledgePacks/knowledgePack/knowledgeDrafts 等接口封装与
对应 TypeScript 类型，Go 空 slice 归一为 []，错误统一走 knowledgeError 映射。"
```

---

### Task 2: 知识包页面骨架、统计卡与空态

**Files:**
- Create: `web/src/app/(main)/function/knowledge/page.tsx`
- Create: `web/src/app/(main)/function/knowledge/_components/stat-tile.tsx`
- Create: `web/src/app/(main)/function/knowledge/_components/severity-bar.tsx`
- Create: `web/src/i18n/knowledge-messages.ts`
- Modify: `web/src/i18n/messages.ts`（import + spread + `nav.knowledge`）
- Test: `web/src/i18n/i18n.test.cjs`（把新文件加入 `files` 数组）

**Interfaces:**
- Consumes: Task 1 的 `api.knowledgeOverview()`、`KnowledgeOverview`、`knowledgeError`（`@/lib/knowledge-error`）；`useLiveTranslation()`（`web/src/i18n/use-live-translation.ts`）；`Card`/`CardContent`（`@/components/ui/card`）；`Spinner`（`@/components/ui/spinner`）；`Empty`（`@/components/ui/empty`）；`Alert`（`@/components/ui/alert`）。
- Produces:
  - `web/src/i18n/knowledge-messages.ts`：
    ```ts
    export const knowledgeMessages = {
      "knowledge.title": ["漏洞知识包", "Vuln knowledge pack"],
      "knowledge.description": ["按产品组织的利用面、能力词表与 CVE 快照。", "Exploit surfaces, capability vocabulary and CVE snapshots, organised per product."],
      "knowledge.stats.products": ["知识包（产品）数", "Knowledge packs"],
      "knowledge.stats.productsHint": ["共 {{total}} 个，其中 {{loaded}} 个已加载", "{{loaded}} of {{total}} loaded"],
      "knowledge.stats.entries": ["利用面总数", "Exploit surfaces"],
      "knowledge.stats.capabilities": ["能力词条数", "Capability entries"],
      "knowledge.stats.signals": ["判定信号规则数", "Signal rules"],
      "knowledge.stats.vulns": ["CVE 快照数", "CVE snapshots"],
      "knowledge.stats.techs": ["覆盖技术栈数", "Covered tech stacks"],
      "knowledge.loading": ["正在加载知识包…", "Loading the knowledge pack…"],
      "knowledge.empty.title": ["尚未安装知识包", "No knowledge pack installed"],
      "knowledge.empty.description": ["服务端未配置知识包目录，或目录里还没有任何产品包。", "The server has no knowledge pack directory configured, or it holds no product packs yet."],
      "knowledge.loadFailed": ["加载知识包失败：{{message}}", "Could not load the knowledge pack: {{message}}"],
      "knowledge.notInstalled": ["未安装知识包", "Knowledge pack is not installed"],
      "knowledge.layout": ["布局", "Layout"],
      "knowledge.layout.layered": ["分层", "Layered"],
      "knowledge.layout.legacy": ["兼容（旧布局）", "Legacy (compatibility)"],
      "knowledge.severity.unknown": ["未标严重度", "Unrated"],
    };
    ```
  - `web/src/i18n/messages.ts`：加 `import { knowledgeMessages } from "./knowledge-messages";` 并在汇总对象里 `...knowledgeMessages,`；再加 `"nav.knowledge": ["漏洞知识包", "Vuln knowledge pack"],`。
  - `web/src/app/(main)/function/knowledge/_components/stat-tile.tsx`：
    ```tsx
    export function StatTile({ label, value, hint, tone }: { label: string; value: string; hint?: string; tone?: string }) { … }
    ```
    结构照抄 `web/src/app/(main)/system/notify/_components/stat-tile.tsx`（`Card size="sm"` + `CardContent`，`tone === "red"` → `text-rose-600`），但**不复用 notify 那个文件**（避免功能页依赖系统页的私有目录；两个文件同名不同目录是可接受的既有惯例）。
  - `web/src/app/(main)/function/knowledge/_components/severity-bar.tsx`：
    ```tsx
    export function SeverityBar({ severity }: { severity: Record<string, number> }) { … }
    ```
    把 `{high,medium,low,info,unknown}` 渲染成一条按比例的横向条（每段一个 `<span>`，宽度 = 占比 %），下方用 `Badge` 列出数量；`severity` 为空时渲染占位符。**不引入图表库**（`recharts` 虽在依赖里，但此页只需一条条）。
  - `web/src/app/(main)/function/knowledge/page.tsx`：
    - `"use client"` 开头；`export default function KnowledgePage()`。
    - `const { t: translate, liveT } = useLiveTranslation();`
    - state：`const [overview, setOverview] = React.useState<KnowledgeOverview | null>(null);` `const [loading, setLoading] = React.useState(true);` `const [error, setError] = React.useState<string | null>(null);`
    - `load` = `React.useCallback(() => { setLoading(true); api.knowledgeOverview().then((o) => { setOverview(o); setError(null); }).catch((e) => { setError(knowledgeError(e, liveT)); }).finally(() => setLoading(false)); }, [liveT]);`，`React.useEffect(() => { load(); }, [load]);`
    - 渲染：标题 + 描述；`loading` → `<Spinner />` + `translate("knowledge.loading")`；`error` → `<Alert variant="destructive">` 显示 `translate("knowledge.loadFailed", { message: error })`；**503（未安装知识包）→ 显示 `knowledge.notInstalled` 提示**（不能当成「0 个产品」的空数据）；`overview === null` → `<Empty>` 显示 `knowledge.empty.title` / `knowledge.empty.description`；否则 → 统计卡网格 + `SeverityBar` + 布局标记（`knowledge.layout.layered` / `knowledge.layout.legacy`）。
    - 统计卡（6 张 `StatTile`）：`overview.products_loaded`（产品数，hint 里带 `overview.products_total`）/ `overview.entries` / `overview.capabilities` / `overview.signals` / `overview.vulns` / `overview.techs`。
      ⚠️ 后端字段是 `products_loaded` + `products_total` 两个数（初稿写的 `products` 不存在）。
    - **本任务只做统计卡与空态**；产品列表与抽屉在 Task 3，明细在 Task 4，度量区在 Task 5。

- [ ] **Step 1: 写失败测试**

在 `web/src/i18n/i18n.test.cjs` 的 `files` 数组里加入：

```js
"app/(main)/function/knowledge/page.tsx",
"app/(main)/function/knowledge/_components/stat-tile.tsx",
"app/(main)/function/knowledge/_components/severity-bar.tsx",
```

该测试会断言：`t()`/`liveT()`/`translate()` 的字面量键在英文资源里存在，且文件里没有硬编码中文。

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：FAIL（新文件不存在 → `fs.readFileSync` 抛 ENOENT）。

- [ ] **Step 3: 实现**

按 Interfaces 里给的三个文件内容 + `page.tsx` 骨架实现。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：PASS（新文件通过键存在与无中文检查；`screen-pages.test.cjs` 已自动把新页面纳入巡检，英文态渲染无中文）。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add web/src/app/\(main\)/function/knowledge web/src/i18n/knowledge-messages.ts web/src/i18n/messages.ts web/src/i18n/i18n.test.cjs
git commit -m "feat(web): 知识包页骨架与统计卡

新增 /function/knowledge 页面骨架、6 项统计卡、严重度分布条与未安装空态，
配套 knowledge.* 双语资源。"
```

---

### Task 3: 产品包列表与加载失败标红

**Files:**
- Create: `web/src/app/(main)/function/knowledge/_components/pack-table.tsx`
- Modify: `web/src/app/(main)/function/knowledge/page.tsx`（接入列表）
- Modify: `web/src/i18n/knowledge-messages.ts`（补键）

**Interfaces:**
- Consumes: Task 1 的 `api.knowledgePacks()`、`KnowledgePack`（类型名以「契约校正」一节为准，计划早期稿里的 `KnowledgePackSummary` / `KnowledgePackDetail` **不存在**，一律用 `KnowledgePack`）；`Table` 家族（`@/components/ui/table`：`Table`/`TableHeader`/`TableBody`/`TableRow`/`TableHead`/`TableCell`）；`Badge`；`Button`；`Empty`；`Alert`。
- Produces:
  - `web/src/app/(main)/function/knowledge/_components/pack-table.tsx`：
    ```tsx
    export interface PackTableProps {
      packs: KnowledgePack[];
      onOpen: (product: string) => void;
      generating: string | null;
      onGenerate: (product: string) => void;
    }
    export function PackTable({ packs, onOpen, generating, onGenerate }: PackTableProps) { … }
    ```
    列：产品名 / 利用面数（`pack.entries.length`）/ CVE 数（`pack.vulns.length`）/ 严重度分布（`SeverityBar` 简化版：只显示 `high`/`medium`/`low` 计数）/ 覆盖能力数（`pack.overrides.length`）/ 状态（有 issue → 红色 `Badge` + issue 摘要）/ 操作（「查看」按钮 → `onOpen(product)`；「生成知识包」按钮 → `onGenerate(product)`）。
    ⚠️ `api.knowledgePacks()` 返回的是**对象** `{loaded, total, products}`，列表要取 `products`；每个产品条目自带完整的 `entries`/`vulns` 数组，计数用 `.length`。
    **有 issue 的产品行整行标红**（`<TableRow className="text-rose-600">`），并在状态列列出 issue 的 `message`（最多 3 条，超出显示「还有 N 条」）。
    `packs.length === 0` → `<Empty>` + `knowledge.packs.empty`。
  - `page.tsx` 增加：`const [packs, setPacks] = React.useState<KnowledgePackSummary[]>([]);`，在 `load()` 里并行请求 `api.knowledgePacks()`（失败只 `toast.error`，不让整页崩），渲染 `<PackTable …/>`。
  - 新增 i18n 键：
    ```
    "knowledge.packs.title": ["产品知识包", "Product packs"],
    "knowledge.packs.empty": ["还没有任何产品知识包", "No product packs yet"],
    "knowledge.packs.column.product": ["产品", "Product"],
    "knowledge.packs.column.entries": ["利用面", "Surfaces"],
    "knowledge.packs.column.vulns": ["CVE", "CVEs"],
    "knowledge.packs.column.severity": ["严重度", "Severity"],
    "knowledge.packs.column.overrides": ["覆盖能力", "Overridden"],
    "knowledge.packs.column.status": ["状态", "Status"],
    "knowledge.packs.column.actions": ["操作", "Actions"],
    "knowledge.packs.view": ["查看", "View"],
    "knowledge.packs.generate": ["生成知识包", "Generate"],
    "knowledge.packs.issueCount": ["{{count}} 个问题", "{{count}} issues"],
    "knowledge.packs.moreIssues": ["还有 {{count}} 条问题", "{{count}} more issues"],
    "knowledge.packs.loadFailed": ["加载产品列表失败：{{message}}", "Could not load the product list: {{message}}"],
    "knowledge.packs.ok": ["正常", "OK"],
    ```

- [ ] **Step 1: 写失败测试**

在 `web/src/i18n/i18n.test.cjs` 的 `files` 数组加入：

```js
"app/(main)/function/knowledge/_components/pack-table.tsx",
```

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：FAIL（文件不存在）。

- [ ] **Step 3: 实现**

按 Interfaces 实现 `pack-table.tsx` 与 `page.tsx` 的接入；i18n 键补进 `knowledge-messages.ts`。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：PASS。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add web/src/app/\(main\)/function/knowledge web/src/i18n/knowledge-messages.ts web/src/i18n/i18n.test.cjs
git commit -m "feat(web): 知识包产品列表与问题标红

产品包表格展示利用面/CVE/严重度/覆盖能力，加载失败的产品整行标红并列出问题。"
```

---

### Task 4: 产品明细抽屉

**Files:**
- Create: `web/src/app/(main)/function/knowledge/_components/pack-detail-sheet.tsx`
- Modify: `web/src/app/(main)/function/knowledge/page.tsx`（接入抽屉）
- Modify: `web/src/i18n/knowledge-messages.ts`（补键）

**Interfaces:**
- Consumes: Task 1 的 `api.knowledgePack(product)`、`KnowledgePack`、`KnowledgeEntry`（类型名以「契约校正」一节为准，`KnowledgePackDetail` **不存在**）；`Sheet` 家族（`@/components/ui/sheet`：`Sheet`/`SheetContent`/`SheetHeader`/`SheetTitle`/`SheetDescription`）；`Tabs`/`TabsList`/`TabsTrigger`/`TabsContent`；`Badge`；`ScrollArea`；`Card`/`CardContent`。
- Produces:
  - `web/src/app/(main)/function/knowledge/_components/pack-detail-sheet.tsx`：
    ```tsx
    export interface PackDetailSheetProps {
      product: string | null;
      onOpenChange: (open: boolean) => void;
    }
    export function PackDetailSheet({ product, onOpenChange }: PackDetailSheetProps) { … }
    ```
    行为：`product === null` → 渲染 `<Sheet open={false}>`（不请求）。`product` 变化 → `useEffect` 里 `api.knowledgePack(product)` 拉明细，`loading` 显示 `Spinner`；失败 → `Alert variant="destructive"` 显示 `knowledge.detail.loadFailed`；成功 → 三个 `Tabs`：
    - `knowledge.detail.tab.entries`「利用面」：每条 entry 一张 `Card`（`CardHeader` 放 entry 名 + `severity_hint` `Badge` + `surface` 标签；`CardContent` 放 CVE 列表（`cves`）与来源文件（`source_file`））。
      ⚠️ 后端的利用面**没有** `requires`/`grants`/`evidence_template`/`references`/`sources` 字段（初稿假设有，实际没有）——不要去读不存在的字段，页面只展示 `entry`/`name`/`surface`/`cves`/`severity_hint`/`product`/`source_file`。
    - `knowledge.detail.tab.vulns`「CVE」：表格列 CVE / 严重度 / 利用面（`surface`）/ 摘要（`summary`）/ 受影响版本（`affected_versions`，有值时显示）。
    - `knowledge.detail.tab.overrides`「覆盖与影响面」：本产品 `overrides` 列表；`overview.overridden[product]`（由父组件传入或自行再取 overview）显示「被 N 个产品覆盖」。
  - `page.tsx` 增加 `const [detailProduct, setDetailProduct] = React.useState<string | null>(null);`，`<PackTable onOpen={setDetailProduct} …/>` 之下渲染 `<PackDetailSheet product={detailProduct} onOpenChange={(o) => { if (!o) setDetailProduct(null); }} />`。
  - 新增 i18n 键：
    ```
    "knowledge.detail.loadFailed": ["加载产品明细失败：{{message}}", "Could not load the product detail: {{message}}"],
    "knowledge.detail.tab.entries": ["利用面", "Surfaces"],
    "knowledge.detail.tab.vulns": ["CVE", "CVEs"],
    "knowledge.detail.tab.overrides": ["覆盖与影响面", "Overrides and impact"],
    "knowledge.detail.entries": ["利用面数", "Surfaces"],
    "knowledge.detail.overridesEmpty": ["本产品没有覆盖基线能力。", "This product overrides no baseline capability."],
    "knowledge.detail.overriddenBy": ["被 {{count}} 个产品覆盖", "Overridden by {{count}} products"],
    "knowledge.detail.vulnsEmpty": ["还没有 CVE 快照。", "No CVE snapshots yet."],
    "knowledge.detail.entriesEmpty": ["这个产品还没有利用面。", "This product has no exploit surfaces yet."],
    ```

- [ ] **Step 1: 写失败测试**

`web/src/i18n/i18n.test.cjs` 的 `files` 数组加入：

```js
"app/(main)/function/knowledge/_components/pack-detail-sheet.tsx",
```

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：FAIL（文件不存在）。

- [ ] **Step 3: 实现**

按 Interfaces 实现抽屉组件与页面接入。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：PASS。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add web/src/app/\(main\)/function/knowledge web/src/i18n/knowledge-messages.ts web/src/i18n/i18n.test.cjs
git commit -m "feat(web): 知识包产品明细抽屉

按利用面/CVE/覆盖影响面三个分页展示产品明细，只展示后端实际提供的字段。"
```

---

### Task 5: 实战度量区与「带缺口开生成会话」

**Files:**
- Create: `web/src/app/(main)/function/knowledge/_components/metrics-panel.tsx`
- Create: `web/src/app/(main)/function/knowledge/_components/generate-dialog.tsx`
- Modify: `web/src/app/(main)/function/knowledge/page.tsx`（接入度量区与生成弹窗）
- Modify: `web/src/i18n/knowledge-messages.ts`（补键）

**Interfaces:**
- Consumes: Task 1 的 `api.knowledgeOverview()`（`overview.metrics`）、`api.knowledgeComparison()`、`api.knowledgeCreateDraft(product, conversationId)`、`api.createConversation(agent_key, title)`（`web/src/lib/api.ts:1530`）；类型名以「契约校正」一节为准，`KnowledgeMetrics` **不存在** ⇒ 用 `KnowledgeOverview["metrics"]`（即 `{ window_7d: KnowledgeWindowMetrics; window_30d: KnowledgeWindowMetrics }`）；`Card`/`CardContent`；`Table`；`Badge`；`Button`；`Dialog` 家族（`@/components/ui/dialog`：`Dialog`/`DialogContent`/`DialogHeader`/`DialogTitle`/`DialogDescription`/`DialogFooter`）；`Input`；`Field`/`FieldLabel`（`@/components/ui/field`）；`localizedError`（`web/src/i18n/errors.ts`）。
- Produces:
  - `web/src/app/(main)/function/knowledge/_components/metrics-panel.tsx`：
    ```tsx
    export interface MetricsPanelProps {
      metrics: KnowledgeOverview["metrics"];
      onFillGap: (product: string) => void;
    }
    export function MetricsPanel({ metrics, onFillGap }: MetricsPanelProps) { … }
    ```
    内容：7 天 / 30 天两行表（`metrics.window_7d` 与 `metrics.window_30d`：任务数、轮次、平均 armed、平均 parked、平均 na、漏判候选 missed_signals、过授 orphan_grants、收回 revoked_grants）；再一行「开/关知识包对比」（**来自独立端点** `api.knowledgeComparison()` 的 `enabled` vs `disabled`：任务数、平均 armed、平均漏洞数、漏判总数、过授总数）。
    ⚠️ `overview.metrics` 里**没有** `comparison`；对比数据要单独调 `GET /knowledge/comparison`（父组件取好转成 prop 传进来，或组件自己取）。
    **漏判候选 > 0** 时高亮（`text-rose-600`），并给一个按钮 `knowledge.metrics.fillGap`「带缺口生成知识包」→ `onFillGap("")`（产品名留空，由用户在弹窗里填）。
  - `web/src/app/(main)/function/knowledge/_components/generate-dialog.tsx`：
    ```tsx
    export interface GenerateDialogProps {
      open: boolean;
      initialProduct: string;
      onOpenChange: (open: boolean) => void;
      onCreated: (product: string, conversationId: string) => void;
    }
    export function GenerateDialog({ open, initialProduct, onOpenChange, onCreated }: GenerateDialogProps) { … }
    ```
    内容：产品名输入（`Input`，默认 `initialProduct`；提示 `knowledge.generate.productHint`「小写字母、数字、点、横线，如 weblogic」）；
    点「创建并开始」→ **先建会话再建草稿**（后端**没有**更新 `conversation_id` 的接口，顺序不能反）：
    `api.createConversation("knowledge_author", translate("knowledge.chat.title", { product }))` 拿到 `id`
    → `api.knowledgeCreateDraft(product, String(id))` → 成功：`onOpenChange(false)` + `onCreated(product, String(id))` + `toast.success`；
    失败：`toast.error(translate("knowledge.generate.failed", { message: localizedError(e, translate) }))`。
    建会话成功但建草稿失败时，同样走 `knowledge.generate.failed`（草稿没建出来就是失败）。
  - `page.tsx` 增加：`const [generateOpen, setGenerateOpen] = React.useState(false);` `const [generateProduct, setGenerateProduct] = React.useState("");`；统计卡下方渲染 `<MetricsPanel metrics={overview.metrics} onFillGap={() => { setGenerateProduct(""); setGenerateOpen(true); }} />`；`<PackTable onGenerate={(p) => { setGenerateProduct(p); setGenerateOpen(true); }} />`；`<GenerateDialog open={generateOpen} initialProduct={generateProduct} onOpenChange={setGenerateOpen} onCreated={() => { void reloadAll(); }} />`。
    （回调签名是 `(product, conversationId) => void`；本任务只刷新列表，Task 6 会把它改成「记录 conversationId 并打开聊天抽屉」。）
  - 新增 i18n 键：
    ```
    "knowledge.metrics.title": ["实战度量", "Field metrics"],
    "knowledge.metrics.window": ["近 {{days}} 天", "Last {{days}} days"],
    "knowledge.metrics.column.taskCount": ["开启任务数", "Enabled tasks"],
    "knowledge.metrics.column.rounds": ["度量轮次", "Rounds"],
    "knowledge.metrics.column.armed": ["平均 armed", "Avg armed"],
    "knowledge.metrics.column.parked": ["平均 parked", "Avg parked"],
    "knowledge.metrics.column.na": ["平均 n/a", "Avg n/a"],
    "knowledge.metrics.column.missed": ["漏判候选", "Missed signals"],
    "knowledge.metrics.column.orphan": ["过授候选", "Orphan grants"],
    "knowledge.metrics.column.revoked": ["收回授权", "Revoked grants"],
    "knowledge.metrics.comparison": ["开启 vs 关闭（全部任务）", "Enabled vs disabled (all tasks)"],
    "knowledge.metrics.comparison.enabled": ["开启知识包", "Pack enabled"],
    "knowledge.metrics.comparison.disabled": ["关闭知识包", "Pack disabled"],
    "knowledge.metrics.fillGap": ["带缺口生成知识包", "Generate from the gaps"],
    "knowledge.metrics.empty": ["还没有度量数据。", "No measurements yet."],
    "knowledge.generate.title": ["生成知识包", "Generate a knowledge pack"],
    "knowledge.generate.description": ["为产品创建一份草稿，随后用专用 agent 生成内容。", "Create a draft for a product, then let the dedicated agent write it."],
    "knowledge.generate.product": ["产品名", "Product"],
    "knowledge.generate.productHint": ["小写字母、数字、点、横线，例如 weblogic", "Lowercase letters, digits, dots and dashes, e.g. weblogic"],
    "knowledge.generate.submit": ["创建并开始", "Create and start"],
    "knowledge.generate.failed": ["创建草稿失败：{{message}}", "Could not create the draft: {{message}}"],
    "knowledge.generate.created": ["已创建草稿：{{product}}", "Draft created: {{product}}"],
    ```

- [ ] **Step 1: 写失败测试**

`web/src/i18n/i18n.test.cjs` 的 `files` 数组加入：

```js
"app/(main)/function/knowledge/_components/metrics-panel.tsx",
"app/(main)/function/knowledge/_components/generate-dialog.tsx",
```

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：FAIL（文件不存在）。

- [ ] **Step 3: 实现**

按 Interfaces 实现两个组件与页面接入。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：PASS。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add web/src/app/\(main\)/function/knowledge web/src/i18n/knowledge-messages.ts web/src/i18n/i18n.test.cjs
git commit -m "feat(web): 知识包实战度量区与生成草稿弹窗

展示 7/30 天 armed/parked/na/漏判/过授度量与开关对比，漏判缺口可直接发起生成。"
```

---

### Task 6: 草稿列表、校验与采纳闭环（前端）

**Files:**
- Create: `web/src/app/(main)/function/knowledge/_components/draft-list.tsx`
- Create: `web/src/app/(main)/function/knowledge/_components/knowledge-author-chat.tsx`
- Modify: `web/src/app/(main)/function/knowledge/page.tsx`（接入草稿区）
- Modify: `web/src/i18n/knowledge-messages.ts`（补键）

**Interfaces:**
- Consumes: Task 1 的 `api.knowledgeDrafts()`、`api.knowledgeValidateDraft(id)`、`api.knowledgeAdoptDraft(id)`、`api.knowledgeDiscardDraft(id)`、`api.createConversation(agent_key, title)`（`web/src/lib/api.ts:1531`）；`api.conversationMessages(id, since)`、`api.sendConversationMessage(id, message)`；`Transcript`（`web/src/components/transcript.tsx`，props `{activity, live?, taskId?, chat?, fetchDetail?, focusedSeq?}`）；`MentionTextarea`（`web/src/components/mention-textarea.tsx`，props `{value, onValueChange, onKeyDown, className, inputGroup, disabled, …}`）；`AlertDialog` 家族（`@/components/ui/alert-dialog`）确认采纳。
- Produces:
  - `web/src/app/(main)/function/knowledge/_components/draft-list.tsx`：
    ```tsx
    export interface DraftListProps {
      drafts: KnowledgeDraft[];
      onChanged: () => void;
      onOpenChat: (draft: KnowledgeDraft) => void;
    }
    export function DraftList({ drafts, onChanged, onOpenChat }: DraftListProps) { … }
    ```
    每行：产品名 / 状态（`editing`→灰、`validated`→绿、`adopted`→蓝）/ 更新时间 / 操作按钮：
    ⚠️ 后端**没有** `discarded` 状态（丢弃是删行），前端也不必处理它。
    - 「校验」→ `api.knowledgeValidateDraft(id)` → 结果存本地 state 展开显示：错误清单（`Alert variant="destructive"`，逐条 `errors`）、警告清单（次要色）、`ok=true` 时显示绿色「校验通过」→ `onChanged()`。
    - 「采纳」→ 仅当 `status === "validated"` 时可用 → `AlertDialog` 二次确认（文案：采纳会把草稿合并进产品目录并备份原目录）→ `api.knowledgeAdoptDraft(id)` → 成功 `toast.success(translate("knowledge.draft.adopted", { backup }))` → `onChanged()`；失败 `toast.error`。
    - 「丢弃」→ `AlertDialog` 确认 → `api.knowledgeDiscardDraft(id)` → `onChanged()`。
    - 「会话」→ `onOpenChat(draft)`。
    「采纳」按钮在 `status !== "validated"` 时必须 disabled，并给出 tooltip/说明文案 `knowledge.draft.adoptHint`「草稿必须先通过服务端校验才能采纳」。
  - `web/src/app/(main)/function/knowledge/_components/knowledge-author-chat.tsx`：
    ```tsx
    export interface KnowledgeAuthorChatProps {
      draft: KnowledgeDraft | null;
      onOpenChange: (open: boolean) => void;
      onValidated: () => void;
    }
    export function KnowledgeAuthorChat({ draft, onOpenChange, onValidated }: KnowledgeAuthorChatProps) { … }
    ```
    行为：`draft !== null` 且 `draft.conversation_id` 非空 → 用 `api.conversationMessages(id, since)` 轮询消息渲染 `<Transcript activity={messages} live={running} chat />`；输入框用 `MentionTextarea` + 发送按钮 → `api.sendConversationMessage(id, message)`。
    **草稿总是带 `conversation_id`**（Task 5 起是「先建会话再建草稿」）。若 `draft.conversation_id` 为空（历史数据），
    显示 `knowledge.chat.missingSession` 提示即可，**不要**提供「创建会话」按钮——后端没有回写 `conversation_id` 的接口，
    建出来的会话挂不到草稿上。
    校验错误回灌：抽屉内一个「校验并把错误发回对话」按钮 → `api.knowledgeValidateDraft(id)` → 若 `!ok`，把 `errors.join("\n")` 作为一条**用户消息**发给 agent（`api.sendConversationMessage`），让 LLM 自修。
  - `page.tsx` 增加草稿区：`const [drafts, setDrafts] = React.useState<KnowledgeDraft[]>([]);`（在 `load()` 里 `api.knowledgeDrafts()`），渲染 `<DraftList …/>` 与 `<KnowledgeAuthorChat draft={chatDraft} onOpenChange={…} />`（用 `Sheet` 承载）。
  - 新增 i18n 键：
    ```
    "knowledge.drafts.title": ["草稿", "Drafts"],
    "knowledge.drafts.empty": ["还没有草稿。", "No drafts yet."],
    "knowledge.drafts.column.product": ["产品", "Product"],
    "knowledge.drafts.column.status": ["状态", "Status"],
    "knowledge.drafts.column.updated": ["更新时间", "Updated"],
    "knowledge.drafts.column.actions": ["操作", "Actions"],
    "knowledge.drafts.status.editing": ["编写中", "Drafting"],
    "knowledge.drafts.status.validated": ["已校验", "Validated"],
    "knowledge.drafts.status.adopted": ["已采纳", "Adopted"],
    "knowledge.drafts.validate": ["校验", "Validate"],
    "knowledge.drafts.adopt": ["采纳", "Adopt"],
    "knowledge.drafts.discard": ["丢弃", "Discard"],
    "knowledge.drafts.chat": ["会话", "Chat"],
    "knowledge.drafts.adoptHint": ["草稿必须先通过服务端校验才能采纳。", "A draft must pass server-side validation before it can be adopted."],
    "knowledge.drafts.adoptConfirmTitle": ["采纳这份草稿？", "Adopt this draft?"],
    "knowledge.drafts.adoptConfirmBody": ["草稿会合并进产品目录，原目录会先备份。", "The draft is merged into the product directory; the original is backed up first."],
    "knowledge.drafts.discardConfirmTitle": ["丢弃这份草稿？", "Discard this draft?"],
    "knowledge.drafts.discardConfirmBody": ["草稿目录里的内容会被删除。", "The draft directory is deleted."],
    "knowledge.drafts.validateOk": ["校验通过", "Validation passed"],
    "knowledge.drafts.validateFailed": ["校验未通过：{{count}} 个错误", "Validation failed: {{count}} errors"],
    "knowledge.drafts.warnings": ["{{count}} 条警告", "{{count}} warnings"],
    "knowledge.drafts.adopted": ["已采纳，备份在 {{backup}}", "Adopted; backup at {{backup}}"],
    "knowledge.drafts.adoptFailed": ["采纳失败：{{message}}", "Could not adopt: {{message}}"],
    "knowledge.drafts.discardFailed": ["丢弃失败：{{message}}", "Could not discard: {{message}}"],
    "knowledge.drafts.validateFailedToast": ["校验失败：{{message}}", "Validation failed: {{message}}"],
    "knowledge.chat.title": ["知识包作者 · {{product}}", "Knowledge author · {{product}}"],
    "knowledge.chat.missingSession": ["这份草稿没有关联会话（服务端不支持回写），请重新生成一份草稿。", "This draft has no linked session (the server cannot attach one) — create a new draft."],
    "knowledge.chat.empty": ["还没有会话，点「创建会话」开始。", "No session yet — create one to start."],
    "knowledge.chat.create": ["创建会话", "Create session"],
    "knowledge.chat.send": ["发送", "Send"],
    "knowledge.chat.placeholder": ["描述要补充的利用面或修正校验错误…", "Describe the surface to add, or the validation error to fix…"],
    "knowledge.chat.revalidate": ["校验并把错误发回对话", "Validate and send errors back"],
    "knowledge.chat.created": ["会话已创建", "Session created"],
    "knowledge.chat.createFailed": ["创建会话失败：{{message}}", "Could not create the session: {{message}}"],
    "knowledge.chat.sendFailed": ["发送失败：{{message}}", "Could not send: {{message}}"],
    ```

- [ ] **Step 1: 写失败测试**

`web/src/i18n/i18n.test.cjs` 的 `files` 数组加入：

```js
"app/(main)/function/knowledge/_components/draft-list.tsx",
"app/(main)/function/knowledge/_components/knowledge-author-chat.tsx",
```

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：FAIL（文件不存在）。

- [ ] **Step 3: 实现**

按 Interfaces 实现两个组件与页面接入。

**会话与草稿的关联顺序**：Task 5 已经把 `GenerateDialog` 改成**先建会话再建草稿**（`onCreated(product, conversationId)`）。
本任务在 `page.tsx` 里把 `conversationId` 存进 `chatDraft` state 并打开聊天抽屉：
`onCreated={(product, conversationId) => { setChatDraft({ product, conversationId }); void reloadAll(); }}`。
（草稿列表里的「会话」按钮 `onOpenChat(draft)` 用草稿自带的 `draft.conversation_id` 打开同一个抽屉。）

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：PASS。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add web/src/app/\(main\)/function/knowledge web/src/i18n/knowledge-messages.ts web/src/i18n/i18n.test.cjs
git commit -m "feat(web): 知识包草稿校验与采纳闭环

草稿列表支持服务端校验、采纳、丢弃；生成会话与草稿在创建时绑定，
校验错误可回灌给 knowledge_author 自修。"
```

---

### Task 7: Agent 编辑器的「无 shell」开关

**Files:**
- Modify: `web/src/lib/types.ts`（`Agent` 加 `no_shell?: boolean`）
- Modify: `web/src/lib/api.ts`（`saveAgentConfig` 的 patch 类型加 `no_shell?: boolean`）
- Modify: `web/src/components/agent-editor.tsx`（加载/保存/开关 UI）
- Modify: `web/src/i18n/knowledge-messages.ts`（补 `agentNoShell.*` 键）

**Interfaces:**
- Consumes: Plan A Task 7 的 `agents.no_shell` 列与 `GET /api/agents/{key}` 的 `no_shell` 字段、`PATCH /api/agents/{key}/config` 的 `no_shell` 入参；`web/src/components/agent-editor.tsx` 的 `reload`（`:115-143`）、`saveConfig`（`:215-231`）、`showConfig`/`showWebSearch`/`showInteractiveShell` 门控常量（`:303-308`）、`Switch` + `Label` UI 范式（`:395-430`）。
- Produces:
  - `web/src/lib/types.ts`：`Agent` interface 加 `no_shell?: boolean; // 是否禁用 shell 执行（工具层剔除 Bash 并 deny 兜底）`。
  - `web/src/lib/api.ts`：`saveAgentConfig` 的 patch 类型加 `no_shell?: boolean;`。
  - `web/src/components/agent-editor.tsx`：
    - state：`const [noShell, setNoShell] = React.useState(false);`
    - `reload` 里加 `setNoShell(!!d.agent?.no_shell);`
    - `saveConfig` 里 `if (showConfig) patch.no_shell = noShell;`（**注意**：`no_shell` 是危险开关，必须与 `showConfig` 同组提交，避免未展示时把值覆盖成默认）。
    - 门控常量：`const showNoShell = showConfig;`（`goals`/`mainagent` 不展示）。
    - UI：在 `showInteractiveShell` 的 `Switch` 之后加一段同样的 `flex items-center gap-3 border-t pt-3` 结构，`Switch id="no-shell" checked={noShell} onCheckedChange={setNoShell}`，`Label` 文案 `agentNoShell.label`，说明文字 `agentNoShell.hint`（开启时提示该 agent 将无法执行任何命令，包括写盘脚本）。
  - 新增 i18n 键（放 `knowledge-messages.ts`，域名前缀 `agentNoShell`）：
    ```
    "agentNoShell.label": ["无 shell", "No shell"],
    "agentNoShell.hint": ["开启后该 agent 看不到 Bash 工具，任何命令调用都会被拒绝；联网搜索不受影响。", "With this on the agent cannot see the Bash tool and any command call is denied; web search still works."],
    ```

- [ ] **Step 1: 写失败测试**

两件事：

1. `web/src/i18n/i18n.test.cjs` 的 `files` 数组加入：

```js
"components/agent-editor.tsx",
```

（该文件目前不在列表里；加入后它必须整体满足「`t()`/`liveT()`/`translate()` 的字面量键在英文资源里存在」+「无硬编码中文」。）

2. 在同一个测试文件里追加一条**键存在性断言**（这就是本任务的失败测试）：

```js
test("knowledge pack agent editor keys exist", () => {
  for (const key of ["agentNoShell.label", "agentNoShell.hint"]) {
    assert.ok(Object.hasOwn(resources.en.translation, key), key);
  }
});
```

（已核实：`agent-editor.tsx` 里 32 处中文**全在 `//` 行注释与 `{/* */}` JSX 注释里**，不是字符串字面量，不会触发「无硬编码中文」断言；
真正会红的是上面这条键存在性断言——实现前 `agentNoShell.*` 不存在。）

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：FAIL——新加的 `knowledge pack agent editor keys exist` 断言失败（`agentNoShell.label` 不存在）。若同时报出 `agent-editor.tsx` 现有 `t()` 调用涉及的键缺失，把那些键补进对应的既有资源模块后重跑。

- [ ] **Step 3: 实现**

- `web/src/lib/types.ts`：`Agent` 加 `no_shell?: boolean;`。
- `web/src/lib/api.ts`：`saveAgentConfig` patch 类型加 `no_shell?: boolean;`。
- `web/src/components/agent-editor.tsx`：按 Interfaces 加 state / reload / saveConfig / 门控 / UI。
- `web/src/i18n/knowledge-messages.ts`：加 `agentNoShell.label` / `agentNoShell.hint` 两个键。
- 若 Step 2 报出 `agent-editor.tsx` 里其它硬编码中文（实测不应出现，32 处中文全在注释里），**一并迁到 `knowledge-messages.ts` 或既有域模块**（键名按域前缀，例如 `agentEditor.*`），不得留在 JSX 里；若报出的是**缺键**，把键补进对应资源模块即可。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：PASS。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add web/src/lib/types.ts web/src/lib/api.ts web/src/components/agent-editor.tsx web/src/i18n/knowledge-messages.ts web/src/i18n/i18n.test.cjs
git commit -m "feat(web): Agent 无 shell 开关

Agent 编辑器新增 no_shell 开关，与后端 agents.no_shell 对齐；
开启后该 agent 不再获得 Bash 工具。"
```

---

### Task 8: 侧栏导航、演示模式 mock 与页面巡检收尾

**Files:**
- Modify: `web/src/navigation/sidebar/sidebar-items.ts`（group1 加条目）
- Create: `web/src/lib/mock/knowledge.ts`（mock 数据集）
- Modify: `web/src/lib/mock/handler.ts`（路由分支）
- Modify: `web/src/i18n/i18n.test.cjs`（files 数组补 mock 文件无需；此处确认巡检通过）
- Test: `web/src/lib/api-knowledge.test.cjs`（追加 mock 路径用例）

**Interfaces:**
- Consumes: `sidebarItems`（`web/src/navigation/sidebar/sidebar-items.ts`）、`getSidebarItems(t)`；`mockHandle` / `route(m, path, seg, q, b)`（`web/src/lib/mock/handler.ts:1137`/`:1148`）；`createMockNotifications()` 的 mock 子模块范式（`web/src/lib/mock/notifications.ts`）；`D`（`web/src/lib/mock/data.ts`）。
- Produces:
  - `web/src/navigation/sidebar/sidebar-items.ts`：group1「功能」末尾追加
    ```ts
    { id: "knowledge", title: "漏洞知识包", url: "/function/knowledge", icon: BookOpen },
    ```
    并从 `lucide-react` import `BookOpen`。
  - `web/src/lib/mock/knowledge.ts`：
    ```ts
    export function createMockKnowledge() {
      return (method: string, path: string, query: URLSearchParams, body: Record<string, unknown>) => unknown { … };
    }
    ```
    内容：两个产品包（`weblogic`、`bladex`）各带 2–3 条 entry、severity 分布、CVE 列表；overview 返回 `products_loaded`/`products_total` 等计数 + severity + `metrics.window_7d`/`metrics.window_30d`；`GET /knowledge/packs` 返回**对象** `{loaded, total, products}`；`GET /knowledge/comparison` 返回 `{enabled, disabled}`；drafts 返回两条（一条 `validated`、一条 `editing`）。**空集合必须返回 `[]` 而不是 `null`**（`api.ts` 侧的 `arr()` 会兜底，但 mock 自己也要守规矩）。
  - `web/src/lib/mock/handler.ts`：在 `route()` 里加分支
    ```ts
    if (seg[0] === "knowledge") return mockKnowledge(m, path, q, b);
    ```
    并 `import { createMockKnowledge } from "./knowledge";` + `const mockKnowledge = createMockKnowledge();`（与 `mockNotifications` 同款写法）。
    分支必须覆盖：`GET /knowledge/overview`、`GET /knowledge/packs`、`GET /knowledge/packs/{product}`、`GET /knowledge/drafts`、`POST /knowledge/drafts`、`POST /knowledge/drafts/{id}/validate`、`POST /knowledge/drafts/{id}/adopt`、`POST /knowledge/drafts/{id}/discard`、`GET /knowledge/comparison`。
  - `web/src/i18n/i18n.test.cjs`：确认 `nav.knowledge` 键存在（`messages.ts` 已加），无需改动本测试文件。

- [ ] **Step 1: 写失败测试**

`web/src/lib/api-knowledge.test.cjs` 追加：

```js
test("the demo transport serves the knowledge pack page without a backend", async () => {
  const api = client(true);
  const overview = await api.knowledgeOverview();
  assert.ok(overview.products_loaded > 0);
  const packs = await api.knowledgePacks();
  assert.ok(packs.products.length > 0);
  const detail = await api.knowledgePack(packs.products[0].product);
  assert.equal(detail.product, packs.products[0].product);
  const drafts = await api.knowledgeDrafts();
  assert.ok(Array.isArray(drafts));
});
```

- [ ] **Step 2: 运行测试确认失败**

```
cd /home/sorc/workspaces/ARTEX/web && node --experimental-strip-types --test src/lib/api-knowledge.test.cjs
```

预期：FAIL（mock 分支不存在 → `mockHandle` 落到默认返回 `{}`/`[]`，`overview.products_loaded` 为 undefined）。

- [ ] **Step 3: 实现**

- `sidebar-items.ts`：加 import + 条目。
- `web/src/lib/mock/knowledge.ts`：新建。
- `web/src/lib/mock/handler.ts`：加 import + 实例 + 分支。

- [ ] **Step 4: 运行测试确认通过**

```
cd /home/sorc/workspaces/ARTEX/web && node --experimental-strip-types --test src/lib/api-knowledge.test.cjs && npm run test:i18n
```

预期：全部 PASS。

- [ ] **Step 5: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add web/src/navigation/sidebar/sidebar-items.ts web/src/lib/mock/knowledge.ts web/src/lib/mock/handler.ts web/src/lib/api-knowledge.test.cjs
git commit -m "feat(web): 知识包导航入口与演示模式 mock

侧栏功能组新增漏洞知识包入口，mock 模式提供完整的知识包页演示数据。"
```

---

### Task 9: 全量验收与收尾

**Files:**
- Modify: `web/src/i18n/i18n.test.cjs`（确认巡检文件清单完整）
- Modify: `web/src/i18n/screen-pages.test.cjs`（仅在需要时补一条知识包页断言）

**Interfaces:**
- Consumes: 全部前序任务的产物。
- Produces: 一条可复现的验收命令序列 + 巡检清单。

- [ ] **Step 1: 补齐 i18n 巡检清单**

确认 `web/src/i18n/i18n.test.cjs` 的 `files` 数组包含本计划产出的全部带文案文件：

```
"app/(main)/function/knowledge/page.tsx",
"app/(main)/function/knowledge/_components/stat-tile.tsx",
"app/(main)/function/knowledge/_components/severity-bar.tsx",
"app/(main)/function/knowledge/_components/pack-table.tsx",
"app/(main)/function/knowledge/_components/pack-detail-sheet.tsx",
"app/(main)/function/knowledge/_components/metrics-panel.tsx",
"app/(main)/function/knowledge/_components/generate-dialog.tsx",
"app/(main)/function/knowledge/_components/draft-list.tsx",
"app/(main)/function/knowledge/_components/knowledge-author-chat.tsx",
"components/agent-editor.tsx",
```

**若 `components/agent-editor.tsx` 因历史硬编码中文无法通过**，改为：把 `agent-editor.tsx` 从清单里撤出（保持现状，不在本次范围强行迁移），并在 `knowledge-messages.ts` 里为新增的 `agentNoShell.*` 键写一条**独立**的键存在性断言（新增一个 `test("knowledge pack agent editor keys exist", …)` 块，断言 `i18n.getResourceBundle("en","translation")["agentNoShell.label"]` 与 `["agentNoShell.hint"]` 都存在）。

- [ ] **Step 2: 运行 i18n 全量检查**

```
cd /home/sorc/workspaces/ARTEX/web && npm run test:i18n
```

预期：PASS。

- [ ] **Step 3: 运行类型检查**

```
cd /home/sorc/workspaces/ARTEX/web && npx tsc --noEmit --incremental false
```

预期：无错误。

- [ ] **Step 4: 运行其余既有前端测试**

```
cd /home/sorc/workspaces/ARTEX/web && node --experimental-strip-types --test src/lib/api-*.test.cjs src/lib/chat-mentions.test.mjs src/lib/finding-*.test.cjs
```

预期：全 PASS。

- [ ] **Step 5: 静态构建**

```
cd /home/sorc/workspaces/ARTEX/web && npm run build:static
```

预期：构建成功（`NEXT_EXPORT=1` 静态导出路径能带上新页面）。

- [ ] **Step 6: 提交**

```bash
cd /home/sorc/workspaces/ARTEX
git add web/src/i18n/i18n.test.cjs web/src/i18n/screen-pages.test.cjs
git commit -m "test(web): 知识包页 i18n 巡检清单收尾

把知识包页与其子组件纳入键存在与无硬编码中文检查清单。"
```
