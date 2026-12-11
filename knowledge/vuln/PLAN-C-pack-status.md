# PLAN-C：产品知识包的启用 / 停用开关

日期：2026-12-11
状态：待批准（未开始实现）

## 1. 意图与动机

「产品知识包」页现在的**状态列是问题列**：没有加载问题时显示「正常」，有加载问题时显示红色徽标 + issue 列表。包里**没有**「这个产品包先不用」这个概念——一个暂时不适用、或想从判定里摘出去的产品，只能靠删目录或改坏文件来"下线"，两者都不可逆、都不安全。

需求（用户原话）：**「知识包的状态 支持点击 用于切换状态，禁用状态的知识包不加载，不适用。」**

要的是：状态列可点击，在「启用 / 停用」之间切换；停用的产品包**不加载**（对判定层完全隐身），并且在页面上表现为**不适用**。

## 2. 目标 / 非目标

**目标**

- G1 产品知识包有「启用 / 停用」两态，可在页面上点击切换，切换结果落盘、可跨进程重启保留。
- G2 停用的产品包**不参与加载**：利用面、CVE、能力/信号词表覆盖、tech 规则一律不进包；概览计数、任务匹配、指纹授能力都不受它影响。
- G3 停用的产品包**仍然出现在产品列表里**（否则没法点回来），数字列显示「—」（不适用），状态徽标显示「已停用」。
- G4 切换后判定层立刻生效（运行时缓存失效）。

**非目标（本次不做）**

- N1 不做停用原因 / 备注 / 有效期 / 定时启用。
- N2 不做「全局停用漏洞知识库」——那是任务级的 `vuln_knowledge_enabled`，与产品级开关无关。
- N3 不改判定逻辑本身（surface 的判定语义一行不动，只改"哪些产品进包"）。
- N4 不让 `status.yaml` 走草稿采纳通道或文件编辑通道（见 §4 的"两条路"约束）。

## 3. 存储：`<PACK_ROOT>/<产品>/status.yaml`

用户已在三个候选里选定：**产品目录里加 status.yaml**。

```
knowledge/vuln/<产品>/status.yaml     ← 存在即停用；删掉即恢复启用
```

内容：

```yaml
# 该产品知识包已停用：不参与加载、匹配与计数。
# 删掉本文件即恢复启用。
status: disabled
```

规则：

- 文件缺失 = 启用（默认启用，零配置）。
- 文件存在且 `status: disabled` = 停用。
- 文件存在但内容不可识别（缺 `status`、值不是 `disabled`、YAML 坏）= **按停用处理**（fail-safe：读不出状态就不加载），同时记一条 issue（`product_status_invalid`，非致命），页面照常提示，不静默。

**为什么是产品级文件**（用户已选，这里记理由）

- 跟着产品目录走：既有备份 / 回滚（`backupProductDir` 整个目录拷贝）自动覆盖它；采纳（adopt）只覆盖白名单里的 4 个数据文件，不会碰它；删掉产品目录，状态自动消失，不留孤儿开关。
- 切换一个产品只写一个文件 ⇒ 没有"读-改-写整张表"的并发丢更新问题。
- 不新增需要跟目录对账的"产品登记表"，跟"产品身份 = 目录名"的口径一致。

## 4. 后端改动

### 4.1 `surface/`（判定层的加载器）

- `Pack` 新增 `DisabledProducts []string`（升序）——「被停用的产品集合」的**唯一定义**（与 `SkippedProducts` 同一口径：它只列"真的加载了"的产品，停用的不在 `Pack.Products` 里）。
- `Load` → `loadLayered`：扫产品目录时先读 `<产品>/status.yaml`；停用的产品**不调用 `loadProduct`** ⇒ 利用面 / CVE 一条都不进包，也不需要事后撤回。
- `applyProductVocabularies` / `applyProductSignalOverrides`：停用产品与作废产品一样被跳过（停用包的能力覆盖、signal 覆盖、tech 规则都不进全局表）。**位置与 skipped 的过滤点相同**，不多开一条旁路。
- 新增导出 `func (p *Pack) ProductDisabled(product string) bool`，server 侧不再自己算第二遍。
- 老布局（legacy）没有产品目录 ⇒ 无停用概念，`DisabledProducts` 恒空。

### 4.2 `server/knowledge_packs.go`（API）

- `knowledgePackDTO` 加 `enabled bool`（JSON `enabled`）。
- `knowledgePackProducts`：把 `p.DisabledProducts` 纳入产品名来源（与"加载失败的产品"通过 issue 进列表同一手法）——否则停用的产品从列表里消失，没法点回来。
- 新端点：`PUT /api/knowledge/packs/{product}/status`，body `{"enabled": true|false}`：
  1. 校验包已安装 + 产品目录存在（复用 `knowledgePackProductDir`）；
  2. 拿**产品写锁**（`s.lockKnowledgeProduct(product)`，与写回 / 采纳同一把锁）；
  3. `enabled=false` → 原子写 `status.yaml`；`enabled=true` → 删除该文件；
  4. 写完 `surface.Load` 重载整包自检：该产品在 / 不在 `DisabledProducts` 与预期一致，否则**回滚**（恢复该文件原状）并报错；
  5. `agent.InvalidateKnowledgeCache()`：判定层下一轮立刻用新状态（G4）；
  6. 返回更新后的 `knowledgePackDTO`。
- 概览 DTO 加 `products_disabled`（页面据此显示"已停用 N"）。

### 4.3 两条路不许分家

`status.yaml` **不进** `knowledgeWritableFiles`（文件读写接口）与 `adoptableFileNames`（草稿采纳白名单）。状态只有一个改法：那个专用端点。否则草稿采纳能把用户手改的停用状态冲掉，或文件编辑器把状态改坏。

## 5. 前端改动

- `types.ts`：`KnowledgePack` 加 `enabled: boolean`；`KnowledgeOverview` 加 `products_disabled?: number`。
- `api.ts`：`knowledgeSetPackStatus(product, enabled)` → `PUT /knowledge/packs/{product}/status`。
- `pack-table.tsx`（状态列）：
  - 可点击徽标：启用 → 「正常」；停用 → 「已停用」。点击即切换（`onToggleStatus(product, next)`）。
  - 切换进行中：该行徽标 disabled + spinner，防重复提交。
  - 停用行的「利用面 / CVE / 严重度 / 覆盖能力」四列显示「—」（不适用），并给标题 tooltip 说明"该知识包已停用，未加载"。
  - issue 列表照旧（**停用不是问题**，不标红）。
- `knowledge-view.tsx` / `page.tsx`：透传 `onToggleStatus`；page 调 API → 成功后重拉 overview + packs，失败 toast。
- i18n：新增 `knowledge.packs.enabled` / `knowledge.packs.disabled` / `knowledge.packs.notApplicable` / `knowledge.packs.toggleFailed` 等中英双语文案（`npm run test:i18n` 会扫描 `knowledge.*` 字面量键，未注册必红）。

## 6. 验收

**Go**

- surface：停用产品不进 `Entries` / `Vulns` / `Techs`，不在 `Products`，在 `DisabledProducts`；它的 `capabilities.yaml` / `signals.yaml` 覆盖不生效；`status.yaml` 内容不可识别 ⇒ 按停用 + 一条 `product_status_invalid` issue。
- server：切换端点（写 / 删 `status.yaml`、DTO `enabled` 翻转、停用产品仍在产品列表里、概览 `products_loaded` 变化、agent 缓存失效被调用、非法产品名 400、没装包 503）。

**前端**

- `pack-table`：徽标文案随 `enabled` 变、点击回调参数正确、停用行显示「—」。
- `page`：切换成功后重拉数据。
- `npm run test:i18n` 全绿；`npm run build:static` 通过。

**全量**：`go test ./...`、`npm run test:i18n`、`npx tsc --noEmit`、`npm run build:static`。

## 7. 留给实现者的判断（我的默认答案）

- 停用行是否仍可「查看」明细：可以，但明细为空（未加载）⇒ 抽屉里显示"该知识包已停用，未加载内容"。
- 停用是否需要二次确认弹窗：不需要。切换即时生效 + toast 反馈；误点了再点一次即可。
- 老布局包（`playbooks/` + `vulns/` 单包）：无产品目录 ⇒ 无停用开关，UI 不显示该入口。
