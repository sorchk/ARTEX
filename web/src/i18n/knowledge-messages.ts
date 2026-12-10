// 漏洞知识包（`/function/knowledge`）页面的固定 UI 文案。
// 后端返回的原文（错误体、校验器输出）不进这里，由 `lib/knowledge-error.ts`
// 映射或按原文透传。
export const knowledgeMessages = {
  "knowledge.title": ["漏洞知识包", "Vuln knowledge pack"],
  "knowledge.description": [
    "按产品组织的利用面、能力词表与 CVE 快照。",
    "Exploit surfaces, capability vocabulary and CVE snapshots, organised per product.",
  ],
  "knowledge.stats.products": ["知识包（产品）数", "Knowledge packs"],
  "knowledge.stats.productsHint": ["共 {{total}} 个，其中 {{loaded}} 个已加载", "{{loaded}} of {{total}} loaded"],
  "knowledge.stats.entries": ["利用面总数", "Exploit surfaces"],
  "knowledge.stats.capabilities": ["能力词条数", "Capability entries"],
  "knowledge.stats.signals": ["判定信号规则数", "Signal rules"],
  "knowledge.stats.vulns": ["CVE 快照数", "CVE snapshots"],
  "knowledge.stats.techs": ["覆盖技术栈数", "Covered tech stacks"],
  "knowledge.loading": ["正在加载知识包…", "Loading the knowledge pack…"],
  "knowledge.empty.title": ["尚未安装知识包", "No knowledge pack installed"],
  "knowledge.empty.description": [
    "服务端未配置知识包目录，或目录里还没有任何产品包。",
    "The server has no knowledge pack directory configured, or it holds no product packs yet.",
  ],
  "knowledge.loadFailed": ["加载知识包失败：{{message}}", "Could not load the knowledge pack: {{message}}"],
  "knowledge.notInstalled": ["未安装知识包", "Knowledge pack is not installed"],
  "knowledge.layout": ["布局", "Layout"],
  "knowledge.layout.layered": ["分层", "Layered"],
  "knowledge.layout.legacy": ["兼容（旧布局）", "Legacy (compatibility)"],
  // 后端的 severity 键是 severity_hint 的原文（critical/high/medium/low/info，
  // 空串归 unknown），是数据不是文案；显示前一律过这些键。
  "knowledge.severity.title": ["严重度分布", "Severity distribution"],
  "knowledge.severity.empty": [
    "暂时没有利用面，无法统计严重度。",
    "No exploit surfaces yet, so there is no severity to count.",
  ],
  "knowledge.severity.critical": ["严重", "Critical"],
  "knowledge.severity.high": ["高危", "High"],
  "knowledge.severity.medium": ["中危", "Medium"],
  "knowledge.severity.low": ["低危", "Low"],
  "knowledge.severity.info": ["信息", "Info"],
  "knowledge.severity.unknown": ["未标严重度", "Unrated"],
  // 词表外的档（后端以后新增的档位 / 写错的 severity_hint）：没有专门文案，
  // 但数据必须可见，所以合成一个「其它」。
  "knowledge.severity.other": ["其它严重度", "Other severities"],
  // ---- 产品包列表（Task 3）----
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
  // 单数变体：仓库既有的 `_one`/`_other` 惯例（见 overview.taskCount）。没有它时
  // count=1 会渲染成「1 issues」——英文界面上的一句语法错。
  "knowledge.packs.issueCount_one": ["{{count}} 个问题", "{{count}} issue"],
  "knowledge.packs.issueCount_other": ["{{count}} 个问题", "{{count}} issues"],
  "knowledge.packs.moreIssues": ["还有 {{count}} 条问题", "{{count}} more issues"],
  "knowledge.packs.moreIssues_one": ["还有 {{count}} 条问题", "{{count}} more issue"],
  "knowledge.packs.moreIssues_other": ["还有 {{count}} 条问题", "{{count}} more issues"],
  "knowledge.packs.loadFailed": ["加载产品列表失败：{{message}}", "Could not load the product list: {{message}}"],
  "knowledge.packs.ok": ["正常", "OK"],
  // N6（Task 2 复审遗留）：products_loaded === 0 且 products_total > 0 时，若继续画
  // SeverityBar，它只会打出「暂时没有利用面」——而真相是「产品都加载失败了」。
  // 两句都在描述「没有数据」，但一句是真话、一句是假话，所以这个状态必须单独说。
  "knowledge.packs.allFailed": [
    "所有产品的知识包都加载失败，无法统计严重度。",
    "Every product pack failed to load, so severity cannot be counted.",
  ],
  "knowledge.packs.issueRef": ["{{product}}：{{message}}", "{{product}}: {{message}}"],
  // ---- 产品明细抽屉（Task 4）----
  "knowledge.detail.loadFailed": ["加载产品明细失败：{{message}}", "Could not load the product detail: {{message}}"],
  "knowledge.detail.tab.entries": ["利用面", "Surfaces"],
  "knowledge.detail.tab.vulns": ["CVE", "CVEs"],
  "knowledge.detail.tab.overrides": ["覆盖与影响面", "Overrides and impact"],
  "knowledge.detail.entries": ["利用面数", "Surfaces"],
  "knowledge.detail.overridesEmpty": ["本产品没有覆盖基线能力。", "This product overrides no baseline capability."],
  "knowledge.detail.overriddenBy": ["被 {{count}} 个产品覆盖", "Overridden by {{count}} products"],
  // 单数变体：与 knowledge.packs.issueCount_one 同一惯例。缺了它时 count=1 会渲染
  // 成「Overridden by 1 products」——英文界面上的一句语法错。
  "knowledge.detail.overriddenBy_one": ["被 {{count}} 个产品覆盖", "Overridden by {{count}} product"],
  "knowledge.detail.overriddenBy_other": ["被 {{count}} 个产品覆盖", "Overridden by {{count}} products"],
  "knowledge.detail.vulnsEmpty": ["还没有 CVE 快照。", "No CVE snapshots yet."],
  "knowledge.detail.entriesEmpty": ["这个产品还没有利用面。", "This product has no exploit surfaces yet."],
  // 表格列头：CVE 快照表的 summary / affected_versions 两列在既有键表里没有对应文案
  // （knowledge.packs.column.* 只覆盖 product/entries/vulns/severity/overrides/status/
  // actions），硬编码中文会被 i18n 守门挡住，所以单独登记。
  "knowledge.detail.column.summary": ["摘要", "Summary"],
  "knowledge.detail.column.affectedVersions": ["受影响版本", "Affected versions"],
  // ---- 实战度量（Task 5）----
  // 两个统计窗口（7/30 天）× 八个指标，再加一组「开知识包 vs 关知识包」的对比。
  // 「漏判候选」是**候选**：后端只做信号比对，判不判得准还得人看，文案不许说成
  // 「漏判数」（`surface/knowledge_metrics.go` 的 missed_signals 语义）。同理
  // 「过授候选」（orphan_grants）也不是判决。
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
  // 对比表第 3 列：分组里的 avg_findings。键表里 knowledge.metrics.column.* 已有
  // 任务数/armed/漏判/过授四列，但「平均漏洞数」没有对应键，单列一条。
  "knowledge.metrics.column.findings": ["平均漏洞数", "Avg findings"],
  // 对比数据取不到时**必须**说「取不到」，不能画一串 0：0 个漏判和「没取到」
  // 是两句完全不同的话，而后者几乎必然被读成前者。
  "knowledge.metrics.comparisonFailed": [
    "加载对比数据失败：{{message}}",
    "Could not load the comparison: {{message}}",
  ],
  "knowledge.metrics.fillGap": ["带缺口生成知识包", "Generate from the gaps"],
  "knowledge.metrics.empty": ["还没有度量数据。", "No measurements yet."],
  // ---- 生成草稿弹窗（Task 5）----
  "knowledge.generate.title": ["生成知识包", "Generate a knowledge pack"],
  "knowledge.generate.description": [
    "为产品创建一份草稿，随后用专用 agent 生成内容。",
    "Create a draft for a product, then let the dedicated agent write it.",
  ],
  "knowledge.generate.product": ["产品名", "Product"],
  // 提示必须写全后端的校验规则（server/knowledge_drafts.go:50-92）：小写字母/数字/
  // 点/下划线/横线，**首字符**不能是 . _ -，**最长 64**。少写一条，用户就会拿着
  // 一个前端放行、后端拒绝的名字去撞错。
  "knowledge.generate.productHint": [
    "小写字母、数字、点、下划线、横线，首字符须为字母或数字，最长 64 字符，例如 weblogic",
    "Lowercase letters, digits, dots, underscores and dashes; must start with a letter or digit; at most 64 characters, e.g. weblogic",
  ],
  "knowledge.generate.submit": ["创建并开始", "Create and start"],
  "knowledge.generate.failed": ["创建草稿失败：{{message}}", "Could not create the draft: {{message}}"],
  "knowledge.generate.created": ["已创建草稿：{{product}}", "Draft created: {{product}}"],
  // 产品名在前端先校验（非法时一个请求都不发）。这条既是提示，也是「为什么没反应」
  // 的解释——否则用户点了按钮什么都没发生。
  "knowledge.generate.invalidProduct": [
    "产品名不合法：只允许小写字母、数字与 . _ -，首字符不能是 . _ -，最长 64 字符",
    "Invalid product name: lowercase letters, digits, . _ - only; it must not start with . _ -; at most 64 characters",
  ],
  // 新建会话的标题（Task 5 的生成流程先建 knowledge_author 会话，再建草稿）。
  "knowledge.chat.title": ["生成 {{product}} 知识包", "Generate the {{product}} knowledge pack"],
} satisfies Record<string, readonly [string, string]>;
