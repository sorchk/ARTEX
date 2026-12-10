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
} satisfies Record<string, readonly [string, string]>;
