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
} satisfies Record<string, readonly [string, string]>;
