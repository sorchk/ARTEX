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
  // 停用的产品是**主动**关掉的，不是加载失败：它要单独说，不能混进
  // 「共 N 个，已加载 M 个」的差额里让人以为坏了。
  "knowledge.stats.productsHintDisabled": [
    "共 {{total}} 个，其中 {{loaded}} 个已加载、{{disabled}} 个已停用",
    "{{loaded}} of {{total}} loaded, {{disabled}} disabled",
  ],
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
  // 页头的「新建知识包」：与行内「生成知识包」的区别是**产品名从哪来**——
  // 行内那个只能重生成已有产品，这个新建的是一个**新**产品（名字在弹窗里填）。
  "knowledge.packs.create": ["新建知识包", "New knowledge pack"],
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
  // ---- 启用 / 停用（PLAN-C）----
  // 停用是一等状态：状态列直接说「已停用」，而不是让数字列显示 0（0 会被读成
  // 「这个产品是空的」，而真相是「它根本没加载」）。
  "knowledge.packs.disabled": ["已停用", "Disabled"],
  "knowledge.packs.disabledHint": [
    "已停用：不加载、不参与匹配与计数。",
    "Disabled: not loaded, not matched, not counted.",
  ],
  "knowledge.packs.enable": ["启用", "Enable"],
  "knowledge.packs.disable": ["停用", "Disable"],
  "knowledge.packs.statusFailed": ["切换知识包状态失败：{{message}}", "Could not change the pack status: {{message}}"],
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
  // 停用的产品在抽屉里全是 0 与空列表：不说明一句，用户会把「停用」读成
  // 「这个产品本来就没有利用面」。
  "knowledge.detail.disabledHint": [
    "该产品知识包已停用：不加载、不参与匹配与计数，下面的数字都是 0。",
    "This product pack is disabled: not loaded, not matched, not counted — the numbers below are all 0.",
  ],
  // 表格列头：CVE 快照表的 summary / affected_versions 两列在既有键表里没有对应文案
  // （knowledge.packs.column.* 只覆盖 product/entries/vulns/severity/overrides/status/
  // actions），硬编码中文会被 i18n 守门挡住，所以单独登记。
  "knowledge.detail.column.summary": ["摘要", "Summary"],
  "knowledge.detail.column.affectedVersions": ["受影响版本", "Affected versions"],
  // ---- 实战度量（Task 5）----
  // 两个统计窗口（7/30 天）× 八个指标，再加一组「开知识包 vs 关知识包」的对比。
  // 「漏判候选」是**候选**：后端只做信号比对，判不判得准还得人看，文案不许说成
  // 「漏判数」（真实实现在 `surface/metrics.go:128-134` 的 `(*Pack).missedSignals`；
  // 曾经误写成不存在的 surface/knowledge_metrics.go，终审 M4 修正）。同理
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
  "knowledge.metrics.comparisonFailed": ["加载对比数据失败：{{message}}", "Could not load the comparison: {{message}}"],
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
  // ⚠️ 这里**只是会话标题**；聊天抽屉的标题是 knowledge.chat.drawerTitle（Task 6）。
  "knowledge.chat.title": ["生成 {{product}} 知识包", "Generate the {{product}} knowledge pack"],
  // ---- 草稿列表、校验与采纳闭环（Task 6）----
  // 后端没有 `discarded` 状态（丢弃是删行，见 db/schema.sql 的 CHECK 与
  // server/knowledge_validate.go），所以这里只有三态。
  "knowledge.drafts.title": ["草稿", "Drafts"],
  "knowledge.drafts.empty": ["还没有草稿。", "No drafts yet."],
  "knowledge.drafts.loadFailed": ["加载草稿列表失败：{{message}}", "Could not load the drafts: {{message}}"],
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
  // 「采纳」为什么点不动：后端的采纳要求 status === 'validated' **且**库里的报告
  // ok=true（server/knowledge_validate.go），否则 409。只把按钮置灰而不解释，
  // 用户会以为界面坏了。
  "knowledge.drafts.adoptHint": [
    "草稿必须先通过服务端校验才能采纳。",
    "A draft must pass server-side validation before it can be adopted.",
  ],
  "knowledge.drafts.adoptConfirmTitle": ["采纳这份草稿？", "Adopt this draft?"],
  "knowledge.drafts.adoptConfirmBody": [
    "草稿会合并进产品目录，原目录会先备份。",
    "The draft is merged into the product directory; the original is backed up first.",
  ],
  "knowledge.drafts.discardConfirmTitle": ["丢弃这份草稿？", "Discard this draft?"],
  "knowledge.drafts.discardConfirmBody": ["草稿目录里的内容会被删除。", "The draft directory is deleted."],
  "knowledge.drafts.validateOk": ["校验通过", "Validation passed"],
  "knowledge.drafts.validateFailed": ["校验未通过：{{count}} 个错误", "Validation failed: {{count}} errors"],
  // 单数变体：与 knowledge.packs.issueCount 同一惯例（基键 + _one + _other）。
  "knowledge.drafts.validateFailed_one": ["校验未通过：{{count}} 个错误", "Validation failed: {{count}} error"],
  "knowledge.drafts.validateFailed_other": ["校验未通过：{{count}} 个错误", "Validation failed: {{count}} errors"],
  // 后端 res.OK = len(errors)==0 && exit_code==0 ⇒ **ok=false 且 errors 为空是可能的**
  // （校验器非零退出却没产出错误行）。此时不能只显示「校验未通过：0 个错误」。
  "knowledge.drafts.validateFailedNoDetail": [
    "校验未通过（校验器没有给出具体错误）",
    "Validation failed (the validator reported no details)",
  ],
  // 失败原因的两块拼图：退出码（-1=超时/被杀、2=用法/环境错）与校验器原文
  // （缺 PyYAML 时校验器打印的「需要 PyYAML: pip install pyyaml」就在里面）。
  // 没有它们，「没有给出具体错误」就只是一句没有信息量的断言。
  "knowledge.drafts.validateExitCode": ["退出码：{{code}}", "Exit code: {{code}}"],
  "knowledge.drafts.validateOutputTitle": ["校验器输出", "Validator output"],
  "knowledge.drafts.validateTruncated": [
    "校验器输出被截断，错误明细可能不完整。",
    "The validator output was truncated; error details may be incomplete.",
  ],
  "knowledge.drafts.warnings": ["{{count}} 条警告", "{{count}} warnings"],
  "knowledge.drafts.warnings_one": ["{{count}} 条警告", "{{count}} warning"],
  "knowledge.drafts.warnings_other": ["{{count}} 条警告", "{{count}} warnings"],
  "knowledge.drafts.adopted": ["已采纳，备份在 {{backup}}", "Adopted; backup at {{backup}}"],
  // 后端只在产品目录**已存在**时才备份（backup := "" 分支）⇒ 备份为空时不能渲染
  // 「备份在 」（一句残句），改用这一条。
  "knowledge.drafts.adoptedSimple": ["已采纳", "Adopted"],
  "knowledge.drafts.adoptFailed": ["采纳失败：{{message}}", "Could not adopt: {{message}}"],
  "knowledge.drafts.discardFailed": ["丢弃失败：{{message}}", "Could not discard: {{message}}"],
  "knowledge.drafts.validateFailedToast": ["校验失败：{{message}}", "Validation failed: {{message}}"],
  // ---- 知识包作者会话抽屉（Task 6）----
  // 抽屉标题与 Task 5 的会话标题（knowledge.chat.title）是两句不同的话，各留一键。
  "knowledge.chat.drawerTitle": ["知识包作者 · {{product}}", "Knowledge author · {{product}}"],
  // 后端没有回写 conversation_id 的接口 ⇒ 历史草稿真的可能没有会话，只能如实说明。
  "knowledge.chat.missingSession": [
    "这份草稿没有关联会话（服务端不支持回写），请重新生成一份草稿。",
    "This draft has no linked session (the server cannot attach one) — create a new draft.",
  ],
  "knowledge.chat.empty": ["这个草稿还没有会话消息。", "No messages in this session yet."],
  "knowledge.chat.noErrors": ["没有需要回灌的错误。", "There are no errors to send back."],
  "knowledge.chat.send": ["发送", "Send"],
  "knowledge.chat.placeholder": [
    "描述要补充的利用面或修正校验错误…",
    "Describe the surface to add, or the validation error to fix…",
  ],
  "knowledge.chat.revalidate": ["校验并把错误发回对话", "Validate and send errors back"],
  "knowledge.chat.sendFailed": ["发送失败：{{message}}", "Could not send: {{message}}"],
  // 模型选择与停止：与对话页同一口径（overview.change / overview.stopRun）。
  "knowledge.chat.model": ["模型", "Model"],
  "knowledge.chat.modelDefault": ["默认配置", "Default profile"],
  "knowledge.chat.stop": ["停止本次运行", "Stop this run"],
  "knowledge.chat.stopFailed": ["停止失败：{{message}}", "Could not stop: {{message}}"],
  "knowledge.chat.modelSwitchFailed": ["切换模型失败：{{message}}", "Could not switch model: {{message}}"],
  // ---- Agent 编辑器「无 shell」开关（Task 7）----
  // 不复用 screen.* 家族：screen 键要同步改 screen-catalog.json + screen-pages.test.cjs。
  "agentNoShell.label": ["无 shell", "No shell"],
  // 四点必须讲清（终审 Medium 3 + 复审 Medium：文案方向与优先级口径都要对）：
  //   ① no_shell 剔除 agent.NoShellToolNames() 那一族 shell 工具（Bash / shell_open /
  //      shell_send / shell_read / shell_close / shell_list）；
  //   ② 它**还会**剔除 kind 为 command / script 的自定义工具
  //      （server/assembly.go:426-427 的 filterNoShellTools + filterNoShellCommandTools）；
  //   ③ 开启后不绑定会拉起子进程的 MCP 服务（db 层双向门禁，见 db/config.go 的
  //      SetAgentNoShell；后端把 server/dto.go:629 与 agent/promptcatalog.go:137 的
  //      承诺补成真的：反向封锁，已绑 MCP 时不允许开 no_shell）；
  //   ④ **它压过「交互式 Shell」**：interactive_shell 分支在 server/assembly.go:403-412
  //      注入 shell_* 工具，no_shell 分支跑在**之后**（server/assembly.go:426-427），
  //      所以那里注入的 shell_* 工具也会被剔掉。
  // 内置作者 agent `knowledge_author` 就是 noShell:true，所以这一句是用户唯一能看到的说明。
  //
  // 方向：开关语义是「开 = 无 shell」⇒ 中文必须写「开启后」（旧文案写「关闭后」，方向反了，
  // 会让用户以为「把开关关掉才会禁 shell」）；英文写 "When on"。
  // 优先级：「no_shell 压过交互式 Shell」是**真实产品行为**（见 ④），必须说出来，不能禁。
  "agentNoShell.hint": [
    "开启后该 Agent 不再获得 shell 工具族（Bash 等）与命令行/脚本类自定义工具，也不能绑定 MCP 服务；与「交互式 Shell」同时开启时以本开关为准，网页搜索等其余工具不受影响。",
    "When on, the agent gets no shell tools (Bash etc.), no command/script-style custom tools, and cannot bind MCP services; if both are on, no_shell takes precedence; other tools such as web search are unaffected.",
  ],
} satisfies Record<string, readonly [string, string]>;
