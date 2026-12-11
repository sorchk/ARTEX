import type {
  KnowledgeComparison,
  KnowledgeComparisonGroup,
  KnowledgeDraft,
  KnowledgeEntry,
  KnowledgeOverview,
  KnowledgePack,
  KnowledgePacks,
  KnowledgeValidationResult,
  KnowledgeVuln,
  KnowledgeWindowMetrics,
} from "../types";

// 漏洞知识包的演示数据（Task 8）。
//
// 口径对齐仓库里真实的 knowledge/vuln/ 数据，来源逐条可查：
//   - 产品名 = knowledge/vuln/ 下的真实产品目录（bladex、h2）；
//   - entry id / surface / cves / severity_hint 抄自 knowledge/vuln/<product>/playbook.yaml；
//   - vuln 的 cve / affected_versions / severity / summary 抄自
//     knowledge/vuln/<product>/vulns.jsonl；
//   - surface 只取 knowledge/vuln/validate.py 的 VALID_SURFACES（页面会把
//     entry.surface 原样渲染成 Badge，所以这里不能出现「看着像」的非法值）；
//   - 覆盖口径 = 基线能力 id → 覆盖它的产品名（见下方 CAPABILITY_OVERRIDES）。
// 但这里仍然是一份手写的静态快照——mock **不解析** playbook.yaml，更不会写盘。
// 只有在 NEXT_PUBLIC_MOCK=1 时，mock/handler.ts 的 route() 才会短路到这里。
//
// 两条硬约定：
//   1. 形状以 lib/types.ts 与 lib/api.ts 为准：GET /knowledge/packs 返回**对象**
//      {loaded, total, products}，不是数组；
//   2. 空集合一律给 `[]`，绝不给 `null`（api.ts 侧有 arr() 兜底，但兜底不该被当成
//      mock 的许可——返回 null 会让「数据本来就没有」和「接口形状不对」混为一谈）。

const PACK_ROOT = "/opt/artex/knowledge/vuln";

// 与后端 server/knowledge_drafts.go 的 draftProductRe 同一条规则：
// 首字符小写字母/数字，之后可含小写字母、数字与 . _ -。
const DRAFT_PRODUCT_RE = /^[a-z0-9][a-z0-9._-]*$/;

// ── 人工覆盖（overrides / overridden）────────────────────────────────────────
//
// **唯一真源**：基线能力 id → 覆盖该能力的产品名。这与
// surface/pack.go:259-261「Overridden maps a baseline capability id to the
// products that override it」以及 surface/packmerge.go:237-256
// recordCapabilityOverrides（`p.Overridden[id] = append(p.Overridden[id], product)`）
// 同一口径：**key 是能力 id（knowledge/vuln/capabilities.yaml），value 是产品名**。
//
// 两侧都从这里派生，正是后端做的事：
//   - overview.overridden  ← server/knowledge_packs.go:391-395（拷一份 + 升序）
//   - pack.overrides       ← server/knowledge_packs.go:346-355
//                            knowledgeProductOverrides（按能力 id 升序）
// 因此不变式「pack.overrides 里的每个能力 id 都在 overview.overridden 里，且值里
// 含本产品名」是**结构性成立**的；一旦有人把 entry id 或中文散文塞进这里，
// pack-detail-sheet.tsx 的 OverridesPane 就会渲染「被 0 个产品覆盖」的假陈述。
const CAPABILITY_OVERRIDES: Record<string, string[]> = {
  "auth.session_admin": ["bladex", "h2"],
  "net.http_service": ["bladex"],
  "svc.jdbc_exposed": ["h2"],
};

// 对齐 knowledgeProductOverrides：给出该产品覆盖了哪些基线能力（能力 id 升序）。
function productOverrides(product: string): string[] {
  return Object.keys(CAPABILITY_OVERRIDES)
    .filter((id) => CAPABILITY_OVERRIDES[id].includes(product))
    .sort();
}

// 对齐 :391-395：每个值都拷一份并升序，绝不给 null（nil slice 的教训）。
function overriddenMap(): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const [id, products] of Object.entries(CAPABILITY_OVERRIDES)) out[id] = [...products].sort();
  return out;
}

// ── 根目录级的三项统计（终审 M6）─────────────────────────────────────────────
//
// 生产口径（surface/pack.go + server/knowledge_packs.go）：
//   Capabilities = len(p.Capabilities) ← knowledge/vuln/capabilities.yaml 的 `capabilities:` 条目
//   Signals      = len(p.Signals)      ← knowledge/vuln/signals.yaml 的 `caps:` 条目
//   Techs        = len(p.Techs)        ← knowledge/vuln/signals.yaml 的 `techs:` 条目
// 三者都由**知识包根目录**解析出来、挂到每个 Pack 上，是全局量：与本次加载了几个产品包
// 无关（真实的根目录里 5 个产品目录全在，演示只挑 2 个产品包展示）。
//
// 演示数据在浏览器里跑，读不到仓库文件，所以只能镜像成常量；正确性由
// src/lib/api-knowledge.test.cjs 直读那两个 yaml 做**外部锚点**（不抄常量进测试）。
const CAPABILITY_COUNT = 53;
const SIGNAL_COUNT = 52;
const TECH_COUNT = 5;

// ── bladex（knowledge/vuln/bladex/playbook.yaml）──────────────────────────────
const bladexEntries: KnowledgeEntry[] = [
  {
    entry: "bladex_sqli_updatexml",
    name: "updatexml 参数型 SQL 注入（menu/list、tenant/list、export-user）",
    surface: "sqli",
    cves: ["CVE-2024-3039", "CVE-2024-33332", "CVE-2024-8023"],
    severity_hint: "critical",
    product: "bladex",
    source_file: "bladex/playbook.yaml",
  },
  {
    entry: "bladex_sqli_orderby",
    name: "排序参数（ascs/desc）ORDER BY 注入（log/api/list、UserMapper 自定义 SQL）",
    surface: "sqli",
    cves: ["CVE-2020-16165", "CVE-2022-27360"],
    severity_hint: "high",
    product: "bladex",
    source_file: "bladex/playbook.yaml",
  },
  {
    entry: "bladex_unauth_log_access",
    name: "网关默认配置下 /error/** 与 /log/** 不鉴权导致错误日志未授权访问",
    surface: "auth_bypass",
    cves: ["CVE-2023-40788"],
    severity_hint: "medium",
    product: "bladex",
    source_file: "bladex/playbook.yaml",
  },
  {
    entry: "bladex_route_privilege_escalation",
    name: "缺少权限控制框架导致路由级越权提权",
    surface: "auth_bypass",
    cves: ["CVE-2023-47458"],
    severity_hint: "high",
    product: "bladex",
    source_file: "bladex/playbook.yaml",
  },
];

// 抄自 knowledge/vuln/bladex/vulns.jsonl（cve / affected_versions / severity / summary）。
const bladexVulns: KnowledgeVuln[] = [
  {
    cve: "CVE-2024-3039",
    product: "bladex",
    severity: "critical",
    surface: "sqli",
    summary:
      "BladeX 3.4.0 的 /api/blade-user/export-user 接口 updatexml 参数存在 SQL 注入（NVD 评分 9.8），可经 MySQL 报错回显函数结果",
    playbook_entry: "bladex_sqli_updatexml",
    affected_versions: ["=3.4.0"],
  },
  {
    cve: "CVE-2024-33332",
    product: "bladex",
    severity: "high",
    surface: "sqli",
    summary:
      "SpringBlade 3.7.1 的 /api/blade-system/tenant/list 接口 updatexml 参数存在 SQL 注入（需携带 Blade-Auth 令牌）",
    playbook_entry: "bladex_sqli_updatexml",
    affected_versions: ["=3.7.1"],
  },
  {
    cve: "CVE-2024-8023",
    product: "bladex",
    severity: "high",
    surface: "sqli",
    summary: "SpringBlade 4.1.0 及更早版本的 /api/blade-system/menu/list 接口 updatexml 参数存在 SQL 注入",
    playbook_entry: "bladex_sqli_updatexml",
    affected_versions: ["<4.1.1"],
  },
  {
    cve: "CVE-2020-16165",
    product: "bladex",
    severity: "high",
    surface: "sqli",
    summary: "SpringBlade 2.7.1 及更早版本的 DAO/DTO 排序参数（ascs、desc）直接拼进 ORDER BY，形成 SQL 注入",
    playbook_entry: "bladex_sqli_orderby",
    affected_versions: ["<2.7.2"],
  },
  {
    cve: "CVE-2022-27360",
    product: "bladex",
    severity: "high",
    surface: "sqli",
    summary: "SpringBlade 3.2.0 及更早版本的 customSqlSegment 片段（blade-user 的 UserMapper.xml）存在 SQL 注入",
    playbook_entry: "bladex_sqli_orderby",
    affected_versions: ["<3.2.1"],
  },
  {
    cve: "CVE-2023-40788",
    product: "bladex",
    severity: "medium",
    surface: "auth_bypass",
    summary:
      "SpringBlade 3.6.0 及更早版本网关默认配置错误：/error/** 与 /log/** 路径不经过认证，服务端错误日志可被未授权读取",
    playbook_entry: "bladex_unauth_log_access",
    affected_versions: ["<3.6.1"],
  },
  {
    cve: "CVE-2023-47458",
    product: "bladex",
    severity: "high",
    surface: "auth_bypass",
    summary: "SpringBlade 3.7.0 及更早版本未实现权限控制框架、用户权限控制不足，可通过直接构造路由在各功能上提权",
    playbook_entry: "bladex_route_privilege_escalation",
    affected_versions: ["<3.7.1"],
  },
];

// ── h2（knowledge/vuln/h2/playbook.yaml）──────────────────────────────────────
const h2Entries: KnowledgeEntry[] = [
  {
    entry: "jdbc_url_init_runscript",
    name: "H2 INIT=RUNSCRIPT 远程加载脚本执行命令",
    surface: "rce",
    cves: ["CVE-2022-23221"],
    severity_hint: "critical",
    product: "h2",
    source_file: "h2/playbook.yaml",
  },
  {
    entry: "sql_alias_exec",
    name: "H2 CREATE ALIAS 执行系统命令",
    surface: "rce",
    cves: ["CVE-2018-10054"],
    severity_hint: "critical",
    product: "h2",
    source_file: "h2/playbook.yaml",
  },
  {
    entry: "sql_file_access",
    // playbook 里这条没有任何 CVE：空集合也必须是 []，不能是 null。
    name: "H2 SQL 文件读写",
    surface: "file_read",
    cves: [],
    severity_hint: "high",
    product: "h2",
    source_file: "h2/playbook.yaml",
  },
];

// 抄自 knowledge/vuln/h2/vulns.jsonl。
const h2Vulns: KnowledgeVuln[] = [
  {
    cve: "CVE-2022-23221",
    product: "h2",
    severity: "critical",
    surface: "rce",
    summary:
      "H2 Console 在 JDBC URL 含 IGNORE_UNKNOWN_SETTINGS=TRUE;FORBID_CREATION=FALSE;INIT=RUNSCRIPT 时可远程执行代码",
    playbook_entry: "jdbc_url_init_runscript",
    affected_versions: ["<2.0.206", ">=2.1.0 <2.1.210"],
  },
  {
    cve: "CVE-2018-10054",
    product: "h2",
    severity: "high",
    surface: "rce",
    summary: "H2 1.4.197 的 CREATE ALIAS 可执行任意 Java 代码（厂商立场：H2 不应部署在非受信网络）",
    playbook_entry: "sql_alias_exec",
    affected_versions: ["=1.4.197"],
  },
];

const seedPacks: KnowledgePack[] = [
  {
    product: "bladex",
    enabled: true,
    entries: bladexEntries,
    vulns: bladexVulns,
    // 严重度分布**只由 entries 的 severity_hint 派生**：后端
    // server/knowledge_packs.go 的 knowledgeSeverityCounts 就是这么数的
    // （overview: knowledgeSeverityCounts(p.Entries)、pack 明细同一函数），
    // 所以「某包 severity 合计 == 该包 entries 数」是它的不变式。
    // 手写常量（曾经是 {critical:1, high:5, medium:1} = 7）会当场违反它。
    severity: severityCounts(bladexEntries),
    // 本产品覆盖的基线能力 id（升序），从 CAPABILITY_OVERRIDES 派生，见文件上方注释。
    overrides: productOverrides("bladex"),
    issues: [],
  },
  {
    product: "h2",
    enabled: true,
    entries: h2Entries,
    vulns: h2Vulns,
    severity: severityCounts(h2Entries),
    overrides: productOverrides("h2"),
    issues: [],
  },
];

function sumEntries(packs: KnowledgePack[]): number {
  return packs.reduce((total, pack) => total + pack.entries.length, 0);
}

function sumVulns(packs: KnowledgePack[]): number {
  return packs.reduce((total, pack) => total + pack.vulns.length, 0);
}

// 对齐 server/knowledge_packs.go 的 knowledgeSeverityCounts(entries []surface.Entry)：
// 按**每条 entry 的 severity_hint** 计数，去空白后为空记 "unknown"。
// 单一源头 ⇒ sum(severity) 恒等于 entries 数（手写常量做不到）。
function severityCounts(entries: KnowledgeEntry[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const entry of entries) {
    const hint = entry.severity_hint.trim();
    const level = hint === "" ? "unknown" : hint;
    out[level] = (out[level] ?? 0) + 1;
  }
  return out;
}

const WINDOW_7D: KnowledgeWindowMetrics = {
  tasks: 6,
  rounds: 38,
  avg_armed: 2.4,
  avg_parked: 0.8,
  avg_na: 0.6,
  missed_signals: 3,
  orphan_grants: 1,
  revoked_grants: 2,
};

const WINDOW_30D: KnowledgeWindowMetrics = {
  tasks: 18,
  rounds: 122,
  avg_armed: 2.1,
  avg_parked: 0.9,
  avg_na: 0.5,
  missed_signals: 7,
  orphan_grants: 2,
  revoked_grants: 5,
};

const COMPARISON_ENABLED: KnowledgeComparisonGroup = {
  tasks: 12,
  rounds: 86,
  avg_armed: 2.6,
  avg_parked: 0.7,
  avg_na: 0.4,
  avg_version_unknown_ratio: 0.18,
  avg_findings: 3.8,
  avg_confirmed_findings: 2.5,
  total_missed_signals: 4,
  total_orphan_grants: 1,
};

const COMPARISON_DISABLED: KnowledgeComparisonGroup = {
  tasks: 11,
  rounds: 78,
  avg_armed: 1.7,
  avg_parked: 1.2,
  avg_na: 0.9,
  avg_version_unknown_ratio: 0.41,
  avg_findings: 2.3,
  avg_confirmed_findings: 1.1,
  total_missed_signals: 9,
  total_orphan_grants: 4,
};

// 草稿种子：一条已校验（页面上的「采纳」按钮只有这一行可点）、一条编辑中。
// 演示里要同时看到两种徽章，所以两份都得在。这两条是**只读**种子：新建/校验/
// 采纳/丢弃只会动本次会话里建出来的草稿，随机打乱用例顺序也不会把徽章弄丢。
const seedDrafts: KnowledgeDraft[] = [
  {
    id: "draft-h2-rce",
    product: "h2",
    conversation_id: "conv-demo-h2",
    status: "validated",
    dir: `${PACK_ROOT}/.drafts/draft-h2-rce`,
    validation: "ok",
    created_at: "2026-12-08T10:12:00Z",
    updated_at: "2026-12-08T10:40:00Z",
  },
  {
    id: "draft-bladex-sqli",
    product: "bladex",
    conversation_id: "conv-demo-bladex",
    status: "editing",
    dir: `${PACK_ROOT}/.drafts/draft-bladex-sqli`,
    validation: "",
    created_at: "2026-12-09T02:05:00Z",
    updated_at: "2026-12-09T02:31:00Z",
  },
];

// 种子草稿是只读快照（见上方注释）：采纳它们只演示「留了备份」那一句，
// 不真的把它们消耗掉，否则演示跑一轮之后「已校验」徽章就永久消失。
const SEED_DRAFT_IDS = new Set(seedDrafts.map((row) => row.id));

// 备份名的时间戳布局：server/knowledge_backup.go:36-38 的
// backupStampLayout = "20060102T150405.000000Z"（UTC 微秒精度 + 尾部 Z）。
function backupStamp(now: Date): string {
  const iso = now.toISOString(); // 2026-12-10T06:02:23.123Z
  const date = iso.slice(0, 10).replace(/-/g, "");
  const time = iso.slice(11, 19).replace(/:/g, "");
  // Date 只有毫秒精度，低三位补 0 当微秒位（形状仍然是 .000000）。
  return `${date}T${time}.${iso.slice(20, 23).padEnd(6, "0")}Z`;
}

// 随机后缀是 **2 字节 = 4 位十六进制**（server/knowledge_backup.go:44-47）。
function backupSuffix(): string {
  return Math.floor(Math.random() * 0x1_0000)
    .toString(16)
    .padStart(4, "0");
}

export function createMockKnowledge() {
  // 产品包当只读快照：这里真的拷一份进闭包（不是共享引用），
  // 免得将来某条路径改到导出数据。草稿有状态（新建/校验/采纳/丢弃都会改它），
  // 同样拷一份。
  const packs = structuredClone(seedPacks);
  // 原始副本：停用会把条目清空（与服务端「不加载」同形），恢复启用要拿它还原。
  const source = structuredClone(seedPacks);
  const drafts: KnowledgeDraft[] = structuredClone(seedDrafts);

  // 启用 / 停用的口径与线上一致：停用的包不加载（条目、严重度、覆盖都是空），
  // 但**仍在列表里**（否则停用之后就再也点不回来）。
  const enabledPacks = () => packs.filter((row) => row.enabled !== false);
  const disabledCount = () => packs.filter((row) => row.enabled === false).length;

  const overview = (): KnowledgeOverview => ({
    layout: "layered",
    products_loaded: enabledPacks().length,
    products_total: packs.length,
    products_disabled: disabledCount(),
    entries: sumEntries(enabledPacks()),
    // 能力 / 信号 / 技术指纹的**来源**（曾经这条注释写反了，见终审 M7）：
    //   - capabilities 来自 knowledge/vuln/capabilities.yaml 的 `capabilities:` 条目，
    //   - signals 来自 knowledge/vuln/signals.yaml 的 `caps:` 条目，
    //   - techs 来自 knowledge/vuln/signals.yaml 的 `techs:`（每个产品一个 tech 指纹）。
    // playbook.yaml 顶层只有 product / product_aliases / entries，**不含**这三项。
    // 生产口径是 len(p.Capabilities) / len(p.Signals) / len(p.Techs)（surface/pack.go
    // 把根目录那两个文件装进每个 Pack），都是**根目录级**的全局量，不随产品包个数变。
    // 演示模式在浏览器里跑，读不到仓库文件，所以这里是镜像常量（不是手写的「量级相符」
    // 的假数）；api-knowledge.test.cjs 直读那两个真实文件做外部锚点，任一侧漂移都会红。
    capabilities: CAPABILITY_COUNT,
    signals: SIGNAL_COUNT,
    vulns: sumVulns(enabledPacks()),
    techs: TECH_COUNT,
    // overview 的 severity 与 entries 同源（都按 entries 的 severity_hint 数），
    // 所以 sum(severity) === entries 恒成立——与后端 knowledgeSeverityCounts 一致。
    severity: severityCounts(enabledPacks().flatMap((pack) => pack.entries)),
    // 人工覆盖例子：key 是**基线能力 id**、value 是覆盖它的**产品名**（可为空数组，
    // 但绝不 null）。与 pack.overrides 同源，故「被 N 个产品覆盖」不会是假陈述。
    overridden: overriddenMap(),
    issues: [],
    metrics: { window_7d: WINDOW_7D, window_30d: WINDOW_30D },
  });

  const findDraft = (id: string): KnowledgeDraft => {
    const draft = drafts.find((row) => row.id === id);
    if (!draft) throw new Error("草稿不存在");
    return draft;
  };

  const createDraft = (body: Record<string, unknown>): KnowledgeDraft => {
    const product = String(body.product ?? "").trim();
    if (!product) throw new Error("产品名不能为空");
    if (!DRAFT_PRODUCT_RE.test(product)) {
      throw new Error(`产品名 ${product} 非法：只允许小写字母、数字与 . _ -，且首字符不能是 . _ -`);
    }
    let suffix = 1;
    while (drafts.some((row) => row.id === `draft-demo-${suffix}`)) suffix++;
    const now = new Date().toISOString();
    const draft: KnowledgeDraft = {
      id: `draft-demo-${suffix}`,
      product,
      conversation_id: String(body.conversation_id ?? ""),
      status: "editing",
      dir: `${PACK_ROOT}/.drafts/draft-demo-${suffix}`,
      validation: "",
      created_at: now,
      updated_at: now,
    };
    drafts.push(draft);
    return structuredClone(draft);
  };

  const validate = (id: string): KnowledgeValidationResult => {
    const draft = findDraft(id);
    // 演示里没有真校验器，但形状必须与线上一致：errors/warnings **都要有内容**，
    // 否则页面「校验未通过 + 错误列表」这条分支在演示里永远看不到。
    const result: KnowledgeValidationResult = {
      ok: false,
      exit_code: 1,
      errors: [
        `${draft.product}: vulns 里 CVE 无对应 playbook_entry，报告不会写这个编号`,
        `${draft.product}: entries[1] 的 requires.version.ranges 为空，无法判断常驻区间`,
      ],
      warnings: [
        `${draft.product}: entry 未声明 unknown_version_policy，按 probe 处理`,
        `${draft.product}: product_aliases 未包含历史名，命中率可能偏低`,
      ],
      output: `validate.py ${draft.product}: 2 error(s), 2 warning(s)`,
      truncated: false,
    };
    // 后端把整份报告写进 validation 列，并按 ok 决定状态（ok=false ⇒ 退回 editing）。
    draft.validation = JSON.stringify(result);
    draft.status = result.ok ? "validated" : "editing";
    draft.updated_at = new Date().toISOString();
    return structuredClone(result);
  };

  const adopt = (id: string): { adopted: boolean; backup: string } => {
    const draft = findDraft(id);
    // 与线上 server/knowledge_validate.go:451-496 一致：status 不是 validated 的
    // 草稿一律拒绝（后端回 409「草稿未通过校验，不能采纳」），且不产生备份。
    // 这里用 {adopted:false, backup:""} 表达同一条拒绝：页面据此走「不能采纳」分支。
    // 演示里没有真校验器（校验恒 ok=false），所以本次会话新建的草稿永远是 editing，
    // 唯一可采纳的是种子那条 validated。
    if (draft.status !== "validated") return { adopted: false, backup: "" };
    // 备份名与后端 server/knowledge_backup.go 同款：
    // <product>.bak.<YYYYMMDDThhmmss.微秒Z>-<4 位十六进制>，落在 <PACK_ROOT>/.drafts/ 下。
    // **必须非空**：空串会让页面走「已采纳（无备份）」分支，演示里就看不到留备份那句。
    const backup = `${PACK_ROOT}/.drafts/${draft.product}.bak.${backupStamp(new Date())}-${backupSuffix()}`;
    // 种子草稿只读（见 seedDrafts 注释）：采纳它不消耗它，否则演示一轮之后
    // 「已校验」徽章就没了，用例顺序也会互相污染。
    if (!SEED_DRAFT_IDS.has(draft.id)) {
      draft.status = "adopted";
      draft.validation = "";
      draft.updated_at = new Date().toISOString();
    }
    return { adopted: true, backup };
  };

  const discard = (id: string): void => {
    const index = drafts.findIndex((row) => row.id === id);
    // 后端丢弃是删行 + 204；不存在的 id 交给页面当成功处理即可（幂等）。
    if (index >= 0) drafts.splice(index, 1);
  };

  return (method: string, path: string, query: URLSearchParams, body: Record<string, unknown>): unknown => {
    // query 目前没有分页参数：/knowledge/* 的九个端点都不带查询串。
    void query;

    if (path === "/knowledge/overview" && method === "GET") return structuredClone(overview());

    if (path === "/knowledge/comparison" && method === "GET") {
      const comparison: KnowledgeComparison = {
        enabled: COMPARISON_ENABLED,
        disabled: COMPARISON_DISABLED,
      };
      return structuredClone(comparison);
    }

    if (path === "/knowledge/packs" && method === "GET") {
      const payload: KnowledgePacks = {
        loaded: enabledPacks().length,
        total: packs.length,
        products: packs,
      };
      return structuredClone(payload);
    }

    if (path.startsWith("/knowledge/packs/") && method === "GET") {
      const product = decodeURIComponent(path.slice("/knowledge/packs/".length));
      const pack = packs.find((row) => row.product === product);
      if (!pack) throw new Error(`知识包 ${product} 不存在`);
      return structuredClone(pack);
    }

    // 启用 / 停用：服务端只认这一个端点（status.yaml 不在文件读写白名单里）。
    const statusSeg = path.split("/").filter(Boolean); // ["knowledge","packs","<product>","status"]
    if (
      statusSeg[0] === "knowledge" &&
      statusSeg[1] === "packs" &&
      statusSeg.length === 4 &&
      statusSeg[3] === "status" &&
      method === "PUT"
    ) {
      const product = decodeURIComponent(statusSeg[2]);
      const pack = packs.find((row) => row.product === product);
      if (!pack) throw new Error(`知识包 ${product} 不存在`);
      const original = source.find((row) => row.product === product);
      const enabled = body.enabled === true;
      if (enabled && original) {
        pack.entries = structuredClone(original.entries);
        pack.vulns = structuredClone(original.vulns);
        pack.severity = structuredClone(original.severity);
        pack.overrides = structuredClone(original.overrides);
      } else if (!enabled) {
        // 停用 = 不加载：条目与计数清空（与服务端同一形状）。
        pack.entries = [];
        pack.vulns = [];
        pack.severity = {};
        pack.overrides = [];
      }
      pack.enabled = enabled;
      return structuredClone(pack);
    }

    if (path === "/knowledge/drafts" && method === "GET") return structuredClone(drafts);

    if (path === "/knowledge/drafts" && method === "POST") return createDraft(body);

    const draftSeg = path.split("/").filter(Boolean); // ["knowledge","drafts","<id>","<action>"]
    if (draftSeg[0] === "knowledge" && draftSeg[1] === "drafts" && draftSeg.length === 4 && method === "POST") {
      const id = decodeURIComponent(draftSeg[2]);
      if (draftSeg[3] === "validate") return validate(id);
      if (draftSeg[3] === "adopt") return adopt(id);
      // 丢弃：后端 204 无响应体 ⇒ 这里返回 undefined。
      if (draftSeg[3] === "discard") return discard(id);
    }

    // 未命中：与 handler.ts 的读兜底同一口径（集合 []、其余 {}），绝不返回 null。
    return path.endsWith("s") ? [] : {};
  };
}
