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
// 口径对齐仓库里真实的 knowledge/vuln/playbooks/*.yaml：产品名、entry id、CVE 写法
// 与 playbook/vulns/*.jsonl 一致，演示页面看上去就是「一个装好的知识包」。但这里是
// 一份手写的静态快照——mock **不解析** playbook.yaml，更不会写盘。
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

const weblogicEntries: KnowledgeEntry[] = [
  {
    entry: "weblogic_t3_deserialization",
    name: "T3 协议反序列化（CVE-2015-4852 家族）",
    surface: "t3",
    cves: ["CVE-2015-4852", "CVE-2016-0638", "CVE-2018-2628"],
    severity_hint: "critical",
    product: "weblogic",
    source_file: "weblogic/playbook.yaml",
  },
  {
    entry: "weblogic_xmldecoder_rce",
    name: "XMLDecoder 反序列化（wls-wsat）",
    surface: "http",
    cves: ["CVE-2017-10271", "CVE-2019-2725"],
    severity_hint: "critical",
    product: "weblogic",
    source_file: "weblogic/playbook.yaml",
  },
  {
    entry: "weblogic_console_weak_password",
    name: "管理控制台弱口令 / 默认凭据",
    surface: "http",
    cves: [],
    severity_hint: "high",
    product: "weblogic",
    source_file: "weblogic/playbook.yaml",
  },
];

const weblogicVulns: KnowledgeVuln[] = [
  {
    cve: "CVE-2015-4852",
    product: "weblogic",
    severity: "critical",
    surface: "t3",
    summary: "T3 协议反序列化，未认证即可远程执行代码。",
    playbook_entry: "weblogic_t3_deserialization",
    affected_versions: ["<10.3.6.0.13", ">=12.1.3.0 <12.1.3.0.3"],
  },
  {
    cve: "CVE-2017-10271",
    product: "weblogic",
    severity: "critical",
    surface: "http",
    summary: "wls-wsat 组件的 XMLDecoder 反序列化，未认证 RCE。",
    playbook_entry: "weblogic_xmldecoder_rce",
    affected_versions: ["<10.3.6.0.12", ">=12.1.3.0 <12.2.1.1.0"],
  },
  {
    cve: "CVE-2019-2725",
    product: "weblogic",
    severity: "high",
    surface: "http",
    summary: "wls9_async_response 反序列化，未认证可执行命令。",
    playbook_entry: "weblogic_xmldecoder_rce",
    affected_versions: ["<10.3.6.0.13", ">=12.1.3.0 <12.1.3.0.4"],
  },
];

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
    name: "排序参数 ORDER BY 注入（ascs / desc）",
    surface: "sqli",
    cves: ["CVE-2020-16165", "CVE-2022-27360"],
    severity_hint: "high",
    product: "bladex",
    source_file: "bladex/playbook.yaml",
  },
  {
    entry: "bladex_unauth_log_access",
    name: "接口未鉴权导致日志 / 用户列表泄露",
    surface: "auth",
    cves: ["CVE-2021-37701"],
    severity_hint: "medium",
    product: "bladex",
    source_file: "bladex/playbook.yaml",
  },
];

const bladexVulns: KnowledgeVuln[] = [
  {
    cve: "CVE-2020-16165",
    product: "bladex",
    severity: "high",
    surface: "sqli",
    summary: "SpringBlade 排序参数未做白名单校验，可注入 ORDER BY 子句。",
    playbook_entry: "bladex_sqli_orderby",
    affected_versions: ["<2.7.2"],
  },
  {
    cve: "CVE-2022-27360",
    product: "bladex",
    severity: "high",
    surface: "sqli",
    summary: "SpringBlade 列表接口排序参数可注入，报错回显型注入可读库。",
    playbook_entry: "bladex_sqli_orderby",
    affected_versions: ["<3.2.1"],
  },
  {
    cve: "CVE-2021-37701",
    product: "bladex",
    severity: "medium",
    surface: "auth",
    summary: "日志接口未校验角色，低权限会话可读取全量操作日志。",
    playbook_entry: "bladex_unauth_log_access",
    affected_versions: ["<3.0.0"],
  },
];

const seedPacks: KnowledgePack[] = [
  {
    product: "weblogic",
    entries: weblogicEntries,
    vulns: weblogicVulns,
    // 严重度分布是「资产上实际命中的档位」，与 vulns 条数不必相等。
    severity: { critical: 3, high: 2, medium: 1 },
    // overrides / issues 演示里就是空的：两个包都加载成功、也没有人工覆盖。
    // 空着也必须给 []（见文件头的第 2 条约定）。
    overrides: [],
    issues: [],
  },
  {
    product: "bladex",
    entries: bladexEntries,
    vulns: bladexVulns,
    severity: { critical: 1, high: 3, medium: 2, low: 1 },
    overrides: ["bladex_sqli_orderby：版本区间已按客户资产手动覆盖为 <3.2.1"],
    issues: [],
  },
];

function sumEntries(packs: KnowledgePack[]): number {
  return packs.reduce((total, pack) => total + pack.entries.length, 0);
}

function sumVulns(packs: KnowledgePack[]): number {
  return packs.reduce((total, pack) => total + pack.vulns.length, 0);
}

function mergeSeverity(packs: KnowledgePack[]): Record<string, number> {
  const merged: Record<string, number> = {};
  for (const pack of packs) {
    for (const [level, count] of Object.entries(pack.severity)) {
      merged[level] = (merged[level] ?? 0) + count;
    }
  }
  return merged;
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
    id: "draft-weblogic-t3",
    product: "weblogic",
    conversation_id: "conv-demo-weblogic",
    status: "validated",
    dir: `${PACK_ROOT}/.drafts/draft-weblogic-t3`,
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

export function createMockKnowledge() {
  // 产品包是只读快照；草稿有状态（新建/校验/采纳/丢弃都会改它），
  // 所以拷一份进闭包，别让调用方改到导出数据。
  const packs = seedPacks;
  const drafts: KnowledgeDraft[] = structuredClone(seedDrafts);

  const overview = (): KnowledgeOverview => ({
    layout: "layered",
    products_loaded: packs.length,
    products_total: packs.length,
    entries: sumEntries(packs),
    // 能力/信号/技术指纹这三项只存在于 playbook.yaml 的 requires/detect 里，
    // mock 不解析它们，用与两个产品包量级相符的固定值，保证统计卡不是一排 0。
    capabilities: 27,
    signals: 19,
    vulns: sumVulns(packs),
    techs: packs.length,
    severity: mergeSeverity(packs),
    // 人工覆盖的例子：一条有内容、一条空着（空着也必须是 []，不能是 null）。
    overridden: {
      bladex_sqli_orderby: ["版本区间已按客户资产手动覆盖为 <3.2.1"],
      weblogic_console_weak_password: [],
    },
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
    // 备份名与后端 server/knowledge_backup.go 同款：<product>.bak.<YYYYMMDDhhmmss>。
    // **必须非空**：空串会让页面走「已采纳（无备份）」分支，演示里就看不到留备份那句。
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..*$/, "");
    const backup = `${PACK_ROOT}/.drafts/${draft.product}.bak.${stamp}`;
    // 演示模式没有真校验器（校验永远 ok=false），若照线上那样要求
    // status === "validated" 才能采纳，除了种子那一条之外所有草稿都会 409。
    // 页面本身仍然只在 validated 时放开按钮，所以这里不重复设闸。
    draft.status = "adopted";
    draft.validation = "";
    draft.updated_at = new Date().toISOString();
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
      const payload: KnowledgePacks = { loaded: packs.length, total: packs.length, products: packs };
      return structuredClone(payload);
    }

    if (path.startsWith("/knowledge/packs/") && method === "GET") {
      const product = decodeURIComponent(path.slice("/knowledge/packs/".length));
      const pack = packs.find((row) => row.product === product);
      if (!pack) throw new Error(`知识包 ${product} 不存在`);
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
