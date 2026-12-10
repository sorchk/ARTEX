const fs = require("node:fs"),
  path = require("node:path"),
  vm = require("node:vm"),
  { createRequire } = require("node:module");

// 本文件是产品明细抽屉（pack-detail-sheet.tsx）的**渲染级**回归网。
//
// 为什么必须存在：抽屉是本仓库唯一一处把「基线能力 id」映射回「被几个产品覆盖」
// 的地方，而这个映射的 key 极易写成产品名（`overview.overridden[product]`）。
// 那样写几乎必然是 undefined ⇒ 抽屉永远显示「被 0 个产品覆盖」——一个看上去
// 正常、实际是假陈述的数字。后端语义见 surface/pack.go:260-262（Overridden maps
// a baseline capability id to the products that override）与
// surface/packmerge.go:252（p.Overridden[id] = append(p.Overridden[id], product)）。
// 没有渲染级断言的话，把它改回产品名取数、或去掉 `?? []` 兜底，全套测试仍然全绿。
//
// 装置与 knowledge-page.test.cjs 同一套：vm 转译 + react-dom/server 静态渲染 +
// 真实 i18n 实例 + 最小挂载循环（useState 槽位 / useEffect 按 deps 提交）。两处
// 必须的替身，都只替换「浏览器/交互」相关行为，不替换被测逻辑：
//
//   1. `@/components/ui/sheet`：radix Dialog 走 Portal，Portal 在
//      renderToStaticMarkup 下**整棵子树不落文**（实测 `<Sheet open>` 输出空串），
//      所以抽屉内容在真实 Sheet 里无法断言。这里用记录式替身：记录 open/props
//      并透传 children——"关着时 open=false 且不渲染内容"这条正是靠它断言的。
//   2. `@/components/ui/tabs` 的 TabsContent：radix 只渲染选中分页，其余两页
//      （CVE 快照 / 覆盖与影响面）在静态渲染里根本不存在。替身让它渲染所有分页，
//      于是「三个分页内容」与「overview 是否真的传到了覆盖分页」都能断言。
//      Tabs / TabsList / TabsTrigger 仍用真实实现（role="tab" 等语义不变）。
//
// 语言纪律：i18n 实例是有状态的，每条用例都由 pinned() 显式钉住语言并在结束时
// 复位 zh-CN，不依赖上一条用例的残留状态。

const base = path.resolve(__dirname, "../../../../../..");
const req = createRequire(`${base}/package.json`);
const ts = req("typescript");
const React = req("react");
const { renderToStaticMarkup } = req("react-dom/server");
const { I18nextProvider } = req("react-i18next");

const cache = new Map();
const moduleStubs = new Map();
let detailReactShim = null;

// 记录式 Sheet 替身收集到的调用（每条用例开头清空）。
const sheetRecords = { roots: [], contents: [] };

// 抽屉自身的可写状态：槽位下标就是 pack-detail-sheet.tsx 里 useState 的声明顺序
// （0=detail、1=overview）。请求计数放在这里，供「不发请求 / 只请求一次」断言。
const detailState = {
  slots: [],
  cursor: 0,
  pending: [],
  committed: [],
  dirty: false,
  renders: 0,
  calls: { pack: 0, overview: 0 },
  api: {
    knowledgePack: () => Promise.reject(new Error("api stub not configured")),
    knowledgeOverview: () => Promise.resolve(null),
  },
};

// 与 screen-pages.test.cjs / knowledge-page.test.cjs 同一套转译装载。
function load(inputFile) {
  let file = path.resolve(inputFile);
  if (!path.extname(file) || !fs.existsSync(file))
    file = [".ts", ".tsx", ".json", "/index.ts", "/index.tsx"].map((x) => file + x).find(fs.existsSync) || file;
  if (file.endsWith(".css")) return {};
  if (cache.has(file)) return cache.get(file).exports;
  if (file.endsWith(".json")) return JSON.parse(fs.readFileSync(file, "utf8"));
  const mod = { exports: {} };
  cache.set(file, mod);
  const compiled = ts.transpileModule(fs.readFileSync(file, "utf8"), {
    fileName: file,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
      resolveJsonModule: true,
    },
  }).outputText;
  const custom = (id) =>
    id.endsWith(".css")
      ? {}
      : moduleStubs.has(id)
        ? moduleStubs.get(id)
        : id === "react" && detailReactShim && file.endsWith("/pack-detail-sheet.tsx")
          ? detailReactShim
          : id.startsWith("@/")
            ? load(`${base}/src/${id.slice(2)}`)
            : id.startsWith(".")
              ? load(path.resolve(path.dirname(file), id))
              : req(id);
  vm.runInThisContext(`(function(require,module,exports,__filename,__dirname){${compiled}\n})`, {
    filename: file,
  })(custom, mod, mod.exports, file, path.dirname(file));
  return mod.exports;
}

const assert = require("node:assert/strict");
const test = require("node:test");

const realTabs = load(`${base}/src/components/ui/tabs.tsx`);
const { createAppI18n } = load(`${base}/src/i18n/instance.ts`);

function sameDeps(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  return a.every((value, index) => Object.is(value, b[index]));
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const MAX_MOUNT_FRAMES = 8;

// ───────────────────────── 替身 + react 垫片 ─────────────────────────
function installSheetHarness() {
  moduleStubs.set("@/components/ui/sheet", {
    Sheet: (props) => {
      sheetRecords.roots.push(props);
      return props.children ?? null;
    },
    SheetContent: (props) => {
      sheetRecords.contents.push(props);
      return React.createElement("div", { "data-slot": "sheet-content", "data-side": props.side }, props.children);
    },
    SheetHeader: ({ children }) => React.createElement("div", { "data-slot": "sheet-header" }, children),
    SheetTitle: ({ children }) => React.createElement("h2", { "data-slot": "sheet-title" }, children),
    SheetDescription: ({ children }) => React.createElement("p", { "data-slot": "sheet-description" }, children),
    SheetFooter: ({ children }) => React.createElement("div", { "data-slot": "sheet-footer" }, children),
  });
  moduleStubs.set("@/components/ui/tabs", {
    Tabs: realTabs.Tabs,
    TabsList: realTabs.TabsList,
    TabsTrigger: realTabs.TabsTrigger,
    // 渲染所有分页（不仅是选中页），理由见文件头注释 2。
    TabsContent: (props) =>
      React.createElement("div", { "data-slot": "tabs-content", "data-value": props.value }, props.children),
  });
  detailReactShim = {
    ...React,
    useState(initial) {
      const index = detailState.cursor++;
      if (!(index in detailState.slots)) detailState.slots[index] = initial;
      return [
        detailState.slots[index],
        (next) => {
          detailState.slots[index] = typeof next === "function" ? next(detailState.slots[index]) : next;
          detailState.dirty = true;
        },
      ];
    },
    useEffect(effect, deps) {
      detailState.pending.push({ effect, deps });
    },
  };
  moduleStubs.set("@/lib/api", {
    api: {
      knowledgePack: (...args) => {
        detailState.calls.pack++;
        return detailState.api.knowledgePack(...args);
      },
      knowledgeOverview: (...args) => {
        detailState.calls.overview++;
        return detailState.api.knowledgeOverview(...args);
      },
    },
  });
}
installSheetHarness();

const { PackDetailSheet } = load(path.join(__dirname, "pack-detail-sheet.tsx"));

const i18n = createAppI18n();
const noop = () => undefined;

function visible(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/g, "")
    .replace(/<style[\s\S]*?<\/style>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

// i18n 实例有状态：本文件每条用例都经这里显式钉语言，并在结束时复位 zh-CN。
// 分页标题的可见文案（真实 TabsTrigger 渲染成 role="tab" 的按钮）。用真实标签序列
// 断言：既锁住「三个分页都在」，也锁住每条标题跟着语言走（CVE / CVEs 这种中英同形的
// 标题靠 >CVE< 之类子串是抓不住的，表格列头会出现同样的字）。
function tabLabels(html) {
  return [...html.matchAll(/role="tab"[^>]*>([^<]*)</g)].map((match) => match[1]);
}

async function pinned(language, body) {
  await i18n.changeLanguage(language);
  try {
    return await body();
  } finally {
    await i18n.changeLanguage("zh-CN");
  }
}
// ───────────────────────── fixture（后端真实字段）─────────────────────────
// 字段集与 web/src/lib/types.ts:2373-2390 一致：利用面只有 entry/name/surface/
// cves/severity_hint/product/source_file；CVE 条目为 cve/product/severity/surface/
// summary/playbook_entry/affected_versions。后端没有的字段这里也不造。

function entryFixture(patch = {}) {
  return {
    entry: "E-ALPHA",
    name: "SQL injection probe",
    surface: "jsonrpc",
    cves: ["CVE-2024-0001", "CVE-2024-0002"],
    severity_hint: "critical",
    product: "widget",
    source_file: "widget/playbook/alpha.yaml",
    ...patch,
  };
}
function vulnFixture(patch = {}) {
  return {
    cve: "CVE-2024-1111",
    product: "widget",
    severity: "high",
    surface: "jsonrpc",
    summary: "Unauthenticated command execution through jsonrpc",
    playbook_entry: "E-ALPHA",
    affected_versions: ["1.0.0", "1.1.0"],
    ...patch,
  };
}
function packFixture(patch = {}) {
  return {
    product: "widget",
    entries: [
      entryFixture(),
      entryFixture({
        entry: "E-BETA",
        name: "Broken access control",
        surface: "rest",
        cves: [],
        severity_hint: "",
        source_file: "widget/playbook/beta.yaml",
      }),
      entryFixture({
        entry: "E-GAMMA",
        name: "Path traversal",
        surface: "cli",
        cves: ["CVE-2024-0003"],
        severity_hint: "vendor-band-z",
        source_file: "widget/playbook/gamma.yaml",
      }),
    ],
    vulns: [
      vulnFixture(),
      vulnFixture({
        cve: "CVE-2024-2222",
        severity: "low",
        surface: "rest",
        summary: "Weak session cookie attributes",
        affected_versions: [],
      }),
    ],
    severity: { critical: 1, high: 1 },
    // overrides 是**该产品覆盖的基线能力 id 列表**（server/knowledge_packs.go:347-358，
    // 已按 id 升序）。"t.orphan" 故意不在 overview.overridden 里：无人覆盖的能力
    // 在 map 里没有 key ⇒ 必须兜底成 0，而不是崩。
    overrides: ["t.c1", "t.orphan"],
    issues: [],
    ...patch,
  };
}
// overridden 的每个值的 key 是**基线能力 id**，值是覆盖它的产品名列表。
function overviewFixture(overridden = { "t.c1": ["alpha", "beta"] }) {
  return { overridden };
}

// ───────────────────────── 挂载循环 ─────────────────────────
// 渲染一帧真实 PackDetailSheet。product 为 null 时 useState 仍会跑（组件先跑 hooks
// 再判空），所以「关着时一个请求都不发」这条能被真正覆盖。
function renderSheet(product) {
  detailState.cursor = 0;
  // 记录只保留**最后一帧**的调用：挂载循环会渲染多帧，累计会把同一棵树数成多棵。
  sheetRecords.roots = [];
  sheetRecords.contents = [];
  return renderToStaticMarkup(
    React.createElement(
      I18nextProvider,
      { i18n },
      React.createElement(PackDetailSheet, { product, onOpenChange: noop }),
    ),
  );
}

async function mountSheet(product, stubs = {}) {
  detailState.slots = [];
  detailState.cursor = 0;
  detailState.pending = [];
  detailState.committed = [];
  detailState.dirty = false;
  detailState.renders = 0;
  detailState.calls = { pack: 0, overview: 0 };
  detailState.api = {
    knowledgePack: stubs.pack ?? (() => Promise.resolve(packFixture())),
    knowledgeOverview: stubs.overview ?? (() => Promise.resolve(overviewFixture())),
  };

  let html = renderSheet(product);
  detailState.renders++;
  detailState.committed = detailState.pending;
  detailState.pending = [];
  for (const entry of detailState.committed) entry.cleanup = entry.effect();

  let frame = 0;
  for (; frame < MAX_MOUNT_FRAMES; frame++) {
    await sleep(0);
    if (!detailState.dirty) break;
    detailState.dirty = false;
    html = renderSheet(product);
    detailState.renders++;
    const next = detailState.pending;
    detailState.pending = [];
    for (let i = 0; i < next.length; i++) {
      const previous = detailState.committed[i];
      if (previous && sameDeps(previous.deps, next[i].deps)) {
        next[i].cleanup = previous.cleanup;
        continue;
      }
      if (previous?.cleanup) previous.cleanup();
      next[i].cleanup = next[i].effect();
    }
    detailState.committed = next;
  }
  for (const entry of detailState.committed) {
    if (entry?.cleanup) entry.cleanup();
  }
  if (detailState.dirty) {
    throw new Error(
      `mountSheet exceeded ${MAX_MOUNT_FRAMES} frames without reaching a stable state ` +
        `(renders=${detailState.renders}); this usually means an unconditional setState in an effect`,
    );
  }
  return html;
}

// 分页替身会渲染所有分页，按 data-value 取某个分页的正文。
function paneText(html, value) {
  const marker = `<div data-slot="tabs-content" data-value="${value}">`;
  const start = html.indexOf(marker);
  assert.notEqual(start, -1, `the drawer must render the "${value}" pane`);
  const rest = html.slice(start + marker.length);
  const end = rest.indexOf('<div data-slot="tabs-content"');
  return visible(end === -1 ? rest : rest.slice(0, end));
}

// ───────────────────────── 用例 ─────────────────────────

test("closing the drawer renders a closed sheet and fires no request", async () => {
  await pinned("en", async () => {
    const html = await mountSheet(null);
    assert.equal(detailState.calls.pack, 0, "a closed drawer must not request the product detail");
    assert.equal(detailState.calls.overview, 0, "a closed drawer must not request the overview either");
    assert.equal(sheetRecords.roots.length, 1, "the drawer renders exactly one Sheet root");
    assert.equal(sheetRecords.roots[0].open, false, "product=null must render <Sheet open={false}>");
    assert.equal(sheetRecords.contents.length, 0, "a closed sheet must not render its content subtree");
    assert.equal(visible(html), "", "a closed drawer renders no text");
  });
});

test("opening the drawer titles it with the product and fetches pack plus overview once", async () => {
  await pinned("en", async () => {
    const html = await mountSheet("widget");
    assert.equal(sheetRecords.roots.length, 1);
    assert.equal(sheetRecords.roots[0].open, true, "a selected product must open the sheet");
    assert.equal(sheetRecords.contents.length, 1, "an open sheet renders exactly one content subtree");
    assert.equal(detailState.calls.pack, 1, "the pack endpoint is requested exactly once per product");
    assert.equal(detailState.calls.overview, 1, "the overview is requested exactly once per product");
    const text = visible(html);
    assert.ok(text.includes("widget"), `the sheet title carries the product name; got: ${text}`);
    assert.ok(
      text.includes("Exploit surfaces, capability vocabulary and CVE snapshots"),
      `the sheet description is localised; got: ${text}`,
    );
    // 挂载必须收敛：状态一直不稳定会撞上限抛错（见 mountSheet）。
    assert.ok(detailState.renders <= MAX_MOUNT_FRAMES);
  });
});

test("the drawer shows a spinner while the detail is loading", async () => {
  await pinned("en", async () => {
    const html = await mountSheet("widget", { pack: () => new Promise(() => undefined) });
    assert.match(html, /data-slot="spinner"/, "a pending detail request must render the Spinner");
    assert.ok(
      visible(html).includes("Loading the knowledge pack"),
      `the loading label stays wired to the real key; got: ${visible(html)}`,
    );
    assert.equal(sheetRecords.contents.length, 1);
  });
});

test("a failed detail request renders a destructive alert carrying the backend message", async () => {
  await pinned("en", async () => {
    const html = await mountSheet("widget", { pack: () => Promise.reject(new Error("boom-500")) });
    assert.match(html, /data-slot="alert"/, "a failed request must render an Alert");
    assert.ok(html.includes("destructive"), `the alert must use the destructive variant; got: ${html.slice(0, 400)}`);
    const text = visible(html);
    assert.ok(
      text.includes("Could not load the product detail: boom-500"),
      `loadFailed must interpolate the backend message; got: ${text}`,
    );
    assert.notEqual(text.includes("SQL injection probe"), true, "a failed request must not render stale entries");
  });
});

test("the entries pane renders every backend field of an exploit surface", async () => {
  await pinned("en", async () => {
    const html = await mountSheet("widget");
    const text = paneText(html, "entries");
    assert.ok(text.includes("SQL injection probe"), `entry name; got: ${text}`);
    assert.ok(text.includes("Broken access control"), "every entry renders, not just the first");
    assert.ok(text.includes("Path traversal"));
    assert.ok(text.includes("Critical"), "severity_hint is localised onto its label");
    assert.ok(text.includes("Unrated"), "an empty severity_hint falls back to the unknown label");
    assert.ok(text.includes("vendor-band-z"), "an unmapped severity_hint passes through verbatim");
    assert.ok(text.includes("jsonrpc"), "surface renders");
    assert.ok(text.includes("CVE-2024-0001"), "cves list renders");
    assert.ok(text.includes("CVE-2024-0002"));
    assert.ok(text.includes("widget/playbook/alpha.yaml"), "source_file renders");
    assert.ok(text.includes("widget/playbook/gamma.yaml"));
    // 概览小卡：利用面数 / CVE 快照数，都来自后端返回的数组长度。
    assert.match(visible(html), /Surfaces\s*3/, "the surface count comes from pack.entries.length");
    assert.match(visible(html), /CVEs\s*2/, "the CVE count comes from pack.vulns.length");
    // 三个分页的触发器都在（radix 真实实现）。
    assert.equal((html.match(/role="tab"/g) || []).length, 3, "the drawer exposes exactly three tabs");
    assert.ok(visible(html).includes("Overrides and impact"), "the third tab label is localised");
  });
});

test("the CVE pane renders severity, surface, summary and affected versions", async () => {
  await pinned("en", async () => {
    const html = await mountSheet("widget");
    const text = paneText(html, "vulns");
    assert.ok(text.includes("CVE-2024-1111"), `cve column; got: ${text}`);
    assert.ok(text.includes("CVE-2024-2222"), "every snapshot renders");
    assert.ok(text.includes("High"), "severity is localised onto its label");
    assert.ok(text.includes("Low"));
    assert.ok(text.includes("Unauthenticated command execution through jsonrpc"), "summary renders");
    assert.ok(text.includes("Weak session cookie attributes"));
    assert.ok(text.includes("1.0.0"), "affected versions render when the backend provides them");
    assert.ok(text.includes("1.1.0"));
    assert.ok(text.includes("—"), "an empty affected_versions list renders an explicit placeholder");
    assert.ok(text.includes("Affected versions"), "the versions column is labelled");
  });
});

test("the overrides pane counts covering products by baseline capability id", async () => {
  await pinned("en", async () => {
    const html = await mountSheet("widget", {
      pack: () => Promise.resolve(packFixture()),
      overview: () => Promise.resolve(overviewFixture({ "t.c1": ["alpha", "beta"] })),
    });
    const text = paneText(html, "overrides");
    assert.ok(text.includes("t.c1"), `the overridden baseline capability id is listed; got: ${text}`);
    assert.ok(text.includes("t.orphan"), "a capability without coverers is still listed");
    // ⚠️ 核心断言：count 来自 overview.overridden[<能力 id>]，不是 [<产品名>]。
    // 用产品名 "widget" 取数会拿到 undefined ⇒ 恒 0 ⇒ 下面两条都会红。
    assert.ok(
      text.includes("Overridden by 2 products"),
      `the covering products are looked up by baseline capability id; got: ${text}`,
    );
    assert.ok(
      text.includes("Overridden by 0 products"),
      `a capability missing from overview.overridden degrades to 0 instead of crashing; got: ${text}`,
    );
    assert.equal(text.includes("Overridden by 1 products"), false, "counts must agree with the fixture");
  });
});

test("the drawer states no override count when the overview is unavailable", async () => {
  await pinned("en", async () => {
    const html = await mountSheet("widget", { overview: () => Promise.resolve(null) });
    const text = paneText(html, "overrides");
    assert.ok(text.includes("t.c1"), `the capability ids still render without an overview; got: ${text}`);
    // overview 取不到时不许编一个「被 0 个产品覆盖」——那是假陈述。
    assert.equal(
      text.includes("Overridden by"),
      false,
      `no override count may be invented without an overview; got: ${text}`,
    );
  });
});

test("every pane states its own empty case instead of rendering nothing", async () => {
  await pinned("en", async () => {
    const html = await mountSheet("widget", {
      pack: () => Promise.resolve(packFixture({ entries: [], vulns: [], overrides: [] })),
    });
    assert.ok(
      paneText(html, "entries").includes("This product has no exploit surfaces yet."),
      "the entries pane states its empty case",
    );
    assert.ok(paneText(html, "vulns").includes("No CVE snapshots yet."), "the CVE pane states its empty case");
    assert.ok(
      paneText(html, "overrides").includes("This product overrides no baseline capability."),
      "the overrides pane states its empty case",
    );
    assert.match(visible(html), /Surfaces\s*0/, "the surface count follows the empty pack");
  });
});

test("an empty severity dictionary reuses the shared severity summary", async () => {
  await pinned("en", async () => {
    const html = await mountSheet("widget", { pack: () => Promise.resolve(packFixture({ severity: {} })) });
    assert.ok(
      visible(html).includes("No exploit surfaces yet, so there is no severity to count."),
      `pack.severity ?? {} keeps SeverityBar on its empty branch; got: ${visible(html)}`,
    );
  });
});

test("every product detail label follows the pinned language", async () => {
  // 显式钉 zh-CN 断言中文：不许依赖前一条用例残留的语言状态。
  await pinned("zh-CN", async () => {
    const html = await mountSheet("widget");
    const text = visible(html);
    assert.ok(text.includes("利用面数"), `zh label for the surface count; got: ${text}`);
    assert.ok(text.includes("覆盖与影响面"), "zh label for the third tab");
    assert.ok(text.includes("严重"), "zh label for the critical severity hint");
    assert.ok(text.includes("被 2 个产品覆盖"), `zh override count wording; got: ${paneText(html, "overrides")}`);
    assert.ok(text.includes("受影响版本"), "zh label for the versions column");
    // CVE 分页标题中英同形（CVE / CVEs），子串抓不住（列头也是 CVE），锁整条标签序列。
    assert.deepEqual(tabLabels(html), ["利用面", "CVE", "覆盖与影响面"], "zh tab labels");
    assert.equal(text.includes("Overridden by 2 products"), false, "no English may leak into the zh render");
  });
  await pinned("en", async () => {
    const html = await mountSheet("widget");
    const text = visible(html);
    assert.ok(text.includes("Surfaces"), `en label for the surface count; got: ${text}`);
    assert.ok(text.includes("Overrides and impact"), "en label for the third tab");
    assert.deepEqual(tabLabels(html), ["Surfaces", "CVEs", "Overrides and impact"], "en tab labels");
    assert.equal(text.includes("利用面数"), false, "no Chinese may leak into the en render");
  });
});
