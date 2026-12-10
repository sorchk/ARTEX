const fs = require("node:fs"),
  path = require("node:path"),
  vm = require("node:vm"),
  { createRequire } = require("node:module");

// 本文件是实战度量区（metrics-panel.tsx）的**渲染级**回归网。
//
// 为什么必须存在：度区块里有一类「看上去正常、其实是假陈述」的渲染，
// 全部是「删掉一个分支也全绿」的高危点：
//
//   1. 对比数据取不到时静默画 0 行 —— `total_missed_signals = 0` 会被读成
//      「没有漏判」这个**结论**，而真相是「这次没取到」。两句完全不同的话。
//   2. 漏判候选单元格无条件标红 / 永远不标红 —— 前者把「0 漏判」也做成告警，
//      后者把真正的缺口埋了。
//   3. 「带缺口生成知识包」按钮恒显示 / 恒不显示 —— 前者在没缺口时诱导用户重复
//      生成，后者让缺口无法一键补。
//   4. 度量全 0 时画一张全是 0 的表 —— 表格一行 0 读起来像「度量过、结果都是 0」，
//      而真相是「一次都没度量过」。
//
// 装置与 knowledge-page.test.cjs / pack-detail-sheet.test.cjs 同一套：vm 转译 +
// react-dom/server 静态渲染 + 真实 i18n 实例 + 最小挂载循环（useState 槽位 /
// useEffect 按 deps 提交）。只替换两处「非被测逻辑」：
//
//   - `@/lib/api`：对比数据是**本组件自己取**的（`api.knowledgeComparison()`），
//     用例需要控制它的成功/失败/永挂起；
//   - `react`：垫片接管 useState/useEffect，才能把「取数 settle 后的那一帧」渲染出来
//     （renderToStaticMarkup 本身不跑 effect）。
//
// 语言纪律：i18n 实例有状态，每条用例都显式 await useLanguage(...) 摆正，
// 并在结束时复位 zh-CN，不依赖上一条用例的残留。

const base = path.resolve(__dirname, "../../../../../..");
const req = createRequire(`${base}/package.json`);
const ts = req("typescript");
const React = req("react");
const { renderToStaticMarkup } = req("react-dom/server");
const { I18nextProvider } = req("react-i18next");

const cache = new Map();
const moduleStubs = new Map();
let panelReactShim = null;

// 记录式 jsx 运行时：按钮的 onClick 只能从元素 props 上拿到（静态渲染后 HTML 里
// 只剩类名与文案）。只记组件元素，宿主元素（div/svg）对断言没用。
const jsxRuntime = req("react/jsx-runtime");
const jsxLog = [];
let jsxRecording = false;
function recordElement(type, props) {
  if (jsxRecording && typeof type === "function") jsxLog.push({ type, props: props ?? {} });
}
moduleStubs.set("react/jsx-runtime", {
  ...jsxRuntime,
  jsx(type, props, key) {
    recordElement(type, props);
    return jsxRuntime.jsx(type, props, key);
  },
  jsxs(type, props, key) {
    recordElement(type, props);
    return jsxRuntime.jsxs(type, props, key);
  },
});

// 组件自身的可写状态：槽位下标 = metrics-panel.tsx 里 useState 的声明顺序（0=comparison）。
// 请求计数与 API 桩都放这里，用例开头重置。
const panelState = {
  slots: [],
  cursor: 0,
  pending: [],
  committed: [],
  dirty: false,
  renders: 0,
  calls: { comparison: 0 },
  api: { knowledgeComparison: () => Promise.resolve(null) },
  fillGap: [],
};

// 与其它知识包测试同一套转译装载。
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
  const custom = (id) => {
    if (id.endsWith(".css")) return {};
    if (moduleStubs.has(id)) return moduleStubs.get(id);
    if (id === "react" && panelReactShim && file.endsWith("/metrics-panel.tsx")) return panelReactShim;
    if (id.startsWith("@/")) return load(`${base}/src/${id.slice(2)}`);
    if (id.startsWith(".")) return load(path.resolve(path.dirname(file), id));
    return req(id);
  };
  vm.runInThisContext(`(function(require,module,exports,__filename,__dirname){${compiled}\n})`, {
    filename: file,
  })(custom, mod, mod.exports, file, path.dirname(file));
  return mod.exports;
}

const assert = require("node:assert/strict");
const test = require("node:test");

// react 垫片：useState 落槽位、useEffect 收集起来由挂载循环提交。
panelReactShim = {
  ...React,
  useState(initial) {
    const index = panelState.cursor++;
    if (!(index in panelState.slots)) panelState.slots[index] = initial;
    return [
      panelState.slots[index],
      (next) => {
        const value = typeof next === "function" ? next(panelState.slots[index]) : next;
        if (!Object.is(value, panelState.slots[index])) {
          panelState.slots[index] = value;
          panelState.dirty = true;
        }
      },
    ];
  },
  useEffect(effect, deps) {
    panelState.pending.push({ effect, deps });
  },
};

moduleStubs.set("@/lib/api", {
  api: {
    knowledgeComparison: (...args) => {
      panelState.calls.comparison += 1;
      return panelState.api.knowledgeComparison(...args);
    },
  },
});

const { createAppI18n } = load(`${base}/src/i18n/instance.ts`);
const { MetricsPanel } = load(path.join(__dirname, "metrics-panel.tsx"));
const { Button } = load(`${base}/src/components/ui/button.tsx`);

const i18n = createAppI18n();

async function useLanguage(language) {
  await i18n.changeLanguage(language);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function sameDeps(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  return a.every((value, index) => Object.is(value, b[index]));
}
// 帧数上限：健康路径 2 帧（首帧 + 对比数据 settle 后一帧）。超了说明状态稳定不下来，
// 显式抛错（静默 return 会把「无限重渲染」吞掉）。
const MAX_MOUNT_FRAMES = 8;

function renderPanel(props) {
  panelState.cursor = 0;
  return renderToStaticMarkup(React.createElement(I18nextProvider, { i18n }, React.createElement(MetricsPanel, props)));
}

function commitPanelFrame(props) {
  const html = renderPanel(props);
  panelState.renders++;
  const next = panelState.pending;
  panelState.pending = [];
  for (let i = 0; i < next.length; i++) {
    const previous = panelState.committed[i];
    if (previous && sameDeps(previous.deps, next[i].deps)) {
      next[i].cleanup = previous.cleanup;
      continue;
    }
    if (previous?.cleanup) previous.cleanup();
    next[i].cleanup = next[i].effect();
  }
  panelState.committed = next;
  return html;
}

async function drainPanelFrames(props, first) {
  let html = first;
  for (let frame = 0; frame < MAX_MOUNT_FRAMES; frame++) {
    await sleep(0);
    if (!panelState.dirty) break;
    panelState.dirty = false;
    html = commitPanelFrame(props);
  }
  if (panelState.dirty) {
    throw new Error(
      `mountPanel exceeded ${MAX_MOUNT_FRAMES} frames without reaching a stable state (renders=${panelState.renders})`,
    );
  }
  return html;
}

function unmountPanel() {
  for (const entry of panelState.committed) {
    if (entry?.cleanup) entry.cleanup();
  }
  panelState.committed = [];
  panelState.pending = [];
}

// 挂上、跑到稳定、再卸掉。所有用例都是「一次挂载 + 若干断言」，不需要同一实例
// 改 props（度区块的对比数据与挂载同寿）。
async function mountPanel(props, options = {}) {
  panelState.slots = [];
  panelState.pending = [];
  panelState.committed = [];
  panelState.dirty = false;
  panelState.renders = 0;
  jsxLog.length = 0;
  jsxRecording = options.record === true;
  try {
    const first = commitPanelFrame(props);
    return await drainPanelFrames(props, first);
  } finally {
    jsxRecording = false;
    unmountPanel();
  }
}

// 让「点按钮」这条链路可断言：onFillGap 的实参按调用顺序记下来。
function collectFillGap() {
  panelState.fillGap = [];
  return (product) => panelState.fillGap.push(product);
}

// ───────────────────────── HTML 解析小工具 ─────────────────────────
function visible(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/g, "")
    .replace(/<style[\s\S]*?<\/style>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}
function unescapeHtml(text) {
  return text
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}
// 按 <table> 切段：本组件最多两张表，顺序固定为 窗口表 → 对比表。
function tables(html) {
  return [...html.matchAll(/<table[^>]*>([\s\S]*?)<\/table>/g)].map((match) => match[1]);
}
function rowsOf(tableHtml) {
  return [...tableHtml.matchAll(/<tr[^>]*>([\s\S]*?)<\/tr>/g)].map((match) => match[1]);
}
// 单元格：tag（t h / t d）+ 属性串（断言类名用）+ 文本。
function cellsOf(rowHtml) {
  return [...rowHtml.matchAll(/<t([hd])([^>]*)>([\s\S]*?)<\/t\1>/g)].map((match) => ({
    tag: match[1],
    attrs: match[2],
    text: unescapeHtml(visible(match[3])),
  }));
}
function gridOf(tableHtml) {
  return rowsOf(tableHtml).map((row) => cellsOf(row).map((cell) => cell.text));
}
function columnIndex(header, label) {
  const index = header.indexOf(label);
  assert.notEqual(index, -1, `column ${label} must exist in ${header.join(" | ")}`);
  return index;
}

// ───────────────────────── 夹具 ─────────────────────────
// 两个窗口给**互不相同**的数：行与列对调都会被直接抓到。
// 7 天窗口的 avg_parked 故意写成 float64 的脏值（1.5000000000000002），
// 用来钉住「保留 2 位并去掉尾随 0」这条格式化规则。
function windowFixture(overrides = {}) {
  return {
    tasks: 12,
    rounds: 40,
    avg_armed: 3.5,
    avg_parked: 1.5000000000000002,
    avg_na: 2.25,
    missed_signals: 0,
    orphan_grants: 4,
    revoked_grants: 7,
    ...overrides,
  };
}
function metricsFixture(week7 = {}, week30 = {}) {
  return {
    window_7d: windowFixture(week7),
    window_30d: windowFixture({
      tasks: 21,
      rounds: 99,
      avg_armed: 0.5,
      avg_parked: 2,
      avg_na: 0,
      missed_signals: 3,
      orphan_grants: 1,
      revoked_grants: 0,
      ...week30,
    }),
  };
}
function comparisonFixture() {
  return {
    enabled: {
      tasks: 30,
      rounds: 300,
      avg_armed: 2.5,
      avg_parked: 1,
      avg_na: 0,
      avg_version_unknown_ratio: 0.1,
      avg_findings: 1.25,
      avg_confirmed_findings: 0.75,
      total_missed_signals: 5,
      total_orphan_grants: 0,
    },
    disabled: {
      tasks: 28,
      rounds: 280,
      avg_armed: 1.75,
      avg_parked: 0,
      avg_na: 1,
      avg_version_unknown_ratio: 0.2,
      avg_findings: 0.5,
      avg_confirmed_findings: 0.25,
      total_missed_signals: 12,
      total_orphan_grants: 3,
    },
  };
}
function apiError(status, message) {
  return Object.assign(new Error(message), { status });
}

test("the window table maps each window and each metric to its own cell", async () => {
  await useLanguage("en");
  panelState.calls = { comparison: 0 };
  panelState.api = { knowledgeComparison: () => Promise.resolve(comparisonFixture()) };

  const html = await mountPanel({ metrics: metricsFixture(), onFillGap: collectFillGap() });
  const all = tables(html);
  assert.equal(all.length, 2, "the panel renders the window table and the comparison table");

  const grid = gridOf(all[0]);
  // 9 列：行标签（窗口）+ 8 个指标。
  assert.deepEqual(
    grid.map((row) => row.length),
    [9, 9, 9],
    grid.map((row) => row.join(" | ")).join("\n"),
  );
  assert.deepEqual(
    grid.map((row) => row[0]),
    ["", "Last 7 days", "Last 30 days"],
  );
  assert.deepEqual(grid[0].slice(1), [
    "Enabled tasks",
    "Rounds",
    "Avg armed",
    "Avg parked",
    "Avg n/a",
    "Missed signals",
    "Orphan grants",
    "Revoked grants",
  ]);

  // R31 同型：行 × 列必须**逐格**对上，不只是「页面上出现过这些数字」。
  assert.deepEqual(grid[1].slice(1), ["12", "40", "3.5", "1.5", "2.25", "0", "4", "7"]);
  assert.deepEqual(grid[2].slice(1), ["21", "99", "0.5", "2", "0", "3", "1", "0"]);
  await useLanguage("zh-CN");
});

test("only the missed-signal cell of a window with gaps is red", async () => {
  await useLanguage("en");
  panelState.api = { knowledgeComparison: () => Promise.resolve(comparisonFixture()) };

  const html = await mountPanel({ metrics: metricsFixture(), onFillGap: collectFillGap() });
  const table = tables(html)[0];
  const rows = rowsOf(table);
  const header = cellsOf(rows[0]).map((cell) => cell.text);
  const missed = columnIndex(header, "Missed signals");
  const orphan = columnIndex(header, "Orphan grants");

  // 7 天窗口漏判 0 ⇒ 不红；30 天窗口漏判 3 ⇒ 红。两个方向都在这里钉住：
  // 无条件标红会让第一条断言红，永不标红会让第二条断言红。
  assert.doesNotMatch(cellsOf(rows[1])[missed].attrs, /text-rose-600/, cellsOf(rows[1])[missed].attrs);
  assert.match(cellsOf(rows[2])[missed].attrs, /text-rose-600/, cellsOf(rows[2])[missed].attrs);

  // 过授候选（orphan_grants = 4）> 0 也**不该**红：只有漏判是告警口径。
  assert.equal(cellsOf(rows[1])[orphan].text, "4");
  assert.doesNotMatch(cellsOf(rows[1])[orphan].attrs, /text-rose-600/, cellsOf(rows[1])[orphan].attrs);
  // 其余格子的类名保持中性的右对齐数字格式（标红是例外，不是默认）。
  assert.match(cellsOf(rows[1])[missed].attrs, /text-right/, cellsOf(rows[1])[missed].attrs);
  await useLanguage("zh-CN");
});

test("the comparison table renders one row per group and five metric columns", async () => {
  await useLanguage("en");
  panelState.calls = { comparison: 0 };
  panelState.api = { knowledgeComparison: () => Promise.resolve(comparisonFixture()) };

  const html = await mountPanel({ metrics: metricsFixture(), onFillGap: collectFillGap() });
  assert.equal(panelState.calls.comparison, 1, "the panel fetches the comparison exactly once per mount");
  assert.match(visible(html), /Enabled vs disabled \(all tasks\)/, "the comparison block has its own title");

  const grid = gridOf(tables(html)[1]);
  assert.deepEqual(
    grid.map((row) => row.length),
    [6, 6, 6],
    grid.map((row) => row.join(" | ")).join("\n"),
  );
  assert.deepEqual(grid[0].slice(1), ["Enabled tasks", "Avg armed", "Avg findings", "Missed signals", "Orphan grants"]);
  assert.deepEqual(
    grid.map((row) => row[0]),
    ["", "Pack enabled", "Pack disabled"],
  );
  // 「平均漏洞数」取 avg_findings（不是 avg_confirmed_findings）：两行分别是 1.25 / 0.5。
  assert.deepEqual(grid[1].slice(1), ["30", "2.5", "1.25", "5", "0"]);
  assert.deepEqual(grid[2].slice(1), ["28", "1.75", "0.5", "12", "3"]);
  await useLanguage("zh-CN");
});

test("a failed comparison request says so instead of rendering zeros", async () => {
  await useLanguage("en");
  panelState.api = { knowledgeComparison: () => Promise.reject(apiError(500, "comparison exploded")) };

  const html = await mountPanel({ metrics: metricsFixture(), onFillGap: collectFillGap() });
  const text = visible(html);

  // 服务端原文要透出来（localizedError 对无 code 的 Error 取 message）。
  assert.match(text, /Could not load the comparison: comparison exploded/, text);
  // 且这条提示是红的：静默显示等于把失败说成「没有漏判」。
  assert.match(html, /<div class="text-rose-600 text-xs">/, html);
  // 关键反向断言：失败时**不许**出现对比表（否则就是画了一串 0 / 空串）。
  assert.equal(tables(html).length, 1, "only the window table may remain when the comparison fails");
  assert.doesNotMatch(text, /Pack enabled/, "a failed comparison must not render its rows");
  assert.doesNotMatch(text, /Pack disabled/, "a failed comparison must not render its rows");
  await useLanguage("zh-CN");
});

test("the comparison shows a placeholder while it is still loading, never zeros", async () => {
  await useLanguage("en");
  // 永不落定的 promise：稳定后停在 loading 分支。
  panelState.api = { knowledgeComparison: () => new Promise(() => undefined) };

  const html = await mountPanel({ metrics: metricsFixture(), onFillGap: collectFillGap() });
  assert.match(html, /data-slot="spinner"/, "the loading branch renders the spinner placeholder");
  assert.equal(tables(html).length, 1, "no comparison table while loading");
  assert.doesNotMatch(visible(html), /Pack enabled/, "loading must not be rendered as a zero row");
  await useLanguage("zh-CN");
});

test("the fill-gap button only exists when a window has missed signals", async () => {
  await useLanguage("en");
  panelState.api = { knowledgeComparison: () => Promise.resolve(comparisonFixture()) };
  const onFillGap = collectFillGap();

  // ① 无缺口（两个窗口漏判都是 0）⇒ 不渲染按钮。
  const noGap = await mountPanel({
    metrics: metricsFixture({ missed_signals: 0 }, { missed_signals: 0 }),
    onFillGap,
  });
  assert.doesNotMatch(visible(noGap), /Generate from the gaps/, "no gap means no fill-gap button");
  assert.deepEqual(panelState.fillGap, [], "no gap means no callback can fire");

  // ② 有缺口 ⇒ 按钮出现，点下去以**空串**回调（产品名留给用户在弹窗里填）。
  const withGap = await mountPanel(
    { metrics: metricsFixture({ missed_signals: 0 }, { missed_signals: 2 }), onFillGap },
    { record: true },
  );
  assert.match(visible(withGap), /Generate from the gaps/);
  // 只该有一个入口：挂载过程会渲染两帧（loading → ready），所以按**最终 HTML**数次数，
  // 元素日志只用来拿 onClick。
  assert.equal(
    withGap.split("Generate from the gaps").length - 1,
    1,
    "exactly one fill-gap entry point in the final markup",
  );
  const buttons = jsxLog.filter(
    (element) => element.type === Button && element.props.children === "Generate from the gaps",
  );
  assert.ok(buttons.length > 0, "the fill-gap button must be a real Button element");
  buttons.at(-1).props.onClick();
  assert.deepEqual(panelState.fillGap, [""], "clicking passes an empty product so the dialog asks for one");
  await useLanguage("zh-CN");
});

test("an all-zero metrics object renders the empty message and no tables at all", async () => {
  await useLanguage("en");
  panelState.api = { knowledgeComparison: () => Promise.resolve(comparisonFixture()) };

  const html = await mountPanel({
    metrics: metricsFixture(
      {
        tasks: 0,
        rounds: 0,
        missed_signals: 0,
        orphan_grants: 0,
        revoked_grants: 0,
        avg_armed: 0,
        avg_parked: 0,
        avg_na: 0,
      },
      {
        tasks: 0,
        rounds: 0,
        missed_signals: 0,
        orphan_grants: 0,
        revoked_grants: 0,
        avg_armed: 0,
        avg_parked: 0,
        avg_na: 0,
      },
    ),
    onFillGap: collectFillGap(),
  });
  const text = visible(html);
  assert.match(text, /No measurements yet/, text);
  // 「只显示一句空态」：不画表头、不画一行 0（0 行会被读成「度量过、结果都是 0」）。
  assert.equal(tables(html).length, 0, "the empty state renders no table");
  assert.doesNotMatch(text, /Enabled tasks/, "the empty state renders no column headers");
  assert.doesNotMatch(text, /Enabled vs disabled/, "the empty state renders no comparison block");
  assert.doesNotMatch(text, /Generate from the gaps/, "the empty state renders no fill-gap button");
  await useLanguage("zh-CN");
});

test("the panel renders Chinese labels under zh-CN", async () => {
  await useLanguage("zh-CN");
  panelState.api = { knowledgeComparison: () => Promise.resolve(comparisonFixture()) };

  const html = await mountPanel({ metrics: metricsFixture(), onFillGap: collectFillGap() });
  const text = visible(html);
  assert.match(text, /实战度量/, text);
  assert.match(text, /近 7 天/);
  assert.match(text, /近 30 天/);
  assert.match(text, /漏判候选/);
  assert.match(text, /开启 vs 关闭（全部任务）/);
  assert.match(text, /开启知识包/);
  assert.match(text, /关闭知识包/);
  // 中文界面同样要有「带缺口」入口（漏判 > 0 的窗口存在）。
  assert.match(text, /带缺口生成知识包/);
  await useLanguage("zh-CN");
});
