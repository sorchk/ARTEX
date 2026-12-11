const fs = require("node:fs"),
  path = require("node:path"),
  vm = require("node:vm"),
  { createRequire } = require("node:module");

// 本文件是知识包页的**渲染级**回归网。
//
// 为什么必须存在：page.tsx 的 loading 初值是 true，而 screen-pages.test.cjs 用的
// renderToStaticMarkup 不跑 useEffect，所以整页在既有测试里只会渲染出标题 + Spinner。
// 统计卡、空态、未安装分支、加载失败分支、语言切换后的错误文案——全部零覆盖。
// R25（catch 时固化文案 / 文案反判未安装）与 R26（空态判定用 products_loaded）
// 这两条评审判过的语义修复因此没有任何回归网：改回去也全绿。
//
// 驱动方式：brief 推荐方案 A——把 page.tsx 的展示部分抽成 KnowledgeView({overview,
// loading, error, onRetry})，测试直接用 props 驱动。这里不注入 useState、不伪造
// fetch，渲染的就是线上那个组件。

const base = path.resolve(__dirname, "../../../../../..");
const req = createRequire(`${base}/package.json`);
const ts = req("typescript");
const React = req("react");
const { renderToStaticMarkup } = req("react-dom/server");
const { I18nextProvider } = req("react-i18next");

const cache = new Map();

// 模块级替身 / 垫片（见下方「驱动真实 page.tsx」一节）。放在 loader 外面，
// 是因为 loader 有模块缓存：page.tsx 只会被装载一次，垫片必须是**稳定引用**，
// 由各用例重置内部状态。
const moduleStubs = new Map();
let pageReactShim = null;

// ───────────────── M-1：记录 page.tsx 创建的 JSX 元素 ─────────────────
//
// 缺口：page.tsx 的两条接线（`onOpen={setDetailProduct}`、`<PackDetailSheet .../>`）
// 在上一轮**零覆盖**——把 onOpen 改成 noop、或把抽屉整行删掉，40 条用例全绿。
// 静态渲染出来的 HTML 里这两样东西都不落字（抽屉走 Portal，本来就是空串），
// 所以只能记「元素 + props」：React 19 的 JSX 走 react/jsx-runtime，垫一层
// 只做记录、原样透传的运行时，被测组件（含 PackTable / PackDetailSheet）仍是真实实现。
const jsxRuntime = req("react/jsx-runtime");
const jsxLog = [];
let jsxRecording = false;
// 只记组件元素（type 是函数）：宿主元素（div 等）对这几条断言没用，记下来只是噪音。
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

// 抽屉自己的 react 垫片 + 状态：用来在**页面把 product 交给抽屉之后**真跑一次抽屉的
// useEffect，从而断言「抽屉为这个产品请求了一次知识包」（不只是 props 传对了）。
const drawerState = {
  slots: [],
  cursor: 0,
  pending: [],
  committed: [],
  dirty: false,
  renders: 0,
  // 实例计数：updateDrawer 不许重挂，用例靠它证明「同一个抽屉实例只换 props」。
  mounts: 0,
  calls: { pack: 0, overview: 0 },
  api: {
    knowledgePack: () => Promise.resolve(null),
    knowledgeOverview: () => Promise.resolve(null),
  },
};
let drawerReactShim = null;
// mountDrawer 期间为 true：区分「抽屉请求概览」与「页面请求概览」。
// 用模块级 let 而不是 drawerState 上的字面量属性：属性会被推断成 never-truthy，
// biome 的 noUnnecessaryConditions 会误报（那是给可变状态用的，不是常量）。
let drawerMounting = false;

const pageState = {
  slots: [],
  cursor: 0,
  loadCallback: null,
  // 页面并行请求概览与产品列表（Task 3），两个都要有默认桩，否则未配置的用例会在
  // 渲染期抛 "is not a function"，而不是走到它真正想断言的分支。
  api: {
    knowledgeOverview: () => Promise.reject(new Error("api stub not configured")),
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
  },
  // mode: "manual" = 老用法（测试显式调 loadCallback，useEffect 不执行）；
  //       "mount"  = 新用法（useEffect 真实执行，由 mountPage 驱动挂载循环）。
  mode: "manual",
  // useCallback 的引用缓存（按声明下标）：deps 不变时必须返回同一个引用，否则
  // useEffect(..., [load]) 会每帧重跑，自动取数的调用次数就不对了。
  callbacks: [],
  callbackCursor: 0,
  // mount 模式下的一次渲染收集到的 effects，以及上一次提交（用于 deps 比较 + cleanup）。
  pending: [],
  committed: [],
  dirty: false,
  renders: 0,
};

// 与 screen-pages.test.cjs 同一套转译装载：`@/` → src/，相对路径递归，
// .css 视为空模块（Node 里没有样式解析器），其余交给真实 node_modules。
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
  // 分支写成 if 链：每加一个垫片就多一层嵌套三元，读不动也过不了 biome 的 noNestedTernary。
  const custom = (id) => {
    if (id.endsWith(".css")) return {};
    if (moduleStubs.has(id)) return moduleStubs.get(id);
    if (id === "react" && pageReactShim && file.endsWith("/knowledge/page.tsx")) return pageReactShim;
    if (id === "react" && drawerReactShim && file.endsWith("/pack-detail-sheet.tsx")) return drawerReactShim;
    if (id.startsWith("@/")) return load(`${base}/src/${id.slice(2)}`);
    if (id.startsWith(".")) return load(path.resolve(path.dirname(file), id));
    return req(id);
  };
  vm.runInThisContext(`(function(require,module,exports,__filename,__dirname){${compiled}\n})`, {
    filename: file,
  })(custom, mod, mod.exports, file, path.dirname(file));
  return mod.exports;
}

const { KnowledgeView } = load(path.join(__dirname, "knowledge-view.tsx"));
const { SeverityBar, severitySummary } = load(path.join(__dirname, "severity-bar.tsx"));
const { createAppI18n } = load(`${base}/src/i18n/instance.ts`);
const { knowledgeError } = load(`${base}/src/lib/knowledge-error.ts`);
const { resources } = load(`${base}/src/i18n/messages.ts`);

const assert = require("node:assert/strict");
const test = require("node:test");

const i18n = createAppI18n();
const noop = () => undefined;

function render(Component, props) {
  return renderToStaticMarkup(React.createElement(I18nextProvider, { i18n }, React.createElement(Component, props)));
}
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

// 按 data-slot="card" 切段：每张统计卡的 CardContent 是「标签 <p> + 数值 <p> (+ 提示 <p>)」。
// 只保留恰好有标签/数值两段的段，严重度卡（内含条形图与徽标，没有这对 <p>）自然被排除。
function statCards(html) {
  const cards = [];
  for (const part of html.split('<div data-slot="card"').slice(1)) {
    const paragraphs = [...part.matchAll(/<p class="([^"]*)">([\s\S]*?)<\/p>/g)];
    if (paragraphs.length < 2) continue;
    const at = (i) => (paragraphs[i] ? unescapeHtml(visible(paragraphs[i][2])) : null);
    cards.push({
      label: at(0),
      value: at(1),
      valueClass: paragraphs[1][1],
      hint: at(2),
      hintClass: paragraphs[2] ? paragraphs[2][1] : null,
    });
  }
  return cards;
}
// 条形图每段的百分比宽度，按渲染顺序（严重 → 轻微，末段可能是「其它」）。
function barWidths(html) {
  return [...html.matchAll(/style="width:([\d.]+)%"/g)].map((m) => Number(m[1]));
}
function barSegmentClasses(html) {
  return [...html.matchAll(/<span class="([^"]*)" style="width:[\d.]+%"/g)].map((m) => m[1]);
}

function overviewFixture(overrides = {}) {
  return {
    layout: "layered",
    products_loaded: 3,
    products_total: 3,
    // 停用的产品数：既不算已加载，也不算作废（PLAN-C）。
    products_disabled: 0,
    entries: 1234,
    capabilities: 4321,
    signals: 77,
    vulns: 55,
    techs: 12,
    severity: { critical: 9, high: 12, medium: 4 },
    overridden: {},
    issues: [],
    metrics: {},
    ...overrides,
  };
}
// 后端用 ApiError 抛错：status + message。这里照同一个形状造。
function apiError(status, message) {
  return Object.assign(new Error(message), { status });
}
// Task 3 起 KnowledgeView 多了产品列表相关的 props。这里给一份「列表为空、没有
// 列表错误」的最小值，各用例按需覆盖——只关心统计卡/严重度的用例不必逐条写。
const viewExtras = {
  packs: [],
  packsError: null,
  generating: null,
  onOpen: noop,
  onGenerate: noop,
  onFillGap: noop,
};
function packIssue(product, ref, message) {
  return { product, kind: "product_load_failed", ref, message };
}

// i18n 实例是有状态的（changeLanguage 会改字典），各用例自己把语言摆正，避免顺序耦合。
async function useLanguage(language) {
  await i18n.changeLanguage(language);
}

// ───────────────────────── 驱动真实 page.tsx ─────────────────────────
//
// M-1 的教训：只测 KnowledgeView 测不到 M2 的**生产位置**——page.tsx 的 catch。
// 忠实还原「catch 时固化文案」时整套渲染测试仍然全绿，因为固化发生在我们从不
// 执行的那段代码里。所以这里把真实的 page.tsx 装进来，喂状态、跑它的 load()。
//
// 两种驱动模式：
//   - manual（默认，上一轮的行为）：useEffect 不跑，测试显式调 load 回调。用于
//     「只关心 catch 产出了什么」的用例，时序完全可控。
//   - mount（R36）：useEffect **真实执行**（按 deps 语义 + cleanup），配合 mountPage
//     的挂载循环把「渲染 → 提交 effect → setState 触发重渲染」跑完。自动取数接线
//     （page.tsx 的 useEffect(() => load(), [load])）只在这条路径上被覆盖。
//
// 做法：给 page.tsx 单独挂一个 react 垫片，useState 落到可写的槽位数组上
// （槽位下标就是 page.tsx 里 useState 的声明顺序：0=overview、1=loading、2=error，
//  Task 3 追加的 3=packs、4=packsError），
// useCallback 把 load 引用交出来。垫片是**渲染期**读 pageState 的，所以装载顺序无关。
function installPageHarness() {
  pageReactShim = {
    ...React,
    useState(initial) {
      // 下标游标必须挂在 pageState 上（不能被闭包私有化）：每次渲染前 renderPage()
      // 会把它归零，否则第二次渲染会从 3 开始，槽位与 page.tsx 的声明顺序错开。
      const index = pageState.cursor++;
      if (!(index in pageState.slots)) pageState.slots[index] = initial;
      return [
        pageState.slots[index],
        (next) => {
          pageState.slots[index] = typeof next === "function" ? next(pageState.slots[index]) : next;
          // 真实 React 的 setState 会触发重渲染；垫片没有调度器，只打脏标，由
          // mountPage 的循环来消费（否则取数完成后的 6 卡永远渲染不出来）。
          pageState.dirty = true;
        },
      ];
    },
    useCallback(fn, deps) {
      // 语义必须与 React 一致：deps 不变就复用上一次的函数**引用**。
      // 否则每帧都返回新引用 → `useEffect(..., [load])` 每帧都重跑 → 自动取数
      // 被调用 N 次。垫片若在这里"宽容"（总返回新函数），测出来的接线就是错的。
      // 下标游标与 useState 同构：每次渲染由 renderPage() 归零。
      const slot = pageState.callbackCursor++;
      const previous = pageState.callbacks[slot];
      if (previous && sameDeps(previous.deps, deps)) return previous.fn;
      const entry = { fn, deps };
      pageState.callbacks[slot] = entry;
      pageState.loadCallback = fn;
      return fn;
    },
    useEffect(effect, deps) {
      // manual 模式：不执行，测试自己决定何时调 load（上一轮的行为，保持兼容）。
      // mount 模式：把 (effect, deps) 收集起来，交给 mountPage 在提交阶段执行——
      // 自动取数接线（page.tsx 的 useEffect(() => load(), [load])）只有真跑 effect
      // 才算被覆盖；垫子空实现的话，删掉那段 useEffect 也全绿（复审 Minor-1）。
      if (pageState.mode !== "mount") return;
      pageState.pending.push({ effect, deps });
    },
  };
  // M-1：抽屉也挂一个 react 垫片（槽位下标 = pack-detail-sheet.tsx 里 useState 的
  // 声明顺序：0=detail、1=overview），effect 收集起来由 mountDrawer 提交。
  drawerReactShim = {
    ...React,
    useState(initial) {
      const index = drawerState.cursor++;
      if (!(index in drawerState.slots)) drawerState.slots[index] = initial;
      return [
        drawerState.slots[index],
        (next) => {
          drawerState.slots[index] = typeof next === "function" ? next(drawerState.slots[index]) : next;
          drawerState.dirty = true;
        },
      ];
    },
    useEffect(effect, deps) {
      drawerState.pending.push({ effect, deps });
    },
  };
  moduleStubs.set("@/lib/api", {
    api: {
      // 概览两处都在用：页面 load 的这一路（pageState.api）与抽屉自带的那一路
      // （drawerState.api）。用 mounting 开关分辨，各自的桩互不干扰。
      knowledgeOverview: (...args) => {
        if (drawerMounting) {
          drawerState.calls.overview += 1;
          return drawerState.api.knowledgeOverview(...args);
        }
        return pageState.api.knowledgeOverview(...args);
      },
      knowledgePacks: (...args) => pageState.api.knowledgePacks(...args),
      // Task 6：页面 load 里还取草稿列表（token 与产品列表同一条 catch 分支）。
      knowledgeDrafts: (...args) => pageState.api.knowledgeDrafts(...args),
      // 页面自己不请求知识包；这是抽屉那一路，计次用于 M-1 的「只请求一次」。
      knowledgePack: (...args) => {
        drawerState.calls.pack++;
        return drawerState.api.knowledgePack(...args);
      },
    },
  });
}
installPageHarness();

const pageUrl = path.join(base, "src/app/(main)/function/knowledge/page.tsx");
const KnowledgePage = load(pageUrl).default;
// M-1 的接线断言要按**组件身份**从记录里挑元素，所以这两个模块必须用同一个 loader
// 实例（同一份缓存）取出来，模块身份才和 page.tsx / pack-table.tsx 里的一致。
const { PackDetailSheet } = load(path.join(__dirname, "pack-detail-sheet.tsx"));
// Task 5：生成草稿弹窗（按组件身份从元素日志里挑出来）。
const { GenerateDialog } = load(path.join(__dirname, "generate-dialog.tsx"));
// Task 6：草稿列表与会话抽屉（同样按组件身份从元素日志里挑）。
const { DraftList } = load(path.join(__dirname, "draft-list.tsx"));
const { KnowledgeAuthorChat } = load(path.join(__dirname, "knowledge-author-chat.tsx"));
const { Button } = load(`${base}/src/components/ui/button.tsx`);

// 把页面摆回初始态（loading=true、无数据、无错误），并清掉上一用例残留的失败。
// 槽位清空后 useState 会重新采用各自的 initial（overview=null、loading=true、error=null）。
function resetPage() {
  pageState.slots = [];
  pageState.cursor = 0;
  pageState.callbacks = [];
  pageState.callbackCursor = 0;
  pageState.loadCallback = null;
}
// 渲染一次真实 page.tsx：顺带把 load 引用捕获出来（首次渲染时 useCallback 会跑）。
function renderPage() {
  pageState.cursor = 0;
  pageState.callbackCursor = 0;
  // 抽屉的 useState 槽位下标也要归零：页面每次渲染都会真实渲染一次抽屉。
  drawerState.cursor = 0;
  drawerState.slots = [];
  return renderToStaticMarkup(React.createElement(I18nextProvider, { i18n }, React.createElement(KnowledgePage)));
}
// 触发生产位置的 load()，并把 API 结果/错误灌进去。返回 promise 供 await。
// 页面并行请求概览与产品列表（Task 3），两条都要给桩：只给概览时，产品列表那一路
// 会在 catch 里再抛 TypeError，用例就跑到别的分支上去了。
async function runLoad(outcome) {
  pageState.api = {
    knowledgeOverview: () => (outcome instanceof Error ? Promise.reject(outcome) : Promise.resolve(outcome)),
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
    knowledgeDrafts: () => Promise.resolve([]),
  };
  renderPage(); // 确保 loadCallback 已捕获（幂等）
  assert.equal(typeof pageState.loadCallback, "function", "page.tsx must expose load via useCallback");
  pageState.loadCallback();
  // flush promise 链（then → catch → finally），setState 是同步写槽位。
  await new Promise((resolve) => setTimeout(resolve, 0));
  await new Promise((resolve) => setTimeout(resolve, 0));
}
// 产品列表/概览两条并行请求的通用驱动：两个桩都由调用方给，其余同 runLoad。
async function runLoadWith(stubs) {
  // 草稿列表默认给空数组：Task 6 的页面 load 会多取一条 /knowledge/drafts，
  // 不补默认桩的话只在关心草稿的用例里配，其它用例会以 TypeError 落到别的分支。
  pageState.api = { knowledgeDrafts: () => Promise.resolve([]), ...stubs };
  renderPage();
  assert.equal(typeof pageState.loadCallback, "function", "page.tsx must expose load via useCallback");
  pageState.loadCallback();
  await new Promise((resolve) => setTimeout(resolve, 0));
  await new Promise((resolve) => setTimeout(resolve, 0));
}
// 页面的 packs / packsError 槽位（Task 3 追加：3=packs、4=packsError）。
function pagePacksSlot() {
  return pageState.slots[3];
}
function pagePacksErrorSlot() {
  return pageState.slots[4];
}

// 页面当前的 error 槽位（page.tsx 里 useState 的第 3 个：0=overview 1=loading 2=error）。
function pageErrorSlot() {
  return pageState.slots[2];
}

// ─────────────── R36：真挂载，让 useEffect 真实执行 ───────────────
//
// renderToStaticMarkup 是纯 SSR，不跑 effect；上一轮的垫片又把 useEffect 做成空实现，
// 于是 page.tsx 的 `useEffect(() => load(), [load])` 这条**自动取数接线**零覆盖
// （删掉它整套测试仍全绿，复审 Minor-1）。
//
// 这里用一个最小的挂载循环补上：每次「渲染 → 收集 effects → 按 deps 语义提交」
// 是一轮；setState 打脏标后若状态变了就再来一轮。deps 用 Object.is 逐项比较
// （与 React 的浅比较一致），依赖没变就不重跑 effect——`[load]` 里 load 来自
// useCallback，是稳定引用，所以正常情况下它全程只跑一次。
//
// 不引新依赖：循环、deps 比较、cleanup 都是十几行手写逻辑，渲染仍用已有的
// react-dom/server（每个"帧"就是把当前槽位渲染成 HTML 字符串）。
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
function sameDeps(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  return a.every((value, index) => Object.is(value, b[index]));
}
// 挂载循环的帧数上限。健康路径实测 2 帧（首帧 + 取数 settle 后的一帧）。
// 超过上限说明状态一直没稳定下来——真实 React 在 `Maximum update depth exceeded`
// 时会抛错，这里也必须**显式失败**：静默 return 会把「无限重渲染」这类生产缺陷
// 吞掉（复审 Minor-2）。上限留出余量（错误分支、清理函数等路径可能多一两帧）。
const MAX_MOUNT_FRAMES = 8;
const HEALTHY_MOUNT_FRAMES = 3;

async function mountPage() {
  pageState.mode = "mount";
  pageState.pending = [];
  pageState.committed = [];
  pageState.dirty = false;
  pageState.renders = 0;
  try {
    // 首帧：渲染并提交 useEffect（生产接线在这里被触发）。
    let html = renderPage();
    pageState.renders++;
    pageState.committed = pageState.pending;
    pageState.pending = [];
    for (const entry of pageState.committed) entry.cleanup = entry.effect();

    // 后续帧：等 promise 链 flush，setState 打脏标 → 重渲染 → 重跑变化的 effect。
    let frame = 0;
    for (; frame < MAX_MOUNT_FRAMES; frame++) {
      await sleep(0);
      if (!pageState.dirty) break;
      pageState.dirty = false;
      html = renderPage();
      pageState.renders++;
      const next = pageState.pending;
      pageState.pending = [];
      for (let i = 0; i < next.length; i++) {
        const previous = pageState.committed[i];
        if (previous && sameDeps(previous.deps, next[i].deps)) {
          next[i].cleanup = previous.cleanup; // 依赖没变：跳过，沿用上一轮的 cleanup
          continue;
        }
        if (previous?.cleanup) previous.cleanup();
        next[i].cleanup = next[i].effect();
      }
      pageState.committed = next;
    }
    // 帧数用尽仍然是脏的 ⇒ 状态永远稳定不下来（等价于 React 的
    // 「Maximum update depth exceeded」）。**不许静默返回**：抛错让用例变红。
    if (pageState.dirty) {
      throw new Error(
        `mountPage exceeded ${MAX_MOUNT_FRAMES} frames without reaching a stable state ` +
          `(renders=${pageState.renders}); this usually means an unconditional setState in an effect`,
      );
    }
    return html;
  } finally {
    // 卸载：跑所有 cleanup，并把模式还原成 manual，避免影响其它用例。
    for (const entry of pageState.committed) {
      if (entry?.cleanup) entry.cleanup();
    }
    pageState.mode = "manual";
  }
}

test("a loaded overview renders six stat cards carrying their own values", async () => {
  await useLanguage("en");
  const html = render(KnowledgeView, { overview: overviewFixture(), loading: false, error: null, onRetry: noop });
  const cards = statCards(html);

  // 6 张：products / entries / capabilities / signals / vulns / techs。
  assert.equal(cards.length, 6, cards.map((card) => card.label).join(" | "));

  // R31：标签与数值必须**一一对应**，不只是「页面上出现过这些数字」。
  // 每个字段给的都是互不相同的值，entries/capabilities 对调会被直接抓到。
  const expected = [
    ["Knowledge packs", "3"],
    ["Exploit surfaces", "1234"],
    ["Capability entries", "4321"],
    ["Signal rules", "77"],
    ["CVE snapshots", "55"],
    ["Covered tech stacks", "12"],
  ];
  assert.deepEqual(
    cards.map((card) => [card.label, card.value]),
    expected,
  );
  // 产品卡带上「已加载 / 总数」提示，其余卡没有 hint。
  assert.equal(cards[0].hint, "3 of 3 loaded");
  for (const card of cards.slice(1)) assert.equal(card.hint, null, card.label);

  // R34 反向断言：正常态**不该红**。只断言「场景 5 里红」的话，把 tone 写死成
  // "red" 也全绿——那是「没坏也报警」，同样是错误的渲染口径。产品卡是唯一带
  // tone 的卡，这里同时钉住数值与提示两处的类名。
  assert.doesNotMatch(cards[0].valueClass, /text-rose-600/, cards[0].valueClass);
  assert.doesNotMatch(cards[0].hintClass, /text-rose-600/, cards[0].hintClass);
  assert.match(cards[0].hintClass, /text-muted-foreground/, cards[0].hintClass);

  // 严重度卡与布局徽标同样在正常分支里。
  const text = visible(html);
  assert.match(text, /Severity distribution/);
  assert.match(text, /Layout: Layered/);
  await useLanguage("zh-CN");
});

test("an overview with zero products renders the empty state and no stat cards", async () => {
  await useLanguage("en");
  const html = render(KnowledgeView, {
    overview: overviewFixture({ products_loaded: 0, products_total: 0, entries: 0, severity: {} }),
    loading: false,
    error: null,
    onRetry: noop,
  });

  // R26 回归网：判定必须看 products_total，不是 products_loaded。
  // 改回 products_loaded === 0 时，这个用例仍然绿（两者都是 0），所以真正钉住
  // 这条的是下面「全产品加载失败」的用例（场景 5）。
  assert.equal(statCards(html).length, 0);
  const text = visible(html);
  assert.match(text, /No knowledge pack installed/);
  assert.match(text, /no knowledge pack directory configured/);
  assert.doesNotMatch(text, /Knowledge packs/);
  await useLanguage("zh-CN");
});

// M-1 修法：fixture 必须是**语言相关**的。
//
// `boom` 这类未知 500 会让 knowledgeError 走「原文透传」分支（knowledge-error.ts:159
// 直接 return text），于是「catch 时固化」与「渲染期映射」的输出**完全一样**，
// 场景 6 就失去了区分力（复审实测：忠实还原 page.tsx catch 仍 20/20 绿）。
//
// 空 message 会落到 knowledgeError 的 `auth.backendUnavailable` 分支，返回的是
// **i18n 资源里的文案**：en「Unable to connect to the backend service」/
// zh-CN「无法连接到后端服务」。两者不同，且都能用 knowledgeError(err, t) 精确复算。
function languageDependentError() {
  return Object.assign(new Error(""), { status: 500 });
}

test("a not-installed 503 renders the not-installed branch instead of a load failure", async () => {
  await useLanguage("en");
  const html = render(KnowledgeView, {
    overview: null,
    loading: false,
    error: { err: apiError(503, "未安装知识包"), notInstalled: true },
    onRetry: noop,
  });
  const text = visible(html);
  assert.match(text, /Knowledge pack is not installed/);
  assert.doesNotMatch(text, /Could not load the knowledge pack/, text);
  assert.equal(statCards(html).length, 0);

  // R25/M1 回归网：503 里「校验器不可用」这类**不属于**未安装的原文必须走失败分支
  // 并透传原文。判定若改成对映射后的文案反判，这条会分不清两种 503。
  const validator = render(KnowledgeView, {
    overview: null,
    loading: false,
    error: { err: apiError(503, "未找到可用的校验器 /packs/x：no python"), notInstalled: false },
    onRetry: noop,
  });
  const validatorText = visible(validator);
  assert.match(validatorText, /Could not load the knowledge pack/);
  assert.match(validatorText, /未找到可用的校验器 \/packs\/x：no python/);
  assert.doesNotMatch(validatorText, /Knowledge pack is not installed/);

  // M1′ 回归网：判据必须是**状态码**，不能是「映射后的文案 == 未安装文案」。
  //
  // 只测 503 是分不开这两套判据的——knowledgeError 的 503 分支本身就是用
  // isKnowledgeNotInstalled 写的，两者在 503 上恒等（上一轮就栽在这里：把
  // notInstalled 改成文案反判仍然全绿）。分歧只在「非 503，但服务端原文恰好等于
  // 未安装文案」时出现：状态码判据 = 不是未安装（正确），文案判据 = 未安装（错）。
  const lookalike = render(KnowledgeView, {
    overview: null,
    loading: false,
    // 原文就是 en 的未安装文案，但状态码是 500 —— 与知识包安装状态无关。
    error: { err: apiError(500, "Knowledge pack is not installed"), notInstalled: false },
    onRetry: noop,
  });
  const lookalikeText = visible(lookalike);
  assert.match(lookalikeText, /Could not load the knowledge pack/, lookalikeText);
  // 原来这里有一条 `doesNotMatch(/Knowledge pack is not installed$/)`——对 visible()
  // 的输出恒真（末尾是 Retry，`$` 锚点永远不落在句末），是空转断言，复审 Minor-3。
  // 换成真正有负荷的判据：未安装分支独有的说明文案不得出现（它只在那条分支渲染，
  // 失败分支里没有），以及 destructive 告警的类名必须在。
  assert.doesNotMatch(lookalikeText, /no knowledge pack directory configured/, lookalikeText);
  assert.match(lookalike, /text-destructive/);
  assert.equal(statCards(lookalike).length, 0);
  await useLanguage("zh-CN");
});

test("other load failures render the failure alert with the server text", async () => {
  await useLanguage("en");
  const html = render(KnowledgeView, {
    overview: null,
    loading: false,
    error: { err: apiError(500, "boom"), notInstalled: false },
    onRetry: noop,
  });
  const text = visible(html);
  assert.match(text, /Could not load the knowledge pack: boom/);
  assert.doesNotMatch(text, /Knowledge pack is not installed/);
  assert.equal(statCards(html).length, 0);
  // destructive 告警才有 role="alert" + destructive 类；未安装分支用的是普通 Alert。
  assert.match(html, /role="alert"/);
  assert.match(html, /text-destructive/);
  await useLanguage("zh-CN");
});

test("disabled products are counted apart from failed ones and do not flag the card red", async () => {
  await i18n.changeLanguage("en");
  // 3 个产品里 1 个被停用、2 个正常加载：停用是**主动**关掉的，不是加载失败，
  // 所以产品卡不许标红（标红会被读成「这个包坏了」），提示里要单独说出来。
  const html = render(
    KnowledgeView,
    {
      overview: overviewFixture({ products_loaded: 2, products_total: 3, products_disabled: 1 }),
      loading: false,
      error: null,
      onRetry: noop,
      ...viewExtras,
    },
  );
  const cards = statCards(html);
  assert.equal(cards[0].value, "2");
  assert.doesNotMatch(cards[0].valueClass, /text-rose-600/, cards[0].valueClass);
  assert.doesNotMatch(cards[0].hintClass ?? "", /text-rose-600/, cards[0].hintClass ?? "");
  assert.match(cards[0].hint, /1 disabled/, cards[0].hint);

  // 真有加载失败时仍然标红：停用不许掩盖失败。
  const failed = statCards(
    render(
      KnowledgeView,
      {
        overview: overviewFixture({ products_loaded: 1, products_total: 3, products_disabled: 1 }),
        loading: false,
        error: null,
        onRetry: noop,
        ...viewExtras,
      },
    ),
  );
  assert.match(failed[0].valueClass, /text-rose-600/, failed[0].valueClass);
  await i18n.changeLanguage("zh-CN");
});

test("a fully failed product load keeps the cards, shows zero and flags the products card red", async () => {
  await useLanguage("en");
  const html = render(KnowledgeView, {
    overview: overviewFixture({
      products_loaded: 0,
      products_total: 3,
      severity: { critical: 1 },
      issues: [packIssue("alpha", "alpha/playbook.yaml", "alpha/playbook.yaml: no such file")],
    }),
    loading: false,
    error: null,
    onRetry: noop,
    ...viewExtras,
  });
  const cards = statCards(html);

  // R26 回归网（关键的那条）：loaded = 0 但 total = 3 时**不是空态**，是「6 张卡
  // 全显示、产品数 0、产品卡标红」。改回 products_loaded === 0 判定时这条变红。
  assert.equal(cards.length, 6);
  assert.equal(cards[0].value, "0");
  assert.equal(cards[0].hint, "0 of 3 loaded");
  // R31：红色 tone 必须落在产品卡上（数值与提示都用 text-rose-600）。
  assert.match(cards[0].valueClass, /text-rose-600/);
  assert.match(cards[0].hintClass, /text-rose-600/);
  // 且不能把其它卡一起染红——那会让告警失去定位作用。
  for (const card of cards.slice(1)) assert.doesNotMatch(card.valueClass, /text-rose-600/, card.label);

  // N6（Task 3 落地）：全部产品加载失败时**不许**再画 SeverityBar。它会打出
  // 「暂时没有利用面，无法统计严重度」——而真相是产品加载失败，那两句都在描述
  // 「没有数据」，一句真一句假。这里反过来钉死新行为：专用提示 + issue 列表。
  const text = visible(html);
  assert.match(text, /Every product pack failed to load/, text);
  assert.doesNotMatch(text, /No exploit surfaces yet/, text);
  // 具体 issue 的 message 必须列出来（只说「失败了」等于没说原因）。
  assert.match(text, /alpha\/playbook\.yaml: no such file/, text);
  // 条形图与严重度徽标一个都不许有：有条形图就说明 SeverityBar 还是被渲染了。
  assert.equal(barWidths(html).length, 0);
  assert.doesNotMatch(html, /data-slot="badge"[^>]*>\s*<span class="size-2 rounded-full bg-red-600/, html);
  // 告警是 destructive 的（红色 + role=alert），与「正常但没有数据」区分开。
  assert.match(html, /text-destructive/);
  await useLanguage("zh-CN");
});

test("a partially failed product load still renders the severity bar", async () => {
  // 反向断言（N6 的另一半）：只要**还有产品加载成功**，severity 就是真实数据，
  // 必须继续画条形图。把 allProductsFailed 写成 `products_loaded < products_total`
  // 或 `products_total > 0` 时，这条会变红——那会把「部分失败」也误报成「全失败」。
  await useLanguage("en");
  const html = render(KnowledgeView, {
    overview: overviewFixture({ products_loaded: 2, products_total: 3, severity: { critical: 1, high: 2 } }),
    loading: false,
    error: null,
    onRetry: noop,
    ...viewExtras,
  });
  const text = visible(html);
  assert.doesNotMatch(text, /Every product pack failed to load/, text);
  assert.match(text, /Critical 1/, text);
  // 5 条严重度 ⇒ 1/3 与 2/3 的段宽（分母 = severity 所有值之和）。
  assert.deepEqual(barWidths(html), [33.33333333333333, 66.66666666666666]);
  await useLanguage("zh-CN");
});

test("a failed product list shows its own alert instead of the empty state", async () => {
  // 产品列表取数失败时不能落到「还没有任何产品知识包」：那是把「取数失败」说成
  // 「本来就没有」，与 N6 同一个假陈述问题。这里断言列表区改展错误告警与原文。
  await useLanguage("en");
  const html = render(KnowledgeView, {
    overview: overviewFixture(),
    loading: false,
    error: null,
    onRetry: noop,
    ...viewExtras,
    packs: [],
    packsError: apiError(500, "packs exploded"),
  });
  const text = visible(html);
  assert.match(text, /Could not load the product list: packs exploded/, text);
  assert.doesNotMatch(text, /No product packs yet/, text);
  assert.match(html, /text-destructive/);
  await useLanguage("zh-CN");
});

test("error text is mapped at render time so a language switch retranslates the same error", async () => {
  // R25/M2 回归网。整个用例只用**同一个** error 对象：如果页面在 catch 时就把文案
  // 固化成字符串，第二次渲染（切语言）不可能变；能变就证明映射发生在渲染期。
  //
  // fixture 必须语言相关（见 languageDependentError 注释）：用语言无关的原文会让
  // 「固化」与「渲染期映射」输出一致，这条断言就抓不住任何东西。
  const err = languageDependentError();
  const props = { overview: null, loading: false, error: { err, notInstalled: false }, onRetry: noop };

  await useLanguage("en");
  const english = visible(render(KnowledgeView, props));
  // 比对**具体文案**，不是「两者不相等」：期望值由同一个 knowledgeError 在 en 下
  // 算出（Unable to connect to the backend service）。
  const englishMessage = knowledgeError(err, i18n.t.bind(i18n));
  assert.equal(englishMessage, "Unable to connect to the backend service");
  assert.ok(english.includes(`Could not load the knowledge pack: ${englishMessage}`), english);

  await useLanguage("zh-CN");
  const chinese = visible(render(KnowledgeView, props));
  const chineseMessage = knowledgeError(err, i18n.t.bind(i18n));
  assert.equal(chineseMessage, "无法连接到后端服务");
  assert.ok(chinese.includes(`加载知识包失败：${chineseMessage}`), chinese);
  // 两种语言下的文案必须真的不同（不是同一个字面量被用了两次）。
  assert.notEqual(englishMessage, chineseMessage);
  assert.doesNotMatch(chinese, /Could not load/, chinese);

  // 未安装分支的标题同样要跟着语言走（它不是 catch 时固化的常量）。
  const notInstalled = apiError(503, "未安装知识包");
  const notInstalledProps = { ...props, error: { err: notInstalled, notInstalled: true } };
  assert.match(visible(render(KnowledgeView, notInstalledProps)), /未安装知识包/);
  await useLanguage("en");
  assert.match(visible(render(KnowledgeView, notInstalledProps)), /Knowledge pack is not installed/);
  await useLanguage("zh-CN");
});

// ───────────── 页头「新建知识包」在**任何状态**下都得看得见 ─────────────
//
// 入口挂在页头（而不是产品列表里）的唯一理由：用户最需要它的时候，恰恰是
// 「一个产品都还没有」「后端还没装包」「还在加载」这些列表里根本没东西的状态。
// 所以这三种状态都要各自渲染出这个按钮 —— 只要有一个状态把它藏起来，用户就会
// 得出「这里没法新建知识包」的结论（这正是最初反馈的那句话）。
test("the header create entry stays reachable in every state: loading, error and empty", async () => {
  await useLanguage("en");
  const base = {
    overview: null,
    loading: false,
    error: null,
    onRetry: noop,
    packs: [],
    packsError: null,
    generating: false,
    onOpen: noop,
    onGenerate: noop,
    onFillGap: noop,
    onCreateNew: noop,
  };
  const states = [
    { ...base, loading: true },
    { ...base, error: { err: new Error("boom"), notInstalled: false } },
    { ...base, overview: overviewFixture({ products_loaded: 0, products_total: 0 }) },
  ];
  for (const props of states) {
    const html = visible(render(KnowledgeView, props));
    assert.ok(html.includes("New knowledge pack"), `the create entry is missing in this state: ${html.slice(0, 300)}`);
  }
  await useLanguage("zh-CN");
});

// ───────────── R33：在**真实生产位置**（page.tsx 的 catch）钉住 M2 ─────────────
//
// 这一组用例装的是真实 page.tsx，跑的是它自己的 load() 与其 catch。复审的核心
// 判词是「新测试从不加载 page.tsx ⇒ M2 的唯一生产位置零覆盖」——只测 view 层的话，
// 把 catch 改回 `setError({ err: { message: knowledgeError(e, liveT), status } })`
// 依然全绿。下面两条分别从「结构」和「行为」两侧封住这个缺口。
test("the page keeps the original error object in its catch instead of freezing text", async () => {
  resetPage();
  const err = languageDependentError();
  await runLoad(err);

  // 结构侧：error 槽位必须是 toLoadError 的产物——err 是**传入的同一个引用**。
  // 一旦 catch 改成存 `{message, status}` 包装对象，这里立刻不等。
  const slot = pageErrorSlot();
  assert.ok(slot, "page.tsx must store a load error");
  assert.equal(slot.err, err, "page.tsx catch must keep the original error object");
  // 且对象形状里不得出现固化好的文案字段（message/text 都不是我们存的）。
  assert.deepEqual(Object.keys(slot).sort(), ["err", "notInstalled"]);
  // notInstalled 基于原始 error 判：普通 500 不是「未安装」。
  assert.equal(slot.notInstalled, false);

  // 未安装类 503 走同一个函数，notInstalled 变成 true（判据仍是原始 error）。
  resetPage();
  const notInstalledErr = apiError(503, "未安装知识包");
  await runLoad(notInstalledErr);
  const notInstalledSlot = pageErrorSlot();
  assert.equal(notInstalledSlot.err, notInstalledErr);
  assert.equal(notInstalledSlot.notInstalled, true);

  // 被排除的 503（校验器不可用）不能被升级成「未安装」——这是 notInstalled 必须在
  // 原始 error 上判、不能拿文案反判的原因。
  resetPage();
  const validatorErr = apiError(503, "未找到可用的校验器 /packs/x：no python");
  await runLoad(validatorErr);
  assert.equal(pageErrorSlot().notInstalled, false);
});

test("the page renders language-dependent error text from the same error object", async () => {
  // 行为侧：走真实 page.tsx 的 catch，然后切语言重渲染。文案能变就证明它不是在
  // catch 里固化的（固化的字符串会原样留在 error 快照里，两次渲染一模一样）。
  resetPage();
  const err = languageDependentError();
  await runLoad(err);
  assert.equal(pageErrorSlot().err, err);

  await useLanguage("en");
  const english = visible(renderPage());
  const englishMessage = knowledgeError(err, i18n.t.bind(i18n));
  assert.equal(englishMessage, "Unable to connect to the backend service");
  assert.ok(english.includes(`Could not load the knowledge pack: ${englishMessage}`), english);

  await useLanguage("zh-CN");
  const chinese = visible(renderPage());
  const chineseMessage = knowledgeError(err, i18n.t.bind(i18n));
  assert.equal(chineseMessage, "无法连接到后端服务");
  assert.ok(chinese.includes(`加载知识包失败：${chineseMessage}`), chinese);
  assert.notEqual(englishMessage, chineseMessage);
  assert.doesNotMatch(chinese, /Could not load/, chinese);
  // 同一个 error 对象、两次渲染，error 槽位的引用没被替换过。
  assert.equal(pageErrorSlot().err, err);
  await useLanguage("zh-CN");
});

test("a lookalike message behind HTTP 500 is not treated as not-installed on the real catch path", async () => {
  // R37 / 复审 Minor-2：上一轮的 500-lookalike 分歧点是**直接给 KnowledgeView 喂
  // props** 的，于是把 notInstalled 的判定挪进 page.tsx 的 catch 或 toLoadError 里
  // 改坏（改成「映射后文案 == 未安装文案」）仍然全绿。
  //
  // 这里让同一种输入走**真实 catch**（page.tsx catch → toLoadError），生产位置的
  // 判据才真正被覆盖：状态码判据 = 500 不是未安装（正确）；文案反判 = 原文恰是
  // 未安装文案 ⇒ 误判成未安装（错）。两者在输出上可区分。
  resetPage();
  const lookalikeErr = apiError(500, "Knowledge pack is not installed");
  await runLoad(lookalikeErr);

  // ① 生产位置的结构断言：notInstalled 必须是 false，且 err 仍是原始引用。
  const slot = pageErrorSlot();
  assert.ok(slot, "page.tsx must store a load error");
  assert.equal(slot.err, lookalikeErr);
  assert.equal(slot.notInstalled, false, "HTTP 500 must never be classified as not-installed");

  // ② 渲染断言：页面走「加载失败」分支，不是「未安装」分支。
  await useLanguage("en");
  const text = visible(renderPage());
  assert.ok(text.includes("Could not load the knowledge pack: Knowledge pack is not installed"), text);
  // 两个分支都能在文本里出现「Knowledge pack is not installed」这几个字（失败分支
  // 是把它当服务端原文透传出来的），所以不能拿它做区分。真正的分支标志是未安装
  // 分支独有的说明文案 knowledge.empty.description——它只在那条分支渲染。
  assert.doesNotMatch(text, /no knowledge pack directory configured/, text);
  assert.equal(statCards(renderPage()).length, 0, "the failure branch must not render stat cards");
  await useLanguage("zh-CN");
});

test("a 500 whose raw text equals the current language's not-installed wording is still a failure", async () => {
  // R40 / 复审 Medium-1：上一轮的 lookalike fixture 是英文原文 + zh-CN 语言，
  // 于是 `knowledgeError(e, liveT)`（透传英文原文）与 `liveT("knowledge.notInstalled")`
  // （zh 文案）**不相等** ⇒ 「映射文案反判」与正确判据同值 ⇒ 那个 brief 点名写法的
  // 缺口仍然隐形。
  //
  // 这里让两者**必然同语**：语言钉到 zh-CN，服务端原文就是 zh 的未安装文案
  // 「未安装知识包」（knowledge.notInstalled 的 zh 值，逐字相同）。于是：
  //   - 正确判据（基于原始 error 的 status）⇒ 500 不是未安装 ⇒ false ⇒ 走失败分支 ✔
  //   - 错判据（映射文案反判）⇒ knowledgeError 返回该原文 === liveT("knowledge.notInstalled")
  //     ⇒ true ⇒ 走未安装分支 ⇒ 变红 ✔
  await useLanguage("zh-CN");
  const zhNotInstalled = i18n.t("knowledge.notInstalled");
  assert.equal(zhNotInstalled, "未安装知识包", "fixture 必须与 knowledge.notInstalled 的 zh 文案逐字相同");

  resetPage();
  const lookalikeErr = apiError(500, zhNotInstalled);
  await runLoad(lookalikeErr);

  // ① 生产位置判据：500 一律不是未安装，且 err 保留原始引用。
  const slot = pageErrorSlot();
  assert.ok(slot, "page.tsx must store a load error");
  assert.equal(slot.err, lookalikeErr);
  assert.equal(slot.notInstalled, false, "HTTP 500 must never be classified as not-installed, whatever its text says");

  // ② 渲染断言：走「加载失败」分支（告警里带着这段原文），不是「未安装」分支。
  //    未安装分支的标题恰好也是这几个字，所以只认分支独有的标志：
  //    未安装分支渲染 knowledge.empty.description 与普通 Alert；失败分支渲染
  //    destructive 告警且带「加载知识包失败：」前缀。
  const html = renderPage();
  const text = visible(html);
  assert.ok(text.includes(`加载知识包失败：${zhNotInstalled}`), text);
  assert.doesNotMatch(text, /服务端未配置知识包目录/, text);
  assert.match(html, /text-destructive/);
  assert.equal(statCards(html).length, 0, "the failure branch must not render stat cards");

  // 对称用例（en）：fixture 用 en 原文 + en 语言，错判据同样会翻成 true。
  await useLanguage("en");
  const enNotInstalled = i18n.t("knowledge.notInstalled");
  assert.equal(enNotInstalled, "Knowledge pack is not installed");
  resetPage();
  const enLookalike = apiError(500, enNotInstalled);
  await runLoad(enLookalike);
  assert.equal(pageErrorSlot().notInstalled, false, "HTTP 500 must stay a failure in en too");
  const enHtml = renderPage();
  assert.ok(visible(enHtml).includes(`Could not load the knowledge pack: ${enNotInstalled}`), visible(enHtml));
  assert.doesNotMatch(visible(enHtml), /no knowledge pack directory configured/, visible(enHtml));
  await useLanguage("zh-CN");
});

// ───────────── Task 3：页面与产品列表的接线（真实 page.tsx） ─────────────
//
// 这三条补的是一处真实缺口：产品列表是**并行**取的第二路，它的失败不该污染整页，
// 而它的返回值是对象 `{loaded, total, products}` 而不是数组。只测 KnowledgeView
// （喂 props）时，下面三种改法全都 26/26 全绿：
//   - `setPacks(r.products ?? [])` 改成 `setPacks(r ?? [])`（把对象当数组存）；
//   - 列表失败时顺手 `setError(...)`（一次列表抖动把整页统计卡全抹掉）；
//   - 干脆不调 `api.knowledgePacks()`（列表区永远显示空态）。
// 所以必须跑生产 catch/then。
test("the page stores the products array out of the packs envelope", async () => {
  resetPage();
  // M-1：这条用例断言英文文案，必须**自己**把语言钉到 en。少了这一行时，它的通过
  // 只依赖前一条用例（「500 whose raw text …」）残留的 en 状态：单跑 / 提到文件最前
  // / 任何重排都会红（复审实测 1/0/1）。顺序无关不是靠运气，是靠这句。
  await useLanguage("en");
  const packs = [
    { product: "alpha", entries: [], vulns: [], severity: {}, overrides: [], issues: [] },
    { product: "beta", entries: [], vulns: [], severity: {}, overrides: [], issues: [] },
  ];
  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => Promise.resolve({ loaded: 2, total: 2, products: packs }),
  });

  // 槽位里必须是**数组**（= 信封里的 products），不是信封本身。
  const slot = pagePacksSlot();
  assert.ok(Array.isArray(slot), `page must store the products array, got ${JSON.stringify(slot)}`);
  assert.deepEqual(
    slot.map((pack) => pack.product),
    ["alpha", "beta"],
  );
  assert.equal(pagePacksErrorSlot(), null);
  // 渲染层看得到这两行（端到端：取数 → 渲染都通了）。
  const text = visible(renderPage());
  assert.match(text, /Product packs/, text);
  assert.match(text, /alpha/, text);
  assert.match(text, /beta/, text);
  await useLanguage("zh-CN");
});

test("a failed packs request stops at the list instead of failing the whole page", async () => {
  resetPage();
  await useLanguage("en");

  // 先成功一次，把列表槽位**真的填上数据**。
  // M-2：page.tsx 里 packs 的 initial 就是 `[]`，且测试垫片首帧用 initial 填槽位，
  // 所以「失败后 slot === []」在 catch 里根本没有 setPacks([]) 时照样成立——那是一条
  // 恒真的空转断言（复审删掉 setPacks([]) 后 29/29 仍全绿）。只有先成功后失败，
  // ③ 才有负荷：留着旧数据的实现会让槽位停在 stale-alpha/stale-beta。
  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () =>
      Promise.resolve({
        loaded: 2,
        total: 2,
        products: [
          { product: "stale-alpha", entries: [], vulns: [], severity: {}, overrides: [], issues: [] },
          { product: "stale-beta", entries: [], vulns: [], severity: {}, overrides: [], issues: [] },
        ],
      }),
  });
  // 前置条件（先证明确实填上去了）：否则 ③ 又退化成「[] === []」。
  assert.deepEqual(
    pagePacksSlot().map((pack) => pack.product),
    ["stale-alpha", "stale-beta"],
  );
  assert.equal(pagePacksErrorSlot(), null);

  const packsErr = apiError(500, "packs exploded");
  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => Promise.reject(packsErr),
  });

  // ① 概览成功 ⇒ 页面主状态没有 error（这是「不让整页崩」的判据）。
  assert.equal(pageErrorSlot(), null, "a packs failure must not set the page error slot");
  // ② 列表错误单独落在自己的槽位里，且是**原始引用**（渲染期才映射文案）。
  assert.equal(pagePacksErrorSlot(), packsErr);
  // ③ 列表数据被清空：删掉 page.tsx 的 setPacks([]) 时，槽位会留着上一轮的两个产品
  //    ⇒ 这条变红（复审 M-2 的缺口就是补在这里）。
  assert.deepEqual(pagePacksSlot(), []);
  // ④ 渲染上：统计卡照常在，列表区改展错误告警（不是「还没有任何产品知识包」）。
  const html = renderPage();
  const text = visible(html);
  assert.equal(statCards(html).length, 6, "the overview must still render");
  assert.match(text, /Could not load the product list: packs exploded/, text);
  assert.doesNotMatch(text, /No product packs yet/, text);
  await useLanguage("zh-CN");
});

test("the page asks for the packs list on load", async () => {
  // 不做「列表不取数」这种改法也全绿的漏检：数调用次数。
  resetPage();
  let calls = 0;
  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => {
      calls++;
      return Promise.resolve({ loaded: 0, total: 0, products: [] });
    },
  });
  assert.equal(calls, 1, `api.knowledgePacks must be called exactly once on load, got ${calls}`);
});

test("mounting the page fetches once via useEffect and renders the six cards", async () => {
  // R36 / 复审 Minor-1：page.tsx 的 `useEffect(() => load(), [load])` 是**自动取数
  // 接线**。上一轮垫片的 useEffect 是空实现、测试手动调 load 回调，于是删掉那段
  // useEffect 整套测试仍全绿。这里真挂载：让 effect 执行、等 promise settle、
  // 消费 setState 触发的重渲染，最后断言「挂载即取数」且取数完成后出 6 张卡。
  resetPage();
  await useLanguage("en");

  let calls = 0;
  pageState.api = {
    knowledgeOverview: () => {
      calls++;
      return Promise.resolve(overviewFixture());
    },
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
    knowledgeDrafts: () => Promise.resolve([]),
  };

  // 首帧断言：此时还没有任何 effect 跑过，页面处于 loading 态（题目里「首次渲染
  // 出现 loading 态」）。注意不能用 mountPage（它跑完循环才返回），所以手工走首帧。
  const firstFrame = visible(renderPage());
  assert.match(firstFrame, /Loading the knowledge pack/, firstFrame);
  assert.equal(calls, 0, "no fetch may happen before the effect runs");
  assert.equal(statCards(renderPage()).length, 0, "loading state must not render stat cards");

  // 真挂载：渲染 → 提交 useEffect → 等 promise → setState → 重渲染。
  resetPage();
  const html = await mountPage();

  // R42：渲染帧数必须落在健康区间。无限重渲染会在 mountPage 里因超过
  // MAX_MOUNT_FRAMES 直接抛错（不会走到这里）；这里再加一条上界断言，
  // 防止「帧数虚高但恰好收敛」的退化（例如 effect 每次都重跑但最终稳定）。
  assert.ok(
    pageState.renders <= HEALTHY_MOUNT_FRAMES,
    `healthy mount should settle within ${HEALTHY_MOUNT_FRAMES} renders, got ${pageState.renders}`,
  );
  assert.ok(
    pageState.renders >= 2,
    `mount must render at least twice (initial + post-fetch), got ${pageState.renders}`,
  );

  // 自动取数：恰好调用 1 次（useEffect 的 deps 是 [load]，load 来自 useCallback，
  // 引用稳定，所以不该重复触发；多帧重渲染也不能让它再调一次）。
  assert.equal(calls, 1, `api.knowledgeOverview must be called exactly once, got ${calls}`);
  // 取数完成后渲染 6 张统计卡 + 严重度卡，且不再有 loading 文案。
  const cards = statCards(html);
  assert.equal(cards.length, 6, cards.map((card) => card.label).join(" | "));
  assert.deepEqual(
    cards.map((card) => [card.label, card.value]),
    [
      ["Knowledge packs", "3"],
      ["Exploit surfaces", "1234"],
      ["Capability entries", "4321"],
      ["Signal rules", "77"],
      ["CVE snapshots", "55"],
      ["Covered tech stacks", "12"],
    ],
  );
  assert.doesNotMatch(visible(html), /Loading the knowledge pack/, visible(html));
  await useLanguage("zh-CN");
});

test("the severity bar renders badges, segments and the shared denominator", async () => {
  await useLanguage("en");
  const severity = { critical: 9, high: 12, medium: 4 };
  const html = render(SeverityBar, { severity });
  const summary = severitySummary(severity);

  // 总量由 severitySummary 给（25），渲染层的百分比必须与它同源。
  assert.equal(summary.total, 25);
  const text = visible(html);
  for (const [label, count] of [
    ["Critical", 9],
    ["High", 12],
    ["Medium", 4],
  ])
    assert.match(text, new RegExp(`${label} ${count}\\b`), `${label} ${count}`);
  // 徽标里的数量合计 = 总数（没有词表外键时）。
  const badgeCounts = [...html.matchAll(/<span class="tabular-nums">(\d+)<\/span>/g)].map((m) => Number(m[1]));
  assert.deepEqual(badgeCounts, [9, 12, 4]);
  assert.equal(
    badgeCounts.reduce((sum, n) => sum + n, 0),
    summary.total,
  );

  // 段宽 = 各段 count / summary.total。渲染层若自算一套分母（变异 D：比如只对
  // 出现的档求和、或漏掉词表外键），这里的百分比就对不上。
  assert.deepEqual(barWidths(html), [36, 48, 16]); // 9/25, 12/25, 4/25
  for (const row of Array.from(summary.rows)) {
    if (row.count === 0) continue;
    const width = barWidths(html)[["critical", "high", "medium", "low", "info", "unknown"].indexOf(row.key)];
    assert.equal(width, (row.count / summary.total) * 100, row.key);
  }

  // critical 段存在且用红色（漏档会让它整段消失——这正是复审 C1 的 bug）。
  const classes = barSegmentClasses(html);
  assert.ok(
    classes.some((className) => className.includes("bg-red-600")),
    classes.join(" | "),
  );
  assert.match(html, /class="size-2 rounded-full bg-red-600"/);
  await useLanguage("zh-CN");
});

test("the severity bar aggregates unknown levels into a single other bucket", async () => {
  await useLanguage("en");
  const severity = { weird: 9 };
  const html = render(SeverityBar, { severity });
  const summary = severitySummary(severity);

  // 词表外的键没有文案，但数据必须可见：聚合段 + 「其它严重度」徽标。
  assert.equal(summary.total, 9);
  assert.equal(summary.unknownCount, 9);
  const text = visible(html);
  assert.match(text, /Other severities 9/);
  assert.doesNotMatch(text, /No exploit surfaces yet/);
  // 聚合段用中性灰，宽度同样吃 summary 的分母（9/9 = 100%）。
  assert.deepEqual(barWidths(html), [100]);
  assert.ok(
    barSegmentClasses(html).some((className) => className.includes("bg-muted-foreground/25")),
    barSegmentClasses(html).join(" | "),
  );

  // 已知档 + 词表外键混排时分母必须把两边都算进去（变异 D 的第二个抓手：
  // 若分母只对已知档求和，宽度会是 100% 而不是 25%）。
  const mixed = render(SeverityBar, { severity: { critical: 1, weird: 3 } });
  assert.equal(severitySummary({ critical: 1, weird: 3 }).total, 4);
  assert.deepEqual(barWidths(mixed), [25, 75]);
  await useLanguage("zh-CN");
});

test("a pack whose surfaces are all critical is not reported as having no data", async () => {
  await useLanguage("en");
  const html = render(SeverityBar, { severity: { critical: 9 } });
  const text = visible(html);
  assert.doesNotMatch(text, /No exploit surfaces yet/);
  assert.match(text, /Critical 9/);
  assert.deepEqual(barWidths(html), [100]);
  await useLanguage("zh-CN");
});

test("an empty severity object takes the empty-state branch", async () => {
  await useLanguage("en");
  const html = render(SeverityBar, { severity: {} });
  // 空态守卫（变异 H 删掉它时本用例变红：既没有提示语，也会渲染出空条形图）。
  assert.match(visible(html), /No exploit surfaces yet/);
  assert.doesNotMatch(html, /flex h-2\.5 w-full overflow-hidden/, html);
  assert.equal(barWidths(html).length, 0);
  await useLanguage("zh-CN");
});

// ───────────────── R35：labelKey 必须是静态字符串字面量 ─────────────────
//
// 为什么运行时断言不够：`labelKey: \`knowledge.severity.${key}\`` 在运行期算出来的键
// **完全正确**，渲染/徽标/i18n 查表全都通过，34/34 全绿。但静态守门
// （i18n.test.cjs 里 `ts.isStringLiteral` 那条）只认普通字面量，模板会被静默放过——
// 于是「删掉某个 knowledge.severity.* 资源」这类错误再也没人报红。
// 所以这条守卫必须读**源码文本**，直接判定字面量的书写形式。
test("every severity labelKey is a plain string literal registered in the resources", () => {
  const source = fs.readFileSync(path.join(__dirname, "severity-bar.tsx"), "utf8");
  const tree = ts.createSourceFile("severity-bar.tsx", source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);

  // 只扫 SEVERITY_STYLES 这张表里的 `labelKey:`。
  // 组件里还有一处 `labelKey: level.labelKey`（把表里的键原样传给 row），那是直传、
  // 不是定义，把它算进来会让守卫对着正确的代码报错。
  const table = tree.statements.find(
    (node) =>
      ts.isVariableStatement(node) &&
      node.declarationList.declarations.some((d) => d.name.getText(tree) === "SEVERITY_STYLES"),
  );
  assert.ok(table, "SEVERITY_STYLES declaration not found");
  const labelKeys = [];
  const visit = (node) => {
    if (ts.isPropertyAssignment(node) && node.name.getText(tree) === "labelKey") labelKeys.push(node.initializer);
    ts.forEachChild(node, visit);
  };
  visit(table);

  // 至少 6 个档（critical/high/medium/low/info/unknown）——数量太少说明结构变了，
  // 这条守卫会空转通过，必须直接失败。
  assert.equal(labelKeys.length, 6, `expected 6 labelKey entries, found ${labelKeys.length}`);

  const registered = resources.en.translation;
  for (const initializer of labelKeys) {
    const text = initializer.getText(tree);
    // 形式侧：必须是普通字符串字面量。模板字面量（反引号 / ${}）、拼接、变量引用、
    // 属性访问一律不接受——它们都能在运行期算出正确的键，但静态检查看不见。
    assert.ok(
      ts.isStringLiteral(initializer),
      `labelKey must be a plain string literal (not a template / concat / variable): ${text}`,
    );
    // 内容侧：字面量本身必须已注册，否则运行期会打出裸键。
    assert.ok(registered[initializer.text], `labelKey points at an unregistered i18n key: ${text}`);
    assert.match(initializer.text, /^knowledge\.severity\./, text);
  }

  // 六个档都要被覆盖到（缺一档会被 severity-bar.test.cjs 的 level 测试抓到，
  // 这里再从「字面量集合」侧钉一次，避免 number 与内容脱节）。
  assert.deepEqual(labelKeys.map((initializer) => initializer.text).sort(), [
    "knowledge.severity.critical",
    "knowledge.severity.high",
    "knowledge.severity.info",
    "knowledge.severity.low",
    "knowledge.severity.medium",
    "knowledge.severity.unknown",
  ]);
});

// ───────────── M-1：抽屉接线（真实 page.tsx → PackTable → PackDetailSheet） ─────────────
//
// 复审实测：把 page.tsx 的 `onOpen={setDetailProduct}` 换成 noop（NA）、或把整行
// `<PackDetailSheet .../>` 删掉（NB），上一轮 40 条用例一条都不红。原因是静态渲染里
// 两样东西都不落字：抽屉走 Portal（`<Sheet open>` 输出空串），而 onOpen 只有点下去
// 才执行。这里补上记录式 jsx 运行时（见文件上方）与抽屉的 react 垫片，把「点按钮 →
// 页面状态 → 传给抽屉的 props → 抽屉真的去拉这个产品」整条链路钉住。

// 产品列表的极小 pack（表格只要 product 能渲染出「查看」按钮）。
function drawerPack(product) {
  return { product, entries: [], vulns: [], severity: {}, overrides: [], issues: [] };
}
// 页面 useState 的第 6 个槽位：0=overview 1=loading 2=error 3=packs 4=packsError 5=detailProduct。
function detailProductSlot() {
  return pageState.slots[5];
}
// 渲染一次真实 page.tsx，并记录这一帧创建的组件元素。
function renderPageRecording() {
  jsxLog.length = 0;
  jsxRecording = true;
  try {
    return renderPage();
  } finally {
    jsxRecording = false;
  }
}
// PackTable 的「查看」按钮（en）。用**真实 PackTable** 渲染，不 stub：按钮缺失、
// 或 onOpen 没接到 setDetailProduct，都要让用例红。
function viewButtons() {
  return jsxLog.filter((element) => element.type === Button && element.props.children === "View");
}
// 这一帧传给 PackDetailSheet 的 props（页面永远渲染一个抽屉，product 为 null 时是关着的）。
function drawerElements() {
  return jsxLog.filter((element) => element.type === PackDetailSheet);
}

// ─────────────── Task 5：生成草稿弹窗的接线 ───────────────
// 页面 useState 的第 7/8 个槽位：0=overview 1=loading 2=error 3=packs 4=packsError
// 5=detailProduct 6=generateOpen 7=generateProduct。
function generateOpenSlot() {
  return pageState.slots[6];
}
function generateProductSlot() {
  return pageState.slots[7];
}
// 这一帧传给 GenerateDialog 的 props（页面永远渲染一个弹窗，open=false 时是关着的）。
function generateElements() {
  return jsxLog.filter((element) => element.type === GenerateDialog);
}
// PackTable 行内的「生成」按钮（en = knowledge.packs.generate）。
function packGenerateButtons() {
  return jsxLog.filter((element) => element.type === Button && element.props.children === "Generate");
}
// 度区块的「带缺口生成知识包」按钮（en = knowledge.metrics.fillGap）。
function fillGapButtons() {
  return jsxLog.filter((element) => element.type === Button && element.props.children === "Generate from the gaps");
}
// 两个窗口都有任务、其中一个窗口有漏判 ⇒ 度区块会渲染「带缺口」入口。
function gapMetrics() {
  return {
    window_7d: {
      tasks: 4,
      rounds: 9,
      avg_armed: 1,
      avg_parked: 0,
      avg_na: 0,
      missed_signals: 2,
      orphan_grants: 0,
      revoked_grants: 0,
    },
    window_30d: {
      tasks: 6,
      rounds: 12,
      avg_armed: 1,
      avg_parked: 0,
      avg_na: 0,
      missed_signals: 0,
      orphan_grants: 1,
      revoked_grants: 0,
    },
  };
}

// 单独把抽屉按页面交给它的 props 挂起来，跑它的 useEffect：这一步才证明
// 「抽屉为这个产品请求了一次知识包」，而不只是 props 传对了。
function renderDrawer(props) {
  drawerState.cursor = 0;
  return renderToStaticMarkup(
    React.createElement(I18nextProvider, { i18n }, React.createElement(PackDetailSheet, props)),
  );
}

// 一帧：渲染抽屉 + 按 deps 语义提交它的 effect。依赖没变的 effect 沿用上一帧的
// cleanup、**不重跑**（与 React 的浅比较一致）。「换产品要重新拉取」这条语义全靠
// 这里才测得出：`pack-detail-sheet.tsx` 的 `}, []);` 会让 deps 恒等 ⇒ effect 一次都
// 不重跑 ⇒ 抽屉永久停在旧数据/loading 上，下面的调用次数断言立刻红。
function commitDrawerFrame(props) {
  const html = renderDrawer(props);
  drawerState.renders++;
  const next = drawerState.pending;
  drawerState.pending = [];
  for (let i = 0; i < next.length; i++) {
    const previous = drawerState.committed[i];
    if (previous && sameDeps(previous.deps, next[i].deps)) {
      next[i].cleanup = previous.cleanup;
      continue;
    }
    if (previous?.cleanup) previous.cleanup();
    next[i].cleanup = next[i].effect();
  }
  drawerState.committed = next;
  return html;
}

// 把 setState 打出来的脏帧跑完（等 promise 链 flush → 重渲染 → 重跑变化的 effect）。
// 帧数用尽仍然脏 ⇒ 状态永远稳定不下来，显式抛错（与 mountPage 同型）。
async function drainDrawerFrames(props) {
  let html = "";
  for (let frame = 0; frame < MAX_MOUNT_FRAMES; frame++) {
    await sleep(0);
    if (!drawerState.dirty) break;
    drawerState.dirty = false;
    html = commitDrawerFrame(props);
  }
  if (drawerState.dirty) {
    throw new Error(
      `mountDrawer exceeded ${MAX_MOUNT_FRAMES} frames without reaching a stable state (renders=${drawerState.renders})`,
    );
  }
  return html;
}

// 挂一个**新**抽屉实例并跑完首帧与后续帧。跑完**不卸载**：真实页面里 page.tsx 的
// <PackDetailSheet/> 是长期挂载的，换产品只换 prop 不换实例，所以实例要活到
// unmountDrawer() 为止（mountDrawer 是「挂上再卸掉」的便捷包装）。
async function openDrawer(props) {
  drawerMounting = true;
  drawerState.mounts++;
  drawerState.slots = [];
  drawerState.pending = [];
  drawerState.committed = [];
  drawerState.dirty = false;
  drawerState.renders = 0;
  commitDrawerFrame(props);
  return drainDrawerFrames(props);
}

// **同一个实例**只换 props：不重置槽位、不重新挂载。这是「用户点了另一行」的真实
// 路径，与「重新挂载」是两条不同的路径 —— 前者只有 useEffect 的依赖里有 product
// 才会重新取数，后者怎么都能跑首帧 effect。要钉住依赖就必须走这条。
async function updateDrawer(props) {
  assert.equal(drawerMounting, true, "updateDrawer requires a live drawer instance (call openDrawer first)");
  commitDrawerFrame(props);
  return drainDrawerFrames(props);
}

function unmountDrawer() {
  for (const entry of drawerState.committed) {
    if (entry?.cleanup) entry.cleanup();
  }
  drawerState.committed = [];
  drawerState.pending = [];
  drawerMounting = false;
}

async function mountDrawer(props) {
  try {
    return await openDrawer(props);
  } finally {
    unmountDrawer();
  }
}

test("clicking a pack row hands that product to the detail drawer, closing clears it", async () => {
  resetPage();
  await useLanguage("en");
  const requested = [];
  drawerState.calls = { pack: 0, overview: 0 };
  drawerState.api = {
    knowledgePack: (product) => {
      requested.push(product);
      return Promise.resolve(drawerPack(product));
    },
    knowledgeOverview: () => Promise.resolve({ overridden: {} }),
  };

  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => Promise.resolve({ loaded: 2, total: 2, products: [drawerPack("alpha"), drawerPack("beta")] }),
  });

  // ① 取数 → 真实 PackTable 渲染出每行一个「查看」按钮；此时还没有选中产品。
  renderPageRecording();
  assert.equal(detailProductSlot(), null, "no product is selected before the first click");
  assert.equal(viewButtons().length, 2, "every pack row renders its view button");
  assert.equal(drawerElements().length, 1, "the page renders exactly one detail drawer");
  assert.equal(drawerElements()[0].props.product, null, "the drawer starts closed");

  // ② 点第一行「查看」⇒ setDetailProduct("alpha")（NA：写成 noop 时这里恒 null）。
  viewButtons()[0].props.onClick();
  assert.equal(detailProductSlot(), "alpha", "the row's view button selects that row's product");

  // ③ 重渲染后抽屉**收到** product（NB：删掉 <PackDetailSheet/> 时这里没有元素）。
  renderPageRecording();
  const opened = drawerElements();
  assert.equal(opened.length, 1, "the page must still hand the drawer its product prop");
  assert.equal(opened[0].props.product, "alpha", "the drawer receives the selected product");
  assert.equal(typeof opened[0].props.onOpenChange, "function", "the drawer keeps its close wiring");

  // ④ 抽屉拿着这份 props 真挂一次：为 alpha 请求一次知识包，且只请求一次。
  await mountDrawer({ product: opened[0].props.product, onOpenChange: opened[0].props.onOpenChange });
  assert.equal(
    drawerState.calls.pack,
    1,
    `the drawer must request the pack exactly once; got ${drawerState.calls.pack}`,
  );
  assert.deepEqual(requested, ["alpha"], "the drawer requests the product the user clicked");

  // ⑤ 抽屉请求关闭 ⇒ 页面把 detailProduct 置回 null；open=true 不许清空。
  opened[0].props.onOpenChange(true);
  assert.equal(detailProductSlot(), "alpha", "open=true must not clear the selection");
  opened[0].props.onOpenChange(false);
  assert.equal(detailProductSlot(), null, "closing the drawer must clear the selection");
  renderPageRecording();
  assert.equal(drawerElements()[0].props.product, null, "a closed drawer renders with product=null");

  // ⑥ 换一个产品 ⇒ 页面把**新**产品交给抽屉（引用/参数都不能停在 alpha 上）。
  //    注意：这里走的是「重新挂载」路径（mountDrawer 每次清空槽位），只证明页面侧
  //    的接线对；「同一实例、props 变更 ⇒ effect 重跑」由下一条用例单独钉住。
  viewButtons()[1].props.onClick();
  assert.equal(detailProductSlot(), "beta", "switching rows switches the selection");
  renderPageRecording();
  const switched = drawerElements()[0];
  assert.equal(switched.props.product, "beta", "the drawer follows the newly selected product");
  await mountDrawer({ product: switched.props.product, onOpenChange: switched.props.onOpenChange });
  assert.equal(drawerState.calls.pack, 2, "switching products requests the pack again");
  assert.deepEqual(requested, ["alpha", "beta"], "the second request carries the new product");

  await useLanguage("zh-CN");
});

// M-1 的第 5 条（复审 Medium-1）：上面那条用例的「换产品」是**重新挂载**（mountDrawer
// 每次都清空槽位），所以即使 `pack-detail-sheet.tsx` 的 useEffect 依赖写成 `}, []);`
// 也照样绿——重挂载时首帧 effect 总会跑一次。真实页面里不是这样：page.tsx 的
// <PackDetailSheet/> 长期挂载，用户点另一行只是**换 prop**，effect 不重跑就永久停在
// 旧数据上（首帧 product 为 null 时甚至永久停在 loading）。这条用例只走「同一实例、
// 换 props」这条路径，且不碰页面渲染（renderPage 会重置抽屉槽位，等于偷偷重挂）。
test("the same drawer instance refetches when it receives a new product prop", async () => {
  resetPage();
  await useLanguage("en");
  const requested = [];
  const statusAtRequest = [];
  drawerState.calls = { pack: 0, overview: 0 };
  drawerState.mounts = 0;
  drawerState.api = {
    knowledgePack: (product) => {
      requested.push(product);
      // 发起请求的那一刻抽屉应当是 loading：说明换产品时旧数据被清掉了，
      // 不会出现「标题是 beta、内容还是 alpha」的错位。
      statusAtRequest.push(drawerState.slots[0]?.status ?? null);
      return Promise.resolve(drawerPack(product));
    },
    knowledgeOverview: () => Promise.resolve({ overridden: {} }),
  };

  try {
    // ① 挂一次：抽屉为 alpha 请求一次知识包并落到 ready。
    await openDrawer({ product: "alpha", onOpenChange: noop });
    assert.equal(
      drawerState.calls.pack,
      1,
      `the drawer must request the pack exactly once on mount; got ${drawerState.calls.pack}`,
    );
    assert.deepEqual(requested, ["alpha"], "the first request carries the mounted product");
    assert.equal(drawerState.slots[0]?.status, "ready", "the first product settles to ready");
    assert.equal(drawerState.slots[0]?.pack?.product, "alpha", "the drawer holds the first product's pack");

    // ② **同一个实例**收到 beta（不重置槽位、不重新挂载）：effect 的依赖里必须有
    //    product，否则它一次都不会重跑（`}, []);` 时下面的次数/实参断言直接红）。
    await updateDrawer({ product: "beta", onOpenChange: noop });
    assert.equal(drawerState.mounts, 1, "the product switch must reuse the mounted instance, not remount it");
    assert.equal(
      drawerState.calls.pack,
      2,
      `a new product prop must trigger a fresh request; got ${drawerState.calls.pack}`,
    );
    assert.deepEqual(requested, ["alpha", "beta"], "the requests carry the products in order");
    assert.deepEqual(statusAtRequest, ["loading", "loading"], "every fetch first resets the pane to loading");
    assert.equal(drawerState.slots[0]?.pack?.product, "beta", "the drawer shows the new pack, not the stale one");
  } finally {
    unmountDrawer();
    await useLanguage("zh-CN");
  }
});

// ─────────────── Task 5：页面 ↔ 生成草稿弹窗的接线 ───────────────
//
// 两处入口都要落到「弹窗真的打开、且带着正确的预填产品名」：
//   - PackTable 行内「生成」⇒ 预填该行的产品名；
//   - 度区块「带缺口生成」⇒ 预填**空串**（产品名由用户在弹窗里填）。
// 只断言 setState 的槽位不够：把 <GenerateDialog> 整个删掉时槽位照样对，页面也照样
// 什么都不显示。所以两条用例都同时断言「槽位」与「这一帧传给弹窗的 props」。

test("the packs table generate button opens the draft dialog with that product", async () => {
  resetPage();
  await useLanguage("en");
  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => Promise.resolve({ loaded: 2, total: 2, products: [drawerPack("alpha"), drawerPack("beta")] }),
  });

  renderPageRecording();
  assert.equal(generateOpenSlot(), false, "the dialog starts closed");
  assert.equal(generateProductSlot(), "", "no product is prefilled before the first click");
  const buttons = packGenerateButtons();
  assert.equal(buttons.length, 2, "every pack row renders its generate button");
  assert.equal(generateElements().length, 1, "the page always renders exactly one draft dialog");
  assert.equal(generateElements()[0].props.open, false, "the dialog starts closed");

  // 点第二行「生成」⇒ 预填 beta 并打开（写成 noop 时这里恒空串/false）。
  buttons[1].props.onClick();
  assert.equal(generateProductSlot(), "beta", "the row's generate button prefills that row's product");
  assert.equal(generateOpenSlot(), true, "the row's generate button opens the dialog");

  // 重渲染后弹窗**收到** props（删掉 <GenerateDialog/> 时这里没有元素）。
  renderPageRecording();
  const dialogs = generateElements();
  assert.equal(dialogs.length, 1, "the page must still hand the dialog its props");
  assert.equal(dialogs[0].props.open, true, "the dialog receives open=true");
  assert.equal(dialogs[0].props.initialProduct, "beta", "the dialog receives the clicked product");
  assert.equal(typeof dialogs[0].props.onOpenChange, "function", "the dialog keeps its close wiring");
  assert.equal(typeof dialogs[0].props.onCreated, "function", "the dialog keeps its created wiring");
  await useLanguage("zh-CN");
});

test("the metrics fill-gap button opens the draft dialog with an empty product", async () => {
  resetPage();
  await useLanguage("en");
  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture({ metrics: gapMetrics() })),
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
  });

  renderPageRecording();
  assert.equal(generateOpenSlot(), false, "the dialog starts closed");
  const gaps = fillGapButtons();
  assert.equal(gaps.length, 1, "a window with missed signals renders exactly one fill-gap button");

  gaps[0].props.onClick();
  assert.equal(generateOpenSlot(), true, "the fill-gap button opens the dialog");
  assert.equal(generateProductSlot(), "", "the fill-gap entry prefills no product");

  renderPageRecording();
  const dialogs = generateElements();
  assert.equal(dialogs.length, 1);
  assert.equal(dialogs[0].props.open, true);
  assert.equal(dialogs[0].props.initialProduct, "", "an empty prefill makes the user name the product");
  await useLanguage("zh-CN");
});

// ─────────────── 页头「新建知识包」：新建**新**产品的唯一稳定入口 ───────────────
//
// 之前的两个入口都覆盖不到「一个产品都还没有」的情况：行内「生成」只存在于已有
// 产品的行里；「带缺口生成」只在**有漏判候选**时出现（没缺口时给这个按钮等于鼓励
// 用户重复生成一份没问题的知识包）。于是「我要新建一个 weblogic」这件事在页面上
// 根本没有入口 —— 用户只能看到「没有创建按钮，不知道怎么建」。
// 页头这个按钮恒显示（连空态/错误态都在），预填空产品名：名字由用户在弹窗里填。
function createNewButtons() {
  // 按钮的 children 是 [图标元素, 文案]，所以按「数组里含这个字符串」找，
  // 不能像行内按钮那样按 children === "..." 精确比。
  return jsxLog.filter(
    (element) =>
      element.type === Button &&
      Array.isArray(element.props.children) &&
      element.props.children.some((child) => typeof child === "string" && child.includes("New knowledge pack")),
  );
}

test("the header create button opens the draft dialog with an empty product even with no packs", async () => {
  resetPage();
  await useLanguage("en");
  await runLoadWith({
    // 一个产品都还没有（空态）：这正是「我要新建一个产品」的时刻。
    knowledgeOverview: () => Promise.resolve(overviewFixture({ products_loaded: 0, products_total: 0 })),
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
  });

  renderPageRecording();
  const buttons = createNewButtons();
  assert.equal(buttons.length, 1, "the header always renders exactly one create button");
  assert.equal(generateOpenSlot(), false, "the dialog starts closed");

  buttons[0].props.onClick();
  assert.equal(generateOpenSlot(), true, "the create button opens the dialog");
  assert.equal(generateProductSlot(), "", "the create entry prefills no product");

  renderPageRecording();
  const dialogs = generateElements();
  assert.equal(dialogs.length, 1);
  assert.equal(dialogs[0].props.open, true);
  assert.equal(dialogs[0].props.initialProduct, "", "an empty prefill makes the user name the new product");
  await useLanguage("zh-CN");
});

// ─────────────────────── Task 6：草稿区与会话抽屉的接线 ───────────────────────
//
// 这一层的错误同样是「界面上看不出来」的：
//   - onCreated 只给 product + conversationId，**没有 draft id**。若图省事临时拼一个
//     半个 KnowledgeDraft 打开抽屉，抽屉会拿一个不存在的会话去轮询，用户看到的是
//     永远空白的会话 —— 所以「抽屉拿到的是列表里的**那个**对象」必须按身份断言。
//   - 找不到草稿时（还没落库）**不能**打开抽屉；也不能把上一次打开的草稿继续留着，
//     否则用户以为刚生成的那份已经在聊了。
//   - 列表行的「会话」按钮与 onCreated 必须开的是**同一个**抽屉实例。

// 页面 useState 的第 9、10 个槽位：0=overview 1=loading 2=error 3=packs 4=packsError
// 5=detailProduct 6=generateOpen 7=generateProduct 8=drafts 9=chatDraft。
function draftsSlot() {
  return pageState.slots[8];
}
function chatDraftSlot() {
  return pageState.slots[9];
}
function draftListElements() {
  return jsxLog.filter((element) => element.type === DraftList);
}
function chatElements() {
  return jsxLog.filter((element) => element.type === KnowledgeAuthorChat);
}
// 一份完整的 KnowledgeDraft（types.ts:2447）。字段给全，避免用例之间靠 undefined 撞运气。
function draftFixture(overrides = {}) {
  return {
    id: "d1",
    product: "weblogic",
    conversation_id: "7",
    status: "editing",
    dir: "/tmp/d1",
    validation: "",
    created_at: "2026-12-01T10:00:00Z",
    updated_at: "2026-12-10T09:30:00Z",
    ...overrides,
  };
}

test("the draft dialog's onCreated opens the chat drawer with the real draft object", async () => {
  resetPage();
  await useLanguage("en");

  // 两个「只差一个字段」的诱饵：只比对 product 或只比对 conversation_id 都会挑错。
  const decoyProduct = draftFixture({ id: "d8", product: "weblogic", conversation_id: "41" });
  const decoySession = draftFixture({ id: "d9", product: "struts2", conversation_id: "42" });
  const wanted = draftFixture({ id: "d7", product: "weblogic", conversation_id: "42" });
  let draftCalls = 0;

  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
    knowledgeDrafts: () => {
      draftCalls++;
      return Promise.resolve([decoyProduct, decoySession, wanted]);
    },
  });

  renderPageRecording();
  assert.equal(chatDraftSlot(), null, "the drawer starts closed");
  assert.equal(draftCalls, 1, "the page load fetches the draft list once");

  // 生产位置：生成弹窗回调（Task 5 的接口是 (product, conversationId)）。
  generateElements()[0].props.onCreated("weblogic", "42");
  await sleep(0);
  await sleep(0);

  assert.equal(draftCalls, 2, "onCreated refetches the draft list instead of guessing");
  assert.equal(chatDraftSlot(), wanted, "the drawer is opened with product AND conversation_id matched");

  renderPageRecording();
  const drawers = chatElements();
  assert.equal(drawers.length, 1, "the page always renders exactly one chat drawer");
  assert.equal(drawers[0].props.draft, wanted, "the drawer receives that very draft object");
  assert.equal(typeof drawers[0].props.onOpenChange, "function", "the drawer keeps its close wiring");
  assert.equal(typeof drawers[0].props.onValidated, "function", "the drawer can ask for a refresh");
  await useLanguage("zh-CN");
});

test("onCreated leaves the drawer closed when the new draft is not listed yet", async () => {
  resetPage();
  await useLanguage("en");

  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
    knowledgeDrafts: () => Promise.resolve([draftFixture({ id: "d1", product: "other", conversation_id: "3" })]),
  });
  renderPageRecording();

  generateElements()[0].props.onCreated("weblogic", "42");
  await sleep(0);
  await sleep(0);

  assert.equal(chatDraftSlot(), null, "no drawer without a real draft (never a fabricated one)");
  renderPageRecording();
  assert.equal(chatElements().length, 1, "the drawer is still mounted");
  assert.equal(chatElements()[0].props.draft, null, "and stays closed");
  await useLanguage("zh-CN");
});

test("a draft row's chat button opens the same drawer instance", async () => {
  resetPage();
  await useLanguage("en");

  const draft = draftFixture({ id: "d5", product: "weblogic", conversation_id: "7" });
  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
    knowledgeDrafts: () => Promise.resolve([draft]),
  });
  renderPageRecording();

  assert.equal(draftsSlot().length, 1, "the fetched drafts reach the page state");
  assert.equal(draftListElements().length, 1, "the page renders exactly one draft list");
  assert.equal(draftListElements()[0].props.drafts.length, 1, "and hands it the loaded rows");
  assert.equal(chatDraftSlot(), null, "the drawer starts closed");

  const chatButtons = jsxLog.filter((element) => element.type === Button && element.props.children === "Chat");
  assert.equal(chatButtons.length, 1, "the draft row offers one chat button");
  chatButtons[0].props.onClick();
  assert.equal(chatDraftSlot(), draft, "clicking Chat opens that draft");

  renderPageRecording();
  assert.equal(chatElements()[0].props.draft, draft, "the drawer receives the row's draft");
  await useLanguage("zh-CN");
});

// ─────────────── 终审 Medium 1：草稿「取不到」≠「本来就没有」───────────────
//
// 原实现的 catch 只 `setDrafts([])` + 一次 toast ⇒ DraftList 因 rows.length === 0
// 渲染 knowledge.drafts.empty「还没有草稿。」——把「取数失败」说成「本来就没有」，
// 与本页产品列表（packsError ⇒ 错误提示 + 重试）的口径自相矛盾。toast 会消失，
// 假陈述会一直留在页面上。
//
// 下面两条用例必须互相**区分**：一条失败、一条空数据，各自只认自己那句话。
// 只断言「有字」或者只断言一种状态，都抓不住这个 Medium。

// 页面 useState 的第 11 个槽位：0=overview 1=loading 2=error 3=packs 4=packsError
// 5=detailProduct 6=generateOpen 7=generateProduct 8=drafts 9=chatDraft 10=draftsError。
function draftsErrorSlot() {
  return pageState.slots[10];
}
// 草稿区的两句文案（en）：错误态用 loadFailed，空态用 empty。两者必须互斥。
function draftsErrorCopy() {
  return i18n.t("knowledge.drafts.loadFailed", { message: " " }).trim();
}
function draftsEmptyCopy() {
  return i18n.t("knowledge.drafts.empty");
}
// 草稿区里的「重试」按钮（en = common.retry）：children 是 [<RefreshCwIcon/>, "Retry"]。
function draftRetryButtons() {
  return jsxLog.filter(
    (element) =>
      element.type === Button && Array.isArray(element.props.children) && element.props.children.includes("Retry"),
  );
}

test("a failed draft fetch renders a persistent error, never the empty state", async () => {
  resetPage();
  await useLanguage("en");

  // 真实形状的错误：管理后台 PostgreSQL 没连上时后端对 /knowledge/drafts 就发这个 503。
  const failure = apiError(503, "管理后台数据源(PostgreSQL)未连接");
  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
    knowledgeDrafts: () => Promise.reject(failure),
  });

  const text = visible(renderPageRecording());
  // 1) 渲染的是**错误**文案（knowledge.drafts.loadFailed）…
  assert.ok(text.includes(draftsErrorCopy()), `取数失败必须渲染错误文案，实际渲染：${text}`);
  // 2) …而且**没有**把失败说成「还没有草稿。」（这一条是 Medium 的本体）。
  assert.equal(
    text.includes(draftsEmptyCopy()),
    false,
    "草稿取数失败时说「还没有草稿。」= 把「取不到」说成「本来就没有」",
  );
  // 3) 错误是**持久状态**，不是一闪而过的 toast：原始错误留在页面状态里。
  assert.equal(draftsErrorSlot(), failure, "页面必须把原始 error 存进 draftsError 槽位（引用不变）");
  assert.deepEqual(draftsSlot(), [], "失败时列表要清空：留着上一轮的草稿会被当成当前真实状态");
  // 4) 错误必须**交给草稿区**，否则它仍然按 rows.length 渲染空态。
  assert.equal(draftListElements().length, 1, "页面永远渲染一个草稿区");
  assert.equal(draftListElements()[0].props.error, failure, "草稿区必须拿到 error（否则它就是空态）");
  assert.equal(typeof draftListElements()[0].props.onRetry, "function", "错误态要有重试入口");
  // 5) 重试按钮真的渲染出来了（不是只挂在 props 上）。
  assert.equal(draftRetryButtons().length, 1, "错误态必须渲染一个「重试」按钮");
  await useLanguage("zh-CN");
});

test("an empty draft list renders the empty state, not an error", async () => {
  resetPage();
  await useLanguage("en");

  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
    // 取数**成功**且确实是空列表：这才轮得到「还没有草稿。」。
    knowledgeDrafts: () => Promise.resolve([]),
  });

  const text = visible(renderPageRecording());
  assert.ok(text.includes(draftsEmptyCopy()), `空列表必须渲染空态文案，实际渲染：${text}`);
  // 空态**不能**出现错误文案（否则错误态与空态在界面上分不开）。
  assert.equal(text.includes(draftsErrorCopy()), false, "没有错误的时候不能渲染错误提示");
  assert.equal(draftsErrorSlot(), null, "成功取数要把 draftsError 清回 null");
  assert.equal(draftListElements()[0].props.error, null, "空数据不是错误：error 必须是 null");
  await useLanguage("zh-CN");
});

test("a successful draft fetch after a failure clears the error state", async () => {
  resetPage();
  await useLanguage("en");

  let calls = 0;
  await runLoadWith({
    knowledgeOverview: () => Promise.resolve(overviewFixture()),
    knowledgePacks: () => Promise.resolve({ loaded: 0, total: 0, products: [] }),
    knowledgeDrafts: () => {
      calls++;
      // 第一次失败、第二次成功：重试路径必须真的把错误态收掉。
      return calls === 1 ? Promise.reject(apiError(500, "读取草稿失败: boom")) : Promise.resolve([draftFixture()]);
    },
  });
  assert.equal(calls, 1, "页面 load 取一次草稿");
  assert.ok(visible(renderPageRecording()).includes(draftsErrorCopy()), "第一次失败后是错误态");

  // 生产位置：草稿区「重试」按钮 → 页面的 onRetry。
  draftRetryButtons()[0].props.onClick();
  await sleep(0);
  await sleep(0);

  assert.equal(calls, 2, "重试必须真的重新取一次草稿（onRetry 不能是 noop）");
  const text = visible(renderPageRecording());
  assert.equal(text.includes(draftsErrorCopy()), false, "重试成功后错误态必须消失");
  assert.ok(text.includes(draftsEmptyCopy()) === false, "拿到草稿时既不显示错误、也不显示空态");
  assert.equal(draftsErrorSlot(), null, "成功后 draftsError 要清回 null");
  assert.equal(draftsSlot().length, 1, "重试拿到的草稿进入页面状态");
  await useLanguage("zh-CN");
});
