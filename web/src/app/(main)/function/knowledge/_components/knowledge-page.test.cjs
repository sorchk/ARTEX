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
const pageState = {
  slots: [],
  cursor: 0,
  loadCallback: null,
  api: { knowledgeOverview: () => Promise.reject(new Error("api stub not configured")) },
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
  const custom = (id) =>
    id.endsWith(".css")
      ? {}
      : moduleStubs.has(id)
        ? moduleStubs.get(id)
        : id === "react" && pageReactShim && file.endsWith("/knowledge/page.tsx")
          ? pageReactShim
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
// 做法：给 page.tsx 单独挂一个 react 垫片，useState 落到可写的槽位数组上
// （槽位下标就是 page.tsx 里 useState 的声明顺序：0=overview、1=loading、2=error），
// useCallback 把 load 引用交出来，useEffect 不执行（测试自己决定何时调 load）。
// 垫片是**渲染期**读 pageState 的，所以装载顺序无关。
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
        },
      ];
    },
    useCallback(fn) {
      pageState.loadCallback = fn;
      return fn;
    },
    useEffect() {
      // 不自动跑：测试要显式控制「装载 → 触发 load → 等 promise settle」的时序。
    },
  };
  moduleStubs.set("@/lib/api", { api: { knowledgeOverview: (...args) => pageState.api.knowledgeOverview(...args) } });
}
installPageHarness();

const pageUrl = path.join(base, "src/app/(main)/function/knowledge/page.tsx");
const KnowledgePage = load(pageUrl).default;

// 把页面摆回初始态（loading=true、无数据、无错误），并清掉上一用例残留的失败。
// 槽位清空后 useState 会重新采用各自的 initial（overview=null、loading=true、error=null）。
function resetPage() {
  pageState.slots = [];
  pageState.cursor = 0;
  pageState.loadCallback = null;
}
// 渲染一次真实 page.tsx：顺带把 load 引用捕获出来（首次渲染时 useCallback 会跑）。
function renderPage() {
  pageState.cursor = 0;
  return renderToStaticMarkup(React.createElement(I18nextProvider, { i18n }, React.createElement(KnowledgePage)));
}
// 触发生产位置的 load()，并把 API 结果/错误灌进去。返回 promise 供 await。
async function runLoad(outcome) {
  pageState.api = {
    knowledgeOverview: () => (outcome instanceof Error ? Promise.reject(outcome) : Promise.resolve(outcome)),
  };
  renderPage(); // 确保 loadCallback 已捕获（幂等）
  assert.equal(typeof pageState.loadCallback, "function", "page.tsx must expose load via useCallback");
  pageState.loadCallback();
  // flush promise 链（then → catch → finally），setState 是同步写槽位。
  await new Promise((resolve) => setTimeout(resolve, 0));
  await new Promise((resolve) => setTimeout(resolve, 0));
}
// 页面当前的 error 槽位（page.tsx 里 useState 的第 3 个：0=overview 1=loading 2=error）。
function pageErrorSlot() {
  return pageState.slots[2];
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
  assert.doesNotMatch(lookalikeText, /Knowledge pack is not installed$/, lookalikeText);
  assert.equal(statCards(lookalike).length, 0);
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
});

test("a fully failed product load keeps the cards, shows zero and flags the products card red", async () => {
  await useLanguage("en");
  const html = render(KnowledgeView, {
    overview: overviewFixture({ products_loaded: 0, products_total: 3, severity: { critical: 1 } }),
    loading: false,
    error: null,
    onRetry: noop,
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

  // 已知并接受（brief N6）：全失败时严重度条仍按现有数据渲染，空态文案由 Task 3 处理。
  assert.match(visible(html), /Severity distribution/);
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
});

test("a pack whose surfaces are all critical is not reported as having no data", async () => {
  await useLanguage("en");
  const html = render(SeverityBar, { severity: { critical: 9 } });
  const text = visible(html);
  assert.doesNotMatch(text, /No exploit surfaces yet/);
  assert.match(text, /Critical 9/);
  assert.deepEqual(barWidths(html), [100]);
});

test("an empty severity object takes the empty-state branch", async () => {
  await useLanguage("en");
  const html = render(SeverityBar, { severity: {} });
  // 空态守卫（变异 H 删掉它时本用例变红：既没有提示语，也会渲染出空条形图）。
  assert.match(visible(html), /No exploit surfaces yet/);
  assert.doesNotMatch(html, /flex h-2\.5 w-full overflow-hidden/, html);
  assert.equal(barWidths(html).length, 0);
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
