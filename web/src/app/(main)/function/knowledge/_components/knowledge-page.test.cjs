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

test("a not-installed 503 renders the not-installed branch instead of a load failure", async () => {
  await useLanguage("en");
  const html = render(KnowledgeView, {
    overview: null,
    loading: false,
    error: { err: apiError(503, "未安装知识包") },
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
    error: { err: apiError(503, "未找到可用的校验器 /packs/x：no python") },
    onRetry: noop,
  });
  const validatorText = visible(validator);
  assert.match(validatorText, /Could not load the knowledge pack/);
  assert.match(validatorText, /未找到可用的校验器 \/packs\/x：no python/);
  assert.doesNotMatch(validatorText, /Knowledge pack is not installed/);
});

test("other load failures render the failure alert with the server text", async () => {
  await useLanguage("en");
  const html = render(KnowledgeView, {
    overview: null,
    loading: false,
    error: { err: apiError(500, "boom") },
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
  // R25/M2 回归网。整个用例只用**同一个**错误对象：如果页面在 catch 时就把文案
  // 固化成字符串，第二次渲染（切语言）不可能变；能变就证明映射发生在渲染期。
  const error = { err: apiError(500, "boom") };
  const props = { overview: null, loading: false, error, onRetry: noop };

  await useLanguage("en");
  const english = visible(render(KnowledgeView, props));
  assert.match(english, /Could not load the knowledge pack: boom/);

  await useLanguage("zh-CN");
  const chinese = visible(render(KnowledgeView, props));
  assert.match(chinese, /加载知识包失败：boom/);
  assert.doesNotMatch(chinese, /Could not load/, chinese);

  // 未安装分支的标题同样要跟着语言走（它不是 catch 时固化的常量）。
  const notInstalled = { err: apiError(503, "未安装知识包") };
  assert.match(visible(render(KnowledgeView, { ...props, error: notInstalled })), /未安装知识包/);
  await useLanguage("en");
  assert.match(visible(render(KnowledgeView, { ...props, error: notInstalled })), /Knowledge pack is not installed/);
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
