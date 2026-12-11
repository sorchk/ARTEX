const fs = require("node:fs"),
  path = require("node:path"),
  vm = require("node:vm"),
  { createRequire } = require("node:module");

// 产品包表格的渲染级回归网（Task 3）。
//
// 为什么不能只靠 i18n 守门：那条守门只检查「字面量键是否注册」和「没有硬编码中文」，
// 看不见「有 issue 的行有没有真的标红」「issue 超过 3 条有没有折叠」「overrides 为
// null 会不会崩」这类**行为**。这些正是本任务的核心口径，所以按 Task 2 已经建立的
// 手法（vm 转译 + react-dom/server 渲染 + 同一份 i18n 资源）逐条钉住：
//   ① 有 issue 的产品整行标红；② 状态列列出 message，超过 3 条显示「还有 N 条」；
//   ③ 无 issue 的行不标红（反向断言，避免「一律标红」也算通过）；④ 空态 Empty；
//   ⑤ 严重度列真的复用 SeverityBar（含 critical 档与共享分母）；
//   ⑥ overrides 为 null 时不崩。外加两条机械性但会抓真错的：列顺序/计数不串列、
//   「查看」「生成知识包」按钮把**正确的产品名**交给回调。
//
// 装载手法与 knowledge-page.test.cjs 完全一致（同一套 load / moduleStubs / render），
// 不另造装置：这样两个文件对「组件在 Node 里怎么跑」只有一种解释。

const base = path.resolve(__dirname, "../../../../../..");
const req = createRequire(`${base}/package.json`);
const ts = req("typescript");
const React = req("react");
const { renderToStaticMarkup } = req("react-dom/server");
const { I18nextProvider } = req("react-i18next");

const cache = new Map();
// 模块级替身：只替 i18n hook（它的职责是「拿当前语言的 t」，与本次被测的行为无关）。
// 用真实 react-i18next 也可以，但那样「直接调用组件函数取元素树」那条用例就跑不了
// （真实 hook 需要渲染器），而「按钮把哪个产品名交给回调」只有元素树能证明。
const moduleStubs = new Map();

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
  // 与 knowledge-page.test.cjs 同一套解析顺序，只是写成先后判断而不是嵌套三元
  // （嵌套三元会多吃一条 biome noNestedTernary 警告，本体在那边也没必要）。
  const custom = (id) => {
    if (id.endsWith(".css")) return {};
    if (moduleStubs.has(id)) return moduleStubs.get(id);
    if (id.startsWith("@/")) return load(`${base}/src/${id.slice(2)}`);
    if (id.startsWith(".")) return load(path.resolve(path.dirname(file), id));
    return req(id);
  };
  vm.runInThisContext(`(function(require,module,exports,__filename,__dirname){${compiled}\n})`, {
    filename: file,
  })(custom, mod, mod.exports, file, path.dirname(file));
  return mod.exports;
}

const { createAppI18n } = load(`${base}/src/i18n/instance.ts`);
const i18n = createAppI18n();
const noop = () => undefined;
// t 必须**读时**取当前语言（渲染/直接调用都发生在 changeLanguage 之后）。
moduleStubs.set("@/i18n/use-live-translation", {
  useLiveTranslation: () => ({
    t: (key, opts) => i18n.t(key, opts),
    liveT: (key, opts) => i18n.t(key, opts),
  }),
});

const { PackTable } = load(path.join(__dirname, "pack-table.tsx"));

const assert = require("node:assert/strict");
const test = require("node:test");

function render(props) {
  return renderToStaticMarkup(React.createElement(I18nextProvider, { i18n }, React.createElement(PackTable, props)));
}
function visible(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/g, "")
    .replace(/<style[\s\S]*?<\/style>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}
// 按 <tr> 切行并拆出每个 <td> 的**内部 HTML**（保留标签：类名/徽标/条形图都在里面）。
// 表格是这份组件唯一的结构输出，按结构断言比按整页纯文本可靠：后者分不清
// 「哪一行的类名」和「哪个单元格里的文字」。
function rows(html) {
  const start = html.indexOf('data-slot="table-body"');
  assert.notEqual(start, -1, "the pack table must render a table body");
  return [...html.slice(start).matchAll(/<tr data-slot="table-row"([^>]*)>([\s\S]*?)<\/tr>/g)].map((m) => ({
    className: (m[1].match(/class="([^"]*)"/) || ["", ""])[1],
    cells: [...m[2].matchAll(/<td data-slot="table-cell"[^>]*>([\s\S]*?)<\/td>/g)].map((c) => c[1]),
  }));
}
// 列序（Interfaces 里写死的）：产品 / 利用面 / CVE / 严重度 / 覆盖能力 / 状态 / 操作。
const COL = { product: 0, entries: 1, vulns: 2, severity: 3, overrides: 4, status: 5, actions: 6 };
function cell(row, index) {
  assert.ok(row.cells[index] !== undefined, `row must have a column at index ${index}`);
  return row.cells[index];
}
function cellText(row, index) {
  return visible(cell(row, index));
}
// 条形图每段的百分比宽度（SeverityBar 的唯一结构特征：宽度 = count / 共享分母）。
function barWidths(html) {
  return [...html.matchAll(/style="width:([\d.]+)%"/g)].map((m) => Number(m[1]));
}

function issue(product, ref, message) {
  return { product, kind: "product_load_failed", ref, message };
}
function entry(name) {
  return {
    entry: name,
    name,
    surface: "http",
    cves: [],
    severity_hint: "high",
    product: "alpha",
    source_file: "alpha/playbook.yaml",
  };
}
function vuln(cve) {
  return {
    cve,
    product: "alpha",
    severity: "high",
    surface: "http",
    summary: "",
    playbook_entry: "",
    affected_versions: [],
  };
}
// 每个字段给**互不相同**的数量：entries=2 / vulns=3 / overrides=1。
// 串列（把 entries 与 vulns 对调、或把 overrides 的 .length 写成别的集合）会被抓到。
function packFixture(patch = {}) {
  return {
    product: "alpha",
    entries: [entry("e1"), entry("e2")],
    vulns: [vuln("CVE-1"), vuln("CVE-2"), vuln("CVE-3")],
    severity: { critical: 1, high: 2 },
    overrides: ["db.query_read"],
    issues: [],
    ...patch,
  };
}

test("a pack with issues renders a fully red row and lists its issue messages", async () => {
  await i18n.changeLanguage("en");
  const html = render({
    packs: [
      packFixture({ product: "alpha", issues: [issue("alpha", "alpha/playbook.yaml", "e1 is missing")] }),
      packFixture({ product: "beta" }),
    ],
    onOpen: noop,
    generating: null,
    onGenerate: noop,
  });
  const r = rows(html);
  assert.equal(r.length, 2, "one row per pack");

  // ① 有 issue 的行**整行**标红：类名必须落在 <tr> 上，不能只标某个单元格——
  // 否则「这一行有问题」在视觉上会被读成「这一格有问题」。
  assert.match(r[0].className, /text-rose-600/, r[0].className);
  assert.equal(cellText(r[0], COL.product), "alpha");

  // ② 状态列列出 issue 的 message 与条数徽标。
  const status = cellText(r[0], COL.status);
  assert.match(status, /e1 is missing/, status);
  // 1 个 issue ⇒ 徽标要说 1（i18next 的单数回退；「1 issues」这种语法错也算失败）。
  assert.match(status, /\b1 issue\b/, status);

  // ③ 徽标必须是 destructive（红色）变体。brief 要求「有 issue ⇒ 红色 Badge」，
  // 而上一条只断言了**文案**：把 variant="destructive" 去掉时徽标变灰/无色，
  // 文案一字不变 ⇒ 全绿（复审 M-3 实测 34/34）。所以这里断言 Badge 真实产出的
  // **标记**：data-variant 与 destructive 配色类（Badge 由 cva 生成，两者同源）。
  const badgeTag = (cell(r[0], COL.status).match(/<span data-slot="badge"[^>]*>/) || [""])[0];
  assert.notEqual(badgeTag, "", `the issue count must be rendered as a Badge, got: ${cell(r[0], COL.status)}`);
  assert.match(badgeTag, /data-variant="destructive"/, badgeTag);
  assert.match(badgeTag, /text-destructive/, badgeTag);
  await i18n.changeLanguage("zh-CN");
});

test("more than three issues are folded into an overflow counter", async () => {
  await i18n.changeLanguage("en");
  const issues = [1, 2, 3, 4, 5].map((n) => issue("alpha", `alpha/playbook.yaml:${n}`, `problem number ${n}`));
  const html = render({
    packs: [packFixture({ product: "alpha", issues })],
    onOpen: noop,
    generating: null,
    onGenerate: noop,
  });
  const status = cellText(rows(html)[0], COL.status);

  // 前 3 条必须都列出来（只显示 3 条却不显示前 3 条同样是错的）。
  for (const n of [1, 2, 3]) assert.match(status, new RegExp(`problem number ${n}`), status);
  // 第 4、5 条必须被折叠——原样铺开会把表格撑爆。
  for (const n of [4, 5]) assert.doesNotMatch(status, new RegExp(`problem number ${n}`), status);
  // 折叠要给出真实的数量：5 个问题、显示 3 个 ⇒ 还有 2 条。
  assert.match(status, /5 issues/, status);
  assert.match(status, /2 more issues/, status);
  await i18n.changeLanguage("zh-CN");
});

test("a pack without issues keeps its row unstyled and reports OK", async () => {
  await i18n.changeLanguage("en");
  const html = render({
    packs: [packFixture({ product: "alpha", issues: [] }), packFixture({ product: "beta", issues: [] })],
    onOpen: noop,
    generating: null,
    onGenerate: noop,
  });
  const r = rows(html);

  // ③ 反向断言：没问题的行不许带红色。只断言「有问题的行红」时，把 text-rose-600
  // 无条件写在每一行上也全绿——那是「没坏也报警」。
  for (const row of r) assert.doesNotMatch(row.className, /text-rose-600/, row.className);
  // 状态列给出明确的「正常」，而不是空白（空白会被读成「没检查」）。
  assert.match(cellText(r[0], COL.status), /OK/);
  // 也不许出现任何 issue 徽标（结构侧：连 Badge 元素都不该有，不只是文案里没有
  // 「issues」四个字——文案与结构两条腿都断掉，才不会出现「灰徽标也算没事」）。
  assert.doesNotMatch(cellText(r[0], COL.status), /issues/);
  assert.doesNotMatch(cell(r[0], COL.status), /data-slot="badge"/, cell(r[0], COL.status));
  await i18n.changeLanguage("zh-CN");
});

test("an empty pack list renders the empty state instead of a table", async () => {
  await i18n.changeLanguage("en");
  const html = render({ packs: [], onOpen: noop, generating: null, onGenerate: noop });

  // ④ 空态：Empty 结构 + 专用文案，且**不渲染表格**（空表头比空态更像坏数据）。
  assert.match(html, /data-slot="empty"/);
  assert.equal(html.includes('data-slot="table"'), false);
  assert.match(visible(html), /No product packs yet/);

  // 语言切换后同一份空态文案跟着换（证明它来自 i18n，不是写死的中文/英文）。
  await i18n.changeLanguage("zh-CN");
  assert.match(
    visible(render({ packs: [], onOpen: noop, generating: null, onGenerate: noop })),
    /还没有任何产品知识包/,
  );
  await i18n.changeLanguage("zh-CN");
});

test("the severity column reuses SeverityBar with its critical level and shared denominator", async () => {
  await i18n.changeLanguage("en");
  // 5 条 critical + 3 条 high ⇒ SeverityBar 的分母是 8（而不是「出现的档」各自求和）。
  const html = render({
    packs: [packFixture({ product: "alpha", severity: { critical: 5, high: 3 } })],
    onOpen: noop,
    generating: null,
    onGenerate: noop,
  });
  const severityCell = cell(rows(html)[0], COL.severity);

  // ⑤ critical 档必须在（Task 2 的 C1 就是这一档被漏掉；自造一个简化版会把
  // critical 丢掉或只画 high/medium）。
  const text = visible(severityCell);
  assert.match(text, /Critical 5/, text);
  assert.match(text, /High 3/, text);
  // 红色圆点/色段 = SeverityBar 的 critical 配色。
  assert.match(severityCell, /bg-red-600/, severityCell);
  // 徽标结构（data-slot="badge"）来自 SeverityBar，不是自己拼的 span。
  assert.ok([...severityCell.matchAll(/data-slot="badge"/g)].length >= 2, severityCell);
  // 共享分母：5/8 = 62.5%、3/8 = 37.5%（若各档自己占 100%，这里会变成 [100,100]）。
  assert.deepEqual(barWidths(severityCell), [62.5, 37.5]);
  await i18n.changeLanguage("zh-CN");
});

test("counts come from their own collections and overrides may be null", async () => {
  await i18n.changeLanguage("en");
  // ⑥ overrides: null（后端 append([]string(nil), …) 的结果）不许崩，且计为 0。
  const nullOverrides = render({
    packs: [packFixture({ product: "alpha", overrides: null })],
    onOpen: noop,
    generating: null,
    onGenerate: noop,
  });
  const row = rows(nullOverrides)[0];
  assert.equal(cellText(row, COL.overrides), "0");
  assert.equal(cellText(row, COL.entries), "2");
  assert.equal(cellText(row, COL.vulns), "3");

  // 非空时计数 = overrides.length。三个数字互不相同 ⇒ 串列/取错集合会被抓到。
  const withOverrides = render({
    packs: [packFixture({ product: "alpha", overrides: ["a.one", "b.two"] })],
    onOpen: noop,
    generating: null,
    onGenerate: noop,
  });
  const counts = rows(withOverrides)[0].cells.map((_, index) => index);
  assert.ok(counts.length >= 7);
  assert.equal(cellText(rows(withOverrides)[0], COL.overrides), "2");
  await i18n.changeLanguage("zh-CN");
});

test("the row actions hand the row's own product name to the callbacks", async () => {
  await i18n.changeLanguage("en");
  const opened = [];
  const generated = [];
  const props = {
    packs: [packFixture({ product: "alpha" }), packFixture({ product: "beta" })],
    onOpen: (product) => opened.push(product),
    generating: "beta",
    onGenerate: (product) => generated.push(product),
  };

  // 静态打点：两行都有「查看 / 生成知识包」，且 generating 指向的行按钮被禁用
  // （生成中不能重复点，也不能让别的行假装在跑）。
  // 注意断言的是**属性** `disabled=""`，不是 /disabled/ 子串——按钮的 class 里本来
  // 就有 `disabled:pointer-events-none` 这类变体前缀，按子串断言会恒真（空转）。
  const html = render(props);
  assert.equal([...html.matchAll(/>View</g)].length, 2);
  assert.equal([...html.matchAll(/>Generate</g)].length, 2);
  const buttons = rows(html).map((row) => [...cell(row, COL.actions).matchAll(/<button[^>]*>/g)].map((m) => m[0]));
  assert.equal(buttons.length, 2);
  assert.doesNotMatch(buttons[0][1], /\sdisabled=""/, buttons[0][1]);
  assert.match(buttons[1][1], /\sdisabled=""/, buttons[1][1]);

  // 行为侧：直接调用组件函数拿到元素树，把两个按钮的 onClick 各触发一次。
  // 这是「回调收到的是**这一行**的产品名」唯一的直接证据——只看静态 HTML 时
  // 把 onGenerate(pack.product) 写成 onGenerate(packs[0].product) 也全绿。
  const tree = PackTable(props);
  const handlers = [];
  const walk = (node) => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) return node.forEach(walk);
    if (node.props) {
      if (typeof node.props.onClick === "function") handlers.push(node.props);
      walk(node.props.children);
    }
  };
  walk(tree);
  assert.equal(handlers.length, 4, "each of the two rows renders two buttons");
  for (const handler of handlers) handler.onClick();
  assert.deepEqual(opened, ["alpha", "beta"]);
  assert.deepEqual(generated, ["alpha", "beta"]);
  await i18n.changeLanguage("zh-CN");
});

test("a disabled pack shows the disabled badge and dashes instead of counts", async () => {
  await i18n.changeLanguage("en");
  const html = render({
    packs: [packFixture({ product: "alpha", enabled: false })],
    onOpen: noop,
    generating: null,
    onGenerate: noop,
  });
  const row = rows(html)[0];

  // 停用是一等状态：状态列直接说「已停用」，而不是让数字列显示 0。
  // 0 会被读成「这个产品是空的」，而真相是「它根本没被加载」。
  const status = cellText(row, COL.status);
  assert.match(status, /Disabled/, status);
  assert.equal(cellText(row, COL.entries), "—");
  assert.equal(cellText(row, COL.vulns), "—");
  assert.equal(cellText(row, COL.overrides), "—");
  // 严重度列也不能画条形图（画了就是「这个产品没有严重度」这个假陈述）。
  assert.doesNotMatch(cell(row, COL.severity), /style="width:/, cell(row, COL.severity));

  // 反向断言：停用的行**不能**显示「正常」（那会说它没问题，而它其实是关着的）。
  assert.doesNotMatch(status, /\bOK\b/, status);
  await i18n.changeLanguage("zh-CN");
});

test("the toggle button hands the target state and the row's own product to the callback", async () => {
  await i18n.changeLanguage("en");
  const toggles = [];
  const props = {
    packs: [packFixture({ product: "alpha" }), packFixture({ product: "beta", enabled: false })],
    onOpen: noop,
    generating: null,
    onGenerate: noop,
    onToggleEnabled: (product, enabled) => toggles.push([product, enabled]),
  };
  const html = render(props);

  // 每行一个开关：启用的行给「停用」，停用的行给「启用」。
  assert.equal([...html.matchAll(/>Disable</g)].length, 1);
  assert.equal([...html.matchAll(/>Enable</g)].length, 1);

  // 行为侧：直接调用组件函数拿元素树，逐个触发开关的 onClick。
  // enabled 传的是**目标状态**：对启用的行传 false，对停用的行传 true。
  // 传反了就会出现「点停用结果启用了」这种倒错，静态 HTML 看不出来。
  const tree = PackTable(props);
  const handlers = [];
  const walk = (node) => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) return node.forEach(walk);
    if (node.props) {
      if (typeof node.props.onClick === "function") handlers.push(node.props);
      walk(node.props.children);
    }
  };
  walk(tree);
  // 每行三个按钮（开关 / 查看 / 生成）。
  const togglers = handlers.filter((h) => h.children === "Disable" || h.children === "Enable");
  assert.equal(togglers.length, 2, "each row renders one toggle button");
  for (const handler of togglers) handler.onClick();
  assert.deepEqual(toggles, [
    ["alpha", false],
    ["beta", true],
  ]);
  await i18n.changeLanguage("zh-CN");
});

test("column headers are localised and cover every column in interface order", async () => {
  await i18n.changeLanguage("en");
  const html = render({ packs: [packFixture()], onOpen: noop, generating: null, onGenerate: noop });
  const headers = [...html.matchAll(/<th data-slot="table-head"[^>]*>([\s\S]*?)<\/th>/g)].map((m) => visible(m[1]));
  assert.deepEqual(headers, ["Product", "Surfaces", "CVEs", "Severity", "Overridden", "Status", "Actions"]);

  // 中英各一份，证明表头来自 i18n 资源而不是写死的字面量。
  await i18n.changeLanguage("zh-CN");
  const zhHeaders = [
    ...render({ packs: [packFixture()], onOpen: noop, generating: null, onGenerate: noop }).matchAll(
      /<th data-slot="table-head"[^>]*>([\s\S]*?)<\/th>/g,
    ),
  ].map((m) => visible(m[1]));
  assert.deepEqual(zhHeaders, ["产品", "利用面", "CVE", "严重度", "覆盖能力", "状态", "操作"]);
  await i18n.changeLanguage("zh-CN");
});
