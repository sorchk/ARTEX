const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

// 严重度词表/分母是纯 JSON 计算，不需要真的渲染 React。这里把组件源码转译后
// 放进一个独立 realm，只桩掉三个运行时依赖（jsx runtime、Badge、i18n hook），
// 于是被测的就是**组件自己用的那份严重度逻辑**，不是它的副本。
//
// 之所以要单独测：page.tsx 的 loading 初值是 true，screen-pages 用
// renderToStaticMarkup 又不跑 useEffect，所以整页只会渲染出标题 + Spinner——
// 统计卡和严重度条在既有测试里是零覆盖的（Task 2 复审 C1 的 critical 漏档
// 正是因为这条盲区才溜进了 54/54 全绿）。
function loadSeverityBar() {
  const filename = path.join(__dirname, "severity-bar.tsx");
  const compiled = ts.transpileModule(fs.readFileSync(filename, "utf8"), {
    fileName: filename,
    compilerOptions: {
      target: ts.ScriptTarget.ES2022,
      module: ts.ModuleKind.CommonJS,
      jsx: ts.JsxEmit.ReactJSX,
      esModuleInterop: true,
    },
  }).outputText;
  const exports = {};
  vm.runInNewContext(compiled, {
    exports,
    require: (id) => {
      if (id === "react/jsx-runtime") return { jsx: () => null, jsxs: () => null, Fragment: null };
      if (id === "@/components/ui/badge") return { Badge: () => null };
      if (id === "@/i18n/use-live-translation") return { useLiveTranslation: () => ({ t: (key) => key }) };
      throw new Error(`Unexpected runtime import: ${id}`);
    },
  });
  return exports;
}

const { SEVERITY_LEVELS, severitySummary } = loadSeverityBar();

// 直接加载 i18n 资源（照 src/i18n/i18n.test.cjs 的用法：递归转译 + 允许相对 import）。
// 这样「每个档的 labelKey 都真的注册了」由本文件独立守住，不依赖 i18n.test.cjs 里
// 那条 knowledge.* 前缀正则——那条正则一旦被改掉，动态查表的键就没人管了。
function loadResourceKeys() {
  const cache = new Map();
  function loadSource(file, cache) {
    const filename = path.resolve(file);
    if (filename.endsWith(".json")) return { default: JSON.parse(fs.readFileSync(filename, "utf8")) };
    if (cache.has(filename)) return cache.get(filename);
    const exported = {};
    cache.set(filename, exported);
    const compiled = ts.transpileModule(fs.readFileSync(filename, "utf8"), {
      compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
    }).outputText;
    vm.runInNewContext(
      compiled,
      {
        exports: exported,
        Error,
        require: (id) =>
          id.startsWith(".")
            ? loadSource(path.resolve(path.dirname(filename), id.endsWith(".json") ? id : `${id}.ts`), cache)
            : require(id),
      },
      { filename },
    );
    return exported;
  }
  const { resources } = loadSource(path.join(__dirname, "../../../../../i18n/messages.ts"), cache);
  return Object.keys(resources.en.translation);
}

test("every severity label key is registered in the i18n resources", () => {
  const registered = loadResourceKeys();
  for (const key of SEVERITY_LEVELS) {
    assert.ok(registered.includes(`knowledge.severity.${key}`), `missing i18n key: knowledge.severity.${key}`);
  }
  // 未知档的合成标签与空态占位符同样要有资源，否则组件会打出裸键。
  for (const key of ["knowledge.severity.other", "knowledge.severity.empty"]) {
    assert.ok(registered.includes(key), `missing i18n key: ${key}`);
  }
});

// 仓库自带的知识包真实分布（knowledge/vuln/*/playbook.yaml：12 high + 9 critical
// + 4 medium = 25）。critical 漏在词表外时它既不进条也不进 Badge，还**不进分母**，
// 于是「全是 critical 的产品」会报成「暂无数据」——这是假陈述，必须被这条测试钉住。
test("severity summary counts critical and uses every value as the denominator", () => {
  const summary = severitySummary({ critical: 9, high: 12, medium: 4 });
  const critical = summary.rows.find((row) => row.key === "critical");
  assert.ok(critical, "critical must be one of the table rows");
  assert.equal(critical.count, 9);
  assert.equal(summary.total, 25);
  assert.equal(summary.hasData, true);
});

test("severity summary treats an empty object as no data", () => {
  const summary = severitySummary({});
  assert.equal(summary.total, 0);
  assert.equal(summary.hasData, false);
  for (const row of summary.rows) assert.equal(row.count, 0);
});

test("unknown severity keys still count towards the total instead of hiding data", () => {
  // 后端以后加了词表外的档（或写错了 severity_hint）时，数据不能凭空消失：
  // 未知键不必出 Badge（没有对应文案），但必须计入分母，且不能得出「无数据」。
  const summary = severitySummary({ weird: 9 });
  assert.equal(summary.total, 9);
  assert.equal(summary.hasData, true);
  assert.equal(summary.unknownCount, 9);
});

test("a pack that is entirely critical is not reported as having no data", () => {
  const summary = severitySummary({ critical: 9 });
  assert.equal(summary.total, 9);
  assert.equal(summary.hasData, true);
  assert.equal(summary.unknownCount, 0);
});

test("severity rows keep the critical-to-unrated order and expose registered label keys", () => {
  // 顺序是「严重 → 轻微」；labelKey 是静态字面量（不是模板拼出来的），
  // 这样 i18n.test.cjs 的 knowledge.* 字面量规则才守得住每个键。
  //
  // summary.rows 来自 vm 那个 realm，它的 Array.prototype 与宿主 realm 不同，
  // 所以断言前用 Array.from 拷进宿主 realm（跨 realm 的 deepStrictEqual 会因为
  // 原型不同而判不等，与「结构是否相同」无关）。
  assert.deepEqual([...SEVERITY_LEVELS], ["critical", "high", "medium", "low", "info", "unknown"]);
  const summary = severitySummary({ high: 1 });
  assert.deepEqual(
    Array.from(summary.rows, (row) => row.key),
    ["critical", "high", "medium", "low", "info", "unknown"],
  );
  for (const row of Array.from(summary.rows)) assert.equal(row.labelKey, `knowledge.severity.${row.key}`);
});

test("severity summary counts unknown keys on top of known ones", () => {
  const summary = severitySummary({ critical: 2, weird: 3 });
  assert.equal(summary.total, 5);
  assert.equal(summary.unknownCount, 3);
});

// 越界输入加固（R32）：后端的 knowledgeSeverityCounts 只做 out[key]++，所以负数
// 和字符串在现实里不可达。但渲染层不该依赖上游永远正确——一个负数就能让 total
// 变负、把「有数据」翻成「无数据」，或让宽度算出负百分比。折算口径钉在
// Number.isFinite + Math.max(0, v) 上，使「分母 ≥ 各段之和」成为结构不变量。
test("a negative count cannot push the denominator below zero or hide data", () => {
  const summary = severitySummary({ high: 5, weird: -10 });
  assert.equal(summary.total, 5);
  assert.ok(summary.total >= 0, "denominator must never go negative");
  assert.equal(summary.hasData, true);
  assert.equal(summary.unknownCount, 0);
  // 负数不得漏进 rows：high 仍是 5，被钳掉的档是 0。
  assert.equal(summary.rows.find((row) => row.key === "high").count, 5);
});

test("a non-numeric count is folded to zero instead of producing NaN", () => {
  // 非法类型（后端改了序列化 / 脏数据）必须折算成 0：Number.isFinite("3") 是
  // false，所以是 0 而不是 3，更不是 NaN——NaN 会让 total 比较恒 false、
  // 宽度渲染成 "NaN%"，整条图静默坏掉。
  const summary = severitySummary({ high: "3" });
  assert.equal(summary.total, 0);
  assert.equal(summary.hasData, false);
  assert.ok(Number.isFinite(summary.total));
  for (const row of Array.from(summary.rows)) assert.equal(row.count, 0);
  assert.equal(summary.unknownCount, 0);
});

test("the denominator is never smaller than the sum of the rendered rows", () => {
  // 结构不变量：rows 之和 + unknownCount === total，任何输入组合下都成立。
  for (const severity of [
    {},
    { critical: 9 },
    { critical: 9, high: 12, medium: 4 },
    { weird: 9 },
    { critical: 2, weird: 3 },
    { high: 5, weird: -10 },
    { high: "3" },
    { critical: -1, high: 2, weird: -3 },
  ]) {
    const summary = severitySummary(severity);
    const rowSum = Array.from(summary.rows).reduce((sum, row) => sum + row.count, 0);
    assert.ok(Number.isFinite(summary.total), JSON.stringify(severity));
    assert.ok(summary.total >= 0, JSON.stringify(severity));
    assert.equal(rowSum + summary.unknownCount, summary.total, JSON.stringify(severity));
  }
});
