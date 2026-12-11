const fs = require("node:fs"),
  path = require("node:path"),
  vm = require("node:vm"),
  { createRequire } = require("node:module");

// 本文件是草稿列表（draft-list.tsx）的**行为级**回归网。
//
// 为什么必须存在：这个组件里有四处「看起来对、用起来错」的分支，只有行为级断言能钉住：
//
//   1. **「采纳」的可点条件**。后端采纳要求 status === "validated" 且库里报告 ok=true，
//      否则 409（server/knowledge_validate.go）。前端少判一次，用户点下去只会拿到一个
//      409 弹窗；所以「非 validated ⇒ disabled + adoptHint」必须被断言。
//   2. **ok=false 但 errors 为空**。后端 res.OK = len(errors)==0 && exit_code==0，
//      所以「失败且零错误」是真实分支。若渲染成「校验未通过：0 个错误」，用户会以为
//      按钮坏了。这条只能靠文案断言。
//   3. **采纳的 backup 可能是空串**（产品目录原本不存在 ⇒ 后端不备份）。空备份时若还
//      走「已采纳，备份在 {{backup}}」，提示就是一句残句。
//   4. **二次确认**。采纳会覆盖产品目录、丢弃会删草稿目录，都不能一击生效：测试断言
//      「对话框关着时根本没有确认按钮、也没有确认文案，确认后才发请求」。
//
// 装置与知识包其它测试同一套（vm 转译 + react-dom/server + 真实 i18n 实例 +
// useState 槽位 / useEffect 按 deps 提交的最小挂载循环）。三处替身只替换「浏览器行为」，
// 不替换被测逻辑：
//
//   - `@/components/ui/alert-dialog`：radix 的 Content 走 Portal，SSR 下整棵子树不落文。
//     替身按「这个对话框是否被打开」这一外部状态决定是否渲染 Content —— 于是
//     「没打开 ⇒ 确认按钮的函数体根本没跑」这件事是真的，而不只是文案看不见。
//   - `sonner` 的 `toast`：提示文案（哪个 key、带什么插值）是契约的一部分。
//   - `@/lib/api`：请求参数与失败注入都在这里控制。
//
// 语言纪律：i18n 实例有状态，每条用例显式 await useLanguage(...) 摆正，结束时 try/finally 复位 zh-CN。

const base = path.resolve(__dirname, "../../../../../..");
const req = createRequire(`${base}/package.json`);
const ts = req("typescript");
const React = req("react");
const { renderToStaticMarkup } = req("react-dom/server");
const { I18nextProvider } = req("react-i18next");

const cache = new Map();
const moduleStubs = new Map();
let listReactShim = null;

// 记录式 jsx 运行时：按钮的 onClick、徽章的 variant/className 只能从元素 props 上拿到
// （静态渲染后 HTML 里只剩一串 class，无法把「哪一行是哪个颜色」对上）。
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

function sameDeps(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  return a.every((value, index) => Object.is(value, b[index]));
}
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
// 健康路径 1-3 帧（点击 → 请求落定 → 状态提交）。超了抛错而不是静默返回。
const MAX_MOUNT_FRAMES = 8;

// 组件自身的可写状态：槽位下标 = draft-list.tsx 里 useState 的声明顺序
// （0=reports、1=busy）。
const listState = {
  slots: [],
  cursor: 0,
  pending: [],
  committed: [],
  dirty: false,
  renders: 0,
  html: "",
  props: null,
  api: {
    knowledgeValidateDraft: () => Promise.reject(new Error("api stub not configured")),
    knowledgeAdoptDraft: () => Promise.reject(new Error("api stub not configured")),
    knowledgeDiscardDraft: () => Promise.reject(new Error("api stub not configured")),
  },
};

// 外部世界记录：请求实参、toast、组件回调实参、确认按钮（含其 onClick）。
const records = {
  validated: [],
  adopted: [],
  discarded: [],
  changed: 0,
  chats: [],
  toast: { success: [], error: [] },
  dialogs: [],
  actions: [],
};

// 哪些二次确认对话框是「打开」的（下标 = 本次渲染里 AlertDialog 出现的顺序）。
// 静态渲染无法点击翻转状态，所以由用例显式设置这个外部状态。
let openDialogs = new Set();
let dialogCursor = 0;

const AlertDialogScope = React.createContext({ index: -1, open: false });

// react 垫片必须在任何模块 require("react") 之前就位：esModuleInterop 编译出的
// `__importStar` 会在**模块求值时**把 react 的导出拷进快照，之后再换 stub 无效。
listReactShim = {
  ...React,
  useState(initial) {
    const index = listState.cursor++;
    if (!(index in listState.slots)) listState.slots[index] = initial;
    return [
      listState.slots[index],
      (next) => {
        const value = typeof next === "function" ? next(listState.slots[index]) : next;
        if (!Object.is(value, listState.slots[index])) {
          listState.slots[index] = value;
          listState.dirty = true;
        }
      },
    ];
  },
  useEffect(effect, deps) {
    listState.pending.push({ effect, deps });
  },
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
    if (id === "react" && listReactShim && file.endsWith("/draft-list.tsx")) return listReactShim;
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

installStubs();

function installStubs() {
  // AlertDialog 替身：Trigger 直接渲染子节点（真实的 radix asChild 也只把 trigger props
  // 并进那个按钮），Content 仅在 openDialogs 里标了「打开」的对话框才渲染 —— 所以
  // 「关着 ⇒ 确认按钮的函数体没跑、确认文案不落文」是真的，而不只是看不见。
  moduleStubs.set("@/components/ui/alert-dialog", {
    AlertDialog: ({ children }) => {
      const index = dialogCursor++;
      records.dialogs.push(index);
      return React.createElement(
        AlertDialogScope.Provider,
        { value: { index, open: openDialogs.has(index) } },
        children,
      );
    },
    AlertDialogTrigger: ({ children }) => children ?? null,
    AlertDialogContent: ({ children }) => {
      const scope = React.useContext(AlertDialogScope);
      if (!scope.open) return null;
      return React.createElement("div", { "data-slot": "alert-dialog-content", "data-dialog": scope.index }, children);
    },
    AlertDialogHeader: ({ children }) => React.createElement("div", null, children),
    AlertDialogFooter: ({ children }) => React.createElement("div", null, children),
    AlertDialogTitle: ({ children }) => React.createElement("h2", null, children),
    AlertDialogDescription: ({ children }) => React.createElement("p", null, children),
    AlertDialogAction: (props) => {
      const scope = React.useContext(AlertDialogScope);
      // 只有真的被渲染（= 对话框打开）时才会走到这里，记录下来的 onClick 才是用户能点的那个。
      records.actions.push({ index: scope.index, label: props.children, onClick: props.onClick });
      return React.createElement("button", { type: "button", "data-slot": "alert-dialog-action" }, props.children);
    },
    AlertDialogCancel: ({ children }) => React.createElement("button", { type: "button" }, children),
  });

  moduleStubs.set("sonner", {
    toast: {
      success: (message) => records.toast.success.push(message),
      error: (message) => records.toast.error.push(message),
    },
  });

  moduleStubs.set("@/lib/api", {
    api: {
      knowledgeValidateDraft: (id) => {
        records.validated.push(id);
        return listState.api.knowledgeValidateDraft(id);
      },
      knowledgeAdoptDraft: (id) => {
        records.adopted.push(id);
        return listState.api.knowledgeAdoptDraft(id);
      },
      knowledgeDiscardDraft: (id) => {
        records.discarded.push(id);
        return listState.api.knowledgeDiscardDraft(id);
      },
    },
  });
}

const { createAppI18n } = load(`${base}/src/i18n/instance.ts`);
const { DraftList } = load(path.join(__dirname, "draft-list.tsx"));
const { Alert } = load(`${base}/src/components/ui/alert.tsx`);
const { Badge } = load(`${base}/src/components/ui/badge.tsx`);
const { Button } = load(`${base}/src/components/ui/button.tsx`);

const i18n = createAppI18n();
async function useLanguage(language) {
  await i18n.changeLanguage(language);
}

function draftOf(overrides = {}) {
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

function props(overrides = {}) {
  return {
    drafts: [draftOf()],
    onChanged: () => {
      records.changed++;
    },
    onOpenChat: (draft) => records.chats.push(draft),
    ...overrides,
  };
}

// ───────────────────────── 挂载循环 ─────────────────────────
function renderList(nextProps) {
  listState.cursor = 0;
  dialogCursor = 0;
  return renderToStaticMarkup(
    React.createElement(I18nextProvider, { i18n }, React.createElement(DraftList, nextProps)),
  );
}

function commitFrame(nextProps) {
  listState.html = renderList(nextProps);
  listState.renders++;
  listState.props = nextProps;
  const next = listState.pending;
  listState.pending = [];
  for (let index = 0; index < next.length; index++) {
    const previous = listState.committed[index];
    if (previous && sameDeps(previous.deps, next[index].deps)) {
      next[index].cleanup = previous.cleanup;
      continue;
    }
    if (previous?.cleanup) previous.cleanup();
    next[index].cleanup = next[index].effect();
  }
  listState.committed = next;
  return listState.html;
}

async function pump(nextProps) {
  const target = nextProps ?? listState.props;
  for (let frame = 0; frame < MAX_MOUNT_FRAMES; frame++) {
    await sleep(0);
    if (!listState.dirty) break;
    listState.dirty = false;
    commitFrame(target);
  }
  if (listState.dirty) {
    throw new Error(`pump exceeded ${MAX_MOUNT_FRAMES} frames (renders=${listState.renders})`);
  }
  return listState.html;
}

function resetList() {
  listState.slots = [];
  listState.pending = [];
  listState.committed = [];
  listState.dirty = false;
  listState.renders = 0;
  listState.html = "";
  listState.props = null;
  // 注意：**不重置** listState.api —— 用例习惯在 mountList 之前注入桩，
  // 这里重置会把注入的桩冲掉（默认桩一律 reject，会让成功路径的用例静默走失败分支）。
  records.validated = [];
  records.adopted = [];
  records.discarded = [];
  records.changed = 0;
  records.chats = [];
  records.toast = { success: [], error: [] };
  records.dialogs = [];
  records.actions = [];
  openDialogs = new Set();
  jsxLog.length = 0;
  jsxRecording = true;
}

async function mountList(overrides = {}) {
  resetList();
  commitFrame(props(overrides));
  return pump();
}

async function rerender(overrides = {}) {
  const nextProps = props(overrides);
  commitFrame(nextProps);
  return pump();
}

function visible(html) {
  return html
    .replace(/<[^>]*>/g, " ")
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/\s+/g, " ")
    .trim();
}

// 按可见文案找最后一帧的按钮（每帧都会记一条，倒序取最新的）。
function buttonsWith(label) {
  return jsxLog.filter((element) => element.type === Button && element.props.children === label);
}

// jsxLog 跨帧累积，所以从**最后一帧**往回取：occurrence=0 是最近一次渲染里的那个。
function buttonWith(label, occurrence = 0) {
  const found = buttonsWith(label);
  assert.ok(found.length > occurrence, `button "${label}" #${occurrence} must be rendered`);
  return found[found.length - 1 - occurrence];
}

function badges() {
  return jsxLog.filter((element) => element.type === Badge).map((element) => element.props);
}

function alerts() {
  return jsxLog.filter((element) => element.type === Alert).map((element) => element.props);
}

// 点一个按钮（或元素 / 已记录的确认动作）并等请求落定，再推一帧渲染。
async function click(element) {
  const anchor = typeof element === "string" ? buttonWith(element) : element;
  const onClick = anchor.props?.onClick ?? anchor.onClick;
  assert.equal(typeof onClick, "function", "the clicked element must be clickable");
  await onClick();
  await sleep(5);
  return pump();
}

// 打开第 index 个二次确认对话框并重渲染：确认文案与确认按钮这时才真的存在。
async function openDialog(index) {
  openDialogs.add(index);
  commitFrame(listState.props);
  return pump();
}

// 取「已打开对话框」里的确认按钮（它只在对话框打开时才被渲染出来）。
function confirmAction(index, label) {
  const found = records.actions.find((action) => action.index === index && action.label === label);
  assert.ok(found, `the confirm action "${label}" of dialog #${index} must be rendered when open`);
  return found;
}

test("三态徽章：editing 灰 / validated 绿 / adopted 蓝，都用 outline variant", async () => {
  await useLanguage("zh-CN");
  try {
    await mountList({
      drafts: [
        draftOf({ id: "d1", product: "web-a", status: "editing" }),
        draftOf({ id: "d2", product: "web-b", status: "validated" }),
        draftOf({ id: "d3", product: "web-c", status: "adopted" }),
      ],
    });
    const all = badges();
    assert.deepEqual(
      all.map((item) => item.children),
      ["编写中", "已校验", "已采纳"],
      "three badges in row order",
    );
    assert.deepEqual(
      all.map((item) => item.variant),
      ["outline", "outline", "outline"],
      "badges must not invent new variants",
    );
    assert.match(all[0].className, /text-muted-foreground/, "editing is muted");
    assert.match(all[1].className, /text-emerald-600/, "validated is emerald");
    assert.match(all[2].className, /text-blue-600/, "adopted is blue");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("采纳按钮只在 status === validated 时可点，否则 disabled 并给出 adoptHint", async () => {
  await useLanguage("zh-CN");
  try {
    await mountList({ drafts: [draftOf({ status: "editing" })] });
    const locked = buttonWith("采纳");
    assert.equal(locked.props.disabled, true, "editing draft cannot be adopted");
    assert.equal(locked.props.title, "草稿必须先通过服务端校验才能采纳。", "the disabled adopt button explains why");

    await rerender({ drafts: [draftOf({ status: "validated" })] });
    const unlocked = buttonWith("采纳");
    assert.notEqual(unlocked.props.disabled, true, "validated draft can be adopted");
    assert.equal(unlocked.props.title, undefined, "no hint needed when adoptable");

    await rerender({ drafts: [draftOf({ status: "adopted" })] });
    assert.equal(buttonWith("采纳").props.disabled, true, "an adopted draft is not adoptable again");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("校验 ok=true ⇒ 绿色「校验通过」且 onChanged() 被调用一次", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeValidateDraft = () =>
      Promise.resolve({ ok: true, exit_code: 0, errors: [], warnings: [], output: "", truncated: false });
    const html = await mountList();
    assert.ok(!visible(html).includes("校验通过"), "no report before validating");

    await click(buttonWith("校验"));
    assert.deepEqual(records.validated, ["d1"], "validates the row's own draft id");
    assert.ok(visible(listState.html).includes("校验通过"), "shows the success line");
    assert.deepEqual(alerts(), [], "a passing validation renders no destructive alert");
    assert.equal(records.changed, 1, "refresh is requested exactly once");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("校验 ok=false ⇒ destructive 提示 + 逐条错误 + 警告清单（带计数）", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeValidateDraft = () =>
      Promise.resolve({
        ok: false,
        exit_code: 1,
        errors: ["missing surface", "empty ref"],
        warnings: ["duplicate source"],
        output: "",
        truncated: false,
      });
    await mountList();
    await click(buttonWith("校验"));

    const text = visible(listState.html);
    assert.ok(text.includes("校验未通过：2 个错误"), "error count is plural-formatted");
    assert.ok(text.includes("missing surface") && text.includes("empty ref"), "every error line is shown");
    assert.ok(text.includes("1 条警告"), "warning count is rendered");
    assert.ok(text.includes("duplicate source"), "warning line is shown");
    assert.equal(records.changed, 1, "a finished validation refreshes the list");

    const blocks = alerts();
    assert.equal(blocks.length, 1, "exactly one alert block");
    assert.equal(blocks[0].variant, "destructive", "errors are shown as a destructive alert");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("校验 ok=false 且 errors 为空 ⇒ 说「校验器没有给出具体错误」，不说 0 个错误", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeValidateDraft = () =>
      Promise.resolve({ ok: false, exit_code: 2, errors: [], warnings: [], output: "", truncated: false });
    await mountList();
    await click(buttonWith("校验"));

    const text = visible(listState.html);
    assert.ok(text.includes("校验未通过（校验器没有给出具体错误）"), "explains the empty-error failure");
    assert.ok(!text.includes("0 个错误"), "must not claim zero errors");
    assert.ok(!text.includes("校验通过"), "must not look like a pass");
    assert.equal(alerts().length, 1, "still reports the failure");
    assert.equal(alerts()[0].variant, "destructive", "as a destructive alert");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("校验 ok=false 且 errors 为空 ⇒ 除提示外还显示退出码与校验器原文（不再只有一句空话）", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeValidateDraft = () =>
      Promise.resolve({
        ok: false,
        exit_code: 2,
        errors: [],
        warnings: [],
        output: "需要 PyYAML: pip install pyyaml",
        truncated: false,
      });
    await mountList();
    await click(buttonWith("校验"));

    const text = visible(listState.html);
    assert.ok(text.includes("校验未通过（校验器没有给出具体错误）"), "still explains the empty-error failure");
    assert.ok(text.includes("退出码：2"), "the exit code is shown (it is the only machine-readable reason)");
    assert.ok(text.includes("需要 PyYAML"), "the validator's own complaint is shown verbatim");
    assert.ok(!text.includes("0 个错误"), "must not claim zero errors");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("校验输出被截断 ⇒ 页面提示「明细可能不完整」，不让人误读成没问题", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeValidateDraft = () =>
      Promise.resolve({ ok: false, exit_code: 1, errors: [], warnings: [], output: "", truncated: true });
    await mountList();
    await click(buttonWith("校验"));

    const text = visible(listState.html);
    assert.ok(text.includes("截断"), "the truncation is called out");
    assert.ok(text.includes("不完整"), "and says the details may be incomplete");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("校验抛异常 ⇒ toast 报 validateFailedToast（带 message），且不刷新列表", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeValidateDraft = () =>
      Promise.reject(Object.assign(new Error("validator unavailable"), { status: 503 }));
    await mountList();
    await click(buttonWith("校验"));

    assert.equal(records.toast.error.length, 1, "exactly one error toast");
    assert.match(records.toast.error[0], /校验失败/, "uses the validateFailedToast key");
    assert.match(records.toast.error[0], /validator unavailable|503/, "carries the failure reason");
    assert.equal(records.changed, 0, "a failed validation does not refresh the list");
    assert.equal(visible(listState.html).includes("校验通过"), false, "no report is shown on network failure");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("采纳必须经二次确认：未确认不发请求，确认后采纳并提示备份位置", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeAdoptDraft = () => Promise.resolve({ adopted: true, backup: "/tmp/backup-1" });
    await mountList({ drafts: [draftOf({ status: "validated" })] });

    const text = visible(listState.html);
    assert.ok(!text.includes("采纳这份草稿？"), "the confirm copy is not rendered while the dialog is closed");
    assert.deepEqual(records.actions, [], "no confirm button exists while closed");
    assert.equal(buttonWith("采纳").props.onClick, undefined, "the row button itself does not adopt");
    assert.deepEqual(records.adopted, [], "nothing was adopted yet");

    await openDialog(0);
    assert.ok(visible(listState.html).includes("采纳这份草稿？"), "the dialog now shows its confirmation");
    assert.ok(visible(listState.html).includes("原目录会先备份"), "and explains the consequence");

    await click(confirmAction(0, "采纳"));
    assert.deepEqual(records.adopted, ["d1"], "adopts the row's own draft id");
    assert.deepEqual(records.toast.success, ["已采纳，备份在 /tmp/backup-1"], "reports the backup path");
    assert.equal(records.changed, 1, "adoption refreshes the list");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("采纳的 backup 为空串 ⇒ 只说「已采纳」，不渲染「备份在」", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeAdoptDraft = () => Promise.resolve({ adopted: true, backup: "" });
    await mountList({ drafts: [draftOf({ status: "validated" })] });
    await openDialog(0);
    await click(confirmAction(0, "采纳"));

    assert.deepEqual(records.toast.success, ["已采纳"], "falls back to adoptedSimple");
    assert.ok(
      !records.toast.success.some((message) => message.includes("备份在")),
      "never renders a dangling backup sentence",
    );
    assert.equal(records.changed, 1, "adoption refreshes the list");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("采纳失败 ⇒ toast 报 adoptFailed，且不刷新列表", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeAdoptDraft = () =>
      Promise.reject(Object.assign(new Error("draft is not validated"), { status: 409 }));
    await mountList({ drafts: [draftOf({ status: "validated" })] });
    await openDialog(0);
    await click(confirmAction(0, "采纳"));

    assert.equal(records.toast.error.length, 1, "exactly one error toast");
    assert.match(records.toast.error[0], /采纳失败/, "uses the adoptFailed key");
    assert.equal(records.changed, 0, "a failed adoption does not refresh the list");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("丢弃必须经二次确认：确认后调 knowledgeDiscardDraft 并刷新", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeDiscardDraft = () => Promise.resolve(undefined);
    await mountList({ drafts: [draftOf()] });

    assert.ok(
      !visible(listState.html).includes("丢弃这份草稿？"),
      "the discard confirmation is not rendered while closed",
    );
    assert.equal(buttonWith("丢弃").props.onClick, undefined, "the row button itself does not discard");

    // 一行的对话框顺序：0=采纳、1=丢弃。
    await openDialog(1);
    assert.ok(visible(listState.html).includes("丢弃这份草稿？"), "the dialog now shows its confirmation");

    await click(confirmAction(1, "丢弃"));
    assert.deepEqual(records.discarded, ["d1"], "discards the row's own draft id");
    assert.equal(records.changed, 1, "discarding refreshes the list");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("丢弃失败 ⇒ toast 报 discardFailed", async () => {
  await useLanguage("zh-CN");
  try {
    listState.api.knowledgeDiscardDraft = () => Promise.reject(new Error("boom"));
    await mountList({ drafts: [draftOf()] });
    await openDialog(1);
    await click(confirmAction(1, "丢弃"));

    assert.equal(records.toast.error.length, 1, "exactly one error toast");
    assert.match(records.toast.error[0], /丢弃失败/, "uses the discardFailed key");
    assert.equal(records.changed, 0, "a failed discard does not refresh the list");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("「会话」把**同一份草稿对象**交给 onOpenChat", async () => {
  await useLanguage("zh-CN");
  try {
    const draft = draftOf({ id: "d9", product: "struts2", conversation_id: "12" });
    await mountList({ drafts: [draft] });
    await click(buttonWith("会话"));

    assert.equal(records.chats.length, 1, "opens exactly one drawer");
    assert.equal(records.chats[0], draft, "passes the real draft object (the drawer needs conversation_id)");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("空列表 ⇒ 提示还没有草稿", async () => {
  await useLanguage("zh-CN");
  try {
    await mountList({ drafts: [] });
    assert.ok(visible(listState.html).includes("还没有草稿。"), "shows the empty state");
    assert.deepEqual(buttonsWith("校验"), [], "no action buttons without rows");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("词表外的状态原样展示，不吞掉数据", async () => {
  await useLanguage("zh-CN");
  try {
    await mountList({ drafts: [draftOf({ status: "archived" })] });
    const all = badges();
    assert.equal(all.length, 1, "still renders one badge");
    assert.equal(all[0].children, "archived", "unknown status is shown verbatim");
  } finally {
    await useLanguage("zh-CN");
  }
});
