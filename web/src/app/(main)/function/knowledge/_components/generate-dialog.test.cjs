const fs = require("node:fs"),
  path = require("node:path"),
  vm = require("node:vm"),
  { createRequire } = require("node:module");

// 本文件是「生成知识包草稿」弹窗（generate-dialog.tsx）的**行为级**回归网。
//
// 为什么必须存在：这个弹窗有一类错误在界面上完全看不出来 ——
//
//   1. **产品名校验被删掉**：非法名会被后端拒绝，但后端是在 `createConversation`
//      **之后**才校验的（`server/knowledge_drafts.go:50-92`），而本流程是「先建会话
//      拿 id、再用 id 建草稿」，后端也没有更新 conversation_id 的接口。于是每次非法
//      提交都会在库里留一个永远用不到的会话 —— 一条孤儿数据，界面上只是弹出一句
//      失败提示。所以「非法时一个请求都不发」必须被断言，不能靠代码好看。
//   2. **调用顺序反过来**：`knowledgeCreateDraft` 的 conversation_id 允许空串，
//      顺序错了不会报错，草稿会静默挂在一个空对话上。顺序只能用调用序列断言。
//   3. **失败分支只报一句「生成失败」**：建会话失败与建草稿失败都要走
//      `knowledge.generate.failed`，且**不能**在失败时也调 onCreated（那会让页面
//      以为草稿已经建好、去拉一个不存在的草稿）。
//
// 装置与知识包其它测试同一套（vm 转译 + react-dom/server + 真实 i18n 实例 +
// useState 槽位 / useEffect 按 deps 提交的最小挂载循环）。三处替身都只替换
// 「浏览器/网络」行为，不替换被测逻辑：
//
//   - `@/components/ui/dialog`：radix Dialog 走 Portal，Portal 在 renderToStaticMarkup
//     下整棵子树不落文；替身直接「关着就返回 null」，于是「关着时输入框不存在」
//     也能断言。
//   - `sonner` 的 `toast`：成功/失败提示是契约的一部分（哪个 key、带什么插值）。
//   - `@/lib/api`：请求序列、参数、失败注入都在这里控制。
//
// 语言纪律：i18n 实例有状态，每条用例显式 await useLanguage(...) 摆正，结束时复位 zh-CN。

const base = path.resolve(__dirname, "../../../../../..");
const req = createRequire(`${base}/package.json`);
const ts = req("typescript");
const React = req("react");
const { renderToStaticMarkup } = req("react-dom/server");
const { I18nextProvider } = req("react-i18next");

const cache = new Map();
const moduleStubs = new Map();
let dialogReactShim = null;

// 记录式 jsx 运行时：提交按钮的 onClick、输入框的 onChange 只能从元素 props 上拿到
// （静态渲染后 HTML 里只剩 value/disabled 这类属性）。只记组件元素。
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
// 健康路径 1-2 帧（首帧 + 打开/改名前 effect 提交后一帧）。超了抛错而不是静默返回。
const MAX_MOUNT_FRAMES = 8;

// 弹窗自身的可写状态：槽位下标 = generate-dialog.tsx 里 useState 的声明顺序
// （0=product、1=pending、2=invalid）。
const dialogState = {
  slots: [],
  cursor: 0,
  pending: [],
  committed: [],
  dirty: false,
  renders: 0,
  html: "",
  props: null,
  api: {
    createConversation: () => Promise.reject(new Error("api stub not configured")),
    knowledgeCreateDraft: () => Promise.reject(new Error("api stub not configured")),
  },
};

// 外部世界记录：请求序列与参数、toast 调用、回调实参。
const records = {
  order: [],
  conversation: [],
  draft: [],
  toast: { success: [], error: [] },
  open: [],
  created: [],
  dialogs: [],
  contents: [],
};

// react 垫片必须在任何模块 require("react") 之前就位：esModuleInterop 编译出的
// `__importStar` 会在**模块求值时**把 react 的导出拷进快照，之后再换 stub 无效。
dialogReactShim = {
  ...React,
  useState(initial) {
    const index = dialogState.cursor++;
    if (!(index in dialogState.slots)) dialogState.slots[index] = initial;
    return [
      dialogState.slots[index],
      (next) => {
        const value = typeof next === "function" ? next(dialogState.slots[index]) : next;
        if (!Object.is(value, dialogState.slots[index])) {
          dialogState.slots[index] = value;
          dialogState.dirty = true;
        }
      },
    ];
  },
  useEffect(effect, deps) {
    dialogState.pending.push({ effect, deps });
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
    if (id === "react" && dialogReactShim && file.endsWith("/generate-dialog.tsx")) return dialogReactShim;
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
  // 弹窗替身：`open=false` ⇒ 什么都不渲染（真实的 Portal 在 SSR 下也是这样）。
  moduleStubs.set("@/components/ui/dialog", {
    Dialog: (props) => {
      records.dialogs.push(props);
      return props.open ? (props.children ?? null) : null;
    },
    DialogContent: (props) => {
      records.contents.push(props);
      return React.createElement("div", { "data-slot": "dialog-content" }, props.children);
    },
    DialogHeader: ({ children }) => React.createElement("div", { "data-slot": "dialog-header" }, children),
    DialogTitle: ({ children }) => React.createElement("h2", { "data-slot": "dialog-title" }, children),
    DialogDescription: ({ children }) => React.createElement("p", { "data-slot": "dialog-description" }, children),
    DialogFooter: ({ children }) => React.createElement("div", { "data-slot": "dialog-footer" }, children),
    DialogClose: ({ children }) => children ?? null,
  });

  moduleStubs.set("sonner", {
    toast: {
      success: (message) => records.toast.success.push(message),
      error: (message) => records.toast.error.push(message),
    },
  });

  moduleStubs.set("@/lib/api", {
    api: {
      createConversation: (agentKey, title) => {
        records.order.push("createConversation");
        records.conversation.push([agentKey, title]);
        return dialogState.api.createConversation(agentKey, title);
      },
      knowledgeCreateDraft: (product, conversationId) => {
        records.order.push("knowledgeCreateDraft");
        records.draft.push([product, conversationId]);
        return dialogState.api.knowledgeCreateDraft(product, conversationId);
      },
    },
  });
}

const { createAppI18n } = load(`${base}/src/i18n/instance.ts`);
const { GenerateDialog, isValidProduct, PRODUCT_MAX_LENGTH } = load(path.join(__dirname, "generate-dialog.tsx"));
const { Button } = load(`${base}/src/components/ui/button.tsx`);
const { Input } = load(`${base}/src/components/ui/input.tsx`);

const i18n = createAppI18n();
async function useLanguage(language) {
  await i18n.changeLanguage(language);
}

// ───────────────────────── 挂载循环 ─────────────────────────
function renderDialog(props) {
  dialogState.cursor = 0;
  return renderToStaticMarkup(
    React.createElement(I18nextProvider, { i18n }, React.createElement(GenerateDialog, props)),
  );
}

function commitFrame(props) {
  dialogState.html = renderDialog(props);
  dialogState.renders++;
  dialogState.props = props;
  const next = dialogState.pending;
  dialogState.pending = [];
  for (let index = 0; index < next.length; index++) {
    const previous = dialogState.committed[index];
    if (previous && sameDeps(previous.deps, next[index].deps)) {
      next[index].cleanup = previous.cleanup;
      continue;
    }
    if (previous?.cleanup) previous.cleanup();
    next[index].cleanup = next[index].effect();
  }
  dialogState.committed = next;
  return dialogState.html;
}

async function pump(props) {
  const target = props ?? dialogState.props;
  for (let frame = 0; frame < MAX_MOUNT_FRAMES; frame++) {
    await sleep(0);
    if (!dialogState.dirty) break;
    dialogState.dirty = false;
    commitFrame(target);
  }
  if (dialogState.dirty) {
    throw new Error(`pump exceeded ${MAX_MOUNT_FRAMES} frames (renders=${dialogState.renders})`);
  }
  return dialogState.html;
}

function resetDialog() {
  dialogState.slots = [];
  dialogState.pending = [];
  dialogState.committed = [];
  dialogState.dirty = false;
  dialogState.renders = 0;
  dialogState.html = "";
  dialogState.props = null;
  // 注意：**不重置** dialogState.api —— 用例习惯在 mountDialog 之前注入桩，
  // 这里重置会把注入的桩冲掉（默认桩一律 reject，会让成功路径的用例静默走失败分支）。
  records.order = [];
  records.conversation = [];
  records.draft = [];
  records.toast = { success: [], error: [] };
  records.open = [];
  records.created = [];
  records.dialogs = [];
  records.contents = [];
  jsxLog.length = 0;
  jsxRecording = true;
}

function props(overrides = {}) {
  return {
    open: true,
    initialProduct: "",
    onOpenChange: (open) => records.open.push(open),
    onCreated: (product, conversationId) => records.created.push([product, conversationId]),
    ...overrides,
  };
}

async function mountDialog(overrides = {}) {
  resetDialog();
  commitFrame(props(overrides));
  return pump();
}

// 改 props 重渲染（模拟父组件换了 initialProduct / 把弹窗关掉再打开）。
async function updateDialog(overrides = {}) {
  commitFrame(props(overrides));
  return pump();
}

// 点击「提交」按钮：从元素日志里取**最后一帧**的那个（每帧都会记一条）。
async function clickSubmit() {
  const button = jsxLog.filter((e) => e.type === Button && typeof e.props.onClick === "function").at(-1);
  assert.ok(button, "the submit button must exist");
  button.props.onClick();
  // 提交是 async：先让 promise 链跑完，再把 settle 后的那一帧渲染出来。
  await sleep(5);
  return pump();
}

async function typeProduct(value) {
  const input = jsxLog.filter((e) => e.type === Input).at(-1);
  assert.ok(input, "the product input must exist");
  input.props.onChange({ target: { value } });
  return pump();
}

function submitButton() {
  return jsxLog.filter((e) => e.type === Button && typeof e.props.onClick === "function").at(-1);
}

function visible(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/g, "")
    .replace(/<style[\s\S]*?<\/style>/g, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}
function inputValue(html) {
  const match = html.match(/<input[^>]*id="knowledge-generate-product"[^>]*>/);
  assert.ok(match, "the product input must be rendered");
  const value = match[0].match(/value="([^"]*)"/);
  return value ? value[1] : "";
}
function apiError(status, message) {
  return Object.assign(new Error(message), { status });
}

// ───────────────────────── 用例 ─────────────────────────

test("an invalid product name sends no request at all", async () => {
  await useLanguage("en");
  await mountDialog({ initialProduct: "Weblogic" });

  const after = await clickSubmit();
  assert.deepEqual(records.order, [], "no request may be sent for an invalid product name");
  assert.deepEqual(records.conversation, []);
  assert.deepEqual(records.draft, []);
  // 必须给出提示，否则点了没反应。
  assert.match(visible(after), /Invalid product name/, visible(after));
  assert.match(after, /aria-invalid="true"/, "the input must be marked invalid");
  // 也不能「顺手关掉弹窗」或报告创建成功。
  assert.deepEqual(records.open, [], "the dialog must stay open");
  assert.deepEqual(records.created, []);
  assert.deepEqual(records.toast.error, [], "a client-side rejection is not a failed request");
  await useLanguage("zh-CN");
});

test("an empty product name is invalid too", async () => {
  await useLanguage("en");
  await mountDialog({ initialProduct: "" });
  const after = await clickSubmit();
  assert.deepEqual(records.order, [], "an empty product name must not reach the API");
  assert.match(visible(after), /Invalid product name/);
  await useLanguage("zh-CN");
});

test("the 64/65 character boundary matches the backend rule", async () => {
  await useLanguage("en");
  dialogState.api = {
    createConversation: () => Promise.resolve({ id: 11 }),
    knowledgeCreateDraft: () => Promise.resolve({ id: 3 }),
  };

  // 65 字符：超长 ⇒ 一个请求都不发。
  await mountDialog({ initialProduct: "" });
  await typeProduct("a".repeat(PRODUCT_MAX_LENGTH + 1));
  await clickSubmit();
  assert.equal(records.order.length, 0, "65 characters must be rejected before any request");

  // 64 字符：刚好合法 ⇒ 两个请求都发。
  resetDialog();
  dialogState.api = {
    createConversation: () => Promise.resolve({ id: 11 }),
    knowledgeCreateDraft: () => Promise.resolve({ id: 3 }),
  };
  commitFrame(props({ initialProduct: "a".repeat(PRODUCT_MAX_LENGTH) }));
  await pump();
  await clickSubmit();
  assert.deepEqual(records.order, ["createConversation", "knowledgeCreateDraft"]);
  await useLanguage("zh-CN");
});

test("the product rule accepts and rejects exactly the backend's character set", () => {
  // 与 server/knowledge_drafts.go:50-92 逐条对齐：小写字母/数字开头，其后允许 . _ -，
  // 长度 <= 64。前端必须自己判，否则会先建出一个孤儿会话（见文件头 1）。
  for (const accepted of ["a", "0", "weblogic", "a.b_c-d", "abc.2026-12_10", "a".repeat(PRODUCT_MAX_LENGTH)])
    assert.equal(isValidProduct(accepted), true, `${accepted} must be accepted`);
  const rejected = ["", "Weblogic", ".abc", "_abc", "-abc", "a b", "a/b", "\u77e5\u8bc6", "a".repeat(65)];
  for (const name of rejected) assert.equal(isValidProduct(name), false, `${name} must be rejected`);
});

test("the conversation is created before the draft, and the draft gets its id as a string", async () => {
  await useLanguage("en");
  // 数字 id：必须被 String() 成 "7" 再传给建草稿。
  dialogState.api = {
    createConversation: () => Promise.resolve({ id: 7 }),
    knowledgeCreateDraft: () => Promise.resolve({ id: 21 }),
  };

  await mountDialog({ initialProduct: "weblogic_2.0-x" });
  await clickSubmit();

  assert.deepEqual(records.order, ["createConversation", "knowledgeCreateDraft"], "order must not be inverted");
  // 建会话：agent_key 固定 knowledge_author，标题用 knowledge.chat.title 插产品名。
  assert.deepEqual(records.conversation, [["knowledge_author", "Generate the weblogic_2.0-x knowledge pack"]]);
  // 建草稿：产品名 + **字符串** id。
  assert.deepEqual(records.draft, [["weblogic_2.0-x", "7"]]);
  assert.equal(typeof records.draft[0][1], "string", "the conversation id must be stringified");
  await useLanguage("zh-CN");
});

test("a failed conversation call reports knowledge.generate.failed and stops", async () => {
  await useLanguage("en");
  dialogState.api = {
    createConversation: () => Promise.reject(apiError(500, "conversation exploded")),
    knowledgeCreateDraft: () => Promise.resolve({ id: 21 }),
  };

  await mountDialog({ initialProduct: "weblogic" });
  await clickSubmit();

  assert.deepEqual(records.order, ["createConversation"], "no draft may be created when the conversation failed");
  assert.match(records.toast.error.join(" | "), /Could not create the draft: conversation exploded/);
  assert.deepEqual(records.toast.success, [], "a failed call must not report success");
  assert.deepEqual(records.open, [], "the dialog must stay open so the user can retry");
  assert.deepEqual(records.created, [], "onCreated must not fire");
  // 失败后按钮要恢复可点（finally 里复位 pending）。
  assert.notEqual(submitButton().props.disabled, true, "the submit button must not stay disabled");
  await useLanguage("zh-CN");
});

test("a failed draft call reports the same failure and does not report success", async () => {
  await useLanguage("en");
  dialogState.api = {
    createConversation: () => Promise.resolve({ id: 7 }),
    knowledgeCreateDraft: () => Promise.reject(apiError(422, "draft rejected")),
  };

  await mountDialog({ initialProduct: "weblogic" });
  await clickSubmit();

  // 会话已经建了（这是已知债：失败后不会回收），但草稿失败同样走 generate.failed。
  assert.deepEqual(records.order, ["createConversation", "knowledgeCreateDraft"]);
  assert.match(records.toast.error.join(" | "), /Could not create the draft: draft rejected/);
  assert.deepEqual(records.toast.success, []);
  assert.deepEqual(records.created, [], "onCreated must not fire when the draft failed");
  assert.deepEqual(records.open, []);
  await useLanguage("zh-CN");
});

test("a successful submit closes the dialog, reports the draft and toasts", async () => {
  await useLanguage("en");
  dialogState.api = {
    createConversation: () => Promise.resolve({ id: 7 }),
    knowledgeCreateDraft: () => Promise.resolve({ id: 21 }),
  };

  await mountDialog({ initialProduct: "weblogic" });
  await clickSubmit();

  assert.deepEqual(records.open, [false], "the dialog closes on success");
  assert.deepEqual(records.created, [["weblogic", "7"]], "onCreated gets the product and the string id");
  assert.equal(records.toast.success.length, 1);
  assert.match(records.toast.success[0], /Draft created: weblogic/, records.toast.success[0]);
  assert.deepEqual(records.toast.error, []);
  await useLanguage("zh-CN");
});

test("the input follows initialProduct and the previous error is cleared", async () => {
  await useLanguage("en");
  // 先制造一次非法提交，让红字出现。
  await mountDialog({ initialProduct: "Weblogic" });
  const invalidated = await clickSubmit();
  assert.match(visible(invalidated), /Invalid product name/);

  // 父组件把产品名换掉（例如用户点了另一行的「生成」）⇒ 输入框跟随，红字消失。
  const updated = await updateDialog({ initialProduct: "tomcat" });
  assert.equal(inputValue(updated), "tomcat", "the input must follow initialProduct");
  assert.doesNotMatch(visible(updated), /Invalid product name/, "switching the product clears the old error");
  assert.doesNotMatch(updated, /aria-invalid="true"/);
  await useLanguage("zh-CN");
});

test("typing clears the error and the corrected name can be submitted", async () => {
  await useLanguage("en");
  dialogState.api = {
    createConversation: () => Promise.resolve({ id: 7 }),
    knowledgeCreateDraft: () => Promise.resolve({ id: 21 }),
  };

  await mountDialog({ initialProduct: "BAD NAME" });
  await clickSubmit();
  assert.deepEqual(records.order, [], "an invalid name must not reach the API");

  // 用户改成合法名：一打字红字就该收掉（否则提示针对的是已经改掉的那个名字）。
  const typed = await typeProduct("weblogic");
  assert.equal(inputValue(typed), "weblogic");
  assert.doesNotMatch(visible(typed), /Invalid product name/);

  await clickSubmit();
  assert.deepEqual(records.order, ["createConversation", "knowledgeCreateDraft"]);
  assert.deepEqual(records.created, [["weblogic", "7"]]);
  await useLanguage("zh-CN");
});

test("a pending submit cannot be fired twice", async () => {
  await useLanguage("en");
  // 永不落定的会话请求：停在 pending 上。
  dialogState.api = {
    createConversation: () => new Promise(() => undefined),
    knowledgeCreateDraft: () => Promise.resolve({ id: 21 }),
  };

  await mountDialog({ initialProduct: "weblogic" });
  await clickSubmit();
  // settle 后的这一帧：按钮与输入框都禁用，避免双击建出两份会话 + 两份草稿。
  assert.equal(submitButton().props.disabled, true, "the submit button is disabled while pending");
  const input = jsxLog.filter((e) => e.type === Input).at(-1);
  assert.equal(input.props.disabled, true, "the input is disabled while pending");
  assert.match(dialogState.html, /data-slot="spinner"/, "a pending submit shows the spinner");

  // 再点一次（此时按钮已 disabled，且 guard 也挡住了）。
  const after = await clickSubmit();
  assert.equal(records.conversation.length, 1, "the second click must not create another conversation");
  assert.deepEqual(records.draft, [], "no draft while the conversation is still pending");
  assert.match(after, /Create and start/, "the dialog stays open");
  await useLanguage("zh-CN");
});
