const fs = require("node:fs"),
  path = require("node:path"),
  vm = require("node:vm"),
  { createRequire } = require("node:module");

// 本文件是知识包作者会话抽屉（knowledge-author-chat.tsx）的**行为级**回归网。
//
// 为什么必须存在：这里每一处错都不会报错，只会安静地做错事：
//
//   1. **draft.conversation_id 是 string，而 API 要 number**。直接用 Number() 会把
//      "" 变成 0，于是抽屉对着 `/conversations/0/messages` 轮询一个不存在的会话。
//      所以「判不出正数 id ⇒ 一个请求都不发」必须被断言（不是「文案对了就行」）。
//   2. **增量轮询的游标**。首次 since=0，之后必须带上一拍的 cursor；写成常量 0 也能
//      「跑起来」，只是每拍重放全量。只有断言请求实参能发现。
//   3. **合并而不是覆盖**。轮询拿到的是增量，覆盖会把历史消息删掉；seq 相同的项要
//      以后到的为准（mergeActivities 的语义）。断言最终 activity 的 seq 序列即可。
//   4. **校验错误回灌**。这是整条自修闭环的入口：errors 必须原样变成一条**用户消息**
//      发给 agent；errors 为空时不能发一条空消息。
//
// 装置与知识包其它测试同一套（vm 转译 + react-dom/server + 真实 i18n 实例 +
// useState/useRef 槽位 / useEffect 按 deps 提交的最小挂载循环）。替身只替换
// 「浏览器行为」：
//
//   - `@/components/ui/sheet`：radix Sheet 走 Portal，SSR 下整棵子树不落文。
//   - `sonner` 的 `toast`：提示文案是契约的一部分。
//   - `@/lib/api`：请求序列、参数与失败注入都在这里控制。
//
// **不替换** `@/components/transcript`、`@/components/mention-textarea`、`@/components/ui/*`：
// 断言的是「真的把消息喂给了真实 Transcript」，替掉它就等于什么都不测了。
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
let chatReactShim = null;

// 记录式 jsx 运行时：输入框的 onValueChange、发送按钮的 onClick、Transcript 的
// activity/live 只能从元素 props 上拿到（静态渲染后 HTML 里没有这些）。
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
const MAX_MOUNT_FRAMES = 8;
// 轮询间隔是 1000ms（knowledge-author-chat.tsx 的 POLL_INTERVAL_MS），要等它一拍。
const POLL_WAIT_MS = 1100;

// 组件自身的可写状态：槽位下标 = knowledge-author-chat.tsx 里 hook 的声明顺序
//   0=messages 1=running 2=text 3=sending 4=validating 5=hint 6=pollEpoch
// refs[0] = cursorRef。
const chatState = {
  slots: [],
  refs: [],
  refCursor: 0,
  cursor: 0,
  pending: [],
  committed: [],
  dirty: false,
  renders: 0,
  html: "",
  props: null,
  api: {
    conversationMessages: () => Promise.reject(new Error("api stub not configured")),
    sendConversationMessage: () => Promise.reject(new Error("api stub not configured")),
    knowledgeValidateDraft: () => Promise.reject(new Error("api stub not configured")),
    conversationMsgDetail: () => Promise.resolve(""),
  },
};

const records = {
  messages: [],
  sent: [],
  validated: [],
  toast: { success: [], error: [] },
  sheets: [],
  validatedCallback: 0,
  openChange: [],
};

// react 垫片必须在任何模块 require("react") 之前就位：esModuleInterop 编译出的
// `__importStar` 会在**模块求值时**把 react 的导出拷进快照，之后再换 stub 无效。
chatReactShim = {
  ...React,
  useState(initial) {
    const index = chatState.cursor++;
    if (!(index in chatState.slots)) chatState.slots[index] = initial;
    return [
      chatState.slots[index],
      (next) => {
        const value = typeof next === "function" ? next(chatState.slots[index]) : next;
        if (!Object.is(value, chatState.slots[index])) {
          chatState.slots[index] = value;
          chatState.dirty = true;
        }
      },
    ];
  },
  // cursorRef 必须在帧之间保持**同一个对象**：轮询闭包读的是它，换新对象就等于
  // 每帧把游标清零（这里正是被测代码的成败点，替身不能假装成功）。
  useRef(initial) {
    const index = chatState.refCursor++;
    if (!(index in chatState.refs)) chatState.refs[index] = { current: initial };
    return chatState.refs[index];
  },
  useEffect(effect, deps) {
    chatState.pending.push({ effect, deps });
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
    if (id === "react" && chatReactShim && file.endsWith("/knowledge-author-chat.tsx")) return chatReactShim;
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
  // Sheet 替身：`open=false` ⇒ 什么都不渲染（真实 Portal 在 SSR 下也是这样）。
  moduleStubs.set("@/components/ui/sheet", {
    Sheet: (props) => {
      records.sheets.push(props);
      return props.open ? (props.children ?? null) : null;
    },
    SheetContent: (props) => React.createElement("div", { "data-slot": "sheet-content" }, props.children),
    SheetHeader: ({ children }) => React.createElement("div", { "data-slot": "sheet-header" }, children),
    SheetTitle: ({ children }) => React.createElement("h2", { "data-slot": "sheet-title" }, children),
    SheetDescription: ({ children }) => React.createElement("p", { "data-slot": "sheet-description" }, children),
    SheetFooter: ({ children }) => React.createElement("div", { "data-slot": "sheet-footer" }, children),
  });

  moduleStubs.set("sonner", {
    toast: {
      success: (message) => records.toast.success.push(message),
      error: (message) => records.toast.error.push(message),
    },
  });

  moduleStubs.set("@/lib/api", {
    api: {
      conversationMessages: (id, since) => {
        records.messages.push([id, since]);
        return chatState.api.conversationMessages(id, since);
      },
      sendConversationMessage: (id, message) => {
        records.sent.push([id, message]);
        return chatState.api.sendConversationMessage(id, message);
      },
      knowledgeValidateDraft: (id) => {
        records.validated.push(id);
        return chatState.api.knowledgeValidateDraft(id);
      },
      conversationMsgDetail: (id, seq) => {
        records.msgDetail = records.msgDetail ?? [];
        records.msgDetail.push([id, seq]);
        return chatState.api.conversationMsgDetail(id, seq);
      },
    },
  });
}

const { createAppI18n } = load(`${base}/src/i18n/instance.ts`);
const { KnowledgeAuthorChat } = load(path.join(__dirname, "knowledge-author-chat.tsx"));
const { Transcript } = load(`${base}/src/components/transcript.tsx`);
const { MentionTextarea } = load(`${base}/src/components/mention-textarea.tsx`);
const { Button } = load(`${base}/src/components/ui/button.tsx`);

const i18n = createAppI18n();
async function useLanguage(language) {
  await i18n.changeLanguage(language);
}

function activityOf(seq, summary, overrides = {}) {
  return { seq, worker: "knowledge_author", ts: "2026-12-10T09:00:00Z", kind: "message", summary, ...overrides };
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
    draft: draftOf(),
    onOpenChange: (open) => records.openChange.push(open),
    onValidated: () => {
      records.validatedCallback++;
    },
    ...overrides,
  };
}

// ───────────────────────── 挂载循环 ─────────────────────────
function renderChat(nextProps) {
  chatState.cursor = 0;
  chatState.refCursor = 0;
  return renderToStaticMarkup(
    React.createElement(I18nextProvider, { i18n }, React.createElement(KnowledgeAuthorChat, nextProps)),
  );
}

function commitFrame(nextProps) {
  chatState.html = renderChat(nextProps);
  chatState.renders++;
  chatState.props = nextProps;
  const next = chatState.pending;
  chatState.pending = [];
  for (let index = 0; index < next.length; index++) {
    const previous = chatState.committed[index];
    if (previous && sameDeps(previous.deps, next[index].deps)) {
      next[index].cleanup = previous.cleanup;
      continue;
    }
    if (previous?.cleanup) previous.cleanup();
    next[index].cleanup = next[index].effect();
  }
  chatState.committed = next;
  return chatState.html;
}

async function pump(nextProps) {
  const target = nextProps ?? chatState.props;
  for (let frame = 0; frame < MAX_MOUNT_FRAMES; frame++) {
    await sleep(0);
    if (!chatState.dirty) break;
    chatState.dirty = false;
    commitFrame(target);
  }
  if (chatState.dirty) {
    throw new Error(`pump exceeded ${MAX_MOUNT_FRAMES} frames (renders=${chatState.renders})`);
  }
  return chatState.html;
}

function resetChat() {
  chatState.slots = [];
  chatState.refs = [];
  chatState.pending = [];
  chatState.committed = [];
  chatState.dirty = false;
  chatState.renders = 0;
  chatState.html = "";
  chatState.props = null;
  // 注意：**不重置** chatState.api —— 用例习惯在 mountChat 之前注入桩。
  records.messages = [];
  records.sent = [];
  records.validated = [];
  records.toast = { success: [], error: [] };
  records.sheets = [];
  records.validatedCallback = 0;
  records.openChange = [];
  records.msgDetail = [];
  jsxLog.length = 0;
  jsxRecording = true;
}

// 挂载并让第一拍轮询落定。
async function mountChat(overrides = {}) {
  resetChat();
  commitFrame(props(overrides));
  await sleep(5);
  return pump();
}

async function updateChat(overrides = {}) {
  const nextProps = props(overrides);
  commitFrame(nextProps);
  await sleep(5);
  return pump(nextProps);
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

function lastOf(type) {
  const found = jsxLog.filter((element) => element.type === type);
  return found.length === 0 ? undefined : found[found.length - 1];
}

function transcriptProps() {
  const element = lastOf(Transcript);
  assert.ok(element, "the real Transcript must be rendered");
  return element.props;
}

function buttonWith(label) {
  const found = jsxLog.filter((element) => element.type === Button && element.props.children === label);
  assert.ok(found.length > 0, `button "${label}" must be rendered`);
  return found[found.length - 1];
}

function textareaProps() {
  const element = lastOf(MentionTextarea);
  assert.ok(element, "the composer must be rendered");
  return element.props;
}

async function click(element) {
  const anchor = typeof element === "string" ? buttonWith(element) : element;
  assert.equal(typeof anchor.props.onClick, "function", "the clicked element must be clickable");
  await anchor.props.onClick();
  await sleep(5);
  return pump();
}

test("conversation_id 判不出正数 ⇒ 显示 missingSession 且一个请求都不发", async () => {
  await useLanguage("zh-CN");
  try {
    for (const bad of ["", "   ", "abc", "0", "-3", "1.5"]) {
      await mountChat({ draft: draftOf({ conversation_id: bad }) });
      const text = visible(chatState.html);
      assert.ok(text.includes("这份草稿没有关联会话"), `missingSession shown for ${JSON.stringify(bad)}`);
      assert.deepEqual(records.messages, [], `no message request for ${JSON.stringify(bad)}`);
      assert.deepEqual(records.sent, [], `no send request for ${JSON.stringify(bad)}`);
      assert.ok(!text.includes("发送"), `the composer is not offered for ${JSON.stringify(bad)}`);
    }
  } finally {
    await useLanguage("zh-CN");
  }
});

test("正常会话 ⇒ 首拍 since=0，并把消息喂给**真实** Transcript", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () =>
      Promise.resolve({ items: [activityOf(1, "hello from the author")], cursor: 1, running: false });
    await mountChat();

    assert.deepEqual(records.messages, [[7, 0]], "first poll starts at since=0 with a numeric id");
    const props = transcriptProps();
    assert.equal(props.chat, true, "rendered in chat mode");
    assert.equal(props.live, false, "not live once the run settles");
    assert.deepEqual(
      props.activity.map((item) => item.seq),
      [1],
      "the fetched message is handed to Transcript",
    );
    assert.ok(visible(chatState.html).includes("hello from the author"), "the message text reaches the DOM");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("增量轮询带上一拍的 cursor，并用 mergeActivities 合并（不覆盖、同 seq 后到者胜）", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = (_conversationId, since) => {
      if (since === 0) {
        return Promise.resolve({ items: [activityOf(1, "one"), activityOf(2, "two")], cursor: 2, running: true });
      }
      return Promise.resolve({
        items: [activityOf(2, "two (edited)"), activityOf(3, "three")],
        cursor: 3,
        running: false,
      });
    };
    await mountChat();
    assert.deepEqual(records.messages, [[7, 0]], "one tick so far");
    assert.deepEqual(
      transcriptProps().activity.map((item) => item.seq),
      [1, 2],
      "first page is shown",
    );
    assert.equal(transcriptProps().live, true, "still running ⇒ live");

    await sleep(POLL_WAIT_MS);
    await pump();

    assert.deepEqual(
      records.messages,
      [
        [7, 0],
        [7, 2],
      ],
      "the follow-up tick asks for since=cursor",
    );
    const activity = transcriptProps().activity;
    assert.deepEqual(
      activity.map((item) => item.seq),
      [1, 2, 3],
      "history is merged, not replaced",
    );
    assert.equal(activity[1].summary, "two (edited)", "the later copy wins for the same seq");
    assert.equal(transcriptProps().live, false, "running=false stops the live indicator");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("发送 ⇒ sendConversationMessage(数字 id, 文本)，成功后清空输入并重启轮询", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    chatState.api.sendConversationMessage = () => Promise.resolve({ status: "queued" });
    await mountChat();

    assert.equal(buttonWith("发送").props.disabled, true, "send is disabled while the composer is empty");
    const composer = textareaProps();
    composer.onValueChange("add the JNDI exploit path");
    await pump();
    assert.equal(textareaProps().value, "add the JNDI exploit path", "the composer is controlled");
    assert.notEqual(buttonWith("发送").props.disabled, true, "send is enabled with non-empty text");

    await click("发送");
    assert.deepEqual(records.sent, [[7, "add the JNDI exploit path"]], "sends to the numeric conversation id");
    assert.equal(textareaProps().value, "", "the composer is cleared after sending");
    assert.ok(records.messages.length >= 2, "sending restarts the poll so the reply shows up");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("发送失败 ⇒ toast 报 sendFailed（带 message）", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    chatState.api.sendConversationMessage = () => Promise.reject(new Error("gateway down"));
    await mountChat();

    textareaProps().onValueChange("hello");
    await pump();
    await click("发送");

    assert.equal(records.toast.error.length, 1, "exactly one error toast");
    assert.match(records.toast.error[0], /发送失败/, "uses the sendFailed key");
    assert.match(records.toast.error[0], /gateway down/, "carries the failure reason");
    assert.equal(textareaProps().value, "hello", "a failed send keeps the draft text");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("「校验并把错误发回对话」⇒ 先校验，再把错误原样作为一条用户消息发出", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    chatState.api.knowledgeValidateDraft = () =>
      Promise.resolve({
        ok: false,
        exit_code: 1,
        errors: ["missing surface", "empty ref"],
        warnings: [],
        output: "",
        truncated: false,
      });
    chatState.api.sendConversationMessage = () => Promise.resolve({ status: "queued" });
    await mountChat();

    await click("校验并把错误发回对话");

    assert.deepEqual(records.validated, ["d1"], "validates the open draft");
    assert.deepEqual(
      records.sent,
      [[7, "校验未通过：2 个错误\nmissing surface\nempty ref"]],
      "errors are pushed back verbatim in one user message",
    );
    assert.equal(records.validatedCallback, 1, "the list is told to refresh (status changed)");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("没有错误可回灌 ⇒ 不发消息，只提示一句", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    chatState.api.knowledgeValidateDraft = () =>
      Promise.resolve({ ok: false, exit_code: 2, errors: [], warnings: [], output: "", truncated: false });
    chatState.api.sendConversationMessage = () => Promise.resolve({ status: "queued" });
    await mountChat();

    await click("校验并把错误发回对话");

    assert.deepEqual(records.sent, [], "never sends an empty message");
    assert.ok(visible(chatState.html).includes("没有需要回灌的错误。"), "explains why nothing was sent");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("校验请求失败 ⇒ toast 报 validateFailedToast，且不回灌任何消息", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    chatState.api.knowledgeValidateDraft = () => Promise.reject(new Error("validator exploded"));
    chatState.api.sendConversationMessage = () => Promise.resolve({ status: "queued" });
    await mountChat();

    await click("校验并把错误发回对话");

    assert.deepEqual(records.sent, [], "nothing is pushed back");
    assert.equal(records.toast.error.length, 1, "exactly one error toast");
    assert.match(records.toast.error[0], /校验失败/, "uses the validateFailedToast key");
    assert.equal(records.validatedCallback, 0, "a failed validation does not refresh the list");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("换草稿 ⇒ 清空上一份的消息与游标，并按新的会话重新取数", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () =>
      Promise.resolve({ items: [activityOf(1, "old news")], cursor: 1, running: false });
    await mountChat();
    assert.deepEqual(
      transcriptProps().activity.map((item) => item.seq),
      [1],
      "first draft has a message",
    );

    await updateChat({ draft: draftOf({ id: "d2", product: "struts2", conversation_id: "8" }) });

    assert.deepEqual(
      records.messages,
      [
        [7, 0],
        [8, 0],
      ],
      "the new conversation is polled from since=0",
    );
    assert.deepEqual(
      transcriptProps().activity.map((item) => item.seq),
      [1],
      "the new draft shows only its own messages (state was reset, not appended)",
    );
  } finally {
    await useLanguage("zh-CN");
  }
});

test("draft 为 null ⇒ 抽屉关着且不发请求", async () => {
  await useLanguage("zh-CN");
  try {
    await mountChat({ draft: null });
    assert.ok(records.sheets.length >= 1, "the Sheet is still mounted");
    assert.equal(
      records.sheets.every((sheet) => sheet.open === false),
      true,
      "but closed in every frame",
    );
    assert.deepEqual(records.messages, [], "no request while closed");
  } finally {
    await useLanguage("zh-CN");
  }
});
