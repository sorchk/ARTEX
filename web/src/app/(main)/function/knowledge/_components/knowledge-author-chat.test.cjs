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
//   7=profiles 8=profileId 9=switching 10=stopping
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
    // Transcript 的**默认** detail 取数（接在 task 上，不是会话上）。抽屉一旦没把
    // fetchDetail 传下去，Transcript 就会走这里——所以它必须可记录、可断言为空。
    activityDetail: () => Promise.resolve({ detail: "task-scoped detail" }),
    // 模型选择与停止所需的四个端点。默认给一份可用的替身：用例要断言「没调」
    // 的时候才把默认值换成 reject。
    llmProfiles: () => Promise.resolve([]),
    conversation: () => Promise.resolve({ id: 7, llm_profile_id: null }),
    updateConversationProfile: () => Promise.resolve({ ok: true }),
    stopConversation: () => Promise.resolve({ stopped: true }),
  },
};

const records = {
  messages: [],
  sent: [],
  validated: [],
  toast: { success: [], error: [] },
  sheets: [],
  // SheetContent 的 props（抽屉宽度就是从这里断言的）。
  contents: [],
  validatedCallback: 0,
  openChange: [],
  // detail 取数的两条通道：会话级（正确）与 task 级（Transcript 的默认回落，错误）。
  msgDetail: [],
  activityDetail: [],
  // 模型选择与停止：调用序列（参数本身就是契约）。
  profiles: [],
  profileUpdates: [],
  stops: [],
  conversations: [],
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
    SheetContent: (props) => {
      records.contents.push(props);
      return React.createElement("div", { "data-slot": "sheet-content" }, props.children);
    },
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
        records.msgDetail.push([id, seq]);
        return chatState.api.conversationMsgDetail(id, seq);
      },
      // 记录「有没有回落到 Transcript 的默认取数」：真实签名是 (seq, taskId),
      // 返回 { detail }。抽屉正确的话这个函数**一次都不该被调用**。
      activityDetail: (seq, task) => {
        records.activityDetail.push([seq, task]);
        return chatState.api.activityDetail(seq, task);
      },
      llmProfiles: () => {
        records.profiles.push(true);
        return chatState.api.llmProfiles();
      },
      conversation: (id) => {
        records.conversations.push(id);
        return chatState.api.conversation(id);
      },
      updateConversationProfile: (id, profileId) => {
        records.profileUpdates.push([id, profileId]);
        return chatState.api.updateConversationProfile(id, profileId);
      },
      stopConversation: (id) => {
        records.stops.push(id);
        return chatState.api.stopConversation(id);
      },
    },
  });
}

const { createAppI18n } = load(`${base}/src/i18n/instance.ts`);
const { KnowledgeAuthorChat } = load(path.join(__dirname, "knowledge-author-chat.tsx"));
const { Transcript } = load(`${base}/src/components/transcript.tsx`);
const { MentionTextarea } = load(`${base}/src/components/mention-textarea.tsx`);
const { Button } = load(`${base}/src/components/ui/button.tsx`);
const { NativeSelect, NativeSelectOption } = load(`${base}/src/components/ui/native-select.tsx`);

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
  records.contents = [];
  records.validatedCallback = 0;
  records.openChange = [];
  records.msgDetail = [];
  records.activityDetail = [];
  records.profiles = [];
  records.profileUpdates = [];
  records.stops = [];
  records.conversations = [];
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

// 模型选择器（NativeSelect）的 props：值是字符串（option 的 value），空串=「默认配置」。
function selectProps() {
  const element = lastOf(NativeSelect);
  assert.ok(element, "the model picker must be rendered");
  return element.props;
}

function optionLabels() {
  return jsxLog
    .filter((element) => element.type === NativeSelectOption)
    .map((element) => visible(String(element.props.children ?? "")));
}

// 抽屉标题：Sheet 替身把 SheetTitle 渲染成 `<h2 data-slot="sheet-title">`。
// 单独取它而不是拿整页 visible(html)，否则别的文案（空态提示等）会污染标题断言。
function sheetTitleText(html) {
  const match = html.match(/<h2 data-slot="sheet-title">([\s\S]*?)<\/h2>/);
  assert.ok(match, "the drawer must render a sheet title");
  return visible(match[1]);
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

// ───────────────────────── 修复轮 1：两条评审 Medium 的钉住 ─────────────────────────

// Medium-1（契约 A.16/C.16）：抽屉传给 `Transcript` 的 `fetchDetail` **必须**走
// `api.conversationMsgDetail(conversationId, seq)`，**不得**让 Transcript 落到它默认的
// `api.activityDetail(seq, taskId)`（transcript.tsx:705）——那会拿会话里的 seq 去查
// task 级活动表，取回空串或者别人的正文，界面上只表现为「消息正文短了」，绝不报错。
//
// 为什么由测试自己调 `fetchDetail` 而不是等 Transcript 自己取：Transcript 的取数挂在
// `useInView` 的 effect 上，只有元素进入视口（IntersectionObserver）才触发；本装置用
// `renderToStaticMarkup` 静态渲染，**任何 effect 都不会跑**。所以这里断言的是抽屉
// 交出去的那个具名 prop 本身——它正是变异「删掉第 183 行」所砸掉的东西：
// 删掉 ⇒ `typeof fetchDetail !== "function"`；改成 `api.activityDetail` ⇒ 记录落在
// activityDetail 通道上。两条都会红（见交付报告的变异表）。
test("detail 取数走 conversationMsgDetail(id, seq)，绝不回落到 api.activityDetail", async () => {
  await useLanguage("zh-CN");
  const previousDetail = chatState.api.conversationMsgDetail;
  try {
    chatState.api.conversationMessages = () =>
      Promise.resolve({ items: [activityOf(1, "author turn one")], cursor: 1, running: false });
    chatState.api.conversationMsgDetail = (id, seq) => Promise.resolve(`body of ${id}/${seq}`);
    await mountChat();

    // 先证明「有消息 ⇒ Transcript 真的渲染了」：没有这一步，下面的 prop 就是空谈。
    assert.deepEqual(
      transcriptProps().activity.map((item) => item.seq),
      [1],
      "Transcript must actually be rendered with a message for the detail path to exist",
    );

    const handed = transcriptProps();
    assert.equal(
      typeof handed.fetchDetail,
      "function",
      "the drawer must hand Transcript its own conversation-scoped fetchDetail (otherwise Transcript falls back to api.activityDetail)",
    );

    // 真的把两条 detail 取数打出去：id 来自 draft.conversation_id（数字 7），seq 是请求的那个。
    const firstBody = await handed.fetchDetail(1);
    const secondBody = await handed.fetchDetail(4);
    // 「一个都不许回落」先断：这是契约的主句，也是变异「改走 api.activityDetail」砸中的地方。
    assert.deepEqual(
      records.activityDetail,
      [],
      "not a single detail request may fall through to the task-scoped api.activityDetail",
    );
    assert.deepEqual(
      records.msgDetail,
      [
        [7, 1],
        [7, 4],
      ],
      "detail is looked up on the conversation (numeric id), keyed by the requested seq",
    );
    assert.equal(firstBody, "body of 7/1", "the fetcher resolves to the message body");
    assert.equal(secondBody, "body of 7/4", "any seq is forwarded as-is");

    // 换草稿后必须是**新会话**的取数器（不许留下上一份草稿的闭包）。
    await updateChat({ draft: draftOf({ id: "d2", product: "struts2", conversation_id: "8" }) });
    const handedNext = transcriptProps();
    const nextBody = await handedNext.fetchDetail(2);
    assert.deepEqual(records.activityDetail, [], "still nothing on the task-scoped endpoint");
    assert.deepEqual(
      records.msgDetail,
      [
        [7, 1],
        [7, 4],
        [8, 2],
      ],
      "switching drafts switches the conversation id, not the seq",
    );
    assert.equal(nextBody, "body of 8/2", "the fetcher follows the open draft");
  } finally {
    chatState.api.conversationMsgDetail = previousDetail;
    await useLanguage("zh-CN");
  }
});

// Medium-2（契约 A.24/C）：抽屉标题是 Task 6 的 `knowledge.chat.drawerTitle`
// （「知识包作者 · {{product}}」/ "Knowledge author · {{product}}"），**不是** Task 5 那个
// 新建会话用的 `knowledge.chat.title`（「生成 {{product}} 知识包」/"Generate the {{product}}
// knowledge pack"）。两句都是「…知识包…」，改错了不报错、只是把抽屉说成「生成知识包」，
// 所以文案本身必须被断言，而且两种语言都要断。
test("抽屉标题渲染 knowledge.chat.drawerTitle（中文），而不是 Task 5 的会话标题 knowledge.chat.title", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    await mountChat();

    const title = sheetTitleText(chatState.html);
    assert.equal(
      title,
      i18n.t("knowledge.chat.drawerTitle", { product: "weblogic" }),
      "the drawer title is the drawerTitle key, rendered",
    );
    assert.ok(title.includes("知识包作者"), `the drawer title says who the drawer is for, got: ${title}`);
    assert.ok(
      !title.includes("生成"),
      `the drawer title must not be Task 5's session title ("生成 … 知识包"), got: ${title}`,
    );

    // Task 5 的会话标题文案本身不能被顺手改掉：它是**另一句**话，两个键各有各的用途。
    const sessionTitle = i18n.t("knowledge.chat.title", { product: "weblogic" });
    assert.equal(sessionTitle, "生成 weblogic 知识包", "knowledge.chat.title still means the new-session title");
    assert.notEqual(title, sessionTitle, "the drawer title and the session title must not be the same sentence");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("抽屉标题渲染 knowledge.chat.drawerTitle（英文），而不是 Task 5 的会话标题 knowledge.chat.title", async () => {
  await useLanguage("en");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    await mountChat();

    const title = sheetTitleText(chatState.html);
    assert.equal(
      title,
      i18n.t("knowledge.chat.drawerTitle", { product: "weblogic" }),
      "the drawer title is the drawerTitle key, rendered",
    );
    assert.ok(title.includes("Knowledge author"), `the drawer title says who the drawer is for, got: ${title}`);
    assert.ok(
      !title.includes("Generate the"),
      `the drawer title must not be Task 5's session title ("Generate the … knowledge pack"), got: ${title}`,
    );

    const sessionTitle = i18n.t("knowledge.chat.title", { product: "weblogic" });
    assert.equal(sessionTitle, "Generate the weblogic knowledge pack", "knowledge.chat.title keeps its copy");
    assert.notEqual(title, sessionTitle, "the drawer title and the session title must not be the same sentence");
  } finally {
    await useLanguage("zh-CN");
  }
});

// 抽屉宽度：会话内容（diff / 文件卡片 / 校验结论）在 36rem 宽下几乎每行都折行，
// 所以宽度取**屏幕的 1/3**（sm 以上），sm 以下仍然全宽。这里钉的是 className 里
// 的那个上限——宽度一旦被写回固定值（sm:max-w-xl 之类），这条立刻红。
test("会话抽屉宽度取屏幕的 1/3，而不是固定窄抽屉", async () => {
  await mountChat();
  // 挂载会渲染多帧（轮询 effect），所以按「至少渲染过一次」+ 取**最后一帧**断言。
  assert.ok(records.contents.length >= 1, "the drawer renders a sheet content");
  const className = records.contents.at(-1).className ?? "";
  // 必须是 important（`!`）：SheetContent 底类里的
  // `data-[side=right]:sm:max-w-sm`（24rem）与 `data-[side=right]:w-3/4`
  // 特异性都高于普通 sm:max-w-1/3，不压过它们抽屉就还是 384px（实测过）。
  assert.ok(
    className.includes("sm:max-w-1/3!"),
    `抽屉宽度必须是屏幕的 1/3（important 的 max-width），实际: ${className}`,
  );
  assert.ok(className.includes("sm:w-1/3!"), `抽屉自身的宽度也必须是 1/3，不只是上限，实际: ${className}`);
  assert.ok(!className.includes("sm:max-w-xl"), `旧的固定宽度必须已经去掉，实际: ${className}`);
  assert.ok(
    !/(^|\s)sm:max-w-1\/3(\s|$)/.test(className),
    `非 important 的 sm:max-w-1/3 会被底类静默盖掉，实际: ${className}`,
  );
});

// ───────────────────────── 模型选择 + 停止本次运行 ─────────────────────────
//
// 抽屉手里只有一个 conversation_id：没有列表可读，所以「这个会话现在用哪个模型」
// 只能靠 GET /api/conversations/{id} 读回来（后端为此新加了端点）。下面两条钉住：
//
//   1. **现值必须读回来**。不读的话选择器只能猜「默认」，用户在对话页钉过的模型会被
//      显示成默认，用户随手点一下「默认」就把别人的选择抹掉了。
//   2. **切换必须写回**（PATCH /conversations/{id}/profile），且写回失败时**不许**改
//      界面上的选择——那会造成「界面显示新模型、实际还在用旧模型」的错位。
//
// 停止：只有这一轮真的在跑（running=true）时才出现按钮；点击调用
// POST /conversations/{id}/stop。

// 一份可选的 LLM 配置列表。id 是**字符串**（真实 api 返回的就是字符串），
// 其中 id=14 是 jev 评审配置——抽屉不该把它当成可切换的对话模型。
function profileStub(extra = []) {
  return [
    { id: "12", name: "gpt-5", model: "gpt-5", format: "openai", is_default: false },
    { id: "13", name: "claude", model: "claude-opus", format: "anthropic", is_default: false },
    { id: "14", name: "judge", model: "judge-1", format: "jev", is_default: false },
    ...extra,
  ];
}

test("抽屉显示会话当前钉的模型，并能切换（写回 profile）", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    chatState.api.llmProfiles = () => Promise.resolve(profileStub());
    chatState.api.conversation = () =>
      Promise.resolve({ id: 7, agent_key: "auto", title: "t", llm_profile_id: 12, created_at: "", updated_at: "" });
    await mountChat();

    assert.deepEqual(records.conversations, [7], "the drawer reads the conversation state with the numeric id");
    assert.equal(selectProps().value, "12", "the picker shows the profile the conversation is pinned to");
    const labels = optionLabels();
    assert.ok(
      labels.some((label) => label.includes("gpt-5")),
      `the pinned profile is listed, got: ${labels}`,
    );
    assert.ok(
      !labels.some((label) => label.includes("judge")),
      `jev profiles are not offered as choices, got: ${labels}`,
    );

    await selectProps().onChange({ target: { value: "13" } });
    await sleep(5);
    await pump();

    assert.deepEqual(records.profileUpdates, [[7, 13]], "the switch is written back with the numeric profile id");
    assert.equal(selectProps().value, "13", "the picker reflects the new profile");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("切换模型失败 ⇒ toast 报错，且选择器保持原值（不许界面与实际错位）", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    chatState.api.llmProfiles = () => Promise.resolve(profileStub());
    chatState.api.conversation = () =>
      Promise.resolve({ id: 7, agent_key: "auto", title: "t", llm_profile_id: 12, created_at: "", updated_at: "" });
    chatState.api.updateConversationProfile = () => Promise.reject(new Error("profile is busy"));
    await mountChat();

    await selectProps().onChange({ target: { value: "13" } });
    await sleep(5);
    await pump();

    assert.equal(records.toast.error.length, 1, "exactly one error toast");
    assert.match(records.toast.error[0], /切换模型失败/, "uses the modelSwitchFailed key");
    assert.match(records.toast.error[0], /profile is busy/, "carries the failure reason");
    assert.equal(selectProps().value, "12", "the picker keeps the old profile after a failed switch");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("没有可选的 LLM 配置 ⇒ 不画选择器，但会话照常（能发消息）", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    chatState.api.llmProfiles = () => Promise.resolve([]);
    chatState.api.conversation = () =>
      Promise.resolve({ id: 7, agent_key: "auto", title: "t", llm_profile_id: null, created_at: "", updated_at: "" });
    chatState.api.sendConversationMessage = () => Promise.resolve({ status: "queued" });
    await mountChat();

    assert.equal(lastOf(NativeSelect), undefined, "no picker without profiles");
    assert.deepEqual(records.messages, [[7, 0]], "the session still polls");

    textareaProps().onValueChange("still works");
    await pump();
    await click("发送");
    assert.deepEqual(records.sent, [[7, "still works"]], "sending is unaffected by the missing picker");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("这一轮在跑 ⇒ 出现「停止本次运行」，点击即调用 stopConversation(会话 id)", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: true });
    chatState.api.llmProfiles = () => Promise.resolve(profileStub());
    chatState.api.conversation = () =>
      Promise.resolve({ id: 7, agent_key: "auto", title: "t", llm_profile_id: null, created_at: "", updated_at: "" });
    chatState.api.stopConversation = () => Promise.resolve({ stopped: true });
    await mountChat();

    assert.ok(buttonWith("停止本次运行"), "the stop button appears while the run is live");

    await click("停止本次运行");
    assert.deepEqual(records.stops, [7], "the run of this very conversation is stopped");
  } finally {
    await useLanguage("zh-CN");
  }
});

test("没有在跑 ⇒ 不出现「停止本次运行」", async () => {
  await useLanguage("zh-CN");
  try {
    chatState.api.conversationMessages = () => Promise.resolve({ items: [], cursor: 0, running: false });
    chatState.api.llmProfiles = () => Promise.resolve(profileStub());
    chatState.api.conversation = () =>
      Promise.resolve({ id: 7, agent_key: "auto", title: "t", llm_profile_id: null, created_at: "", updated_at: "" });
    await mountChat();

    const found = jsxLog.filter((element) => element.type === Button && element.props.children === "停止本次运行");
    assert.equal(found.length, 0, "no stop button when nothing is running");
    assert.deepEqual(records.stops, [], "and nothing was stopped");
  } finally {
    await useLanguage("zh-CN");
  }
});
