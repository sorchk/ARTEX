const fs = require("node:fs"),
  path = require("node:path"),
  vm = require("node:vm"),
  { createRequire } = require("node:module");

// 本文件是 Agent 编辑器「无 shell」开关（agent-editor.tsx 的 no_shell）的**行为级**回归网。
// i18n 巡检里那条「键存在」断言只是红线（键在不在），它管不住下面这四件事——每一件
// 写错了都不会报错，只会安静地做错事：
//
//   1. **加载**：`no_shell` 是服务端回的值，不是常量。`setNoShell(!!d.agent?.no_shell)`
//      被删掉时开关照样渲染（恒为默认 false），界面上看不出来——只有断言「服务端 true
//      ⇒ 开关为开」才能发现。
//   2. **保存**：开关切到开再点保存，patch 里必须真的带 `no_shell: true`。写错字段名、
//      写错取值来源（比如误传 undefined）时，请求 200、提示「已保存」，开关却什么都没改。
//   3. **门控**：`goals`/`mainagent` 不展示该开关，因此**不得提交**该字段。`saveConfig`
//      只提交本 agent 实际展示的字段（见 :217 注释）——少了 `if (showNoShell)` 这一层，
//      这两个内置 agent 会在每次保存时被静默写成 `no_shell: false`。
//   4. **显式关闭**：切到开再切回关，patch 里要是 `no_shell: false`。只判真值的写法
//      （`if (noShell) patch.no_shell = ...`）会让「关」永远发不出去。
//
// 装置照抄知识包作者会话抽屉那套（vm 转译 + react-dom/server + 真实 i18n 实例 +
// useState/useRef 槽位 / useEffect 按 deps 提交的最小挂载循环 + 记录式 react/jsx-runtime）。
// 替身只替换「浏览器行为」与网络：
//
//   - `@/lib/api`：`getAgent` 回什么、`saveAgentConfig` 收到什么，都在这里观测。
//   - `sonner` 的 `toast`：保存成功/失败会真的弹提示。
//
// **不替换** `@/components/ui/switch`、`@/components/ui/button`：断言要落在真实的
// `Switch` 元素 props（id/checked/onCheckedChange）与真实保存按钮的 onClick 上，
// 替掉它们就等于什么都没测。
//
// 语言纪律：i18n 实例有状态，每条用例显式摆正语言，结束时 try/finally 复位 zh-CN。

const base = path.resolve(__dirname, "../..");
const req = createRequire(`${base}/package.json`);
const ts = req("typescript");
const React = req("react");
const { renderToStaticMarkup } = req("react-dom/server");
const { I18nextProvider } = req("react-i18next");

const cache = new Map();
const moduleStubs = new Map();

// 记录式 jsx 运行时：`Switch` 的 checked/onCheckedChange、保存按钮的 onClick 只能从元素
// props 上拿到（静态渲染出来的 HTML 里没有这些）。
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

// AgentEditor 自身的可写状态。槽位下标 = agent-editor.tsx 里 hook 的声明顺序，但断言
// 一律落在渲染出来的元素 props 上，不按下标取，免得以后加一个 state 就把测试改红。
const editorState = {
  slots: [],
  refs: [],
  refCursor: 0,
  memo: [],
  memoCursor: 0,
  pending: [],
  committed: [],
  dirty: false,
  renders: 0,
  html: "",
  agentKey: "",
  api: {
    getAgent: () => Promise.reject(new Error("api stub not configured")),
    saveAgentConfig: () => Promise.reject(new Error("api stub not configured")),
  },
};

const records = {
  getAgent: [],
  saved: [],
  toast: { success: [], error: [] },
};

// react 垫片必须在任何模块 require("react") 之前就位：esModuleInterop 编译出的
// `__importStar` 会在**模块求值时**把 react 的导出拷进快照，之后再换 stub 无效。
const editorReactShim = {
  ...React,
  useState(initial) {
    const index = editorState.cursor++;
    if (!(index in editorState.slots)) editorState.slots[index] = initial;
    return [
      editorState.slots[index],
      (next) => {
        const value = typeof next === "function" ? next(editorState.slots[index]) : next;
        if (!Object.is(value, editorState.slots[index])) {
          editorState.slots[index] = value;
          editorState.dirty = true;
        }
      },
    ];
  },
  useRef(initial) {
    const index = editorState.refCursor++;
    if (!(index in editorState.refs)) editorState.refs[index] = { current: initial };
    return editorState.refs[index];
  },
  // useCallback/useMemo 必须真的**记住**：真实 react 在没有 fiber 的情况下每次渲染都会重新
  // 执行工厂函数，一旦组件把 `useCallback` 的产物放进 useEffect 的 deps（本组件就是
  // `useEffect(() => { reload() }, [reload])`），deps 就会每帧都变 ⇒ reload 每帧重跑 ⇒
  // 服务端值把测试刚切开的开关打回去。按下标保存 deps 才能复现 react 的真实语义。
  useCallback(fn, deps) {
    const index = editorState.memoCursor++;
    const slot = editorState.memo[index];
    if (slot && sameDeps(slot.deps, deps)) return slot.value;
    editorState.memo[index] = { value: fn, deps };
    return fn;
  },
  useMemo(factory, deps) {
    const index = editorState.memoCursor++;
    const slot = editorState.memo[index];
    if (slot && sameDeps(slot.deps, deps)) return slot.value;
    const value = factory();
    editorState.memo[index] = { value, deps };
    return value;
  },
  useEffect(effect, deps) {
    editorState.pending.push({ effect, deps });
  },
};

// 与知识包其它测试同一套转译装载。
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
    if (id === "react" && file.endsWith("/agent-editor.tsx")) return editorReactShim;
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
  moduleStubs.set("sonner", {
    toast: {
      success: (message) => records.toast.success.push(message),
      error: (message) => records.toast.error.push(message),
    },
  });

  moduleStubs.set("@/lib/api", {
    api: {
      mcpServers: () => Promise.resolve([]),
      skills: () => Promise.resolve([]),
      tools: () => Promise.resolve([]),
      settings: () => Promise.resolve({ traffic_capture: false, web_search_enabled: true }),
      getAgent: (key) => {
        records.getAgent.push(key);
        return editorState.api.getAgent(key);
      },
      saveAgentConfig: (key, patch) => {
        records.saved.push({ key, patch: { ...patch } });
        return editorState.api.saveAgentConfig(key, patch);
      },
    },
  });
}

const { createAppI18n } = load(`${base}/src/i18n/instance.ts`);
const { AgentEditor } = load(path.join(__dirname, "agent-editor.tsx"));
const { Button } = load(`${base}/src/components/ui/button.tsx`);
const { Switch } = load(`${base}/src/components/ui/switch.tsx`);

const i18n = createAppI18n();
async function setLanguage(language) {
  await i18n.changeLanguage(language);
}

// 服务端 GET /api/agents/{key} 的最小合法回包；agent 字段按用例覆盖。
function detailOf(agent = {}) {
  return {
    agent: { key: "worker", name: "worker", role: "worker", builtin: true, enabled: true, ...agent },
    prompt: "",
    variables: [],
    versions: [],
    visibility: { mcp: [], skill: [] },
    llm_profiles: [],
  };
}

// ───────────────────────── 挂载循环 ─────────────────────────
function renderEditor() {
  editorState.cursor = 0;
  editorState.refCursor = 0;
  editorState.memoCursor = 0;
  return renderToStaticMarkup(
    React.createElement(
      I18nextProvider,
      { i18n },
      React.createElement(AgentEditor, { agentKey: editorState.agentKey }),
    ),
  );
}

function commitFrame() {
  editorState.html = renderEditor();
  editorState.renders++;
  const next = editorState.pending;
  editorState.pending = [];
  for (let index = 0; index < next.length; index++) {
    const previous = editorState.committed[index];
    if (previous && sameDeps(previous.deps, next[index].deps)) {
      next[index].cleanup = previous.cleanup;
      continue;
    }
    if (previous?.cleanup) previous.cleanup();
    next[index].cleanup = next[index].effect();
  }
  editorState.committed = next;
  return editorState.html;
}

async function pump() {
  let converged = false;
  for (let frame = 0; frame < MAX_MOUNT_FRAMES; frame++) {
    await sleep(0);
    if (!editorState.dirty) {
      converged = true;
      break;
    }
    editorState.dirty = false;
    commitFrame();
  }
  if (!converged) {
    throw new Error(`pump exceeded ${MAX_MOUNT_FRAMES} frames (renders=${editorState.renders})`);
  }
  return editorState.html;
}

function resetEditor() {
  editorState.slots = [];
  editorState.refs = [];
  editorState.memo = [];
  editorState.pending = [];
  editorState.committed = [];
  editorState.dirty = false;
  editorState.renders = 0;
  editorState.html = "";
  records.getAgent = [];
  records.saved = [];
  records.toast = { success: [], error: [] };
  jsxLog.length = 0;
  jsxRecording = true;
}

// 挂载并让 getAgent 那批 promise 落定。
async function mount(agentKey, agent = {}) {
  resetEditor();
  editorState.agentKey = agentKey;
  editorState.api.getAgent = () => Promise.resolve(detailOf(agent));
  editorState.api.saveAgentConfig = () => Promise.resolve({ ok: true });
  commitFrame();
  await sleep(5);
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

function switches() {
  return jsxLog.filter((element) => element.type === Switch);
}

function switchById(id) {
  const found = switches().filter((element) => element.props.id === id);
  assert.ok(found.length > 0, `the "${id}" switch must be rendered`);
  return found[found.length - 1];
}

function childValues(children) {
  const flat = [];
  const walk = (node) => {
    if (node == null || node === false) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    flat.push(node);
  };
  walk(children);
  return flat;
}

// 保存按钮的 children 是 [<SaveIcon/>, " ", label]，只能按文案反查。
function buttonWithLabel(label) {
  const found = jsxLog.filter(
    (element) => element.type === Button && childValues(element.props.children).includes(label),
  );
  assert.ok(found.length > 0, `button "${label}" must be rendered`);
  return found[found.length - 1];
}

const SAVE_CONFIG_LABEL_KEY = "screen.6e584e3d5ce64a";

async function toggleNoShell(next) {
  const element = switchById("no-shell");
  assert.equal(typeof element.props.onCheckedChange, "function", "the switch must be interactive");
  element.props.onCheckedChange(next);
  await pump();
  return switchById("no-shell").props.checked;
}

async function saveConfig() {
  const button = buttonWithLabel(i18n.t(SAVE_CONFIG_LABEL_KEY));
  assert.equal(typeof button.props.onClick, "function", "the config save button must be clickable");
  await button.props.onClick();
  await sleep(5);
  await pump();
}

function lastPatch() {
  assert.equal(records.saved.length > 0, true, "saveConfig must reach api.saveAgentConfig exactly once per click");
  return records.saved[records.saved.length - 1].patch;
}

// ───────────────────────── 1. 加载：no_shell 来自服务端，不是常量 ─────────────────────────
test("no_shell 来自服务端：true ⇒ 开关渲染为开，false ⇒ 关（不是恒为默认 false）", async () => {
  await setLanguage("zh-CN");
  try {
    await mount("worker", { no_shell: true });
    assert.equal(switchById("no-shell").props.checked, true, "server said no_shell=true ⇒ the switch is on");

    await mount("worker", { no_shell: false });
    assert.equal(switchById("no-shell").props.checked, false, "server said no_shell=false ⇒ the switch is off");

    // 字段缺省（老服务端/未建列）按 false 渲染，不能因为 undefined 就崩或者显示为开。
    await mount("worker", {});
    assert.equal(switchById("no-shell").props.checked, false, "absent no_shell is off");
  } finally {
    await setLanguage("zh-CN");
  }
});

test("无 shell 开关的文案取 agentNoShell.label / agentNoShell.hint（不是别的键、不是硬编码）", async () => {
  for (const language of ["zh-CN", "en"]) {
    await setLanguage(language);
    try {
      await mount("worker", { no_shell: true });
      const label = i18n.t("agentNoShell.label");
      const hint = i18n.t("agentNoShell.hint");
      assert.ok(label.trim().length > 0, `${language}: agentNoShell.label must not be empty`);
      assert.ok(hint.trim().length > 0, `${language}: agentNoShell.hint must not be empty`);
      // 开关的 Label 是靠 htmlFor="no-shell" 挂上去的（和 interactive-shell 同一范式）。
      const labelElement = jsxLog.filter(
        (element) => element.props.htmlFor === "no-shell" && childValues(element.props.children).includes(label),
      );
      assert.equal(
        labelElement.length > 0,
        true,
        `${language}: the label next to the switch renders agentNoShell.label`,
      );
      const text = visible(editorState.html);
      assert.ok(text.includes(label), `${language}: the switch label reaches the DOM`);
      assert.ok(text.includes(hint), `${language}: the hint reaches the DOM`);
    } finally {
      await setLanguage("zh-CN");
    }
  }
});

// 后端 `no_shell` 与 `interactive_shell` 不互斥（server/server_mgmt.go 两个分支各自写入），
// 运行时由 filterNoShellTools 让 no_shell 优先。前端不得自作主张把交互式 shell 关掉或置灰。
test("no_shell 与 interactive_shell 并存：两个开关都在，且没有互斥/禁用逻辑", async () => {
  await setLanguage("zh-CN");
  try {
    await mount("worker", { no_shell: true, interactive_shell: true });
    assert.equal(switchById("no-shell").props.checked, true, "no_shell 显示为开");
    const shell = switchById("interactive-shell");
    assert.equal(shell.props.checked, true, "interactive_shell 仍按服务端值显示为开");
    assert.notEqual(shell.props.disabled, true, "不得因 no_shell 开启而禁用 interactive shell 开关");
  } finally {
    await setLanguage("zh-CN");
  }
});

// ───────────────────────── 2. 保存：patch 里真的带 no_shell ─────────────────────────
test("切到开再保存 ⇒ 提交给 api.saveAgentConfig 的 patch 含 no_shell: true", async () => {
  await setLanguage("zh-CN");
  try {
    await mount("worker", { no_shell: false });
    assert.equal(await toggleNoShell(true), true, "the switch is controlled by its own state");

    await saveConfig();

    const patch = lastPatch();
    assert.equal(records.saved.length, 1, "exactly one save request");
    assert.equal(records.saved[0].key, "worker", "saved against the open agent");
    assert.equal(patch.no_shell, true, "the patch carries no_shell: true");
    // 别的字段照旧跟着走，证明这不是「只发 no_shell」的半吊子 patch。
    assert.equal(Object.hasOwn(patch, "interactive_shell"), true, "worker still submits interactive_shell");
    assert.equal(records.toast.success.length, 1, "the save is reported as successful");
  } finally {
    await setLanguage("zh-CN");
  }
});

// ───────────────────────── 3. 门控：goals / mainagent 不展示也不提交 ─────────────────────────
test("goals / mainagent 不渲染无 shell 开关，保存时也不提交 no_shell", async () => {
  await setLanguage("zh-CN");
  try {
    for (const agentKey of ["goals", "mainagent"]) {
      await mount(agentKey, { no_shell: true });
      assert.equal(
        switches().filter((element) => element.props.id === "no-shell").length,
        0,
        `${agentKey}: the no-shell switch must not be rendered`,
      );
      assert.equal(
        visible(editorState.html).includes(i18n.t("agentNoShell.label")),
        false,
        `${agentKey}: the label must not leak into the page either`,
      );

      await saveConfig();

      const patch = lastPatch();
      assert.equal(
        Object.hasOwn(patch, "no_shell"),
        false,
        `${agentKey}: an unshown field must never be overwritten (it would silently reset no_shell to false)`,
      );
      // 证明保存真的发生了（否则上一条断言是空的）。
      assert.equal(Object.hasOwn(patch, "llm_profile_id"), true, `${agentKey}: the save still submits its own fields`);
      assert.equal(records.saved.length, 1, `${agentKey}: exactly one save request`);
    }
  } finally {
    await setLanguage("zh-CN");
  }
});

// ───────────────────────── 4. 显式关闭：false 必须发得出去 ─────────────────────────
test("切到开再切回关 ⇒ patch 含 no_shell: false（关得掉，不是只判真值）", async () => {
  await setLanguage("zh-CN");
  try {
    await mount("worker", { no_shell: true });
    assert.equal(switchById("no-shell").props.checked, true, "server said on");

    assert.equal(await toggleNoShell(false), false, "toggling off is reflected");

    await saveConfig();

    const patch = lastPatch();
    assert.equal(Object.hasOwn(patch, "no_shell"), true, "the patch must carry the field");
    assert.equal(patch.no_shell, false, "an explicit off is submitted as false, not omitted");
  } finally {
    await setLanguage("zh-CN");
  }
});
