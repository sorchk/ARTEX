const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

require("ts-node").register({
  skipProject: true,
  transpileOnly: true,
  compilerOptions: { target: "ES2022", module: "CommonJS", moduleResolution: "Node" },
});
const { mockHandle } = require("./mock/handler.ts");

const compiled = ts.transpileModule(fs.readFileSync(path.join(__dirname, "api.ts"), "utf8"), {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
}).outputText;

// knowledge-error.ts 只有 type import（转译后没有运行时 require），
// 转译后放进一个空 realm 里取它的导出。
function loadKnowledgeError() {
  const compiled = ts.transpileModule(fs.readFileSync(path.join(__dirname, "knowledge-error.ts"), "utf8"), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText;
  const exports = {};
  vm.runInNewContext(compiled, { exports });
  return exports.knowledgeError;
}

// api.ts 在 vm 的独立 realm 里跑：它兜底出来的 {} / [] 带的是那个 realm 自己的
// 原型。跨 realm 的对象不能直接和宿主 realm 的字面量做 deepStrictEqual
// （原型不同 ⇒ 「结构相同但不是同一个」），所以比较之前先展开/拷贝进宿主 realm：
//   - 对象 → { ...x }
//   - 数组 → [...x]
//
// 注意 { ...null } 在 JS 里是合法的（结果 {}），所以展开之前必须先断言非空，
// 否则「兜底没做、值还是 null」会被悄悄判成相等。
function hostObject(value) {
  assert.notStrictEqual(value, null, "expected an object, got null");
  assert.notStrictEqual(value, undefined, "expected an object, got undefined");
  return { ...value };
}

function hostArray(value) {
  return [...value];
}

const ZERO_WINDOW = {
  tasks: 0,
  rounds: 0,
  avg_armed: 0,
  avg_parked: 0,
  avg_na: 0,
  missed_signals: 0,
  orphan_grants: 0,
  revoked_grants: 0,
};

function runApi(mock, payload, fetchImpl) {
  const exports = {};
  vm.runInNewContext(compiled, {
    exports,
    Error,
    process: { env: {} },
    URLSearchParams,
    require: (id) => {
      if (id === "@/lib/mock/enabled") return { MOCK: mock };
      if (id === "@/lib/mock/handler") return { mockHandle };
      throw new Error(`Unexpected runtime import: ${id}`);
    },
    fetch:
      fetchImpl ??
      (async () => {
        assert.equal(mock, false, "Knowledge requests must never make a network request");
        return { ok: true, status: 200, json: async () => payload };
      }),
  });
  return exports;
}

function client(mock, payload) {
  return runApi(mock, payload).api;
}

test("knowledge overview tolerates null collections from the Go serializer", async () => {
  const api = client(false, {
    layout: "layered",
    products_loaded: 1,
    products_total: 2,
    entries: 2,
    capabilities: 3,
    signals: 4,
    vulns: 5,
    techs: 6,
    severity: null,
    overridden: null,
    issues: null,
    metrics: null,
  });
  const overview = await api.knowledgeOverview();
  assert.deepStrictEqual(hostObject(overview.severity), {});
  assert.deepStrictEqual(hostObject(overview.overridden), {});
  assert.deepStrictEqual(hostArray(overview.issues), []);
});

test("knowledge overview replaces a missing metrics block with two zero windows", async () => {
  // 后端拿不到实战度量时会把 metrics 整体吐成 null；页面访问
  // overview.metrics.window_7d 会直接崩，所以必须兜一个全 0 的窗口。
  const api = client(false, { layout: "layered", metrics: null });
  const overview = await api.knowledgeOverview();
  assert.deepStrictEqual(hostObject(overview.metrics.window_7d), ZERO_WINDOW);
  assert.deepStrictEqual(hostObject(overview.metrics.window_30d), ZERO_WINDOW);
});

test("knowledge overview never leaves a null value inside the overridden map", async () => {
  // 后端 server/knowledge_packs.go 的 `append([]string(nil), list...)` 在列表为空
  // 时得到 nil slice ⇒ JSON null；页面渲染 .map() 会崩。
  const api = client(false, { overridden: { cap_x: null, cap_y: ["a", "b"] } });
  const overview = await api.knowledgeOverview();
  assert.deepStrictEqual(hostArray(overview.overridden.cap_x), []);
  assert.deepStrictEqual(hostArray(overview.overridden.cap_y), ["a", "b"]);
});

test("knowledge packs list keeps its object shape and never returns a null product list", async () => {
  const api = client(false, { loaded: 0, total: 0, products: null });
  const packs = await api.knowledgePacks();
  assert.deepStrictEqual(hostArray(packs.products), []);
  assert.equal(packs.total, 0);
});

test("knowledge drafts list is never null", async () => {
  const api = client(false, null);
  const drafts = await api.knowledgeDrafts();
  assert.deepStrictEqual(hostArray(drafts), []);
});

test("knowledge pack details tolerate null collections and null nested lists", async () => {
  const api = client(false, {
    product: "log4j2",
    entries: null,
    vulns: null,
    severity: null,
    overrides: null,
    issues: null,
  });
  const pack = await api.knowledgePack("log4j2");
  assert.deepStrictEqual(hostArray(pack.entries), []);
  assert.deepStrictEqual(hostArray(pack.vulns), []);
  assert.deepStrictEqual(hostArray(pack.overrides), []);
  assert.deepStrictEqual(hostArray(pack.issues), []);
  assert.deepStrictEqual(hostObject(pack.severity), {});

  // cves / affected_versions 是数据约定（playbook 里省略键就会是 null），
  // 详情抽屉要渲染它们，所以也一并兜底成 []。
  const nested = client(false, {
    product: "log4j2",
    entries: [{ entry: "e1", name: "n", surface: "s", cves: null }],
    vulns: [
      {
        cve: "CVE-1",
        product: "log4j2",
        severity: "high",
        surface: "s",
        summary: "x",
        playbook_entry: "e1",
        affected_versions: null,
      },
    ],
    severity: { high: 1 },
    overrides: ["cap"],
    issues: [],
  });
  const detail = await nested.knowledgePack("log4j2");
  assert.deepStrictEqual(hostArray(detail.entries[0].cves), []);
  assert.deepStrictEqual(hostArray(detail.vulns[0].affected_versions), []);
});

test("draft validation results never carry null error or warning lists", async () => {
  // 后端 server/knowledge_validate.go 的 filterValidatorOutput 用 nil 命名返回值，
  // 校验器没有输出 ERROR/WARN 行时线上就是 {"errors":null,"warnings":null}。
  const api = client(false, { ok: true, exit_code: 0, errors: null, warnings: null, output: "", truncated: false });
  const result = await api.knowledgeValidateDraft("draft-1");
  assert.deepStrictEqual(hostArray(result.errors), []);
  assert.deepStrictEqual(hostArray(result.warnings), []);
});

test("knowledge errors map a missing knowledge pack to the not-installed message", () => {
  // knowledgeError 在 @/lib/knowledge-error，映射 503 → knowledge.notInstalled，其余透传原文。
  const knowledgeError = loadKnowledgeError();
  const t = (key) => (key === "knowledge.notInstalled" ? "未安装知识包" : key);
  assert.equal(knowledgeError({ status: 503 }, t), "未安装知识包");
  assert.equal(knowledgeError({ status: 500, message: "别的错" }, t), "别的错");
});

test("knowledge errors recognize a real 503 ApiError thrown by the api client", async () => {
  const knowledgeError = loadKnowledgeError();
  const t = (key) => (key === "knowledge.notInstalled" ? "未安装知识包" : key);
  const { api, ApiError } = runApi(false, null, async () => ({
    ok: false,
    status: 503,
    json: async () => ({ error: "未安装知识包" }),
  }));

  // 后端 503 的原文带上时也必须落到 knowledge.notInstalled，不能被当成未知错误透传。
  const plain = { status: 503, message: "未安装知识包" };
  assert.equal(knowledgeError(plain, t), "未安装知识包");

  // 真实链路：http() 抛出的 ApiError 必须带 status，否则 503 分支永远不触发。
  let thrown = null;
  try {
    await api.knowledgeOverview();
  } catch (err) {
    thrown = err;
  }
  assert.ok(thrown instanceof ApiError, "the api client must throw an ApiError");
  assert.equal(thrown.status, 503, "ApiError must carry the HTTP status");
  assert.equal(knowledgeError(thrown, t), "未安装知识包");
});

test("a 503 with a non-json body still reads as not installed", async () => {
  // http() 的兜底文案会是「GET /knowledge/overview: 503」，这不是「没装知识包」，
  // 但状态码仍然是 503 ⇒ 依然要落到 knowledge.notInstalled。
  const knowledgeError = loadKnowledgeError();
  const t = (key) => (key === "knowledge.notInstalled" ? "未安装知识包" : key);
  const { api } = runApi(false, null, async () => ({
    ok: false,
    status: 503,
    json: async () => {
      throw new SyntaxError("bad json");
    },
  }));

  let thrown = null;
  try {
    await api.knowledgeOverview();
  } catch (err) {
    thrown = err;
  }
  assert.ok(thrown, "the api client must throw");
  assert.equal(thrown.status, 503, "ApiError must carry the HTTP status");
  assert.equal(knowledgeError(thrown, t), "未安装知识包");
});

test("the unrelated 503 flavours stay verbatim instead of claiming the pack is missing", () => {
  const knowledgeError = loadKnowledgeError();
  // 用一个可区分的标记：如果实现把「未安装知识包」也当成要透传的 503，
  // 返回值会是原文「未安装知识包」而不是这个标记，断言才抓得住。
  const t = (key) => (key === "knowledge.notInstalled" ? "NOT_INSTALLED" : key);

  // 「装了包但校验器不可用」不是「没装包」。
  // 后端 server/knowledge_validate.go:100 的**真实可达原文**是
  // 「未找到可用的校验器 <path>：<原因>；请把 validate.py 放到 …」——
  // 它**不含**「未找到校验器」这个子串（中间隔了「可用的」），所以只匹配
  // 旧措辞会把这种 503 误报成「未安装知识包」。
  const validator = {
    status: 503,
    message: "未找到可用的校验器 /srv/kb/validate.py：文件不存在；请把 validate.py 放到 <PACK_ROOT>/validate.py",
  };
  assert.equal(knowledgeError(validator, t), validator.message);

  // server/knowledge_validate.go:96 的那条措辞（packRoot 为空时）目前走不到
  // （:346-349 先返回「未安装知识包」），但排除条件同时覆盖了它，
  // 后端改回该措辞时也不会误报。
  const validatorAlt = {
    status: 503,
    message: "未找到校验器：请把 validate.py 放到 <PACK_ROOT>/validate.py（当前知识包根目录未安装）",
  };
  assert.equal(knowledgeError(validatorAlt, t), validatorAlt.message);

  // 「数据库未启用」跟知识包安装无关。
  const database = { status: 503, message: "数据库未启用" };
  assert.equal(knowledgeError(database, t), "数据库未启用");

  // 第三种无关 503：管理后台数据源没连上（server/server_mgmt.go:71）。
  // 按排除法口径，除被排除的那几种以外，所有 503 都判「未安装知识包」。
  const pg = { status: 503, message: "管理后台数据源(PostgreSQL)未连接" };
  assert.equal(knowledgeError(pg, t), "NOT_INSTALLED");

  // 排除法是「除了被排除的以外都算没装」：真正的「未安装知识包」仍然要落到那条键，
  // 不能被排除规则顺手一起排除掉。
  const missing = { status: 503, message: "未安装知识包" };
  assert.equal(knowledgeError(missing, t), "NOT_INSTALLED");
});

test("known knowledge failures map to their i18n key and unknown ones stay verbatim", () => {
  const knowledgeError = loadKnowledgeError();
  // 已注册的键：映射到键并带上原文。
  const known = { status: 409, message: "草稿未通过校验，不能采纳" };
  assert.equal(
    knowledgeError(known, (key, opts) => `${key}|${opts?.message}`),
    "knowledge.drafts.adoptFailed|草稿未通过校验，不能采纳",
  );

  // 没注册的键：退回服务端原文，不把键名甩给用户。
  const unregistered = (key) => key;
  assert.equal(knowledgeError(known, unregistered), "草稿未通过校验，不能采纳");

  // 认不出来的错误：透传原文。
  const unknown = { status: 500, message: "读取知识包失败: boom" };
  assert.equal(knowledgeError(unknown, unregistered), "读取知识包失败: boom");
});

test("every known knowledge failure rule is matched by status and message", () => {
  const knowledgeError = loadKnowledgeError();
  const registered = (key, opts) => `${key}|${opts?.message}`;

  // prefix 规则：后端把草稿名拼进原文（草稿已变更（<name> 不在校验过的快照里），请重新校验）。
  const changed = { status: 409, message: "草稿已变更（foo 不在校验过的快照里），请重新校验" };
  assert.equal(
    knowledgeError(changed, registered),
    "knowledge.drafts.adoptFailed|草稿已变更（foo 不在校验过的快照里），请重新校验",
  );

  // 状态码不匹配 ⇒ 不得映射到那条键，透传原文。
  // 这里用 registered（会吐出「键|原文」的翻译函数）而不是 unregistered：
  // 只有真的没映射时结果才是纯原文；一旦映射了就会变成
  // 「knowledge.drafts.adoptFailed|草稿未通过校验，不能采纳」，断言才抓得住。
  const wrongStatus = { status: 500, message: "草稿未通过校验，不能采纳" };
  assert.equal(knowledgeError(wrongStatus, registered), "草稿未通过校验，不能采纳");

  // 400：草稿里没有 playbook.yaml。
  const missingPlaybook = {
    status: 400,
    message: "草稿缺少 playbook.yaml：无法校验（没有 playbook.yaml 的产品目录不会被校验器识别）",
  };
  assert.equal(
    knowledgeError(missingPlaybook, registered),
    "knowledge.drafts.validateFailedToast|草稿缺少 playbook.yaml：无法校验（没有 playbook.yaml 的产品目录不会被校验器识别）",
  );
});
