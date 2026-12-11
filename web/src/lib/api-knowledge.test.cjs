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

// 同一份转译产物的**全部**导出：终审 M5 要直接断言 isKnowledgeNotInstalled
// （页面「未安装」空态的判定来源），只测文案函数抓不到这个缺陷。
function loadKnowledgeErrorModule() {
  const output = ts.transpileModule(fs.readFileSync(path.join(__dirname, "knowledge-error.ts"), "utf8"), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText;
  const exports = {};
  vm.runInNewContext(output, { exports });
  return exports;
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
  // 终审 Medium 5：这一条以前被断言成 "NOT_INSTALLED"，等于把缺陷钉成了契约——
  // 管理库一断，草稿区就宣布「未安装知识包」。它必须原样透传。
  const pg = { status: 503, message: "管理后台数据源(PostgreSQL)未连接" };
  assert.equal(knowledgeError(pg, t), pg.message);
  assert.equal(knowledgeError(pg, t), "管理后台数据源(PostgreSQL)未连接");

  // 排除法是「除了被排除的以外都算没装」：真正的「未安装知识包」仍然要落到那条键，
  // 不能被排除规则顺手一起排除掉。
  const missing = { status: 503, message: "未安装知识包" };
  assert.equal(knowledgeError(missing, t), "NOT_INSTALLED");

  // 页面的「未安装」空态走 isKnowledgeNotInstalled（server 原文判定），
  // 不走文案函数。两者必须同口径，否则文案对了、空态还是错的。
  const { isKnowledgeNotInstalled } = loadKnowledgeErrorModule();
  assert.equal(isKnowledgeNotInstalled(pg), false, "管理库未连接不是「未安装知识包」");
  assert.equal(isKnowledgeNotInstalled(database), false, "「数据库未启用」不是「未安装知识包」");
  assert.equal(isKnowledgeNotInstalled(validator), false, "校验器不可用不是「未安装知识包」");
  assert.equal(isKnowledgeNotInstalled(missing), true, "真正的「未安装知识包」仍然是 true");
  assert.equal(isKnowledgeNotInstalled({ status: 500, message: "未安装知识包" }), false, "只有 503 才谈「未安装」");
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

// ── 演示模式（NEXT_PUBLIC_MOCK=1）路径：Task 8 ────────────────────────────────
// 这些用例走 client(true)：api.ts 的 http() 在 MOCK 下直接短路到
// mock/handler.ts 的 route()。所以它们钉住的是「演示模式打开知识包页时，九个端点
// 都有数据、且形状与线上契约一致」——mock 分支少一个，对应断言立刻变红。
//
// 顺序独立性：草稿状态在 handler.ts 的模块级实例里（createMockKnowledge() 只跑一次），
// 所以**所有会改状态的用例都在自建草稿上做**，种子草稿（一条 validated、一条
// editing）只读。这样随机打乱顺序也不会让「两种徽章都在」的断言失真。

test("the pack status endpoint is a PUT with the target state and normalises the reply", async () => {
  const calls = [];
  const api = runApi(
    false,
    {},
    async (url, init) => {
      calls.push({ url, method: init?.method, body: init?.body });
      return {
        ok: true,
        status: 200,
        // 服务端对停用的产品返回空集合（Go 的 nil slice ⇒ null）。
        json: async () => ({
          product: "bladex",
          enabled: false,
          entries: null,
          vulns: null,
          severity: null,
          overrides: null,
          issues: null,
        }),
      };
    },
  ).api;

  const result = await api.knowledgeSetPackEnabled("bladex", false);

  // 路径 / 方法 / 请求体三样都要对：写错方法会让服务端 405，写错路径会静默失败。
  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, "PUT");
  assert.match(calls[0].url, /\/api\/knowledge\/packs\/bladex\/status$/);
  assert.deepEqual(JSON.parse(calls[0].body), { enabled: false });

  // 归一化：enabled 原样带回来，集合字段不许是 null（页面会崩）。
  assert.equal(result.enabled, false);
  assert.deepEqual(hostArray(result.entries), []);
  assert.deepEqual(hostArray(result.vulns), []);
  assert.deepEqual(hostArray(result.overrides), []);
  assert.deepEqual(hostArray(result.issues), []);
  assert.deepEqual(hostObject(result.severity), {});
});

test("demo knowledge packs can be disabled and enabled again", async () => {
  const api = client(true);
  const before = await api.knowledgePacks();
  const target = hostArray(before.products)[0];
  const product = target.product;

  // 停用：条目清空（与线上一致：不加载），但**仍在列表里**（否则点不回来）。
  const disabled = await api.knowledgeSetPackEnabled(product, false);
  assert.equal(disabled.enabled, false);
  assert.deepEqual(hostArray(disabled.entries), []);

  const afterDisable = hostArray((await api.knowledgePacks()).products);
  const listed = afterDisable.find((pack) => pack.product === product);
  assert.ok(listed, "停用的产品必须仍在列表里");
  assert.equal(listed.enabled, false);
  assert.deepEqual(hostArray(listed.entries), []);

  // 概览：loaded 少一个、disabled 多一个。
  const overview = await api.knowledgeOverview();
  assert.equal(overview.products_disabled, 1);
  assert.equal(overview.products_loaded, before.loaded - 1);

  // 恢复启用：内容回来。
  const enabled = await api.knowledgeSetPackEnabled(product, true);
  assert.equal(enabled.enabled, true);
  assert.ok(hostArray(enabled.entries).length > 0, "恢复启用后条目必须回来");
  const overview2 = await api.knowledgeOverview();
  assert.equal(overview2.products_disabled, 0);
  assert.equal(overview2.products_loaded, before.loaded);
});

test("demo knowledge overview loads products and both metric windows", async () => {
  const api = client(true);
  const overview = await api.knowledgeOverview();
  assert.ok(overview.products_loaded > 0, "演示模式必须真的装进至少一个产品包");
  assert.ok(overview.products_total >= overview.products_loaded, "总数不能小于已装载数");
  assert.equal(typeof overview.layout, "string");
  assert.ok(Object.keys(hostObject(overview.severity)).length > 0, "严重度分布不能是空的");
  // 两个窗口的字段必须齐全：metrics-panel 逐字段读，缺一个就是空白单元格。
  for (const key of ["window_7d", "window_30d"]) {
    const window = hostObject(overview.metrics[key]);
    for (const field of Object.keys(ZERO_WINDOW)) {
      assert.equal(typeof window[field], "number", `${key}.${field} 必须是数字`);
    }
  }
  // 演示数据要让「实战度量」有内容，否则那一区永远是一排 0，看不出效果。
  assert.ok(hostObject(overview.metrics.window_7d).rounds > 0, "7 天窗口要有轮次");
});

test("demo knowledge packs keep the object envelope and list both products", async () => {
  const api = client(true);
  const packs = await api.knowledgePacks();
  assert.equal(typeof packs, "object");
  assert.ok(!Array.isArray(packs), "GET /knowledge/packs 返回对象 {loaded,total,products}，不是数组");
  assert.equal(typeof packs.loaded, "number");
  assert.equal(typeof packs.total, "number");
  assert.ok(Array.isArray(packs.products), "products 必须是数组");
  assert.ok(hostArray(packs.products).length >= 2, "演示数据至少两个产品包");
  // 产品名必须是 knowledge/vuln/ 下真实存在的产品目录：演示数据不能自造产品
  // （曾经写过一个并不存在的 weblogic，页面上就成了「装了一个仓库里没有的包」）。
  assert.deepEqual(
    hostArray(packs.products)
      .map((pack) => pack.product)
      .sort(),
    ["bladex", "h2"],
  );
});

test("demo knowledge pack detail resolves per product and carries entries, vulns and severity", async () => {
  const api = client(true);
  const packs = await api.knowledgePacks();
  const products = hostArray(packs.products);
  const first = products[0];
  const detail = await api.knowledgePack(first.product);
  assert.equal(detail.product, first.product);
  assert.ok(Array.isArray(detail.entries) && hostArray(detail.entries).length > 0, "entries 不能是空数组");
  assert.ok(Array.isArray(detail.vulns) && hostArray(detail.vulns).length > 0, "vulns 不能是空数组");
  assert.equal(typeof detail.severity, "object");
  assert.ok(Object.keys(hostObject(detail.severity)).length > 0, "severity 不能是空对象");
  for (const vuln of hostArray(detail.vulns)) {
    assert.ok(hostArray(vuln.affected_versions).length > 0, "affected_versions 必须有内容");
  }
  // 另一个产品必须取到它自己那份，不能一律回同一个包。
  const other = products.find((pack) => pack.product !== first.product);
  const otherDetail = await api.knowledgePack(other.product);
  assert.equal(otherDetail.product, other.product);
  assert.ok(hostArray(otherDetail.vulns).length > 0);
  const ownCVEs = new Set(hostArray(detail.vulns).map((vuln) => vuln.cve));
  assert.ok(
    hostArray(otherDetail.vulns).every((vuln) => !ownCVEs.has(vuln.cve)),
    "两个产品不能共用同一批 CVE",
  );
});

test("demo knowledge drafts carry both the editing and the validated badge", async () => {
  const api = client(true);
  const drafts = await api.knowledgeDrafts();
  assert.ok(Array.isArray(drafts));
  const statuses = hostArray(drafts).map((draft) => draft.status);
  assert.ok(statuses.includes("validated"), "演示里要能看到「已校验」徽章");
  assert.ok(statuses.includes("editing"), "演示里要能看到「编辑中」徽章");
  for (const draft of hostArray(drafts)) {
    assert.ok(typeof draft.id === "string" && draft.id.length > 0);
    assert.equal(typeof draft.product, "string");
    assert.equal(typeof draft.created_at, "string");
    assert.equal(typeof draft.updated_at, "string");
  }
});

test("demo create draft echoes the requested product and lands in the list", async () => {
  const api = client(true);
  // 刻意用 h2（不是最可能被硬编码的那个产品）：实现若把 product 写死成
  // "weblogic"、或把请求体里的 product 丢掉，这条断言立刻变红。
  const draft = await api.knowledgeCreateDraft("h2", "conv-demo");
  assert.equal(draft.product, "h2");
  assert.equal(draft.conversation_id, "conv-demo");
  assert.ok(["editing", "validated", "adopted"].includes(draft.status));
  assert.ok(typeof draft.id === "string" && draft.id.length > 0);
  // 刷新列表必须还能看到它，否则「生成完草稿」这一步在演示里等于丢了。
  const drafts = await api.knowledgeDrafts();
  assert.ok(
    hostArray(drafts).some((row) => row.id === draft.id),
    "新建的草稿要出现在列表里",
  );
});

test("demo draft validation surfaces both errors and warnings", async () => {
  const api = client(true);
  // 自建草稿：校验在线上会把状态改成 validated，用种子草稿会污染徽章断言。
  const draft = await api.knowledgeCreateDraft("bladex", "conv-demo");
  const result = await api.knowledgeValidateDraft(draft.id);
  assert.equal(typeof result.ok, "boolean");
  assert.ok(Array.isArray(result.errors), "errors 必须是数组");
  assert.ok(hostArray(result.errors).length >= 1, "演示里要能看到具体错误行");
  assert.ok(hostArray(result.warnings).length >= 1, "演示里要能看到警告行");
  for (const line of [...hostArray(result.errors), ...hostArray(result.warnings)]) {
    assert.equal(typeof line, "string");
    assert.ok(line.trim().length > 0, "空字符串不是一条错误");
  }
});

test("demo draft adopt reports a non-empty backup path", async () => {
  const api = client(true);
  // 线上只允许采纳 status === "validated" 的草稿（server/knowledge_validate.go:451-496
  // 对非 validated 一律 409），所以演示里可采纳的正是种子那条 validated——
  // 本次会话新建的草稿永远是 editing，adopt 必须被拒绝（见下面那条用例）。
  const drafts = await api.knowledgeDrafts();
  const validated = hostArray(drafts).find((row) => row.status === "validated");
  assert.ok(validated, "演示里必须有一条 validated 草稿，否则演示点不出「采纳」");
  const result = await api.knowledgeAdoptDraft(validated.id);
  assert.equal(result.adopted, true);
  assert.equal(typeof result.backup, "string");
  // backup 为空串时 draft-list 会走「已采纳（无备份）」分支，演示里必须看到留备份那句。
  assert.ok(result.backup.trim().length > 0, "backup 必须是非空串");
  // 名字口径对齐 server/knowledge_backup.go:36-51：
  // <product>.bak.<YYYYMMDDThhmmss.<6 位微秒>Z-<4 位十六进制>。
  assert.match(
    result.backup,
    new RegExp(`/${validated.product}\\.bak\\.\\d{8}T\\d{6}\\.\\d{6}Z-[0-9a-f]{4}$`),
    `backup 名必须符合生产格式，实际是 ${result.backup}`,
  );
  // 采纳完草稿仍是 validated：种子草稿只读，否则「已校验」徽章会在演示里被吃掉。
  const after = hostArray(await api.knowledgeDrafts()).find((row) => row.id === validated.id);
  assert.equal(after?.status, "validated", "种子草稿是只读演示数据，采纳不该消耗它");
});

test("demo draft adopt refuses a draft that was never validated", async () => {
  const api = client(true);
  // 与线上同一条闸：status !== "validated" ⇒ 拒绝，且不给备份名。
  const draft = await api.knowledgeCreateDraft("bladex", "conv-demo");
  assert.equal(draft.status, "editing");
  const result = await api.knowledgeAdoptDraft(draft.id);
  assert.equal(result.adopted, false, "editing 草稿不能被采纳（线上是 409）");
  assert.equal(result.backup, "", "被拒绝的采纳不能留下备份名");
  const after = hostArray(await api.knowledgeDrafts()).find((row) => row.id === draft.id);
  assert.equal(after?.status, "editing", "被拒绝的采纳不能改状态");
});

test("demo draft discard returns no body and does not throw", async () => {
  const api = client(true);
  const draft = await api.knowledgeCreateDraft("bladex", "conv-demo");
  const discarded = await api.knowledgeDiscardDraft(draft.id);
  // 后端丢弃草稿是 204 无响应体。
  assert.equal(discarded, undefined);
  const drafts = await api.knowledgeDrafts();
  assert.ok(!hostArray(drafts).some((row) => row.id === draft.id), "丢弃之后列表里不能再有它");
});

test("demo knowledge comparison fills both cohorts", async () => {
  const api = client(true);
  const comparison = await api.knowledgeComparison();
  for (const cohort of ["enabled", "disabled"]) {
    const group = hostObject(comparison[cohort]);
    for (const field of ["tasks", "rounds", "avg_armed", "avg_findings", "total_missed_signals"]) {
      assert.equal(typeof group[field], "number", `${cohort}.${field} 必须是数字`);
    }
    assert.ok(group.tasks > 0, `${cohort} 组要有任务数，否则对比区是一片空白`);
  }
});

test("the demo knowledge mock itself never emits null where a list is expected", async () => {
  // api.ts 侧的 arr() 会把 null 兜成 []，所以上面那些用例看不出 mock 自己是否守规矩；
  // 这里直接调 mock 子模块，钉住「空集合返回 []，不是 null」。
  const { createMockKnowledge } = require("./mock/knowledge.ts");
  const raw = createMockKnowledge();
  const q = new URLSearchParams();
  const overview = raw("GET", "/knowledge/overview", q, {});
  assert.ok(Array.isArray(overview.issues), "overview.issues 必须是 []（演示里两个包都加载成功）");
  assert.equal(overview.issues.length, 0);
  const packs = raw("GET", "/knowledge/packs", q, {});
  assert.ok(Array.isArray(packs.products));
  for (const pack of packs.products) {
    assert.ok(Array.isArray(pack.entries));
    assert.ok(Array.isArray(pack.vulns));
    assert.ok(Array.isArray(pack.overrides), "overrides 空着也要是 []");
    assert.ok(Array.isArray(pack.issues), "issues 空着也要是 []");
    for (const entry of pack.entries) assert.ok(Array.isArray(entry.cves));
  }
  const drafts = raw("GET", "/knowledge/drafts", q, {});
  assert.ok(Array.isArray(drafts) && drafts.length > 0);
  // 未知路径交给 handler 的默认兜底，mock 自己不该把 null 漏出去。
  const unknown = raw("GET", "/knowledge/nope", q, {});
  assert.notEqual(unknown, null);
});

// ── 覆盖口径（overrides / overridden）与「演示数据必须是真数据」────────────────
// 评审的 Medium：mock 曾经把 overrides / overridden 的键值域整套用错（playbook entry id
// + 中文散文），于是 pack-detail-sheet.tsx 的 OverridesPane 查表必 miss，抽屉里渲染出
// 「被 0 个产品覆盖」这句假陈述；而测试只断言了 Array.isArray，改成错的口径仍然全绿。
// 下面这些用例把键域、值域、双向一致性和「数据真是 knowledge/vuln 里的」都钉住。

// 仓库里真实的知识包根目录（web/src/lib → ../../../knowledge/vuln）。
const VULN_DIR = path.join(__dirname, "..", "..", "..", "knowledge", "vuln");

// 真实产品目录：<VULN_DIR>/<product>/playbook.yaml 存在才算一个产品。
function realProductDirs() {
  assert.ok(fs.existsSync(VULN_DIR), `找不到真实知识包目录 ${VULN_DIR}`);
  return new Set(
    fs
      .readdirSync(VULN_DIR, { withFileTypes: true })
      .filter((dirent) => dirent.isDirectory() && fs.existsSync(path.join(VULN_DIR, dirent.name, "playbook.yaml")))
      .map((dirent) => dirent.name),
  );
}

// 基线能力 id 清单，直读 knowledge/vuln/capabilities.yaml（不抄一份到测试里，
// 免得仓库里的清单改了、测试还在替旧清单背书）。
function capabilityIds() {
  const source = fs.readFileSync(path.join(VULN_DIR, "capabilities.yaml"), "utf8");
  const ids = new Set([...source.matchAll(/^\s+- id:\s+([a-z][a-z0-9]*\.[a-z0-9_]+)\s*$/gm)].map((m) => m[1]));
  assert.ok(ids.size > 20, `capabilities.yaml 只解析出 ${ids.size} 个能力 id，解析大概率坏了`);
  return ids;
}

// 合法 surface 集合，直读 knowledge/vuln/validate.py 的 VALID_SURFACES。
function validSurfaces() {
  const source = fs.readFileSync(path.join(VULN_DIR, "validate.py"), "utf8");
  const block = source.match(/VALID_SURFACES\s*=\s*\{([\s\S]*?)\}/);
  assert.ok(block, "validate.py 里读不到 VALID_SURFACES");
  const names = new Set([...block[1].matchAll(/"([a-z_]+)"/g)].map((m) => m[1]));
  assert.ok(names.size >= 5, `VALID_SURFACES 只解析出 ${names.size} 项，解析大概率坏了`);
  return names;
}

// 一个真实产品的 playbook.yaml + vulns.jsonl 全文：entry id / CVE 必须能在里面找到。
function realProductText(product) {
  return ["playbook.yaml", "vulns.jsonl"]
    .map((name) => path.join(VULN_DIR, product, name))
    .filter((file) => fs.existsSync(file))
    .map((file) => fs.readFileSync(file, "utf8"))
    .join("\n");
}

// 直读 knowledge/vuln/<product>/playbook.yaml，按 `entry:` id 建索引 → entry 的
// severity_hint 原值（不抄进测试里，抄一次就会跟着 mock 一起错）。
// 形状：entries 列表项以「  - entry: <id>」开头，字段在 4 空格缩进上（severity_hint 在其中）。
function playbookSeverityHints(product) {
  const file = path.join(VULN_DIR, product, "playbook.yaml");
  const source = fs.readFileSync(file, "utf8");
  const hints = new Map();
  // 第一段是文件头（product: / product_aliases: / entries:），不是 entry 条目。
  for (const block of source.split(/^ {2}- entry: /m).slice(1)) {
    const newline = block.indexOf("\n");
    const id = (newline === -1 ? block : block.slice(0, newline)).trim();
    const hit = block.match(/^ {4}severity_hint:[ \t]*(\S+)[ \t]*$/m);
    assert.ok(hit, `${product}/playbook.yaml 的 entry ${id} 没有 severity_hint，解析坏了`);
    hints.set(id, hit[1]);
  }
  assert.ok(hints.size > 0, `${product}/playbook.yaml 一条 entry 都没解析出来`);
  return hints;
}

test("demo knowledge overrides name baseline capabilities the overview maps back to the product", async () => {
  // 不变式（评审 Medium 的本体）：对每个 pack.overrides 里的能力 id c，
  //   overview.overridden[c] 必须**存在**且**包含本产品名**。
  // 违反它 ⇒ OverridesPane 显示「被 0 个产品覆盖」，一个看着正常、实则假陈述的数字。
  const api = client(true);
  const overview = await api.knowledgeOverview();
  const overridden = hostObject(overview.overridden);
  const caps = capabilityIds();
  const packs = hostArray((await api.knowledgePacks()).products);

  let seen = 0;
  for (const pack of packs) {
    const overrides = hostArray(pack.overrides);
    assert.deepEqual(
      overrides,
      [...overrides].sort(),
      `${pack.product}.overrides 必须按能力 id 升序（对齐后端 knowledgeProductOverrides）`,
    );
    assert.equal(new Set(overrides).size, overrides.length, `${pack.product}.overrides 不能有重复能力 id`);
    for (const capability of overrides) {
      seen++;
      // 键域：pack.overrides 的元素是**基线能力 id**，不是 playbook entry id、更不是散文。
      assert.match(capability, /^[a-z][a-z0-9]*\.[a-z0-9_]+$/, `pack.overrides 里只能是能力 id，实际是 ${capability}`);
      assert.ok(caps.has(capability), `${capability} 不是 capabilities.yaml 里的基线能力 id`);
      assert.ok(
        Object.hasOwn(overridden, capability),
        `${pack.product} 覆盖了 ${capability}，但 overview.overridden 里没有这个键（抽屉会渲染「被 0 个产品覆盖」）`,
      );
      assert.ok(
        hostArray(overridden[capability]).includes(pack.product),
        `overview.overridden.${capability} 必须包含 ${pack.product}，实际是 ${JSON.stringify(overridden[capability])}`,
      );
    }
  }
  assert.ok(seen > 0, "演示数据里至少要有一个产品覆盖过基线能力，否则这条不变式是空转的");
});

test("demo knowledge override map maps capabilities to real product names in both directions", async () => {
  const api = client(true);
  const packs = hostArray((await api.knowledgePacks()).products);
  const products = new Set(packs.map((pack) => pack.product));
  const caps = capabilityIds();
  const overridden = hostObject((await api.knowledgeOverview()).overridden);

  const keys = Object.keys(overridden);
  assert.deepEqual(
    keys,
    [...keys].sort(),
    "overview.overridden 的键按能力 id 升序（对齐 server/knowledge_packs.go:391-395）",
  );
  assert.ok(keys.length > 0, "演示里要能看到人工覆盖，否则 OverridesPane 永远空着");

  for (const [capability, value] of Object.entries(overridden)) {
    // 键域：能力 id。
    assert.match(
      capability,
      /^[a-z][a-z0-9]*\.[a-z0-9_]+$/,
      `overview.overridden 的键必须是能力 id，实际是 ${capability}`,
    );
    assert.ok(caps.has(capability), `${capability} 不是 capabilities.yaml 里的基线能力 id`);
    // 值域：**产品名数组**，不是散文、不是 null。
    assert.ok(Array.isArray(value), `overview.overridden.${capability} 必须是数组`);
    const covering = hostArray(value);
    assert.ok(covering.length > 0, `overview.overridden.${capability} 是空数组：没人覆盖的能力不该出现在这个 map 里`);
    assert.deepEqual(covering, [...covering].sort(), `overview.overridden.${capability} 的值必须升序`);
    for (const product of covering) {
      assert.ok(
        products.has(product),
        `overview.overridden.${capability} 的值 ${JSON.stringify(product)} 不是演示包的产品名（散文出现在这里就是键值域用错）`,
      );
      // 反向：该产品自己的 overrides 必须点名这个能力（双向一致）。
      const pack = packs.find((row) => row.product === product);
      assert.ok(
        hostArray(pack.overrides).includes(capability),
        `${product}.overrides 必须包含 ${capability}：overview.overridden 与 pack.overrides 必须互相印证`,
      );
    }
  }
});

test("demo knowledge overview fills capabilities, signals, techs and the override map", async () => {
  // 评审变异 M27：一次性删掉 capabilities / signals / techs / overridden 四个字段，
  // 测试全绿存活 ⇒ 统计卡与覆盖区会静静变成空白。这里逐字段钉住类型与量级。
  const api = client(true);
  const overview = await api.knowledgeOverview();
  assert.equal(typeof overview.layout, "string");
  assert.ok(overview.layout.length > 0, "layout 必须有值（页面按它选布局）");
  for (const field of ["entries", "capabilities", "signals", "vulns", "techs", "products_loaded", "products_total"]) {
    assert.equal(typeof overview[field], "number", `overview.${field} 必须是数字`);
    assert.ok(overview[field] > 0, `overview.${field} 不能是 0：统计卡会显示成空白`);
  }
  const overridden = hostObject(overview.overridden);
  assert.ok(Object.keys(overridden).length > 0, "overview.overridden 不能是空对象");
  for (const [capability, value] of Object.entries(overridden)) {
    assert.ok(Array.isArray(value), `overview.overridden.${capability} 必须是数组`);
    assert.ok(hostArray(value).length > 0, `overview.overridden.${capability} 不能是空数组`);
  }
});

test("demo knowledge comparison reports orphan grants for both cohorts", async () => {
  // 评审变异 M25：删掉 total_orphan_grants ⇒ 全绿存活，而 metrics-panel.tsx:88 的
  // orphan 列真正读它，:95-97 的 toNumber() 会把 undefined 静默吞成 0。
  const api = client(true);
  const comparison = await api.knowledgeComparison();
  for (const cohort of ["enabled", "disabled"]) {
    const group = hostObject(comparison[cohort]);
    for (const field of [
      "tasks",
      "rounds",
      "avg_armed",
      "avg_parked",
      "avg_na",
      "avg_version_unknown_ratio",
      "avg_findings",
      "avg_confirmed_findings",
      "total_missed_signals",
      "total_orphan_grants",
    ]) {
      assert.equal(typeof group[field], "number", `${cohort}.${field} 必须是数字`);
      assert.ok(Number.isFinite(group[field]), `${cohort}.${field} 必须是有限数`);
    }
    assert.ok(group.total_orphan_grants >= 0, `${cohort}.total_orphan_grants 不能是负数`);
  }
  // 两组要给不同的数：两列一模一样就看不出「开/关知识包」的差别。
  assert.notEqual(
    hostObject(comparison.enabled).total_orphan_grants,
    hostObject(comparison.disabled).total_orphan_grants,
    "两组的 orphan 授权数必须不同，否则对比列是假的",
  );
});

test("demo create draft echoes whichever real product it was asked for", async () => {
  // 评审变异 M15：把 product 硬编码成 "weblogic" 仍然全绿。这里用两个真实产品各建一次，
  // 断言回显恰好等于请求值且彼此不同 ⇒ 硬编码任何一个值都活不下来。
  const api = client(true);
  const first = await api.knowledgeCreateDraft("bladex", "conv-demo-a");
  const second = await api.knowledgeCreateDraft("h2", "conv-demo-b");
  assert.equal(first.product, "bladex");
  assert.equal(second.product, "h2");
  assert.notEqual(first.id, second.id, "两条草稿不能共用同一个 id");
  assert.equal(first.conversation_id, "conv-demo-a");
  assert.equal(second.conversation_id, "conv-demo-b");
});

test("demo knowledge entries use validate.py surfaces and CVEs that exist in the real playbooks", async () => {
  const api = client(true);
  const packs = hostArray((await api.knowledgePacks()).products);
  const surfaces = validSurfaces();
  // 仓库里检索不到的编造编号：真实数据里不该出现（曾经有一条 CVE-2021-37701）。
  const fabricated = new Set(["CVE-2021-37701"]);

  for (const pack of packs) {
    const text = realProductText(pack.product);
    const entries = hostArray(pack.entries);
    assert.ok(entries.length > 0, `${pack.product} 的 entries 不能是空的`);
    for (const entry of entries) {
      // surface 会被 pack-detail-sheet.tsx 原样渲染成 Badge，非法值就是给用户看假分类。
      assert.ok(
        surfaces.has(entry.surface),
        `${entry.entry} 的 surface=${JSON.stringify(entry.surface)} 不在 validate.py 的 VALID_SURFACES 里`,
      );
      assert.ok(text.includes(entry.entry), `${entry.entry} 在 knowledge/vuln/${pack.product}/playbook.yaml 里找不到`);
      assert.ok(Array.isArray(entry.cves), `${entry.entry}.cves 必须是数组`);
      for (const cve of hostArray(entry.cves)) {
        assert.match(cve, /^CVE-\d{4}-\d{4,7}$/, `${entry.entry} 的 CVE 写法不合规：${cve}`);
        assert.ok(!fabricated.has(cve), `${entry.entry} 用了仓库里不存在的编造编号 ${cve}`);
        assert.ok(text.includes(cve), `${entry.entry} 的 ${cve} 在 knowledge/vuln/${pack.product} 的真实数据里找不到`);
      }
    }
    for (const vuln of hostArray(pack.vulns)) {
      assert.ok(
        surfaces.has(vuln.surface),
        `${vuln.cve} 的 surface=${JSON.stringify(vuln.surface)} 不在 VALID_SURFACES 里`,
      );
      assert.match(vuln.cve, /^CVE-\d{4}-\d{4,7}$/, `${vuln.cve} 的 CVE 写法不合规`);
      assert.ok(!fabricated.has(vuln.cve), `vulns 里出现编造编号 ${vuln.cve}`);
      assert.ok(text.includes(vuln.cve), `${vuln.cve} 在 knowledge/vuln/${pack.product} 的真实数据里找不到`);
      assert.ok(text.includes(vuln.playbook_entry), `${vuln.cve} 的 playbook_entry ${vuln.playbook_entry} 不存在`);
    }
  }
});

test("demo knowledge products are real product directories under knowledge/vuln", async () => {
  const api = client(true);
  const dirs = realProductDirs();
  const packs = hostArray((await api.knowledgePacks()).products);
  for (const pack of packs) {
    // 产品名必须是真实存在的目录名（曾经写过一个并不存在的 weblogic）。
    assert.ok(
      dirs.has(pack.product),
      `产品 ${pack.product} 不在 knowledge/vuln/ 的产品目录里：${[...dirs].join(", ")}`,
    );
    for (const entry of hostArray(pack.entries)) {
      assert.equal(entry.product, pack.product, `entry ${entry.entry} 的 product 必须与所属包一致`);
      assert.equal(
        entry.source_file,
        `${pack.product}/playbook.yaml`,
        `entry ${entry.entry} 的 source_file 必须指向真实文件`,
      );
      assert.ok(
        fs.existsSync(path.join(VULN_DIR, entry.source_file)),
        `source_file ${entry.source_file} 在仓库里不存在`,
      );
    }
    for (const vuln of hostArray(pack.vulns)) {
      assert.equal(vuln.product, pack.product, `vuln ${vuln.cve} 的 product 必须与所属包一致`);
    }
  }
  // 草稿的产品名同样要是真产品，否则抽屉里点开会去找一个不存在的包。
  for (const draft of hostArray(await api.knowledgeDrafts())) {
    assert.ok(dirs.has(draft.product), `草稿 ${draft.id} 的产品 ${draft.product} 不是真实产品目录`);
  }
});

// ─────────── 终审 Medium 6：capabilities / signals / techs 必须锚在真实 yaml 上 ───────────
//
// demo overview 曾经写 capabilities: 27 / signals: 19（真实是 53 / 52），而原来那条
// 「overview fills ...」只断言 typeof === number && > 0——数字对不对没人管。
// 这里把**仓库文件当外部锚点**现读一遍，不把 53/52/5 抄进测试：常量再抄错一次也
// 不会自洽（抄错就红），而真文件改了测试会跟着改口。

// 数 yaml 里「  - <key>:」条目数（顶层列表项缩进恰好两空格）。
function yamlItemCount(file, key) {
  const source = fs.readFileSync(path.join(VULN_DIR, file), "utf8");
  const count = [...source.matchAll(new RegExp(`^  - ${key}:`, "gm"))].length;
  assert.ok(count > 0, `${file} 里一条「  - ${key}:」都没解析出来，解析大概率坏了`);
  return count;
}

test("demo knowledge counts capabilities, signals and techs from the real knowledge/vuln yaml", async () => {
  const api = client(true);
  const overview = await api.knowledgeOverview();
  // 真实语义（server/knowledge_packs.go 的 overview DTO）：
  //   capabilities = len(p.Capabilities) —— capabilities.yaml 的基线条目数；
  //   signals      = len(p.Signals)      —— signals.yaml 的 caps 条目数（根级基线）；
  //   techs        = len(p.Techs)        —— signals.yaml 的 techs 条目数。
  assert.equal(
    overview.capabilities,
    yamlItemCount("capabilities.yaml", "id"),
    "overview.capabilities 必须等于 capabilities.yaml 的条目数",
  );
  assert.equal(
    overview.signals,
    yamlItemCount("signals.yaml", "id"),
    "overview.signals 必须等于 signals.yaml 的 caps 条目数",
  );
  assert.equal(
    overview.techs,
    yamlItemCount("signals.yaml", "product"),
    "overview.techs 必须等于 signals.yaml 的 techs 条目数",
  );
});

// ─────────── 终审 Medium 2：severity 按 entries 的 severity_hint 派生，不按 vulns ───────────
//
// 生产实现（server/knowledge_packs.go:334-344/407/482）数的是**entries 的
// severity_hint**（去空白，空记 unknown）。demo 里 bladex 有 4 条 entry、7 条 vuln，
// 旧 mock 手写 severity 合计 7 ⇒ 页面上「4 条 entry、7 个高危」自相矛盾。

test("demo knowledge severity is derived from entries' severity_hint, never from vulns", async () => {
  const api = client(true);
  const packs = hostArray((await api.knowledgePacks()).products);
  assert.ok(packs.length >= 2, "样例至少要有两个产品包");

  let packTotal = 0;
  for (const pack of packs) {
    const entries = hostArray(pack.entries);
    const severity = { ...hostObject(pack.severity) };

    // 不变式 1（派生）：逐档必须等于「按该包 entries 的 severity_hint 现算」的结果。
    // 手写常量（含按 vulns 数出来的 7）在这里直接红。
    const expected = {};
    for (const entry of entries) {
      const hint = String(entry.severity_hint ?? "").trim() || "unknown";
      expected[hint] = (expected[hint] ?? 0) + 1;
    }
    assert.deepEqual(severity, expected, `${pack.product}.severity 必须由该包 entries 的 severity_hint 派生`);

    // 不变式 2：合计等于 entries 数（不是 vulns 数）。
    const total = Object.values(severity).reduce((sum, count) => sum + count, 0);
    assert.equal(total, entries.length, `sum(${pack.product}.severity) 必须等于 entries 数`);
    packTotal += total;
  }

  const overview = await api.knowledgeOverview();
  const overviewSeverity = { ...hostObject(overview.severity) };
  const overviewTotal = Object.values(overviewSeverity).reduce((sum, count) => sum + count, 0);
  // 不变式 3：overview 的 severity 是 entries 的聚合，合计等于 entries。
  assert.equal(overviewTotal, overview.entries, "sum(overview.severity) 必须等于 overview.entries");
  assert.equal(overviewTotal, packTotal, "overview.severity 合计必须等于各包 severity 之和");
  // 反例锚点：bladex 的 vulns 是 7、entries 是 4，两者不可能同时等于同一个合计——
  // 只要有人把计数口径换回 vulns，上面两条必然有一条红。
  assert.notEqual(overview.entries, overview.vulns, "样例数据必须保留 entries ≠ vulns 的差异（否则这条口径测不出来）");
});

// ─────────── 终审复审 Minor C-2：mock 的 entry 明细要有外部锚点 ───────────
//
// 复审的变异 13：把 mock 首条 entry 的 severity_hint 由 critical 改成 medium
// （内部仍自洽——severity 派生那条用例照样绿）⇒ 90 个测试全绿 ⇒ mock 的 entry 明细
// 与真实 knowledge/vuln/*/playbook.yaml 之间**没有外部锚点**（capabilities/signals/
// techs 有锚点，surface/CVE 有锚点，severity_hint 没有）。
// 这里直读 playbook.yaml、按 `entry:` id 建索引，mock 每条 entry 的 severity_hint
// 必须与真实 playbook 里同名 entry **逐字相同**（不抄常量进测试，抄一次就会跟着 mock 一起错）。
test("demo knowledge entries mirror the real playbook severity_hint verbatim", async () => {
  const api = client(true);
  const packs = hostArray((await api.knowledgePacks()).products);
  let checked = 0;
  for (const pack of packs) {
    const hints = playbookSeverityHints(pack.product);
    const entries = hostArray(pack.entries);
    assert.ok(entries.length > 0, `${pack.product} 的 entries 不能是空的`);
    for (const entry of entries) {
      const real = hints.get(entry.entry);
      assert.ok(real !== undefined, `${entry.entry} 不在 knowledge/vuln/${pack.product}/playbook.yaml 的 entries 里`);
      assert.equal(
        entry.severity_hint,
        real,
        `${entry.entry} 的 severity_hint 必须与 knowledge/vuln/${pack.product}/playbook.yaml 逐字相同`,
      );
      checked += 1;
    }
  }
  // 锚点覆盖面：mock 现在有 7 条 entry（bladex 4 + h2 3），锚少了等于没锚。
  assert.ok(checked >= 7, `只锚了 ${checked} 条 entry，样本太少，锚不住`);
});
