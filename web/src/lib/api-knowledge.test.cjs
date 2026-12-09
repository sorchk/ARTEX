const assert = require("node:assert");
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
// 原型，所以这里用 node:assert 的 deepEqual（不比较原型），strict 版会把
// 「结构相同但原型不同」判成不相等。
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
  assert.deepEqual(overview.severity, {});
  assert.deepEqual(overview.overridden, {});
  assert.deepEqual(overview.issues, []);
});

test("knowledge packs list keeps its object shape and never returns a null product list", async () => {
  const api = client(false, { loaded: 0, total: 0, products: null });
  const packs = await api.knowledgePacks();
  assert.deepEqual(packs.products, []);
  assert.equal(packs.total, 0);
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
