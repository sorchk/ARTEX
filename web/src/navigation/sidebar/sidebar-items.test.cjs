const assert = require("node:assert/strict");
const test = require("node:test");

// 侧栏「漏洞知识包」入口（Task 8）。
//
// 为什么要有这条用例：路由页 web/src/app/(main)/function/knowledge/page.tsx 早就
// 存在，但如果侧栏不挂入口，用户根本点不到——页面测试全绿也发现不了。所以这里直接
// 钉住 sidebarItems 里的条目本身：id / url / 图标 / 分组位置，以及**标题真的会被
// t("nav.knowledge") 翻译**（id 用 knowledge 就是为了复用已有键，不新增 i18n 键）。
//
// 装载手法：sidebar-items.ts 只有 lucide-react 一个外部依赖，i18n 走真实资源
// （与 i18n.test.cjs 同一份 messages.ts），所以直接用 ts-node 转译即可，不必上 vm。

require("ts-node").register({
  skipProject: true,
  transpileOnly: true,
  compilerOptions: {
    target: "ES2022",
    module: "CommonJS",
    moduleResolution: "Node",
    resolveJsonModule: true,
    esModuleInterop: true,
  },
});

const { sidebarItems, getSidebarItems } = require("./sidebar-items.ts");
const { createAppI18n } = require("../../i18n/instance.ts");

const i18n = createAppI18n();

function groupOne() {
  return sidebarItems.find((group) => group.id === 1);
}

function translatedGroupOne() {
  return getSidebarItems((key) => i18n.t(key)).find((group) => group.id === 1);
}

test("the sidebar links the knowledge page so users can actually reach it", () => {
  const group = groupOne();
  assert.ok(group, "侧栏必须有 id=1 的「功能」分组");
  const entry = group.items.find((item) => item.id === "knowledge");
  assert.ok(entry, "功能分组里必须有 id=knowledge 的入口");
  assert.equal(entry.url, "/function/knowledge", "入口必须指向已存在的知识包页面");
  assert.ok(entry.icon, "入口要有图标（BookOpen），否则侧栏会空一格");
  assert.equal(entry.subItems, undefined, "知识包是叶子入口，不是父菜单");

  // 追加在「工作空间」之后（group1 末尾），既有条目的相对顺序不能被新条目打乱。
  const ids = group.items.map((item) => item.id);
  assert.ok(ids.indexOf("knowledge") > ids.indexOf("workspace"), "新入口放在工作空间之后");
  assert.deepEqual(
    ids.filter((id) => id !== "knowledge"),
    [
      "dashboard",
      "chat",
      "tasks",
      "schedules",
      "findings",
      "traffic",
      "repeater",
      "commands",
      "llm-records",
      "assets",
      "sync",
      "workspace",
    ],
  );
});

test("the knowledge entry reuses the existing nav.knowledge key in both languages", async () => {
  // 源码里的字面量（t() 之前的兜底标题）。
  const literal = groupOne().items.find((item) => item.id === "knowledge");
  assert.equal(literal.title, "漏洞知识包");

  const entryOf = async (locale) => {
    await i18n.changeLanguage(locale);
    return translatedGroupOne().items.find((item) => item.id === "knowledge");
  };

  const zh = await entryOf("zh-CN");
  assert.equal(zh.title, "漏洞知识包");
  // 键没注册时 i18next 会把键名原样吐回来，这条断言才抓得住「忘了加键」。
  assert.notEqual(zh.title, "nav.knowledge");

  await i18n.changeLanguage("en");
  const en = await entryOf("en");
  assert.equal(en.title, "Vuln knowledge pack");
  assert.notEqual(en.title, "nav.knowledge");

  // url 不随语言变：切语言只换文案，不换路由。
  assert.equal(en.url, "/function/knowledge");
});
