const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");
const ts = require("typescript");

function loadSource(file, cache = new Map()) {
  const filename = path.resolve(__dirname, file);
  if (filename.endsWith(".json")) return { default: JSON.parse(fs.readFileSync(filename, "utf8")) };
  if (cache.has(filename)) return cache.get(filename);
  const exports = {};
  cache.set(filename, exports);
  const compiled = ts.transpileModule(fs.readFileSync(filename, "utf8"), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText;
  vm.runInNewContext(
    compiled,
    {
      exports,
      Error,
      require: (id) =>
        id.startsWith("@/")
          ? loadSource(path.resolve(__dirname, "..", `${id.slice(2)}.ts`), cache)
          : id.startsWith(".")
            ? loadSource(path.resolve(path.dirname(filename), id.endsWith(".json") ? id : `${id}.ts`), cache)
            : require(id),
    },
    { filename },
  );
  return exports;
}

const { createAppI18n } = loadSource("instance.ts");
const { resources } = loadSource("messages.ts");
const { resolveLocale } = loadSource("config.ts");
const { localizedError } = loadSource("errors.ts");
const { matchesSettingsQuery } = loadSource("settings-search.ts");
const { useLiveTranslation } = loadSource("use-live-translation.ts");

test("translation resources are complete and preserve interpolation parameters", () => {
  assert.deepEqual(Object.keys(resources.en.translation).sort(), Object.keys(resources["zh-CN"].translation).sort());
  for (const key of Object.keys(resources.en.translation)) {
    const english = resources.en.translation[key];
    assert.ok(english.trim(), key);
    const params = (text) => [...text.matchAll(/\{\{(.*?)\}\}/g)].map((m) => m[1]).sort();
    assert.deepEqual(params(english), params(resources["zh-CN"].translation[key]), key);
  }
});

test("instances start in Chinese, switch synchronously and remain isolated", async () => {
  const first = createAppI18n();
  const second = createAppI18n();
  assert.equal(first.t("auth.login"), "登录");
  await first.changeLanguage("en");
  assert.equal(first.t("auth.login"), "Sign in");
  assert.equal(second.t("auth.login"), "登录");
  assert.equal(first.t("mention.searchType", { kind: "Endpoint" }), "Search Endpoint");
  assert.equal(first.t("pagination.range", { from: 1, to: 10, total: 23 }), "1–10 of 23 records");
  assert.equal(first.t("pagination.range", { from: 1, to: 1, total: 1, count: 1 }), "1–1 of 1 record");
  assert.equal(first.t("mention.all", { count: 1 }), "Showing 1 record");
  await first.changeLanguage("zh-CN");
  assert.equal(first.t("auth.login"), "登录");
});

test("unsupported saved locale values use the deterministic static default", () => {
  for (const value of [undefined, null, "", "fr", "corrupted", "zh-TW"]) assert.equal(resolveLocale(value), "zh-CN");
  for (const value of ["en", "en-US", "EN-gb"]) assert.equal(resolveLocale(value), "en");
});

test("localized error text keeps raw server details as fallback", async () => {
  const i18n = createAppI18n();
  await i18n.changeLanguage("en");
  const raw = "original server detail";
  assert.equal(localizedError(raw, i18n.t.bind(i18n)), raw);
  assert.equal(localizedError("auth.passwordMismatch", i18n.t.bind(i18n)), "The passwords do not match");
  const structured = Object.assign(new Error("密码长度至少 8 位"), { code: "password_too_short", params: { min: 8 } });
  assert.equal(localizedError(structured, i18n.t.bind(i18n)), "Password must contain at least 8 characters");
  structured.code = "future_error";
  assert.equal(localizedError(structured, i18n.t.bind(i18n)), "密码长度至少 8 位");
});

test("settings search accepts both languages independently of the display language", async () => {
  const i18n = createAppI18n();
  for (const locale of ["en", "zh-CN"]) {
    await i18n.changeLanguage(locale);
    for (const query of ["截图", "SCREENSHOTS", "  OpSec  "]) {
      assert.ok(matchesSettingsQuery(i18n, "settings.keywords.browserSecurity", query), `${locale}: ${query}`);
    }
    assert.ok(matchesSettingsQuery(i18n, "settings.keywords.globalProxy", "reconnection"));
    assert.ok(matchesSettingsQuery(i18n, "settings.keywords.globalProxy", "代理"));
    assert.equal(matchesSettingsQuery(i18n, "settings.keywords.python", "screenshots"), false);
    assert.ok(matchesSettingsQuery(i18n, "settings.keywords.python", "  "));
  }
});

test("settings translation callbacks read the active provider's language after switching", async () => {
  const React = require("react");
  const { renderToStaticMarkup } = require("react-dom/server");
  const { I18nextProvider } = require("react-i18next");
  const i18n = createAppI18n();
  let callback;
  function Probe() {
    callback = useLiveTranslation().liveT;
    return React.createElement("span", null, callback("settings.category.system"));
  }
  assert.equal(
    renderToStaticMarkup(React.createElement(I18nextProvider, { i18n }, React.createElement(Probe))),
    "<span>系统与账号</span>",
  );
  await i18n.changeLanguage("en");
  // In-flight callbacks do not retain the language from the original render.
  assert.equal(callback("settings.category.system"), "System and account");
  assert.equal(callback("settings.workerTotal", { count: 1 }), "Total: 1 Worker session");
  assert.equal(callback("settings.workerTotal", { count: 3 }), "Total: 3 Worker sessions");
  assert.equal(callback("settings.failureCount", { count: 1 }), "1 failure");
});

test("migrated pages reference existing keys and contain no hardcoded Chinese display text", () => {
  const root = path.resolve(__dirname, "..");
  const files = [
    "app/(main)/system/settings/page.tsx",
    "app/(main)/chat/page.tsx",
    "app/(main)/function/schedules/page.tsx",
    "app/(main)/function/schedules/_components/month-swimlane-view.tsx",
    "components/remark-editor.tsx",
    "app/(main)/function/tasks/page.tsx",
    "components/task-template-controls.tsx",
    "components/task-llm-profile-chain.tsx",
    "app/(main)/system/notify/page.tsx",
    "app/(main)/system/notify/_components/channel-form.tsx",
    "app/(main)/system/notify/_components/channel-fields.ts",
    "app/(main)/system/notify/_components/delivery-list.tsx",
    "app/(main)/system/notify/_components/stat-tile.tsx",
    "lib/schedule-display.ts",
    "components/side-question-workspace.tsx",
    "components/transcript.tsx",
    "components/todo-popover.tsx",
    "components/approval-execution-focus.tsx",
    "hooks/use-side-questions.ts",
    "app/(main)/dashboard/page.tsx",
    "app/(main)/dashboard/_components/environment-lifecycle-row.tsx",
    "app/(main)/system/settings/_components/backup-card.tsx",
    "app/(main)/system/settings/_components/basic-auth-card.tsx",
    "app/(main)/system/settings/_components/update-card.tsx",
    "app/(main)/_components/egress-ip-banner.tsx",
    "app/(main)/function/knowledge/page.tsx",
    "app/(main)/function/knowledge/_components/knowledge-load-error.ts",
    "app/(main)/function/knowledge/_components/knowledge-view.tsx",
    "app/(main)/function/knowledge/_components/stat-tile.tsx",
    "app/(main)/function/knowledge/_components/severity-bar.tsx",
    "app/(main)/function/knowledge/_components/pack-table.tsx",
    "app/(main)/function/knowledge/_components/pack-detail-sheet.tsx",
    "app/(main)/function/knowledge/_components/metrics-panel.tsx",
    "app/(main)/function/knowledge/_components/generate-dialog.tsx",
    "app/(main)/function/knowledge/_components/draft-list.tsx",
    "app/(main)/function/knowledge/_components/knowledge-author-chat.tsx",
    "components/agent-editor.tsx",
  ];
  for (const file of files) {
    const source = fs.readFileSync(path.join(root, file), "utf8");
    const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const visit = (node) => {
      // Upload manifests are Agent-facing protocol text, outside UI translation.
      if (ts.isFunctionDeclaration(node) && node.name?.text === "appendUploads") return;
      if (ts.isVariableDeclaration(node) && node.name.getText(tree) === "UPLOAD_MARKER") return;
      if (
        ts.isCallExpression(node) &&
        ["t", "liveT", "translate"].includes(node.expression.getText(tree)) &&
        ts.isStringLiteral(node.arguments[0])
      ) {
        assert.ok(
          Object.hasOwn(resources.en.translation, node.arguments[0].text) ||
            Object.hasOwn(resources.en.translation, `${node.arguments[0].text}_other`),
          `${file}: ${node.arguments[0].text}`,
        );
      }
      if (ts.isStringLiteral(node) && /^(taskUI|schedule|notify|knowledge)\./.test(node.text)) {
        assert.ok(
          Object.hasOwn(resources.en.translation, node.text) ||
            Object.hasOwn(resources.en.translation, `${node.text}_other`),
          `${file}: ${node.text}`,
        );
      }
      if (ts.isJsxText(node) || ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        assert.equal(/[\u3400-\u9fff]/u.test(node.text), false, `${file}: ${node.text.trim()}`);
      }
      ts.forEachChild(node, visit);
    };
    visit(tree);
  }
});

// Agent 编辑器的「无 shell」开关走 ui()，而上面的巡检只认 t/liveT/translate（见本文件
// 扫描器与 lib 前缀规则 taskUI|schedule|notify|knowledge.），ui() 的键**不会被自动核对**。
// 因此这里显式钉住：键在每个语言包里都存在、且非空，源码真的引用了它们（不是硬编码），
// 同时两种语言下的取值确实不同。
const AGENT_NO_SHELL_KEYS = ["agentNoShell.label", "agentNoShell.hint"];

test("the agent no-shell switch translates from keys that exist in the English bundle", async () => {
  const root = path.resolve(__dirname, "..");
  for (const key of AGENT_NO_SHELL_KEYS) {
    for (const [language, table] of Object.entries(resources)) {
      assert.equal(typeof table.translation[key], "string", `${language}: ${key} must be a plain string key`);
      assert.ok(table.translation[key].trim().length > 0, `${language}: ${key} must not be blank`);
    }
    assert.equal(
      Object.hasOwn(resources.en.translation, key),
      true,
      `agent-editor.tsx calls ui("${key}") but the English bundle has no such key`,
    );
  }

  // 键存在但没人引用（或改回了硬编码文案）同样是回归：ui() 不受巡检兜底，这里补上。
  const source = fs.readFileSync(path.join(root, "components/agent-editor.tsx"), "utf8");
  for (const key of AGENT_NO_SHELL_KEYS) {
    assert.equal(source.includes(`ui("${key}")`), true, `agent-editor.tsx must read the switch text via ui("${key}")`);
  }

  // 两种语言下的取值必须真的不同，否则「键接对了」只是个摆设。
  assert.notEqual(resources.en.translation["agentNoShell.label"], resources["zh-CN"].translation["agentNoShell.label"]);
  assert.notEqual(resources.en.translation["agentNoShell.hint"], resources["zh-CN"].translation["agentNoShell.hint"]);

  // 提示文案必须讲清 no_shell 真正关掉了什么。终审 Medium 3 + 复审 Medium：
  //   - server/assembly.go:426-427 还会按 kind=command/script 剔除自定义工具，
  //     后端又把「不绑定 MCP 服务」补成真的（server/dto.go:629 / agent/promptcatalog.go:137）；
  //   - 开关语义是「开 = 无 shell」⇒ 方向必须写对（zh「开启后」/ en "When on"）；
  //   - 「no_shell 压过交互式 Shell」是**真实产品行为**（no_shell 分支跑在
  //     interactive_shell 注入之后：server/assembly.go:403-412 注入 shell_*，
  //     :426-427 再把它们剔掉），所以这句话**必须被说出来**，上一轮把它当
  //     「旧说法」禁掉是错的，本轮改成正向断言。
  // 两种语言各钉一遍：少说一件，用户就会以为「开了也没事」。
  const HINT_REQUIREMENTS = {
    en: ["shell tools", "Bash", "command", "script", "MCP", "web search"],
    "zh-CN": ["shell 工具族", "Bash", "命令行", "脚本", "MCP", "网页搜索"],
  };
  // 优先级（正向）：no_shell 与交互式 Shell 同时开启时以 no_shell 为准——真事实，必须说出来。
  const HINT_PRECEDENCE = { en: "takes precedence", "zh-CN": "以本开关为准" };
  // 方向：开关语义是「开 = 无 shell」。中文若写「关闭后」，用户会以为**关掉**开关才禁 shell。
  const HINT_DIRECTION = {
    en: { required: "When on", forbidden: "When off" },
    "zh-CN": { required: "开启后", forbidden: "关闭后" },
  };
  // 反向：禁的是旧文案里**确实不完整**的那两句——「失去全部 shell 工具」/
  // 「loses every shell tool」只提 shell 工具族，漏掉了 kind=command/script 的自定义工具
  // 与 MCP 绑定 ⇒ 用户会以为「不绑定 MCP 服务」那半句根本没写。这两句才是旧的不完整文案
  // （上一轮禁的「以本开关为准」/「takes precedence」禁错了，那条是事实不是旧说法）。
  const HINT_STALE = { en: "loses every shell tool", "zh-CN": "失去全部 shell 工具" };
  for (const [language, needles] of Object.entries(HINT_REQUIREMENTS)) {
    const hint = resources[language].translation["agentNoShell.hint"];
    assert.equal(typeof hint, "string", `${language}: agentNoShell.hint 必须是单条字符串`);
    for (const needle of needles) {
      assert.ok(
        hint.includes(needle),
        `${language}: agentNoShell.hint 必须点名「${needle}」（shell 工具族 / 命令行脚本类自定义工具 / MCP 绑定 / 其余工具不受影响）`,
      );
    }
    // 正向：优先级这条真实产品行为必须出现在文案里。
    assert.ok(
      hint.includes(HINT_PRECEDENCE[language]),
      `${language}: agentNoShell.hint 必须说明与「交互式 Shell」同时开启时的优先级（「${HINT_PRECEDENCE[language]}」）`,
    );
    // 方向：必须写「开 = 无 shell」，且不得出现相反方向的说法。
    const direction = HINT_DIRECTION[language];
    assert.ok(
      hint.includes(direction.required) && !hint.includes(direction.forbidden),
      `${language}: agentNoShell.hint 的方向必须写「${direction.required}」（开 = 无 shell），且不得出现「${direction.forbidden}」`,
    );
    // 反向：旧的不完整文案不许回来。
    assert.equal(
      hint.includes(HINT_STALE[language]),
      false,
      `${language}: agentNoShell.hint 不能退回旧的不完整说法「${HINT_STALE[language]}」（它漏掉 kind=command/script 自定义工具与 MCP 绑定）`,
    );
  }

  const i18n = createAppI18n();
  await i18n.changeLanguage("en");
  assert.equal(i18n.t("agentNoShell.label"), resources.en.translation["agentNoShell.label"]);
  assert.equal(i18n.t("agentNoShell.hint"), resources.en.translation["agentNoShell.hint"]);
  await i18n.changeLanguage("zh-CN");
  assert.equal(i18n.t("agentNoShell.label"), resources["zh-CN"].translation["agentNoShell.label"]);
});

test("overview and conversation counts use English singular and plural forms", async () => {
  const i18n = createAppI18n();
  await i18n.changeLanguage("en");
  for (const [key, singular, plural] of [
    ["overview.taskCount", "1 task", "2 tasks"],
    ["overview.rounds", "1 turn", "2 turns"],
    ["overview.conversationsDeleted", "Deleted 1 conversation", "Deleted 2 conversations"],
    ["overview.deleteSelected", "Delete 1 selected conversation?", "Delete 2 selected conversations?"],
    ["chatUI.recentExchanges", "1 recent exchange verbatim", "2 recent exchanges verbatim"],
  ]) {
    assert.equal(i18n.t(key, { count: 1 }), singular);
    assert.equal(i18n.t(key, { count: 2 }), plural);
  }
  assert.equal(i18n.t("overview.deleteConversation", { title: "用户的名称" }), "Delete conversation “用户的名称”?");
});

test("render translations invalidate caches while lifecycle translations keep a stable identity", async () => {
  const i18n = createAppI18n();
  let memo;
  let memoDependencies;
  const exports = {};
  const source = ts.transpileModule(fs.readFileSync(path.join(__dirname, "use-live-translation.ts"), "utf8"), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText;
  vm.runInNewContext(source, {
    exports,
    require: (id) => {
      if (id === "react")
        return {
          useMemo: (factory, dependencies) => {
            if (!memoDependencies || dependencies.some((value, index) => value !== memoDependencies[index])) {
              memo = factory();
              memoDependencies = dependencies;
            }
            return memo;
          },
        };
      if (id === "react-i18next") return { useTranslation: () => ({ i18n, t: i18n.getFixedT(i18n.language) }) };
      throw new Error(`Unexpected dependency: ${id}`);
    },
  });
  const chinese = exports.useLiveTranslation();
  assert.equal(chinese.t("settings.category.system"), "系统与账号");
  await i18n.changeLanguage("en");
  const english = exports.useLiveTranslation();
  // React Compiler can now invalidate text cached against the render function.
  assert.notEqual(english.t, chinese.t);
  assert.equal(english.t("settings.category.system"), "System and account");
  // Switching languages does not retrigger effects that populate editable fields.
  assert.equal(english.liveT, chinese.liveT);
  assert.equal(chinese.liveT("settings.category.system"), "System and account");
});

test("execution labels switch language without translating cached commands or tool output", async () => {
  const { formatToolDetail, toolInputText } = loadSource("../lib/execution-display.ts");
  const i18n = createAppI18n();
  const command = 'printf "用户输入"';
  const output = "原始工具输出\nAI 输出也保持原文";
  const parts = [
    { kind: "command", text: JSON.stringify({ command, description: "原始描述" }) },
    { kind: "output", text: output },
  ];
  assert.equal(
    formatToolDetail(parts, "Bash", false, i18n.t.bind(i18n)),
    `【命令】\n${command}\n\n【输出 ✓】\n${output}`,
  );
  await i18n.changeLanguage("en");
  assert.equal(
    formatToolDetail(parts, "Bash", false, i18n.t.bind(i18n)),
    `【Command】\n${command}\n\n【Output ✓】\n${output}`,
  );
  assert.equal(toolInputText("Bash", '{"command":"echo 中文'), "echo 中文");
  assert.equal(toolInputText("Read", parts[0].text), parts[0].text);
  assert.equal(
    formatToolDetail([{ kind: "output", text: "", failed: true }], "Bash", true, i18n.t.bind(i18n)),
    "【Output ✕】\n(Could not load)",
  );
});

test("schedule windows, counts and stored system messages follow the selected language", async () => {
  const { scheduleDisplay } = loadSource("../lib/schedule-display.ts");
  const i18n = createAppI18n();
  const weekly = {
    schedule_type: "weekly",
    weekdays: [1, 6],
    start_time: "18:00:00",
    end_time: "06:00:00",
    status: "running",
    timezone_mode: "beijing",
  };
  const zh = scheduleDisplay(i18n.getFixedT("zh-CN"), "zh-CN");
  assert.match(zh.periodLabel(weekly), /周一.*周六/);
  assert.equal(zh.endLabel(weekly), "06:00（次日）");
  assert.equal(zh.statusText(weekly), "执行中");
  await i18n.changeLanguage("en");
  const en = scheduleDisplay(i18n.getFixedT("en"), "en");
  assert.match(en.periodLabel(weekly), /Weekly.*Mon.*Sat/);
  assert.equal(en.endLabel(weekly), "06:00 (next day)");
  assert.equal(en.windowLabel({ ...weekly, end_time: "" }), "Runs continuously from 18:00");
  assert.equal(en.statusText(weekly), "Active");
  assert.equal(en.historyActionText("resume"), "Task resumed");
  assert.equal(en.historyActionText("future-action"), "Status changed");
  assert.equal(en.timezoneLabel(weekly), "Beijing time (UTC+8)");
  assert.equal(en.formatDateValue("2026-11-10"), "November 10, 2026");
  assert.equal(en.formatDateValue("invalid-date"), "invalid-date");
  assert.equal(
    en.endLabel({ ...weekly, schedule_type: "once", run_date: "2026-11-10", end_date: "2026-11-11", end_time: "" }),
    "November 11, 2026 24:00",
  );
  assert.equal(en.nextWindowLabel("2026-11-10T10:00:00Z", "Asia/Shanghai"), "11/10/2026, 18:00");
  assert.equal(en.nextWindowLabel("2026-11-10T10:00:00Z", "invalid-zone"), en.formatTime("2026-11-10T10:00:00Z"));
  assert.equal(en.scheduleErrorText("手动立即运行"), "Manually started immediately");
  assert.equal(en.scheduleErrorText("任务 #42 已结束，无法立即运行"), "Task #42 has ended and cannot run immediately");
  assert.equal(
    en.scheduleErrorText("任务 #42: 状态读取失败; 任务 #43: 人工暂停优先"),
    "Task #42: Could not read task state; Task #43: Manual pause takes priority",
  );
  const original = "用户的计划与备注，包含 start_time";
  assert.equal(en.scheduleErrorText(original), original);
  assert.equal(en.scheduleErrorText("任务 #42：unknown original detail"), "Task #42: unknown original detail");
  assert.equal(
    en.scheduleErrorText("代理池暂无可用节点，请先在代理设置中添加并启用节点"),
    "No available nodes in the proxy pool. Add and enable a node in Proxy Settings first.",
  );
  const proxyErr = Object.assign(new Error("代理池暂无可用节点，请先在代理设置中添加并启用节点"), {
    code: "proxy_pool_no_available_nodes",
  });
  assert.equal(
    localizedError(proxyErr, i18n.t.bind(i18n)),
    "No available nodes in the proxy pool. Add and enable a node in Proxy Settings first.",
  );
  for (const [key, singular, plural] of [
    ["schedule.started", "Started 1 task immediately", "Started 2 tasks immediately"],
    ["schedule.deleted", "Deleted 1 schedule", "Deleted 2 schedules"],
    ["schedule.confirmBulkDelete", "Delete 1 selected schedule?", "Delete 2 selected schedules?"],
    ["schedule.recentRecords", "Latest 1 record", "Latest 2 records"],
  ]) {
    assert.equal(i18n.t(key, { count: 1 }), singular);
    assert.equal(i18n.t(key, { count: 2 }), plural);
  }
  assert.equal(i18n.t("inlineEditor.fieldLabel", { field: "Notes", label: "用户计划" }), "Notes for 用户计划");
});

test("notification fields and filters translate without changing API values or template syntax", async () => {
  const { CHANNEL_FIELDS, SEVERITY_OPTIONS, KIND_LABEL, parseKV, parseIDs, parseKeywords } = loadSource(
    "../app/(main)/system/notify/_components/channel-fields.ts",
  );
  const { notificationError } = loadSource("notify-runtime.ts");
  const i18n = createAppI18n();
  await i18n.changeLanguage("en");
  const translate = i18n.t.bind(i18n);
  for (const key of Object.values(KIND_LABEL)) assert.ok(!/[\u3400-\u9fff]/u.test(translate(key)));
  for (const field of Object.values(CHANNEL_FIELDS).flat()) {
    assert.ok(!/[\u3400-\u9fff]/u.test(translate(field.label)));
    if (field.help) assert.ok(Object.hasOwn(resources.en.translation, field.help), field.help);
    for (const option of field.options ?? [])
      assert.ok(Object.hasOwn(resources.en.translation, option.label), option.label);
  }
  for (const option of SEVERITY_OPTIONS) assert.ok(Object.hasOwn(resources.en.translation, option.label));
  assert.equal(translate(KIND_LABEL.dingtalk), "DingTalk");
  assert.equal(
    translate(CHANNEL_FIELDS.email.find((field) => field.key === "password").label),
    "Password / app password",
  );
  const method = CHANNEL_FIELDS.webhook.find((field) => field.key === "method");
  assert.equal(method.options[0].value, "POST");
  assert.equal(translate(method.options[0].label), "POST (with body)");
  const help = translate("notify.fields.bodyTemplateHelp", {
    variables: "{{.Title}} {{.Batch}} {{.Count}} {{.HomeURL}} {{.SentAt}}",
    fields: ".Name/.VulnClass/.Severity/.Summary/.Assets/.DetailURL/.StatusLabel",
    jsonExample: "{{json .Xxx}}",
    rawExample: "{{.Xxx}}",
  });
  assert.ok(help.includes("{{.Title}}"));
  assert.ok(help.includes("{{json .Xxx}} instead of {{.Xxx}}"));
  assert.equal(notificationError(new Error("缺少 Webhook 地址"), translate), "Webhook URL is required");
  assert.equal(
    notificationError(new Error("演示模式不会发送真实通知，请在实际部署中测试"), translate),
    "Demo mode does not send notifications. Test this channel in a deployed instance.",
  );
  assert.equal(notificationError(new Error("Webhook 地址无效: 原始错误"), translate), "Invalid webhook URL: 原始错误");
  assert.equal(notificationError(new Error("原始第三方响应"), translate), "原始第三方响应");
  assert.equal(
    JSON.stringify(parseKV("Authorization=Bearer abc\nX-Test=中文值")),
    JSON.stringify({ Authorization: "Bearer abc", "X-Test": "中文值" }),
  );
  assert.equal(JSON.stringify(parseIDs("1，2 3")), "[1,2,3]");
  assert.equal(
    JSON.stringify(parseKeywords("SQL注入\nCommand execution")),
    JSON.stringify(["SQL注入", "Command execution"]),
  );
  for (const [key, singular, plural] of [
    ["notify.tasks", "1 task", "2 tasks"],
    ["notify.assets", "1 asset", "2 assets"],
    ["notify.minutes", "1 minute", "2 minutes"],
    ["notify.includeWords", "Type matches 1 keyword", "Type matches 2 keywords"],
    ["notify.total", "1 record", "2 records"],
  ]) {
    assert.equal(translate(key, { count: 1 }), singular);
    assert.equal(translate(key, { count: 2 }), plural);
  }
  await i18n.changeLanguage("zh-CN");
  assert.equal(translate(KIND_LABEL.dingtalk), "钉钉");
  assert.equal(translate(CHANNEL_FIELDS.email.find((field) => field.key === "password").label), "密码 / 授权码");
});

test("task summaries, archive eligibility and category scope labels switch without altering user content", async () => {
  const filename = path.resolve(__dirname, "../app/(main)/function/tasks/page.tsx");
  const source = fs.readFileSync(filename, "utf8");
  const tree = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const names = [
    "deleteDetails",
    "deleteSummary",
    "archiveBlockReason",
    "archiveStateLabel",
    "formatArchiveBytes",
    "archiveCompressionLabel",
    "companyScopeSummary",
  ];
  const declarations = tree.statements.filter(
    (node) =>
      (ts.isFunctionDeclaration(node) && names.includes(node.name?.text)) ||
      (ts.isVariableStatement(node) &&
        node.declarationList.declarations.some((declaration) =>
          ["ARCHIVABLE_STATUSES", "COMPANY_SCOPE_LABELS"].includes(declaration.name.getText(tree)),
        )),
  );
  const helpers = vm.runInNewContext(
    ts.transpileModule(`${declarations.map((node) => node.getText(tree)).join("\n")}\n;({${names.join(",")}})`, {
      compilerOptions: { target: ts.ScriptTarget.ES2022 },
    }).outputText,
  );
  const i18n = createAppI18n();
  const translate = i18n.t.bind(i18n);
  const counts = {
    assets_deleted: 1,
    assets_detached: 2,
    traffic_deleted: 0,
    files_deleted: false,
    findings_deleted: 1,
    llm_records_deleted: 0,
  };
  assert.match(helpers.deleteSummary(counts, translate), /任务已删除.*删除资产 1 条/);
  await i18n.changeLanguage("en");
  assert.equal(
    helpers.deleteSummary(counts, translate),
    "Task deleted (Deleted 1 asset, Unlinked 2 shared assets, Deleted 1 finding)",
  );
  assert.equal(helpers.archiveBlockReason({ status: "queued", queued: true }, translate), "Pause queued tasks first");
  assert.equal(helpers.archiveBlockReason({ status: "running" }, translate), "Pause active or unfinished tasks first");
  assert.equal(helpers.archiveBlockReason({ status: "done" }, translate), "");
  assert.match(helpers.archiveBlockReason({ status: "done", archive_blocked_by_task_id: 42 }, translate), /Task #42/);
  assert.equal(helpers.archiveStateLabel("restore_queued", translate), "Queued for restoration");
  assert.equal(
    helpers.archiveCompressionLabel({ original_size: 2048, compressed_size: 1024 }, translate),
    "1.0 KB · 50% saved",
  );
  const company = {
    scope: [
      { kind: "domain", raw: "用户.example.com" },
      { kind: "keyword", raw: "用户关键词" },
    ],
  };
  assert.equal(helpers.companyScopeSummary(company, translate), "Domain: 用户.example.com · Keyword: 用户关键词");
  assert.equal(translate("taskUI.confirmDeleteCategory", { name: "用户分类" }), "Delete category “用户分类”?");
  assert.equal(translate("taskUI.deletedTasks", { count: 1 }), "Deleted 1 task");
  assert.equal(translate("taskUI.deletedTasks", { count: 2 }), "Deleted 2 tasks");
  assert.equal(translate("taskUI.uncategorizedCount", { count: 1 }), "1 task is uncategorized.");
  assert.equal(
    translate("taskUI.categoryUsed", { count: 1 }),
    "1 task uses this category. Renaming updates the task list.",
  );
  for (const kind of ["exact_domain", "exact_ip", "exact_url", "fuzzy_domain", "fuzzy_ip", "fuzzy_url", "cidr"])
    assert.ok(Object.hasOwn(resources.en.translation, `taskUI.assetRule.${kind}`));
  const upload = tree.statements.find((node) => ts.isFunctionDeclaration(node) && node.name?.text === "appendUploads");
  assert.ok(upload.getText(tree).includes("worker 可用 Read/Bash 按路径打开"));
});

test("task runtime validation preserves unknown details and schedule validation remains bilingual", async () => {
  const { taskError } = loadSource("task-runtime.ts");
  const i18n = createAppI18n();
  await i18n.changeLanguage("en");
  const translate = i18n.t.bind(i18n);
  assert.equal(taskError(new Error("分类名称已存在"), translate), "A category with this name already exists");
  assert.equal(taskError(new Error("备注最多 200 个字符"), translate), "Notes must be 200 characters or fewer");
  assert.equal(taskError(new Error("截止日期不能早于开始日期"), translate), "End date cannot be before start date");
  assert.equal(taskError(new Error("原始系统或第三方详细信息"), translate), "原始系统或第三方详细信息");
  assert.equal(translate("taskUI.phase.snapshot_database"), "Creating database snapshot");
  await i18n.changeLanguage("zh-CN");
  assert.equal(taskError(new Error("备注最多 200 个字符"), translate), "备注最多 200 个字符");
  assert.equal(translate("taskUI.phase.snapshot_database"), "创建数据库快照");
});

// ───────────── M-7：复数键的**基键**必须存在 ─────────────
//
// 缺口：上面「migrated pages reference existing keys」那条检查对 `key_other` 也放行
// （`Object.hasOwn(base) || Object.hasOwn(base + "_other")`）。于是基键被删掉时，
// `t("knowledge.detail.overriddenBy")`（**不带 count**）照样通过检查，而运行时
// i18next 找不到基键，直接把原始 key 显示给用户——一个只在界面上看得见的假文案。
//
// 只增不删：不改上面那条老检查，另加两条独立检查：
//   ① 资源侧：凡是存在 `_one`/`_other` 变体的键，其基键必须存在；
//   ② 用法侧：调用点引用的字面量键，若**不带 count**，必须命中基键（不许靠 `_other` 兜底）。
// 历史例外只登记、不删检查：下面这 17 个键自 i18next 迁移起就是「只有复数变体」的
// plural-only 键，调用点一律带 count（`t("notify.total", { count })`），是合法用法。
const LEGACY_PLURAL_ONLY_KEYS = [
  "notify.assets",
  "notify.defaultRate",
  "notify.excludeWords",
  "notify.hours",
  "notify.includeWords",
  "notify.minutes",
  "notify.seconds",
  "notify.tasks",
  "notify.total",
  "schedule.confirmBulkDelete",
  "schedule.deleted",
  "schedule.recentRecords",
  "schedule.rows",
  "schedule.selectedSchedules",
  "schedule.selectedTasks",
  "schedule.started",
  "schedule.total",
];
const PLURAL_SUFFIX = /_(one|other)$/;

test("every pluralised key keeps its base key in every language", () => {
  const violations = [];
  for (const [language, table] of Object.entries(resources)) {
    const translation = table.translation;
    for (const key of Object.keys(translation)) {
      if (!PLURAL_SUFFIX.test(key)) continue;
      const base = key.replace(PLURAL_SUFFIX, "");
      if (LEGACY_PLURAL_ONLY_KEYS.includes(base)) continue;
      if (!Object.hasOwn(translation, base)) violations.push(`${language}: ${key} (base ${base} missing)`);
    }
  }
  assert.deepEqual(
    violations.sort(),
    [],
    `a plural variant without its base key renders the raw key for any count-less lookup:\n${violations.join("\n")}`,
  );
});

// ───────────── M-8：知识包草稿的两个计数键必须「基键 + _one + _other」三件套齐备 ─────────────
//
// 缺口：上面那条规则只查「有变体 ⇒ 有基键」这一**个方向**。反方向（有基键、变体被删光）
// 没人查：`knowledge.drafts.warnings` 少了 `_other` 时，英文 `count: 2` 会掉回
// `warnings_one` 或直接显原文键，而全量用例仍然是绿的（评审变异 MUT-18）。
//
// ⛔ 这里**故意**只做定点断言，不写成全局规则：仓库里已有的 count 键只有基键一种形式
// （annual.cover.activeDays、annual.findings.peakDay、annual.streak.weekdayOps、
// annual.month.totalOps、annual.arsenal.sideQuestions），全局规则会把它们一起判红。
const KNOWLEDGE_DRAFT_COUNT_KEYS = ["knowledge.drafts.validateFailed", "knowledge.drafts.warnings"];

test("knowledge draft count keys ship a base key plus _one and _other in every language", async () => {
  const violations = [];
  for (const key of KNOWLEDGE_DRAFT_COUNT_KEYS) {
    for (const [language, table] of Object.entries(resources)) {
      for (const suffix of ["", "_one", "_other"]) {
        if (!Object.hasOwn(table.translation, `${key}${suffix}`))
          violations.push(`${language}: ${key}${suffix} missing`);
      }
    }
  }
  assert.deepEqual(
    violations.sort(),
    [],
    `these count keys must resolve for a count-less lookup and for both plural forms:\n${violations.join("\n")}`,
  );

  // 资源存在还不够：两种 count 在英文下必须真的落到不同的变体上。
  const i18n = createAppI18n();
  await i18n.changeLanguage("en");
  assert.equal(i18n.t("knowledge.drafts.warnings", { count: 1 }), "1 warning");
  assert.equal(i18n.t("knowledge.drafts.warnings", { count: 2 }), "2 warnings");
  assert.equal(i18n.t("knowledge.drafts.validateFailed", { count: 1 }), "Validation failed: 1 error");
  assert.equal(i18n.t("knowledge.drafts.validateFailed", { count: 2 }), "Validation failed: 2 errors");
  await i18n.changeLanguage("zh-CN");
  assert.equal(i18n.t("knowledge.drafts.warnings", { count: 1 }), "1 条警告");
  assert.equal(i18n.t("knowledge.drafts.validateFailed", { count: 2 }), "校验未通过：2 个错误");
});

test("a call without a count must resolve to a base key, never to a bare _other variant", () => {
  // ② 用法侧：扫全量源码里 t / liveT / translate / i18n.t 的字面量键。
  // 带 count 的调用允许只有复数变体（i18next 的 plural 解析），不带 count 的必须有基键。
  // 对象参数里出现展开（{...opts}）时无法静态判定，跳过——宁可漏判，不误杀。
  const root = path.resolve(__dirname, "..");
  const translation = resources.en.translation;
  const violations = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!/\.(ts|tsx)$/.test(entry.name) || /\.test\./.test(entry.name)) continue;
      const file = path.relative(root, full);
      const tree = ts.createSourceFile(
        full,
        fs.readFileSync(full, "utf8"),
        ts.ScriptTarget.Latest,
        true,
        ts.ScriptKind.TSX,
      );
      const visit = (node) => {
        if (
          ts.isCallExpression(node) &&
          /^(t|liveT|translate)$|\.(t|liveT|translate)$/.test(node.expression.getText(tree)) &&
          ts.isStringLiteral(node.arguments[0])
        ) {
          const key = node.arguments[0].text;
          const options = node.arguments[1];
          const objectOptions = options && ts.isObjectLiteralExpression(options) ? options : null;
          const unknown = objectOptions?.properties.some((property) => ts.isSpreadAssignment(property)) ?? false;
          const hasCount =
            objectOptions?.properties.some(
              (property) =>
                (ts.isPropertyAssignment(property) || ts.isShorthandPropertyAssignment(property)) &&
                property.name?.getText(tree) === "count",
            ) ?? false;
          if (!unknown && !hasCount && LEGACY_PLURAL_ONLY_KEYS.includes(key) === false) {
            if (!Object.hasOwn(translation, key) && Object.hasOwn(translation, `${key}_other`)) {
              violations.push(`${file}: ${key} (only ${key}_other exists, but this call passes no count)`);
            }
          }
        }
        ts.forEachChild(node, visit);
      };
      visit(tree);
    }
  };
  walk(path.join(root, "app"));
  walk(path.join(root, "components"));
  walk(path.join(root, "hooks"));
  walk(path.join(root, "lib"));
  walk(path.join(root, "i18n"));
  assert.deepEqual(violations.sort(), [], `count-less lookups must hit a base key:\n${violations.join("\n")}`);
});
