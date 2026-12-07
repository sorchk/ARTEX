const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

// 终态任务(done/failed/timeout)的「恢复」按钮走 POST /api/tasks/{id}/resume:
// 只要还有未达成的目标或待执行的意图,后端就把任务拉回 running/queued;
// 否则返回 409 并带上稳定错误码,前端据此本地化提示。
require("ts-node").register({
  skipProject: true,
  transpileOnly: true,
  compilerOptions: { target: "ES2022", module: "CommonJS", moduleResolution: "Node" },
});
const { mockHandle } = require("./mock/handler.ts");

const exportsObject = {};
vm.runInNewContext(
  ts.transpileModule(fs.readFileSync(path.join(__dirname, "api.ts"), "utf8"), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText,
  {
    exports: exportsObject,
    Error,
    URLSearchParams,
    process: { env: {} },
    require: (id) => {
      if (id === "@/lib/mock/enabled") return { MOCK: true };
      if (id === "@/lib/mock/handler") return { mockHandle };
      throw new Error(`Unexpected import: ${id}`);
    },
    fetch: () => {
      throw new Error("Task resume must not use the network");
    },
  },
);
const api = exportsObject.api;

const task = async (id) => (await api.tasks()).tasks.find((item) => item.id === id);

test("a timed-out task with unfinished goals is reopened in place", async () => {
  const before = await task("t-edge-timeout");
  assert.equal(before.status, "timeout");
  assert.ok((before.goals_met ?? 0) < (before.goals_total ?? 0));
  assert.ok(before.completed_at);

  const resumed = await api.resumeTask("t-edge-timeout");
  assert.equal(resumed.id, "t-edge-timeout");
  assert.equal(resumed.status, "running");
  assert.equal(resumed.paused, false);
  assert.equal(resumed.queued, false);

  const after = await task("t-edge-timeout");
  assert.equal(after.status, "running");
  assert.equal(after.paused, false);
  assert.equal(after.queued, false);
  assert.equal(after.completed_at, undefined);
});

test("a finished task whose goals are all met is refused with a stable code", async () => {
  const done = await task("t-vpn-edge");
  assert.equal(done.status, "done");
  assert.equal(done.goals_met, done.goals_total);

  await assert.rejects(api.resumeTask("t-vpn-edge"), (error) => {
    assert.equal(error.code, "task_resume_no_open_work");
    assert.match(error.message, /无法直接恢复/);
    return true;
  });
});

test("a task that is already running needs no resume", async () => {
  await assert.rejects(api.resumeTask("t-acme-web"), (error) => {
    assert.equal(error.code, "task_resume_running");
    assert.match(error.message, /无需恢复/);
    return true;
  });
});

test("resuming an unknown task fails without a stale code", async () => {
  await assert.rejects(api.resumeTask("t-missing"), (error) => {
    assert.equal(error.message, "任务不存在");
    assert.equal(error.code, undefined);
    return true;
  });
});
