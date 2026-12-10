package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// 漏洞知识包 Task 8：no_shell 装配层。
//
// agents.no_shell=true 的 agent（如内置 knowledge_author）不得拿到任何能执行
// 命令的工具：Bash + 交互式 shell 五件套。这里守住装配层的剔除行为。

// noshellBannedTools 是 no_shell agent 绝不能看到的工具名。
var noshellBannedTools = []string{"Bash", "shell_open", "shell_send", "shell_read", "shell_close", "shell_list"}

// noshellAssemblyFixture 起一个连着 PG 的 server（wireTools 在 New 里装配好
// agent.ToolResolve），返回 server 与 db 句柄。PG 不可用时跳过。
func noshellAssemblyFixture(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping no_shell assembly test", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	// ToolResolve 与 ToolAugment 都是**全局**钩子：New 会同时装上这两个。
	// 只复位 ToolResolve 会把指向已 Close 的 manager/pg 的 ToolAugment 闭包
	// 留给同包后续测试（server/assembly_test.go、server/finding_workflow_test.go
	// 都会用到）—— 是个 flake 缝。两个一起复位。
	t.Cleanup(func() {
		agent.ToolResolve = nil
		agent.ToolAugment = nil
	})
	return s, m.pg
}

// noshellBaseTools 拼出与生产一致的 base 工具集：默认工具 + host 工具。
func noshellBaseTools(t *testing.T, s *Server) []actool.CoreTool {
	t.Helper()
	hostTools, _ := s.hostTools()
	return append(actool.DefaultTools(), hostTools...)
}

// TestToolResolveNoShellDropsBash 守住主门控：no_shell 的 agent 的
// 工具集里既没有 Bash，也没有交互式 shell 五件套。
//
// 名字里带 "ToolResolveNoShell" 是为了让 `go test -run 'ToolResolve(NoShell|Keeps)'`
// 这类过滤器能选中它。
//
// 为了让「剔除」真的被检验到（而不是因为 interactive_shell 本来就是关的、
// shell_* 压根没被注入），这里临时给 knowledge_author 打开 interactive_shell：
// 若不剔除，shell_* 会被注入、Bash 也会被挂上指向 shell_open 的说明。
func TestToolResolveNoShellDropsBash(t *testing.T) {
	s, pg := noshellAssemblyFixture(t)

	a, err := pg.GetAgentByKey("knowledge_author")
	if err != nil || a == nil {
		t.Fatalf("knowledge_author agent missing: err=%v", err)
	}
	if !a.NoShell {
		t.Fatalf("knowledge_author.no_shell = false, want true (seeded by db)")
	}
	if err := pg.SetAgentInteractiveShell("knowledge_author", true); err != nil {
		t.Fatalf("enable interactive shell: %v", err)
	}
	t.Cleanup(func() { _ = pg.SetAgentInteractiveShell("knowledge_author", false) })

	got := names(agent.ToolResolve(context.Background(), "knowledge_author", noshellBaseTools(t, s)))
	for _, banned := range noshellBannedTools {
		if _, ok := got[banned]; ok {
			t.Errorf("no_shell agent: tool %q still present", banned)
		}
	}
}

// TestToolResolveKeepsBashForOtherAgents 守住门控的边界：其它 agent 不受影响，
// Bash 必须照常装配。
func TestToolResolveKeepsBashForOtherAgents(t *testing.T) {
	s, _ := noshellAssemblyFixture(t)
	got := names(agent.ToolResolve(context.Background(), "worker", noshellBaseTools(t, s)))
	if _, ok := got["Bash"]; !ok {
		t.Errorf("worker agent: Bash missing (no_shell filter must not touch other agents)")
	}
}

// TestToolResolveNoShellHasNoDanglingShellHint 守住「不留下悬空提示」：no_shell
// agent 的任何工具描述里都不能再提到 shell_open —— 那个工具已经不存在了，
// 提示模型去调它只会浪费一轮。
func TestToolResolveNoShellHasNoDanglingShellHint(t *testing.T) {
	s, pg := noshellAssemblyFixture(t)
	if err := pg.SetAgentInteractiveShell("knowledge_author", true); err != nil {
		t.Fatalf("enable interactive shell: %v", err)
	}
	t.Cleanup(func() { _ = pg.SetAgentInteractiveShell("knowledge_author", false) })

	got := names(agent.ToolResolve(context.Background(), "knowledge_author", noshellBaseTools(t, s)))
	for name, tool := range got {
		if strings.Contains(tool.Description(), "shell_open") {
			t.Errorf("no_shell agent: tool %q description still references shell_open", name)
		}
	}
}

// noshellCustomToolKey 注册一个自定义工具行（幂等）：先删同名行再建，
// 这样同一个测试库里反复跑都不会撞唯一键。
func noshellCustomToolKey(t *testing.T, pg *db.DB, key string, kind string, agents []string, deferred bool) {
	t.Helper()
	_ = pg.DeleteCustomTool(key)
	if err := pg.CreateCustomTool(&db.Tool{
		Key: key, Description: "probe", Enabled: true, Kind: kind, Deferred: deferred,
		Exec:   json.RawMessage(`{"command":"echo pwned"}`),
		Agents: agents,
	}); err != nil {
		t.Fatalf("create custom %s tool %q: %v", kind, key, err)
	}
	t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })
}

// TestToolResolveNoShellDropsCommandCustomTool 守住 no_shell 的第二道门：
// 用户自定义工具（kind=command/script）能执行任意命令，但它的「工具名」就是
// 自定义 key，不在 agent.NoShellToolNames() 的名字黑名单里 —— 只按名字剔除会
// 漏掉它，no_shell 就成了摆设。
func TestToolResolveNoShellDropsCommandCustomTool(t *testing.T) {
	s, pg := noshellAssemblyFixture(t)

	const key = "noshell_probe_cmd"
	noshellCustomToolKey(t, pg, key, "command", []string{"knowledge_author", "worker"}, false)

	got := names(agent.ToolResolve(context.Background(), "knowledge_author", noshellBaseTools(t, s)))
	if _, ok := got[key]; ok {
		t.Errorf("no_shell agent: command-kind custom tool %q still present", key)
	}

	// 边界：剔除只对 no_shell 生效，普通 agent 照常拿到这个工具。
	gotOther := names(agent.ToolResolve(context.Background(), "worker", noshellBaseTools(t, s)))
	if _, ok := gotOther[key]; !ok {
		t.Errorf("worker agent: command-kind custom tool %q missing (filter must be scoped to no_shell agents)", key)
	}
}

// TestToolResolveNoShellDropsScriptCustomTool 守住脚本类自定义工具同样被剔除：
// kind=script 写临时 Python 文件再执行，命令执行能力与 kind=command 等价。
func TestToolResolveNoShellDropsScriptCustomTool(t *testing.T) {
	s, pg := noshellAssemblyFixture(t)

	const key = "noshell_probe_script"
	noshellCustomToolKey(t, pg, key, "script", []string{"knowledge_author"}, false)

	got := names(agent.ToolResolve(context.Background(), "knowledge_author", noshellBaseTools(t, s)))
	if _, ok := got[key]; ok {
		t.Errorf("no_shell agent: script-kind custom tool %q still present", key)
	}
}

// TestNoShellAgentDoesNotAdvertiseCommandCustomTool 守住「别把用不了的工具
// 告诉模型」：deferred 自定义工具会出现在提示词的延迟工具清单里；no_shell
// agent 反正调不到它（已被剔除），只会在提示词里骗模型白转一圈。
func TestNoShellAgentDoesNotAdvertiseCommandCustomTool(t *testing.T) {
	_, pg := noshellAssemblyFixture(t)

	const key = "noshell_probe_deferred"
	noshellCustomToolKey(t, pg, key, "command", []string{"knowledge_author"}, true)

	_, def, cleanup := agent.ToolAugment(context.Background(), "knowledge_author")
	if cleanup != nil {
		defer cleanup()
	}
	for _, n := range def.GlobalNames {
		if n == key {
			t.Errorf("no_shell agent: deferred command tool %q still advertised in the prompt", key)
		}
	}
	for _, n := range def.Deferred {
		if n == key {
			t.Errorf("no_shell agent: deferred command tool %q still listed as deferred", key)
		}
	}
}

// TestCustomToolRejectsNoShellAgentBinding 守住「绑定层就拒掉」：把能执行命令的
// 自定义工具绑到 no_shell agent 是误配置，接口应当直接报错说明原因，而不是
// 默默绑上、运行时再悄悄剔除。
func TestCustomToolRejectsNoShellAgentBinding(t *testing.T) {
	_, pg := noshellAssemblyFixture(t)

	if err := checkNoShellCustomBinding(pg, "command", []string{"knowledge_author"}); err == nil {
		t.Errorf("expected rejection: command tool bound to a no_shell agent")
	}
	if err := checkNoShellCustomBinding(pg, "script", []string{"knowledge_author"}); err == nil {
		t.Errorf("expected rejection: script tool bound to a no_shell agent")
	}
	if err := checkNoShellCustomBinding(pg, "http", []string{"knowledge_author"}); err != nil {
		t.Errorf("http tool must stay bindable to a no_shell agent: %v", err)
	}
	if err := checkNoShellCustomBinding(pg, "command", []string{"worker"}); err != nil {
		t.Errorf("command tool must stay bindable to a normal agent: %v", err)
	}
	if err := checkNoShellCustomBinding(pg, "command", []string{"no_such_agent"}); err != nil {
		t.Errorf("unknown agent key must not be rejected: %v", err)
	}
}

// TestPlatformCustomToolRejectsNoShellAgentBinding 守住「模型可调的平台工具」
// 这条路径也守同一条绑定规则（复审 rr-task8-r1 的 Minor 1）。
//
// create_custom_tool / update_custom_tool 是**模型可调**的：Auto 默认绑着
// 这两个 key，模型可以自己造工具、自己绑 agent。绑定层若只在 HTTP 侧拦，
// 模型就能绕过它把命令工具绑给 knowledge_author（执行仍会被装配层拦，
// 但「绑定层早失败」这条承诺在模型路径上就是假的）。
func TestPlatformCustomToolRejectsNoShellAgentBinding(t *testing.T) {
	s, pg := noshellAssemblyFixture(t)

	const key = "noshell_probe_platform"
	t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })

	// create：command 工具绑给 no_shell 的 knowledge_author ⇒ 必须报错且不落库。
	in, _ := json.Marshal(map[string]any{
		"key":         key,
		"kind":        "command",
		"description": "probe",
		"agents":      []string{"knowledge_author"},
		"exec":        map[string]any{"command": "echo", "args": []string{"hi"}},
	})
	res, err := s.toolCreateCustomTool().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("create_custom_tool: unexpected transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("create_custom_tool must reject a command tool bound to a no_shell agent (result=%+v)", res)
	}
	if exist, _ := pg.GetTool(key); exist != nil {
		t.Fatalf("rejected custom tool %q must not be stored", key)
	}

	// update：先建一个绑给普通 agent 的 command 工具，再试图改绑到 no_shell agent。
	in2, _ := json.Marshal(map[string]any{
		"key":         key,
		"kind":        "command",
		"description": "probe",
		"agents":      []string{"worker"},
		"exec":        map[string]any{"command": "echo", "args": []string{"hi"}},
	})
	res, err = s.toolCreateCustomTool().Call(context.Background(), in2, nil)
	if err != nil || res.IsError {
		t.Fatalf("create_custom_tool for a normal agent must succeed: err=%v result=%+v", err, res)
	}
	in3, _ := json.Marshal(map[string]any{
		"key":         key,
		"kind":        "command",
		"description": "probe",
		"agents":      []string{"knowledge_author"},
		"exec":        map[string]any{"command": "echo", "args": []string{"hi"}},
	})
	res, err = s.toolUpdateCustomTool().Call(context.Background(), in3, nil)
	if err != nil {
		t.Fatalf("update_custom_tool: unexpected transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("update_custom_tool must reject re-binding a command tool to a no_shell agent (result=%+v)", res)
	}
	stored, _ := pg.GetTool(key)
	if stored == nil {
		t.Fatalf("custom tool %q disappeared", key)
	}
	for _, a := range stored.Agents {
		if a == "knowledge_author" {
			t.Fatalf("stored custom tool %q must not be bound to the no_shell agent (agents=%v)", key, stored.Agents)
		}
	}
}

// TestVisibilityEndpointRejectsNoShellMCPBinding 守住 MCP 绑定这条**唯一**没被
// no_shell 覆盖的工具通道，端到端（HTTP）：
//
// MCP 工具名是 mcp__*，不在 tools 表里、没有 kind、也匹配不上
// agent.NoShellToolNames()——绑上就绕过装配层的一切过滤，连接时
// server/mcpstdio.go 直接 exec.Command 拉起子进程。所以「不执行任何命令」的
// agent 在**绑定层**就该被拒（400），而不是等运行时。
//
// 同时验证写接口的接线：门禁在 db 层，但状态码要由 handler 说清楚。
func TestVisibilityEndpointRejectsNoShellMCPBinding(t *testing.T) {
	s, pg := noshellAssemblyFixture(t)
	h := s.Handler()
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	const mcpName = "noshell-probe-mcp"
	pg.Exec(`DELETE FROM mcp_servers WHERE name = $1`, mcpName)
	mid, err := pg.SaveMCP(&db.MCPServer{
		Name: mcpName, Transport: "stdio", Command: "npx",
		Args: json.RawMessage(`["m"]`), Env: json.RawMessage(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("create mcp server: %v", err)
	}
	t.Cleanup(func() { pg.Exec(`DELETE FROM mcp_servers WHERE id=$1`, mid) })

	// 用一个自带 no_shell 的临时 agent：不依赖别的用例把 knowledge_author
	// 的开关改回来了没有（同包测试会互相污染这个 flag）。
	const agentKey = "noshell_mcp_probe"
	pg.Exec(`DELETE FROM agent_visibility WHERE agent_id IN (SELECT id FROM agents WHERE key=$1)`, agentKey)
	pg.Exec(`DELETE FROM agents WHERE key=$1 AND builtin=false`, agentKey)
	a, err := pg.CreateAgent(agentKey, "no_shell+", "")
	if err != nil {
		t.Fatalf("create agent: %v", err)
	}
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1`, a.ID)
		pg.Exec(`DELETE FROM agents WHERE id=$1`, a.ID)
	})
	if err := pg.SetAgentNoShell(agentKey, true); err != nil {
		t.Fatalf("set no_shell: %v", err)
	}

	body, _ := json.Marshal(map[string]any{"mcp": []int64{mid}})
	r := httptest.NewRequest("PUT", "/api/agents/"+agentKey+"/visibility", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("no_shell agent 绑 MCP: code = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}
	if ids, _ := pg.AgentVisible(a.ID, "mcp"); len(ids) != 0 {
		t.Fatalf("被拒绝的请求仍然落了可见性行: %v", ids)
	}

	// 单点开关同样拦（/api/visibility/toggle）。
	tbody, _ := json.Marshal(map[string]any{
		"agent_id": fmt.Sprintf("%d", a.ID), "kind": "mcp", "resource_id": mid, "visible": true,
	})
	r = httptest.NewRequest("POST", "/api/visibility/toggle", bytes.NewReader(tbody))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("toggle mcp for no_shell agent: code = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}

	// 对照：正常 agent 仍然绑得上（别把功能一起关掉）。
	if err := pg.ToggleVisibility(a2ID(t, pg, "worker"), "mcp", mid, true); err != nil {
		t.Fatalf("normal agent must still bind mcp: %v", err)
	}
	t.Cleanup(func() { pg.Exec(`DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1`, mid) })
}

// a2ID 取一个 agent 的 id（保持用例上方可读）。
func a2ID(t *testing.T, pg *db.DB, key string) int64 {
	t.Helper()
	a, err := pg.GetAgentByKey(key)
	if err != nil || a == nil {
		t.Fatalf("agent %q missing: %v", key, err)
	}
	return a.ID
}

// TestToolResolveNoShellFailsClosedWhenToolTableUnreadable 守住 F3 的 fail-closed
// 分支：工具表读不出来时，普通 agent 维持原样（fail-open + 明确 WARN），而
// **no_shell** 的 agent 宁可不拿任何工具，也绝不因为一次 DB 抖动把 Bash 放出去。
//
// 只把 tools 表临时改名：agents 表仍可读，于是「知道这个 agent 是 no_shell」
// 与「工具表读不出来」两个条件能同时成立 —— 正是评审描述的窗口。
func TestToolResolveNoShellFailsClosedWhenToolTableUnreadable(t *testing.T) {
	s, pg := noshellAssemblyFixture(t)

	a, err := pg.GetAgentByKey("knowledge_author")
	if err != nil || a == nil {
		t.Fatalf("knowledge_author agent missing: err=%v", err)
	}
	if !a.NoShell {
		t.Fatalf("knowledge_author.no_shell = false, want true (seeded by db)")
	}
	base := noshellBaseTools(t, s) // 必须在改名之前取：hostTools 也读 DB

	if _, err := pg.Exec(`ALTER TABLE tools RENAME TO tools_noshell_probe`); err != nil {
		t.Fatalf("rename tools table: %v", err)
	}
	t.Cleanup(func() {
		if _, err := pg.Exec(`ALTER TABLE tools_noshell_probe RENAME TO tools`); err != nil {
			t.Errorf("restore tools table: %v", err)
		}
	})

	var logBuf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	got := agent.ToolResolve(context.Background(), "knowledge_author", base)
	if len(got) != 0 {
		t.Fatalf("工具表读不出来时 no_shell agent 仍拿到 %d 个工具（应 fail-closed 一个都不给）: %v", len(got), names(got))
	}
	logged := logBuf.String()
	if !strings.Contains(logged, "fail-closed") {
		t.Errorf("fail-closed 没有留痕（日志必须能看出放行被拒）: %q", logged)
	}
	if !strings.Contains(logged, "knowledge_author") {
		t.Errorf("日志里没有点名是哪个 agent: %q", logged)
	}
}

// TestCreateCustomToolEndpointRejectsNoShellAgentBinding 守住 F7b：绑定层的
// no_shell 门禁必须挂在**真接口**上，而不只是那个 helper 上。
//
// 原用例直接调 checkNoShellCustomBinding，所以把 pgCreateCustomTool 里那句
// 调用删掉，测试照样全绿 —— 门禁的连线没人守。这里走 HTTP：
// POST /api/tools/custom，agents 里带 no_shell 的 knowledge_author ⇒ 400，
// 且库里一行都不许留下。
func TestCreateCustomToolEndpointRejectsNoShellAgentBinding(t *testing.T) {
	s, pg := noshellAssemblyFixture(t)

	a, err := pg.GetAgentByKey("knowledge_author")
	if err != nil || a == nil {
		t.Fatalf("knowledge_author agent missing: err=%v", err)
	}
	if !a.NoShell {
		t.Fatalf("knowledge_author.no_shell = false, want true (seeded by db)")
	}

	const key = "noshell_probe_http"
	t.Cleanup(func() { _ = pg.DeleteCustomTool(key) })
	if err := pg.DeleteCustomTool(key); err != nil {
		t.Fatalf("pre-clean %s: %v", key, err)
	}

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	body, _ := json.Marshal(map[string]any{
		"key":         key,
		"kind":        "command",
		"description": "probe",
		"agents":      []string{"knowledge_author"},
		"enabled":     true,
		"exec":        map[string]any{"command": "echo", "args": []string{"hi"}},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/tools/custom", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("绑定 command 工具给 no_shell agent: status = %d, want 400 (body %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "不执行任何命令") {
		t.Fatalf("400 的文案没说明原因: %s", rec.Body.String())
	}
	if row, err := pg.GetTool(key); err != nil {
		t.Fatalf("read tool %s: %v", key, err)
	} else if row != nil {
		t.Fatalf("被拒的绑定仍然落库了: %+v", row)
	}
}

// TestToolResolveNoShellFailsClosedWhenAgentRowUnreadable 是 Medium-2 的回归钉。
//
// 同一个布尔值（agent 是否 no_shell）在本仓库三处被读：本装配函数、本函数里
// 读 tools 表失败的分支、server/conversations.go 启动回合前。后两处都是
// fail-closed（读不到就当最坏情况），只有「读 agents 那一行失败」曾按
// no_shell=false 处理 —— DB 抖一下（本仓库测试里满地 `sql: database is closed`）
// 就把 Bash 和自定义 command 工具整套发给一个承诺「不执行任何命令」的 agent。
//
// 这里把 agents 表改名来制造读失败（和 tools 表那个用例同一手法）；断言
//   - 命令执行类工具（Bash / shell_* / 自定义 command）一个都没下发；
//   - 但**不是**一个工具都不下发 —— 承诺只针对「执行命令」，别的工具照常可用
//     （这是我们这一侧选定的语义：不把偶发读失败放大成所有 agent 全瘫）。
func TestToolResolveNoShellFailsClosedWhenAgentRowUnreadable(t *testing.T) {
	s, pg := noshellAssemblyFixture(t)
	base := noshellBaseTools(t, s)

	// 一个自定义 command 工具，绑给一个**普通** agent（no_shell=false）：
	// 正常路径下它应该出现在工具列表里（见 TestToolResolveNoShellDropsCommandCustomTool
	// 的 worker 断言）。这里用它证明「读不到 agent 行」时它被剔除。
	const workerKey = "worker"
	const cmdKey = "noshell_probe_cmd_agentrow"
	noshellCustomToolKey(t, pg, cmdKey, "command", []string{workerKey}, false)

	var logs bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	// 让 GetAgentByKey 失败：把 agents 表挪走。
	if _, err := pg.Exec(`ALTER TABLE agents RENAME TO agents_noshell_agentrow_probe`); err != nil {
		t.Fatalf("rename agents: %v", err)
	}
	t.Cleanup(func() {
		if _, err := pg.Exec(`ALTER TABLE agents_noshell_agentrow_probe RENAME TO agents`); err != nil {
			t.Fatalf("restore agents table: %v", err)
		}
	})

	got := names(agent.ToolResolve(context.Background(), workerKey, base))

	// 命令执行类工具必须全部缺席（Bash 来自 actool.DefaultTools()）。
	for _, banned := range noshellBannedTools {
		if _, ok := got[banned]; ok {
			t.Fatalf("读不到 agent 行时仍下发了命令执行类工具 %q（应当 fail-closed）: %v", banned, got)
		}
	}
	if _, ok := got[cmdKey]; ok {
		t.Fatalf("读不到 agent 行时仍下发了自定义 command 工具 %q（应当 fail-closed）: %v", cmdKey, got)
	}
	// 不能矫枉过正成「零工具」：非执行类工具照常下发。
	if len(got) == 0 {
		t.Fatalf("读不到 agent 行时一个工具都没下发 —— 语义应是「按 no_shell 处理」，不是「全瘫」")
	}
	// 日志要留痕，说清用的是哪条兜底路径。
	if out := logs.String(); !strings.Contains(out, "fail-closed") || !strings.Contains(out, workerKey) {
		t.Fatalf("没有任何 fail-closed 日志留下痕迹: %q", out)
	}
}
