package server

import (
	"context"
	"encoding/json"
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
