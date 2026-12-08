package server

import (
	"context"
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
	t.Cleanup(func() { agent.ToolResolve = nil })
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
