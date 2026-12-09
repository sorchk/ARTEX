package db

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"testing"
)

// noShellMCPFixture 建一个用完就删的 agent + 一个 MCP 服务。
func noShellMCPFixture(t *testing.T) (*DB, *Agent, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { d.Close() })

	key := "t_noshell_mcp"
	d.Exec(`DELETE FROM agent_visibility WHERE agent_id IN (SELECT id FROM agents WHERE key=$1)`, key)
	d.Exec(`DELETE FROM agents WHERE key=$1 AND builtin=false`, key)
	d.Exec(`DELETE FROM mcp_servers WHERE name='t_noshell_mcp'`)

	ag, err := d.CreateAgent(key, "t_noshell_mcp", "")
	if err != nil {
		t.Fatalf("create agent: %v", err)
	}
	mid, err := d.SaveMCP(&MCPServer{
		Name: "t_noshell_mcp", Transport: "stdio", Command: "npx",
		Args: json.RawMessage(`["server-github"]`), Env: json.RawMessage(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("create mcp server: %v", err)
	}
	t.Cleanup(func() {
		d.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1`, ag.ID)
		d.Exec(`DELETE FROM agents WHERE id=$1`, ag.ID)
		d.Exec(`DELETE FROM mcp_servers WHERE id=$1`, mid)
	})
	return d, ag, mid
}

// TestNoShellAgentCannotBindMCP 守住「不执行任何命令」与 MCP 的冲突。
//
// MCP 工具名是 mcp__*：不在 tools 表里、没有 kind、也匹配不上
// agent.NoShellToolNames()。只要绑上，装配层的 no_shell 过滤就一个都剔不掉，
// 连接 MCP 时 server/mcpstdio.go 直接 exec.Command 拉起子进程 —— 等于给
// no_shell 的 agent 开了一条命令执行通道（也就是把"一句话执行"埋在配置面）。
//
// 门禁做在 db 层（两种写可见性的入口都过它），所以这里直接测 db 层：
// 拒绝 + **一行都不写**。
func TestNoShellAgentCannotBindMCP(t *testing.T) {
	d, ag, mid := noShellMCPFixture(t)

	if err := d.SetAgentNoShell(ag.Key, true); err != nil {
		t.Fatalf("set no_shell: %v", err)
	}

	// 1. 集合式写入：拒绝，且不落行。
	err := d.SetAgentVisibilityKind(ag.ID, "mcp", []int64{mid})
	if !errors.Is(err, ErrNoShellMCPBinding) {
		t.Fatalf("SetAgentVisibilityKind(no_shell agent, mcp) err = %v, want ErrNoShellMCPBinding", err)
	}
	if !strings.Contains(err.Error(), "不执行任何命令") {
		t.Fatalf("拒绝文案没说清原因: %q", err.Error())
	}
	if ids, _ := d.AgentVisible(ag.ID, "mcp"); len(ids) != 0 {
		t.Fatalf("被拒绝的写入仍然落了 %v 行", ids)
	}

	// 2. 单点开关：同样拒绝。
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); !errors.Is(err, ErrNoShellMCPBinding) {
		t.Fatalf("ToggleVisibility(no_shell agent, mcp, on) err = %v, want ErrNoShellMCPBinding", err)
	}
	if ids, _ := d.AgentVisible(ag.ID, "mcp"); len(ids) != 0 {
		t.Fatalf("被拒绝的 toggle 仍然落了 %v 行", ids)
	}

	// 3. 清空方向必须放行：否则一旦误开 no_shell 就再也解不掉绑定。
	if err := d.SetAgentVisibilityKind(ag.ID, "mcp", nil); err != nil {
		t.Fatalf("清空 MCP 可见性不该被拦: %v", err)
	}
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, false); err != nil {
		t.Fatalf("toggle off 不该被拦: %v", err)
	}

	// 4. 反向：先绑上 MCP，再把 no_shell 打开 —— 不能把 agent 弄坏（不报错、
	//    绑定还在），但必须留下 WARN 日志（由 warnNoShellAgentWithMCP 打）。
	if err := d.SetAgentNoShell(ag.Key, false); err != nil {
		t.Fatalf("clear no_shell: %v", err)
	}
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatalf("normal agent toggle on: %v", err)
	}
	var logs bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prevOut) })
	if err := d.SetAgentNoShell(ag.Key, true); err != nil {
		t.Fatalf("no_shell on with mcp bound should not error: %v", err)
	}
	// 不能悄悄留着这个逃逸口：必须有一条点名 agent 与 MCP 服务的 WARN。
	if got := logs.String(); !strings.Contains(got, "WARN [no_shell]") || !strings.Contains(got, ag.Key) {
		t.Fatalf("打开 no_shell 却没有任何 WARN 日志留下痕迹: %q", got)
	}
	if ids, _ := d.AgentVisible(ag.ID, "mcp"); len(ids) != 1 {
		t.Fatalf("打开 no_shell 不该拆掉已有绑定，got %v", ids)
	}
	// 此时写方向仍被拦住。
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); !errors.Is(err, ErrNoShellMCPBinding) {
		t.Fatalf("no_shell 打开后再次开可见性应被拒: %v", err)
	}
}

// TestNormalAgentStillBindsMCP 是上一个用例的对照：没开 no_shell 的 agent
// 绑 MCP 完全不受影响（门禁只针对 no_shell，别把功能一起关掉了）。
func TestNormalAgentStillBindsMCP(t *testing.T) {
	d, ag, mid := noShellMCPFixture(t)

	if err := d.SetAgentNoShell(ag.Key, false); err != nil {
		t.Fatalf("clear no_shell: %v", err)
	}
	if err := d.SetAgentVisibilityKind(ag.ID, "mcp", []int64{mid}); err != nil {
		t.Fatalf("normal agent bulk bind: %v", err)
	}
	if ids, _ := d.AgentVisible(ag.ID, "mcp"); len(ids) != 1 || ids[0] != mid {
		t.Fatalf("visible mcp = %v, want [%d]", ids, mid)
	}
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, false); err != nil {
		t.Fatalf("normal agent toggle off: %v", err)
	}
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatalf("normal agent toggle on: %v", err)
	}
	// 非 mcp 的 kind 不受门禁影响（即便 agent 是 no_shell）。agent_visibility
	// 目前只允许 kind='mcp'，所以直接问门禁本身。
	if err := d.SetAgentNoShell(ag.Key, true); err != nil {
		t.Fatalf("set no_shell: %v", err)
	}
	if err := d.ensureMCPBindingAllowed(ag.ID, "skill"); err != nil {
		t.Fatalf("只该拦 kind=mcp，别的 kind 被误拦: %v", err)
	}
	if err := d.ensureMCPBindingAllowed(ag.ID, "mcp"); !errors.Is(err, ErrNoShellMCPBinding) {
		t.Fatalf("kind=mcp 应被拦: %v", err)
	}
}
