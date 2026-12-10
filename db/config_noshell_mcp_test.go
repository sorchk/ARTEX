package db

import (
	"encoding/json"
	"errors"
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

	// 4. 反向：先绑上 MCP，再把 no_shell 打开 —— 必须**硬拒绝**。
	//
	//    这一组断言在修复轮被改写：旧实现「只打一条 WARN、照旧把 flag 置 true」，
	//    于是「先绑 MCP、再打开 no_shell」就留下一个仍能 exec 子进程的 agent
	//    （MCP 工具名 mcp__* 既不在 tools 表里、也没有 kind，装配层两套过滤都
	//    剔不掉它）。旧断言（不报错 + 有 WARN + 绑定还在）断言的正是这个逃逸口，
	//    不能保留；改为断言拒绝、flag 未变、绑定未动、文案可操作 —— 断言条数
	//    6 → 10，覆盖只增不减。
	if err := d.SetAgentNoShell(ag.Key, false); err != nil {
		t.Fatalf("clear no_shell: %v", err)
	}
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatalf("normal agent toggle on: %v", err)
	}
	revErr := d.SetAgentNoShell(ag.Key, true)
	if !errors.Is(revErr, ErrNoShellAgentHasMCPBindings) {
		t.Fatalf("MCP 绑定存在时打开 no_shell，err = %v, want ErrNoShellAgentHasMCPBindings", revErr)
	}
	// 文案要能直接给用户看：说清怎么做（先解绑），并点名是哪个服务。
	if !strings.Contains(revErr.Error(), "先解绑 MCP") || !strings.Contains(revErr.Error(), "t_noshell_mcp") {
		t.Fatalf("拒绝文案没说清原因或没点名服务: %q", revErr.Error())
	}
	// 拒绝 ⇒ 一行都不写：flag 还是 false。
	if a, _ := d.GetAgentByKey(ag.Key); a == nil || a.NoShell {
		t.Fatalf("被拒绝的 SetAgentNoShell 仍然把 no_shell 置成了 true")
	}
	// 已有绑定也不许被顺手拆掉（「拒绝」不该变成「偷偷解绑」）。
	if ids, _ := d.AgentVisible(ag.ID, "mcp"); len(ids) != 1 || ids[0] != mid {
		t.Fatalf("被拒绝的 SetAgentNoShell 动了已有绑定，got %v", ids)
	}
	// 解绑之后同一个操作必须成功 —— 这不是「MCP 与 no_shell 永不共存」的粗暴封锁。
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, false); err != nil {
		t.Fatalf("unbind mcp: %v", err)
	}
	if err := d.SetAgentNoShell(ag.Key, true); err != nil {
		t.Fatalf("解绑 MCP 后打开 no_shell 不该被拦: %v", err)
	}
	if a, _ := d.GetAgentByKey(ag.Key); a == nil || !a.NoShell {
		t.Fatalf("解绑后 no_shell 没有被置为 true")
	}
	// 此时写方向仍被拦住。
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); !errors.Is(err, ErrNoShellMCPBinding) {
		t.Fatalf("no_shell 打开后再次开可见性应被拒: %v", err)
	}
}

// TestSetAgentNoShellRejectsWhenMCPBound 是 Medium-1 反向封锁的回归钉。
//
// 门禁挂在 db.SetAgentNoShell（flag 的**唯一**写入点），所以对「批量写」
// 与「单点 toggle」两种既有绑定形态都生效；关掉方向永远放行。
func TestSetAgentNoShellRejectsWhenMCPBound(t *testing.T) {
	d, ag, mid := noShellMCPFixture(t)

	// 形态一：批量写入口 SetAgentVisibilityKind。
	if err := d.SetAgentVisibilityKind(ag.ID, "mcp", []int64{mid}); err != nil {
		t.Fatalf("normal agent bulk bind: %v", err)
	}
	err := d.SetAgentNoShell(ag.Key, true)
	if !errors.Is(err, ErrNoShellAgentHasMCPBindings) {
		t.Fatalf("bulk-bound agent: err = %v, want ErrNoShellAgentHasMCPBindings", err)
	}
	if a, _ := d.GetAgentByKey(ag.Key); a == nil || a.NoShell {
		t.Fatalf("被拒绝的调用仍然改动了 no_shell flag")
	}

	// 形态二：单点 toggle 入口 ToggleVisibility。
	if err := d.SetAgentVisibilityKind(ag.ID, "mcp", nil); err != nil {
		t.Fatalf("clear bindings: %v", err)
	}
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); err != nil {
		t.Fatalf("normal agent toggle on: %v", err)
	}
	if err := d.SetAgentNoShell(ag.Key, true); !errors.Is(err, ErrNoShellAgentHasMCPBindings) {
		t.Fatalf("toggle-bound agent: err = %v, want ErrNoShellAgentHasMCPBindings", err)
	}

	// 关掉方向永远放行：否则一旦误开 no_shell 就再也解不掉了。
	if err := d.SetAgentNoShell(ag.Key, false); err != nil {
		t.Fatalf("关掉 no_shell 不该被任何 MCP 绑定拦住: %v", err)
	}
	// 不存在的 key 保持旧语义：静默无操作、不报错。
	if err := d.SetAgentNoShell("t_noshell_mcp_no_such_agent", true); err != nil {
		t.Fatalf("不存在的 agent key 不该报错: %v", err)
	}
	// 只拦 kind=mcp：别的 kind 在 no_shell 下也照常放行（门禁别扩大化）。
	if err := d.SetAgentNoShell(ag.Key, true); !errors.Is(err, ErrNoShellAgentHasMCPBindings) {
		t.Fatalf("MCP 仍绑着时应被拒: %v", err)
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
	// 反方向门禁要求「先解绑 MCP 才能开 no_shell」（见
	// TestSetAgentNoShellRejectsWhenMCPBound）；本用例要测的是**绑定方向**的门禁，
	// 所以先解绑再开，后面的断言原样保留。
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, false); err != nil {
		t.Fatalf("unbind before enabling no_shell: %v", err)
	}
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
