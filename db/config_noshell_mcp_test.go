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
		d.Exec(`DELETE FROM agent_skill_visibility WHERE agent_id=$1`, ag.ID)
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
	// 这一条断言测的是**反方向**（MCP 还绑着 ⇒ 打开 no_shell 被拒），
	// 不是「别的 kind 照常放行」。「只拦 kind=mcp：别的 kind 在 no_shell 下
	// 也照常放行（门禁别扩大化）」这条不变量由下面单独断言（并由
	// TestNormalAgentStillBindsMCP 用公开 API 再钉一遍）。
	if err := d.SetAgentNoShell(ag.Key, true); !errors.Is(err, ErrNoShellAgentHasMCPBindings) {
		t.Fatalf("MCP 仍绑着时应被拒: %v", err)
	}

	// 「只拦 kind=mcp」：把 agent 切到 no_shell=true，再绑一个**非 MCP** 的资源
	// （skill 可见性），断言它**成功** —— 门禁不得扩大化。
	//
	// 这里用裸 SQL 把 no_shell 置 true：正常路径下「已绑 MCP 就开 no_shell」会被
	// 反向门禁拒掉（上面刚断言过），所以「no_shell=true 且仍挂着 MCP 绑定」这个
	// 状态**走公开 API 造不出来** —— 而它正是「误开 no_shell」（比如别处直接改库、
	// 或者以后加了新的写入口）的现实场景：那种情况下用户必须还能解绑。
	if _, err := d.Exec(`UPDATE agents SET no_shell=true WHERE id=$1`, ag.ID); err != nil {
		t.Fatalf("直接置 no_shell=true: %v", err)
	}
	// 断言一：解绑方向永远放行 —— no_shell 的 agent 也必须能解掉 MCP 绑定，
	// 否则一旦误开 no_shell 就再也解不掉了。
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, false); err != nil {
		t.Fatalf("no_shell 的 agent 解绑 MCP 不该被拦: %v", err)
	}
	// 断言二：解绑确实把行删掉了（不是「静默没写」）。
	if ids, _ := d.AgentVisible(ag.ID, "mcp"); len(ids) != 0 {
		t.Fatalf("解绑后仍挂着 MCP 绑定 %v", ids)
	}
	// 断言三：解绑之后打开 no_shell 必须成功。
	if err := d.SetAgentNoShell(ag.Key, false); err != nil {
		t.Fatalf("复位 no_shell: %v", err)
	}
	if err := d.SetAgentNoShell(ag.Key, true); err != nil {
		t.Fatalf("解绑 MCP 后打开 no_shell: %v", err)
	}
	// 断言四：非 MCP 的 kind 在 no_shell 下照常放行（门禁不得扩大化）。
	if err := d.SetAgentSkillVisibility(ag.ID, []string{"t_noshell_mcp_skill"}); err != nil {
		t.Fatalf("no_shell 的 agent 绑定非 MCP 资源（skill）不该被拦: %v", err)
	}
	// 断言五：绑定确实落库了。
	if names, _ := d.AgentSkillNames(ag.ID); len(names) != 1 || names[0] != "t_noshell_mcp_skill" {
		t.Fatalf("no_shell 的 agent 绑定的 skill = %v, want [t_noshell_mcp_skill]", names)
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
	// 非 mcp 的 kind 不受门禁影响（即便 agent 是 no_shell）。这里改走**公开 API**
	// 触发同一条判定（原先直接调用的是已删除的非事务版 ensureMCPBindingAllowed）：
	//   - kind="skill"：可见性写入口放行（门禁不拦）；
	//   - kind="mcp"：仍然被拦。
	// 反方向门禁要求「先解绑 MCP 才能开 no_shell」（见
	// TestSetAgentNoShellRejectsWhenMCPBound）；本用例要测的是**绑定方向**的门禁，
	// 所以先解绑再开，后面的断言原样保留。
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, false); err != nil {
		t.Fatalf("unbind before enabling no_shell: %v", err)
	}
	if err := d.SetAgentNoShell(ag.Key, true); err != nil {
		t.Fatalf("set no_shell: %v", err)
	}
	// 门禁在 kind!="mcp" 时必须放行：走公开的可见性写入口（SetAgentVisibilityKind）
	// 触发**同一条**判定。agent_visibility.resource_kind 上有 CHECK 只允许 'mcp'，
	// 所以这一步最终会撞约束冲突结束（若将来把 CHECK 放宽，则直接成功）——
	// 但**绝不能**是被 no_shell 门禁拦下的：门禁扩大化的变异会让这里返回
	// ErrNoShellMCPBinding。
	if err := d.SetAgentVisibilityKind(ag.ID, "skill", []int64{mid}); errors.Is(err, ErrNoShellMCPBinding) {
		t.Fatalf("只该拦 kind=mcp，别的 kind 被误拦: %v", err)
	}
	// 而 kind=mcp 仍然被拦（同一个 no_shell agent）：公开 API 触发同一条判定。
	if err := d.ToggleVisibility(ag.ID, "mcp", mid, true); !errors.Is(err, ErrNoShellMCPBinding) {
		t.Fatalf("kind=mcp 应被拦: %v", err)
	}
}
