package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 漏洞知识包 Task 7：管理 API 透出并可改写 agents.no_shell。
//
// knowledge_author 内置 agent 默认 no_shell=true（不执行任何命令）。前端读
// /api/agents 要能拿到这个标志，用户也能通过 PATCH 关掉/打开它。
//
// Task 7 修复轮补充：
//   - PUT /api/agents/{key}/config 的 no_shell 分支此前**零测试覆盖**（I-1）：
//     它是前端 saveAgentConfig 的主写入口，回归不会被任何测试发现。
//   - PATCH 只改 no_shell 对自定义 agent 必须放行（M-1）。

// noshellFixture 建一个带鉴权的 server + 请求助手。
func noshellFixture(t *testing.T) (h http.Handler, m *Manager, tok string) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping no_shell API test", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping no_shell API test")
	}
	td := t.TempDir()
	s := New(context.Background(), m, td, td, td)
	tok, err = signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return s.Handler(), m, tok
}

// noshellDo 发一个带鉴权的 JSON 请求，返回状态码与响应体。
func noshellDo(t *testing.T, h http.Handler, tok, method, path string, body any) (int, string) {
	t.Helper()
	var r *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest(method, path, bytes.NewReader(b))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code, rec.Body.String()
}

// noshellCreateCustom 建一个自定义 agent（builtin=false）并返回它的 key。
func noshellCreateCustom(t *testing.T, h http.Handler, m *Manager, tok string) string {
	t.Helper()
	key := fmt.Sprintf("noshell_custom_%d", time.Now().UnixNano()%1_000_000_000)
	code, body := noshellDo(t, h, tok, "POST", "/api/agents", map[string]any{
		"key":  key,
		"name": "临时自定义 agent",
	})
	if code != 200 {
		t.Fatalf("POST /api/agents: %d (%s)", code, body)
	}
	t.Cleanup(func() { _ = m.pg.DeleteAgent(key) })
	return key
}

// TestAgentDTOCarriesNoShell 守住 GET /api/agents 的 DTO 带上 no_shell。
func TestAgentDTOCarriesNoShell(t *testing.T) {
	h, _, tok := noshellFixture(t)

	r := httptest.NewRequest("GET", "/api/agents", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("GET /api/agents: %d (%s)", rec.Code, rec.Body.String())
	}
	var out struct {
		Agents []map[string]any `json:"agents"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode agents: %v (%s)", err, rec.Body.String())
	}
	var ka map[string]any
	for _, a := range out.Agents {
		if a["key"] == "knowledge_author" {
			ka = a
			break
		}
	}
	if ka == nil {
		t.Fatal("knowledge_author missing from GET /api/agents")
	}
	v, ok := ka["no_shell"]
	if !ok {
		t.Fatalf("knowledge_author DTO has no no_shell field: %v", ka)
	}
	if v != true {
		t.Fatalf("knowledge_author.no_shell = %v, want true", v)
	}
}

// TestPatchAgentNoShell 守住 PATCH /api/agents/{key} 能改写 no_shell 并落库。
func TestPatchAgentNoShell(t *testing.T) {
	h, m, tok := noshellFixture(t)

	// 复原：确保起始值是 true（上一个用例可能改过）。
	if err := m.pg.SetAgentNoShell("knowledge_author", true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.SetAgentNoShell("knowledge_author", true) })

	do := func(method, path string, body any) int {
		var r *http.Request
		if body != nil {
			b, _ := json.Marshal(body)
			r = httptest.NewRequest(method, path, bytes.NewReader(b))
		} else {
			r = httptest.NewRequest(method, path, nil)
		}
		r.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != 200 {
			t.Fatalf("%s %s: %d (%s)", method, path, rec.Code, rec.Body.String())
		}
		return rec.Code
	}

	do("PATCH", "/api/agents/knowledge_author", map[string]any{"no_shell": false})
	a, err := m.pg.GetAgentByKey("knowledge_author")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("knowledge_author not found after patch")
	}
	if a.NoShell {
		t.Fatal("knowledge_author.no_shell = true, want false after PATCH")
	}

	// 置回 true，保持共享测试库的期望值。
	do("PATCH", "/api/agents/knowledge_author", map[string]any{"no_shell": true})
	a, err = m.pg.GetAgentByKey("knowledge_author")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil || !a.NoShell {
		t.Fatalf("knowledge_author.no_shell was not restored to true: %+v", a)
	}
}

// TestSaveAgentConfigSetsNoShell (I-1) 守住 PUT /api/agents/{key}/config 的
// no_shell 写入口 —— 它是前端 saveAgentConfig / agent-editor 走的主路径。
// 该分支此前零覆盖：整段删掉后其它测试仍然全绿。
func TestSaveAgentConfigSetsNoShell(t *testing.T) {
	h, m, tok := noshellFixture(t)

	// 起始值 true（内置 agent 的默认值），结束后置回 true。
	if err := m.pg.SetAgentNoShell("knowledge_author", true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.SetAgentNoShell("knowledge_author", true) })

	code, body := noshellDo(t, h, tok, "PUT", "/api/agents/knowledge_author/config",
		map[string]any{"no_shell": false})
	if code != 200 {
		t.Fatalf("PUT /api/agents/knowledge_author/config: %d (%s)", code, body)
	}
	a, err := m.pg.GetAgentByKey("knowledge_author")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("knowledge_author not found after PUT /config")
	}
	if a.NoShell {
		t.Fatalf("knowledge_author.no_shell = %v, want false after PUT /api/agents/knowledge_author/config", a.NoShell)
	}

	// 再置回 true，保持共享测试库干净。
	code, body = noshellDo(t, h, tok, "PUT", "/api/agents/knowledge_author/config",
		map[string]any{"no_shell": true})
	if code != 200 {
		t.Fatalf("PUT /api/agents/knowledge_author/config (restore): %d (%s)", code, body)
	}
	a, err = m.pg.GetAgentByKey("knowledge_author")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil || !a.NoShell {
		t.Fatalf("knowledge_author.no_shell was not restored to true: %+v", a)
	}
}

// TestSaveAgentConfigSetsNoShellOnCustomAgent (I-1) 同一个写入口在**自定义**
// agent 上也要落库。
func TestSaveAgentConfigSetsNoShellOnCustomAgent(t *testing.T) {
	h, m, tok := noshellFixture(t)
	key := noshellCreateCustom(t, h, m, tok)

	code, body := noshellDo(t, h, tok, "PUT", "/api/agents/"+key+"/config",
		map[string]any{"no_shell": true})
	if code != 200 {
		t.Fatalf("PUT /api/agents/%s/config: %d (%s)", key, code, body)
	}
	a, err := m.pg.GetAgentByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatalf("custom agent %q not found after PUT /config", key)
	}
	if !a.NoShell {
		t.Fatalf("custom agent %q.no_shell = %v, want true after PUT /api/agents/%s/config", key, a.NoShell, key)
	}
}

// TestPatchAgentNoShellOnCustomAgent (M-1) 守住 PATCH 只带 no_shell 时自定义
// agent 不再被「名称不能为空」拒掉（此前必须绕道 PUT /config）。
func TestPatchAgentNoShellOnCustomAgent(t *testing.T) {
	h, m, tok := noshellFixture(t)
	key := noshellCreateCustom(t, h, m, tok)

	before, err := m.pg.GetAgentByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if before == nil {
		t.Fatalf("custom agent %q not found", key)
	}

	code, body := noshellDo(t, h, tok, "PATCH", "/api/agents/"+key,
		map[string]any{"no_shell": true})
	if code != 200 {
		t.Fatalf("PATCH /api/agents/%s {\"no_shell\":true}: %d (%s)", key, code, body)
	}
	a, err := m.pg.GetAgentByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatalf("custom agent %q not found after PATCH", key)
	}
	if !a.NoShell {
		t.Fatalf("custom agent %q.no_shell = %v, want true after PATCH", key, a.NoShell)
	}
	// name/description 不能被这次 PATCH 顺手改掉。
	if a.Name != before.Name {
		t.Fatalf("custom agent %q.name = %q, want %q (PATCH 只带 no_shell 不该动 meta)", key, a.Name, before.Name)
	}
	if a.Description != before.Description {
		t.Fatalf("custom agent %q.description = %q, want %q (PATCH 只带 no_shell 不该动 meta)", key, a.Description, before.Description)
	}
}

// TestPatchAgentNoShellSemantics 钉住 PATCH /api/agents/{key} 的既有语义不被破坏：
// 前 5 条是父版本（Task 7 之前）就有的行为，最后一条是本轮新增的 no_shell-only。
func TestPatchAgentNoShellSemantics(t *testing.T) {
	h, m, tok := noshellFixture(t)
	key := noshellCreateCustom(t, h, m, tok)

	cases := []struct {
		name string
		body map[string]any
		want int
	}{
		{"只改名称", map[string]any{"name": "X"}, 200},
		{"只改描述(无名称)", map[string]any{"description": "d"}, 400},
		{"空对象", map[string]any{}, 400},
		{"空名称+描述", map[string]any{"name": "", "description": "d"}, 400},
		{"改名并清空描述", map[string]any{"name": "N2", "description": ""}, 200},
		{"只改 no_shell(新增)", map[string]any{"no_shell": true}, 200},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, body := noshellDo(t, h, tok, "PATCH", "/api/agents/"+key, c.body)
			if code != c.want {
				t.Fatalf("PATCH /api/agents/%s %v: %d (%s), want %d", key, c.body, code, body, c.want)
			}
		})
	}

	// 改名并清空描述 → 描述真的被清空了。
	a, err := m.pg.GetAgentByKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatalf("custom agent %q not found", key)
	}
	if a.Name != "N2" {
		t.Fatalf("custom agent %q.name = %q, want N2", key, a.Name)
	}
	if a.Description != "" {
		t.Fatalf("custom agent %q.description = %q, want empty", key, a.Description)
	}
	// 只改 no_shell 的 PATCH 不动 meta。
	if a.NoShell != true {
		t.Fatalf("custom agent %q.no_shell = %v, want true", key, a.NoShell)
	}
}

// TestPatchBuiltinAgentNoShellEmptyBodyMessage (M-2) 内置 agent 的空 PATCH 仍返回 400，
// 但错误文案要能表达「未提供可修改字段」。
func TestPatchBuiltinAgentNoShellEmptyBodyMessage(t *testing.T) {
	h, _, tok := noshellFixture(t)

	code, body := noshellDo(t, h, tok, "PATCH", "/api/agents/knowledge_author", map[string]any{})
	if code != 400 {
		t.Fatalf("PATCH /api/agents/knowledge_author {}: %d (%s), want 400", code, body)
	}
	if !bytes.Contains([]byte(body), []byte("未提供可修改字段")) {
		t.Fatalf("PATCH {} error body = %s, want it to mention 未提供可修改字段", body)
	}
}

// TestAgentNoShellRejectedWhenMCPBoundMedium1 是 Medium-1 的 HTTP 层回归钉：
// 「先绑 MCP、再打开 no_shell」这条绕过路径必须在**每一个**写入口上被拒成 409。
//
// 覆盖 PATCH /api/agents/{key} 的三个分支（内置 agent、自定义只带 no_shell、
// 自定义带 name）与 PUT /api/agents/{key}/config（前端 saveAgentConfig 的主写
// 入口）。旧实现只打 WARN，装配层靠 agent.NoShellToolNames() 剔不掉 mcp__*
// 工具 —— 于是这个组合仍能拉起 MCP 子进程。
func TestAgentNoShellRejectedWhenMCPBoundMedium1(t *testing.T) {
	h, m, tok := noshellFixture(t)

	// 起一个专用 MCP 服务，绑定到被测 agent 上（名字带时间戳，避免与库里别的
	// 服务撞车；用完删掉）。
	mcpName := fmt.Sprintf("noshell_gate_%d", time.Now().UnixNano()%1_000_000_000)
	mid, err := m.pg.SaveMCP(&db.MCPServer{
		Name: mcpName, Transport: "stdio", Command: "npx",
		Args: json.RawMessage(`["server-everything"]`), Env: json.RawMessage(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("SaveMCP: %v", err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteMCP(mid) })

	// agentByID 取内置/自定义 agent 的 id（绑定按 id 走）。
	agentByID := func(key string) *db.Agent {
		t.Helper()
		a, err := m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatalf("GetAgentByKey(%q): %v", key, err)
		}
		return a
	}

	// bindMCP 把 MCP 绑到一个当前没开 no_shell 的 agent 上，并登记解绑 + 复原
	// no_shell 的清理（顺序：先关 no_shell，再解绑，否则清理本身会被门禁拦住）。
	bindMCP := func(a *db.Agent) {
		t.Helper()
		origNoShell := a.NoShell
		origMCP, _ := m.pg.AgentVisible(a.ID, "mcp")
		if origNoShell {
			// reporter/knowledge_author 之类默认就是 no_shell，先关掉才好绑。
			if err := m.pg.SetAgentNoShell(a.Key, false); err != nil {
				t.Fatalf("暂时关掉 %s 的 no_shell: %v", a.Key, err)
			}
		}
		if err := m.pg.ToggleVisibility(a.ID, "mcp", mid, true); err != nil {
			t.Fatalf("给 %s 绑 MCP: %v", a.Key, err)
		}
		// 还原顺序受门禁约束：先关 no_shell → 恢复原有绑定 → 再恢复 no_shell。
		// 否则「绑着 MCP 又要把 no_shell 置 true」会被自己的门禁拦住，共享库
		// 留下脏配置（knowledge_author 的默认值就是 true，别的用例依赖它）。
		t.Cleanup(func() {
			_ = m.pg.SetAgentNoShell(a.Key, false)
			_ = m.pg.SetAgentVisibilityKind(a.ID, "mcp", origMCP)
			if origNoShell {
				_ = m.pg.SetAgentNoShell(a.Key, true)
			}
		})
	}

	// assertBlocked 断言「打开 no_shell」被拒成 409、文案可操作、且**没有落库**。
	assertBlocked := func(label, key, method, path string, body any) {
		t.Helper()
		code, resp := noshellDo(t, h, tok, method, path, body)
		if code != 409 {
			t.Fatalf("%s: %s %s = %d, want 409（MCP 与 no_shell 互斥是请求不合法，不是 500）: %s",
				label, method, path, code, resp)
		}
		if !strings.Contains(resp, "先解绑 MCP") {
			t.Fatalf("%s: 409 文案没说清该怎么办: %s", label, resp)
		}
		if strings.Contains(resp, "ErrNoShellAgentHasMCPBindings") {
			t.Fatalf("%s: 不该把内部 sentinel 直接甩给前端: %s", label, resp)
		}
		if a := agentByID(key); a.NoShell {
			t.Fatalf("%s: 被拒绝的请求仍然把 %s 的 no_shell 置成了 true", label, key)
		}
	}

	// 1) 内置 agent 分支：PATCH /api/agents/knowledge_author。
	ka := agentByID("knowledge_author")
	bindMCP(ka)
	assertBlocked("PATCH 内置 agent", "knowledge_author", "PATCH", "/api/agents/knowledge_author",
		map[string]any{"no_shell": true})
	// 内置 agent 只带 name 依旧按老规矩 400（no_shell 路径的 409 不能把这个口径顶掉）。
	if code, resp := noshellDo(t, h, tok, "PATCH", "/api/agents/knowledge_author",
		map[string]any{"name": "x", "no_shell": true}); code != 400 {
		t.Fatalf("内置 agent 带 name 应回 400，实际 %d: %s", code, resp)
	}

	// 2) 自定义 agent，只带 no_shell。
	onlyKey := noshellCreateCustom(t, h, m, tok)
	bindMCP(agentByID(onlyKey))
	assertBlocked("PATCH 自定义(仅 no_shell)", onlyKey, "PATCH", "/api/agents/"+onlyKey,
		map[string]any{"no_shell": true})

	// 3) 自定义 agent，带 name + no_shell。
	nameKey := noshellCreateCustom(t, h, m, tok)
	bindMCP(agentByID(nameKey))
	assertBlocked("PATCH 自定义(name+no_shell)", nameKey, "PATCH", "/api/agents/"+nameKey,
		map[string]any{"name": "改名也要拦", "no_shell": true})

	// 4) PUT /api/agents/{key}/config —— 前端 saveAgentConfig 的主写入口。
	cfgKey := noshellCreateCustom(t, h, m, tok)
	cfgAgent := agentByID(cfgKey)
	bindMCP(cfgAgent)
	assertBlocked("PUT config", cfgKey, "PUT", "/api/agents/"+cfgKey+"/config",
		map[string]any{"no_shell": true})

	// 5) 解绑之后同一条请求必须成功 —— 这不是「MCP 与 no_shell 永不共存」的粗暴封锁。
	if err := m.pg.SetAgentVisibilityKind(cfgAgent.ID, "mcp", nil); err != nil {
		t.Fatalf("解绑 MCP: %v", err)
	}
	if code, resp := noshellDo(t, h, tok, "PUT", "/api/agents/"+cfgKey+"/config",
		map[string]any{"no_shell": true}); code != 200 {
		t.Fatalf("解绑 MCP 后打开 no_shell 应回 200，实际 %d: %s", code, resp)
	}
	if a := agentByID(cfgKey); !a.NoShell {
		t.Fatalf("解绑后 no_shell 没有落库")
	}
	// 6) 关掉方向永远放行（绑着 MCP 也能关）。
	bindMCP(mustAgent(t, m, cfgKey))
	if code, resp := noshellDo(t, h, tok, "PATCH", "/api/agents/"+cfgKey,
		map[string]any{"no_shell": false}); code != 200 {
		t.Fatalf("关掉 no_shell 不该被 MCP 绑定拦住，实际 %d: %s", code, resp)
	}
}

// mustAgent 是 noshellDo/agentByID 之外的最小取值助手，供用例里复用的地方调用。
func mustAgent(t *testing.T, m *Manager, key string) *db.Agent {
	t.Helper()
	a, err := m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		t.Fatalf("GetAgentByKey(%q): %v", key, err)
	}
	return a
}
