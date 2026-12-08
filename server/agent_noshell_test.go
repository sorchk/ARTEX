package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
