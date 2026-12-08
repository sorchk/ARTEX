package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 漏洞知识包 Task 7：管理 API 透出并可改写 agents.no_shell。
//
// knowledge_author 内置 agent 默认 no_shell=true（不执行任何命令）。前端读
// /api/agents 要能拿到这个标志，用户也能通过 PATCH 关掉/打开它。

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
