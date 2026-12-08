package db

import (
	"encoding/json"
	"testing"
)

// 漏洞知识包 Task 9：knowledge_author 的三个草稿工具必须**播种**进 tools 表，
// 并且**只**绑给 knowledge_author。
//
// 绑定规则在 server/assembly.go 的 ToolResolve 里：
//
//	工具表有该行 → 未绑定到本 agent 就丢弃该工具
//	工具表没有该行 → 放行给所有 agent
//
// 于是两种错误都必须被挡住：
//   - 不播种（tools 表无行）→ 三个工具泄漏给**所有** agent；
//   - 播了但绑错（绑到 worker 等）→ knowledge_author 拿不到工具，且工具外泄。
//
// 本包不能 import agent（agent 依赖 db，会成环），所以这里复刻 ToolResolve 的
// 过滤规则（resolveLikeServer）来断言绑定语义，而不是直接调 agent.ToolResolve。

// knowledgeAuthorToolKeys 是 knowledge_author 专属的三个工具 key。
// 必须与 server/knowledge_draft_tools.go 注册的工具名完全一致。
var knowledgeAuthorToolKeys = []string{"knowledge_pack_read", "knowledge_draft_write", "knowledge_draft_list"}

// knowledgeAuthorToolParams 是每个工具必须暴露的参数（schema 必填项）。
var knowledgeAuthorToolParams = map[string][]string{
	"knowledge_pack_read":   {"path"},
	"knowledge_draft_write": {"product", "path", "content"},
	"knowledge_draft_list":  {"product"},
}

// resolveLikeServer 复刻 server/assembly.go 的 ToolResolve 绑定过滤：
// 工具表有该行 → 未绑定到本 agent 则丢弃（disabled 也丢弃）；
// 没有该行 → 原样放行（MCP/skill/host 工具即走这条路）。
func resolveLikeServer(t *testing.T, d *DB, agentKey string, base []string) []string {
	t.Helper()
	rows, err := d.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	byKey := make(map[string]*Tool, len(rows))
	for _, r := range rows {
		byKey[r.Key] = r
	}
	var out []string
	for _, name := range base {
		row, known := byKey[name]
		if !known { // 无 DB 行 → 放行给所有 agent
			out = append(out, name)
			continue
		}
		if !row.Enabled {
			continue
		}
		bound := false
		for _, a := range row.Agents {
			if a == agentKey {
				bound = true
				break
			}
		}
		if !bound {
			continue
		}
		out = append(out, name)
	}
	return out
}

// deleteKnowledgeAuthorToolRows 清掉三个工具行，让每次播种都是「从零插入」——
// SeedTool 是 ON CONFLICT DO NOTHING，已有行不会被覆盖，不清行就无法观察
// 「改了绑定后是否真的生效」。
func deleteKnowledgeAuthorToolRows(t *testing.T, d *DB) {
	t.Helper()
	for _, k := range knowledgeAuthorToolKeys {
		if _, err := d.Exec(`DELETE FROM tools WHERE key=$1`, k); err != nil {
			t.Fatalf("delete tools row %q: %v", k, err)
		}
	}
}

// TestSeedKnowledgeAuthorToolsBindsOnlyKnowledgeAuthor 守住「播种 + 只绑
// knowledge_author」：knowledge_author 拿得到全部三个工具，其它 agent 拿不到。
func TestSeedKnowledgeAuthorToolsBindsOnlyKnowledgeAuthor(t *testing.T) {
	d := sharedDB(t)

	deleteKnowledgeAuthorToolRows(t, d)
	if err := d.SeedKnowledgeAuthorTools(); err != nil {
		t.Fatalf("SeedKnowledgeAuthorTools: %v", err)
	}

	got := resolveLikeServer(t, d, "knowledge_author", knowledgeAuthorToolKeys)
	if len(got) != len(knowledgeAuthorToolKeys) {
		t.Fatalf("knowledge_author resolved tools = %v, want all of %v", got, knowledgeAuthorToolKeys)
	}
	// 任务书点名核对 8 个内置 agent：worker/auto/planner/mainagent/pentest/
	// asset_mapper/goals + knowledge_author（知识作者本身）。这里列出的是
	// **除 knowledge_author 以外**的 7 个，漏掉任何一个都会让「草稿工具泄漏
	// 给非授权 agent」这条护栏出现盲区。
	for _, other := range []string{"worker", "auto", "planner", "mainagent", "pentest", "asset_mapper", "goals"} {
		if leaked := resolveLikeServer(t, d, other, knowledgeAuthorToolKeys); len(leaked) != 0 {
			t.Fatalf("agent %q resolved %v — knowledge_author 的草稿工具泄漏给了非授权 agent", other, leaked)
		}
	}
}

// TestSeedKnowledgeAuthorToolsAgentsColumn 守住 tools 表里 agents 列的**字面内容**：
// 必须是 ["knowledge_author"]，不能是多绑、漏绑或空数组。
func TestSeedKnowledgeAuthorToolsAgentsColumn(t *testing.T) {
	d := sharedDB(t)

	deleteKnowledgeAuthorToolRows(t, d)
	if err := d.SeedKnowledgeAuthorTools(); err != nil {
		t.Fatalf("SeedKnowledgeAuthorTools: %v", err)
	}

	for _, k := range knowledgeAuthorToolKeys {
		var raw string
		if err := d.QueryRow(`SELECT agents::text FROM tools WHERE key=$1`, k).Scan(&raw); err != nil {
			t.Fatalf("read tools row %q: %v", k, err)
		}
		var agents []string
		if err := json.Unmarshal([]byte(raw), &agents); err != nil {
			t.Fatalf("tools[%q].agents = %q is not a JSON array: %v", k, raw, err)
		}
		if len(agents) != 1 || agents[0] != "knowledge_author" {
			t.Fatalf("tools[%q].agents = %v, want [knowledge_author]", k, agents)
		}
	}
}

// TestSeedKnowledgeAuthorToolsSchema 守住三个工具的入参 schema：必须是 object，
// 且各自声明了约定的必填参数。
func TestSeedKnowledgeAuthorToolsSchema(t *testing.T) {
	d := sharedDB(t)

	deleteKnowledgeAuthorToolRows(t, d)
	if err := d.SeedKnowledgeAuthorTools(); err != nil {
		t.Fatalf("SeedKnowledgeAuthorTools: %v", err)
	}

	for _, k := range knowledgeAuthorToolKeys {
		var raw string
		if err := d.QueryRow(`SELECT schema::text FROM tools WHERE key=$1`, k).Scan(&raw); err != nil {
			t.Fatalf("read tools row %q: %v", k, err)
		}
		var sch struct {
			Type       string                     `json:"type"`
			Properties map[string]json.RawMessage `json:"properties"`
			Required   []string                   `json:"required"`
		}
		if err := json.Unmarshal([]byte(raw), &sch); err != nil {
			t.Fatalf("tools[%q].schema is not a JSON object: %v", k, err)
		}
		if sch.Type != "object" {
			t.Fatalf("tools[%q].schema.type = %q, want object", k, sch.Type)
		}
		for _, p := range knowledgeAuthorToolParams[k] {
			if _, ok := sch.Properties[p]; !ok {
				t.Fatalf("tools[%q].schema.properties is missing %q (have %v)", k, p, sch.Properties)
			}
			required := false
			for _, r := range sch.Required {
				if r == p {
					required = true
					break
				}
			}
			if !required {
				t.Fatalf("tools[%q].schema.required = %v, missing %q", k, sch.Required, p)
			}
		}
	}
}

// TestSeedKnowledgeAuthorToolsIdempotent 守住重复播种不报错、不产生重复行
// （SeedTool 是 ON CONFLICT DO NOTHING）。
func TestSeedKnowledgeAuthorToolsIdempotent(t *testing.T) {
	d := sharedDB(t)

	deleteKnowledgeAuthorToolRows(t, d)
	if err := d.SeedKnowledgeAuthorTools(); err != nil {
		t.Fatalf("first SeedKnowledgeAuthorTools: %v", err)
	}
	if err := d.SeedKnowledgeAuthorTools(); err != nil {
		t.Fatalf("second SeedKnowledgeAuthorTools: %v", err)
	}
	if err := d.SeedKnowledgeAuthorTools(); err != nil {
		t.Fatalf("third SeedKnowledgeAuthorTools: %v", err)
	}

	for _, k := range knowledgeAuthorToolKeys {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM tools WHERE key=$1`, k).Scan(&n); err != nil {
			t.Fatalf("count tools row %q: %v", k, err)
		}
		if n != 1 {
			t.Fatalf("tools[%q] rows = %d, want 1 (重复播种产生了重复行)", k, n)
		}
	}
}

// TestBuiltinSkillVisibilityBindsKnowledgeAuthor 守住「漏洞知识包写作」技能
// 默认对 knowledge_author 可见。
//
// builtinSkillVisibility 的方向是 **技能目录名 → agent 列表**
// （db/db.go 的 map[string][]string），seedBuiltinSkillVisibility 按这个方向
// 逐条 INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)。
func TestBuiltinSkillVisibilityBindsKnowledgeAuthor(t *testing.T) {
	agents, ok := builtinSkillVisibility["vuln-knowledge-authoring"]
	if !ok {
		t.Fatalf("builtinSkillVisibility has no %q entry (have %v)", "vuln-knowledge-authoring", builtinSkillVisibility)
	}
	found := false
	for _, a := range agents {
		if a == "knowledge_author" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("builtinSkillVisibility[%q] = %v, want it to include knowledge_author", "vuln-knowledge-authoring", agents)
	}
}

// TestSeedBuiltinSkillVisibilityPersistsKnowledgeAuthor 守住该条目**真的落库**：
// seedBuiltinSkillVisibility 按 map 的方向插入 (agent_id, skill_name)。
func TestSeedBuiltinSkillVisibilityPersistsKnowledgeAuthor(t *testing.T) {
	d := sharedDB(t)

	// 先删掉既有行，让这条用例真正跑一遍「插入」路径（否则库里残留的行会让
	// 断言假绿）。
	if _, err := d.Exec(`
DELETE FROM agent_skill_visibility v
USING agents a
WHERE v.agent_id = a.id AND v.skill_name='vuln-knowledge-authoring' AND a.key='knowledge_author'`); err != nil {
		t.Fatalf("delete agent_skill_visibility row: %v", err)
	}

	if err := d.seedBuiltinSkillVisibility(); err != nil {
		t.Fatalf("seedBuiltinSkillVisibility: %v", err)
	}

	var n int
	err := d.QueryRow(`
SELECT count(*) FROM agent_skill_visibility v
JOIN agents a ON a.id = v.agent_id
WHERE v.skill_name='vuln-knowledge-authoring' AND a.key='knowledge_author'`).Scan(&n)
	if err != nil {
		t.Fatalf("read agent_skill_visibility: %v", err)
	}
	if n != 1 {
		t.Fatalf("agent_skill_visibility rows for knowledge_author × vuln-knowledge-authoring = %d, want 1", n)
	}
}
