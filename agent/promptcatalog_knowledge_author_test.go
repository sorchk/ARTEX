package agent

import (
	"strings"
	"testing"
)

// 漏洞知识包 Task 9：knowledge_author 的提示词种子必须存在，并覆盖任务书列的
// 7 个要点。提示词是「无 Bash」写作流程的唯一载体——服务端把 Bash/交互式
// shell 从该 agent 的工具集里剔除之后，模型只能靠这段文字知道该怎么落盘、
// 怎么写证据、怎么收尾。
//
// 断言用「关键片段」而不是整段文案：文案会演进，但这些要点一旦消失，
// knowledge_author 就会退化成「瞎写草稿」。

// TestKnowledgeAuthorPromptSeedExists 守住种子条目存在（漏了这条，整个 agent
// 会落到 DefaultAssistantPrompt 的通用兜底上）。
func TestKnowledgeAuthorPromptSeedExists(t *testing.T) {
	seeds := BuiltinPromptSeeds()
	p, ok := seeds["knowledge_author"]
	if !ok {
		t.Fatalf("BuiltinPromptSeeds has no knowledge_author entry (have %v)", keysOf(seeds))
	}
	if strings.TrimSpace(p) == "" {
		t.Fatal("BuiltinPromptSeeds[knowledge_author] is empty")
	}
}

// TestKnowledgeAuthorPromptSeedMentionsNoBashAndSources 守住任务书的 7 个要点：
// 无 Bash、三件工具、sources 证据字段、CVE 不得编造、草稿路径与文件白名单、
// 服务端校验接口。
func TestKnowledgeAuthorPromptSeedMentionsNoBashAndSources(t *testing.T) {
	p, ok := BuiltinPromptSeeds()["knowledge_author"]
	if !ok {
		t.Fatal("BuiltinPromptSeeds has no knowledge_author entry")
	}

	// 要点 2：没有 Bash、不能执行命令。
	for _, frag := range []string{"Bash", "不能执行"} {
		if !strings.Contains(p, frag) {
			t.Errorf("knowledge_author prompt misses %q — 必须明确写出「你没有 Bash，不能执行任何命令」", frag)
		}
	}
	// 要点 3：三个工具各自的用途。
	for _, frag := range []string{"knowledge_pack_read", "knowledge_draft_write", "knowledge_draft_list"} {
		if !strings.Contains(p, frag) {
			t.Errorf("knowledge_author prompt misses tool %q", frag)
		}
	}
	// 要点 4：sources 证据字段（url / fetched_at / kind 取值 / verified）。
	for _, frag := range []string{"sources", "url", "fetched_at", "kind", "verified",
		"vendor_advisory", "cve_db", "blog", "poc_repo"} {
		if !strings.Contains(p, frag) {
			t.Errorf("knowledge_author prompt misses sources field %q", frag)
		}
	}
	// 要点 5：CVE 编号必须核对、不得编造。
	for _, frag := range []string{"CVE", "编造"} {
		if !strings.Contains(p, frag) {
			t.Errorf("knowledge_author prompt misses %q — 必须写明「引用 CVE 必须核对编号，不得编造」", frag)
		}
	}
	// 要点 6：草稿目录与文件白名单。
	for _, frag := range []string{".drafts", "playbook.yaml", "vulns.jsonl", "capabilities.yaml", "signals.yaml"} {
		if !strings.Contains(p, frag) {
			t.Errorf("knowledge_author prompt misses draft constraint %q", frag)
		}
	}
	// 要点 7：写完请求服务端校验，且必须零 error。
	if !strings.Contains(p, "/api/knowledge/drafts/") {
		t.Error("knowledge_author prompt misses the validate endpoint /api/knowledge/drafts/{id}/validate")
	}
	if !strings.Contains(p, "validate") {
		t.Error("knowledge_author prompt misses the validate action")
	}
	if !strings.Contains(p, "error") {
		t.Error("knowledge_author prompt misses the「零 error 才算完成」要求")
	}
}

// TestKnowledgeAuthorPromptSeedIsConcise 守住提示词是「可读的规约」而不是
// 长篇 essay：其它内置 agent 的默认提示词都在这个量级上下。
func TestKnowledgeAuthorPromptSeedIsConcise(t *testing.T) {
	p := BuiltinPromptSeeds()["knowledge_author"]
	if len(p) > 4000 {
		t.Fatalf("knowledge_author prompt length = %d chars, want <= 4000 (别写成 essay)", len(p))
	}
	if len(p) < 200 {
		t.Fatalf("knowledge_author prompt length = %d chars, want >= 200 (覆盖不了 7 个要点)", len(p))
	}
}

// keysOf 返回种子表的键，便于失败信息里显示现状。
func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
