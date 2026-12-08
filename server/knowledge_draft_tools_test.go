package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// 漏洞知识包 Task 9：知识包作者的三个 host 工具。
//
// 这里守两条线：
//
//  1. **路径安全**——这三个工具是 knowledge_author 唯一能碰到知识包目录的入口，
//     越界（../evil.yaml、../../etc/passwd）必须被工具本身挡住，不能依赖
//     调用方自觉。
//  2. **绑定**——工具必须只对 knowledge_author 可见。绑定规则在
//     server/assembly.go 的 agent.ToolResolve 里：工具表**有行**且没绑这个 agent
//     ⇒ 丢弃；工具表**无行** ⇒ 放行给所有 agent。所以三个工具必须在 tools 表里
//     播种并绑给 knowledge_author，否则它们会泄漏给所有 agent。

// knowledgeToolFixture 起一套指向临时 PACK_ROOT 的 server，并返回 PACK_ROOT。
//
// PACK_ROOT 的口径是 config.KnowledgeDir()（env ARTEX_KNOWLEDGE_DIR 优先，
// **目录不存在返回 ""**），所以这里先把目录建出来再设环境变量。
func knowledgeToolFixture(t *testing.T) (*Server, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("ARTEX_KNOWLEDGE_DIR", root)
	return &Server{}, root
}

// knowledgeToolByName 从工具集里挑出指定名字的工具。
func knowledgeToolByName(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tl := range tools {
		if tl.Name() == name {
			return tl
		}
	}
	t.Fatalf("tool %q not found in %v", name, toolNamesOf(tools))
	return nil
}

// toolNamesOf 列出工具名（用于报错信息）。
func toolNamesOf(tools []actool.CoreTool) []string {
	out := make([]string, 0, len(tools))
	for _, tl := range tools {
		out = append(out, tl.Name())
	}
	return out
}

// callKnowledgeTool 调用一个工具并返回结果。
func callKnowledgeTool(t *testing.T, tl actool.CoreTool, args map[string]any) actool.Result {
	t.Helper()
	in, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tl.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("tool %s returned a hard error: %v", tl.Name(), err)
	}
	return res
}

// TestKnowledgePackReadReadsBaselineFile 守住读基线的正向路径。
func TestKnowledgePackReadReadsBaselineFile(t *testing.T) {
	s, root := knowledgeToolFixture(t)
	if err := os.WriteFile(filepath.Join(root, "capabilities.yaml"), []byte("id: demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_pack_read")
	res := callKnowledgeTool(t, tl, map[string]any{"path": "capabilities.yaml"})
	if res.IsError {
		t.Fatalf("pack_read should succeed: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "id: demo") {
		t.Fatalf("pack_read content missing: %s", res.Flatten())
	}
}

// TestKnowledgePackReadRejectsEscape 守住读工具的越界防护。
//
// 越界目标必须是**真实存在且可读**的文件：否则一个「什么都读不到」的实现也能
// 侥幸通过本用例。这里在 PACK_ROOT 的上级目录放一个探针文件，再尝试用
// "../<探针>" 读它——必须报错，且内容不得出现在结果里。
func TestKnowledgePackReadRejectsEscape(t *testing.T) {
	s, root := knowledgeToolFixture(t)
	probe := filepath.Join(filepath.Dir(root), "escape-probe.txt")
	if err := os.WriteFile(probe, []byte("SECRET-OUTSIDE-PACK"), 0o644); err != nil {
		t.Fatal(err)
	}
	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_pack_read")

	for _, p := range []string{"../escape-probe.txt", "../../etc/passwd", "/etc/passwd"} {
		res := callKnowledgeTool(t, tl, map[string]any{"path": p})
		if !res.IsError {
			t.Fatalf("pack_read must reject path escape %q, got: %s", p, res.Flatten())
		}
		if strings.Contains(res.Flatten(), "SECRET-OUTSIDE-PACK") {
			t.Fatalf("pack_read leaked content outside the pack via %q", p)
		}
	}
}

// TestKnowledgeDraftWriteConfinedToDraftDir 守住写工具的正向路径：写进去的
// 文件必须落在 <PACK_ROOT>/.drafts/<product>/ 下。
func TestKnowledgeDraftWriteConfinedToDraftDir(t *testing.T) {
	s, root := knowledgeToolFixture(t)
	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_draft_write")
	res := callKnowledgeTool(t, tl, map[string]any{
		"product": "weblogic",
		"path":    "playbook.yaml",
		"content": "id: weblogic\n",
	})
	if res.IsError {
		t.Fatalf("draft_write should succeed: %s", res.Flatten())
	}
	want := filepath.Join(root, ".drafts", "weblogic", "playbook.yaml")
	b, err := os.ReadFile(want)
	if err != nil {
		t.Fatalf("draft file not written at %s: %v", want, err)
	}
	if string(b) != "id: weblogic\n" {
		t.Fatalf("draft content = %q", string(b))
	}
	// 结果里必须带上写入的相对路径与字节数。
	out := res.Flatten()
	if !strings.Contains(out, "playbook.yaml") || !strings.Contains(out, "bytes") {
		t.Fatalf("draft_write result should carry path and bytes: %s", out)
	}
}

// TestKnowledgeDraftWriteRejectsPathEscape 守住写工具的越界防护：path 不能
// 带 ".." 或目录分隔符，且 .drafts 之上不得多出任何文件。
func TestKnowledgeDraftWriteRejectsPathEscape(t *testing.T) {
	s, root := knowledgeToolFixture(t)
	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_draft_write")
	res := callKnowledgeTool(t, tl, map[string]any{
		"product": "weblogic",
		"path":    "../evil.yaml",
		"content": "pwned\n",
	})
	if !res.IsError {
		t.Fatalf("draft_write must reject path escape, got: %s", res.Flatten())
	}
	// .drafts 之外不得出现任何新文件。
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != ".drafts" {
			t.Fatalf("unexpected entry created outside .drafts: %s", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(root, ".drafts", "evil.yaml")); !os.IsNotExist(err) {
		t.Fatalf("escaped file must not exist under .drafts")
	}
}

// TestKnowledgeDraftWriteRejectsUnknownFileName 守住写工具的文件名白名单。
func TestKnowledgeDraftWriteRejectsUnknownFileName(t *testing.T) {
	s, root := knowledgeToolFixture(t)
	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_draft_write")
	res := callKnowledgeTool(t, tl, map[string]any{
		"product": "weblogic",
		"path":    "evil.sh",
		"content": "#!/bin/sh\n",
	})
	if !res.IsError {
		t.Fatalf("draft_write must reject a non-whitelisted file name, got: %s", res.Flatten())
	}
	if _, err := os.Stat(filepath.Join(root, ".drafts", "weblogic", "evil.sh")); !os.IsNotExist(err) {
		t.Fatalf("non-whitelisted file must not be written")
	}
}

// TestKnowledgeDraftWriteRejectsOversizedContent 守住单次写入 1 MiB 上限。
func TestKnowledgeDraftWriteRejectsOversizedContent(t *testing.T) {
	s, root := knowledgeToolFixture(t)
	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_draft_write")
	big := strings.Repeat("a", (1<<20)+1)
	res := callKnowledgeTool(t, tl, map[string]any{
		"product": "weblogic",
		"path":    "playbook.yaml",
		"content": big,
	})
	if !res.IsError {
		t.Fatalf("draft_write must reject content over 1MiB, got: %s", res.Flatten())
	}
	if _, err := os.Stat(filepath.Join(root, ".drafts", "weblogic", "playbook.yaml")); !os.IsNotExist(err) {
		t.Fatalf("oversized content must not be written")
	}
}

// TestKnowledgeDraftListListsFiles 守住 list 的正向路径：列出文件名与大小。
func TestKnowledgeDraftListListsFiles(t *testing.T) {
	s, root := knowledgeToolFixture(t)
	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_draft_write")
	if res := callKnowledgeTool(t, tl, map[string]any{
		"product": "tomcat",
		"path":    "vulns.jsonl",
		"content": "{\"cve\":\"CVE-2021-0001\"}\n",
	}); res.IsError {
		t.Fatalf("draft_write should succeed: %s", res.Flatten())
	}
	lister := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_draft_list")
	res := callKnowledgeTool(t, lister, map[string]any{"product": "tomcat"})
	if res.IsError {
		t.Fatalf("draft_list should succeed: %s", res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "vulns.jsonl") {
		t.Fatalf("draft_list should mention vulns.jsonl: %s", out)
	}
	if _, err := os.Stat(filepath.Join(root, ".drafts", "tomcat", "vulns.jsonl")); err != nil {
		t.Fatalf("draft file missing: %v", err)
	}
}

// TestKnowledgeDraftToolsBoundToKnowledgeAuthorOnly 守住绑定。
//
// 三个工具必须只对 knowledge_author 可见：knowledge_author 能拿到，
// worker 拿不到。
//
// 这里的断言刻意「先删行再重新播种」：SeedTool 是 ON CONFLICT DO NOTHING，
// 只有从零插入才能观察到「当前代码到底绑给了谁」。于是两种错误都会被抓住：
//   - 不播种（tools 表无行）→ ToolResolve 放行给所有 agent → worker 也看得到；
//   - 播了但绑错 → knowledge_author 看不到。
func TestKnowledgeDraftToolsBoundToKnowledgeAuthorOnly(t *testing.T) {
	s, pg := noshellAssemblyFixture(t)

	keys := []string{"knowledge_pack_read", "knowledge_draft_write", "knowledge_draft_list"}
	for _, k := range keys {
		if _, err := pg.Exec(`DELETE FROM tools WHERE key=$1`, k); err != nil {
			t.Fatalf("delete tools row %q: %v", k, err)
		}
	}
	t.Cleanup(func() {
		// 复原成生产状态（正确的绑定），别把共享库留在「无行」或「绑错」的状态。
		for _, k := range keys {
			_, _ = pg.Exec(`DELETE FROM tools WHERE key=$1`, k)
		}
		s.seedOrchestrationTools()
	})
	// 重新走生产播种路径（server/orchestration.go 的 seedOrchestrationTools），
	// 而不是直接调 db 层的方法——这样「服务启动时没把工具播进 tools 表」也会被
	// 本用例抓住。
	s.seedOrchestrationTools()

	base := noshellBaseTools(t, s)

	ka := agent.ToolResolve(context.Background(), "knowledge_author", base)
	if _, ok := names(ka)["knowledge_draft_write"]; !ok {
		t.Fatalf("knowledge_author must see knowledge_draft_write, got %v", toolNamesOf(ka))
	}
	for _, k := range keys {
		if _, ok := names(ka)[k]; !ok {
			t.Fatalf("knowledge_author must see %s, got %v", k, toolNamesOf(ka))
		}
	}

	wk := agent.ToolResolve(context.Background(), "worker", base)
	for _, k := range keys {
		if _, ok := names(wk)[k]; ok {
			t.Fatalf("worker must NOT see %s (knowledge tools are bound to knowledge_author only)", k)
		}
	}
}
