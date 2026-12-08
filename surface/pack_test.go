package surface

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// entrySourcesPlaybookYAML 是一份最小的分层布局 playbook：alpha-1 带两条
// 结构化证据来源，alpha-2 故意不带 sources。
//
// 注意 references 与 sources 并存：references 是自由文本引用，sources 是可机检
// 的结构化证据（必须带 url 与检索日期），两者语义不同，不能互相顶替。
const entrySourcesPlaybookYAML = `product: alpha
entries:
  - entry: alpha-1
    name: A1
    surface: web
    references:
      - "自由文本引用，不参与机检"
    sources:
      - url: "https://example.com/advisory"
        fetched_at: "2026-01-15"
        kind: vendor_advisory
        verified: true
      - url: "https://example.com/blog"
        fetched_at: "2026-02-01"
        kind: blog
        verified: false
  - entry: alpha-2
    name: A2
    surface: web
`

// TestEntrySourcesParsed 证明 loadPlaybooks 用的 yaml.Unmarshal 真的把
// playbook 里的 sources 解析进 Entry.Sources：字段值与 YAML 字面量一致，
// fetched_at 保持字符串原样（不被转成 time.Time）。
func TestEntrySourcesParsed(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), entrySourcesPlaybookYAML)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(p.Entries) != 2 {
		t.Fatalf("利用面应为 2 个，实际 %d 个", len(p.Entries))
	}

	e, ok := p.EntryByID("alpha-1")
	if !ok {
		t.Fatalf("找不到利用面 alpha-1: %+v", p.Entries)
	}
	if len(e.Sources) != 2 {
		t.Fatalf("Sources 应为 2 条，实际 %d 条: %+v", len(e.Sources), e.Sources)
	}

	first := e.Sources[0]
	if first.URL != "https://example.com/advisory" {
		t.Errorf("第 1 条 URL 错误: %q", first.URL)
	}
	if first.FetchedAt != "2026-01-15" {
		t.Errorf("第 1 条 FetchedAt 错误: %q", first.FetchedAt)
	}
	if first.Kind != "vendor_advisory" {
		t.Errorf("第 1 条 Kind 错误: %q", first.Kind)
	}
	if !first.Verified {
		t.Errorf("第 1 条 Verified 应为 true")
	}

	second := e.Sources[1]
	if second.URL != "https://example.com/blog" {
		t.Errorf("第 2 条 URL 错误: %q", second.URL)
	}
	if second.FetchedAt != "2026-02-01" {
		t.Errorf("第 2 条 FetchedAt 错误: %q", second.FetchedAt)
	}
	if second.Kind != "blog" {
		t.Errorf("第 2 条 Kind 错误: %q", second.Kind)
	}
	if second.Verified {
		t.Errorf("第 2 条 Verified 应为 false")
	}

	// references 是自由文本，不该被 sources 顶替或合并掉。
	if len(e.References) != 1 || e.References[0] != "自由文本引用，不参与机检" {
		t.Errorf("References 应保持原样，实际 %+v", e.References)
	}

	// json tag 也要能落到 "sources" 上（Entry 会经 API 出网）。
	raw, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("序列化失败: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("反序列化失败: %v", err)
	}
	list, ok := decoded["sources"].([]any)
	if !ok {
		t.Fatalf("JSON 里应存在 sources 数组，实际 %s", string(raw))
	}
	if len(list) != 2 {
		t.Errorf("JSON 里 sources 应为 2 条，实际 %d 条", len(list))
	}
}

// TestEntrySourcesOmittedIsEmpty 证明 entry 不写 sources 时不会报错，
// Sources 为空（nil 或空切片）。
func TestEntrySourcesOmittedIsEmpty(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), entrySourcesPlaybookYAML)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	e, ok := p.EntryByID("alpha-2")
	if !ok {
		t.Fatalf("找不到利用面 alpha-2: %+v", p.Entries)
	}
	if len(e.Sources) != 0 {
		t.Errorf("没写 sources 的 entry，Sources 应为空，实际 %+v", e.Sources)
	}
}
