package surface

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// writeFile writes body to path, creating the parent directories first.
func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("建目录失败 %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("写文件失败 %s: %v", path, err)
	}
}

const (
	testCapabilitiesYAML = "version: 1\ncapabilities:\n  - id: c1\n    name: 基线能力\n    scopes: [web]\n"
	testSignalsYAML      = "version: 1\ntechs: []\ncaps: []\n"
	testPlaybookYAML     = "product: alpha\nentries:\n  - entry: alpha-1\n    name: A1\n    surface: web\n"
	testVulnsJSONL       = `{"cve":"CVE-2020-0001","product":"alpha","severity":"high"}` + "\n"
)

// TestLoadLayeredLayout 覆盖新布局：根层基线 + 每产品一个目录。
func TestLoadLayeredLayout(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "signals.yaml"), testSignalsYAML)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载分层布局失败: %v", err)
	}
	if p.Layout != LayoutLayered {
		t.Errorf("布局应为 %q，实际 %q", LayoutLayered, p.Layout)
	}
	if want := []string{"alpha"}; !reflect.DeepEqual(p.Products, want) {
		t.Errorf("产品列表应为 %v，实际 %v", want, p.Products)
	}
	if len(p.Entries) != 1 {
		t.Fatalf("利用面应为 1 个，实际 %d 个", len(p.Entries))
	}
	if p.Entries[0].Product != "alpha" {
		t.Errorf("利用面产品应为 alpha，实际 %q", p.Entries[0].Product)
	}
	if want := filepath.Join("alpha", "playbook.yaml"); p.Entries[0].SourceFile != want {
		t.Errorf("SourceFile 应为 %q，实际 %q", want, p.Entries[0].SourceFile)
	}
	if len(p.Vulns) != 1 {
		t.Fatalf("CVE 应为 1 条，实际 %d 条", len(p.Vulns))
	}
	if p.Vulns[0].CVE != "CVE-2020-0001" {
		t.Errorf("CVE id 错误: %q", p.Vulns[0].CVE)
	}
	if _, ok := p.Capability("c1"); !ok {
		t.Error("根层基线能力 c1 应可查到")
	}
	if len(p.Issues) != 0 {
		t.Errorf("干净的包不应有 issue，实际 %+v", p.Issues)
	}
}

// TestLoadLegacyLayoutStillWorks 覆盖老布局：playbooks/ + vulns/ 子目录，
// 结果必须与改造前一致。
func TestLoadLegacyLayoutStillWorks(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "signals.yaml"), testSignalsYAML)
	writeFile(t, filepath.Join(root, "playbooks", "alpha.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "vulns", "alpha.jsonl"), testVulnsJSONL)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载老布局失败: %v", err)
	}
	if p.Layout != LayoutLegacy {
		t.Errorf("布局应为 %q，实际 %q", LayoutLegacy, p.Layout)
	}
	if len(p.Products) != 0 {
		t.Errorf("老布局不应报告产品列表，实际 %v", p.Products)
	}
	if len(p.Entries) != 1 {
		t.Fatalf("利用面应为 1 个，实际 %d 个", len(p.Entries))
	}
	if p.Entries[0].Entry != "alpha-1" || p.Entries[0].Product != "alpha" {
		t.Errorf("利用面内容错误: %+v", p.Entries[0])
	}
	if p.Entries[0].SourceFile != "alpha.yaml" {
		t.Errorf("老布局 SourceFile 应保持文件名，实际 %q", p.Entries[0].SourceFile)
	}
	if len(p.Vulns) != 1 || p.Vulns[0].CVE != "CVE-2020-0001" {
		t.Fatalf("CVE 加载错误: %+v", p.Vulns)
	}
	if len(p.Issues) != 0 {
		t.Errorf("干净的包不应有 issue，实际 %+v", p.Issues)
	}
}

// TestLoadSkipsDotDirs 覆盖草稿区：. 开头目录一律跳过。
func TestLoadSkipsDotDirs(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)
	writeFile(t, filepath.Join(root, ".drafts", "beta", "playbook.yaml"),
		"product: beta\nentries:\n  - entry: beta-1\n    name: B1\n    surface: web\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if p.Layout != LayoutLayered {
		t.Errorf("布局应为 %q，实际 %q", LayoutLayered, p.Layout)
	}
	if want := []string{"alpha"}; !reflect.DeepEqual(p.Products, want) {
		t.Errorf("产品列表应跳过草稿区，期望 %v，实际 %v", want, p.Products)
	}
	for _, e := range p.Entries {
		if e.Product == "beta" {
			t.Errorf("草稿区的利用面不应被加载: %+v", e)
		}
	}
	if len(p.Entries) != 1 {
		t.Errorf("利用面应只有 alpha 的 1 个，实际 %d 个", len(p.Entries))
	}
}

// TestLoadLayeredMissingBaseline 基线缺失视为空基线，产品包照常可用。
func TestLoadLayeredMissingBaseline(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("基线缺失不应报错: %v", err)
	}
	if p.Layout != LayoutLayered {
		t.Errorf("布局应为 %q，实际 %q", LayoutLayered, p.Layout)
	}
	if len(p.Capabilities) != 0 {
		t.Errorf("基线缺失应视为空基线，实际 %d 条能力", len(p.Capabilities))
	}
	if len(p.Entries) != 1 || len(p.Vulns) != 1 {
		t.Errorf("产品包应照常加载，实际利用面 %d / CVE %d", len(p.Entries), len(p.Vulns))
	}
	if len(p.Issues) != 0 {
		t.Errorf("基线缺失不是产品错误，不应记 issue，实际 %+v", p.Issues)
	}
}

// TestLoadLayeredProductFailureIsolated 一个坏产品只跳过该产品，其余照常加载。
func TestLoadLayeredProductFailureIsolated(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)
	// gamma 目录在，但缺 playbook.yaml：该产品记 issue 并跳过。
	writeFile(t, filepath.Join(root, "gamma", "vulns.jsonl"),
		`{"cve":"CVE-2021-0002","product":"gamma","severity":"low"}`+"\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("坏产品不应打挂全局: %v", err)
	}
	if want := []string{"alpha", "gamma"}; !reflect.DeepEqual(p.Products, want) {
		t.Errorf("产品列表应为 %v，实际 %v", want, p.Products)
	}
	if len(p.Entries) != 1 || p.Entries[0].Product != "alpha" {
		t.Errorf("alpha 应照常加载，实际 %+v", p.Entries)
	}
	if len(p.Vulns) != 1 {
		t.Errorf("缺 playbook 的产品应整体跳过（含其 CVE），实际 %d 条 CVE", len(p.Vulns))
	}
	if len(p.Issues) != 1 {
		t.Fatalf("应记 1 条 issue，实际 %d 条: %+v", len(p.Issues), p.Issues)
	}
	if p.Issues[0].Product != "gamma" || p.Issues[0].Kind != IssueProductLoadFailed {
		t.Errorf("issue 应指向 gamma 的 %q，实际 %+v", IssueProductLoadFailed, p.Issues[0])
	}
	if p.Issues[0].Message == "" {
		t.Error("issue 应带错误信息")
	}
}
