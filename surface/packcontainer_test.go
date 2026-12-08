package surface

import (
	"path/filepath"
	"reflect"
	"testing"
)

// 分层布局把包根的每一个非 "." 开头一级目录都当产品。知识包里除了产品目录，
// 还会有一堆不是产品的容器目录：测试目录（tests/）、示例目录（examples/）、
// Python 字节码目录（__pycache__/），以及老布局留下的 playbooks/ 与 vulns/。
//
// 这些目录一旦被当成产品，playbook.yaml 读不到 → 记一条 product_load_failed
// → 整个知识包在页面上标红。config.KnowledgeDir() 默认就指向仓库里这个包，
// 所以这不是假想问题，而是真实加载路径上的问题。
//
// 白名单必须精准：只跳过确知不是产品的目录名，别的名字仍按产品处理，缺
// playbook.yaml 照样报 product_load_failed（「只认含 playbook.yaml 的目录」
// 那种做法会把「产品目录丢了 playbook.yaml」从标红变成静默丢包，设计上
// 明确要避免）。

// TestLoadLayeredIgnoresContainerDirs 包根的非产品容器目录不得被当成产品。
func TestLoadLayeredIgnoresContainerDirs(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)
	// 非产品容器目录：测试、示例、Python 字节码、老布局的两个容器。
	writeFile(t, filepath.Join(root, "tests", "test_x.py"), "import unittest\n")
	writeFile(t, filepath.Join(root, "examples", "walkthrough.md"), "# 示例\n")
	writeFile(t, filepath.Join(root, "__pycache__", "x.cpython-311.pyc"), "bytecode")
	writeFile(t, filepath.Join(root, "playbooks", "legacy.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "vulns", "legacy.jsonl"), testVulnsJSONL)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if p.Layout != LayoutLayered {
		t.Fatalf("布局应为 %q，实际 %q", LayoutLayered, p.Layout)
	}
	if want := []string{"alpha"}; !reflect.DeepEqual(p.Products, want) {
		t.Errorf("产品列表应只有 alpha（容器目录不算产品），期望 %v，实际 %v", want, p.Products)
	}
	if len(p.Issues) != 0 {
		t.Errorf("容器目录不该产生 issue，实际 %+v", p.Issues)
	}
	if len(p.Entries) != 1 || len(p.Vulns) != 1 {
		t.Errorf("产品内容应照常加载，实际利用面 %d / CVE %d", len(p.Entries), len(p.Vulns))
	}
}

// TestLoadLayeredStillFlagsNonContainerDir 白名单不能放宽过头：一个不在白名单
// 里、又缺 playbook.yaml 的目录仍然要报 product_load_failed。
func TestLoadLayeredStillFlagsNonContainerDir(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)
	writeFile(t, filepath.Join(root, "weird", "vulns.jsonl"), testVulnsJSONL)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(p.Issues) != 1 {
		t.Fatalf("weird 不是容器目录，缺 playbook.yaml 应记 1 条 issue，实际 %d 条: %+v", len(p.Issues), p.Issues)
	}
	if p.Issues[0].Product != "weird" || p.Issues[0].Kind != IssueProductLoadFailed {
		t.Errorf("issue 应指向 weird 的 %q，实际 %+v", IssueProductLoadFailed, p.Issues[0])
	}
}
