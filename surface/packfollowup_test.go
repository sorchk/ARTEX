package surface

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// rr-final 复审的两个跟进项（N3/N6）的回归测试。

// TestOverrideMalformedMessageSaysPackStillLoads 守住 N6：override_malformed
// 这一类问题**不会**让产品包整体作废（不是 fatal），包照常加载。消息里必须
// 把这句写明——否则用户在页面上看到「标红」就以为整包没了。
func TestOverrideMalformedMessageSaysPackStillLoads(t *testing.T) {
	root := baseSignalPack(t)
	writeSignalProducts(t, root, "alpha")
	writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), `version: 1
capabilities:
  - name: 没有 id 的条目
    scopes: [web]
  - id: t.dup
    name: 第一次
  - id: t.dup
    name: 第二次
  - id: BadId
    name: 形状非法
`)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	seen := 0
	for _, is := range p.Issues {
		if is.Kind != IssueOverrideMalformed {
			continue
		}
		seen++
		if !strings.Contains(is.Message, "产品包仍会加载") {
			t.Errorf("%s 的消息要写明「产品包仍会加载」: %q", is.Ref, is.Message)
		}
	}
	if seen == 0 {
		t.Fatalf("应当有 override_malformed issue，实际一条都没有: %+v", p.Issues)
	}
	// 顺带钉住：这类问题确实不是 fatal，产品照样加载。
	if len(p.skippedProducts()) != 0 {
		t.Errorf("override_malformed 不该让产品作废，实际跳过 %v", p.skippedProducts())
	}
	if _, ok := p.ProductCapabilities["alpha"]; !ok {
		t.Error("alpha 的词表应照常加载")
	}
}

// TestLoadAlwaysFillsSkippedProducts 守住 N3：「被作废的产品集合」由 surface
// 统一给出（Pack.SkippedProducts），两种布局都填。这样调用方不必再从 issue
// 反推一份（同一个概念两处定义，迟早分家）。
func TestLoadAlwaysFillsSkippedProducts(t *testing.T) {
	// 分层布局：一个坏产品（缺 playbook.yaml）被整体作废。
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)
	writeFile(t, filepath.Join(root, "gamma", "vulns.jsonl"),
		`{"cve":"CVE-2021-0002","product":"gamma","severity":"low"}`+"\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("坏产品不应打挂全局: %v", err)
	}
	if want := []string{"gamma"}; !reflect.DeepEqual(p.SkippedProducts, want) {
		t.Fatalf("分层布局的 SkippedProducts 应为 %v，实际 %v", want, p.SkippedProducts)
	}

	// 老布局：没有产品被作废 ⇒ 空集合（不是 nil 之外的东西，也不该反推）。
	legacy := t.TempDir()
	writeFile(t, filepath.Join(legacy, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(legacy, "signals.yaml"), testSignalsYAML)
	writeFile(t, filepath.Join(legacy, "playbooks", "alpha.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(legacy, "vulns", "alpha.jsonl"), testVulnsJSONL)
	if lp, err := Load(legacy); err != nil {
		t.Fatalf("老布局加载失败: %v", err)
	} else {
		if len(lp.SkippedProducts) != 0 {
			t.Errorf("老布局没有作废产品，SkippedProducts 应为空，实际 %v", lp.SkippedProducts)
		}
	}
}
