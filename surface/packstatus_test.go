package surface

import (
	"path/filepath"
	"reflect"
	"testing"
)

// 产品知识包的启用 / 停用开关（<产品>/status.yaml）。
//
// 这里守住的是 PLAN-C 的核心口径：
//   - 停用的产品**不加载**：利用面、CVE、tech 规则一条都不进包；
//   - 停用的产品**不在** Products（那边是"真的加载了"），但**在** DisabledProducts
//     （页面要显示「已停用」，还要能点回来）；
//   - 停用不是坏包：它不进 SkippedProducts，也不记致命 issue（页面不标红）；
//   - 状态读不出来 ⇒ fail-safe 按停用处理，并说出一条 product_status_invalid。

// statusPack 写一个两产品的分层包：alpha 与 beta，各自带利用面与 CVE。
func statusPack(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "signals.yaml"), testSignalsYAML)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)
	writeFile(t, filepath.Join(root, "beta", "playbook.yaml"),
		"product: beta\nentries:\n  - entry: beta-1\n    name: B1\n    surface: web\n")
	writeFile(t, filepath.Join(root, "beta", "vulns.jsonl"),
		`{"cve":"CVE-2020-0002","product":"beta","severity":"low"}`+"\n")
	return root
}

// disableProduct 给产品写一个停用状态文件。
func disableProduct(t *testing.T, root, product string) {
	t.Helper()
	writeFile(t, filepath.Join(root, product, ProductStatusFileName), "status: disabled\n")
}

// TestDisabledProductIsNotLoaded 守住 G2：停用的产品不参与加载。
func TestDisabledProductIsNotLoaded(t *testing.T) {
	root := statusPack(t)
	disableProduct(t, root, "alpha")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if want := []string{"beta"}; !reflect.DeepEqual(p.Products, want) {
		t.Fatalf("已加载产品列表应为 %v，实际 %v（停用的产品不许留在 Products 里）", want, p.Products)
	}
	if want := []string{"alpha"}; !reflect.DeepEqual(p.DisabledProducts, want) {
		t.Fatalf("停用产品列表应为 %v，实际 %v", want, p.DisabledProducts)
	}
	if !p.ProductDisabled("alpha") {
		t.Error("ProductDisabled(\"alpha\") 应为 true")
	}
	if p.ProductDisabled("beta") {
		t.Error("ProductDisabled(\"beta\") 应为 false")
	}
	for _, e := range p.Entries {
		if e.Product == "alpha" {
			t.Fatalf("停用产品的利用面不许进包，实际 %+v", e)
		}
	}
	for _, v := range p.Vulns {
		if v.Product == "alpha" {
			t.Fatalf("停用产品的 CVE 不许进包，实际 %+v", v)
		}
	}
	// 停用不是坏包：页面不该标红。
	if len(p.SkippedProducts) != 0 {
		t.Errorf("停用不该进作废集合，实际 %v", p.SkippedProducts)
	}
	if len(p.Issues) != 0 {
		t.Errorf("正常的停用不该记 issue，实际 %+v", p.Issues)
	}
}

// TestDisabledProductGrantsNothing 守住 G2 的 tech 部分：停用的产品既不被
// 指纹，也不授能力（根层 signals.yaml 的 tech 按 product 字段归属）。
//
// 只撤利用面与 CVE 而留着 tech，等于停用只停了一半。
func TestDisabledProductGrantsNothing(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "signals.yaml"), `version: 1
techs:
  - product: alpha
    name_patterns: ["Alpha Server"]
    version_patterns: ["Alpha/([0-9.]+)"]
    grants:
      - cap: t.c1
caps: []
`)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)
	disableProduct(t, root, "alpha")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(p.Techs) != 0 {
		t.Fatalf("停用产品的 tech 规则不许进包，实际 %+v", p.Techs)
	}
	fact := Fact{ID: 1, Summary: "Alpha Server Alpha/1.2.3 running", Confidence: ConfidenceObserved}
	if ev := p.ExtractVersions(fact); len(ev) != 0 {
		t.Fatalf("停用产品不该再被指纹，实际 %+v", ev)
	}
	if p.ProductMatch("alpha", fact.Summary) {
		t.Fatal("停用产品不该再被 tech 匹配")
	}
}

// TestDisabledProductOverridesNotApplied 守住 G2 的词表部分：停用产品的
// capabilities.yaml / signals.yaml 覆盖也不该进全局表。
func TestDisabledProductOverridesNotApplied(t *testing.T) {
	root := statusPack(t)
	writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), overrideC1("alpha 版 t.c1", true))
	disableProduct(t, root, "alpha")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if _, ok := p.ProductCapabilities["alpha"]; ok {
		t.Fatalf("停用产品的能力覆盖不许进包，实际 %+v", p.ProductCapabilities["alpha"])
	}
	for id, products := range p.Overridden {
		for _, product := range products {
			if product == "alpha" {
				t.Fatalf("停用产品不许出现在覆盖表 %q 里，实际 %v", id, products)
			}
		}
	}
}

// TestInvalidStatusTreatedAsDisabled 守住 fail-safe：状态读不出来就按停用处理，
// 但不许静默——要记一条 product_status_invalid（非致命，页面不标红）。
func TestInvalidStatusTreatedAsDisabled(t *testing.T) {
	cases := map[string]string{
		"坏 YAML":   "status: [disabled\n",
		"缺 status": "# 只有注释\n",
		"值认不出来":    "status: enabled\n",
		"空文件":      "",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			root := statusPack(t)
			writeFile(t, filepath.Join(root, "alpha", ProductStatusFileName), body)

			p, err := Load(root)
			if err != nil {
				t.Fatalf("加载失败: %v", err)
			}
			if !p.ProductDisabled("alpha") {
				t.Fatal("读不出状态的产品必须按停用处理（fail-safe）")
			}
			issues := issuesOfKind(p, IssueProductStatusInvalid)
			if len(issues) != 1 {
				t.Fatalf("应记一条 %s issue，实际 %+v", IssueProductStatusInvalid, p.Issues)
			}
			if issues[0].Product != "alpha" {
				t.Errorf("issue 应指向 alpha，实际 %q", issues[0].Product)
			}
			// 停用不是坏包：不进作废集合。
			if len(p.SkippedProducts) != 0 {
				t.Errorf("停用不该进作废集合，实际 %v", p.SkippedProducts)
			}
		})
	}
}

// TestEnabledStatusFileIsNotAThing 守住口径：status.yaml 只认 disabled，
// 所以"写个 status: enabled 想表达启用"是不行的——启用 = 没有这个文件。
func TestEnabledStatusFileIsNotAThing(t *testing.T) {
	root := statusPack(t)
	writeFile(t, filepath.Join(root, "beta", ProductStatusFileName), "status: enabled\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if !p.ProductDisabled("beta") {
		t.Fatal("status: enabled 不被识别 ⇒ 按停用处理")
	}
}

// TestLegacyLayoutHasNoDisabledProducts 守住老布局：老布局没有产品目录，
// 也就没有停用概念——DisabledProducts 恒空。
func TestLegacyLayoutHasNoDisabledProducts(t *testing.T) {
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
		t.Fatalf("布局应为 %q，实际 %q", LayoutLegacy, p.Layout)
	}
	if len(p.DisabledProducts) != 0 {
		t.Errorf("老布局没有停用产品，实际 %v", p.DisabledProducts)
	}
	if p.ProductDisabled("alpha") {
		t.Error("老布局不该有停用产品")
	}
}
