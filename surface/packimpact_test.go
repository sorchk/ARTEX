package surface

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// 阶段 3 的测试都从磁盘上的分层包出发：影响面要看的是「加载完之后」的引用关系，
// 手工拼 Pack 反而绕过了真正要验证的接线（loadLayered → applyProductVocabularies
// → 摘掉被跳过的包）。

// baseImpactPack 写一个分层包的根层基线：只有能力 t.c1，信号表为空。
func baseImpactPack(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"),
		"version: 1\ncapabilities:\n  - id: t.c1\n    name: 基线能力\n    scopes: [web]\n")
	writeFile(t, filepath.Join(root, "signals.yaml"), "version: 1\ntechs: []\ncaps: []\n")
	return root
}

// writeImpactProduct 写一个产品目录：playbook.yaml（requires 为空表示没有前置）
// 与一条 CVE。Vuln.Product 与 Entry.Product 必须对得上，跳过语义靠它们摘包。
func writeImpactProduct(t *testing.T, root, product, requires string) {
	t.Helper()
	writeFile(t, filepath.Join(root, product, "playbook.yaml"),
		"product: "+product+"\nentries:\n  - entry: "+product+"-1\n    name: "+product+" 的利用面\n    surface: web\n"+requires)
	writeFile(t, filepath.Join(root, product, "vulns.jsonl"),
		`{"cve":"CVE-2020-0001","product":"`+product+`"}`+"\n")
}

// requiresAllOf 生成一个 all_of 前置，引用单个能力。
func requiresAllOf(capID string) string {
	return "    requires:\n      all_of:\n        - {cap: " + capID + ", scope: web}\n"
}

// overrideC1 生成一份覆盖基线能力 t.c1 的文件；name 决定它与基线不同，从而
// 构成一次真正的覆盖。ack=true 时覆盖头显式背书跨产品影响。
func overrideC1(name string, ack bool) string {
	head := "version: 1\noverrides:\n  - id: t.c1\n    reason: 产品需要调整 t.c1 的口径\n"
	if ack {
		head += "    allow_cross_product: true\n"
	}
	return head + "capabilities:\n  - id: t.c1\n    name: " + name + "\n    scopes: [web, db]\n"
}

// issuesOfKind 摘出某一类 issue，便于断言条数与内容。
func issuesOfKind(p *Pack, kind string) []PackIssue {
	var out []PackIssue
	for _, is := range p.Issues {
		if is.Kind == kind {
			out = append(out, is)
		}
	}
	return out
}

// entriesOf 返回包里剩下的利用面的产品名（升序由 pack 顺序保证）。
func entryProducts(p *Pack) []string {
	out := make([]string, 0, len(p.Entries))
	for _, e := range p.Entries {
		out = append(out, e.Product)
	}
	return out
}

// TestCrossProductOverrideConflict 覆盖跨产品内容冲突：两个产品以不同内容
// 覆盖同一个基线能力，谁生效都是拍脑袋，因此两边都跳过、各留一条
// override_cross_product；没有覆盖文件的 gamma 照常加载。
func TestCrossProductOverrideConflict(t *testing.T) {
	root := baseImpactPack(t)
	for _, product := range []string{"alpha", "beta", "gamma"} {
		writeImpactProduct(t, root, product, "")
	}
	writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), overrideC1("alpha 版 t.c1", true))
	writeFile(t, filepath.Join(root, "beta", "capabilities.yaml"), overrideC1("beta 版 t.c1", true))

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	skipped := p.skippedProducts()
	if !skipped["alpha"] || !skipped["beta"] {
		t.Errorf("冲突双方都应被跳过，实际 %v", skipped)
	}
	if skipped["gamma"] {
		t.Errorf("没有覆盖文件的产品不应被跳过，实际 %v", skipped)
	}

	conflicts := issuesOfKind(p, IssueOverrideCrossProduct)
	if len(conflicts) != 2 {
		t.Fatalf("应有 2 条 override_cross_product，实际 %d 条: %+v", len(conflicts), conflicts)
	}
	gotProducts := []string{conflicts[0].Product, conflicts[1].Product}
	if want := []string{"alpha", "beta"}; !reflect.DeepEqual(gotProducts, want) {
		t.Errorf("冲突 issue 应分别记在两个产品上 %v，实际 %v", want, gotProducts)
	}
	for _, is := range conflicts {
		if is.Ref != "t.c1" {
			t.Errorf("冲突 issue 的 Ref 应为被覆盖的能力 id，实际 %q", is.Ref)
		}
	}

	// 跳过＝整个产品包作废：利用面与 CVE 都必须被摘掉，只留 issue 标红。
	if want := []string{"gamma"}; !reflect.DeepEqual(entryProducts(p), want) {
		t.Errorf("应只剩 gamma 的利用面 %v，实际 %v", want, entryProducts(p))
	}
	if len(p.Vulns) != 1 || p.Vulns[0].Product != "gamma" {
		t.Errorf("应只剩 gamma 的 CVE，实际 %+v", p.Vulns)
	}
}

// TestOverrideWithCrossProductImpactNeedsExplicitAck 覆盖影响面门禁：被覆盖
// 能力被别的产品的 entry 引用时，声明方整包跳过；覆盖头显式背书后放行。
func TestOverrideWithCrossProductImpactNeedsExplicitAck(t *testing.T) {
	t.Run("跨产品影响未背书时跳过声明方", func(t *testing.T) {
		root := baseImpactPack(t)
		writeImpactProduct(t, root, "alpha", "")
		writeImpactProduct(t, root, "beta", requiresAllOf("t.c1"))
		writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), overrideC1("alpha 版 t.c1", false))

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		skipped := p.skippedProducts()
		if !skipped["alpha"] {
			t.Errorf("覆盖会影响 beta 的判定，alpha 应被跳过，实际 %v", skipped)
		}
		if skipped["beta"] {
			t.Errorf("引用方只是被影响，不该被跳过，实际 %v", skipped)
		}

		impacts := issuesOfKind(p, IssueOverrideImpact)
		if len(impacts) != 1 {
			t.Fatalf("应有 1 条 override_impact，实际 %d 条: %+v", len(impacts), impacts)
		}
		if impacts[0].Product != "alpha" || impacts[0].Ref != "t.c1" {
			t.Errorf("issue 应记在 alpha 的 t.c1 上，实际 %+v", impacts[0])
		}
		if !strings.Contains(impacts[0].Message, "beta") {
			t.Errorf("issue 文案应点名受影响的产品 beta，实际 %q", impacts[0].Message)
		}
		if !strings.Contains(impacts[0].Message, "allow_cross_product") {
			t.Errorf("issue 文案应指出放行条件，实际 %q", impacts[0].Message)
		}

		if want := []string{"beta"}; !reflect.DeepEqual(entryProducts(p), want) {
			t.Errorf("只剩 beta 的利用面 %v，实际 %v", want, entryProducts(p))
		}
		if _, exists := p.ProductCapabilities["alpha"]; exists {
			t.Error("被跳过的产品不应在 ProductCapabilities 里留表")
		}
	})

	t.Run("显式背书后放行", func(t *testing.T) {
		root := baseImpactPack(t)
		writeImpactProduct(t, root, "alpha", "")
		writeImpactProduct(t, root, "beta", requiresAllOf("t.c1"))
		writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), overrideC1("alpha 版 t.c1", true))

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		if skipped := p.skippedProducts(); len(skipped) != 0 {
			t.Errorf("显式背书后不应有产品被跳过，实际 %v", skipped)
		}
		if len(issuesOfKind(p, IssueOverrideImpact)) != 0 {
			t.Errorf("显式背书后不应有 override_impact，实际 %+v", p.Issues)
		}
		if want := []string{"alpha"}; !reflect.DeepEqual(p.Overridden["t.c1"], want) {
			t.Errorf("Overridden[\"t.c1\"] 应为 %v，实际 %v", want, p.Overridden["t.c1"])
		}
		if want := []string{"alpha", "beta"}; !reflect.DeepEqual(entryProducts(p), want) {
			t.Errorf("两个产品的利用面都应留在包里 %v，实际 %v", want, entryProducts(p))
		}
		if c, found := p.CapabilityFor("alpha", "t.c1"); !found || c.Name != "alpha 版 t.c1" {
			t.Errorf("alpha 的有效表应生效，实际 %+v found=%v", c, found)
		}
	})
}

// TestPrivateCapabilitySharedByOtherProduct 覆盖私有能力跨产品引用：私有能力
// 只属于声明它的产品，别的产品引用它等于绕开覆盖声明改词表，引用方整包跳过。
func TestPrivateCapabilitySharedByOtherProduct(t *testing.T) {
	root := baseImpactPack(t)
	writeImpactProduct(t, root, "alpha", "")
	writeImpactProduct(t, root, "beta", requiresAllOf("t.p1"))
	writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"),
		"version: 1\ncapabilities:\n  - id: t.p1\n    name: alpha 私有能力\n    scopes: [web]\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	skipped := p.skippedProducts()
	if !skipped["beta"] {
		t.Errorf("引用别人私有能力的 beta 应被跳过，实际 %v", skipped)
	}
	if skipped["alpha"] {
		t.Errorf("声明私有能力的 alpha 不该被跳过，实际 %v", skipped)
	}

	shared := issuesOfKind(p, IssuePrivateCapShared)
	if len(shared) != 1 {
		t.Fatalf("应有 1 条 private_cap_shared，实际 %d 条: %+v", len(shared), shared)
	}
	if shared[0].Product != "beta" || shared[0].Ref != "t.p1" {
		t.Errorf("issue 应记在引用方 beta 的 t.p1 上，实际 %+v", shared[0])
	}
	if !strings.Contains(shared[0].Message, "alpha") {
		t.Errorf("issue 文案应点名私有能力属主 alpha，实际 %q", shared[0].Message)
	}

	if want := []string{"alpha"}; !reflect.DeepEqual(entryProducts(p), want) {
		t.Errorf("只剩 alpha 的利用面 %v，实际 %v", want, entryProducts(p))
	}
	if got, exists := p.ProductCapabilities["alpha"]["t.p1"]; !exists || got.Name != "alpha 私有能力" {
		t.Errorf("alpha 的私有能力应留在产品表里，实际 %+v exists=%v", got, exists)
	}
}

// TestIdenticalCrossProductOverrideIsNotConflict 覆盖冲突判定的另一半：内容
// 一致就不算冲突，两个产品都生效，Overridden 记下两个产品。
func TestIdenticalCrossProductOverrideIsNotConflict(t *testing.T) {
	root := baseImpactPack(t)
	writeImpactProduct(t, root, "alpha", "")
	writeImpactProduct(t, root, "beta", "")
	writeImpactProduct(t, root, "gamma", "")
	writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), overrideC1("统一口径 t.c1", true))
	writeFile(t, filepath.Join(root, "beta", "capabilities.yaml"), overrideC1("统一口径 t.c1", true))

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	if skipped := p.skippedProducts(); len(skipped) != 0 {
		t.Errorf("内容一致的覆盖不是冲突，不应跳过任何产品，实际 %v", skipped)
	}
	if got := issuesOfKind(p, IssueOverrideCrossProduct); len(got) != 0 {
		t.Errorf("内容一致不应报 override_cross_product，实际 %+v", got)
	}
	if want := []string{"alpha", "beta"}; !reflect.DeepEqual(p.Overridden["t.c1"], want) {
		t.Errorf("Overridden[\"t.c1\"] 应为 %v，实际 %v", want, p.Overridden["t.c1"])
	}
	// 没有覆盖文件的产品不在 ProductCapabilities 里留键：读方一律回落基线表，
	// 留一张与基线相同的拷贝只会让「谁真的覆盖过」这件事变模糊。
	if _, exists := p.ProductCapabilities["gamma"]; exists {
		t.Errorf("没有覆盖文件的 gamma 不应在 ProductCapabilities 里留表，实际 %v", p.ProductCapabilities["gamma"])
	}
}

// TestCapabilityImpactSetFollowsChains 覆盖影响面的引用来源：直接前置、entry
// 授予、implies 链、tech 授予都要能算进来，且结果去重升序。
func TestCapabilityImpactSetFollowsChains(t *testing.T) {
	p := &Pack{
		Capabilities: map[string]Capability{
			// t.c2 蕴含 t.c1：拿到 t.c2 就等于拿到 t.c1，所以引用 t.c2 的产品同样受 t.c1 的
			// 覆盖影响——链式引用不能漏。
			"t.c1": {ID: "t.c1", Scopes: []string{"web"}},
			"t.c2": {ID: "t.c2", Scopes: []string{"web"}, Implies: []string{"t.c1"}},
		},
		Techs: []Tech{
			{Product: "delta", Grants: []Grant{{Cap: "t.c2", Scope: ScopeAsset}}},
		},
		Entries: []Entry{
			{Entry: "a1", Product: "alpha", Requires: Requires{AllOf: []Clause{{Cap: "t.c1"}}}},
			{Entry: "b1", Product: "beta", Requires: Requires{AnyOf: [][]Clause{{{Cap: "t.c1"}}}}},
			{Entry: "b2", Product: "beta", Requires: Requires{NoneOf: []Clause{{Cap: "t.c1"}}}},
			{Entry: "c1e", Product: "alpha", Grants: []Grant{{Cap: "t.c1"}}},
			{Entry: "g1", Product: "gamma", Grants: []Grant{{Cap: "t.c2"}}},
			{Entry: "x1", Product: "epsilon", Requires: Requires{AllOf: []Clause{{Cap: "c9"}}}},
		},
	}
	p.ProductCapabilities = map[string]map[string]Capability{}
	p.Overridden = map[string][]string{}

	if got, want := capabilityImpactSet(p, "t.c1"), []string{"alpha", "beta", "delta", "gamma"}; !reflect.DeepEqual(got, want) {
		t.Errorf("t.c1 的影响面应为 %v，实际 %v", want, got)
	}
	if got := capabilityImpactSet(p, "nobody-references-me"); len(got) != 0 {
		t.Errorf("没人引用的能力影响面应为空，实际 %v", got)
	}
}

// TestCapabilityImpactSetFollowsSignalGrants 覆盖 granted_by 这条引用边：
// 一条能力的 granted_by 点名了某条 signal，就等于依赖那条 signal 授予的能力
// （改后者会连带改前者的判定）；signal id 只按完整标识符匹配，前缀相同不算。
func TestCapabilityImpactSetFollowsSignalGrants(t *testing.T) {
	p := &Pack{
		Capabilities: map[string]Capability{
			"t.c1": {ID: "t.c1", Scopes: []string{"web"}},
			// c3 的判定规则是 sig_chain，而 sig_chain 授予的是 t.c1：拿到 c3 的
			// 前提是 t.c1 成立，所以改 t.c1 的口径会连带影响引用 c3 的产品。
			"c3": {ID: "c3", GrantedBy: "目标对外的请求失败｜判定规则：sig_chain"},
			// c4 只点名 sig_chain_extra：它是 sig_chain 的前缀扩展，不该被当成
			// sig_chain 的引用，否则影响面会被无谓放大。
			"c4": {ID: "c4", GrantedBy: "目标回连成功｜判定规则：sig_chain_extra"},
		},
		Signals: []Signal{
			{ID: "sig_chain", Cap: "t.c1"},
			{ID: "sig_chain_extra", Cap: "c9"},
		},
		Entries: []Entry{
			{Entry: "g1", Product: "gamma", Grants: []Grant{{Cap: "c3"}}},
			{Entry: "z1", Product: "zeta", Grants: []Grant{{Cap: "c4"}}},
		},
	}
	p.ProductCapabilities = map[string]map[string]Capability{}
	p.Overridden = map[string][]string{}

	if got, want := capabilityImpactSet(p, "t.c1"), []string{"gamma"}; !reflect.DeepEqual(got, want) {
		t.Errorf("t.c1 的影响面里应有引用 c3 的 gamma %v，实际 %v", want, got)
	}
	if got, want := capabilityImpactSet(p, "c9"), []string{"zeta"}; !reflect.DeepEqual(got, want) {
		t.Errorf("c9 的影响面里应有引用 c4 的 zeta %v，实际 %v", want, got)
	}
}

// TestPrivateCapabilityDeclaredByTwoProducts 覆盖「自己也是声明方」的一侧：
// alpha 与 beta 各自声明了同名私有能力 t.p1 并各自引用，这是各用各的、不算
// 跨产品引用；只有没声明 t.p1 的 gamma 引用它才越界。
func TestPrivateCapabilityDeclaredByTwoProducts(t *testing.T) {
	root := baseImpactPack(t)
	writeImpactProduct(t, root, "alpha", requiresAllOf("t.p1"))
	writeImpactProduct(t, root, "beta", requiresAllOf("t.p1"))
	writeImpactProduct(t, root, "gamma", requiresAllOf("t.p1"))
	privateP1 := "version: 1\ncapabilities:\n  - id: t.p1\n    name: 各自的私有能力\n    scopes: [web]\n"
	writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), privateP1)
	writeFile(t, filepath.Join(root, "beta", "capabilities.yaml"), privateP1)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	shared := issuesOfKind(p, IssuePrivateCapShared)
	if len(shared) != 1 || shared[0].Product != "gamma" || shared[0].Ref != "t.p1" {
		t.Fatalf("只应记 gamma 引用 t.p1 一条 private_cap_shared，实际 %+v", shared)
	}
	if !strings.Contains(shared[0].Message, "alpha") || !strings.Contains(shared[0].Message, "beta") {
		t.Errorf("issue 文案应点名全部声明方，实际 %q", shared[0].Message)
	}
	if want := []string{"alpha", "beta"}; !reflect.DeepEqual(entryProducts(p), want) {
		t.Errorf("两个声明方的利用面都应留在包里 %v，实际 %v", want, entryProducts(p))
	}
}
