package surface

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// 阶段 4 的测试和阶段 3 一样从磁盘上的分层包出发：本阶段真正要验的不是
// 「结构体换没换」，而是「运行时用的规则换没换」——换进来的 Signal/Tech 里
// 编译结果是私有字段，只比对 Match / NamePatterns 是看不出正则还是旧的。
// 所以断言一律走运行时入口（p.ProductMatch、signalHit）。

// baseSignalPack 写一个分层包的根层基线：能力 c1、tech alpha/beta 各一条、
// 信号 s1 授予 c1。
func baseSignalPack(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"),
		"version: 1\ncapabilities:\n  - id: c1\n    name: 基线能力\n    scopes: [web]\n")
	writeFile(t, filepath.Join(root, "signals.yaml"), `version: 1
techs:
  - product: alpha
    name_patterns: ['alpha-baseline']
  - product: beta
    name_patterns: ['beta-baseline']
caps:
  - id: s1
    cap: c1
    scope: web
    match: 'baseline-match'
    exclude: 'not-found'
`)
	return root
}

// writeSignalProducts 写若干产品目录：playbook 里没有前置条件（本阶段不验
// 影响面），外加一条 CVE —— 跳过语义要靠它断言「整包作废」。
func writeSignalProducts(t *testing.T, root string, products ...string) {
	t.Helper()
	for _, product := range products {
		writeFile(t, filepath.Join(root, product, "playbook.yaml"),
			"product: "+product+"\nentries:\n  - entry: "+product+"-1\n    name: "+product+" 的利用面\n    surface: web\n")
		writeFile(t, filepath.Join(root, product, "vulns.jsonl"),
			`{"cve":"CVE-2020-0001","product":"`+product+`"}`+"\n")
	}
}

// signalByID 按 id 取包里的信号规则。
func signalByID(p *Pack, id string) (Signal, bool) {
	for _, s := range p.Signals {
		if s.ID == id {
			return s, true
		}
	}
	return Signal{}, false
}

// TestLoadSignalOverrides 覆盖覆盖文件的解析：overrides / techs / caps 三段都
// 读全，文件不存在时返回 os.ErrNotExist 语义的错误（调用方据此判定「继承」）。
func TestLoadSignalOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "alpha", "signals.yaml")
	writeFile(t, path, `version: 1
overrides:
  - id: s1
    reason: 措辞适配
    allow_cross_product: true
techs:
  - product: alpha
    name_patterns: ['alpha-baseline']
caps:
  - id: s1
    cap: c1
    scope: web
    match: 'baseline-match'
    exclude: 'not-found'
`)

	f, err := loadSignalOverrides(path)
	if err != nil {
		t.Fatalf("解析覆盖文件失败: %v", err)
	}
	if f.Version != 1 {
		t.Errorf("version 应为 1，实际 %d", f.Version)
	}
	if len(f.Overrides) != 1 || f.Overrides[0].ID != "s1" || !f.Overrides[0].AllowCrossProduct {
		t.Fatalf("overrides 解析错误: %+v", f.Overrides)
	}
	if len(f.Techs) != 1 || f.Techs[0].Product != "alpha" {
		t.Errorf("techs 解析错误: %+v", f.Techs)
	}
	if len(f.Caps) != 1 || f.Caps[0].ID != "s1" || f.Caps[0].Match != "baseline-match" {
		t.Errorf("caps 解析错误: %+v", f.Caps)
	}

	missing, err := loadSignalOverrides(filepath.Join(dir, "beta", "signals.yaml"))
	if err == nil {
		t.Fatal("文件不存在时应报错")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("错误应可被 os.ErrNotExist 判定，实际 %v", err)
	}
	if len(missing.Caps) != 0 || len(missing.Techs) != 0 || len(missing.Overrides) != 0 {
		t.Errorf("文件不存在时应返回零值，实际 %+v", missing)
	}
}

// TestTechOverrideIsProductScoped 覆盖 tech 覆盖的产品级语义：tech 带 product
// 字段，所以同产品的基线 tech 被替换后只影响那一个产品；位置不变（加载顺序
// 确定），并且换进来的规则必须真的参与匹配。
func TestTechOverrideIsProductScoped(t *testing.T) {
	root := baseSignalPack(t)
	writeSignalProducts(t, root, "alpha", "beta")
	writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
techs:
  - product: alpha
    name_patterns: ['alpha-override']
`)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	if len(p.Techs) != 2 {
		t.Fatalf("替换不该改变 tech 条数，应为 2 条，实际 %d 条: %+v", len(p.Techs), p.Techs)
	}
	if p.Techs[0].Product != "alpha" || !reflect.DeepEqual(p.Techs[0].NamePatterns, []string{"alpha-override"}) {
		t.Errorf("alpha 的 tech 应被替换且保持原位置，实际 %+v", p.Techs[0])
	}
	if p.Techs[1].Product != "beta" || !reflect.DeepEqual(p.Techs[1].NamePatterns, []string{"beta-baseline"}) {
		t.Errorf("beta 的 tech 不该受影响，实际 %+v", p.Techs[1])
	}

	// 正则必须随替换重编：结构体换了但 nameRe 还是旧的就等于覆盖没生效。
	if !p.ProductMatch("alpha", "banner 里看到 alpha-override") {
		t.Error("alpha 的覆盖规则应参与指纹匹配")
	}
	if p.ProductMatch("alpha", "banner 里看到 alpha-baseline") {
		t.Error("alpha 的基线规则已被覆盖，不该再命中")
	}
	if !p.ProductMatch("beta", "banner 里看到 beta-baseline") {
		t.Error("beta 的基线规则应继续生效")
	}

	if len(p.Issues) != 0 {
		t.Errorf("产品级 tech 覆盖不该产生 issue，实际 %+v", p.Issues)
	}
	if skipped := p.skippedProducts(); len(skipped) != 0 {
		t.Errorf("产品级 tech 覆盖不该跳过任何产品，实际 %v", skipped)
	}
}

// TestTechOverridePrivateTechAppended 覆盖产品私有 tech：覆盖文件里的 tech
// product 留空时按目录名补齐，基线没有该产品的 tech 就当作产品私有规则追加
// 到末尾。
func TestTechOverridePrivateTechAppended(t *testing.T) {
	root := baseSignalPack(t)
	writeSignalProducts(t, root, "alpha", "beta", "gamma")
	writeFile(t, filepath.Join(root, "gamma", "signals.yaml"), `version: 1
techs:
  - name_patterns: ['gamma-only']
`)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	if len(p.Techs) != 3 {
		t.Fatalf("产品私有 tech 应被追加，应为 3 条，实际 %d 条: %+v", len(p.Techs), p.Techs)
	}
	last := p.Techs[2]
	if last.Product != "gamma" {
		t.Errorf("tech 的 product 留空时应用目录名补齐，实际 %q", last.Product)
	}
	if !p.ProductMatch("gamma", "看到 gamma-only 字样") {
		t.Error("追加的产品私有 tech 应参与指纹匹配")
	}
	if len(p.Issues) != 0 {
		t.Errorf("产品私有 tech 不该产生 issue，实际 %+v", p.Issues)
	}
}

// TestTechOverrideCrossProductIllegal 覆盖跨产品 tech：产品不能改别人的 tech
// （否则等于绕过覆盖声明动别人的判定），整包跳过并留 override_undeclared。
func TestTechOverrideCrossProductIllegal(t *testing.T) {
	root := baseSignalPack(t)
	writeSignalProducts(t, root, "alpha", "beta")
	writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
techs:
  - product: beta
    name_patterns: ['alpha-hijack']
`)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	issues := issuesOfKind(p, IssueOverrideUndeclared)
	if len(issues) != 1 {
		t.Fatalf("应有 1 条 override_undeclared，实际 %d 条: %+v", len(issues), issues)
	}
	if issues[0].Product != "alpha" || issues[0].Ref != "beta" {
		t.Errorf("issue 应记在 alpha 对 beta 的 tech 上，实际 %+v", issues[0])
	}
	if !p.skippedProducts()["alpha"] {
		t.Error("越界改别人 tech 的产品应被跳过")
	}
	if want := []string{"beta"}; !reflect.DeepEqual(entryProducts(p), want) {
		t.Errorf("应只剩 beta 的利用面 %v，实际 %v", want, entryProducts(p))
	}

	// 越界的改动一律不生效：beta 的规则保持基线，被塞进来的模式不参与匹配。
	if tech, ok := p.tech("beta"); !ok || !reflect.DeepEqual(tech.NamePatterns, []string{"beta-baseline"}) {
		t.Errorf("beta 的 tech 应保持基线，实际 %+v", tech)
	}
	if p.ProductMatch("beta", "看到 alpha-hijack 字样") {
		t.Error("越界写入的匹配规则不该生效")
	}
}

// TestSignalOverrideRejectedByDefault 覆盖 signal 覆盖的默认拒绝：signal 没有
// 产品维度，改一条就改了所有人的事实匹配，所以未声明拒绝、声明了但没背书也
// 拒绝，两种都是致命 issue（整个产品包作废，不只这条规则）。
func TestSignalOverrideRejectedByDefault(t *testing.T) {
	t.Run("未声明的差异", func(t *testing.T) {
		root := baseSignalPack(t)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
caps:
  - id: s1
    cap: c1
    scope: web
    match: 'alpha-match'
    exclude: 'not-found'
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		issues := issuesOfKind(p, IssueOverrideUndeclared)
		if len(issues) != 1 {
			t.Fatalf("应有 1 条 override_undeclared，实际 %d 条: %+v", len(issues), issues)
		}
		if issues[0].Product != "alpha" || issues[0].Ref != "s1" {
			t.Errorf("issue 应记在 alpha 的 s1 上，实际 %+v", issues[0])
		}
		if !p.skippedProducts()["alpha"] {
			t.Error("signal 漂移未声明的产品应被跳过")
		}
		if want := []string{"beta"}; !reflect.DeepEqual(entryProducts(p), want) {
			t.Errorf("应只剩 beta 的利用面 %v，实际 %v", want, entryProducts(p))
		}

		s1, ok := signalByID(p, "s1")
		if !ok || s1.Match != "baseline-match" {
			t.Errorf("被拒的 signal 改动不该生效，实际 %+v", s1)
		}
		if len(p.OverriddenSignals) != 0 {
			t.Errorf("被拒的覆盖不该记进 OverriddenSignals，实际 %v", p.OverriddenSignals)
		}
	})

	t.Run("声明了但未背书跨产品影响", func(t *testing.T) {
		root := baseSignalPack(t)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
overrides:
  - id: s1
    reason: 想适配 alpha 的事实文案
caps:
  - id: s1
    cap: c1
    scope: web
    match: 'alpha-match'
    exclude: 'not-found'
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		issues := issuesOfKind(p, IssueSignalOverrideRejected)
		if len(issues) != 1 {
			t.Fatalf("应有 1 条 signal_override_rejected，实际 %d 条: %+v", len(issues), issues)
		}
		if issues[0].Product != "alpha" || issues[0].Ref != "s1" {
			t.Errorf("issue 应记在 alpha 的 s1 上，实际 %+v", issues[0])
		}
		if !strings.Contains(issues[0].Message, "无产品维度") {
			t.Errorf("issue 文案应说明 signal 无产品维度，实际 %q", issues[0].Message)
		}
		if !strings.Contains(issues[0].Message, "allow_cross_product") {
			t.Errorf("issue 文案应指出放行条件，实际 %q", issues[0].Message)
		}
		// signal_override_rejected 必须在 fatalIssueKinds 里，否则产品包不会真的
		// 被跳过（词表撤了、利用面还在，就是半个包）。
		if !p.skippedProducts()["alpha"] {
			t.Error("signal_override_rejected 应让产品包整体作废")
		}
		if want := []string{"beta"}; !reflect.DeepEqual(entryProducts(p), want) {
			t.Errorf("应只剩 beta 的利用面 %v，实际 %v", want, entryProducts(p))
		}
		if s1, ok := signalByID(p, "s1"); !ok || s1.Match != "baseline-match" {
			t.Errorf("被拒的 signal 改动不该生效，实际 %+v", s1)
		}
	})

	t.Run("声明了但缺 reason 视为未声明", func(t *testing.T) {
		root := baseSignalPack(t)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
overrides:
  - id: s1
    allow_cross_product: true
caps:
  - id: s1
    cap: c1
    scope: web
    match: 'alpha-match'
    exclude: 'not-found'
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		issues := issuesOfKind(p, IssueOverrideUndeclared)
		if len(issues) != 1 {
			t.Fatalf("空 reason 的声明不能算背书，应有 1 条 override_undeclared，实际 %d 条: %+v", len(issues), p.Issues)
		}
		if !strings.Contains(issues[0].Message, "reason") {
			t.Errorf("issue 文案应指出缺 reason，实际 %q", issues[0].Message)
		}
		if s1, ok := signalByID(p, "s1"); !ok || s1.Match != "baseline-match" {
			t.Errorf("被拒的 signal 改动不该生效，实际 %+v", s1)
		}
	})

	t.Run("新增 signal 指向基线能力也应拒绝", func(t *testing.T) {
		root := baseSignalPack(t)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
caps:
  - id: alpha-extra-sig
    cap: c1
    scope: web
    match: 'alpha-match'
    exclude: 'not-found'
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		if issues := issuesOfKind(p, IssueSignalOverrideRejected); len(issues) != 1 {
			t.Fatalf("新增 signal 指向基线能力会改全局事实匹配，应被拒，实际 %+v", p.Issues)
		}
		if _, ok := signalByID(p, "alpha-extra-sig"); ok {
			t.Error("被拒的新增 signal 不该进包")
		}
	})
}

// TestSignalOverrideAllowedForPrivateCapability 覆盖放行条件 ①：signal 授予的
// 是该产品的私有能力，别的产品引用不到它，所以追加这条规则不会改别人的判定。
func TestSignalOverrideAllowedForPrivateCapability(t *testing.T) {
	root := baseSignalPack(t)
	writeSignalProducts(t, root, "alpha", "beta")
	writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"),
		"version: 1\ncapabilities:\n  - id: p1\n    name: alpha 私有能力\n    scopes: [web]\n")
	writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
caps:
  - id: alpha-private-sig
    cap: p1
    scope: web
    match: 'alpha-private-marker'
    exclude: 'not-found'
`)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	if len(p.Issues) != 0 {
		t.Errorf("私有能力的 signal 追加不该产生 issue，实际 %+v", p.Issues)
	}
	if skipped := p.skippedProducts(); len(skipped) != 0 {
		t.Errorf("不该跳过任何产品，实际 %v", skipped)
	}
	if len(p.Signals) != 2 {
		t.Fatalf("信号规则应为 2 条（基线 1 + 追加 1），实际 %d 条: %+v", len(p.Signals), p.Signals)
	}
	added := p.Signals[1]
	if added.ID != "alpha-private-sig" || added.Cap != "p1" {
		t.Fatalf("产品私有 signal 应追加在末尾，实际 %+v", added)
	}
	if _, ok := signalHit(added, "观察到 alpha-private-marker"); !ok {
		t.Error("追加的 signal 必须编译好正则才能命中")
	}
	// 私有 signal 不是「覆盖基线」，不该记进 OverriddenSignals。
	if len(p.OverriddenSignals) != 0 {
		t.Errorf("私有 signal 不该记进 OverriddenSignals，实际 %v", p.OverriddenSignals)
	}
	if want := []string{"alpha", "beta"}; !reflect.DeepEqual(entryProducts(p), want) {
		t.Errorf("两个产品的利用面都应留在包里 %v，实际 %v", want, entryProducts(p))
	}
}

// TestSignalOverrideNeedsExplicitAck 覆盖放行条件 ②：覆盖基线 signal 必须由
// 覆盖头 allow_cross_product + 非空 reason 显式背书，放行后记录进
// OverriddenSignals 供页面显示「这条信号被谁改过」。
func TestSignalOverrideNeedsExplicitAck(t *testing.T) {
	root := baseSignalPack(t)
	writeSignalProducts(t, root, "alpha", "beta")
	writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
overrides:
  - id: s1
    reason: s1 的措辞要适配 alpha 的事实文案，已知会影响全局匹配
    allow_cross_product: true
caps:
  - id: s1
    cap: c1
    scope: web
    match: 'alpha-match'
    exclude: 'not-found'
`)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	if len(p.Issues) != 0 {
		t.Errorf("显式背书后不该有 issue，实际 %+v", p.Issues)
	}
	if skipped := p.skippedProducts(); len(skipped) != 0 {
		t.Errorf("显式背书后不该跳过任何产品，实际 %v", skipped)
	}

	s1, ok := signalByID(p, "s1")
	if !ok || s1.Match != "alpha-match" {
		t.Fatalf("显式背书后覆盖应生效，实际 %+v", s1)
	}
	// 换进来的规则必须重新编译：nil 正则的 signal 会静默永不命中。
	if _, hit := signalHit(s1, "观察到 alpha-match 结论"); !hit {
		t.Error("覆盖后的 signal 应命中新文案")
	}
	if _, hit := signalHit(s1, "观察到 baseline-match 结论"); hit {
		t.Error("覆盖后的 signal 不该再命中基线文案")
	}
	if want := []string{"alpha"}; !reflect.DeepEqual(p.OverriddenSignals["s1"], want) {
		t.Errorf("OverriddenSignals[\"s1\"] 应为 %v，实际 %v", want, p.OverriddenSignals["s1"])
	}
}
