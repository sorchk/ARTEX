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

// baseSignalPack 写一个分层包的根层基线：能力 t.c1、tech alpha/beta 各一条、
// 信号 s1 授予 t.c1。
func baseSignalPack(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"),
		"version: 1\ncapabilities:\n  - id: t.c1\n    name: 基线能力\n    scopes: [web]\n")
	writeFile(t, filepath.Join(root, "signals.yaml"), `version: 1
techs:
  - product: alpha
    name_patterns: ['alpha-baseline']
  - product: beta
    name_patterns: ['beta-baseline']
caps:
  - id: s1
    cap: t.c1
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
    cap: t.c1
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
    cap: t.c1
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
    cap: t.c1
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
    cap: t.c1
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
    cap: t.c1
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
		"version: 1\ncapabilities:\n  - id: t.p1\n    name: alpha 私有能力\n    scopes: [web]\n")
	writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
caps:
  - id: alpha-private-sig
    cap: t.p1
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
	if added.ID != "alpha-private-sig" || added.Cap != "t.p1" {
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
    cap: t.c1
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

// TestSignalOverrideBaselinePrivateCapNeedsAck 覆盖 R23：放行条件 ① 只适用于
// **新增**的 signal。
//
// 基线 signal 被所有产品消费——判定侧对全体事实跑同一套规则，命中就授予那个
// cap，与事实属于哪个产品无关。所以把基线的 s1 从「授予 t.c1」改成「授予本产品
// 私有能力 t.p1」，等于让所有产品的 t.c1 判定静默失效，只是没人报错：改动的痕迹
// 只出现在声明方的目录里，现象却出现在别人的判定结果里。基线 signal 因此只能
// 走条件 ② 显式背书。
func TestSignalOverrideBaselinePrivateCapNeedsAck(t *testing.T) {
	// alphaPrivateCap 给 alpha 加一条基线没有的能力 t.p1。
	alphaPrivateCap := "version: 1\ncapabilities:\n  - id: t.p1\n    name: alpha 私有能力\n    scopes: [web]\n"
	// hijackS1 把基线的 s1 改成授予 t.p1（match 保持不变，只换 cap）。
	hijackS1 := `version: 1
caps:
  - id: s1
    cap: t.p1
    scope: web
    match: 'baseline-match'
    exclude: 'not-found'
`

	t.Run("改基线的 cap 为私有能力默认拒绝", func(t *testing.T) {
		root := baseSignalPack(t)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), alphaPrivateCap)
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), hijackS1)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		issues := issuesOfKind(p, IssueOverrideUndeclared)
		if len(issues) != 1 {
			t.Fatalf("改基线 signal 授予私有能力同样是全局改动，应被拒，实际 issue: %+v", p.Issues)
		}
		if issues[0].Product != "alpha" || issues[0].Ref != "s1" {
			t.Errorf("issue 应记在 alpha 的 s1 上，实际 %+v", issues[0])
		}
		if !p.skippedProducts()["alpha"] {
			t.Error("被拒的产品包应整体作废")
		}
		// 别人（beta）的判定必须原封不动：s1 仍然授予基线的 t.c1。
		s1, ok := signalByID(p, "s1")
		if !ok || s1.Cap != "t.c1" {
			t.Errorf("被拒的改动不该生效，s1 应仍授予 t.c1，实际 %+v", s1)
		}
		if want := []string{"beta"}; !reflect.DeepEqual(entryProducts(p), want) {
			t.Errorf("应只剩 beta 的利用面 %v，实际 %v", want, entryProducts(p))
		}
	})

	t.Run("显式背书后放行", func(t *testing.T) {
		root := baseSignalPack(t)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), alphaPrivateCap)
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
overrides:
  - id: s1
    reason: s1 要改成授予 alpha 的 t.p1，已知会让所有产品不再从这条规则拿到 t.c1
    allow_cross_product: true
caps:
  - id: s1
    cap: t.p1
    scope: web
    match: 'baseline-match'
    exclude: 'not-found'
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		if len(p.Issues) != 0 {
			t.Errorf("显式背书后不该有 issue，实际 %+v", p.Issues)
		}
		s1, ok := signalByID(p, "s1")
		if !ok || s1.Cap != "t.p1" {
			t.Fatalf("显式背书后覆盖应生效，实际 %+v", s1)
		}
		if want := []string{"alpha"}; !reflect.DeepEqual(p.OverriddenSignals["s1"], want) {
			t.Errorf("OverriddenSignals[\"s1\"] 应为 %v，实际 %v", want, p.OverriddenSignals["s1"])
		}
	})

	// 根层词表缺失时私有能力最容易「变多」：基线能力表为空，产品带进来的每条
	// 能力都算私有。这种情况更要靠「基线 signal 不放行」兜住。
	t.Run("根层能力表缺失也不能靠私有能力放行", func(t *testing.T) {
		root := baseSignalPack(t)
		if err := os.Remove(filepath.Join(root, "capabilities.yaml")); err != nil {
			t.Fatalf("删除根层能力表失败: %v", err)
		}
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), alphaPrivateCap)
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), hijackS1)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		if issues := issuesOfKind(p, IssueOverrideUndeclared); len(issues) != 1 {
			t.Fatalf("基线 signal 一律不得靠私有能力放行，实际 issue: %+v", p.Issues)
		}
		if !p.skippedProducts()["alpha"] {
			t.Error("被拒的产品包应整体作废")
		}
	})
}

// TestTechOverrideGrantsGate 覆盖 R24：tech 覆盖带进来的 grants 必须重新过一遍
// 阶段 3 的两道门禁。
//
// 阶段 3（影响面、私有能力跨产品）只看得到它那时候的 p.Entries 与 p.Techs，而
// tech 覆盖发生在它之后——于是 stage-4 新加的 grant 既能悄悄把本产品拉进别人
// 覆盖的影响面，也能凭空引用别人的私有能力，全程不报错。重排阶段顺序会成环
// （阶段 3 要先有私有能力表才能算私有能力），所以在合并 tech 时就地补做检查。
func TestTechOverrideGrantsGate(t *testing.T) {
	t.Run("授予别的产品覆盖过的能力被拒", func(t *testing.T) {
		root := baseSignalPack(t)
		writeSignalProducts(t, root, "alpha", "beta")
		// beta 把基线的 t.c1 改成自己的口径（阶段 3 放行：当时没有任何 entry / tech
		// 引用 t.c1，影响面里没有 alpha）。
		writeFile(t, filepath.Join(root, "beta", "capabilities.yaml"), `version: 1
overrides:
  - id: t.c1
    reason: beta 需要自己的 t.c1 口径
capabilities:
  - id: t.c1
    name: t.c1 的 beta 口径
    scopes: [web]
`)
		// alpha 的 tech 覆盖开始授予 t.c1：它的判定从此依赖 beta 覆盖过的能力，
		// 而阶段 3 算影响面时这条 grant 还不存在。
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
techs:
  - product: alpha
    name_patterns: ['alpha-override']
    grants:
      - cap: t.c1
        scope: web
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		issues := issuesOfKind(p, IssueOverrideCrossProduct)
		if len(issues) != 1 {
			t.Fatalf("tech 覆盖授予别人覆盖过的能力应被拒，实际 issue: %+v", p.Issues)
		}
		if issues[0].Product != "alpha" || issues[0].Ref != "t.c1" {
			t.Errorf("issue 应记在 alpha 授予的 t.c1 上，实际 %+v", issues[0])
		}
		if !strings.Contains(issues[0].Message, "beta") {
			t.Errorf("issue 文案应点出覆盖方 beta，实际 %q", issues[0].Message)
		}
		// override_cross_product 在 fatalIssueKinds 里：产品包整体作废。
		if !p.skippedProducts()["alpha"] {
			t.Error("被拒的产品包应整体作废")
		}
		if want := []string{"beta"}; !reflect.DeepEqual(entryProducts(p), want) {
			t.Errorf("应只剩 beta 的利用面 %v，实际 %v", want, entryProducts(p))
		}
		// 一条都不许写回：越界的 tech 规则不能留在表里；而且 alpha 已整体作废，
		// 连它的基线 tech 也一并撤掉（F12：作废产品不许再指纹、再授能力）。
		if tech, ok := p.tech("alpha"); ok {
			t.Errorf("作废的产品包不该留下任何 tech 规则，实际 %+v", tech)
		}
	})

	t.Run("授予别的产品的私有能力被拒", func(t *testing.T) {
		root := baseSignalPack(t)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "beta", "capabilities.yaml"),
			"version: 1\ncapabilities:\n  - id: t.p2\n    name: beta 私有能力\n    scopes: [web]\n")
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
techs:
  - product: alpha
    name_patterns: ['alpha-override']
    grants:
      - cap: t.p2
        scope: web
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		issues := issuesOfKind(p, IssuePrivateCapShared)
		if len(issues) != 1 {
			t.Fatalf("tech 覆盖不能引用别人的私有能力，实际 issue: %+v", p.Issues)
		}
		if issues[0].Product != "alpha" || issues[0].Ref != "t.p2" {
			t.Errorf("issue 应记在 alpha 授予的 t.p2 上，实际 %+v", issues[0])
		}
		if !strings.Contains(issues[0].Message, "beta") {
			t.Errorf("issue 文案应点出私有能力属主 beta，实际 %q", issues[0].Message)
		}
		if !p.skippedProducts()["alpha"] {
			t.Error("私有能力被跨产品引用应让产品包整体作废")
		}
	})

	// 只有「新增」的 grant 才是阶段 3 没看见的部分。基线 tech 本来就授予 t.c1 时，
	// 这条耦合影响面门禁早就算过了（它读的就是 p.Techs）：beta 的 t.c1 覆盖要么因为
	// 波及 alpha 而被拒，要么带着背书通过。此时 alpha 只是顺手改一下指纹正则、
	// 沿用原有 grant，不该被同一件事再罚一次。
	t.Run("沿用基线既有 grant 不算新增耦合", func(t *testing.T) {
		root := baseSignalPack(t)
		writeFile(t, filepath.Join(root, "signals.yaml"), `version: 1
techs:
  - product: alpha
    name_patterns: ['alpha-baseline']
    grants:
      - cap: t.c1
        scope: web
  - product: beta
    name_patterns: ['beta-baseline']
caps:
  - id: s1
    cap: t.c1
    scope: web
    match: 'baseline-match'
    exclude: 'not-found'
`)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "beta", "capabilities.yaml"), `version: 1
overrides:
  - id: t.c1
    reason: beta 需要自己的 t.c1 口径，已知 alpha 的 tech 也授予它
    allow_cross_product: true
capabilities:
  - id: t.c1
    name: t.c1 的 beta 口径
    scopes: [web]
`)
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
techs:
  - product: alpha
    name_patterns: ['alpha-override']
    grants:
      - cap: t.c1
        scope: web
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		if len(p.Issues) != 0 {
			t.Errorf("沿用基线已有的 grant 不算新增耦合，不该有 issue，实际 %+v", p.Issues)
		}
		tech, ok := p.tech("alpha")
		if !ok || !reflect.DeepEqual(tech.NamePatterns, []string{"alpha-override"}) {
			t.Errorf("指纹覆盖应生效，实际 %+v", tech)
		}
	})

	t.Run("授予本产品私有能力允许", func(t *testing.T) {
		root := baseSignalPack(t)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"),
			"version: 1\ncapabilities:\n  - id: t.p1\n    name: alpha 私有能力\n    scopes: [web]\n")
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
techs:
  - product: alpha
    name_patterns: ['alpha-override']
    grants:
      - cap: t.p1
        scope: web
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		if len(p.Issues) != 0 {
			t.Errorf("tech 授予自己的私有能力是产品级覆盖，不该有 issue，实际 %+v", p.Issues)
		}
		if skipped := p.skippedProducts(); len(skipped) != 0 {
			t.Errorf("不该跳过任何产品，实际 %v", skipped)
		}
		tech, ok := p.tech("alpha")
		if !ok {
			t.Fatal("alpha 的 tech 应存在")
		}
		if len(tech.Grants) != 1 || tech.Grants[0].Cap != "t.p1" {
			t.Errorf("tech 覆盖应生效并带上 grant，实际 %+v", tech.Grants)
		}
	})
}

// TestTechOverrideProductMatchCaseInsensitive 覆盖产品名大小写：运行时查 tech
// 用 strings.EqualFold（eval.go 的 p.tech），加载期若按字面比，基线写
// `product: Alpha`、目录叫 alpha 时覆盖会被当成「产品私有 tech」追加，而
// ProductMatch 仍然解析到基线那条——覆盖静默失效，还不报错。
func TestTechOverrideProductMatchCaseInsensitive(t *testing.T) {
	// basePackWithMixedCaseTech 把基线 tech 的 product 写成大写开头。
	basePackWithMixedCaseTech := func(t *testing.T) string {
		t.Helper()
		root := baseSignalPack(t)
		writeFile(t, filepath.Join(root, "signals.yaml"), `version: 1
techs:
  - product: Alpha
    name_patterns: ['alpha-baseline']
  - product: beta
    name_patterns: ['beta-baseline']
caps:
  - id: s1
    cap: t.c1
    scope: web
    match: 'baseline-match'
    exclude: 'not-found'
`)
		return root
	}

	t.Run("基线 product 大小写不同仍按覆盖处理", func(t *testing.T) {
		root := basePackWithMixedCaseTech(t)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
techs:
  - product: Alpha
    name_patterns: ['alpha-override']
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		if len(p.Issues) != 0 {
			t.Errorf("同产品的大小写差异不算越界，不该有 issue，实际 %+v", p.Issues)
		}
		if len(p.Techs) != 2 {
			t.Fatalf("应替换基线条目而不是追加，实际 %d 条: %+v", len(p.Techs), p.Techs)
		}
		if !reflect.DeepEqual(p.Techs[0].NamePatterns, []string{"alpha-override"}) {
			t.Errorf("alpha 的 tech 应被替换且保持原位置，实际 %+v", p.Techs[0])
		}
		// 落表时统一成目录名：跳过集合等下游逻辑按目录名比，两套写法混在表里
		// 会让被跳过的产品 tech 漏过滤。
		if p.Techs[0].Product != "alpha" {
			t.Errorf("tech 的 product 应统一成目录名 alpha，实际 %q", p.Techs[0].Product)
		}
		if !p.ProductMatch("alpha", "看到 alpha-override 字样") {
			t.Error("覆盖后的规则应参与指纹匹配")
		}
		if p.ProductMatch("alpha", "看到 alpha-baseline 字样") {
			t.Error("基线规则已被覆盖，不该再命中")
		}
	})

	t.Run("大小写不同也不能改别人的 tech", func(t *testing.T) {
		root := basePackWithMixedCaseTech(t)
		writeSignalProducts(t, root, "alpha", "beta")
		writeFile(t, filepath.Join(root, "alpha", "signals.yaml"), `version: 1
techs:
  - product: BETA
    name_patterns: ['alpha-hijack']
`)

		p, err := Load(root)
		if err != nil {
			t.Fatalf("加载失败: %v", err)
		}

		issues := issuesOfKind(p, IssueOverrideUndeclared)
		if len(issues) != 1 {
			t.Fatalf("大小写不该成为绕过「不许改别人 tech」的口子，实际 issue: %+v", p.Issues)
		}
		if issues[0].Product != "alpha" {
			t.Errorf("issue 应记在声明方 alpha 上，实际 %+v", issues[0])
		}
		if p.ProductMatch("beta", "看到 alpha-hijack 字样") {
			t.Error("越界写入的匹配规则不该生效")
		}
	})
}
