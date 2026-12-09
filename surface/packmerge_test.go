package surface

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// overrideCapabilitiesYAML 是一份典型的产品覆盖文件：t.c1 被显式覆盖（带 reason），
// t.p1 是产品私有能力。
const overrideCapabilitiesYAML = `version: 1
overrides:
  - id: t.c1
    reason: 产品把 t.c1 的适用范围扩到 db
    allow_cross_product: true
capabilities:
  - id: t.c1
    name: 产品能力
    scopes: [web, db]
  - id: t.p1
    name: 私有能力
    scopes: [web]
`

// baseCapabilities 是测试用的基线词表：只有 t.c1。
func baseCapabilities() map[string]Capability {
	return map[string]Capability{
		"t.c1": {ID: "t.c1", Name: "基线能力", Scopes: []string{"web"}},
	}
}

// emptyPack 返回一个只装了基线词表的 Pack，新产品级字段已初始化。
func emptyPack() *Pack {
	return &Pack{
		Capabilities:        baseCapabilities(),
		ProductCapabilities: map[string]map[string]Capability{},
		Overridden:          map[string][]string{},
	}
}

// TestLoadCapabilityOverrides 覆盖覆盖文件的解析：字段读全、文件不存在时
// 返回 os.ErrNotExist 语义的错误（调用方据此判定「继承」）。
func TestLoadCapabilityOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "alpha", "capabilities.yaml")
	writeFile(t, path, overrideCapabilitiesYAML)

	f, err := loadCapabilityOverrides(path)
	if err != nil {
		t.Fatalf("解析覆盖文件失败: %v", err)
	}
	if f.Version != 1 {
		t.Errorf("version 应为 1，实际 %d", f.Version)
	}
	if len(f.Overrides) != 1 {
		t.Fatalf("overrides 应有 1 条，实际 %d 条", len(f.Overrides))
	}
	d := f.Overrides[0]
	if d.ID != "t.c1" || d.Reason == "" || !d.AllowCrossProduct {
		t.Errorf("override 声明解析错误: %+v", d)
	}
	if len(f.Capabilities) != 2 {
		t.Fatalf("capabilities 应有 2 条，实际 %d 条", len(f.Capabilities))
	}
	if f.Capabilities[0].Name != "产品能力" || len(f.Capabilities[0].Scopes) != 2 {
		t.Errorf("能力条目解析错误: %+v", f.Capabilities[0])
	}

	missing, err := loadCapabilityOverrides(filepath.Join(dir, "beta", "capabilities.yaml"))
	if err == nil {
		t.Fatal("文件不存在时应报错")
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("错误应可被 os.ErrNotExist 判定，实际 %v", err)
	}
	if len(missing.Capabilities) != 0 || len(missing.Overrides) != 0 {
		t.Errorf("文件不存在时应返回零值，实际 %+v", missing)
	}
}

// TestMergeCapabilityOverrides_SixStates 逐条覆盖六态判定：
// 省略覆盖文件（继承）、等同声明（幂等）、显式覆盖、未声明漂移、产品私有能力。
func TestMergeCapabilityOverrides_SixStates(t *testing.T) {
	t.Run("省略覆盖文件即继承", func(t *testing.T) {
		base := baseCapabilities()
		f, err := loadCapabilityOverrides(filepath.Join(t.TempDir(), "alpha", "capabilities.yaml"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("无覆盖文件时应返回 ErrNotExist，实际 %v", err)
		}

		eff, order, issues, ok := mergeCapabilityOverrides(base, f.Overrides, f.Capabilities, "alpha")
		if !ok {
			t.Fatalf("省略覆盖文件不应判产品失败，issues=%+v", issues)
		}
		if len(issues) != 0 {
			t.Errorf("继承态不应有 issue，实际 %+v", issues)
		}
		if !reflect.DeepEqual(eff, base) {
			t.Errorf("有效表应等于基线全量，实际 %+v", eff)
		}
		if want := []string{"t.c1"}; !reflect.DeepEqual(order, want) {
			t.Errorf("order 应为 %v，实际 %v", want, order)
		}

		p := emptyPack()
		if _, exists := p.ProductCapabilities["alpha"]; exists {
			t.Error("没有覆盖文件的产品不应在 ProductCapabilities 里出现键")
		}
		c, found := p.CapabilityFor("alpha", "t.c1")
		if !found || c.Name != "基线能力" {
			t.Errorf("CapabilityFor 应回落到基线，实际 %+v found=%v", c, found)
		}
	})

	t.Run("条目与基线逐字段相同即幂等", func(t *testing.T) {
		base := baseCapabilities()
		caps := []Capability{{ID: "t.c1", Name: "基线能力", Scopes: []string{"web"}}}

		eff, _, issues, ok := mergeCapabilityOverrides(base, nil, caps, "alpha")
		if !ok {
			t.Fatalf("等同继承不应判产品失败，issues=%+v", issues)
		}
		if len(issues) != 0 {
			t.Errorf("等同继承不应有 override_* issue，实际 %+v", issues)
		}
		if eff["t.c1"].Name != "基线能力" {
			t.Errorf("等同继承应沿用基线条目，实际 %+v", eff["t.c1"])
		}

		p := emptyPack()
		p.recordCapabilityOverrides("alpha", eff)
		if len(p.Overridden) != 0 {
			t.Errorf("等同继承不应记入 Overridden，实际 %+v", p.Overridden)
		}
	})

	t.Run("内容不同且已声明即显式覆盖", func(t *testing.T) {
		base := baseCapabilities()
		decls := []OverrideDecl{{ID: "t.c1", Reason: "产品把 t.c1 的适用范围扩到 db"}}
		caps := []Capability{{ID: "t.c1", Name: "产品能力", Scopes: []string{"web", "db"}}}

		eff, _, issues, ok := mergeCapabilityOverrides(base, decls, caps, "alpha")
		if !ok {
			t.Fatalf("显式覆盖不应判产品失败，issues=%+v", issues)
		}
		if len(issues) != 0 {
			t.Errorf("显式覆盖不应有 issue，实际 %+v", issues)
		}
		if got := eff["t.c1"].Name; got != "产品能力" {
			t.Errorf("有效表里 t.c1 应为产品版本，实际 %q", got)
		}
		if got := base["t.c1"].Name; got != "基线能力" {
			t.Errorf("合并不得改动传入的基线，实际 %q", got)
		}

		p := emptyPack()
		p.recordCapabilityOverrides("alpha", eff)
		if want := []string{"alpha"}; !reflect.DeepEqual(p.Overridden["t.c1"], want) {
			t.Errorf("Overridden[\"t.c1\"] 应为 %v，实际 %v", want, p.Overridden["t.c1"])
		}
		c, found := p.CapabilityFor("alpha", "t.c1")
		if !found || c.Name != "产品能力" {
			t.Errorf("CapabilityFor 应优先查产品表，实际 %+v found=%v", c, found)
		}
	})

	t.Run("内容不同但未声明即漂移", func(t *testing.T) {
		base := baseCapabilities()
		caps := []Capability{{ID: "t.c1", Name: "手滑改的名字", Scopes: []string{"web"}}}

		_, _, issues, ok := mergeCapabilityOverrides(base, nil, caps, "alpha")
		if ok {
			t.Fatal("未声明漂移必须判产品失败")
		}
		if len(issues) != 1 {
			t.Fatalf("应只有 1 条 issue，实际 %+v", issues)
		}
		got := issues[0]
		if got.Kind != IssueOverrideUndeclared || got.Ref != "t.c1" || got.Product != "alpha" {
			t.Errorf("issue 应为 override_undeclared/Ref=t.c1/Product=alpha，实际 %+v", got)
		}
		if !strings.Contains(got.Message, "未在 overrides 中声明") {
			t.Errorf("issue 文案应说明未声明，实际 %q", got.Message)
		}
	})

	t.Run("reason 为空的声明视为未声明", func(t *testing.T) {
		base := baseCapabilities()
		decls := []OverrideDecl{{ID: "t.c1", Reason: "   "}}
		caps := []Capability{{ID: "t.c1", Name: "产品能力", Scopes: []string{"web"}}}

		_, _, issues, ok := mergeCapabilityOverrides(base, decls, caps, "beta")
		if ok {
			t.Fatal("reason 为空的声明必须判产品失败")
		}
		if len(issues) != 1 || issues[0].Kind != IssueOverrideUndeclared || issues[0].Ref != "t.c1" {
			t.Fatalf("应有一条 override_undeclared/Ref=t.c1，实际 %+v", issues)
		}
		if !strings.Contains(issues[0].Message, "reason") {
			t.Errorf("issue 文案应说明缺 reason，实际 %q", issues[0].Message)
		}
	})

	t.Run("基线没有的 id 即产品私有能力", func(t *testing.T) {
		base := baseCapabilities()
		caps := []Capability{{ID: "t.p1", Name: "私有能力", Scopes: []string{"web"}}}

		eff, order, issues, ok := mergeCapabilityOverrides(base, nil, caps, "alpha")
		if !ok {
			t.Fatalf("产品私有能力不应判产品失败，issues=%+v", issues)
		}
		if len(issues) != 0 {
			t.Errorf("产品私有能力不应有 issue，实际 %+v", issues)
		}
		if _, exists := eff["t.p1"]; !exists {
			t.Errorf("有效表应含私有能力 t.p1，实际 %+v", eff)
		}
		if _, exists := eff["t.c1"]; !exists {
			t.Errorf("有效表应保留基线全量，实际 %+v", eff)
		}
		if want := []string{"t.c1", "t.p1"}; !reflect.DeepEqual(order, want) {
			t.Errorf("order 应为 %v，实际 %v", want, order)
		}

		p := emptyPack()
		p.recordCapabilityOverrides("alpha", eff)
		if len(p.Overridden) != 0 {
			t.Errorf("私有能力不算覆盖基线，实际 %+v", p.Overridden)
		}
	})
}

// TestMergeCapabilityOverrides_DeclaredButAbsent 覆盖「overrides 里声明了 id，
// 但文件里没有该条目」的声明缺失态。
func TestMergeCapabilityOverrides_DeclaredButAbsent(t *testing.T) {
	base := baseCapabilities()
	decls := []OverrideDecl{{ID: "t.c2", Reason: "打算覆盖 t.c2"}}

	_, _, issues, ok := mergeCapabilityOverrides(base, decls, nil, "alpha")
	if ok {
		t.Fatal("声明了但文件里没有该条目必须判产品失败")
	}
	if len(issues) != 1 {
		t.Fatalf("应只有 1 条 issue，实际 %+v", issues)
	}
	got := issues[0]
	if got.Kind != IssueOverrideUndeclared || got.Ref != "t.c2" || got.Product != "alpha" {
		t.Errorf("issue 应为 override_undeclared/Ref=t.c2/Product=alpha，实际 %+v", got)
	}
	if !strings.Contains(got.Message, "文件里没有该条目") {
		t.Errorf("issue 文案应说明文件里没有该条目，实际 %q", got.Message)
	}
}

// TestCapabilityContentEqual 覆盖逐字段比较：Scopes/Implies 视为集合（顺序无关），
// GrantedBy/Grants 去空格后比较。
func TestCapabilityContentEqual(t *testing.T) {
	a := Capability{
		ID:        "t.c1",
		Name:      "基线能力",
		Category:  "web",
		Scopes:    []string{"web", "db"},
		Implies:   []string{"t.c2", "c3"},
		GrantedBy: "tech.x",
		Grants:    "c9",
	}
	same := Capability{
		ID:        "t.c1",
		Name:      "基线能力",
		Category:  "web",
		Scopes:    []string{"db", "web"},
		Implies:   []string{"c3", "t.c2"},
		GrantedBy: "  tech.x ",
		Grants:    " c9\n",
	}
	if !capabilityContentEqual(a, same) {
		t.Error("集合顺序不同、字符串前后空白不应算改动")
	}

	changed := []Capability{
		{ID: "t.c1", Name: "另一个名字", Category: "web", Scopes: []string{"web", "db"}, Implies: []string{"t.c2", "c3"}, GrantedBy: "tech.x", Grants: "c9"},
		{ID: "t.c1", Name: "基线能力", Category: "net", Scopes: []string{"web", "db"}, Implies: []string{"t.c2", "c3"}, GrantedBy: "tech.x", Grants: "c9"},
		{ID: "t.c1", Name: "基线能力", Category: "web", Scopes: []string{"web"}, Implies: []string{"t.c2", "c3"}, GrantedBy: "tech.x", Grants: "c9"},
		{ID: "t.c1", Name: "基线能力", Category: "web", Scopes: []string{"web", "db"}, Implies: []string{"t.c2"}, GrantedBy: "tech.x", Grants: "c9"},
		{ID: "t.c1", Name: "基线能力", Category: "web", Scopes: []string{"web", "db"}, Implies: []string{"t.c2", "c3"}, GrantedBy: "tech.y", Grants: "c9"},
		{ID: "t.c1", Name: "基线能力", Category: "web", Scopes: []string{"web", "db"}, Implies: []string{"t.c2", "c3"}, GrantedBy: "tech.x", Grants: "c8"},
		{ID: "t.c1", Name: "基线能力", Category: "web", Scopes: []string{"web", "db"}, Implies: []string{"t.c2", "c3"}, GrantedBy: "tech.x", Grants: "c9", Negative: true},
		{ID: "t.c1", Name: "基线能力", Category: "web", Scopes: []string{"web", "db"}, Implies: []string{"t.c2", "c3"}, GrantedBy: "tech.x", Grants: "c9", Deprecated: true},
		{ID: "t.c2", Name: "基线能力", Category: "web", Scopes: []string{"web", "db"}, Implies: []string{"t.c2", "c3"}, GrantedBy: "tech.x", Grants: "c9"},
	}
	for i, b := range changed {
		if capabilityContentEqual(a, b) {
			t.Errorf("第 %d 个改动应判为不同: %+v", i+1, b)
		}
	}
}

// TestLoadInitializesOverrideMaps 覆盖 Load 对产品级字段的初始化：加载出的包
// 一定要有非 nil 的 ProductCapabilities/Overridden，否则后续合并无处落笔。
func TestLoadInitializesOverrideMaps(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "signals.yaml"), testSignalsYAML)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载分层布局失败: %v", err)
	}
	if p.ProductCapabilities == nil {
		t.Error("ProductCapabilities 应已初始化")
	}
	if p.Overridden == nil {
		t.Error("Overridden 应已初始化")
	}
	if _, exists := p.ProductCapabilities["alpha"]; exists {
		t.Error("没有覆盖文件的产品不应在 ProductCapabilities 里出现键")
	}
	if c, found := p.CapabilityFor("alpha", "t.c1"); !found || c.Name != "基线能力" {
		t.Errorf("CapabilityFor 应回落到基线，实际 %+v found=%v", c, found)
	}
	if _, found := p.CapabilityFor("alpha", "nope"); found {
		t.Error("未知能力 id 不应查到")
	}
}

// TestCapabilityOverrideProblemsAreLoud 守住 F9：加载器对产品覆盖文件里的
// 「空 id / 同一文件里重复 id / id 形状非法」三种形状是静默容忍的（丢条、
// 后者胜、照收），而校验器（validate.py）对三种都是硬错。这里要求 Go 侧
// 至少说出来：每种都产出一条 override_malformed issue。
//
// 同时钉住"不改合并结果"：这些 issue 不是 fatal，产品照样加载，既有语义
// （空 id 忽略、重复 id 后者胜）保持不变——改结果会改掉活包的词表。
func TestCapabilityOverrideProblemsAreLoud(t *testing.T) {
	root := baseSignalPack(t)
	writeSignalProducts(t, root, "alpha")
	writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), `version: 1
capabilities:
  - name: 没有 id 的条目
    scopes: [web]
  - id: t.dup
    name: 第一次
    scopes: [web]
  - id: t.dup
    name: 第二次
    scopes: [web]
  - id: BadId
    name: 形状非法
    scopes: [web]
`)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}

	var got []string
	for _, is := range p.Issues {
		if is.Kind != IssueOverrideMalformed {
			t.Errorf("不该有其它类别 issue，实际 %+v", is)
			continue
		}
		if is.Product != "alpha" {
			t.Errorf("issue 应记在 alpha 上，实际 %+v", is)
		}
		got = append(got, is.Ref)
	}
	want := []string{"capabilities[0]", "t.dup", "BadId"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("结构 issue 的 Ref 应为 %v，实际 %v（全部 issue: %+v）", want, got, p.Issues)
	}

	// 不改合并结果：alpha 照样在包里，重复 id 仍然是后者胜。
	if skipped := p.skippedProducts(); len(skipped) != 0 {
		t.Errorf("结构 issue 不该让产品作废，实际跳过 %v", skipped)
	}
	eff, ok := p.ProductCapabilities["alpha"]
	if !ok {
		t.Fatal("alpha 的有效词表应存在")
	}
	if c, ok := eff["t.dup"]; !ok || c.Name != "第二次" {
		t.Errorf("重复 id 仍是后者胜（既有语义），实际 %+v", c)
	}
	if _, ok := eff["BadId"]; !ok {
		t.Error("形状非法的条目仍按既有语义进词表（只报告不丢弃）")
	}
	if _, ok := eff[""]; ok {
		t.Error("空 id 条目仍按既有语义被忽略")
	}
}

// TestCheckCapabilityOverrideContentMatchesLoader 守住"写回接口与加载期同一把
// 尺子"：同一个函数判定，内容级检查与 Load 产出的结构 issue 必须一一对应。
func TestCheckCapabilityOverrideContentMatchesLoader(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    int
	}{
		{"合法", "version: 1\ncapabilities:\n  - id: t.ok\n    name: ok\n    scopes: [web]\n", 0},
		{"空 id", "version: 1\ncapabilities:\n  - name: 没有 id\n    scopes: [web]\n", 1},
		{"重复 id", "version: 1\ncapabilities:\n  - id: t.d\n    name: a\n  - id: t.d\n    name: b\n", 1},
		{"形状非法", "version: 1\ncapabilities:\n  - id: BadId\n    name: x\n", 1},
		{"没有 capabilities 段", "version: 1\noverrides: []\n", 0},
	}
	for _, c := range cases {
		issues, err := CheckCapabilityOverrideContent("alpha", c.content)
		if err != nil {
			t.Fatalf("%s: 解析失败: %v", c.name, err)
		}
		if len(issues) != c.want {
			t.Errorf("%s: issue 数 = %d, want %d (%+v)", c.name, len(issues), c.want, issues)
		}
		for _, is := range issues {
			if is.Kind != IssueOverrideMalformed || is.Product != "alpha" || is.Message == "" {
				t.Errorf("%s: issue 形状不对: %+v", c.name, is)
			}
		}
	}

	if _, err := CheckCapabilityOverrideContent("alpha", "capabilities: ["); err == nil {
		t.Error("坏 YAML 应报错（写回接口据此回 400）")
	}
}
