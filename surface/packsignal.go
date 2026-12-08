package surface

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// 漏洞知识包阶段 4：tech 与 signal 的覆盖规则。
//
// 一份 <product>/signals.yaml 覆盖根层基线 signals.yaml，但它和 capabilities.yaml
// 覆盖的处境完全不同：
//
//   - tech 规则自带 product 字段，判定侧是按产品查 tech 的，所以替换同产品的
//     tech 天然只影响那个产品：产品级覆盖，直接放行（位置不变，加载顺序确定）。
//   - signal 规则没有产品维度：它说的是「事实文本命中这个正则就授予这条能力」，
//     判定侧对全体事实跑同一套规则。放大一条 match 等于替所有产品放宽判定，
//     收紧一条等于替所有产品漏判，而改动痕迹只会出现在一个产品的目录里。
//     所以默认拒绝；放行只有两条路：
//     ① 这条 signal 授予的是声明方自己的私有能力——别的产品引用不到这个 cap，
//     改了也波及不到别人；
//     ② 覆盖头显式 allow_cross_product + 非空 reason——人已经知道会波及全局，
//     并且把为什么写下来了。
//
// 拒绝＝整个产品包作废（issue 用 fatalIssueKinds 里的两类）：一条被静默改掉的
// 全局规则比一个坏产品难查得多——坏产品只是少了一些利用面，坏规则会让所有产品
// 的判定莫名其妙地变松，而现象只出现在别人的判定结果里。

// signalOverrideFile 是 <product>/signals.yaml 的磁盘形状。
//
// 它与根层 signals.yaml 同一个 schema，只多一个覆盖头 overrides：这样一份产品
// 文件既能写成「基线形状 + 局部补充」，也能声明哪些基线条目被改过。
type signalOverrideFile struct {
	Version   int            `yaml:"version"`
	Overrides []OverrideDecl `yaml:"overrides"`
	Techs     []Tech         `yaml:"techs"`
	Caps      []Signal       `yaml:"caps"`
}

// loadSignalOverrides 读一个产品的 signals 覆盖文件。
//
// 文件不存在时返回零值 + 一个满足 errors.Is(err, os.ErrNotExist) 的错误：调用方
// 据此判定该产品「继承基线」，而不是加载失败。
func loadSignalOverrides(path string) (signalOverrideFile, error) {
	var f signalOverrideFile
	if err := readYAML(path, &f); err != nil {
		return signalOverrideFile{}, err
	}
	return f, nil
}

// mergeSignalOverrides 把一份产品 signals 覆盖文件合并进全局 tech / signal 规则表。
//
// ok=true 时结果已经写回 p.Techs / p.Signals；ok=false 时什么都不写（被跳过的
// 产品包连一条规则都不该留下），调用方只能拿 issues 去标红。
//
// 写回的顺序约定：被替换的基线条目留在原位，产品私有条目追加在末尾，所以同一份
// 包两次加载得到的规则顺序一致。
func (p *Pack) mergeSignalOverrides(product string, f signalOverrideFile) (issues []PackIssue, ok bool) {
	ok = true
	issue := func(kind, ref, message string) {
		ok = false
		issues = append(issues, PackIssue{
			Product: product,
			Kind:    kind,
			Ref:     ref,
			Message: message,
		})
	}

	// 声明只有在 id 与 reason 都写了的时候才算数：空 reason 的声明等于没声明，
	// 不能靠它把一条全局规则的改动「合法化」。是否真的放行还要看
	// allow_cross_product（下面逐条判）。
	declared := declaredOverrides(f.Overrides)
	weakDecl := map[string]bool{}    // 声明了但缺 reason
	declaredIDs := map[string]bool{} // 声明过的 id（含无效声明），用来判「声明了却没条目」
	for _, d := range f.Overrides {
		if d.ID == "" {
			issue(IssueOverrideUndeclared, "", "signal 覆盖声明缺少 id，视为无效声明")
			continue
		}
		declaredIDs[d.ID] = true
		if strings.TrimSpace(d.Reason) == "" {
			weakDecl[d.ID] = true
		}
	}

	private := p.privateCapabilitySet(product)
	techs := append([]Tech(nil), p.Techs...)
	signals := append([]Signal(nil), p.Signals...)
	overridden := map[string]bool{}

	// 基线 tech 按 product 索引：覆盖只能落在同产品的那一条上。重复 product 只
	// 认第一条（真实包里一产品一条），后写的覆盖仍然落在同一个位置。
	techIndex := make(map[string]int, len(techs))
	for i, t := range techs {
		if _, seen := techIndex[t.Product]; !seen {
			techIndex[t.Product] = i
		}
	}
	for _, t := range f.Techs {
		if t.Product == "" {
			t.Product = product // 留空＝本产品，省得每份文件都抄一遍目录名
		}
		if t.Product != product {
			// 产品不能改别人的 tech：那等于绕过覆盖声明去动别人的判定。
			issue(IssueOverrideUndeclared, t.Product,
				"产品 "+product+" 的 signals.yaml 里出现了产品 "+t.Product+
					" 的 tech 规则：tech 只能由属主产品自己覆盖")
			continue
		}
		if err := compileTechRule(&t); err != nil {
			issue(IssueProductLoadFailed, product+"/signals.yaml", err.Error())
			continue
		}
		if idx, exists := techIndex[t.Product]; exists {
			techs[idx] = t // 替换：保持在基线里的位置
			continue
		}
		techIndex[t.Product] = len(techs)
		techs = append(techs, t) // 基线没有该产品的 tech：产品私有规则，追加
	}

	signalIndex := make(map[string]int, len(signals))
	for i, s := range signals {
		if _, seen := signalIndex[s.ID]; !seen {
			signalIndex[s.ID] = i
		}
	}
	inFile := make(map[string]bool, len(f.Caps))
	for _, s := range f.Caps {
		if s.ID == "" {
			continue // 没有 id 的规则无从引用，等于没写
		}
		inFile[s.ID] = true
		baseIdx, inBase := signalIndex[s.ID]
		decl, isDeclared := declared[s.ID]
		acked := isDeclared && decl.AllowCrossProduct && strings.TrimSpace(decl.Reason) != ""

		switch {
		case inBase && signalContentEqual(signals[baseIdx], s):
			// 等同继承：把基线内容抄了一遍但没改，不需要声明也不需要放行。
			continue
		case private[s.Cap]:
			// 放行条件 ①：这条 signal 授予的是声明方自己的私有能力，别人引用
			// 不到这个 cap，改它波及不到任何别的判定。
		case acked:
			// 放行条件 ②：覆盖头显式背书了跨产品影响。
		case !inBase:
			issue(IssueSignalOverrideRejected, s.ID,
				"signal 规则无产品维度，新增 "+s.ID+" 会全局影响事实匹配；只有授予本产品私有能力的 signal 才能直接追加，"+
					"或在 overrides 中显式声明 allow_cross_product 与非空 reason")
			continue
		case isDeclared:
			issue(IssueSignalOverrideRejected, s.ID,
				"signal 规则无产品维度，覆盖就会全局影响事实匹配；请改用 tech 条目或 playbook requires，"+
					"或在 overrides 中显式声明 allow_cross_product 与非空 reason")
			continue
		case weakDecl[s.ID]:
			issue(IssueOverrideUndeclared, s.ID,
				"覆盖声明 "+s.ID+" 缺少 reason，视为未在 overrides 中声明")
			continue
		default:
			issue(IssueOverrideUndeclared, s.ID,
				"signal 覆盖 "+s.ID+" 未在 overrides 中声明（与基线不同）")
			continue
		}

		// 放行：规则必须重新编译后再落表。换进来的 Signal 结构体里 matchRe /
		// excludeRe 是零值，直接塞进 p.Signals 会静默永不命中（见 compileSignalRule）。
		if err := compileSignalRule(&s); err != nil {
			issue(IssueProductLoadFailed, product+"/signals.yaml", err.Error())
			continue
		}
		if inBase {
			signals[baseIdx] = s // 替换：保持在基线里的位置
			overridden[s.ID] = true
			continue
		}
		signalIndex[s.ID] = len(signals)
		signals = append(signals, s) // 产品私有 signal：追加在末尾，不进 OverriddenSignals
	}

	// 声明了却没有对应条目：继承的表达方式是「别写」，不是「声明一条空的」。
	// 更可能是删条目时忘了删声明，两边不一致一律拦下（与阶段 2 同一条纪律）。
	absent := make([]string, 0, len(declaredIDs))
	for id := range declaredIDs {
		if !inFile[id] {
			absent = append(absent, id)
		}
	}
	sort.Strings(absent)
	for _, id := range absent {
		issue(IssueOverrideUndeclared, id, "overrides 声明了 "+id+"，但 signals.yaml 里没有该条目")
	}

	if !ok {
		// 被跳过的产品包一条规则都不留：半成品规则比没有规则更危险。
		return issues, false
	}
	p.Techs = techs
	p.Signals = signals
	p.recordSignalOverrides(product, overridden)
	return issues, true
}

// recordSignalOverrides 把「这个产品改过哪几条基线 signal」记进
// OverriddenSignals，供页面显示「这条判定规则被 N 个产品改过」。
//
// 产品私有的新 signal 不是覆盖（基线没有它），不记录——与
// recordCapabilityOverrides 对私有能力的处理一致。
func (p *Pack) recordSignalOverrides(product string, ids map[string]bool) {
	if p.OverriddenSignals == nil {
		p.OverriddenSignals = map[string][]string{}
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)
	for _, id := range ordered {
		if containsString(p.OverriddenSignals[id], product) {
			continue
		}
		p.OverriddenSignals[id] = append(p.OverriddenSignals[id], product)
	}
}

// applyProductSignalOverrides 遍历产品目录，把各产品的 <product>/signals.yaml
// 合并进全局 tech / signal 规则表。
//
// 必须在 applyProductVocabularies 之后调用：放行条件 ① 要判断「这条 signal 授予
// 的能力是不是声明方的私有能力」，而私有能力是那份文件落表之后才看得见的。
//
// 返回值恒为 nil：坏包只跳过自身并留 issue（全局约束），错误绝不外抛。
func (p *Pack) applyProductSignalOverrides(root string) error {
	products, err := productDirNames(root)
	if err != nil {
		p.Issues = append(p.Issues, PackIssue{
			Kind:    IssueLayout,
			Message: "surface: 读取知识包目录失败、未做 signal 覆盖校验: " + err.Error(),
		})
		return nil
	}

	// 已经作废的产品包不再贡献任何规则：它的 tech / signal 也不该进全局表。
	skipped := p.skippedProducts()
	for _, product := range products {
		if skipped[product] {
			continue
		}
		f, err := loadSignalOverrides(filepath.Join(root, product, "signals.yaml"))
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue // 文件不存在＝该产品继承基线
		case err != nil:
			p.Issues = append(p.Issues, PackIssue{
				Product: product,
				Kind:    IssueProductLoadFailed,
				Ref:     product + "/signals.yaml",
				Message: err.Error(),
			})
			continue
		}
		// ok=false 时 mergeSignalOverrides 已经记了致命 issue，产品包的摘除由
		// loadLayered 末尾按 skippedProducts 统一完成。
		issues, _ := p.mergeSignalOverrides(product, f)
		p.Issues = append(p.Issues, issues...)
	}
	return nil
}

// privateCapabilitySet 返回该产品「私有能力」的 id 集合：产品有效表里有、基线
// 没有的那些。
//
// ProductCapabilities 只在该产品带 capabilities.yaml 覆盖文件时才留表，所以没有
// 覆盖文件的产品没有私有能力——它也就无法靠一个没人声明的能力去放行 signal。
func (p *Pack) privateCapabilitySet(product string) map[string]bool {
	table, ok := p.ProductCapabilities[product]
	if !ok {
		return nil
	}
	out := make(map[string]bool, len(table))
	for id := range table {
		if _, inBase := p.Capabilities[id]; inBase {
			continue
		}
		out[id] = true
	}
	return out
}

// signalContentEqual 逐字段比较两条 signal 规则，用来区分「等同继承」与「真的
// 改了规则」。Fields 是集合（顺序无关）；其余字段按字面比：match / exclude 就是
// 判定语义本身，note 是写给人看的口径说明，改了它同样算这条规则被动过，需要走
// 声明——宁可让作者多写一句 reason，也不要在加载期猜「这句注释重要不重要」。
func signalContentEqual(a, b Signal) bool {
	return a.ID == b.ID &&
		a.Cap == b.Cap &&
		a.Scope == b.Scope &&
		a.Match == b.Match &&
		a.Exclude == b.Exclude &&
		a.EvidenceRequired == b.EvidenceRequired &&
		a.Note == b.Note &&
		stringSetEqual(a.Fields, b.Fields)
}

// compileTechRule 按根层加载器（pack.go 的 loadSignals）同一套规则编译 tech 的
// 指纹正则。
//
// 编译结果是 Tech 的私有字段，复制结构体不会带过来，所以换进来的规则必须重新
// 编译：漏了这一步，运行时 p.ProductMatch 会对 nil 切片视作「没有规则」，覆盖
// 就像没写一样安静地失效。
func compileTechRule(t *Tech) error {
	var err error
	if t.nameRe, err = compileAll(t.NamePatterns, t.Product+".name_patterns"); err != nil {
		return err
	}
	if t.versionRe, err = compileAll(t.VersionPatterns, t.Product+".version_patterns"); err != nil {
		return err
	}
	return nil
}

// compileSignalRule 按根层加载器同一套规则编译一条 signal 的 match / exclude。
//
// 不编译的后果比 tech 更重：signalHit 直接对 matchRe 调方法，nil 正则会让匹配
// 永远落空（或被运行时直接打挂），前者等于这条判定规则被静默删掉。
func compileSignalRule(s *Signal) error {
	if s.Match == "" {
		return fmt.Errorf("surface: 信号规则 %s 缺少 match", s.ID)
	}
	re, err := regexp.Compile(s.Match)
	if err != nil {
		return fmt.Errorf("surface: 信号规则 %s 的 match 无法编译: %w", s.ID, err)
	}
	s.matchRe = re
	if strings.TrimSpace(s.Exclude) != "" {
		ex, err := regexp.Compile(s.Exclude)
		if err != nil {
			return fmt.Errorf("surface: 信号规则 %s 的 exclude 无法编译: %w", s.ID, err)
		}
		s.excludeRe = ex
	}
	return nil
}

// containsString 报告 list 里是否已有 v。
func containsString(list []string, v string) bool {
	for _, got := range list {
		if got == v {
			return true
		}
	}
	return false
}
