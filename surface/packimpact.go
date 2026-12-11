package surface

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// 漏洞知识包阶段 3：覆盖的影响面分析与跨产品冲突隔离。
//
// 为什么需要「影响面」这道门禁：判定侧按能力 id 查全局表
// （surface/eval.go 的授予侧），一份产品覆盖无法只对这个产品生效——它改的是
// 所有人眼里的那条能力。所以覆盖不是「声明了就生效」，而是先算它会波及谁：
//
//   - 被覆盖的能力 id 还被别的产品的 entry / tech 引用 → 这份覆盖会顺手改掉
//     别人的判定，必须由覆盖头 allow_cross_product + 非空 reason 明确背书，
//     否则整包跳过；
//   - 两个产品以不同内容覆盖同一 id → 谁生效都是拍脑袋，两边都跳过；内容一致
//     则不是冲突，只是一个口径被说了两遍；
//   - 产品私有能力被别的产品引用 → 「私有」被打破，引用方整包跳过。
//
// 跳过＝该产品包整体作废（playbook、vulns、有效词表都不进包），但 issue 留在
// Pack.Issues 里供页面标红：坏包不打挂全局，也不许悄悄消失。

// fatalIssueKinds 是「该产品包已被整体跳过」的 issue 类别。
//
// skippedProducts 用 issue 反推跳过集合，是因为跳过与标红在这一层是同一件事：
// 只有作废一个产品包时才会记这些类别的 issue，反过来，记了其中任意一条就说明
// 这个产品包的 playbook / vulns / 词表都不该出现在包里。
var fatalIssueKinds = map[string]bool{
	IssueLayout:                 true, // 目录像产品却缺 playbook.yaml：压根没加载
	IssueOverrideUndeclared:     true, // 未声明的漂移或声明缺失（阶段 2）
	IssueOverrideCrossProduct:   true, // 跨产品内容冲突（本阶段）
	IssueOverrideImpact:         true, // 覆盖波及别的产品且未背书（本阶段）
	IssuePrivateCapShared:       true, // 私有能力被跨产品引用（本阶段）
	IssueSignalOverrideRejected: true, // signal 覆盖被拒（阶段 4）
	IssueProductLoadFailed:      true, // playbook / vulns 读不了
}

// IsFatalIssueKind reports whether an issue kind means "this product pack was
// dropped as a whole".
//
// It is the exported form of the table above, so callers outside this package
// do not have to keep a hand-copied list of fatal kinds (a new kind added here
// would otherwise be silently mis-classified there).
//
// The server's pack API does **not** re-derive the dropped-product set from
// issue kinds: it reads Pack.SkippedProducts, which Load fills from this very
// table (评审 N3：一处定义，不许两处).
func IsFatalIssueKind(kind string) bool {
	return fatalIssueKinds[kind]
}

// skippedProducts 返回被整体跳过的产品集合。
func (p *Pack) skippedProducts() map[string]bool {
	out := map[string]bool{}
	for _, is := range p.Issues {
		if is.Product == "" || !fatalIssueKinds[is.Kind] {
			continue
		}
		out[is.Product] = true
	}
	return out
}

// capabilityImpactSet 返回「引用该能力 id 的产品名集合」：去重、升序。
//
// 集合里出现声明方以外的产品，就说明这份覆盖会顺带改掉别人的判定——这是
// applyProductVocabularies 放不放行的唯一依据。
func capabilityImpactSet(p *Pack, capID string) []string {
	return p.capabilityImpactSetFor(capID, nil, nil)
}

// capabilityImpactSetFor 是 capabilityImpactSet 的完整形态：skip 里的产品
// 不计入（已经作废的包不该再牵连别人），extra 是还没落进
// Pack.ProductCapabilities 的有效表（判定当时声明方自己的表还没写回）。
func (p *Pack) capabilityImpactSetFor(capID string, skip map[string]bool, extra []map[string]Capability) []string {
	targets := p.capabilityClosure(capID, extra)
	set := map[string]bool{}
	for _, e := range p.Entries {
		if e.Product == "" || skip[e.Product] {
			continue
		}
		for _, ref := range entryCapRefs(e) {
			if targets[ref] {
				set[e.Product] = true
				break
			}
		}
	}
	// tech 规则是「看到这个产品就授予这条能力」，同样按能力 id 引用词表。
	for _, t := range p.Techs {
		if t.Product == "" || skip[t.Product] {
			continue
		}
		for _, g := range t.Grants {
			if targets[g.Cap] {
				set[t.Product] = true
				break
			}
		}
	}
	out := make([]string, 0, len(set))
	for product := range set {
		out = append(out, product)
	}
	sort.Strings(out)
	return out
}

// capabilityClosure 返回「会受 capID 覆盖影响的能力 id 闭包」：capID 本身，
// 加上定义里引用了它的能力，传递展开。
//
// 为什么要有闭包：判定侧拿到 c2 会按 implies 展开出 c1（eval.go 的
// expandImplies），所以只查「谁直接写了 c1」会漏掉整条链——改了 c1 的
// 定义，只会写 c2 的产品同样受影响。
//
// 边来自基线与所有产品的有效表，加上调用方尚未落表的 extra：链可能横跨
// 「基线定义 + 声明方自己的表」，只查一处就会漏。
func (p *Pack) capabilityClosure(capID string, extra []map[string]Capability) map[string]bool {
	// 反向边：被引用的能力 id → 引用它的能力 id。
	reverse := map[string][]string{}
	add := func(c Capability) {
		for _, ref := range p.capabilityDefRefs(c) {
			reverse[ref] = append(reverse[ref], c.ID)
		}
	}
	for _, c := range p.Capabilities {
		add(c)
	}
	for _, table := range p.ProductCapabilities {
		for _, c := range table {
			add(c)
		}
	}
	for _, table := range extra {
		for _, c := range table {
			add(c)
		}
	}

	closure := map[string]bool{capID: true}
	queue := []string{capID}
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		for _, dependent := range reverse[id] {
			if closure[dependent] {
				continue
			}
			closure[dependent] = true
			queue = append(queue, dependent)
		}
	}
	return closure
}

// capabilityDefRefs 返回一条能力定义自身引用到的能力 id：implies 链，以及
// granted_by 指向的 signal 所授予的能力（Signal.Cap）。
//
// granted_by 是自由文本（「…｜判定规则：sig_xxx、sig_yyy」），所以按「文本里
// 出现的是哪条 signal 的 id」来认：多条规则、外加说明文字的写法都不会漏。
// Capability.Grants 不参与：它是给人看的说明（「端口探测结论」），不是 id；
// entry 自己的 grants 才真的授予能力，那部分由 entryCapRefs 负责。
func (p *Pack) capabilityDefRefs(c Capability) []string {
	refs := make([]string, 0, len(c.Implies)+1)
	refs = append(refs, c.Implies...)
	if grantedBy := strings.TrimSpace(c.GrantedBy); grantedBy != "" {
		for _, s := range p.Signals {
			// s.Cap == c.ID 是常态（这条信号就是授予本能力的），它构不成
			// 「本能力依赖别人」的链，跳过。
			if s.ID == "" || s.Cap == "" || s.Cap == c.ID {
				continue
			}
			if mentionsIdentifier(grantedBy, s.ID) {
				refs = append(refs, s.Cap)
			}
		}
	}
	return refs
}

// entryCapRefs 返回一条 entry 引用到的全部能力 id：requires 的三种子句，
// 加上 entry 自己授予的能力。
func entryCapRefs(e Entry) []string {
	out := make([]string, 0, len(e.Requires.AllOf)+len(e.Grants))
	appendClauses := func(clauses []Clause) {
		for _, c := range clauses {
			if c.Cap != "" {
				out = append(out, c.Cap)
			}
		}
	}
	appendClauses(e.Requires.AllOf)
	for _, group := range e.Requires.AnyOf {
		appendClauses(group)
	}
	appendClauses(e.Requires.NoneOf)
	for _, g := range e.Grants {
		if g.Cap != "" {
			out = append(out, g.Cap)
		}
	}
	return out
}

// mentionsIdentifier 报告 text 是否把 id 当作完整标识符提到：命中处前后都不能
// 紧贴 [0-9A-Za-z_]，否则 "sig_a" 会误命中 "sig_ab"。
func mentionsIdentifier(text, id string) bool {
	if id == "" {
		return false
	}
	for from := 0; from <= len(text); {
		i := strings.Index(text[from:], id)
		if i < 0 {
			return false
		}
		start := from + i
		end := start + len(id)
		if !identifierByte(text, start-1) && !identifierByte(text, end) {
			return true
		}
		from = end
	}
	return false
}

// identifierByte 报告 s[i] 是否属于标识符（越界一律不算）。
func identifierByte(s string, i int) bool {
	if i < 0 || i >= len(s) {
		return false
	}
	c := s[i]
	switch {
	case c == '_':
		return true
	case c >= '0' && c <= '9':
		return true
	case c >= 'a' && c <= 'z':
		return true
	case c >= 'A' && c <= 'Z':
		return true
	}
	return false
}

// productVocabulary 是一个产品覆盖文件的合并结果，供冲突与影响面判定使用。
type productVocabulary struct {
	product string
	// effective 是该产品的有效能力表（基线全量 + 私有 + 显式覆盖）。
	effective map[string]Capability
	// changed 是被显式覆盖（与基线内容不同）的基线能力 id，升序。
	changed []string
	// decls 是有效声明（id 与 reason 都非空）的索引，用于读 allow_cross_product。
	decls map[string]OverrideDecl
}

// applyProductVocabularies 遍历产品目录，把各产品的覆盖合并进全局词表视图，
// 并在放行前做完影响面 / 冲突 / 私有能力三道判定。
//
// 顺序是硬约束：先把所有产品的表合并出来，再判冲突，最后判影响面——冲突与
// 影响面都要看「全体产品的表」才有意义，边合并边判会让结果依赖目录顺序。
//
// 返回值恒为 nil：坏包只跳过自身并留 issue（全局约束），错误绝不外抛。
func (p *Pack) applyProductVocabularies(root string) error {
	products, err := productDirNames(root)
	if err != nil {
		p.Issues = append(p.Issues, PackIssue{
			Kind:    IssueLayout,
			Message: "surface: 读取知识包目录失败、未做覆盖校验: " + err.Error(),
		})
		return nil
	}

	// 跳过集合先播种：加载期已经被判作废的产品包（product_load_failed，
	// 例如产品目录名与 playbook 的 product 字段不一致）整体作废——它的词表
	// 也不能进包，否则作废的包仍在影响别人。
	skipped := p.skippedProducts()
	// 被停用的产品同样不进包：停用 = 用户把这个包关掉了，它的词表覆盖
	// （capabilities.yaml）也不该生效。位置与作废产品相同，不另开旁路。
	disabled := p.disabledSet()
	for product := range disabled {
		skipped[product] = true
	}
	vocabs := make([]*productVocabulary, 0, len(products))
	for _, product := range products {
		// 停用的产品整个跳过：不读它的覆盖文件（读坏了还会平白记一条
		// product_load_failed，把一个被用户关掉的包标红）。
		if disabled[product] {
			continue
		}
		// 文件不存在＝该产品继承基线：不合并、不记录，读方一律回落基线表。
		f, err := loadCapabilityOverrides(filepath.Join(root, product, "capabilities.yaml"))
		switch {
		case errors.Is(err, os.ErrNotExist):
			continue
		case err != nil:
			p.Issues = append(p.Issues, PackIssue{
				Product: product,
				Kind:    IssueProductLoadFailed,
				Ref:     product + "/capabilities.yaml",
				Message: err.Error(),
			})
			skipped[product] = true
			continue
		}

		effective, _, issues, ok := mergeCapabilityOverrides(p.Capabilities, f.Overrides, f.Capabilities, product)
		p.Issues = append(p.Issues, issues...)
		if !ok {
			// 合并没通过就没有「有效表」可言，半成品表一律不许用。
			skipped[product] = true
			continue
		}
		vocabs = append(vocabs, &productVocabulary{
			product:   product,
			effective: effective,
			changed:   overriddenCapabilityIDs(p, effective),
			decls:     declaredOverrides(f.Overrides),
		})
	}

	skipCrossProductConflicts(p, vocabs, skipped)
	skipImpactsAcrossProducts(p, vocabs, skipped)
	skipSharedPrivateCapabilities(p, products, vocabs, skipped)

	// 落表：只给真正有覆盖文件、且没被跳过的产品记录（每个产品恰好一次，
	// 否则 Overridden 里会重复出现同一个产品名）。没有覆盖文件的产品不在
	// ProductCapabilities 里留键，读方回落基线。
	for _, v := range vocabs {
		if skipped[v.product] {
			continue
		}
		p.recordCapabilityOverrides(v.product, v.effective)
	}
	return nil
}

// skipCrossProductConflicts 处理「同一个能力 id 被多个产品以不同内容覆盖」：
// 两边都跳过并各记一条 override_cross_product；内容一致则不算冲突。
func skipCrossProductConflicts(p *Pack, vocabs []*productVocabulary, skipped map[string]bool) {
	byID := map[string][]*productVocabulary{}
	for _, v := range vocabs {
		for _, id := range v.changed {
			byID[id] = append(byID[id], v)
		}
	}
	for _, id := range sortedVocabIDs(byID) {
		group := byID[id]
		if len(group) < 2 || vocabularyContentsEqual(group, id) {
			continue
		}
		for _, v := range group {
			skipped[v.product] = true
			p.Issues = append(p.Issues, PackIssue{
				Product: v.product,
				Kind:    IssueOverrideCrossProduct,
				Ref:     id,
				Message: "覆盖 " + id + " 与产品 " + strings.Join(otherProducts(group, v.product), "、") +
					" 的覆盖内容不同：同一能力只能有一个口径，冲突的产品包已一并跳过",
			})
		}
	}
}

// vocabularyContentsEqual 报告一组产品对同一 id 的覆盖内容是否一致。
// 一致＝同一个口径被不同产品各自说了一遍，不是冲突。
func vocabularyContentsEqual(group []*productVocabulary, id string) bool {
	for _, v := range group[1:] {
		if !capabilityContentEqual(group[0].effective[id], v.effective[id]) {
			return false
		}
	}
	return true
}

// skipImpactsAcrossProducts 做影响面门禁：被覆盖能力的影响面出现声明方以外的
// 产品、而覆盖头没有 allow_cross_product + 非空 reason 背书时，声明方整包跳过。
//
// 判定基于一份冻结的跳过集合：本阶段新跳过的产品不再牵连别人，免得一个坏产品
// 顺着引用关系把整包拖红。
func skipImpactsAcrossProducts(p *Pack, vocabs []*productVocabulary, skipped map[string]bool) {
	frozen := cloneBoolSet(skipped)
	impacted := map[string]bool{}
	for _, v := range vocabs {
		if frozen[v.product] {
			continue
		}
		for _, id := range v.changed {
			others := withoutEntry(p.capabilityImpactSetFor(id, frozen, []map[string]Capability{v.effective}), v.product)
			if len(others) == 0 {
				continue // 影响面为空或只有自己：覆盖只作用于声明方，放行
			}
			if decl, declared := v.decls[id]; declared && decl.AllowCrossProduct && strings.TrimSpace(decl.Reason) != "" {
				continue
			}
			impacted[v.product] = true
			p.Issues = append(p.Issues, PackIssue{
				Product: v.product,
				Kind:    IssueOverrideImpact,
				Ref:     id,
				Message: "覆盖 " + id + " 会影响产品 " + strings.Join(others, "、") +
					"，需在 overrides 中显式声明 allow_cross_product 与非空 reason 才放行",
			})
			break
		}
	}
	for product := range impacted {
		skipped[product] = true
	}
}

// skipSharedPrivateCapabilities 拦下「别的产品引用了本产品的私有能力」：私有
// 能力只属于声明它的产品，跨产品引用等于绕开覆盖声明改别人的词表。
//
// 必须在加载期查而不是查表期查：基线是全局词表，CapabilityFor 的回落逻辑会让
// 引用方顺利解析到这条能力，问题只会表现为「判定莫名其妙地变了」。
func skipSharedPrivateCapabilities(p *Pack, products []string, vocabs []*productVocabulary, skipped map[string]bool) {
	frozen := cloneBoolSet(skipped)

	// 私有能力 id → 声明它的产品集合（只看没被跳过的表：被跳过的产品包连词表
	// 都不进包，它的私有能力不存在）。用集合而不是单个产品，是因为「谁声明了
	// 它」才是判断引用是否越界的依据：自己也声明了同名私有能力的产品不算越界。
	privateDecl := map[string]map[string]bool{}
	for _, v := range vocabs {
		if frozen[v.product] {
			continue
		}
		for id := range v.effective {
			if _, inBase := p.Capabilities[id]; inBase {
				continue
			}
			if privateDecl[id] == nil {
				privateDecl[id] = map[string]bool{}
			}
			privateDecl[id][v.product] = true
		}
	}

	entriesByProduct := map[string][]Entry{}
	for _, e := range p.Entries {
		entriesByProduct[e.Product] = append(entriesByProduct[e.Product], e)
	}

	shared := map[string]bool{}
	for _, product := range products {
		if frozen[product] {
			continue
		}
		for _, e := range entriesByProduct[product] {
			ref, owners, ok := sharedPrivateRef(e, privateDecl, product)
			if !ok {
				continue
			}
			shared[product] = true
			p.Issues = append(p.Issues, PackIssue{
				Product: product,
				Kind:    IssuePrivateCapShared,
				Ref:     ref,
				Message: "私有能力 " + ref + " 属于产品 " + strings.Join(owners, "、") + "，不允许被产品 " + product + " 引用",
			})
			break
		}
	}
	for product := range shared {
		skipped[product] = true
	}
}

// sharedPrivateRef 报告 entry 是否引用了别的产品的私有能力，返回该能力 id 与
// 它的声明方（升序）。自己也声明了同名私有能力的产品不算越界。
func sharedPrivateRef(e Entry, privateDecl map[string]map[string]bool, product string) (string, []string, bool) {
	for _, ref := range entryCapRefs(e) {
		declarers, isPrivate := privateDecl[ref]
		if !isPrivate || declarers[product] {
			continue
		}
		owners := make([]string, 0, len(declarers))
		for owner := range declarers {
			owners = append(owners, owner)
		}
		sort.Strings(owners)
		return ref, owners, true
	}
	return "", nil, false
}

// overriddenCapabilityIDs 返回有效表里「与基线内容不同」的基线能力 id（升序）：
// 只有这些 id 真的改了口径，才是需要过影响面门禁的那些。产品私有能力不是覆盖，
// 与基线逐字段相同的条目也只是「等同继承」。
func overriddenCapabilityIDs(p *Pack, effective map[string]Capability) []string {
	ids := make([]string, 0, len(effective))
	for id, c := range effective {
		base, inBase := p.Capabilities[id]
		if !inBase || capabilityContentEqual(base, c) {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// declaredOverrides 把覆盖头折成 id → 声明的索引。id 与 reason 都非空的声明
// 才算数：空 reason 的声明在合并侧已判无效并拦下整包，这里不再重复报。
func declaredOverrides(decls []OverrideDecl) map[string]OverrideDecl {
	out := make(map[string]OverrideDecl, len(decls))
	for _, d := range decls {
		if d.ID == "" || strings.TrimSpace(d.Reason) == "" {
			continue
		}
		out[d.ID] = d
	}
	return out
}

// withoutSkippedEntries 丢掉被跳过产品的利用面（不改入参）。
func withoutSkippedEntries(entries []Entry, skipped map[string]bool) []Entry {
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		if skipped[e.Product] {
			continue
		}
		out = append(out, e)
	}
	return out
}

// withoutSkippedTechs 丢掉被跳过产品的 tech 规则（不改入参）。
//
// tech 不是纯注释：ExtractVersions 用它给「产品名 + 版本」的事实授出
// info.version / info.banner 并落版本证据。产品被判作废后它的 tech 若留着，
// 跳过就只跳了一半。
func withoutSkippedTechs(techs []Tech, skipped map[string]bool) []Tech {
	out := make([]Tech, 0, len(techs))
	for _, t := range techs {
		if skipped[t.Product] {
			continue
		}
		out = append(out, t)
	}
	return out
}

// withoutSkippedNames 从产品名列表里去掉被跳过的产品（不改入参；入参已升序，
// 结果保持升序）。
func withoutSkippedNames(names []string, skipped map[string]bool) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if skipped[n] {
			continue
		}
		out = append(out, n)
	}
	return out
}

// skippedProductNames 把跳过集合摊成升序名字列表（报告用）。
func skippedProductNames(skipped map[string]bool) []string {
	out := make([]string, 0, len(skipped))
	for name := range skipped {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// withoutSkippedVulns 丢掉被跳过产品的 CVE（不改入参）。
func withoutSkippedVulns(vulns []Vuln, skipped map[string]bool) []Vuln {
	out := make([]Vuln, 0, len(vulns))
	for _, v := range vulns {
		if skipped[v.Product] {
			continue
		}
		out = append(out, v)
	}
	return out
}

// productDirNames 返回 root 下的一级产品目录名（升序）。"." 开头的目录是
// 草稿区（.drafts/），不是产品，一律跳过；容器目录（playbooks/ vulns/ tests/
// examples/ __pycache__/，见 packlayer.go 的 packContainerDirs）同样不是产品：
// 容器目录里的 capabilities.yaml 若被当成产品覆盖文件，就能把合法产品包打成
// 跨产品冲突并连带作废它的利用面。
func productDirNames(root string) ([]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		if isPackContainerDir(name) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// sortedVocabIDs 返回按 id 升序的键，让 issue 顺序不随 map 迭代次序抖动。
func sortedVocabIDs(byID map[string][]*productVocabulary) []string {
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// otherProducts 返回组里除 me 以外的产品名（升序），用于 issue 文案。
func otherProducts(group []*productVocabulary, me string) []string {
	out := make([]string, 0, len(group))
	for _, v := range group {
		if v.product != me {
			out = append(out, v.product)
		}
	}
	sort.Strings(out)
	return out
}

// withoutEntry 返回去掉一个元素后的新切片（不改入参）。
func withoutEntry(list []string, drop string) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if v != drop {
			out = append(out, v)
		}
	}
	return out
}

// cloneBoolSet 复制一份集合，供「本阶段判定不受本阶段结果影响」使用。
func cloneBoolSet(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
