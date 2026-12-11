package surface

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// 漏洞知识包阶段 1：分层布局嗅探与加载骨架。
//
// 兼容期两种布局并存，加载器按布局嗅探后分派：
//   - 分层布局（LayoutLayered）：根层放基线词表 capabilities.yaml +
//     signals.yaml，每个产品一个目录 <product>/playbook.yaml +
//     <product>/vulns.jsonl。
//   - 老布局（LayoutLegacy）：根层 capabilities.yaml + signals.yaml，
//     playbooks/*.yaml + vulns/*.jsonl 两个子目录。
//
// 两种布局加载出的 Pack 必须一致；老布局路径的行为（错误文案、返回时机、
// SourceFile 取值）保持字节级不变。
//
// 遵守的两条硬约束：
//   - 聚合器跳过所有 "." 开头的目录：它们是草稿区（.drafts/），不是产品。
//   - 坏产品不打挂全局：单个产品加载失败只跳过该产品，记一条 PackIssue。

// PackLayout 是知识包的磁盘布局。
type PackLayout string

const (
	// LayoutLayered 是分层布局：根层基线词表 + 每产品一个目录。
	LayoutLayered PackLayout = "layered"
	// LayoutLegacy 是老布局：playbooks/ + vulns/ 两个子目录。
	LayoutLegacy PackLayout = "legacy"
)

// PackIssue.Kind 的固定取值。渲染层按 Kind 决定页面标红的文案。
const (
	// IssueLayout 表示目录布局本身不合规。
	IssueLayout = "layout"
	// IssueOverrideUndeclared 表示产品覆盖了未声明的 id。
	IssueOverrideUndeclared = "override_undeclared"
	// IssueOverrideCrossProduct 表示产品覆盖了别的产品的条目。
	IssueOverrideCrossProduct = "override_cross_product"
	// IssueOverrideImpact 表示覆盖会削弱既有判定，已拒绝。
	IssueOverrideImpact = "override_impact"
	// IssuePrivateCapShared 表示私有能力被跨产品共享。
	IssuePrivateCapShared = "private_cap_shared"
	// IssueSignalOverrideRejected 表示信号覆盖被拒绝。
	IssueSignalOverrideRejected = "signal_override_rejected"
	// IssueProductLoadFailed 表示该产品包加载失败，已被整体跳过。
	IssueProductLoadFailed = "product_load_failed"
	// IssueOverrideMalformed 表示产品覆盖文件本身有结构问题（空 id 条目、
	// 同一文件里重复的 id、id 形状非法）。
	//
	// 刻意**不是** fatal：这三种情况的合并结果是既有的、写明的语义（空 id
	// 忽略、重复 id 后者胜），改成整包跳过会改掉活包的词表；这里只要求它
	// "说出来"——校验器对这三种都是硬错，作者不该在 Go 侧看到一片安静。
	IssueOverrideMalformed = "override_malformed"
)

// PackIssue 是一次加载中被跳过/降级的地方。它是页面标红的依据：坏产品不再
// 让整包加载失败，而是变成一条可展示的 issue。
type PackIssue struct {
	// Product 是出问题的产品名（目录名）；与具体产品无关时为 ""。
	Product string
	// Kind 是 issue 类别，取值见 Issue* 常量。
	Kind string
	// Ref 是出问题的文件，相对包目录（如 "alpha/playbook.yaml"）。
	Ref string
	// Message 是给人看的说明。
	Message string
}

// detectLayout 嗅探 dir 用的是哪种布局：任意一个非 "." 开头的一级子目录里
// 有 playbook.yaml 就是分层布局，否则按老布局读。
//
// 容器目录白名单在这里同样生效：容器目录（tests/、examples/、__pycache__ 等）
// 永远不会被 loadLayered 当产品加载，所以它们里面出现 playbook.yaml 也不能
// 把整包翻成分层布局——否则会出现「布局判定说有产品、产品扫描却跳过它」
// 的静默丢包：容器里的内容既不加载也不报错。
func detectLayout(dir string) PackLayout {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return LayoutLegacy
	}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		if isPackContainerDir(name) {
			continue
		}
		if fileExists(filepath.Join(dir, name, "playbook.yaml")) {
			return LayoutLayered
		}
	}
	return LayoutLegacy
}

// noteLayoutIssues 在嗅探回落成老布局时，把"看着是产品目录、却没有
// playbook.yaml"的一级子目录记成 IssueLayout。
//
// 为什么需要它：分层包里若所有产品都坏掉（没有任何 <product>/playbook.yaml），
// 嗅探只能回落成老布局，于是加载会"成功"得到一个空包——坏包既没打挂全局，
// 也没在页面上标红，这正是全局约束要求避免的静默丢包。老布局自己的两个容器
// 目录 playbooks/ 与 vulns/ 不是产品，不算。
func (p *Pack) noteLayoutIssues(dir string) {
	for _, name := range strayProductDirs(dir) {
		p.Issues = append(p.Issues, PackIssue{
			Product: name,
			Kind:    IssueLayout,
			Ref:     name,
			Message: "surface: 该目录像是分层布局的产品目录，但缺少 " + name + "/playbook.yaml，未加载到任何利用面",
		})
	}
}

// packContainerDirs 是知识包里「不是产品」的容器目录名白名单。
//
// 分层布局把包根的每一个非 "." 开头一级目录都当产品，于是知识包里这些容器
// 目录会被误当成缺 playbook.yaml 的产品目录、记一条 product_load_failed
// issue，把整个知识包在页面上标红。config.KnowledgeDir() 默认就指向仓库里
// 这个 knowledge/vuln，所以这是真实加载路径上的问题，不是假想问题。
//
// 白名单是白名单，不是「只认含 playbook.yaml 的目录」那种宽松做法：白名单外
// 的目录缺 playbook.yaml 照样要报 product_load_failed——「产品目录丢了
// playbook.yaml」必须显式炸出来，不能变成静默丢包。
//
//   - playbooks/ vulns/：老布局的两个容器目录
//   - tests/ examples/：校验器与示例的存放处
//   - __pycache__：Python 跑过之后留下的字节码目录
var packContainerDirs = map[string]bool{
	"playbooks":   true,
	"vulns":       true,
	"tests":       true,
	"examples":    true,
	"__pycache__": true,
}

// isPackContainerDir 报告目录名是否属于容器目录白名单。
func isPackContainerDir(name string) bool {
	return packContainerDirs[name]
}

// IsPackContainerDir reports whether a top-level directory name belongs to the
// container whitelist (playbooks/、vulns/、tests/、examples/、__pycache__ …):
// it is part of the pack layout and never a product.
//
// It is the exported face of isPackContainerDir for callers outside this
// package (the server's pack file API refuses to treat these as products).
// 名单只有一份：加新容器目录时改上表即可，server 侧不会漏。
func IsPackContainerDir(name string) bool {
	return isPackContainerDir(name)
}

// strayProductDirs 返回一级子目录里「像产品目录但没有 playbook.yaml」的目录名
// （升序）。"." 开头的草稿区、以及容器目录白名单（playbooks/、vulns/、
// tests/、examples/、__pycache__/）都不算。
func strayProductDirs(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		if isPackContainerDir(name) {
			continue
		}
		if !holdsProductFile(filepath.Join(dir, name)) {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// holdsProductFile 报告目录里是否有分层布局的产品级文件（playbook.yaml、
// vulns.jsonl，或产品级覆盖用的 capabilities.yaml / signals.yaml）。
// 只看扩展名，因为 playbook.yaml 恰恰是"缺了"的那个文件；只有 .md 之类
// 文档的目录（如老包里的 examples/）不算产品目录。
func holdsProductFile(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".jsonl") {
			return true
		}
	}
	return false
}

// loadLegacy 读老布局。这里是改造前 Load 的四步原样搬迁：行为、
// 错误文案与 SourceFile 取值都不变。
func (p *Pack) loadLegacy(dir string) error {
	if err := p.loadCapabilities(filepath.Join(dir, "capabilities.yaml")); err != nil {
		return err
	}
	if err := p.loadSignals(filepath.Join(dir, "signals.yaml")); err != nil {
		return err
	}
	if err := p.loadPlaybooks(filepath.Join(dir, "playbooks")); err != nil {
		return err
	}
	if err := p.loadVulns(filepath.Join(dir, "vulns")); err != nil {
		return err
	}
	return nil
}

// loadLayered 读分层布局：根层基线词表 + 每产品一个目录。
//
// 根层基线文件不存在时不报错（基线缺失＝空基线），产品包自带的完整词表
// 照常可用；基线存在却是空能力表时沿用既有报错文案。产品级的加载错误不
// 外抛，只跳过该产品并记 issue。
func (p *Pack) loadLayered(dir string) error {
	capPath := filepath.Join(dir, "capabilities.yaml")
	if fileExists(capPath) {
		if err := p.loadCapabilities(capPath); err != nil {
			return err
		}
	}
	sigPath := filepath.Join(dir, "signals.yaml")
	if fileExists(sigPath) {
		if err := p.loadSignals(sigPath); err != nil {
			return err
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	products := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") {
			continue // 非目录（如 README.md）与草稿区都不是产品
		}
		if isPackContainerDir(name) {
			continue // 容器目录（tests/、examples/、__pycache__ 等）不是产品
		}
		products = append(products, name)
	}
	sort.Strings(products)

	// 先定停用集合（<产品>/status.yaml）。停用的产品**不加载**：它的利用面、
	// CVE、tech 规则、能力覆盖与 signal 覆盖一条都不进包——「不加载」比
	// 「加载后再撤回」更干净，撤回只对已经进来的东西才有意义。
	disabled := p.markDisabledProducts(dir, products)
	disabledSet := map[string]bool{}
	for _, name := range disabled {
		disabledSet[name] = true
	}
	for _, product := range products {
		if disabledSet[product] {
			continue
		}
		p.loadProduct(dir, product)
	}

	// 覆盖校验放在最后：影响面与跨产品冲突都要看全体产品的有效词表，边加载
	// 边判会让结果依赖目录顺序。它从不返回错误，坏包只跳过自身并留 issue。
	_ = p.applyProductVocabularies(dir)

	// signal / tech 覆盖接在能力覆盖之后：signal 覆盖的放行条件之一是「它授予的
	// 是声明方的私有能力」，而私有能力是上一步落表之后才看得见的。
	_ = p.applyProductSignalOverrides(dir)

	// 被判要跳过的产品包整体作废：词表不进包（recordCapabilityOverrides
	// 已按跳过集合写过），它的利用面与 CVE 也一并撤掉，issue 留在
	// Pack.Issues 里让页面标红。loadProduct 阶段已回滚的失败产品在这里只是
	// 再过滤一次（没有残留条目）。
	skipped := p.skippedProducts()
	// 停用的产品与作废的产品同一条过滤线：根层 signals.yaml 的 tech 规则按
	// product 字段归属，不撤就会让停用的产品照样授能力（只停用加载是不够的）。
	for _, name := range disabled {
		skipped[name] = true
	}
	loaded := products
	if len(skipped) > 0 {
		p.Entries = withoutSkippedEntries(p.Entries, skipped)
		p.Vulns = withoutSkippedVulns(p.Vulns, skipped)
		// tech 规则也要撤（评审 F12）：<PACK_ROOT>/signals.yaml 的 techs 按
		// product 字段归属，而 ExtractVersions 会给匹配上的 tech 授出
		// info.version / info.banner 并落版本证据。只撤利用面与 CVE、留着它的
		// tech，等于跳过只跳了一半：被判作废的产品照样能被指纹、照样授能力。
		p.Techs = withoutSkippedTechs(p.Techs, skipped)
		// Products 只列**真的加载了**的产品。原来它列的是「发现到的产品目录」，
		// 消费者（页面、概览计数、任何按 Products 遍历的代码）会把已经整体撤掉
		// 的产品当成在线产品——这是评审点名的 API 陷阱。作废的产品名改放
		// SkippedProducts，明细仍在 Issues 里（页面据此标红）。
		loaded = withoutSkippedNames(products, skipped)
	}
	p.Products = loaded
	return nil
}

// loadProduct 读一个产品目录：<product>/playbook.yaml 是必需的，
// <product>/vulns.jsonl 缺失即无 CVE（不报错）。
//
// 任何一步失败都把这个产品整体撤掉（连同它已加进 Pack 的利用面与 CVE），
// 记一条 product_load_failed issue 后返回；其余产品不受影响。
func (p *Pack) loadProduct(root, product string) {
	entriesBefore, vulnsBefore := len(p.Entries), len(p.Vulns)
	fail := func(ref string, cause error) {
		p.Entries = p.Entries[:entriesBefore]
		p.Vulns = p.Vulns[:vulnsBefore]
		p.Issues = append(p.Issues, PackIssue{
			Product: product,
			Kind:    IssueProductLoadFailed,
			Ref:     ref,
			Message: cause.Error(),
		})
	}

	playbookRef := product + "/playbook.yaml"
	playbookPath := filepath.Join(root, product, "playbook.yaml")
	var pb Playbook
	if err := readYAML(playbookPath, &pb); err != nil {
		fail(playbookRef, err)
		return
	}
	// 产品身份只有一个口径：产品目录名。
	//
	// playbook 的 product 字段必须与目录名完全一致（大小写敏感、不归一化）。
	// 不一致时三处归属会各走各的：利用面按 playbook 字段归属、覆盖文件按目录名
	// 查找、CVE 按 jsonl 字段归属——被判作废的产品的利用面撤都撤不掉（issue 记
	// 的是目录名，过滤用的是 playbook 字段）。所以这里显式炸出来：整个产品包
	// 判为加载失败（product_load_failed），其余产品不受影响。
	if pb.Product != "" && pb.Product != product {
		fail(playbookRef, fmt.Errorf(
			"surface: %s 的 product 字段 %q 与产品目录名 %q 不一致（目录名必须与 playbook 的 product 字段完全一致，大小写敏感、不归一化）",
			playbookPath, pb.Product, product))
		return
	}
	pb.Product = product
	for i := range pb.Entries {
		e := pb.Entries[i]
		if e.Entry == "" {
			fail(playbookRef, fmt.Errorf("surface: %s 里有 entry 缺少 entry id", playbookPath))
			return
		}
		if e.Product == "" {
			e.Product = pb.Product
		}
		e.SourceFile = playbookRef
		p.Entries = append(p.Entries, e)
	}

	// vulns.jsonl 缺失＝该产品没有 CVE，不是错误；存在但读不了或 JSON 坏
	// 才是产品加载失败。
	vulnsPath := filepath.Join(root, product, "vulns.jsonl")
	if fileExists(vulnsPath) {
		if err := p.loadVulnFile(vulnsPath); err != nil {
			fail(product+"/vulns.jsonl", err)
			return
		}
		// CVE 也按产品目录名归属：分层布局里产品身份就是目录名，vulns.jsonl
		// 里的 product 字段不参与归属判断（口径不统一的话，被判作废的产品的
		// CVE 同样撤不掉）。
		for i := vulnsBefore; i < len(p.Vulns); i++ {
			p.Vulns[i].Product = product
		}
	}
}

// fileExists 报告 path 是否存在（跟随符号链接）。基线文件"存在但读不动"由
// readYAML 报错，不在这里静默吞掉。
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
