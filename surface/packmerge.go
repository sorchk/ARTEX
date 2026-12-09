package surface

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// 漏洞知识包阶段 2：产品覆盖文件的解析与六态合并。
//
// 分层布局里每个产品目录可以放一份 <product>/capabilities.yaml 覆盖根层基线
// 词表。这份文件是「增量」而不是「替换」：没写到的能力一律继承基线，所以
// 有效表 = 基线全量 + 产品私有 + 显式覆盖。
//
// 对文件里的每个条目按下面的顺序判一个态（顺序是硬约束，后态以前态不成立
// 为前提）：
//  1. 基线没有该 id        → 产品私有能力：直接进有效表。
//  2. 基线有、内容逐字段相同 → 等同继承：有效表沿用基线，不算覆盖。
//  3. 基线有、内容不同、已在 overrides 声明 → 显式覆盖：有效表用产品版本。
//  4. 基线有、内容不同、未声明             → 未声明漂移：产品包整体跳过。
//  5. overrides 声明了 id 但文件里没有该条目 → 声明缺失：产品包整体跳过。
//
// 为什么未声明漂移要跳过整个产品包：覆盖文件里一条没声明的改动，既可能是
// 有意的口径调整（那就该写 reason），也可能是手滑抄错了一个字段。后者会让
// 判定在无人察觉的情况下变松，与其猜，不如红着脸停下。

// OverrideDecl 是覆盖文件头 overrides 列表里的一条声明。改动基线已有条目
// 必须在 capabilities 之外再在这里申明一次，reason 说明为什么改。
type OverrideDecl struct {
	ID     string `yaml:"id"`
	Reason string `yaml:"reason"`
	// AllowCrossProduct 表示声明者已知该覆盖会影响别的产品，仍要改。
	// 是否真的放行由影响面规则决定，这里只负责把它读进来。
	AllowCrossProduct bool `yaml:"allow_cross_product"`
}

// capabilityOverrideFile 是 <product>/capabilities.yaml 的磁盘形状。
type capabilityOverrideFile struct {
	Version      int            `yaml:"version"`
	Overrides    []OverrideDecl `yaml:"overrides"`
	Capabilities []Capability   `yaml:"capabilities"`
}

// capabilityIDRe 是能力 id 的形状：<domain>.<name>。
//
// 规范源是 knowledge/vuln/validate.py 的 ID_RE，这里把同一把尺子拿到 Go 侧，
// 好让"作者必须过的校验器"和"真正吃文件的加载器"对同一个文件说同一句话。
var capabilityIDRe = regexp.MustCompile(`^[a-z][a-z0-9]*\.[a-z0-9_]+$`)

// overrideMalformedStillLoads 是 override_malformed 一类问题统一的后半句。
//
// 这类问题**不会**让产品包整体作废（不是 fatal），包照常加载，只是这一条覆盖
// 的写法有问题。消息里必须把这句写明，否则用户看到"标红"就以为整包没了
// （评审 N6）。
const overrideMalformedStillLoads = "产品包仍会加载（这条只标红覆盖写法，不会让整包作废）"

// capabilityOverrideProblems 检查一份产品级 capabilities.yaml 的结构问题：
// 空 id 条目、同一文件里重复出现的 id、id 形状非法。
//
// 这些都是「加载器静默容忍、校验器硬拒」的形状。这里不改合并结果（保持既有
// 语义），只把它们变成 issue——写回接口据此直接回 400，加载期则在包里标出来。
func capabilityOverrideProblems(product string, caps []Capability) []PackIssue {
	issues := make([]PackIssue, 0)
	seen := make(map[string]bool, len(caps))
	for i, c := range caps {
		id := strings.TrimSpace(c.ID)
		if id == "" {
			issues = append(issues, PackIssue{
				Product: product,
				Kind:    IssueOverrideMalformed,
				Ref:     fmt.Sprintf("capabilities[%d]", i),
				Message: "能力条目缺少 id：这条条目会被静默忽略，请补上 id 或删掉它；" + overrideMalformedStillLoads,
			})
			continue
		}
		if !capabilityIDRe.MatchString(id) {
			issues = append(issues, PackIssue{
				Product: product,
				Kind:    IssueOverrideMalformed,
				Ref:     id,
				Message: "能力 id " + id + " 形状非法（应为 <domain>.<name>，如 db.query_read）；" + overrideMalformedStillLoads,
			})
		}
		if seen[id] {
			issues = append(issues, PackIssue{
				Product: product,
				Kind:    IssueOverrideMalformed,
				Ref:     id,
				Message: "能力 id " + id + " 在本文件里重复出现：只有最后一条会生效；" + overrideMalformedStillLoads,
			})
			continue
		}
		seen[id] = true
	}
	return issues
}

// CheckCapabilityOverrideContent 对一份产品级 capabilities.yaml 的**内容**做结构
// 自检，返回与加载期完全同一套判定产生的 issue（同一个函数，不另抄一份）。
//
// 写回接口（PUT /api/knowledge/packs/{product}/files/{path}）用它挡住会让加载器
// 和校验器各说各话的内容：作者不该在 validate.py 那里看到绿、写回之后才发现
// 条目被丢了。
func CheckCapabilityOverrideContent(product, content string) ([]PackIssue, error) {
	var f capabilityOverrideFile
	if err := yaml.Unmarshal([]byte(content), &f); err != nil {
		return nil, fmt.Errorf("内容不是合法 YAML: %v", err)
	}
	return capabilityOverrideProblems(product, f.Capabilities), nil
}

// loadCapabilityOverrides 读一个产品的覆盖文件。
//
// 文件不存在时返回零值 + 一个满足 errors.Is(err, os.ErrNotExist) 的错误：
// 调用方据此判定该产品「继承基线」，而不是加载失败。
func loadCapabilityOverrides(path string) (capabilityOverrideFile, error) {
	var f capabilityOverrideFile
	if err := readYAML(path, &f); err != nil {
		return capabilityOverrideFile{}, err
	}
	return f, nil
}

// mergeCapabilityOverrides 把一份覆盖文件合并到基线上，返回该产品的有效能力表。
//
// 返回的 effective 是「基线全量 + 产品私有 + 显式覆盖」，order 是与之对应的
// 稳定 id 顺序（基线 id 升序在前，产品私有 id 按文件顺序接在后面）。
// ok=false 表示该产品包必须被跳过：此时 effective/order 为 nil，调用方只能
// 用 issues 去标红，不许拿这张表继续干活。
func mergeCapabilityOverrides(base map[string]Capability, decls []OverrideDecl, caps []Capability, product string) (effective map[string]Capability, order []string, issues []PackIssue, ok bool) {
	ok = true
	issue := func(ref, message string) {
		ok = false
		issues = append(issues, PackIssue{
			Product: product,
			Kind:    IssueOverrideUndeclared,
			Ref:     ref,
			Message: message,
		})
	}

	// 声明有效的条件是 id 与 reason 都非空：空 reason 的声明等于没声明，
	// 不允许靠它把一条漂移"合法化"。
	//
	// 无效声明已经就这个 id 报了唯一一次错，后面不再对同一条目追加"未声明
	// 漂移"，否则同一个根因会被说两遍。
	declared := make(map[string]OverrideDecl, len(decls))
	rejected := make(map[string]bool, len(decls))
	for _, d := range decls {
		if d.ID == "" {
			issue("", "覆盖声明缺少 id，视为无效声明")
			continue
		}
		if strings.TrimSpace(d.Reason) == "" {
			issue(d.ID, "覆盖声明 "+d.ID+" 缺少 reason，视为未在 overrides 中声明")
			rejected[d.ID] = true
			continue
		}
		declared[d.ID] = d
	}

	// 结构问题（空 id / 重复 id / id 形状）只报告，不改变合并结果。
	issues = append(issues, capabilityOverrideProblems(product, caps)...)

	effective = make(map[string]Capability, len(base)+len(caps))
	baseOrder := make([]string, 0, len(base))
	for id, c := range base {
		baseOrder = append(baseOrder, id)
		effective[id] = c
	}
	sort.Strings(baseOrder)
	order = baseOrder

	inFile := make(map[string]bool, len(caps))
	for _, c := range caps {
		if c.ID == "" {
			continue
		}
		bc, inBase := base[c.ID]
		_, isDeclared := declared[c.ID]
		switch {
		case !inBase:
			// 产品私有能力：允许，直接进全局词表。
			if !inFile[c.ID] {
				order = append(order, c.ID)
			}
			effective[c.ID] = c
		case capabilityContentEqual(bc, c):
			// 等同继承：写全了基线内容但没改，有效表沿用基线条目。
			effective[c.ID] = bc
		case isDeclared:
			// 显式覆盖：产品版本进有效表，覆盖记录由记录侧落地。
			effective[c.ID] = c
		default:
			// 未声明漂移：不猜意图，整包拦下让人补声明。
			if !rejected[c.ID] {
				issue(c.ID, "覆盖条目 "+c.ID+" 未在 overrides 中声明（与基线不同）")
			}
		}
		inFile[c.ID] = true
	}

	// 声明了却没有对应条目：不是"想继承"的表达方式（继承就是别写），
	// 更可能是删条目时忘了删声明，两边不一致一律拦下。
	absent := make([]string, 0, len(declared))
	for id := range declared {
		if !inFile[id] {
			absent = append(absent, id)
		}
	}
	sort.Strings(absent)
	for _, id := range absent {
		issue(id, "overrides 声明了 "+id+"，但文件里没有该条目")
	}

	if !ok {
		return nil, nil, issues, false
	}
	return effective, order, issues, true
}

// recordCapabilityOverrides 把一次合并结果挂到 Pack 上：有效表按产品保存，
// 与基线不同的条目记进 Overridden，供页面显示「此能力被 N 个产品覆盖」。
//
// 只在该产品确实有覆盖文件时调用：没有覆盖文件的产品不该在
// ProductCapabilities 里留键，读方一律回落基线。
func (p *Pack) recordCapabilityOverrides(product string, effective map[string]Capability) {
	if p.ProductCapabilities == nil {
		p.ProductCapabilities = map[string]map[string]Capability{}
	}
	if p.Overridden == nil {
		p.Overridden = map[string][]string{}
	}
	p.ProductCapabilities[product] = effective

	changed := make([]string, 0)
	for id, c := range effective {
		bc, inBase := p.Capabilities[id]
		if !inBase {
			continue // 产品私有能力不是覆盖
		}
		if capabilityContentEqual(bc, c) {
			continue
		}
		changed = append(changed, id)
	}
	sort.Strings(changed)
	for _, id := range changed {
		p.Overridden[id] = append(p.Overridden[id], product)
	}
}

// capabilityContentEqual 逐字段比较两条能力定义，用来区分「等同继承」与
// 「显式覆盖」。Scopes/Implies 是集合（顺序无关），GrantedBy/Grants 按去空格
// 后比较——这两种写法差异不改变语义，不该逼产品去写一份覆盖声明。
func capabilityContentEqual(a, b Capability) bool {
	return a.ID == b.ID &&
		a.Name == b.Name &&
		a.Category == b.Category &&
		a.Negative == b.Negative &&
		a.Deprecated == b.Deprecated &&
		strings.TrimSpace(a.GrantedBy) == strings.TrimSpace(b.GrantedBy) &&
		strings.TrimSpace(a.Grants) == strings.TrimSpace(b.Grants) &&
		stringSetEqual(a.Scopes, b.Scopes) &&
		stringSetEqual(a.Implies, b.Implies)
}

// stringSetEqual 按集合比较两个字符串切片：顺序无关，重复项不计。
func stringSetEqual(a, b []string) bool {
	as, bs := stringSet(a), stringSet(b)
	if len(as) != len(bs) {
		return false
	}
	for v := range as {
		if _, ok := bs[v]; !ok {
			return false
		}
	}
	return true
}

// stringSet 把切片折成集合（元素去空格）。
func stringSet(in []string) map[string]struct{} {
	out := make(map[string]struct{}, len(in))
	for _, v := range in {
		out[strings.TrimSpace(v)] = struct{}{}
	}
	return out
}
