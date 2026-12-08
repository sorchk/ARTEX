package surface

import (
	"strings"
	"testing"
)

// 本文件覆盖 parked 列表的**按 entry 聚合**口径。
//
// 背景：真实任务的 planner prompt 被撑到 69KB（关闭知识包的对照组只有
// 17KB）。根因不是 prompt 变长本身，而是 parked 按 (entry, scope) 对收集：
// 同一个 entry 在 3 个 scope 上都 parked 就被写 3 遍，Missing 列表也跟着
// 重复 3 遍，提示文本里 bladex_sqli_updatexml 出现了 3–6 次。
//
// 一个「还差前置能力」的利用面就是一个缺口：planner 要补的是那个能力，
// 不是同一个能力在几个资产上重复缺。聚合后每个 entry 只留一条，记录取
// missing 最少的那个 scope（离解锁最近的那个资产）。

// dedupScopes 造 n 个资产 id 与 host id 一一对应的 scope。
func dedupScopes(n int) []AssetScope {
	out := make([]AssetScope, 0, n)
	for i := 1; i <= n; i++ {
		id := int64(i)
		out = append(out, AssetScope{AssetID: id, HostID: id})
	}
	return out
}

// parkedEntry 返回 summary 里指定 entry 的那条记录。
func parkedEntry(t *testing.T, s *Summary, entry string) ParkedSurface {
	t.Helper()
	for _, ps := range s.Parked {
		if ps.Entry == entry {
			return ps
		}
	}
	t.Fatalf("parked 列表里没有 %s，实际有 %v", entry, parkedEntries(s))
	return ParkedSurface{}
}

// parkedEntries 列出 summary 里的所有 entry id（按出现顺序）。
func parkedEntries(s *Summary) []string {
	out := make([]string, 0, len(s.Parked))
	for _, ps := range s.Parked {
		out = append(out, ps.Entry)
	}
	return out
}

// countParked 统计 summary 里某个 entry 出现了几遍。
func countParked(s *Summary, entry string) int {
	n := 0
	for _, ps := range s.Parked {
		if ps.Entry == entry {
			n++
		}
	}
	return n
}

// TestParkedAggregatedPerEntryAcrossScopes 是这次修复的核心断言：同一个
// entry 在 3 个 scope 上都 parked 时，parked 列表里它只出现 1 次。
//
// 修复前它会出现 3 次，每条都带着一份同样的 Missing —— planner 看到的是
// 三条一模一样的待办，prompt 却为此付出了三倍的字数。
func TestParkedAggregatedPerEntryAcrossScopes(t *testing.T) {
	p := loadPack(t)
	scopes := dedupScopes(3)

	// 只给 net.http_service：bladex 的 sqli 条目需要 auth.session_admin，
	// 于是它在三个资产上都是 parked。
	caps := NewCapSet()
	for _, sc := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: sc.AssetID})
	}

	s := p.Summarize(caps, nil, nil, scopes, 3, 8)
	if s == nil {
		t.Fatal("Summarize must not return nil")
	}

	const entry = "bladex_sqli_updatexml"
	if got := countParked(s, entry); got != 1 {
		t.Fatalf("同一 entry 在 3 个 scope 上 parked 时只应有 1 条，实际 %d 条: %v",
			got, parkedEntries(s))
	}

	// 别的 entry 也只能各占一条。
	seen := map[string]bool{}
	for _, ps := range s.Parked {
		if seen[ps.Entry] {
			t.Fatalf("parked 列表里 %s 出现了多次: %v", ps.Entry, parkedEntries(s))
		}
		seen[ps.Entry] = true
	}
}

// TestParkedPickScopeWithFewestMissing 守住聚合口径里的选择规则：一条
// parked 记录取「missing 最少」的那个 scope，因为那是离解锁最近、planner
// 最该去补的资产。
//
// 夹具用真实知识包里的 bladex_import_user_role_escalation：它需要
// net.http_service + auth.session_user + db.query_write 三个前置。资产 1
// 已经有普通用户会话（只缺 db.query_write），资产 2/3 连会话都没有
// （缺两个）。因此这条记录必须落在资产 1 上。
func TestParkedPickScopeWithFewestMissing(t *testing.T) {
	p := loadPack(t)
	scopes := dedupScopes(3)

	caps := NewCapSet()
	for _, sc := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: sc.AssetID})
	}
	// 只有资产 1 持有普通用户会话。
	caps.Add(CapabilityKey{Cap: "auth.session_user", Scope: ScopeAsset, ScopeRef: 1})

	s := p.Summarize(caps, nil, nil, scopes, 3, 8)

	const entry = "bladex_import_user_role_escalation"
	ps := parkedEntry(t, s, entry)
	if ps.AssetID != 1 {
		t.Fatalf("应取 missing 最少的 scope（资产 1，缺 1 个能力），实际资产 %d", ps.AssetID)
	}
	if ps.HostID != 1 {
		t.Fatalf("HostID 应跟随所选 scope，实际 %d", ps.HostID)
	}
	if len(ps.Missing) != 1 || ps.Missing[0].Cap != "db.query_write" {
		t.Fatalf("所选 scope 上只应缺 db.query_write，实际 %+v", ps.Missing)
	}
}

// TestParkedTieBrokenBySmallestAssetID 守住并列时的确定性：missing 一样少
// 时取 AssetID 最小的那个 scope。渲染出来的文本必须两轮一致，否则同一份
// 提示每次都不一样，diff 也没法看。
func TestParkedTieBrokenBySmallestAssetID(t *testing.T) {
	p := loadPack(t)
	scopes := dedupScopes(3)

	caps := NewCapSet()
	for _, sc := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: sc.AssetID})
	}

	s := p.Summarize(caps, nil, nil, scopes, 3, 8)

	const entry = "bladex_sqli_updatexml"
	ps := parkedEntry(t, s, entry)
	if ps.AssetID != 1 {
		t.Fatalf("missing 并列时应取 AssetID 最小的 scope，实际 %d", ps.AssetID)
	}
}

// TestParkedMissingDeduplicatedByCapScope 守住 Missing 内部的去重：同一个
// cap@scope 在一条 parked 记录里只出现一次。
//
// 真实包里 bladex_jwt_signkey_forge 用的是 any_of，判定为 parked 时会把
// 每个分支的缺口都列出来（info.source_code@asset 与 info.config_file@asset
// 各一次）。同一个 cap@scope 被写两遍就是两行一模一样的「缺 xxx」。
func TestParkedMissingDeduplicatedByCapScope(t *testing.T) {
	p := loadPack(t)
	scopes := dedupScopes(2)

	caps := NewCapSet()
	for _, sc := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: sc.AssetID})
	}

	s := p.Summarize(caps, nil, nil, scopes, 3, 8)

	for _, ps := range s.Parked {
		seen := map[string]bool{}
		for _, m := range ps.Missing {
			key := m.Cap + "@" + m.Scope
			if seen[key] {
				t.Fatalf("%s 的 Missing 里 %s 出现了多次: %+v", ps.Entry, key, ps.Missing)
			}
			seen[key] = true
		}
	}
}

// TestArmedEntryNotRepeatedInParked 守住「已经 armed 的面不再进 parked」：
// 它现在就能打，再在待办里列一遍是噪音，而且 planner 会以为还要去补前置。
//
// 夹具：只给 db.query_read@asset，h2 的两条 entry 就会 armed；同一个资产
// 上不能又在 parked 里出现。
func TestArmedEntryNotRepeatedInParked(t *testing.T) {
	p := loadPack(t)
	scopes := dedupScopes(1)

	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 1})

	s := p.Summarize(caps, nil, nil, scopes, 3, 8)
	if len(s.Armed) == 0 {
		t.Fatal("夹具失效：应当有 armed 的利用面")
	}
	for _, a := range s.Armed {
		if countParked(s, a.Entry) != 0 {
			t.Fatalf("armed 的 %s 不该再出现在 parked 里: %v", a.Entry, parkedEntries(s))
		}
	}
}

// TestParkedTruncationCountsEntries 守住展示上限的新口径：summaryMaxParked
// 限制的是**不同 entry 的条数**，不再是 (entry, scope) 对数。
//
// 夹具是 15 个各自缺一项的合成条目，铺在 3 个 scope 上。修复前上限算的是
// 对数：同一个 entry 在 3 个 scope 上就吃掉 3 个名额，planner 实际只看到
// 4 个不同的面。现在 15 个不同的 entry 进去，出来的是 12 个**不同**的
// entry。
func TestParkedTruncationCountsEntries(t *testing.T) {
	pack := syntheticPack(15)

	scopes := dedupScopes(3)
	caps := NewCapSet()

	s := pack.Summarize(caps, nil, nil, scopes, 3, 8)
	if len(s.Parked) != summaryMaxParked {
		t.Fatalf("parked 应被截断到 %d 条，实际 %d", summaryMaxParked, len(s.Parked))
	}
	// 截断出来的每一条都必须是不同的 entry —— 这正是新口径的要点：
	// 上限花在 entry 上，不是花在 (entry, scope) 对上。
	seen := map[string]bool{}
	for _, ps := range s.Parked {
		if seen[ps.Entry] {
			t.Fatalf("parked 里 %s 重复了: %v", ps.Entry, parkedEntries(s))
		}
		seen[ps.Entry] = true
	}
	if len(seen) != summaryMaxParked {
		t.Fatalf("parked 应是 %d 个不同的 entry，实际 %d 个", summaryMaxParked, len(seen))
	}
}

// syntheticPack 造一个只含 n 个合成条目的知识包。
//
// 每个条目各缺一项互不相同的能力，在任何 scope 上都是 parked：合成条目
// 不带版本条件，all_of 里的能力又不授予，所以判定只看 all_of，必然
// parked。
func syntheticPack(n int) *Pack {
	p := &Pack{Capabilities: map[string]Capability{}}
	for i := 0; i < n; i++ {
		p.Entries = append(p.Entries, Entry{
			Entry:   "synthetic_parked_" + itoa(int64(i)),
			Name:    "合成 parked 条目 " + itoa(int64(i)),
			Surface: "synthetic",
			Requires: Requires{
				AllOf: []Clause{{Cap: "never.granted.cap." + itoa(int64(i)), Scope: ScopeAsset}},
			},
		})
	}
	return p
}

// TestArmedButTruncatedEntryNotInParked 守住一个容易漏的角落。
//
// armed 列表自己也有上限（summaryMaxArmed=8）：一个 entry 在资产 1 上 armed
// 但排不进前 8 名时，它根本不在 s.Armed 里。若「armed 的不进 parked」只
// 按 s.Armed 判断，这个 entry 就会又出现在 parked 里 —— planner 会同时看到
// 「现在就能打」和「还差前置能力」两行自相矛盾的提示。
//
// 夹具：13 个合成条目在同一资产上 armed，它们挤不进 8 名的上限，但
// 必须一个都不进 parked。
func TestArmedButTruncatedEntryNotInParked(t *testing.T) {
	p := loadPack(t)

	// 复制一份包，把 13 个「只需要 net.http_service」的合成条目加进去。
	pack := *p
	pack.Entries = append([]Entry{}, p.Entries...)
	for i := 0; i < 13; i++ {
		pack.Entries = append(pack.Entries, Entry{
			Entry:   "synthetic_armed_" + itoa(int64(i)),
			Name:    "合成 armed 条目 " + itoa(int64(i)),
			Surface: "synthetic",
			Requires: Requires{
				AllOf: []Clause{{Cap: "net.http_service", Scope: ScopeAsset}},
			},
		})
	}

	scopes := dedupScopes(1)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: 1})

	// 预算放开：这里要的是「armed 的条目多到挤不进 8 名的上限」，不是
	// 排程策略本身。
	s := pack.Summarize(caps, nil, nil, scopes, 0, 0)
	if len(s.Armed) != summaryMaxArmed {
		t.Fatalf("夹具失效：armed 应被截断到 %d 条，实际 %d", summaryMaxArmed, len(s.Armed))
	}
	// 至少要有一个合成 armed 条目被挤出 8 名的上限（它不在 s.Armed 里），
	// 否则这个用例测不到东西。
	if len(s.Armed) != summaryMaxArmed {
		t.Fatalf("夹具失效：armed 应被截断到 %d 条，实际 %d", summaryMaxArmed, len(s.Armed))
	}
	// 13 个合成 armed 条目不可能全进 8 名的上限，必然有被截断的。
	if !hasSyntheticArmedBeyondLimit(s, &pack) {
		t.Fatalf("夹具失效：应当存在 armed 但被截断的合成条目")
	}
	for _, ps := range s.Parked {
		if strings.HasPrefix(ps.Entry, "synthetic_armed_") {
			t.Fatalf("armed 的 %s 不该出现在 parked 里: %v", ps.Entry, parkedEntries(s))
		}
	}
}

// hasSyntheticArmedBeyondLimit 报告是否存在「合成 armed 条目既不在 armed
// 列表（被上限截断）也不在 parked 列表」的情况 —— 这正是要被守住的状态。
func hasSyntheticArmedBeyondLimit(s *Summary, pack *Pack) bool {
	armed := map[string]bool{}
	for _, a := range s.Armed {
		armed[a.Entry] = true
	}
	for _, e := range pack.Entries {
		if !strings.HasPrefix(e.Entry, "synthetic_armed_") || armed[e.Entry] {
			continue
		}
		if countParked(s, e.Entry) == 0 {
			return true
		}
	}
	return false
}

// TestParkedLimitIsPerEntryNotPerScope 守住上限口径的另一半：同一个 entry
// 在多个 scope 上 parked 不会吃掉多个名额。
func TestParkedLimitIsPerEntryNotPerScope(t *testing.T) {
	p := loadPack(t)
	scopes := dedupScopes(5)

	caps := NewCapSet()
	for _, sc := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: sc.AssetID})
	}

	s := p.Summarize(caps, nil, nil, scopes, 3, 8)
	seen := map[string]bool{}
	for _, ps := range s.Parked {
		if seen[ps.Entry] {
			t.Fatalf("parked 里 %s 重复了: %v", ps.Entry, parkedEntries(s))
		}
		seen[ps.Entry] = true
	}
	// 5 个 scope 上 parked 的 entry 数量与 1 个 scope 时相同。
	one := p.Summarize(caps, nil, nil, dedupScopes(1), 3, 8)
	if len(s.Parked) != len(one.Parked) {
		t.Fatalf("scope 数不应改变 parked 的条数：%d（5 scope） vs %d（1 scope）",
			len(s.Parked), len(one.Parked))
	}
}

// TestRenderSummaryEmptyWhenSummaryEmpty 守住旁路语义：Summary 全空时
// RenderSummary 必须返回空串 —— 关闭知识包的任务，prompt 一个字节都不能
// 变。
func TestRenderSummaryEmptyWhenSummaryEmpty(t *testing.T) {
	p := loadPack(t)
	if got := p.RenderSummary(&Summary{}); got != "" {
		t.Fatalf("空 Summary 必须渲染成空串，实际 %q", got)
	}
	if got := p.RenderSummary(nil); got != "" {
		t.Fatalf("nil Summary 必须渲染成空串，实际 %q", got)
	}
	// 带 MissingCaps 但没有 armed/parked/granted 的 Summary 同样不该出声：
	// MissingCaps 是 worker 的词表，不是 planner 的态势文本。
	if got := p.RenderSummary(&Summary{MissingCaps: []string{"db.query_read"}}); got != "" {
		t.Fatalf("只有 MissingCaps 的 Summary 不该渲染出文本，实际 %q", got)
	}
}

// oldStyleParked 复刻修复前 Pack.Summarize 收集 parked 的那段逻辑：逐
// (entry, scope) 对收集，撞上展示上限就跳过。
//
// 它只活在测试里，是「去重前」的对照实现。
func oldStyleParked(p *Pack, caps *CapSet, scopes []AssetScope) []ParkedSurface {
	var out []ParkedSurface
	for _, e := range p.Entries {
		for _, sc := range scopes {
			v := p.EvalEntry(e, sc, caps, nil)
			if v.Verdict != VerdictParked {
				continue
			}
			if len(out) >= summaryMaxParked {
				continue
			}
			ps := ParkedSurface{
				Entry:          e.Entry,
				Name:           e.Name,
				Surface:        e.Surface,
				CVEs:           e.CVEs,
				AssetID:        sc.AssetID,
				HostID:         sc.HostID,
				VersionUnknown: v.VersionUnknown,
			}
			for _, mk := range v.Missing {
				brief := p.Brief(mk.Cap)
				ps.Missing = append(ps.Missing, MissingNeed{
					Cap:   mk.Cap,
					Scope: mk.Scope,
					Name:  brief.Name,
					How:   brief.How,
				})
			}
			out = append(out, ps)
		}
	}
	return out
}

// capSetOf 把一个能力清单收成集合。
func capSetOf(caps []CapabilityBrief) map[string]bool {
	out := map[string]bool{}
	for _, c := range caps {
		out[c.Cap] = true
	}
	return out
}

// TestRelevantCapsUnchangedByDeduplication 是这次修复里最容易悄悄坏掉的
// 一处：RelevantCaps 是 worker 的「可断言能力」词表，它不能因为
// parked 去重而缩水。
//
// 修复前，词表是从 parked 列表的 Missing 里收的；同一个 cap 出现在多个
// scope 上时，add() 里的 seen 会把它去掉 —— 所以「同一 entry 在 3 个
// scope 上重复」并不改变能力集合本身，改变的只是来源路径。去重后集合
// 必须还是同一个集合。
//
// 对照实现用 oldStyleParked（修复前的逐对收集）复现旧行为。
func TestRelevantCapsUnchangedByDeduplication(t *testing.T) {
	p := loadPack(t)
	scopes := dedupScopes(3)

	caps := NewCapSet()
	for _, sc := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: sc.AssetID})
	}
	caps.Add(CapabilityKey{Cap: "auth.session_user", Scope: ScopeAsset, ScopeRef: 1})

	s := p.Summarize(caps, nil, nil, scopes, 3, 8)

	// 修复前的行为：词表来自逐对收集的 parked 列表。
	old := capSetOf(p.RelevantCaps(&Summary{
		Granted: s.Granted,
		Parked:  oldStyleParked(p, caps, scopes),
	}))
	// 修复后的行为：词表来自聚合后的 Summary。
	got := capSetOf(p.RelevantCaps(s))

	// 去重前的集合（不受展示上限影响的全集）：同一 cap 在多个 scope 上
	// 出现时被 add() 的 seen 去掉，所以集合就是各 entry 缺口的并集。
	want := map[string]bool{}
	for _, e := range p.Entries {
		for _, sc := range scopes {
			v := p.EvalEntry(e, sc, caps, nil)
			if v.Verdict != VerdictParked {
				continue
			}
			for _, mk := range v.Missing {
				want[mk.Cap] = true
			}
		}
	}
	for _, g := range s.Granted {
		want[g.Cap] = true
	}

	if len(got) != len(want) {
		t.Fatalf("去重后 worker 的能力词表与去重前不一致：去重前 %d 个，去重后 %d 个\n去重前 %v\n去重后 %v",
			len(want), len(got), want, got)
	}
	for cap := range want {
		if !got[cap] {
			t.Fatalf("能力 %s 在去重后从词表里丢了", cap)
		}
	}

	// 展示上限截断掉的 parked 对，绝不能让词表变小：新集合必须包含修复前
	// 那份列表给出的全部能力。
	for cap := range old {
		if !got[cap] {
			t.Fatalf("能力 %s 在修复前的词表里有，去重后没了 —— worker 的词表不能缩水", cap)
		}
	}
}

// TestRelevantCapsStillCoversParkedGaps 守住 worker 词表的另一半：去重后
// 词表里必须还留着 parked 记录上的缺口，否则 worker 不会去断言它们。
func TestRelevantCapsStillCoversParkedGaps(t *testing.T) {
	p := loadPack(t)
	scopes := dedupScopes(2)

	caps := NewCapSet()
	for _, sc := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: sc.AssetID})
	}

	s := p.Summarize(caps, nil, nil, scopes, 3, 8)
	got := map[string]bool{}
	for _, c := range p.RelevantCaps(s) {
		got[c.Cap] = true
	}
	for _, ps := range s.Parked {
		for _, m := range ps.Missing {
			if !got[m.Cap] {
				t.Fatalf("parked 的缺口 %s 必须留在 worker 的词表里", m.Cap)
			}
		}
	}
}

// TestMissingCapsIsSortedUnion 守住新字段的形状：MissingCaps 是所有
// (entry, scope) parked 缺口能力的并集，去重且有序。
func TestMissingCapsIsSortedUnion(t *testing.T) {
	p := loadPack(t)
	scopes := dedupScopes(3)

	caps := NewCapSet()
	for _, sc := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: sc.AssetID})
	}

	s := p.Summarize(caps, nil, nil, scopes, 3, 8)
	if len(s.MissingCaps) == 0 {
		t.Fatal("有 parked 面时 MissingCaps 不该为空")
	}
	for i := 1; i < len(s.MissingCaps); i++ {
		if s.MissingCaps[i-1] > s.MissingCaps[i] {
			t.Fatalf("MissingCaps 未排序: %v", s.MissingCaps)
		}
	}
	// 并集：每个 cap 只出现一次。
	seen := map[string]bool{}
	for _, c := range s.MissingCaps {
		if seen[c] {
			t.Fatalf("MissingCaps 里 %s 重复了: %v", c, s.MissingCaps)
		}
		seen[c] = true
	}
	// 全集：所有 parked 评估里的缺口都要在并集里，包括那些没有进入
	// parked 列表的（被 armed 条目盖掉的、或者被上限截断的）。
	for _, e := range p.Entries {
		for _, sc := range scopes {
			v := p.EvalEntry(e, sc, caps, nil)
			if v.Verdict != VerdictParked {
				continue
			}
			for _, mk := range v.Missing {
				if !seen[mk.Cap] {
					t.Fatalf("并集里缺了 %s", mk.Cap)
				}
			}
		}
	}
}

// TestRenderSummaryKeepsStructure 守住渲染结构不变：planner 靠固定段落
// 识别态势块，所以段落标题和「缺 xxx@scope」的行都不能动。
//
// 顺带把提示文本的体积钉住：同一个 entry 不该再在文本里出现多次。
func TestRenderSummaryKeepsStructure(t *testing.T) {
	p := loadPack(t)
	scopes := dedupScopes(3)

	caps := NewCapSet()
	for _, sc := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: sc.AssetID})
	}

	s := p.Summarize(caps, nil, nil, scopes, 3, 8)
	text := p.RenderSummary(s)
	if text == "" {
		t.Fatal("有 parked 面时必须渲染出态势文本")
	}
	for _, want := range []string{"【漏洞知识包 · 能力态势】", "还差前置能力（先补这些，补上就解锁）：", "缺 ", "怎么拿："} {
		if !strings.Contains(text, want) {
			t.Fatalf("态势文本必须保留段落 %q:\n%s", want, text)
		}
	}
	// 每个 entry 只出现一次。
	for _, ps := range s.Parked {
		if n := strings.Count(text, "· "+ps.Entry+"（"); n != 1 {
			t.Fatalf("entry %s 在提示文本里出现了 %d 次，应为 1 次:\n%s", ps.Entry, n, text)
		}
	}
}
