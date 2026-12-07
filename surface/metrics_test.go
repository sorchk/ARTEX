package surface

import (
	"testing"
)

// 本文件覆盖漏洞知识包阶段 6 的「度量」口径（DESIGN-v2 §2.9）。
//
// 关键点：度量计数**不受展示用摘要的截断影响**（summaryMaxArmed=8 /
// summaryMaxParked=12 / summaryMaxNA=8），所以这里用真实知识包夹具 +
// 足够多的 scope，把计数口径压实。

// metricsTestScope 造一批 scope。资产 id 与 host id 一一对应，
// 这样 host scope 的 clause 也能被满足。
func metricsTestScope(n int) []AssetScope {
	out := make([]AssetScope, 0, n)
	for i := 1; i <= n; i++ {
		id := int64(i)
		out = append(out, AssetScope{AssetID: id, HostID: id})
	}
	return out
}

// TestMetricsCountsPerEntryScope 守住计数单位：一个 (entry, scope) 组合
// 只算一次，n-a / parked / armed 各归各的。
func TestMetricsCountsPerEntryScope(t *testing.T) {
	p := loadPack(t)
	scopes := metricsTestScope(3)

	// 只给 net.http_service：h2 的 sql_alias_exec 需要 db.query_read，
	// 因此它应该是 parked（缺前置），而不是 armed。
	caps := NewCapSet()
	for _, scope := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: scope.AssetID})
	}
	m := p.Metrics(caps, nil, nil, scopes, nil)
	if m == nil {
		t.Fatal("Metrics 返回 nil")
	}
	if m.Granted != len(scopes) {
		t.Fatalf("granted=%d，期望 %d", m.Granted, len(scopes))
	}
	// 总计数必须等于 entry 数 × scope 数。
	wantTotal := len(p.Entries) * len(scopes)
	gotTotal := m.Armed + m.Parked + m.NA + m.Unknown
	if gotTotal != wantTotal {
		t.Fatalf("计数合计=%d，期望 %d（entry %d × scope %d）", gotTotal, wantTotal, len(p.Entries), len(scopes))
	}
	if m.Armed == 0 || m.Parked == 0 {
		t.Fatalf("armed=%d parked=%d：两者都不该为空", m.Armed, m.Parked)
	}
	// h2 sql_alias_exec 需要 db.query_read@asset，只有 http 时必须 parked。
	entry, ok := p.EntryByID("sql_alias_exec")
	if !ok {
		t.Fatal("找不到 sql_alias_exec")
	}
	v := p.EvalEntry(entry, AssetScope{AssetID: 1, HostID: 1}, caps, nil)
	if v.Verdict != VerdictParked {
		t.Fatalf("sql_alias_exec 在只有 net.http_service 时应 parked，实际 %s", v.Verdict)
	}
}

// TestMetricsVersionUnknownRatio 守住 ratio 的分母口径：VersionUnknown /
// (Armed + Parked)，分母为 0 时取 0。
func TestMetricsVersionUnknownRatio(t *testing.T) {
	p := loadPack(t)
	scopes := metricsTestScope(1)

	// 空能力集：所有 entry 都缺前置 → 全 parked；版本未知只在 all_of/any_of
	// 都满足后才判，所以这里 VersionUnknown 应为 0，ratio 为 0。
	caps := NewCapSet()
	m := p.Metrics(caps, nil, nil, scopes, nil)
	if m.VersionUnknownRatio != 0 {
		t.Fatalf("空能力集时 ratio=%v，期望 0", m.VersionUnknownRatio)
	}
	if m.Armed+m.Parked == 0 {
		t.Fatalf("期望至少有 parked：armed=%d parked=%d", m.Armed, m.Parked)
	}

	// 给足 db.query_read：h2 的面会走到版本判断，版本未知 → probe 策略仍 armed，
	// 但 VersionUnknown 标记为真。
	caps = NewCapSet()
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 1})
	m = p.Metrics(caps, nil, nil, scopes, nil)
	if m.VersionUnknown == 0 {
		t.Fatalf("版本未知时应计入 version_unknown：armed=%d parked=%d", m.Armed, m.Parked)
	}
	want := float64(m.VersionUnknown) / float64(m.Armed+m.Parked)
	if m.VersionUnknownRatio != want {
		t.Fatalf("ratio=%v，期望 %v", m.VersionUnknownRatio, want)
	}
	if m.VersionUnknownRatio < 0 || m.VersionUnknownRatio > 1 {
		t.Fatalf("ratio 越界: %v", m.VersionUnknownRatio)
	}
}

// TestMetricsMissedSignals 覆盖漏判候选：断言授了某个有 signal 规则的 cap，
// 而那条规则没命中 → 记一条候选；命中了 → 不记。
func TestMetricsMissedSignals(t *testing.T) {
	p := loadPack(t)
	key := CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 7}

	// 情况一：断言授了 db.query_read，但 sig_db_query_read 没命中。
	res := &EvalResult{
		Caps:             NewCapSet(),
		Notes:            map[CapabilityKey]string{},
		FiredSignals:     map[string]bool{},
		AssertionGranted: map[CapabilityKey]struct{}{key: {}},
	}
	caps := NewCapSet()
	caps.Add(key)
	m := p.Metrics(caps, nil, nil, nil, res)
	if len(m.MissedSignals) != 1 {
		t.Fatalf("漏判候选数=%d，期望 1：%+v", len(m.MissedSignals), m.MissedSignals)
	}
	got := m.MissedSignals[0]
	if got.Cap != "db.query_read" || got.Scope != ScopeAsset || got.ScopeRef != 7 {
		t.Fatalf("漏判候选字段不对: %+v", got)
	}
	found := false
	for _, id := range got.Signals {
		if id == "sig_db_query_read" {
			found = true
		}
	}
	if !found {
		t.Fatalf("漏判候选应列出 sig_db_query_read：%+v", got.Signals)
	}

	// 情况二：signal 命中了 → 不产生候选。
	res.FiredSignals["sig_db_query_read"] = true
	m = p.Metrics(caps, nil, nil, nil, res)
	if len(m.MissedSignals) != 0 {
		t.Fatalf("signal 命中后不应有漏判候选：%+v", m.MissedSignals)
	}

	// 情况三：能力没有任何 signal 规则 → 无法判定漏判，不产生候选。
	res = &EvalResult{
		FiredSignals:     map[string]bool{},
		AssertionGranted: map[CapabilityKey]struct{}{{Cap: "net.internal_reach", Scope: ScopeAsset, ScopeRef: 1}: {}},
	}
	m = p.Metrics(caps, nil, nil, nil, res)
	if len(m.MissedSignals) != 0 {
		t.Fatalf("无 signal 规则的能力不应产生漏判候选：%+v", m.MissedSignals)
	}
}

// TestEvaluateRecordsFiredSignalsAndAssertions 守住 Evaluate 的两个新字段：
// 断言授的能力进 AssertionGranted，命中的规则进 FiredSignals。
func TestEvaluateRecordsFiredSignalsAndAssertions(t *testing.T) {
	p := loadPack(t)
	fact := Fact{
		ID:         1,
		Summary:    "查询结果返回了库表名",
		Confidence: "observed",
		AssetIDs:   []int64{7},
		Assertions: []Assertion{{
			CapID:         "db.query_read",
			Scope:         ScopeAsset,
			ScopeRef:      7,
			EvidenceQuote: "查询结果返回了库表名",
			Polarity:      PolarityPositive,
		}},
	}
	res := p.Evaluate(EvalInput{Facts: []Fact{fact}})
	if res.FiredSignals == nil || res.AssertionGranted == nil {
		t.Fatal("FiredSignals / AssertionGranted 不能为 nil")
	}
	key := CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 7}
	if _, ok := res.AssertionGranted[key]; !ok {
		t.Fatalf("AssertionGranted 应含 %s：%+v", key, res.AssertionGranted)
	}
	if !res.FiredSignals["sig_db_query_read"] {
		t.Fatalf("FiredSignals 应含 sig_db_query_read：%+v", res.FiredSignals)
	}

	// 没有断言时，两个集合都应为空但非 nil。
	plain := p.Evaluate(EvalInput{})
	if plain.FiredSignals == nil || plain.AssertionGranted == nil {
		t.Fatal("空输入时两个 map 也不能为 nil")
	}
	if len(plain.FiredSignals) != 0 || len(plain.AssertionGranted) != 0 {
		t.Fatalf("空输入时两个集合应为空：%+v %+v", plain.FiredSignals, plain.AssertionGranted)
	}
}

// TestMetricsOrphanGrants 覆盖过授候选：没有任何 entry 需要的 cap 是孤儿。
func TestMetricsOrphanGrants(t *testing.T) {
	p := loadPack(t)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "net.reverse_connect", Scope: ScopeAsset, ScopeRef: 1})
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 1})
	m := p.Metrics(caps, nil, nil, nil, nil)
	orphan := map[string]bool{}
	for _, o := range m.OrphanGrants {
		orphan[o.Cap] = true
	}
	// net.reverse_connect 是 log4j_jndi_rce 的 any_of 分支之一，需要它 →
	// 不是孤儿。
	if orphan["net.reverse_connect"] {
		t.Fatalf("net.reverse_connect 是 log4j_jndi_rce 的 any_of 前置，不该判孤儿：%+v", m.OrphanGrants)
	}
	// db.query_read 是 h2 两条面的 all_of 前置 → 不是孤儿。
	if orphan["db.query_read"] {
		t.Fatalf("db.query_read 是 h2 的 all_of 前置，不该判孤儿：%+v", m.OrphanGrants)
	}

	// 换一个真孤儿：没有任何 entry 需要它。
	caps = NewCapSet()
	caps.Add(CapabilityKey{Cap: "net.dns_control", Scope: ScopeOrigin, ScopeRef: 0})
	m = p.Metrics(caps, nil, nil, nil, nil)
	if len(m.OrphanGrants) != 1 {
		t.Fatalf("孤儿数=%d，期望 1：%+v", len(m.OrphanGrants), m.OrphanGrants)
	}
	if m.OrphanGrants[0].Cap != "net.dns_control" || m.OrphanGrants[0].Scope != ScopeOrigin {
		t.Fatalf("孤儿记录字段不对: %+v", m.OrphanGrants[0])
	}
}

// TestMetricsOrphanGrantReverseConnect 明确守住设计稿里的例子：
// net.reverse_connect 只出现在 any_of 分支里，仍然算「有 entry 需要」。
func TestMetricsOrphanGrantReverseConnect(t *testing.T) {
	p := loadPack(t)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "net.reverse_connect", Scope: ScopeAsset, ScopeRef: 1})
	m := p.Metrics(caps, nil, nil, nil, nil)
	for _, o := range m.OrphanGrants {
		if o.Cap == "net.reverse_connect" {
			t.Fatalf("net.reverse_connect 不该判孤儿：%+v", m.OrphanGrants)
		}
	}
}

// TestMetricsNARecords 覆盖 n/a 复核记录：版本落在区间外时记一条并带原因。
func TestMetricsNARecords(t *testing.T) {
	p := loadPack(t)
	scopes := metricsTestScope(1)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 1})
	versions := map[string][]VersionEvidence{
		"h2": {{Product: "h2", Version: "1.4.100", RawQuote: "H2 1.4.100", Confidence: "observed"}},
	}
	m := p.Metrics(caps, nil, versions, scopes, nil)
	if len(m.NARecords) == 0 {
		t.Fatalf("版本落在区间外时应有 n/a 记录：armed=%d parked=%d na=%d", m.Armed, m.Parked, m.NA)
	}
	if m.NA != len(m.NARecords) {
		t.Fatalf("NA 计数=%d 与记录数=%d 不一致", m.NA, len(m.NARecords))
	}
	var found bool
	for _, rec := range m.NARecords {
		if rec.Entry == "sql_alias_exec" {
			found = true
			if rec.Reason == "" {
				t.Fatal("n/a 记录必须带原因")
			}
			if rec.AssetID != 1 || rec.HostID != 1 {
				t.Fatalf("n/a 记录的资产/主机不对: %+v", rec)
			}
			if rec.Name == "" {
				t.Fatal("n/a 记录必须带 entry 名称")
			}
		}
	}
	if !found {
		t.Fatalf("未找到 sql_alias_exec 的 n/a 记录：%+v", m.NARecords)
	}
}

// TestMetricsNilResult 不许 panic。
func TestMetricsNilResult(t *testing.T) {
	p := loadPack(t)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: 1})
	m := p.Metrics(caps, nil, nil, metricsTestScope(2), nil)
	if m == nil {
		t.Fatal("Metrics(nil res) 返回 nil")
	}
	if m.Granted != 1 {
		t.Fatalf("granted=%d，期望 1", m.Granted)
	}
	if m.MissedSignals == nil || m.OrphanGrants == nil || m.NARecords == nil {
		t.Fatal("三个候选列表都不能为 nil")
	}
}

// TestMetricsStableOrder 保证同样输入两次调用输出一致（可比对）。
func TestMetricsStableOrder(t *testing.T) {
	p := loadPack(t)
	scopes := metricsTestScope(4)
	caps := NewCapSet()
	for _, scope := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: scope.AssetID})
		caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: scope.AssetID})
	}
	versions := map[string][]VersionEvidence{
		"h2": {{Product: "h2", Version: "1.4.100", Confidence: "observed"}},
	}
	res := &EvalResult{
		FiredSignals: map[string]bool{},
		AssertionGranted: map[CapabilityKey]struct{}{
			{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 2}:    {},
			{Cap: "net.dns_control", Scope: ScopeOrigin, ScopeRef: 0}: {},
		},
	}
	first := p.Metrics(caps, nil, versions, scopes, res)
	second := p.Metrics(caps, nil, versions, scopes, res)
	if first.Armed != second.Armed || first.Parked != second.Parked ||
		first.NA != second.NA || first.Unknown != second.Unknown ||
		first.VersionUnknown != second.VersionUnknown ||
		first.VersionUnknownRatio != second.VersionUnknownRatio {
		t.Fatalf("两次调用的计数不一致：%+v vs %+v", first, second)
	}
	if len(first.MissedSignals) != len(second.MissedSignals) {
		t.Fatalf("漏判候选数不一致：%d vs %d", len(first.MissedSignals), len(second.MissedSignals))
	}
	for i := range first.MissedSignals {
		if first.MissedSignals[i].Cap != second.MissedSignals[i].Cap {
			t.Fatalf("漏判候选顺序不稳定：%+v vs %+v", first.MissedSignals, second.MissedSignals)
		}
	}
	if len(first.NARecords) != len(second.NARecords) {
		t.Fatalf("n/a 记录数不一致：%d vs %d", len(first.NARecords), len(second.NARecords))
	}
	for i := range first.NARecords {
		if first.NARecords[i].Entry != second.NARecords[i].Entry ||
			first.NARecords[i].AssetID != second.NARecords[i].AssetID {
			t.Fatalf("n/a 记录顺序不稳定：%+v vs %+v", first.NARecords, second.NARecords)
		}
	}
	// MissedSignals 按 Cap 排序。
	for i := 1; i < len(first.MissedSignals); i++ {
		if first.MissedSignals[i-1].Cap > first.MissedSignals[i].Cap {
			t.Fatalf("MissedSignals 未按 Cap 排序：%+v", first.MissedSignals)
		}
	}
	// OrphanGrants 按 Cap 排序。
	for i := 1; i < len(first.OrphanGrants); i++ {
		if first.OrphanGrants[i-1].Cap > first.OrphanGrants[i].Cap {
			t.Fatalf("OrphanGrants 未按 Cap 排序：%+v", first.OrphanGrants)
		}
	}
}

// TestMetricsNotAffectedBySummaryTruncation 度量必须全量统计：
// 展示用的摘要会截断（summaryMaxParked=12），度量不受影响。
func TestMetricsNotAffectedBySummaryTruncation(t *testing.T) {
	p := loadPack(t)
	scopes := metricsTestScope(20)
	caps := NewCapSet()
	for _, scope := range scopes {
		caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: scope.AssetID})
	}
	m := p.Metrics(caps, nil, nil, scopes, nil)
	if m.Parked <= summaryMaxParked {
		t.Fatalf("parked=%d 期望超过展示上限 %d，否则测不出截断影响", m.Parked, summaryMaxParked)
	}
	summary := p.Summarize(caps, nil, nil, scopes, 0, 0)
	if summary != nil && len(summary.Parked) > summaryMaxParked {
		t.Fatalf("展示摘要的 parked 应被截断到 %d，实际 %d", summaryMaxParked, len(summary.Parked))
	}
}
