package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/surface"
)

// 本文件覆盖漏洞知识包阶段 6「度量」的 agent 层接线。
//
// 详见 knowledge/vuln/DESIGN-v2.md §2.9。
//
// 测的是两件事：
//  1. Detail JSON 装得下人工复核要用的全部东西（漏判候选 / 过授候选 / n/a
//     复核记录 / 版本证据原文与 fact id），而且空的时候是 `[]` 不是 `null`；
//  2. 开关关闭时是彻底的 no-op —— 不落库、不打日志、不改 prompt。
//
// 夹具用的是真实知识包（knowledge/vuln），能力 id、signal id、entry id 都是
// 从 yaml 实测出来的，不是凭记忆写的。

// metricFixture 是一个真实知识包度量出来的结果。
type metricFixture struct {
	Metrics  *surface.KnowledgeMetrics
	Versions map[string][]surface.VersionEvidence
}

// newMetricFixture 用真实知识包造一份度量结果。
//
// 这份夹具刻意覆盖三类候选各一条：
//   - 漏判候选：worker 断言授了 db.query_read@asset/1，而知识包对
//     db.query_read 有规则 sig_db_query_read 却一条都没命中；
//   - 过授候选：net.dns_control@origin 没有任何 entry 需要它；
//   - n/a 复核：h2 版本 1.4.100 落在 >=1.4.197 之外，h2 的面被判 n/a。
//
// 版本证据带上 raw_quote 与 fact id（42），因为 n/a 复核要看的正是这两样。
func newMetricFixture(t *testing.T) metricFixture {
	t.Helper()
	pack, err := surface.Load("../knowledge/vuln")
	if err != nil {
		t.Skipf("知识包不可用，跳过: %v", err)
	}

	caps := surface.NewCapSet()
	caps.Add(surface.CapabilityKey{Cap: "db.query_read", Scope: "asset", ScopeRef: 1})
	caps.Add(surface.CapabilityKey{Cap: "net.dns_control", Scope: "origin", ScopeRef: 0})

	scopes := []surface.AssetScope{{AssetID: 1, HostID: 1}}

	versions := map[string][]surface.VersionEvidence{
		"h2": {{
			Product:    "h2",
			Version:    "1.4.100",
			RawQuote:   "响应头 Server: H2/1.4.100",
			SourceFact: 42,
			Confidence: "observed",
		}},
	}

	// 断言授了 db.query_read@asset/1，但没有任何 signal 规则命中 → 漏判候选。
	res := &surface.EvalResult{
		Caps:         caps,
		Notes:        map[surface.CapabilityKey]string{},
		Versions:     versions,
		FiredSignals: map[string]bool{},
		AssertionGranted: map[surface.CapabilityKey]struct{}{
			{Cap: "db.query_read", Scope: "asset", ScopeRef: 1}: {},
		},
	}

	m := pack.Metrics(caps, res.Notes, versions, scopes, res)
	if m == nil {
		t.Fatal("Metrics 返回 nil")
	}
	return metricFixture{Metrics: m, Versions: versions}
}

// detailDoc is the parsed Detail JSON. The field names must match what the
// reviewer sees in the database, so they are spelled out here once.
type detailDoc struct {
	MissedSignals []struct {
		Cap      string   `json:"cap"`
		Scope    string   `json:"scope"`
		ScopeRef int64    `json:"scope_ref"`
		Signals  []string `json:"signals"`
	} `json:"missed_signals"`
	OrphanGrants []struct {
		Cap      string `json:"cap"`
		Scope    string `json:"scope"`
		ScopeRef int64  `json:"scope_ref"`
	} `json:"orphan_grants"`
	NARecords []struct {
		Entry   string `json:"entry"`
		Name    string `json:"name"`
		Reason  string `json:"reason"`
		AssetID int64  `json:"asset_id"`
		HostID  int64  `json:"host_id"`
	} `json:"na_records"`
	Versions []struct {
		Product      string `json:"product"`
		Version      string `json:"version"`
		RawQuote     string `json:"raw_quote"`
		SourceFactID int64  `json:"source_fact_id"`
		Confidence   string `json:"confidence"`
	} `json:"versions"`
}

// TestBuildMetricDetailCarriesEveryCandidate 是本文件的主测试：Detail 里
// 必须能还原出三类候选与版本证据，一个都不能少、不能错。
func TestBuildMetricDetailCarriesEveryCandidate(t *testing.T) {
	fx := newMetricFixture(t)

	raw, err := buildMetricDetail(fx.Metrics, fx.Versions)
	if err != nil {
		t.Fatalf("buildMetricDetail: %v", err)
	}
	if !json.Valid(raw) {
		t.Fatalf("Detail 不是合法 JSON: %s", raw)
	}

	var doc detailDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Detail 解析失败: %v (%s)", err, raw)
	}

	// --- 漏判候选 ---
	if len(doc.MissedSignals) != len(fx.Metrics.MissedSignals) {
		t.Fatalf("漏判候选条数不一致: detail=%d metrics=%d", len(doc.MissedSignals), len(fx.Metrics.MissedSignals))
	}
	if len(doc.MissedSignals) != 1 {
		t.Fatalf("漏判候选条数=%d，期望 1: %+v", len(doc.MissedSignals), doc.MissedSignals)
	}
	ms := doc.MissedSignals[0]
	if ms.Cap != "db.query_read" || ms.Scope != "asset" || ms.ScopeRef != 1 {
		t.Fatalf("漏判候选字段不对: %+v", ms)
	}
	foundSignal := false
	for _, id := range ms.Signals {
		if id == "sig_db_query_read" {
			foundSignal = true
		}
	}
	if !foundSignal {
		t.Fatalf("漏判候选应列出 sig_db_query_read（signals.yaml 里的真实规则 id）: %+v", ms.Signals)
	}

	// --- 过授候选 ---
	if len(doc.OrphanGrants) != len(fx.Metrics.OrphanGrants) {
		t.Fatalf("过授候选条数不一致: detail=%d metrics=%d", len(doc.OrphanGrants), len(fx.Metrics.OrphanGrants))
	}
	if len(doc.OrphanGrants) != 1 {
		t.Fatalf("过授候选条数=%d，期望 1: %+v", len(doc.OrphanGrants), doc.OrphanGrants)
	}
	if doc.OrphanGrants[0].Cap != "net.dns_control" || doc.OrphanGrants[0].Scope != "origin" {
		t.Fatalf("过授候选字段不对: %+v", doc.OrphanGrants[0])
	}

	// --- n/a 复核记录 ---
	if len(doc.NARecords) != len(fx.Metrics.NARecords) {
		t.Fatalf("n/a 记录条数不一致: detail=%d metrics=%d", len(doc.NARecords), len(fx.Metrics.NARecords))
	}
	if len(doc.NARecords) == 0 {
		t.Fatal("h2 版本落在区间外，应当有 n/a 记录")
	}
	entries := map[string]bool{}
	for _, rec := range doc.NARecords {
		entries[rec.Entry] = true
		if rec.Reason == "" {
			t.Fatalf("n/a 记录必须带原因: %+v", rec)
		}
		if rec.Name == "" {
			t.Fatalf("n/a 记录必须带 entry 名称: %+v", rec)
		}
		if rec.AssetID != 1 || rec.HostID != 1 {
			t.Fatalf("n/a 记录的资产/主机不对: %+v", rec)
		}
	}
	// sql_alias_exec / sql_file_access 的前置都是 db.query_read@asset，
	// 版本 1.4.100 < 1.4.197 → 两个都判 n/a。
	if !entries["sql_alias_exec"] {
		t.Fatalf("应找到 sql_alias_exec 的 n/a 记录: %+v", doc.NARecords)
	}
	if !entries["sql_file_access"] {
		t.Fatalf("应找到 sql_file_access 的 n/a 记录: %+v", doc.NARecords)
	}

	// --- 版本证据（n/a 复核的原文来源）---
	if len(doc.Versions) != 1 {
		t.Fatalf("版本证据条数=%d，期望 1: %+v", len(doc.Versions), doc.Versions)
	}
	v := doc.Versions[0]
	if v.Product != "h2" || v.Version != "1.4.100" {
		t.Fatalf("版本证据字段不对: %+v", v)
	}
	if v.RawQuote != "响应头 Server: H2/1.4.100" {
		t.Fatalf("版本证据必须能还原原文 raw_quote: %+v", v)
	}
	if v.SourceFactID != 42 {
		t.Fatalf("版本证据必须能还原 fact id: %+v", v)
	}
	if v.Confidence != "observed" {
		t.Fatalf("版本证据必须带 confidence: %+v", v)
	}
}

// TestBuildMetricDetailEmptyIsArrayNotNull 守住 JSON 的形状：空的时候写
// `[]`，不写 `null` —— 复核脚本按数组读，null 会让它炸。
func TestBuildMetricDetailEmptyIsArrayNotNull(t *testing.T) {
	for _, tc := range []struct {
		name string
		m    *surface.KnowledgeMetrics
	}{
		{"nil metrics", nil},
		{"empty metrics", &surface.KnowledgeMetrics{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := buildMetricDetail(tc.m, nil)
			if err != nil {
				t.Fatalf("buildMetricDetail: %v", err)
			}
			if !json.Valid(raw) {
				t.Fatalf("Detail 不是合法 JSON: %s", raw)
			}
			for _, key := range []string{"missed_signals", "orphan_grants", "na_records", "versions"} {
				if !containsSubstring(string(raw), `"`+key+`":[]`) {
					t.Fatalf("%s 段应序列化成 [] 而不是 null: %s", key, raw)
				}
				if containsSubstring(string(raw), `"`+key+`":null`) {
					t.Fatalf("%s 段不能是 null: %s", key, raw)
				}
			}
			// 解析后也必须是空数组而不是 nil。
			var doc detailDoc
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("Detail 解析失败: %v", err)
			}
			if doc.MissedSignals == nil || doc.OrphanGrants == nil || doc.NARecords == nil || doc.Versions == nil {
				t.Fatalf("四段都必须解析成空数组: %s", raw)
			}
		})
	}
}

// TestBuildMetricDetailMissingSignalListIsArray 守住一个边角：一条漏判候选
// 本身没有 signal 列表时，序列化成 [] 而不是 null。
func TestBuildMetricDetailMissingSignalListIsArray(t *testing.T) {
	m := &surface.KnowledgeMetrics{
		MissedSignals: []surface.MissedSignal{{Cap: "db.query_read", Scope: "asset", ScopeRef: 1}},
	}
	raw, err := buildMetricDetail(m, nil)
	if err != nil {
		t.Fatalf("buildMetricDetail: %v", err)
	}
	if !containsSubstring(string(raw), `"signals":[]`) {
		t.Fatalf("缺 signal 列表时应写 []: %s", raw)
	}
}

// TestBuildMetricDetailIsStable 守住「同样输入 → 同样字节」：两轮的 Detail
// 必须能直接 diff，导出才可复现。
func TestBuildMetricDetailIsStable(t *testing.T) {
	fx := newMetricFixture(t)
	first, err := buildMetricDetail(fx.Metrics, fx.Versions)
	if err != nil {
		t.Fatalf("buildMetricDetail: %v", err)
	}
	second, err := buildMetricDetail(fx.Metrics, fx.Versions)
	if err != nil {
		t.Fatalf("buildMetricDetail: %v", err)
	}
	if string(first) != string(second) {
		t.Fatalf("两次构建的 Detail 不一致:\n%s\n%s", first, second)
	}
}

// TestFlattenVersionEvidenceOrder 守住版本证据的顺序：按产品名排，同产品
// 内按 fact id 排 —— fact id 是这里唯一的时序线索。
func TestFlattenVersionEvidenceOrder(t *testing.T) {
	versions := map[string][]surface.VersionEvidence{
		"log4j": {
			{Product: "log4j", Version: "2.17.1", RawQuote: "B", SourceFact: 9},
			{Product: "log4j", Version: "2.14.1", RawQuote: "A", SourceFact: 3},
		},
		"h2": {
			{Product: "h2", Version: "1.4.197", RawQuote: "C", SourceFact: 7},
		},
	}
	out := flattenVersionEvidence(versions)
	if len(out) != 3 {
		t.Fatalf("版本证据条数=%d，期望 3: %+v", len(out), out)
	}
	if out[0].Product != "h2" || out[1].Product != "log4j" || out[2].Product != "log4j" {
		t.Fatalf("未按产品名排序: %+v", out)
	}
	if out[1].SourceFactID != 3 || out[2].SourceFactID != 9 {
		t.Fatalf("同产品内未按 fact id 排序: %+v", out)
	}
}

// TestCollectRoundMetricsNoopWhenKnowledgeOff 是旁路保证。
//
// 开关关着的时候，这一轮**一行度量都不该有**：不产生度量、不落库、不打日志。
// 零值的 *db.AssetStore 就是「关」的状态（db 层的 VulnKnowledgeEnabled 在
// db==nil 时返回 false），所以这里用它当夹具。
func TestCollectRoundMetricsNoopWhenKnowledgeOff(t *testing.T) {
	as := &db.AssetStore{} // 零值资产库：没有连接 → 知识包开关读出来是 false
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	metric, err := collectRoundMetrics(1, as, nil, nil)
	if err != nil {
		t.Fatalf("开关关闭时不应报错: %v", err)
	}
	if metric != nil {
		t.Fatalf("开关关闭时不得产生度量: %+v", metric)
	}
	if got := buf.String(); got != "" {
		t.Fatalf("开关关闭时不该有任何日志输出，实际: %s", got)
	}
}

// TestCollectRoundMetricsNilStoreNoop 同一个旁路保证的另一个入口：连资产
// 库都没有时（as==nil）也是彻底的 no-op。
func TestCollectRoundMetricsNilStoreNoop(t *testing.T) {
	metric, err := collectRoundMetrics(1, nil, nil, nil)
	if err != nil {
		t.Fatalf("as==nil 时不应报错: %v", err)
	}
	if metric != nil {
		t.Fatalf("as==nil 时不得产生度量: %+v", metric)
	}
}

// TestRecordRoundMetricsNoopWhenKnowledgeOff 守住落库那一侧的旁路：开关关闭
// 时 recordRoundMetrics 必须安静返回 —— 不落库、不打日志。
//
// 断言方式是抓日志：落库那一步一定会 log 一行「度量落库失败」（零值资产库
// 没有连接），所以「日志里一条 [knowledge] 都没有」就等于「压根没走到落库」。
func TestRecordRoundMetricsNoopWhenKnowledgeOff(t *testing.T) {
	as := &db.AssetStore{}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)

	recordRoundMetrics(1, as, nil, nil)

	if got := buf.String(); got != "" {
		t.Fatalf("开关关闭时不该有任何日志输出，实际: %s", got)
	}
}

// TestKnowledgeSituationalEmptyWhenOff 守住 prompt 侧的旁路：开关关闭时
// situational 一个字节都不能变（这里是空串）。
func TestKnowledgeSituationalEmptyWhenOff(t *testing.T) {
	if got := knowledgeSituational(1, &db.AssetStore{}, nil); got != "" {
		t.Fatalf("开关关闭时 situational 必须为空串，实际 %q", got)
	}
}

// TestKnowledgeToggleComparisonNilStore 守住薄封装：没有资产库时返回零值，
// 不是错误。
func TestKnowledgeToggleComparisonNilStore(t *testing.T) {
	got, err := KnowledgeToggleComparison(nil)
	if err != nil {
		t.Fatalf("as==nil 时不应报错: %v", err)
	}
	if got.Enabled.Tasks != 0 || got.Disabled.Tasks != 0 {
		t.Fatalf("as==nil 时应返回零值: %+v", got)
	}
}

// TestKnowledgeToggleComparisonContract 记录契约现状。
//
// 数据层的聚合在 db.DB.KnowledgeToggleComparison 上，但 agent 层拿到的只有
// *db.AssetStore，而它内部的 *db.DB 是未导出的，也没有访问器。所以这份封装
// 用接口断言：db 一旦补上
//
//	func (s *AssetStore) KnowledgeToggleComparison() (KnowledgeComparison, error)
//
// 这里就会自动走通，不用再改 agent。
//
// 契约缺口存在时返回 ErrKnowledgeToggleUnavailable；补上之后，零值资产库没有
// 数据库连接，返回的是数据库层的错 —— 不是这个缺口。两种状态都要绿，这样
// db 补契约时这个测试不会反过来把 CI 弄红。
func TestKnowledgeToggleComparisonContract(t *testing.T) {
	_, err := KnowledgeToggleComparison(&db.AssetStore{})
	if err == nil {
		t.Fatal("零值资产库没有连接，应当报错")
	}
	if errors.Is(err, ErrKnowledgeToggleUnavailable) {
		// 契约还没补：这是当前的状态，记下来即可。
		t.Logf("契约缺口仍在：%v", err)
		return
	}
	// 契约已补：此时应该是数据库层的错，不能再是契约缺口。
	t.Logf("契约已补齐，返回数据库层错误：%v", err)
}

// containsSubstring 是一个小工具：判断 JSON 文本里有没有某个片段。
func containsSubstring(haystack, needle string) bool {
	return strings.Contains(haystack, needle)
}
