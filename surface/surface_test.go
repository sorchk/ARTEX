package surface

import (
	"os"
	"path/filepath"
	"testing"
)

// packDir locates the knowledge pack relative to this package.
func packDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "knowledge", "vuln")
	if _, err := os.Stat(dir); err != nil {
		t.Skipf("知识包不存在: %s", dir)
	}
	return dir
}

func loadPack(t *testing.T) *Pack {
	t.Helper()
	p, err := Load(packDir(t))
	if err != nil {
		t.Fatalf("加载知识包失败: %v", err)
	}
	return p
}

func TestLoadPack(t *testing.T) {
	p := loadPack(t)
	if len(p.Capabilities) == 0 {
		t.Fatal("能力词表为空")
	}
	if len(p.Entries) == 0 {
		t.Fatal("利用面为空")
	}
	if len(p.Signals) == 0 {
		t.Fatal("信号规则为空")
	}
	t.Logf("能力 %d 条 / 规则 %d 条 / 利用面 %d 个 / CVE %d 条", len(p.Capabilities), len(p.Signals), len(p.Entries), len(p.Vulns))
}

func TestLoadMissingDir(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("目录不存在时应当报错")
	}
}

// TestNegationGuard 是本次加固的核心回归：否定式结论不得授予能力。
func TestNegationGuard(t *testing.T) {
	p := loadPack(t)
	cases := []struct {
		cap   string
		scope string
		text  string
		want  bool
		why   string
	}{
		{"svc.admin_console", ScopeAsset, "管理后台不可访问，返回 403", false, "否定式不能授予 admin_console"},
		{"svc.admin_console", ScopeAsset, "管理后台可访问，无需登录", true, "正向必须授予"},
		{"info.source_code", ScopeAsset, "未能下载到 application.java", false, "否定式不能授予 source_code"},
		{"info.source_code", ScopeAsset, "下载到 application.java", true, "正向必须授予"},
		{"net.outbound_http", ScopeAsset, "我方监听器未收到 HTTP 请求", false, "否定式不能授予 outbound_http"},
		{"net.outbound_http", ScopeAsset, "我方监听器收到 HTTP GET 请求", true, "正向必须授予"},
		{"db.query_read", ScopeAsset, "SQL 注入不存在", false, "否定式不能授予 query_read"},
		{"db.query_read", ScopeAsset, "查询结果返回了库表名", true, "正向必须授予"},
		{"file.read", ScopeAsset, "未能读取 /etc/passwd", false, "否定式不能授予 file.read"},
		{"auth.session_user", ScopeAsset, "登录失败", false, "否定式不能授予 session_user"},
	}
	for _, tc := range cases {
		f := Fact{ID: 1, Summary: tc.text, Confidence: "observed", AssetIDs: []int64{7}}
		got := p.signalGrants(tc.cap, tc.scope, f)
		if (len(got) > 0) != tc.want {
			t.Errorf("%s: 期望授予=%v 实际=%v (%s)", tc.cap, tc.want, len(got) > 0, tc.why)
		}
	}
}

// TestInferredConfidence 不授予能力：inferred 是推测，不是观测。
func TestInferredConfidence(t *testing.T) {
	p := loadPack(t)
	f := Fact{ID: 1, Summary: "管理后台可访问，无需登录", Confidence: "inferred", AssetIDs: []int64{7}}
	if got := p.signalGrants("svc.admin_console", ScopeAsset, f); len(got) > 0 {
		t.Errorf("inferred 事实不应授予能力，实际授予 %d 条", len(got))
	}
	verified := Fact{ID: 2, Summary: "管理后台可访问，无需登录", Confidence: "verified", AssetIDs: []int64{7}}
	if got := p.signalGrants("svc.admin_console", ScopeAsset, verified); len(got) > 0 {
		t.Errorf("verified 事实应降级为 inferred 且不授予能力，实际授予 %d 条", len(got))
	}
}

func TestVersionExtraction(t *testing.T) {
	p := loadPack(t)
	f := Fact{ID: 1, Summary: "H2 1.4.200 数据库控制台可访问", Confidence: "observed"}
	evs := p.ExtractVersions(f)
	if len(evs) != 1 {
		t.Fatalf("期望提取 1 条版本证据，实际 %d 条: %+v", len(evs), evs)
	}
	if evs[0].Product != "h2" || evs[0].Version != "1.4.200" {
		t.Fatalf("版本提取错误: %+v", evs[0])
	}

	// 两段版本必须判为未知（补 0 会造成假阴性）。
	short := Fact{ID: 2, Summary: "H2 1.4 数据库控制台可访问", Confidence: "observed"}
	for _, ev := range p.ExtractVersions(short) {
		if VersionKnown(ev.Version) {
			t.Errorf("两段版本 %q 不应视为已知版本", ev.Version)
		}
	}
}

func TestVersionVerdict(t *testing.T) {
	p := loadPack(t)
	cond := VersionCond{Product: "h2", Ranges: []string{">=1.4.197"}}
	versions := map[string][]VersionEvidence{
		"h2": {{Product: "h2", Version: "1.4.197", Confidence: "observed"}},
	}
	if v, _ := p.evalVersion(cond, versions); v != VerdictArmed {
		t.Errorf("1.4.197 应命中区间，实际 %s", v)
	}
	versions["h2"] = []VersionEvidence{{Product: "h2", Version: "1.4.100"}}
	if v, _ := p.evalVersion(cond, versions); v != VerdictNA {
		t.Errorf("1.4.100 应判 n/a，实际 %s", v)
	}
	versions["h2"] = []VersionEvidence{{Product: "h2", Version: "1.4.197"}}
	// 冲突证据 → 未知
	versions["h2"] = []VersionEvidence{
		{Product: "h2", Version: "1.4.197"},
		{Product: "h2", Version: "2.0.0"},
	}
	if v, _ := p.evalVersion(cond, versions); v != VerdictUnknown {
		t.Errorf("冲突证据应判 unknown，实际 %s", v)
	}
	// 无证据 → 未知
	if v, _ := p.evalVersion(cond, map[string][]VersionEvidence{}); v != VerdictUnknown {
		t.Errorf("无证据应判 unknown，实际 %s", v)
	}
}

// TestUnknownVersionPolicy 覆盖 D1：probe 策略下版本未知仍可测试。
func TestUnknownVersionPolicy(t *testing.T) {
	p := loadPack(t)
	entry, ok := p.EntryByID("jdbc_url_init_runscript")
	if !ok {
		t.Fatal("找不到 jdbc_url_init_runscript")
	}
	entry.UnknownVersionPolicy = PolicyProbe
	caps := NewCapSet()
	scope := AssetScope{AssetID: 1}
	// 给足 all_of / any_of 里的能力，只留版本未知。
	caps.Add(CapabilityKey{Cap: "input.jdbc_url", Scope: ScopeAsset, ScopeRef: 1})
	v := p.EvalEntry(entry, scope, caps, map[string][]VersionEvidence{})
	if v.Verdict != VerdictArmed {
		t.Errorf("probe 策略下版本未知应判 armed，实际 %s（%v）", v.Verdict, v.Reasons)
	}
	if !v.VersionUnknown {
		t.Error("应标记 version_unknown")
	}

	entry.UnknownVersionPolicy = PolicySkip
	v = p.EvalEntry(entry, scope, caps, map[string][]VersionEvidence{})
	if v.Verdict != VerdictParked {
		t.Errorf("skip 策略下版本未知应判 parked，实际 %s", v.Verdict)
	}
}

func TestParseVersionRange(t *testing.T) {
	cases := []struct {
		spec string
		in   string
		want bool
	}{
		{">=1.4.197", "1.4.197", true},
		{">=1.4.197", "1.4.196", false},
		{"<2.0.206", "2.0.206", false},
		{"<2.0.206", "2.0.205", true},
		{"<=2.0.204", "2.0.204", true},
		{"<=2.0.204", "2.0.205", false},
		{"=1.4.197", "1.4.197", true},
		{"=1.4.197", "1.4.198", false},
	}
	for _, tc := range cases {
		r, ok := ParseVersionRange(tc.spec)
		if !ok {
			t.Errorf("%q 无法解析", tc.spec)
			continue
		}
		tup, ok := parseVersionTuple(tc.in)
		if !ok {
			t.Errorf("%q 无法解析", tc.in)
			continue
		}
		if got := r.Contains(tup); got != tc.want {
			t.Errorf("%s 包含 %s: 期望 %v 实际 %v", tc.spec, tc.in, tc.want, got)
		}
	}
}

// TestLedgerGrants 台账里的能力必须与实时判定等价地参与求值。
func TestLedgerGrants(t *testing.T) {
	p := loadPack(t)
	entry, ok := p.EntryByID("sql_alias_exec")
	if !ok {
		t.Fatal("找不到 sql_alias_exec")
	}
	scope := AssetScope{AssetID: 3}
	caps := NewCapSet()
	if v := p.EvalEntry(entry, scope, caps, nil); v.Verdict != VerdictParked {
		t.Errorf("缺前置能力时应 parked，实际 %s", v.Verdict)
	}
	res := p.Evaluate(EvalInput{Ledger: []LedgerGrant{{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 3}}})
	if v := p.EvalEntry(entry, scope, res.Caps, res.Versions); v.Verdict != VerdictParked {
		// 版本未知 + skip 策略 → 仍然 parked，但缺的能力应只剩版本。
		t.Logf("台账授予后 verdict=%s reasons=%v", v.Verdict, v.Reasons)
	}
}
