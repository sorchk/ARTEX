package surface

import (
	"testing"
)

// This file covers the scheduling layer of the pack: the probe-group
// de-duplication (scoped per asset), the credential cost penalty and the
// candidate accessors the upper layer uses to build an executable intent.
//
// The fixtures come from the real knowledge pack wherever the real pack
// can say something: the probe groups and the credential requirements are
// read out of ../knowledge/vuln, not out of memory.

// ---------------------------------------------------------------------
// probe group de-duplication
// ---------------------------------------------------------------------

// TestProbeGroupsInRealPack pins the group membership of the real pack.
// If a playbook changes its groups, this test says so instead of letting
// the scheduler quietly change behaviour.
func TestProbeGroupsInRealPack(t *testing.T) {
	p := loadPack(t)

	cases := []struct {
		product string
		entry   string
		group   string
	}{
		{"h2", "jdbc_url_init_runscript", "sql_alias_exec"},
		{"h2", "sql_alias_exec", "jdbc_url_init_runscript"},
		{"log4j2", "log4j_jndi_rce", "log4j_jndi_local"},
		{"log4j2", "log4j_jndi_local", "log4j_jndi_rce"},
	}
	for _, tc := range cases {
		e, ok := p.EntryBySurfaceID(tc.product + "/" + tc.entry)
		if !ok {
			t.Fatalf("知识包里找不到 %s/%s", tc.product, tc.entry)
		}
		found := false
		for _, g := range e.ProbeGroup {
			if g == tc.group {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s/%s 应当与 %s 同组，实际 probe_group=%v", tc.product, tc.entry, tc.group, e.ProbeGroup)
		}
	}
}

// TestProbeGroupDedupWithinAsset is the core of the fix: two entries of
// one probe group must not both be scheduled on the same asset.
//
// h2's jdbc_url_init_runscript and sql_alias_exec share one probing path
// (both end in exec.cmd@host). With db.query_read held, both are armed;
// only one of them may be scheduled on the asset.
func TestProbeGroupDedupWithinAsset(t *testing.T) {
	p := loadPack(t)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 1})
	scope := AssetScope{AssetID: 1, HostID: 1}

	cands := p.Select(caps, nil, []AssetScope{scope}, 0, 0)
	got := map[string]bool{}
	for _, c := range cands {
		if c.Scope.AssetID != 1 {
			continue
		}
		switch c.Entry.Entry {
		case "jdbc_url_init_runscript", "sql_alias_exec":
			got[c.Entry.Entry] = true
		}
	}
	if len(got) != 1 {
		t.Fatalf("同资产同组只应排一条，实际排了 %d 条: %v", len(got), got)
	}
}

// TestProbeGroupDedupAcrossAssets is the bug the fix removes: the same
// probe group on a *different* asset must not be suppressed.
//
// Before the fix the group was keyed globally, so once h2's group was used
// on asset 1 the h2 group on asset 2 could never be scheduled at all.
func TestProbeGroupDedupAcrossAssets(t *testing.T) {
	p := loadPack(t)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 1})
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 2})
	scopes := []AssetScope{{AssetID: 1, HostID: 1}, {AssetID: 2, HostID: 2}}

	cands := p.Select(caps, nil, scopes, 0, 0)
	perAsset := map[int64]int{}
	for _, c := range cands {
		switch c.Entry.Entry {
		case "jdbc_url_init_runscript", "sql_alias_exec":
			perAsset[c.Scope.AssetID]++
		}
	}
	for asset, n := range perAsset {
		if n != 1 {
			t.Errorf("资产 %d 上同组应只排一条，实际 %d 条", asset, n)
		}
	}
	if len(perAsset) != 2 {
		t.Errorf("两个资产都应各排一条同组利用面，实际排了的资产: %v", perAsset)
	}
}

// TestProbeGroupDedupAcrossAssetsRealPack is the same property, but on the
// log4j group and with the real capabilities that arm both entries.
//
// log4j_jndi_rce needs input.log_message + an egress channel;
// log4j_jndi_local needs input.log_message + file.write. When both are
// armed on two assets, each asset keeps exactly one of them.
func TestProbeGroupDedupAcrossAssetsRealPack(t *testing.T) {
	p := loadPack(t)
	caps := NewCapSet()
	for _, id := range []int64{1, 2} {
		caps.Add(CapabilityKey{Cap: "input.log_message", Scope: ScopeAsset, ScopeRef: id})
		caps.Add(CapabilityKey{Cap: "net.outbound_http", Scope: ScopeAsset, ScopeRef: id})
		caps.Add(CapabilityKey{Cap: "file.write", Scope: ScopeHost, ScopeRef: id})
	}
	scopes := []AssetScope{{AssetID: 1, HostID: 1}, {AssetID: 2, HostID: 2}}

	cands := p.Select(caps, nil, scopes, 0, 0)
	perAsset := map[int64]int{}
	for _, c := range cands {
		switch c.Entry.Entry {
		case "log4j_jndi_rce", "log4j_jndi_local":
			perAsset[c.Scope.AssetID]++
		}
	}
	for asset, n := range perAsset {
		if n != 1 {
			t.Errorf("资产 %d 上 log4j 同组应只排一条，实际 %d 条", asset, n)
		}
	}
	if len(perAsset) != 2 {
		t.Errorf("两个资产都应各排一条 log4j 同组利用面，实际: %v", perAsset)
	}
}

// TestProbeGroupDedupKeepsHighestPriority checks which member of a group
// survives: the highest-priority one, so the scheduler spends the group on
// the most promising probe.
//
// The h2 group holds two critical entries; sql_file_access (high) is not in
// the group at all.
func TestProbeGroupDedupKeepsHighestPriority(t *testing.T) {
	p := loadPack(t)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 1})
	caps.Add(CapabilityKey{Cap: "input.jdbc_url", Scope: ScopeAsset, ScopeRef: 1})
	scope := AssetScope{AssetID: 1, HostID: 1}

	cands := p.Select(caps, nil, []AssetScope{scope}, 0, 0)
	for _, c := range cands {
		if c.Entry.Entry == "sql_alias_exec" && c.Priority < 70 {
			t.Errorf("同组应保留优先级更高的一条，sql_alias_exec 的优先级=%d", c.Priority)
		}
	}
}

// TestGroupsSpentSemantics covers the group predicate directly: an entry
// is skipped only when *all* of the groups it declares are taken.
//
// An entry declaring two groups with one of them free must stay
// schedulable — otherwise a knowledge pack that lists a group per probe
// path would silently lose entries.
func TestGroupsSpentSemantics(t *testing.T) {
	cases := []struct {
		name  string
		entry Entry
		scope AssetScope
		used  []groupKey
		want  bool
	}{
		{
			name:  "没有声明组 → 不压制",
			entry: Entry{Entry: "e0", ProbeGroup: nil},
			scope: AssetScope{AssetID: 1},
			used:  []groupKey{{assetID: 1, group: "g1"}},
			want:  false,
		},
		{
			name:  "声明一个组且已占用 → 压制",
			entry: Entry{Entry: "e1", ProbeGroup: []string{"g1"}},
			scope: AssetScope{AssetID: 1},
			used:  []groupKey{{assetID: 1, group: "g1"}},
			want:  true,
		},
		{
			name:  "声明一个组但未占用 → 不压制",
			entry: Entry{Entry: "e2", ProbeGroup: []string{"g2"}},
			scope: AssetScope{AssetID: 1},
			used:  []groupKey{{assetID: 1, group: "g1"}},
			want:  false,
		},
		{
			name:  "声明两个组、其一被占用 → 不压制",
			entry: Entry{Entry: "e3", ProbeGroup: []string{"g1", "g2"}},
			scope: AssetScope{AssetID: 1},
			used:  []groupKey{{assetID: 1, group: "g1"}},
			want:  false,
		},
		{
			name:  "声明两个组、全部被占用 → 压制",
			entry: Entry{Entry: "e4", ProbeGroup: []string{"g1", "g3"}},
			scope: AssetScope{AssetID: 1},
			used:  []groupKey{{assetID: 1, group: "g1"}, {assetID: 1, group: "g3"}},
			want:  true,
		},
		{
			name:  "组在别的资产上被占用 → 不压制",
			entry: Entry{Entry: "e5", ProbeGroup: []string{"g1"}},
			scope: AssetScope{AssetID: 2},
			used:  []groupKey{{assetID: 1, group: "g1"}},
			want:  false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			state := map[groupKey]bool{}
			for _, k := range tc.used {
				state[k] = true
			}
			got := groupsSpent(tc.entry, tc.scope, state)
			if got != tc.want {
				t.Errorf("groupsSpent = %v，期望 %v", got, tc.want)
			}
		})
	}
}

// TestGroupsSpentMultipleGroupsPartialOccupied is the explicit statement
// of the multi-group rule on a synthetic pack: declaring two groups and
// finding one free keeps the entry schedulable.
func TestGroupsSpentMultipleGroupsPartialOccupied(t *testing.T) {
	state := map[groupKey]bool{{assetID: 1, group: "g1"}: true}
	e := Entry{Entry: "e", ProbeGroup: []string{"g1", "g2"}}
	if groupsSpent(e, AssetScope{AssetID: 1}, state) {
		t.Fatal("声明两个组、其中一个空闲时不应压制")
	}
	state[groupKey{assetID: 1, group: "g2"}] = true
	if !groupsSpent(e, AssetScope{AssetID: 1}, state) {
		t.Fatal("声明的组全部被占用时应当压制")
	}
}

// TestSelectMarksEveryDeclaredGroup checks that a scheduled entry marks
// *every* group it declares as taken, not just the first one.
//
// The old implementation only looked at ProbeGroup[0] and only marked that
// one group as used, which made the "all groups occupied" rule
// undecidable: an entry declaring [g1, g2] would never see g2 as taken.
func TestSelectMarksEveryDeclaredGroup(t *testing.T) {
	// A one-entry synthetic pack with a two-group entry: the real pack
	// only ever has one group per entry, so the multi-group rule needs a
	// fixture of its own.
	synth := &Pack{
		Capabilities: map[string]Capability{},
		Entries: []Entry{{
			Entry:        "multi_group",
			Product:      "synthetic",
			SeverityHint: "high",
			ProbeGroup:   []string{"g1", "g2"},
			Requires:     Requires{AllOf: []Clause{{Cap: "net.http_service", Scope: ScopeAsset}}},
		}},
	}
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: 1})
	scopes := []AssetScope{{AssetID: 1}}

	cands := synth.Select(caps, nil, scopes, 0, 0)
	if len(cands) != 1 {
		t.Fatalf("应当排出一条候选，实际 %d 条", len(cands))
	}
	if got := cands[0].SurfaceID(); got != "synthetic/multi_group" {
		t.Errorf("SurfaceID()=%q", got)
	}

	// A second entry declaring only g2 must now be suppressed: the first
	// entry marked g2 as taken when it was scheduled.
	synth.Entries = append(synth.Entries, Entry{
		Entry:        "second",
		Product:      "synthetic",
		SeverityHint: "high",
		ProbeGroup:   []string{"g2"},
		Requires:     Requires{AllOf: []Clause{{Cap: "net.http_service", Scope: ScopeAsset}}},
	})
	cands = synth.Select(caps, nil, scopes, 0, 0)
	if len(cands) != 1 {
		t.Fatalf("同组的第二条不应被排，实际排了 %d 条", len(cands))
	}
	if cands[0].Entry.Entry != "multi_group" {
		t.Errorf("应当保留优先级相同时的先到者，实际 %s", cands[0].Entry.Entry)
	}
}

// TestSelectGroupRotationIsPerAsset confirms the whole point of the fix
// on the real pack: the second asset still gets its own h2 group slot.
func TestSelectGroupRotationIsPerAsset(t *testing.T) {
	p := loadPack(t)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 11})
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 12})
	scopes := []AssetScope{{AssetID: 11, HostID: 11}, {AssetID: 12, HostID: 12}}

	cands := p.Select(caps, nil, scopes, 0, 0)
	seen := map[int64]string{}
	for _, c := range cands {
		switch c.Entry.Entry {
		case "jdbc_url_init_runscript", "sql_alias_exec":
			if prev, ok := seen[c.Scope.AssetID]; ok {
				t.Errorf("资产 %d 上排了两条同组利用面: %s 与 %s", c.Scope.AssetID, prev, c.Entry.Entry)
			}
			seen[c.Scope.AssetID] = c.Entry.Entry
		}
	}
	if len(seen) != 2 {
		t.Errorf("两个资产都应排到一条同组利用面，实际 %v", seen)
	}
}

// ---------------------------------------------------------------------
// credential cost penalty
// ---------------------------------------------------------------------

// TestRequiresCredentials is the table-driven test of the credential
// predicate.
func TestRequiresCredentials(t *testing.T) {
	cases := []struct {
		name  string
		entry Entry
		want  bool
		why   string
	}{
		{
			name:  "只要网络能力 → 不需要凭据",
			entry: Entry{Requires: Requires{AllOf: []Clause{{Cap: "net.http_service", Scope: ScopeAsset}}}},
			want:  false,
			why:   "纯技术前置不需要身份",
		},
		{
			name:  "只要网络能力 → 不需要凭据（host 作用域）",
			entry: Entry{Requires: Requires{AllOf: []Clause{{Cap: "file.read", Scope: ScopeHost}}}},
			want:  false,
			why:   "作用域不改变能力性质",
		},
		{
			name:  "要求管理会话 → 需要凭据",
			entry: Entry{Requires: Requires{AllOf: []Clause{{Cap: "auth.session_admin", Scope: ScopeAsset}}}},
			want:  true,
			why:   "管理会话属于已登录身份",
		},
		{
			name:  "要求普通用户会话 → 需要凭据",
			entry: Entry{Requires: Requires{AllOf: []Clause{{Cap: "auth.session_user", Scope: ScopeAsset}}}},
			want:  true,
			why:   "用户会话属于已登录身份",
		},
		{
			name:  "要求已知口令 → 需要凭据",
			entry: Entry{Requires: Requires{AllOf: []Clause{{Cap: "auth.password_known", Scope: ScopeAsset}}}},
			want:  true,
			why:   "口令是凭据本身",
		},
		{
			name:  "要求 API Key → 需要凭据",
			entry: Entry{Requires: Requires{AllOf: []Clause{{Cap: "auth.api_key", Scope: ScopeAsset}}}},
			want:  true,
			why:   "API Key 是密钥",
		},
		{
			name:  "要求 JWT 签名密钥 → 需要凭据",
			entry: Entry{Requires: Requires{AllOf: []Clause{{Cap: "auth.jwt_sign_key", Scope: ScopeAsset}}}},
			want:  true,
			why:   "签名密钥是密钥",
		},
		{
			name: "auth 出现在 any_of 的某个分支 → 需要凭据",
			entry: Entry{Requires: Requires{AnyOf: [][]Clause{
				{{Cap: "info.source_code", Scope: ScopeAsset}},
				{{Cap: "auth.session_admin", Scope: ScopeAsset}},
			}}},
			want: true,
			why:  "调度前无法知道会走哪个分支，必须按最坏情况估成本",
		},
		{
			name: "any_of 全是技术能力 → 不需要凭据",
			entry: Entry{Requires: Requires{AnyOf: [][]Clause{
				{{Cap: "info.source_code", Scope: ScopeAsset}},
				{{Cap: "info.config_file", Scope: ScopeAsset}},
			}}},
			want: false,
			why:  "两个分支都不依赖身份",
		},
		{
			name:  "none_of 命中 auth → 不需要凭据",
			entry: Entry{Requires: Requires{NoneOf: []Clause{{Cap: "auth.session_admin", Scope: ScopeAsset}}}},
			want:  false,
			why:   "none_of 表示必须不存在的能力，不是前置门槛",
		},
		{
			name:  "无前置 → 不需要凭据",
			entry: Entry{},
			want:  false,
			why:   "没有前置就没有凭据门槛",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := requiresCredentials(tc.entry); got != tc.want {
				t.Errorf("requiresCredentials = %v，期望 %v（%s）", got, tc.want, tc.why)
			}
		})
	}
}

// TestCredentialCapabilityListMatchesVocabulary keeps the explicit
// capability table honest: every id in it must exist in the pack's
// vocabulary, otherwise the penalty would apply to a capability nobody can
// ever hold.
func TestCredentialCapabilityListMatchesVocabulary(t *testing.T) {
	p := loadPack(t)
	for _, cap := range credentialCapabilities {
		if _, ok := p.Capability(cap); !ok {
			t.Errorf("能力清单里的 %s 不在知识包词表中", cap)
		}
	}
}

// TestPriorityCredentialPenalty pins the score arithmetic: a critical
// surface with credentials scores 70 (60 + 15 − 5), the same surface
// without credentials scores 75.
func TestPriorityCredentialPenalty(t *testing.T) {
	p := loadPack(t)

	withCred := Entry{Entry: "x", SeverityHint: "critical", Requires: Requires{
		AllOf: []Clause{{Cap: "auth.session_admin", Scope: ScopeAsset}},
	}}
	withoutCred := Entry{Entry: "y", SeverityHint: "critical", Requires: Requires{
		AllOf: []Clause{{Cap: "net.http_service", Scope: ScopeAsset}},
	}}

	gotWith := p.priority(withCred, EntryVerdict{})
	gotWithout := p.priority(withoutCred, EntryVerdict{})
	if gotWith != 70 {
		t.Errorf("critical + 需要凭据 的优先级应为 60+15-5=70，实际 %d", gotWith)
	}
	if gotWithout != 75 {
		t.Errorf("critical + 无需凭据 的优先级应为 60+15=75，实际 %d", gotWithout)
	}
	if gotWithout-gotWith != credentialCostPenalty {
		t.Errorf("凭据惩罚应为 %d，实际 %d", credentialCostPenalty, gotWithout-gotWith)
	}
}

// TestPrioritySeverityAndVersionUnchanged pins the pre-existing score
// components: the severity bonus and the version_unknown penalty keep
// their values.
func TestPrioritySeverityAndVersionUnchanged(t *testing.T) {
	p := loadPack(t)
	cases := []struct {
		sev   string
		known bool
		want  int
	}{
		{"critical", true, 75},
		{"high", true, 68},
		{"medium", true, 63},
		{"low", true, 60},
		{"", true, 60},
		{"critical", false, 72},
	}
	for _, tc := range cases {
		e := Entry{Entry: "x", SeverityHint: tc.sev}
		v := EntryVerdict{VersionUnknown: !tc.known}
		if got := p.priority(e, v); got != tc.want {
			t.Errorf("severity=%q version_unknown=%v：期望 %d，实际 %d", tc.sev, !tc.known, tc.want, got)
		}
	}
}

// TestRealPackCredentialEntriesArePenalised checks the rule against the
// real knowledge pack: bladex's surfaces that require a session must be
// penalised, the h2 surfaces must not be.
func TestRealPackCredentialEntriesArePenalised(t *testing.T) {
	p := loadPack(t)

	needCred := []string{"bladex_sqli_unquoted_param", "bladex_route_privilege_escalation"}
	for _, id := range needCred {
		e, ok := p.EntryByID(id)
		if !ok {
			t.Fatalf("知识包里找不到 %s", id)
		}
		if !requiresCredentials(e) {
			t.Errorf("%s 要求了 auth 能力，应当被判为需要凭据", id)
		}
	}

	noCred := []string{"jdbc_url_init_runscript", "sql_alias_exec", "log4j_jndi_rce", "log4j_jndi_local"}
	for _, id := range noCred {
		e, ok := p.EntryByID(id)
		if !ok {
			t.Fatalf("知识包里找不到 %s", id)
		}
		if requiresCredentials(e) {
			t.Errorf("%s 不要求凭据能力，不应被判为需要凭据", id)
		}
	}
}

// ---------------------------------------------------------------------
// Candidate accessors
// ---------------------------------------------------------------------

// TestCandidateAccessors covers the read-only entry points the upper layer
// uses to turn a candidate into an executable intent.
func TestCandidateAccessors(t *testing.T) {
	p := loadPack(t)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 1})
	scopes := []AssetScope{{AssetID: 1, HostID: 7}}

	cands := p.Select(caps, nil, scopes, 0, 0)
	if len(cands) == 0 {
		t.Fatal("候选列表为空")
	}
	c := cands[0]

	// SurfaceID 是包命名空间形式。
	if c.SurfaceID() != p.SurfaceID(c.Entry) {
		t.Errorf("SurfaceID()=%q，应等于 %q", c.SurfaceID(), p.SurfaceID(c.Entry))
	}
	if c.Entry.Product != "" && c.SurfaceID() != c.Entry.Product+"/"+c.Entry.Entry {
		t.Errorf("SurfaceID()=%q，应为 %q", c.SurfaceID(), c.Entry.Product+"/"+c.Entry.Entry)
	}
	if _, ok := p.EntryBySurfaceID(c.SurfaceID()); !ok {
		t.Errorf("SurfaceID()=%q 应当能被 EntryBySurfaceID 找回", c.SurfaceID())
	}

	// ProbeSteps 返回与包内一致的步骤。
	steps := c.ProbeSteps()
	if len(steps) != len(c.Entry.Probe) {
		t.Fatalf("ProbeSteps() 返回 %d 步，包内 %d 步", len(steps), len(c.Entry.Probe))
	}
	for i := range steps {
		if steps[i] != c.Entry.Probe[i] {
			t.Errorf("步骤 %d 不一致: %+v vs %+v", i, steps[i], c.Entry.Probe[i])
		}
	}

	// AssetScope 返回评估时的作用域。
	sc := c.AssetScope()
	if sc != c.Scope {
		t.Errorf("AssetScope()=%+v，应等于 %+v", sc, c.Scope)
	}
	if sc.AssetID != 1 || sc.HostID != 7 {
		t.Errorf("AssetScope()=%+v，期望 asset=1 host=7", sc)
	}
}

// TestCandidateProbeStepsIsACopy is the safety property: the upper layer
// builds an intent out of the returned steps and must not be able to
// corrupt the loaded knowledge pack.
func TestCandidateProbeStepsIsACopy(t *testing.T) {
	p := loadPack(t)
	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "db.query_read", Scope: ScopeAsset, ScopeRef: 1})
	cands := p.Select(caps, nil, []AssetScope{{AssetID: 1, HostID: 1}}, 0, 0)
	if len(cands) == 0 {
		t.Fatal("候选列表为空")
	}
	c := cands[0]
	if len(c.Entry.Probe) == 0 {
		t.Skip("该候选没有探测步骤")
	}

	origTitle := c.Entry.Probe[0].Title
	origAction := c.Entry.Probe[0].Action
	origExpect := c.Entry.Probe[0].Expect
	origID := c.Entry.Probe[0].ID

	steps := c.ProbeSteps()
	steps[0].Title = "被篡改的标题"
	steps[0].Action = "被篡改的动作"
	steps[0].Expect = "被篡改的预期"
	steps[0].ID = "tampered"

	if c.Entry.Probe[0].Title != origTitle || c.Entry.Probe[0].Action != origAction ||
		c.Entry.Probe[0].Expect != origExpect || c.Entry.Probe[0].ID != origID {
		t.Fatalf("改动 ProbeSteps() 的返回值污染了包内数据: %+v", c.Entry.Probe[0])
	}

	// 再取一次，必须仍是原值。
	again := c.ProbeSteps()
	if again[0].Title != origTitle {
		t.Errorf("二次读取 ProbeSteps() 得到 %q，期望 %q", again[0].Title, origTitle)
	}
}

// TestCandidateSurfaceIDWithoutPack covers the hand-built candidate: no pack,
// so SurfaceID is derived from the entry's Product instead of panicking.
//
// The id must stay identical to Pack.SurfaceID for the same entry: the
// capability ledger and the intent payload both key on this id, so a
// divergence would record the same surface under two different names.
func TestCandidateSurfaceIDWithoutPack(t *testing.T) {
	c := Candidate{Entry: Entry{Entry: "some_entry", Product: "h2"}}
	if got := c.SurfaceID(); got != "h2/some_entry" {
		t.Errorf("无 pack 的候选应返回 product/entry 形式，实际 %q", got)
	}
	// 与 Pack.SurfaceID 口径一致。
	p, err := Load("../knowledge/vuln")
	if err != nil {
		t.Fatal(err)
	}
	entry, ok := p.EntryBySurfaceID("h2/jdbc_url_init_runscript")
	if !ok {
		t.Fatal("真实包里找不到 h2/jdbc_url_init_runscript")
	}
	if got, want := (Candidate{Entry: entry}).SurfaceID(), p.SurfaceID(entry); got != want {
		t.Errorf("无 pack 的候选 surface id 与 Pack.SurfaceID 不一致：%q vs %q", got, want)
	}
	if got := c.ProbeSteps(); got != nil {
		t.Errorf("无探测步骤时应返回 nil，实际 %v", got)
	}
	if got := c.AssetScope(); got != (AssetScope{}) {
		t.Errorf("无作用域时应返回零值，实际 %+v", got)
	}
}

// ---------------------------------------------------------------------
// pack lookup helpers
// ---------------------------------------------------------------------

// TestEntriesForProduct checks the product filter used by the upper layer
// to narrow the pack down after a fingerprint.
func TestEntriesForProduct(t *testing.T) {
	p := loadPack(t)

	h2 := p.EntriesForProduct("h2")
	if len(h2) == 0 {
		t.Fatal("h2 条目为空")
	}
	for _, e := range h2 {
		if e.Product != "h2" {
			t.Errorf("返回了非 h2 条目: %s/%s", e.Product, e.Entry)
		}
	}
	if len(p.EntriesForProduct("no-such-product")) != 0 {
		t.Error("不存在的产品应返回空列表")
	}
	if len(p.EntriesForProduct("log4j2")) == 0 {
		t.Error("log4j2 条目为空")
	}
}

// TestFindEntryByName checks the exact-name lookup.
func TestFindEntryByName(t *testing.T) {
	p := loadPack(t)

	e, ok := p.FindEntryByName("H2 CREATE ALIAS 执行系统命令")
	if !ok {
		t.Fatal("按名字找不到 sql_alias_exec")
	}
	if e.Entry != "sql_alias_exec" {
		t.Errorf("按名字找到的是 %s，期望 sql_alias_exec", e.Entry)
	}
	if _, ok := p.FindEntryByName("没有这个名字"); ok {
		t.Error("不存在的名字应当找不到")
	}
	// 大小写与空白都不做归一化：精确匹配。
	if _, ok := p.FindEntryByName("h2 create alias 执行系统命令"); ok {
		t.Error("名字匹配必须是精确的")
	}
}
