package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/surface"
)

// 阶段 5 块 3：worker 报告漏洞 → 能力台账。
//
// 核心是判据核对：模型最多只能"引用"一条判据，而引用必须真的属于这个
// 利用面，否则不授予任何能力。

// TestCriteriaMatchesSubstring is the normal case: the worker quotes a
// fragment of the criterion rather than the whole line.
func TestCriteriaMatchesSubstring(t *testing.T) {
	entry := surface.Entry{SuccessCriteria: []string{
		"响应中出现 updatexml 触发的 MySQL XPATH 错误，并回显了我方指定的探针字符串",
		"移除载荷后该报错消失",
	}}
	if !criteriaMatches(entry, "响应中出现 updatexml 触发的 MySQL XPATH 错误") {
		t.Fatalf("a fragment of a criterion must match")
	}
	if !criteriaMatches(entry, "移除载荷后该报错消失") {
		t.Fatalf("an exact criterion must match")
	}
}

// TestCriteriaMatchesIgnoresWhitespaceAndCase pins the normalisation: the
// comparison folds whitespace away and lowercases both sides.
func TestCriteriaMatchesIgnoresWhitespaceAndCase(t *testing.T) {
	entry := surface.Entry{SuccessCriteria: []string{"XPATH Error Occurred"}}
	if !criteriaMatches(entry, "  xpath   error occurred  ") {
		t.Fatalf("whitespace and case must not decide the match")
	}
	if !criteriaMatches(entry, "XPATHERROROCCURRED") {
		t.Fatalf("whitespace must be ignored on both sides")
	}
}

// TestCriteriaMatchesRejectsUnrelatedQuote is the guard: a quote that belongs
// to no criterion of this surface grants nothing.
func TestCriteriaMatchesRejectsUnrelatedQuote(t *testing.T) {
	entry := surface.Entry{SuccessCriteria: []string{"响应中出现 updatexml 触发的 MySQL XPATH 错误"}}
	if criteriaMatches(entry, "我成功提权到 root") {
		t.Fatalf("an unrelated quote must not match")
	}
	if criteriaMatches(entry, "响应中出现了 updatexml 触发的 MySQL XPATH 错误") {
		t.Fatalf("a near-miss with an inserted character must not match")
	}
}

// TestCriteriaMatchesRejectsEmpty pins the empty cases: no quote, or a
// surface without criteria — neither ever matches.
func TestCriteriaMatchesRejectsEmpty(t *testing.T) {
	entry := surface.Entry{SuccessCriteria: []string{"响应中出现 updatexml 触发的 MySQL XPATH 错误"}}
	if criteriaMatches(entry, "") {
		t.Fatalf("an empty quote must not match")
	}
	if criteriaMatches(entry, "   ") {
		t.Fatalf("a whitespace-only quote must not match")
	}
	noCriteria := surface.Entry{SuccessCriteria: nil}
	if criteriaMatches(noCriteria, "任意内容") {
		t.Fatalf("a surface without criteria must never match")
	}
	emptyCriteria := surface.Entry{SuccessCriteria: []string{"", "  "}}
	if criteriaMatches(emptyCriteria, "任意内容") {
		t.Fatalf("an empty criterion must never match")
	}
}

// TestCriteriaMatchesDoesNotCrossSurfaces checks the isolation: a quote that
// belongs to ANOTHER surface's criteria must not satisfy this one.
func TestCriteriaMatchesDoesNotCrossSurfaces(t *testing.T) {
	a := surface.Entry{SuccessCriteria: []string{"移除载荷后该报错消失"}}
	other := surface.Entry{SuccessCriteria: []string{"受保护路径在同条件下返回未授权"}}
	if criteriaMatches(a, "受保护路径在同条件下返回未授权") {
		t.Fatalf("a quote from another surface must not satisfy this one")
	}
	if !criteriaMatches(other, "受保护路径在同条件下返回未授权") {
		t.Fatalf("the quote must still match its own surface")
	}
}

// TestGrantFromFindingIsNoopWithoutCriteria checks the guard at the top of
// the grant path: without a quoted criterion nothing is granted, and the
// call is not an error either — an ordinary finding is not a failure.
func TestGrantFromFindingIsNoopWithoutCriteria(t *testing.T) {
	pack, err := surface.Load("../knowledge/vuln")
	if err != nil {
		t.Skipf("knowledge pack not available: %v", err)
	}
	entry, ok := pack.EntryByID("bladex_sqli_updatexml")
	if !ok {
		t.Skip("knowledge pack has no bladex_sqli_updatexml entry")
	}
	// No asset store → no write happens, and no error is returned.
	if err := grantFromFinding(1, nil, nil, pack, 1, entry, surface.AssetScope{AssetID: 1}, "", 1); err != nil {
		t.Fatalf("an ordinary finding must not be an error: %v", err)
	}
}

// TestGrantFromFindingWritesLooseGrantWhenCriteriaAreNotQuoted is the
// regression test for the closure gap the first end-to-end run exposed: the
// worker simply did not fill the optional success_criteria field, so the
// verified grant path never fired and no capability ever reached the ledger.
//
// The finding was reported while working on the surface intent, so the code
// still grants the surface's own capabilities — but the ledger note has to
// say the criterion was not quoted, so a reviewer can see which grants rest
// on trust rather than on a checked criterion.
func TestGrantFromFindingWritesLooseGrantWhenCriteriaAreNotQuoted(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	pack, err := surface.Load("../knowledge/vuln")
	if err != nil {
		t.Skipf("knowledge pack not available: %v", err)
	}
	entry, ok := pack.EntryByID("bladex_feign_user_create")
	if !ok {
		t.Skip("knowledge pack has no bladex_feign_user_create entry")
	}
	task, err := d.CreateTask("loose grant", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	as := d.Assets()
	scope := surface.AssetScope{AssetID: 1}
	grants := pack.GrantsFor(entry, scope)
	if len(grants) == 0 {
		t.Skip("entry grants nothing in this scope")
	}
	// The ledger row points at the finding that proved the surface, so the
	// test needs a real one.
	findingID, err := d.AddFinding(task.ID, 0, "test", "loose grant fixture", "critical", "fixture", "evidence", "test", nil)
	if err != nil {
		t.Fatalf("add finding: %v", err)
	}
	if err := grantFromFinding(task.ID, as, nil, pack, 1, entry, scope, "", findingID); err != nil {
		t.Fatalf("loose grant must not error: %v", err)
	}
	rows, err := as.ListActiveGrants(task.ID)
	if err != nil {
		t.Fatalf("list grants: %v", err)
	}
	if len(rows) != len(grants) {
		t.Fatalf("expected %d grants, got %d", len(grants), len(rows))
	}
	for _, r := range rows {
		if !strings.Contains(r.Note, looseGrantMarker) {
			t.Fatalf("an unquoted criterion must leave the loose marker in the note: %q", r.Note)
		}
	}
}

// TestGrantFromFindingRefusesAWrongQuote is the other half: a quote that is
// present but belongs to no criterion of this surface grants nothing. Trusting
// a wrong quote would be worse than trusting no quote at all.
func TestGrantFromFindingRefusesAWrongQuote(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	pack, err := surface.Load("../knowledge/vuln")
	if err != nil {
		t.Skipf("knowledge pack not available: %v", err)
	}
	entry, ok := pack.EntryByID("bladex_feign_user_create")
	if !ok {
		t.Skip("knowledge pack has no bladex_feign_user_create entry")
	}
	task, err := d.CreateTask("wrong quote", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	as := d.Assets()
	scope := surface.AssetScope{AssetID: 1}
	if err := grantFromFinding(task.ID, as, nil, pack, 1, entry, scope, "完全无关的一句话", 42); err != nil {
		t.Fatalf("a wrong quote must not be an error: %v", err)
	}
	rows, err := as.ListActiveGrants(task.ID)
	if err != nil {
		t.Fatalf("list grants: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("a wrong quote must grant nothing, got %d grants", len(rows))
	}
}

// TestSurfaceIntentScopeReadsTheIntentScope checks that the scope used for
// the grant comes from the intent itself — the same scope the surface layer
// evaluated the surface against.
func TestSurfaceIntentScopeReadsTheIntentScope(t *testing.T) {
	node := testIntentNode(`{"surface_id":"h2/entry_a","asset_id":42,"host_id":43}`)
	scope, surfaceID, ok := surfaceIntentScope(node)
	if !ok {
		t.Fatalf("a surface intent must resolve its scope")
	}
	if surfaceID != "h2/entry_a" {
		t.Fatalf("surface id must be read from the payload: %q", surfaceID)
	}
	if scope.AssetID != 42 || scope.HostID != 43 {
		t.Fatalf("scope must come from the intent: %+v", scope)
	}
}

// TestSurfaceIntentScopeIgnoresPlannerIntents checks the other half: a
// planner-authored intent carries no surface_id, so it is not part of the
// knowledge-pack flow and must be skipped.
func TestSurfaceIntentScopeIgnoresPlannerIntents(t *testing.T) {
	node := testIntentNode(`{"summary":"枚举后台接口","asset_ids":[7]}`)
	if _, _, ok := surfaceIntentScope(node); ok {
		t.Fatalf("a planner intent must not resolve a surface scope")
	}
}

// TestSurfaceIntentScopeFallsBackToAssetIds checks the fallback: an intent
// that only carries asset_ids still resolves its scope.
func TestSurfaceIntentScopeFallsBackToAssetIds(t *testing.T) {
	node := testIntentNode(`{"surface_id":"h2/entry_a","asset_ids":[9]}`)
	scope, _, ok := surfaceIntentScope(node)
	if !ok {
		t.Fatalf("a surface intent must resolve its scope")
	}
	if scope.AssetID != 9 {
		t.Fatalf("asset id must fall back to asset_ids[0]: %+v", scope)
	}
}

// TestNormalizeCriteria pins the normalisation itself.
func TestNormalizeCriteria(t *testing.T) {
	if got := normalizeCriteria("  A B\tC\n "); got != "abc" {
		t.Fatalf("normalisation must drop whitespace and lowercase: %q", got)
	}
	if got := normalizeCriteria(""); got != "" {
		t.Fatalf("an empty text normalises to empty: %q", got)
	}
}

// testIntentNode builds an intent node with the given payload.
func testIntentNode(payload string) *db.Node {
	return &db.Node{
		ID:      1,
		Kind:    db.KindIntent,
		State:   "open",
		Payload: json.RawMessage(payload),
	}
}
