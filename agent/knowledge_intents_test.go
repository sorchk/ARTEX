package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/surface"
)

// 阶段 5 块 1：知识包 → 可执行利用面意图。
//
// 这层的逻辑（去重、预算、优先级映射、payload 构造）都是纯函数，可以直接
// 单测；DB 交互部分保持薄（需要真 postgres，本机未运行时会跳过）。

// TestSurfaceIntentPriorityMapping pins the mapping from the knowledge pack's
// severity onto the exploration graph's 0-10 priority ladder.
//
// The two scales are not comparable — surface.Candidate.Priority is the
// pack's own 60+ score, exploration_nodes.priority is the agent's 0-10 queue
// order — so the mapping goes through the severity hint instead.
func TestSurfaceIntentPriorityMapping(t *testing.T) {
	cases := map[string]int{
		"critical": 10,
		"high":     9,
		"medium":   8,
		"low":      7,
		"":         7,
		"unknown":  7,
		"CRITICAL": 10,
		" High ":   9,
	}
	for severity, want := range cases {
		c := surface.Candidate{Entry: surface.Entry{SeverityHint: severity}}
		if got := surfaceIntentPriority(c); got != want {
			t.Fatalf("severity %q mapped to priority %d, want %d", severity, got, want)
		}
	}
}

// TestSurfaceIntentPriorityOutranksPlannerDefault checks the reason the
// mapping exists at all: a surface intent must outrank the planner's default
// intent priority (5), otherwise the queue would bury the armed surfaces
// under generic exploration.
func TestSurfaceIntentPriorityOutranksPlannerDefault(t *testing.T) {
	for _, sev := range []string{"critical", "high", "medium", "low", ""} {
		c := surface.Candidate{Entry: surface.Entry{SeverityHint: sev}}
		p := surfaceIntentPriority(c)
		if p <= 5 {
			t.Fatalf("surface intent priority %d (severity %q) must outrank the planner default 5", p, sev)
		}
		if p < 0 || p > 10 {
			t.Fatalf("surface intent priority %d (severity %q) is outside the 0-10 ladder", p, sev)
		}
	}
}

// TestPlanArmedIntentsSkipsInflightSurfaces is the de-duplication test: a
// surface that already has an open or running intent must not be queued
// again, while a finished one may be.
func TestPlanArmedIntentsSkipsInflightSurfaces(t *testing.T) {
	cands := []surface.Candidate{
		testCandidate("h2", "entry_a", 1),
		testCandidate("h2", "entry_b", 1),
		testCandidate("h2", "entry_c", 1),
	}
	existing := []existingIntent{
		{SurfaceID: "h2/entry_a", AssetID: 1, State: "open"},
		{SurfaceID: "h2/entry_b", AssetID: 1, State: "running"},
		{SurfaceID: "h2/entry_c", AssetID: 1, State: "done"},
		// A planner intent carries no surface id: it covers no surface and
		// must not block anything.
		{SurfaceID: "", AssetID: 1, State: "open"},
	}
	planned := planArmedIntents(existing, cands)
	if len(planned) != 1 {
		t.Fatalf("expected only the finished surface to be re-queued, got %d: %+v", len(planned), planned)
	}
	if planned[0].SurfaceID != "h2/entry_c" {
		t.Fatalf("wrong surface re-queued: %q", planned[0].SurfaceID)
	}
}

// TestPlanArmedIntentsDedupIsPerAsset checks the key of the de-duplication:
// the same surface on a DIFFERENT asset is a different job.
func TestPlanArmedIntentsDedupIsPerAsset(t *testing.T) {
	cands := []surface.Candidate{
		testCandidate("h2", "entry_a", 1),
		testCandidate("h2", "entry_a", 2),
	}
	existing := []existingIntent{{SurfaceID: "h2/entry_a", AssetID: 1, State: "running"}}
	planned := planArmedIntents(existing, cands)
	if len(planned) != 1 {
		t.Fatalf("expected the other asset to still be queued, got %d", len(planned))
	}
	if planned[0].AssetID != 2 {
		t.Fatalf("wrong asset queued: %d", planned[0].AssetID)
	}
}

// TestPlanArmedIntentsBudget checks both budgets: three per asset, eight in
// total.
func TestPlanArmedIntentsBudget(t *testing.T) {
	var cands []surface.Candidate
	for i := 0; i < 5; i++ {
		cands = append(cands, testCandidate("h2", "entry_"+string(rune('a'+i)), 1))
	}
	planned := planArmedIntents(nil, cands)
	if len(planned) != armedIntentBudgetPerAsset {
		t.Fatalf("per-asset budget not enforced: got %d, want %d", len(planned), armedIntentBudgetPerAsset)
	}

	// Across assets the global budget applies.
	cands = nil
	for a := 1; a <= 5; a++ {
		for i := 0; i < 4; i++ {
			cands = append(cands, testCandidate("h2", "entry_"+string(rune('a'+i)), int64(a)))
		}
	}
	planned = planArmedIntents(nil, cands)
	if len(planned) != armedIntentBudgetTotal {
		t.Fatalf("global budget not enforced: got %d, want %d", len(planned), armedIntentBudgetTotal)
	}
}

// TestPlanArmedIntentsSkipsCandidatesWithoutAsset checks that a candidate
// without an asset is not executable and is therefore not queued.
func TestPlanArmedIntentsSkipsCandidatesWithoutAsset(t *testing.T) {
	cands := []surface.Candidate{testCandidate("h2", "entry_a", 0)}
	planned := planArmedIntents(nil, cands)
	if len(planned) != 0 {
		t.Fatalf("a surface without an asset must not be queued: %+v", planned)
	}
}

// TestArmedPayloadCarriesTheWholePlaybook is the worker-facing contract: the
// payload is the only thing the worker sees, so the probe steps, the success
// criteria and the surface id all have to be in it.
func TestArmedPayloadCarriesTheWholePlaybook(t *testing.T) {
	c := testCandidate("h2", "entry_a", 7)
	c.Entry.Name = "JDBC URL 初始化脚本执行"
	c.Entry.Surface = "rce"
	c.Entry.CVEs = []string{"CVE-2022-22947"}
	c.Entry.SeverityHint = "critical"
	c.Entry.Probe = []surface.ProbeStep{
		{ID: "s1", Title: "确认版本", Action: "GET /actuator/health", Expect: "拿到版本号"},
		{ID: "s2", Title: "打载荷", Action: "POST /jdbc", Expect: "命令执行回显"},
	}
	c.Entry.SuccessCriteria = []string{"目标执行了命令行并回显了探针字符串"}
	c.Scope.HostID = 3

	planned := planArmedIntents(nil, []surface.Candidate{c})
	if len(planned) != 1 {
		t.Fatalf("expected one planned intent, got %d", len(planned))
	}
	p := planned[0].Payload

	if p["summary"] != "JDBC URL 初始化脚本执行" {
		t.Fatalf("summary must carry the entry name: %v", p["summary"])
	}
	if p["surface_id"] != "h2/entry_a" {
		t.Fatalf("surface_id must be the namespaced id: %v", p["surface_id"])
	}
	if p["surface"] != "rce" {
		t.Fatalf("surface must be carried: %v", p["surface"])
	}
	if p["severity"] != "critical" {
		t.Fatalf("severity must be carried: %v", p["severity"])
	}
	if p["asset_id"] != int64(7) {
		t.Fatalf("asset_id must be carried: %v", p["asset_id"])
	}
	if p["host_id"] != int64(3) {
		t.Fatalf("host_id must be carried: %v", p["host_id"])
	}
	ids, ok := p["asset_ids"].([]int64)
	if !ok || len(ids) != 1 || ids[0] != 7 {
		t.Fatalf("asset_ids must carry the target asset (worker reads it): %v", p["asset_ids"])
	}
	probe, ok := p["probe"].([]map[string]any)
	if !ok || len(probe) != 2 {
		t.Fatalf("probe steps must be carried: %v", p["probe"])
	}
	if probe[0]["id"] != "s1" || probe[0]["action"] != "GET /actuator/health" || probe[0]["expect"] != "拿到版本号" {
		t.Fatalf("probe step fields must survive: %v", probe[0])
	}
	criteria, ok := p["success_criteria"].([]string)
	if !ok || len(criteria) != 1 {
		t.Fatalf("success criteria must be carried: %v", p["success_criteria"])
	}
	if s, _ := p["why"].(string); s == "" {
		t.Fatalf("why must explain why the surface is armed: %v", p["why"])
	}
	// The payload must survive a JSON round-trip: it is stored as JSON.
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("payload must be JSON-serialisable: %v", err)
	}
	var back map[string]any
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("payload must round-trip: %v", err)
	}
	if back["surface_id"] != "h2/entry_a" {
		t.Fatalf("surface_id lost in the JSON round-trip: %v", back["surface_id"])
	}
}

// TestArmedPayloadWithRealPackEntry runs the same contract against a real
// knowledge-pack entry, so the test breaks when the pack's shape changes.
func TestArmedPayloadWithRealPackEntry(t *testing.T) {
	pack, err := surface.Load("../knowledge/vuln")
	if err != nil {
		t.Skipf("knowledge pack not available: %v", err)
	}
	if len(pack.Entries) == 0 {
		t.Skip("knowledge pack has no entries")
	}
	entry := pack.Entries[0]
	c := surface.Candidate{
		Entry: entry,
		Scope: surface.AssetScope{AssetID: 11, HostID: 12},
	}
	planned := planArmedIntentsWith(nil, []surface.Candidate{c}, pack.SurfaceID)
	if len(planned) != 1 {
		t.Fatalf("expected one planned intent, got %d", len(planned))
	}
	if planned[0].SurfaceID != pack.SurfaceID(entry) {
		t.Fatalf("surface id must be the pack's own: %q vs %q", planned[0].SurfaceID, pack.SurfaceID(entry))
	}
	if planned[0].Payload["summary"] != entry.Name {
		t.Fatalf("summary must be the entry name: %v", planned[0].Payload["summary"])
	}
	// The pack's real entries carry probe steps and criteria — without them
	// the worker would have nothing to follow.
	if entry.Probe != nil {
		probe, _ := planned[0].Payload["probe"].([]map[string]any)
		if len(probe) != len(entry.Probe) {
			t.Fatalf("probe steps must all be carried: %d vs %d", len(probe), len(entry.Probe))
		}
	}
	if entry.SuccessCriteria != nil {
		criteria, _ := planned[0].Payload["success_criteria"].([]string)
		if len(criteria) != len(entry.SuccessCriteria) {
			t.Fatalf("success criteria must all be carried: %d vs %d", len(criteria), len(entry.SuccessCriteria))
		}
	}
}

// TestBuildArmedIntentsIsNoopWithoutKnowledge checks the bypass: with no
// asset store the function must do nothing at all — no intent, no error, and
// no database access (it returns before touching the store).
func TestBuildArmedIntentsIsNoopWithoutKnowledge(t *testing.T) {
	n, err := buildArmedIntents(1, nil, nil, nil, []surface.Candidate{testCandidate("h2", "entry_a", 1)}, surfaceSchedulingPolicy{})
	if err != nil {
		t.Fatalf("must not fail without the knowledge switch: %v", err)
	}
	if n != 0 {
		t.Fatalf("must not create intents without the knowledge switch, got %d", n)
	}
}

// TestActiveIntentState pins which states occupy a slot. A finished intent
// does not block the surface from being queued again.
func TestActiveIntentState(t *testing.T) {
	for _, s := range []string{"open", "running"} {
		if !activeIntentState(s) {
			t.Fatalf("state %q must count as in flight", s)
		}
	}
	for _, s := range []string{"done", "blocked", "exhausted", "stopped", "deleted", "paused", ""} {
		if activeIntentState(s) {
			t.Fatalf("state %q must not count as in flight", s)
		}
	}
}

// TestReportFindingSchemaUnchangedWhenKnowledgeOff is the bypass guarantee
// for the write path: with the knowledge pack off, the report_finding schema
// must be byte-identical to a build without the pack. The switch may only
// ADD one field, and it must not touch any other key or the required list.
func TestReportFindingSchemaUnchangedWhenKnowledgeOff(t *testing.T) {
	off := NewToolSet(nil, "worker")
	off.SetKnowledgeEnabled(false)
	on := NewToolSet(nil, "worker")
	on.SetKnowledgeEnabled(true)

	offSchema := off.addFinding().InputSchema()
	onSchema := on.addFinding().InputSchema()

	offProps, _ := offSchema["properties"].(map[string]any)
	onProps, _ := onSchema["properties"].(map[string]any)

	if _, ok := offProps["success_criteria"]; ok {
		t.Fatalf("report_finding schema must not expose success_criteria when the knowledge pack is off")
	}
	if _, ok := onProps["success_criteria"]; !ok {
		t.Fatalf("report_finding schema must expose success_criteria when the knowledge pack is on")
	}

	// The switch adds exactly one property and changes nothing else.
	if len(offProps) != len(onProps)-1 {
		t.Fatalf("knowledge switch changed more than the success_criteria field: off=%d on=%d", len(offProps), len(onProps))
	}
	for k, v := range offProps {
		other, ok := onProps[k]
		if !ok {
			t.Fatalf("knowledge switch removed schema key %q", k)
		}
		a, _ := json.Marshal(v)
		b, _ := json.Marshal(other)
		if string(a) != string(b) {
			t.Fatalf("knowledge switch changed schema key %q: off=%s on=%s", k, a, b)
		}
	}

	// The required list must be untouched (same content, same order).
	offReq, _ := offSchema["required"].([]string)
	onReq, _ := onSchema["required"].([]string)
	if len(offReq) != len(onReq) {
		t.Fatalf("knowledge switch changed the required list: off=%v on=%v", offReq, onReq)
	}
	for i := range offReq {
		if offReq[i] != onReq[i] {
			t.Fatalf("knowledge switch reordered the required list: off=%v on=%v", offReq, onReq)
		}
	}

	// Byte-identity: the serialised schema of the "off" tool must equal the
	// serialised schema of the same tool built before the knowledge pack
	// existed. The golden below is the schema as it was before the switch.
	golden := reportFindingSchemaGolden
	got, err := json.Marshal(offSchema)
	if err != nil {
		t.Fatalf("schema must be serialisable: %v", err)
	}
	var gotAny, wantAny any
	if err := json.Unmarshal(got, &gotAny); err != nil {
		t.Fatalf("schema must be valid JSON: %v", err)
	}
	if err := json.Unmarshal([]byte(golden), &wantAny); err != nil {
		t.Fatalf("golden schema must be valid JSON: %v", err)
	}
	gotCanon, _ := json.Marshal(gotAny)
	wantCanon, _ := json.Marshal(wantAny)
	if string(gotCanon) != string(wantCanon) {
		t.Fatalf("report_finding schema with knowledge off changed:\n got=%s\nwant=%s", gotCanon, wantCanon)
	}
}

// reportFindingSchemaGolden is the report_finding schema as it was before the
// knowledge pack existed. With the switch off the live schema must match it
// exactly.
const reportFindingSchemaGolden = `{
  "type": "object",
  "properties": {
    "vulnclass": {"type": "string", "description": "漏洞类别"},
    "name": {"type": "string", "description": "漏洞名称"},
    "severity": {"type": "string", "description": "critical|high|medium|low"},
    "summary": {"type": "string", "description": "发现摘要"},
    "intent_id": {"type": "integer", "description": "当前任务的意图 id"},
    "asset_ids": {"type": "array", "items": {"type": "integer"}, "description": "受影响资产 id"},
    "evidence": {"type": "string", "description": "证据/PoC 文本"},
    "evidence_hint_id": {"type": "integer", "description": "可选：本任务中对应此漏洞的提示节点 ID，自动携带其结构化 traffic_refs；不能引用继承提示或其他漏洞的提示"},
    "traffic_refs": {"type": "array", "description": "可选；HTTP/HTTPS 漏洞先检索并逐条核实请求/响应确实支持漏洞结论，再按复现顺序填写真实 ID。TCP 等非 HTTP 漏洞、未采集或找不到确切记录时省略或传 []，不阻止上报；可在 evidence 说明原因并提供其他可验证证据。不要猜测 ID、按域名/时间推定关联或仅为补包重复探测。用途 baseline 正常对照 / proof 漏洞证明 / verification 补充验证 / supporting 辅助证据。", "items": {"type": "object", "properties": {"traffic_id": {"type": "string", "description": "traffic_search 返回的真实流量 ID"}, "role": {"type": "string", "enum": ["baseline", "proof", "verification", "supporting"]}, "note": {"type": "string", "description": "该流量如何支持漏洞结论"}}, "required": ["traffic_id"]}}
  },
  "required": ["vulnclass", "severity", "summary"]
}`

// testCandidate builds a candidate for the scheduling tests.
func testCandidate(product, entry string, assetID int64) surface.Candidate {
	return surface.Candidate{
		Entry: surface.Entry{
			Entry:        entry,
			Name:         entry + " surface",
			Product:      product,
			Surface:      "sqli",
			SeverityHint: "high",
			Probe:        []surface.ProbeStep{{ID: "s1", Title: "t", Action: "a", Expect: "e"}},
			SuccessCriteria: []string{
				"探针字符串回显",
			},
		},
		Scope:    surface.AssetScope{AssetID: assetID},
		Verdict:  surface.EntryVerdict{Verdict: surface.VerdictArmed},
		Priority: 68,
	}
}
