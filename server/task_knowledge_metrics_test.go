package server

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestTaskKnowledgeMetricsEndpoint checks the per-task measurement export:
// the rounds the knowledge pack produced, the folded totals, and the fact
// that a task with the pack disabled simply has no rounds.
func TestTaskKnowledgeMetricsEndpoint(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)

	tasks := s.m.List()
	if len(tasks) == 0 {
		t.Fatal("fixture must provide at least one task")
	}
	id := tasks[0].ID
	taskID, _ := strconv.ParseInt(id, 10, 64)

	rec := request("GET", "/api/tasks/"+id+"/knowledge/metrics", "")
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	var empty knowledgeMetricsDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &empty); err != nil {
		t.Fatal(err, rec.Body)
	}
	if empty.TaskID != id {
		t.Fatalf("task id mismatch: %s", empty.TaskID)
	}
	if len(empty.Rounds) != 0 {
		t.Fatalf("a task without measured rounds must report none, got %d", len(empty.Rounds))
	}
	if empty.Totals.Rounds != 0 {
		t.Fatalf("totals must start at zero, got %d", empty.Totals.Rounds)
	}

	for i, armed := range []int{2, 4} {
		err := s.m.pg.RecordKnowledgeRoundMetrics(taskID, db.KnowledgeRoundMetrics{
			GrantedCount:        3,
			ArmedCount:          armed,
			ParkedCount:         5,
			NACount:             1,
			VersionUnknownCount: 2,
			VersionUnknownRatio: 0.25,
			MissedSignalCount:   1,
			OrphanGrantCount:    2,
			RevokedGrantCount:   3,
			Detail:              json.RawMessage(`{"missed_signals":[]}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = i
	}

	rec = request("GET", "/api/tasks/"+id+"/knowledge/metrics", "")
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	var got knowledgeMetricsDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err, rec.Body)
	}
	if len(got.Rounds) != 2 {
		t.Fatalf("expected two measured rounds, got %d", len(got.Rounds))
	}
	// Newest round first.
	if got.Rounds[0].Round != 2 || got.Rounds[1].Round != 1 {
		t.Fatalf("rounds must be newest first, got %d then %d", got.Rounds[0].Round, got.Rounds[1].Round)
	}
	if got.Totals.Rounds != 2 {
		t.Fatalf("totals rounds mismatch: %d", got.Totals.Rounds)
	}
	if got.Totals.AvgArmed != 3 {
		t.Fatalf("avg armed mismatch: %v", got.Totals.AvgArmed)
	}
	if got.Totals.AvgParked != 5 {
		t.Fatalf("avg parked mismatch: %v", got.Totals.AvgParked)
	}
	if got.Totals.MissedSignals != 2 || got.Totals.OrphanGrants != 4 || got.Totals.RevokedGrants != 6 {
		t.Fatalf("candidate totals mismatch: %+v", got.Totals)
	}
	if got.Totals.AvgVersionUnknownRatio != 0.25 {
		t.Fatalf("version unknown ratio mismatch: %v", got.Totals.AvgVersionUnknownRatio)
	}

	// The pack toggle must be visible on the export so a reader can tell
	// "measured and nothing armed" from "never measured at all".
	rec = request("PATCH", "/api/tasks/"+id, `{"vuln_knowledge_enabled":true}`)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	rec = request("GET", "/api/tasks/"+id+"/knowledge/metrics", "")
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	var on knowledgeMetricsDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &on); err != nil {
		t.Fatal(err, rec.Body)
	}
	if !on.Enabled {
		t.Fatal("the export must report the knowledge pack as enabled")
	}
	// The task DTO is what the frontend reads: the toggle must survive the
	// round trip, otherwise the checkbox flips back after every save.
	rec = request("GET", "/api/tasks/"+id, "")
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"vuln_knowledge_enabled":true`) {
		t.Fatalf("the task DTO must report the enabled toggle: %s", rec.Body)
	}

	rec = request("GET", "/api/tasks/00000000000000000000/knowledge/metrics", "")
	if rec.Code != 404 {
		t.Fatalf("unknown task must be 404, got %d", rec.Code)
	}
}

// TestKnowledgeToggleComparisonEndpoint checks the workspace-wide on/off
// comparison used to judge whether the knowledge pack actually helps.
func TestKnowledgeToggleComparisonEndpoint(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)
	rec := request("GET", "/api/knowledge/comparison", "")
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	var cmp knowledgeComparison
	if err := json.Unmarshal(rec.Body.Bytes(), &cmp); err != nil {
		t.Fatal(err, rec.Body)
	}
	if cmp.Enabled.Tasks < 0 || cmp.Disabled.Tasks < 0 {
		t.Fatal("task counts cannot be negative")
	}
	if cmp.Enabled.Rounds < 0 || cmp.Disabled.Rounds < 0 {
		t.Fatal("round counts cannot be negative")
	}
}

// TestTaskKnowledgeMetricsLimit checks that the limit parameter is honoured
// and that a malformed value falls back to the default instead of erroring.
func TestTaskKnowledgeMetricsLimit(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	tasks := s.m.List()
	if len(tasks) == 0 {
		t.Fatal("fixture must provide at least one task")
	}
	id := tasks[0].ID
	taskID, _ := strconv.ParseInt(id, 10, 64)
	for range 3 {
		if err := s.m.pg.RecordKnowledgeRoundMetrics(taskID, db.KnowledgeRoundMetrics{ArmedCount: 1}); err != nil {
			t.Fatal(err)
		}
	}
	rec := request("GET", "/api/tasks/"+id+"/knowledge/metrics?limit=2", "")
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	var limited knowledgeMetricsDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &limited); err != nil {
		t.Fatal(err, rec.Body)
	}
	if len(limited.Rounds) != 2 {
		t.Fatalf("limit must cap the returned rounds, got %d", len(limited.Rounds))
	}
	rec = request("GET", "/api/tasks/"+id+"/knowledge/metrics?limit=abc", "")
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	var fallback knowledgeMetricsDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &fallback); err != nil {
		t.Fatal(err, rec.Body)
	}
	if len(fallback.Rounds) != 3 {
		t.Fatalf("a malformed limit must fall back to the default, got %d rounds", len(fallback.Rounds))
	}
}

// TestKnowledgeMetricsJSONUsesSnakeCase locks the wire format of the two
// knowledge-metric endpoints.
//
// db.KnowledgeRoundMetrics 与 db.KnowledgeComparisonGroup 早先没有 JSON 标签，
// 于是 Go 直接吐出 Go 字段名（TaskID / AvgArmed / …）。前端只能照着 Go 字段名
// 写，与仓库里其它 DTO 的 snake_case 口径分家。这条测试盯住键名：一旦有人
// 删掉标签，前端立刻断。
func TestKnowledgeMetricsJSONUsesSnakeCase(t *testing.T) {
	raw, err := json.Marshal(knowledgeComparison{
		Enabled:  db.KnowledgeComparisonGroup{Tasks: 3, AvgArmed: 1.5, TotalMissedSignals: 2},
		Disabled: db.KnowledgeComparisonGroup{Tasks: 1, AvgNA: 0.5},
	})
	if err != nil {
		t.Fatalf("marshal comparison: %v", err)
	}
	var cmp map[string]map[string]any
	if err := json.Unmarshal(raw, &cmp); err != nil {
		t.Fatalf("unmarshal comparison: %v", err)
	}
	for _, key := range []string{"enabled", "disabled"} {
		if _, ok := cmp[key]; !ok {
			t.Fatalf("comparison 缺少 %q 键：%s", key, raw)
		}
	}
	for _, key := range []string{"tasks", "rounds", "avg_armed", "avg_parked", "avg_na",
		"avg_version_unknown_ratio", "avg_findings", "avg_confirmed_findings",
		"total_missed_signals", "total_orphan_grants"} {
		if _, ok := cmp["enabled"][key]; !ok {
			t.Errorf("enabled 组缺少 snake_case 键 %q：%s", key, raw)
		}
	}
	for _, key := range []string{"Tasks", "Rounds", "AvgArmed", "AvgNA"} {
		if _, ok := cmp["enabled"][key]; ok {
			t.Errorf("enabled 组仍暴露 Go 字段名 %q：%s", key, raw)
		}
	}

	roundsRaw, err := json.Marshal([]db.KnowledgeRoundMetrics{{
		TaskID: 7, Round: 2, ArmedCount: 1, ParkedCount: 3, NACount: 4,
		MissedSignalCount: 5, OrphanGrantCount: 6, RevokedGrantCount: 7,
	}})
	if err != nil {
		t.Fatalf("marshal rounds: %v", err)
	}
	var rounds []map[string]any
	if err := json.Unmarshal(roundsRaw, &rounds); err != nil {
		t.Fatalf("unmarshal rounds: %v", err)
	}
	if len(rounds) != 1 {
		t.Fatalf("期望 1 条轮次，实际 %d：%s", len(rounds), roundsRaw)
	}
	for _, key := range []string{"task_id", "round", "armed_count", "parked_count", "na_count",
		"missed_signal_count", "orphan_grant_count", "revoked_grant_count"} {
		if _, ok := rounds[0][key]; !ok {
			t.Errorf("轮次缺少 snake_case 键 %q：%s", key, roundsRaw)
		}
	}
	for _, key := range []string{"TaskID", "Round", "ArmedCount"} {
		if _, ok := rounds[0][key]; ok {
			t.Errorf("轮次仍暴露 Go 字段名 %q：%s", key, roundsRaw)
		}
	}
}
