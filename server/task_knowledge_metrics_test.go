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
