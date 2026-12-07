package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// knowledgeMetricsTotals aggregates a task's measured rounds so a reviewer
// can read the trend without paging through the raw rows.
type knowledgeMetricsTotals struct {
	Rounds                 int     `json:"rounds"`
	AvgArmed               float64 `json:"avg_armed"`
	AvgParked              float64 `json:"avg_parked"`
	AvgNA                  float64 `json:"avg_na"`
	AvgVersionUnknownRatio float64 `json:"avg_version_unknown_ratio"`
	MissedSignals          int     `json:"missed_signals"`
	OrphanGrants           int     `json:"orphan_grants"`
	RevokedGrants          int     `json:"revoked_grants"`
}

// knowledgeMetricsDTO is the payload of GET /api/tasks/{id}/knowledge/metrics.
type knowledgeMetricsDTO struct {
	TaskID  string                     `json:"task_id"`
	Enabled bool                       `json:"enabled"`
	Rounds  []db.KnowledgeRoundMetrics `json:"rounds"`
	Totals  knowledgeMetricsTotals     `json:"totals"`
}

// taskKnowledgeMetrics returns the per-round measurements the knowledge pack
// produced for one task: how many surfaces were armed / parked / ruled out,
// how often the version was unknown, and the false-negative / over-grant
// candidates found along the way. With the pack disabled the task has no
// rounds at all, which is itself the answer: the pack did nothing.
func (s *Server) taskKnowledgeMetrics(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.pg
	if pg == nil {
		writeErr(w, 503, "数据库未启用")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "任务 ID 非法")
		return
	}
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, convErr := strconv.Atoi(raw); convErr == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	rounds, err := pg.ListKnowledgeRoundMetrics(taskID, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rounds == nil {
		rounds = []db.KnowledgeRoundMetrics{}
	}
	writeJSON(w, 200, &knowledgeMetricsDTO{
		TaskID:  t.ID,
		Enabled: t.VulnKnowledgeEnabled,
		Rounds:  rounds,
		Totals:  sumKnowledgeRounds(rounds),
	})
}

// sumKnowledgeRounds folds the per-round counters into task totals.
func sumKnowledgeRounds(rounds []db.KnowledgeRoundMetrics) knowledgeMetricsTotals {
	totals := knowledgeMetricsTotals{Rounds: len(rounds)}
	if len(rounds) == 0 {
		return totals
	}
	var armed, parked, na float64
	for _, r := range rounds {
		armed += float64(r.ArmedCount)
		parked += float64(r.ParkedCount)
		na += float64(r.NACount)
		totals.AvgVersionUnknownRatio += r.VersionUnknownRatio
		totals.MissedSignals += r.MissedSignalCount
		totals.OrphanGrants += r.OrphanGrantCount
		totals.RevokedGrants += r.RevokedGrantCount
	}
	n := float64(len(rounds))
	totals.AvgArmed = armed / n
	totals.AvgParked = parked / n
	totals.AvgNA = na / n
	totals.AvgVersionUnknownRatio /= n
	return totals
}

// knowledgeComparison is the payload of GET /api/knowledge/comparison: the
// side-by-side of tasks that ran with the knowledge pack and tasks that ran
// without it, which is what tells us whether the pack actually helps.
type knowledgeComparison struct {
	Enabled  db.KnowledgeComparisonGroup `json:"enabled"`
	Disabled db.KnowledgeComparisonGroup `json:"disabled"`
}

// knowledgeToggleComparison compares knowledge-pack-enabled tasks against
// the disabled ones over every task in the workspace.
func (s *Server) knowledgeToggleComparison(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	if pg == nil {
		writeErr(w, 503, "数据库未启用")
		return
	}
	cmp, err := pg.KnowledgeToggleComparison()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, &knowledgeComparison{Enabled: cmp.Enabled, Disabled: cmp.Disabled})
}
