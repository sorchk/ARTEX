package db

import (
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// 漏洞知识包阶段 6：度量的数据层。
//
// 判定层在 surface 包（纯函数），这里只负责把度量结果落到库里、读回来，
// 以及做「知识包开/关」两组任务的对比统计。
// 详见 knowledge/vuln/DESIGN-v2.md §2.9。

// KnowledgeRoundMetrics is one measured planner round.
//
// JSON 标签是公开 API 的一部分（GET /api/tasks/{id}/knowledge/metrics 的
// rounds 数组）：没有标签时 Go 会吐出 Go 字段名（TaskID/Round/…），和仓库
// 里其它 DTO 的 snake_case 口径分家，前端只能照着 Go 字段名写。
type KnowledgeRoundMetrics struct {
	TaskID              int64           `json:"task_id"`
	Round               int             `json:"round"`
	GrantedCount        int             `json:"granted_count"`
	ArmedCount          int             `json:"armed_count"`
	ParkedCount         int             `json:"parked_count"`
	NACount             int             `json:"na_count"`
	VersionUnknownCount int             `json:"version_unknown_count"`
	VersionUnknownRatio float64         `json:"version_unknown_ratio"`
	MissedSignalCount   int             `json:"missed_signal_count"`
	OrphanGrantCount    int             `json:"orphan_grant_count"`
	RevokedGrantCount   int             `json:"revoked_grant_count"`
	Detail              json.RawMessage `json:"detail"`
	CreatedAt           time.Time       `json:"created_at"`
}

// RecordKnowledgeRoundMetrics stores one round's metrics. The round number
// is assigned by the database: it is one more than the highest round
// already recorded for the task, so callers do not have to keep a counter.
func (d *DB) RecordKnowledgeRoundMetrics(taskID int64, m KnowledgeRoundMetrics) error {
	if taskID <= 0 {
		return fmt.Errorf("record knowledge round metrics: invalid task id %d", taskID)
	}
	detail := m.Detail
	if len(detail) == 0 {
		detail = json.RawMessage(`{}`)
	}
	_, err := d.Exec(`INSERT INTO knowledge_round_metrics(
    task_id, round, granted_count, armed_count, parked_count, na_count,
    version_unknown_count, version_unknown_ratio,
    missed_signal_count, orphan_grant_count, revoked_grant_count, detail)
VALUES ($1,
    (SELECT COALESCE(MAX(round),0)+1 FROM knowledge_round_metrics WHERE task_id=$1),
    $2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		taskID,
		m.GrantedCount,
		m.ArmedCount,
		m.ParkedCount,
		m.NACount,
		m.VersionUnknownCount,
		m.VersionUnknownRatio,
		m.MissedSignalCount,
		m.OrphanGrantCount,
		m.RevokedGrantCount,
		string(detail))
	return err
}

// LatestKnowledgeRound returns the highest round number already recorded for
// a task. A task without any recorded round returns 0.
//
// The retry policy needs to know which round it is in: the round a surface
// was attempted in is stored on the intent, and the cooldown is counted in
// rounds. RecordKnowledgeRoundMetrics assigns the round number in the
// database (MAX(round)+1), so the round that is about to be scheduled is
// LatestKnowledgeRound+1.
func (d *DB) LatestKnowledgeRound(taskID int64) (int, error) {
	if taskID <= 0 {
		return 0, fmt.Errorf("latest knowledge round: invalid task id %d", taskID)
	}
	var round int
	err := d.QueryRow(`SELECT COALESCE(MAX(round),0) FROM knowledge_round_metrics WHERE task_id=$1`, taskID).Scan(&round)
	if err != nil {
		return 0, err
	}
	return round, nil
}

// LatestKnowledgeRound returns the task's latest measured round, from the
// asset store's perspective.
func (s *AssetStore) LatestKnowledgeRound(taskID int64) (int, error) {
	if s == nil || s.db == nil {
		return 0, fmt.Errorf("latest knowledge round: no database")
	}
	return s.db.LatestKnowledgeRound(taskID)
}

// ListKnowledgeRoundMetrics returns a task's rounds, newest first.
func (d *DB) ListKnowledgeRoundMetrics(taskID int64, limit int) ([]KnowledgeRoundMetrics, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`SELECT task_id, round, granted_count, armed_count, parked_count, na_count,
       version_unknown_count, version_unknown_ratio,
       missed_signal_count, orphan_grant_count, revoked_grant_count, detail, created_at
FROM knowledge_round_metrics WHERE task_id=$1 ORDER BY round DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KnowledgeRoundMetrics{}
	for rows.Next() {
		var m KnowledgeRoundMetrics
		var detail []byte
		if err := rows.Scan(&m.TaskID, &m.Round, &m.GrantedCount, &m.ArmedCount, &m.ParkedCount, &m.NACount,
			&m.VersionUnknownCount, &m.VersionUnknownRatio,
			&m.MissedSignalCount, &m.OrphanGrantCount, &m.RevokedGrantCount, &detail, &m.CreatedAt); err != nil {
			return nil, err
		}
		m.Detail = json.RawMessage(detail)
		out = append(out, m)
	}
	return out, rows.Err()
}

// CountRevokedGrants counts the grants that were taken back, i.e. the
// findings behind them were judged false_positive / duplicate / ignored.
func (d *DB) CountRevokedGrants(taskID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM cap_grants WHERE task_id=$1 AND state='revoked'`, taskID).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n, nil
}

// KnowledgeToggleComparison exposes the on/off aggregation through the handle
// the agent layer holds.
//
// CONTRACT NOTE: the agent layer (agent/knowledge_metrics.go) only ever gets an
// *AssetStore, and the *DB inside it is unexported with no accessor — without
// this method the agent could not reach the comparison at all.
func (s *AssetStore) KnowledgeToggleComparison() (KnowledgeComparison, error) {
	if s == nil || s.db == nil {
		return KnowledgeComparison{}, fmt.Errorf("knowledge toggle comparison: no database")
	}
	return s.db.KnowledgeToggleComparison()
}

// jsonFloat64 reads a number out of a decoded archive row. Archive rows are
// decoded with UseNumber, so most values arrive as json.Number.
func jsonFloat64(value any) (float64, bool) {
	switch value := value.(type) {
	case float64:
		return value, true
	case json.Number:
		f, err := value.Float64()
		return f, err == nil
	case string:
		f, err := strconv.ParseFloat(value, 64)
		return f, err == nil
	default:
		return 0, false
	}
}

// AssetStore wrappers so the agent layer can write and read metrics with
// the handle it already has.
func (s *AssetStore) RecordKnowledgeRoundMetrics(taskID int64, m KnowledgeRoundMetrics) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("record knowledge round metrics: no database")
	}
	return s.db.RecordKnowledgeRoundMetrics(taskID, m)
}

// CountRevokedGrants counts the revoked grants of a task, from the asset
// store's perspective.
func (s *AssetStore) CountRevokedGrants(taskID int64) (int, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	return s.db.CountRevokedGrants(taskID)
}

// KnowledgeComparisonGroup aggregates one side of the on/off comparison.
//
// JSON 标签是公开 API 的一部分（GET /api/knowledge/comparison 的
// enabled/disabled）：没有标签时 Go 会吐出 Go 字段名（Tasks/AvgArmed/…），
// 和仓库里其它 DTO 的 snake_case 口径分家。
type KnowledgeComparisonGroup struct {
	Tasks                  int     `json:"tasks"`
	Rounds                 int     `json:"rounds"`
	AvgArmed               float64 `json:"avg_armed"`
	AvgParked              float64 `json:"avg_parked"`
	AvgNA                  float64 `json:"avg_na"`
	AvgVersionUnknownRatio float64 `json:"avg_version_unknown_ratio"`
	AvgFindings            float64 `json:"avg_findings"`
	AvgConfirmedFindings   float64 `json:"avg_confirmed_findings"`
	TotalMissedSignals     int     `json:"total_missed_signals"`
	TotalOrphanGrants      int     `json:"total_orphan_grants"`
}

// KnowledgeComparison compares tasks with the knowledge pack enabled
// against tasks with it disabled.
type KnowledgeComparison struct {
	Enabled  KnowledgeComparisonGroup
	Disabled KnowledgeComparisonGroup
}

// KnowledgeToggleComparison aggregates both groups over all tasks.
//
// 一条 SQL 出两组：按 tasks.vuln_knowledge_enabled 分组，任务数、度量轮次数、
// 平均 armed/parked/na、平均 version_unknown 占比、每任务平均漏洞数与平均
// confirmed 漏洞数、漏判/过授候选总数。没有任务的组返回零值而不是省略。
func (d *DB) KnowledgeToggleComparison() (KnowledgeComparison, error) {
	rows, err := d.Query(`
SELECT
    t.vuln_knowledge_enabled AS enabled,
    count(DISTINCT t.id) AS tasks,
    count(m.id) AS rounds,
    COALESCE(avg(m.armed_count), 0) AS avg_armed,
    COALESCE(avg(m.parked_count), 0) AS avg_parked,
    COALESCE(avg(m.na_count), 0) AS avg_na,
    COALESCE(avg(m.version_unknown_ratio), 0) AS avg_vu_ratio,
    COALESCE(sum(m.missed_signal_count), 0) AS total_missed,
    COALESCE(sum(m.orphan_grant_count), 0) AS total_orphan
FROM tasks t
LEFT JOIN knowledge_round_metrics m ON m.task_id = t.id
WHERE t.deleted_at IS NULL
GROUP BY t.vuln_knowledge_enabled`)
	if err != nil {
		return KnowledgeComparison{}, err
	}
	defer rows.Close()

	var out KnowledgeComparison
	seen := false
	for rows.Next() {
		var enabled bool
		var g KnowledgeComparisonGroup
		if err := rows.Scan(&enabled, &g.Tasks, &g.Rounds, &g.AvgArmed, &g.AvgParked, &g.AvgNA,
			&g.AvgVersionUnknownRatio, &g.TotalMissedSignals, &g.TotalOrphanGrants); err != nil {
			return KnowledgeComparison{}, err
		}
		seen = true
		if enabled {
			out.Enabled = g
		} else {
			out.Disabled = g
		}
	}
	if err := rows.Err(); err != nil {
		return KnowledgeComparison{}, err
	}
	if !seen {
		return out, nil
	}

	// 漏洞数统计走第二条 SQL：findings 不在度量表里，按任务分组算平均。
	counts := map[bool]*struct {
		tasks, findings, confirmed int64
	}{true: {}, false: {}}
	frows, err := d.Query(`
SELECT t.vuln_knowledge_enabled AS enabled,
       count(DISTINCT t.id) AS tasks,
       count(f.id) AS findings,
       count(*) FILTER (WHERE f.status='confirmed') AS confirmed
FROM tasks t
LEFT JOIN findings f ON f.task_id = t.id
WHERE t.deleted_at IS NULL
GROUP BY t.vuln_knowledge_enabled`)
	if err != nil {
		return KnowledgeComparison{}, err
	}
	defer frows.Close()
	for frows.Next() {
		var enabled bool
		var c struct {
			tasks, findings, confirmed int64
		}
		if err := frows.Scan(&enabled, &c.tasks, &c.findings, &c.confirmed); err != nil {
			return KnowledgeComparison{}, err
		}
		counts[enabled] = &c
	}
	if err := frows.Err(); err != nil {
		return KnowledgeComparison{}, err
	}
	apply := func(g *KnowledgeComparisonGroup, enabled bool) {
		c := counts[enabled]
		if c == nil || c.tasks == 0 {
			return
		}
		g.AvgFindings = float64(c.findings) / float64(c.tasks)
		g.AvgConfirmedFindings = float64(c.confirmed) / float64(c.tasks)
	}
	apply(&out.Enabled, true)
	apply(&out.Disabled, false)
	return out, nil
}
