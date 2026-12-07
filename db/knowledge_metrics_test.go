package db

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

// 漏洞知识包阶段 6：度量的数据层测试。
//
// 需要真库：用 testDSN(t) 取 DSN，没有 postgres 时整组用例 skip（沿用仓库
// 既有写法），而不是 fail。

// metricsTestTask 建一个用于度量测试的任务。
//
// 清理时必须连带删掉 task_archives 的行：ClaimTaskArchiveJob 是全局 FIFO，
// 残留的归档作业会被别的用例抢走，导致与度量表无关的用例失败。
func metricsTestTask(t *testing.T, d *DB, desc string, knowledgeEnabled bool) *Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions(desc, "度量目标", TaskCreateOptions{
		VulnKnowledgeEnabled: &knowledgeEnabled,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	return task
}

// TestKnowledgeRoundMetricsRoundNumbers 守住「轮次由数据库分配」：连写三次
// 应当拿到 1/2/3，调用方不需要自己维护计数器。
func TestKnowledgeRoundMetricsRoundNumbers(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task := metricsTestTask(t, d, "metrics round numbers", true)

	for i := 1; i <= 3; i++ {
		if err := d.RecordKnowledgeRoundMetrics(task.ID, KnowledgeRoundMetrics{
			TaskID:              task.ID,
			GrantedCount:        2,
			ArmedCount:          1,
			ParkedCount:         3,
			NACount:             4,
			VersionUnknownCount: 1,
			VersionUnknownRatio: 0.25,
			MissedSignalCount:   5,
			OrphanGrantCount:    6,
			RevokedGrantCount:   7,
			Detail:              json.RawMessage(`{"missed_signals":[{"cap":"db.query_read"}]}`),
		}); err != nil {
			t.Fatal(err)
		}
	}
	rounds, err := d.ListKnowledgeRoundMetrics(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rounds) != 3 {
		t.Fatalf("rounds=%d, want 3", len(rounds))
	}
	// 按 round DESC 返回：3/2/1。
	wantRounds := []int{3, 2, 1}
	for i, want := range wantRounds {
		if rounds[i].Round != want {
			t.Fatalf("rounds[%d].Round=%d, want %d", i, rounds[i].Round, want)
		}
	}
	if rounds[0].ArmedCount != 1 || rounds[0].ParkedCount != 3 || rounds[0].NACount != 4 {
		t.Fatalf("counters lost: %+v", rounds[0])
	}
	if rounds[0].VersionUnknownRatio != 0.25 {
		t.Fatalf("version_unknown_ratio=%v, want 0.25", rounds[0].VersionUnknownRatio)
	}
	if rounds[0].MissedSignalCount != 5 || rounds[0].OrphanGrantCount != 6 || rounds[0].RevokedGrantCount != 7 {
		t.Fatalf("candidate counters lost: %+v", rounds[0])
	}
	var detail map[string]any
	if err := json.Unmarshal(rounds[0].Detail, &detail); err != nil {
		t.Fatalf("detail is not valid json: %v (%s)", err, rounds[0].Detail)
	}
	if _, ok := detail["missed_signals"]; !ok {
		t.Fatalf("detail lost its content: %s", rounds[0].Detail)
	}
	if rounds[0].CreatedAt.IsZero() {
		t.Fatal("created_at was not read back")
	}
}

// TestKnowledgeRoundMetricsLimit 守住 limit 生效与默认上限。
func TestKnowledgeRoundMetricsLimit(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task := metricsTestTask(t, d, "metrics limit", true)
	for i := 0; i < 5; i++ {
		if err := d.RecordKnowledgeRoundMetrics(task.ID, KnowledgeRoundMetrics{TaskID: task.ID}); err != nil {
			t.Fatal(err)
		}
	}
	rounds, err := d.ListKnowledgeRoundMetrics(task.ID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(rounds) != 2 {
		t.Fatalf("limit=2 returned %d rows", len(rounds))
	}
	if rounds[0].Round != 5 || rounds[1].Round != 4 {
		t.Fatalf("newest first broken: %d %d", rounds[0].Round, rounds[1].Round)
	}
	// limit<=0 走默认（200），5 行全部返回。
	all, err := d.ListKnowledgeRoundMetrics(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 5 {
		t.Fatalf("default limit returned %d rows, want 5", len(all))
	}
}

// TestKnowledgeRoundMetricsRejectsInvalidTask 不写脏数据。
func TestKnowledgeRoundMetricsRejectsInvalidTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.RecordKnowledgeRoundMetrics(0, KnowledgeRoundMetrics{}); err == nil {
		t.Fatal("task id 0 must be rejected")
	}
	if err := d.RecordKnowledgeRoundMetrics(-3, KnowledgeRoundMetrics{}); err == nil {
		t.Fatal("negative task id must be rejected")
	}
}

// TestKnowledgeRoundMetricsEmptyDetail Detail 为空时写 {} 而不是 NULL。
func TestKnowledgeRoundMetricsEmptyDetail(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task := metricsTestTask(t, d, "metrics empty detail", true)
	if err := d.RecordKnowledgeRoundMetrics(task.ID, KnowledgeRoundMetrics{TaskID: task.ID}); err != nil {
		t.Fatal(err)
	}
	var detail []byte
	if err := d.QueryRow(`SELECT detail FROM knowledge_round_metrics WHERE task_id=$1`, task.ID).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if string(detail) != "{}" {
		t.Fatalf("detail=%s, want {}", detail)
	}
}

// TestCountRevokedGrants 守住误判信号的计数：确认漏洞 → 台账 active；
// 改成 false_positive → 台账收回，计数随之增加。
func TestCountRevokedGrants(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task := metricsTestTask(t, d, "revoked grants", true)

	n, err := d.CountRevokedGrants(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("revoked grants on a fresh task = %d, want 0", n)
	}

	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := RecordFindingTx(t.Context(), tx, RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "sqli",
		Name: "度量用漏洞", Severity: SeverityHigh, Summary: "摘要", Evidence: "证据", Worker: "worker",
	}, nil)
	if err != nil {
		tx.Rollback() //nolint:errcheck
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	// host 作用域不需要真实的资产 id（cap_grants.scope_ref 不带外键），
	// asset 作用域会校验 scope_ref>0，这里不引入资产依赖。
	if err := d.GrantCapability(task.ID, CapGrantInput{
		Cap: "db.query_read", Scope: "host", ScopeRef: 1, SurfaceID: "sql_alias_exec",
		FindingID: &rec.FindingID,
	}); err != nil {
		t.Fatal(err)
	}
	if n, err = d.CountRevokedGrants(task.ID); err != nil || n != 0 {
		t.Fatalf("revoked grants after grant = %d (%v), want 0", n, err)
	}
	if _, _, _, err := d.SetFindingStatusWithNotify(t.Context(), rec.FindingID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	if n, err = d.CountRevokedGrants(task.ID); err != nil || n != 1 {
		t.Fatalf("revoked grants after false_positive = %d (%v), want 1", n, err)
	}
	// AssetStore 上也要能数到（agent 层拿到的就是 AssetStore）。
	if n, err := d.Assets().CountRevokedGrants(task.ID); err != nil || n != 1 {
		t.Fatalf("asset store revoked grants = %d (%v), want 1", n, err)
	}
}

// TestKnowledgeToggleComparison 守住「开/关两组分开统计」。
//
// KnowledgeToggleComparison 是**工作区级**聚合（签名里没有任务过滤参数），
// 而测试库是共用的：别的用例留下的任务也在统计里。所以这里用「基线 + 增量」
// 的口径断言，而不是直接比对绝对值。
func TestKnowledgeToggleComparison(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	baseline, err := d.KnowledgeToggleComparison()
	if err != nil {
		t.Fatal(err)
	}

	enabled := metricsTestTask(t, d, "comparison enabled", true)
	metricsTestTask(t, d, "comparison disabled", false)

	if err := d.RecordKnowledgeRoundMetrics(enabled.ID, KnowledgeRoundMetrics{
		TaskID: enabled.ID, GrantedCount: 2, ArmedCount: 2, ParkedCount: 6, NACount: 1,
		VersionUnknownRatio: 0.5, MissedSignalCount: 1, OrphanGrantCount: 2,
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordKnowledgeRoundMetrics(enabled.ID, KnowledgeRoundMetrics{
		TaskID: enabled.ID, GrantedCount: 3, ArmedCount: 4, ParkedCount: 2, NACount: 0,
		VersionUnknownRatio: 0.25, MissedSignalCount: 3, OrphanGrantCount: 1,
	}); err != nil {
		t.Fatal(err)
	}
	// 给开启组造一条 confirmed 漏洞与一条误报漏洞，用来验证漏洞数统计。
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := RecordFindingTx(t.Context(), tx, RecordFindingInput{
		TaskID: enabled.ID, ExplorationID: enabled.ExplorationID, VulnClass: "sqli",
		Name: "对比用漏洞", Severity: SeverityHigh, Summary: "摘要", Evidence: "证据", Worker: "worker",
	}, nil)
	if err != nil {
		tx.Rollback() //nolint:errcheck
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := d.SetFindingStatusWithNotify(t.Context(), rec.FindingID, FindingConfirmed); err != nil {
		t.Fatal(err)
	}

	cmp, err := d.KnowledgeToggleComparison()
	if err != nil {
		t.Fatal(err)
	}
	if got := cmp.Enabled.Rounds - baseline.Enabled.Rounds; got != 2 {
		t.Fatalf("enabled rounds delta=%d, want 2 (%+v)", got, cmp.Enabled)
	}
	if got := cmp.Enabled.Tasks - baseline.Enabled.Tasks; got != 1 {
		t.Fatalf("enabled tasks delta=%d, want 1 (%+v)", got, cmp.Enabled)
	}
	if got := cmp.Disabled.Rounds - baseline.Disabled.Rounds; got != 0 {
		t.Fatalf("disabled rounds delta=%d, want 0 (开关关掉的任务不该有度量行)", got)
	}
	if got := cmp.Disabled.Tasks - baseline.Disabled.Tasks; got != 1 {
		t.Fatalf("disabled tasks delta=%d, want 1 (%+v)", got, cmp.Disabled)
	}
	if got := cmp.Enabled.TotalMissedSignals - baseline.Enabled.TotalMissedSignals; got != 4 {
		t.Fatalf("enabled missed signals delta=%d, want 4", got)
	}
	if got := cmp.Enabled.TotalOrphanGrants - baseline.Enabled.TotalOrphanGrants; got != 3 {
		t.Fatalf("enabled orphan grants delta=%d, want 3", got)
	}
	// 平均值按「基线总和 + 本次新增」重算：基线轮次 R、均值 A，总和 = R*A。
	baseRounds := float64(baseline.Enabled.Rounds)
	wantArmed := (baseRounds*baseline.Enabled.AvgArmed + 6) / (baseRounds + 2)
	if diff := cmp.Enabled.AvgArmed - wantArmed; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("enabled avg armed=%v, want %v", cmp.Enabled.AvgArmed, wantArmed)
	}
	wantParked := (baseRounds*baseline.Enabled.AvgParked + 8) / (baseRounds + 2)
	if diff := cmp.Enabled.AvgParked - wantParked; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("enabled avg parked=%v, want %v", cmp.Enabled.AvgParked, wantParked)
	}
	wantRatio := (baseRounds*baseline.Enabled.AvgVersionUnknownRatio + 0.75) / (baseRounds + 2)
	if diff := cmp.Enabled.AvgVersionUnknownRatio - wantRatio; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("enabled avg version_unknown_ratio=%v, want %v", cmp.Enabled.AvgVersionUnknownRatio, wantRatio)
	}
	// 关掉的任务没有度量行，平均 armed 必须是 0 而不是 NaN。
	if cmp.Disabled.AvgArmed != 0 {
		t.Fatalf("disabled avg armed=%v, want 0", cmp.Disabled.AvgArmed)
	}
	// 漏洞数：每任务平均。基线任务数 T、均值 F，总数 = T*F；本次新增 1 个任务
	// 与 1 条 confirmed 漏洞。
	baseTasks := float64(baseline.Enabled.Tasks)
	wantFindings := (baseTasks*baseline.Enabled.AvgFindings + 1) / (baseTasks + 1)
	if diff := cmp.Enabled.AvgFindings - wantFindings; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("enabled avg findings=%v, want %v", cmp.Enabled.AvgFindings, wantFindings)
	}
	wantConfirmed := (baseTasks*baseline.Enabled.AvgConfirmedFindings + 1) / (baseTasks + 1)
	if diff := cmp.Enabled.AvgConfirmedFindings - wantConfirmed; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("enabled avg confirmed findings=%v, want %v", cmp.Enabled.AvgConfirmedFindings, wantConfirmed)
	}
	// AssetStore 也要能拿到这份对比（agent 层只有 AssetStore）。
	if _, err := d.Assets().KnowledgeToggleComparison(); err != nil {
		t.Fatalf("asset store comparison failed: %v", err)
	}
}

// setArchiveState moves one archive job into an active state.
//
// ClaimTaskArchiveJob is a workspace-wide FIFO: it hands out the oldest queued
// job of ANY task, so a leftover job from an earlier crashed run would be
// claimed here and the test would fail for reasons unrelated to the metrics
// table. Driving this job's own state directly (the pattern already used by
// TestRecoverInterruptedArchiveRequiresManualRetry) keeps the test
// deterministic and leaves other tasks' jobs alone.
func setArchiveState(t *testing.T, d *DB, archiveID int64, state, phase string) {
	t.Helper()
	if _, err := d.Exec(`UPDATE task_archives SET state=$2,phase=$3 WHERE id=$1`, archiveID, state, phase); err != nil {
		t.Fatalf("failed to move archive %d to %s: %v", archiveID, state, err)
	}
}

// TestKnowledgeRoundMetricsArchiveRoundTrip 守住归档 → 恢复不丢度量行：
// 归档前后的行数必须一致，且恢复后行带着新任务的 id。
func TestKnowledgeRoundMetricsArchiveRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task := metricsTestTask(t, d, "metrics archive roundtrip", true)

	for i := 0; i < 3; i++ {
		if err := d.RecordKnowledgeRoundMetrics(task.ID, KnowledgeRoundMetrics{
			TaskID: task.ID, GrantedCount: 1, ArmedCount: 2, ParkedCount: 3, NACount: 4,
			VersionUnknownCount: 1, VersionUnknownRatio: 0.2,
			MissedSignalCount: 5, OrphanGrantCount: 6, RevokedGrantCount: 7,
			Detail: json.RawMessage(`{"missed_signals":[],"orphan_grants":[],"na_records":[]}`),
		}); err != nil {
			t.Fatal(err)
		}
	}
	before, err := d.ListKnowledgeRoundMetrics(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 3 {
		t.Fatalf("rounds before archive=%d, want 3", len(before))
	}

	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	setArchiveState(t, d, archive.ID, Archiving, "snapshot_database")
	var llmRecords bytes.Buffer
	snapshot, err := d.SnapshotTaskArchiveWithLLMRecords(task.ID, &llmRecords)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.DataCounts["knowledge_round_metrics"] != 3 {
		t.Fatalf("archived knowledge_round_metrics rows=%d, want 3 (%v)",
			snapshot.DataCounts["knowledge_round_metrics"], snapshot.DataCounts)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/test-task.tar.zst", "abc", 100, 50); err != nil {
		t.Fatal(err)
	}
	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	setArchiveState(t, d, archive.ID, Restoring, "restore_database")
	if _, err := d.RestoreTaskArchiveWithLLMRecords(
		archive.ID, snapshot, int64((10 * time.Minute).Seconds()), bytes.NewReader(llmRecords.Bytes()),
	); err != nil {
		t.Fatal(err)
	}
	after, err := d.ListKnowledgeRoundMetrics(task.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("rounds after restore=%d, want %d", len(after), len(before))
	}
	for i := range after {
		if after[i].TaskID != task.ID {
			t.Fatalf("restored row carries the wrong task id: %d", after[i].TaskID)
		}
		if after[i].Round != before[i].Round {
			t.Fatalf("restored round=%d, want %d", after[i].Round, before[i].Round)
		}
		if after[i].ArmedCount != before[i].ArmedCount || after[i].ParkedCount != before[i].ParkedCount ||
			after[i].NACount != before[i].NACount || after[i].MissedSignalCount != before[i].MissedSignalCount ||
			after[i].OrphanGrantCount != before[i].OrphanGrantCount {
			t.Fatalf("restored counters lost: %+v vs %+v", after[i], before[i])
		}
		var detail map[string]any
		if err := json.Unmarshal(after[i].Detail, &detail); err != nil {
			t.Fatalf("restored detail is not valid json: %v (%s)", err, after[i].Detail)
		}
		if _, ok := detail["missed_signals"]; !ok {
			t.Fatalf("restored detail lost its content: %s", after[i].Detail)
		}
	}
}
