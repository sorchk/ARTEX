package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/surface"
)

// 漏洞知识包阶段 6：度量的 agent 层接线。
//
// 设计稿：knowledge/vuln/DESIGN-v2.md §2.9「度量」。
//
// 分工：
//   - surface 包（纯函数）：判定 armed/parked/n-a 计数与三类候选；
//   - db 包（数据层）：落库、开/关两组任务的对比聚合；
//   - 本文件（接线层）：每轮 planner 采一次度量、落一次库，并把候选明细
//     组装成可人工核对的 Detail JSON。
//
// 旁路纪律与知识包其余部分一致：任务开关关闭时，本文件一个字节都不生效 ——
// 不落库、不打日志、不改 prompt。度量是诊断，不是任务本身；度量失败也绝
// 不能让一轮规划失败。

// knowledgeRoundMetric is the payload persisted for one measured round.
type knowledgeRoundMetric struct {
	Granted             int
	Armed               int
	Parked              int
	NA                  int
	VersionUnknown      int
	VersionUnknownRatio float64
	MissedSignalCount   int
	OrphanGrantCount    int
	RevokedGrantCount   int
	Detail              json.RawMessage
}

// ---------------------------------------------------------------------------
// Detail JSON 的形状
// ---------------------------------------------------------------------------

// metricMissedSignal is one 漏判候选：worker 自己授予了某能力，而知识包对该
// 能力有 signal 规则却一条都没命中 —— signals.yaml 的缺口。
type metricMissedSignal struct {
	Cap      string   `json:"cap"`
	Scope    string   `json:"scope"`
	ScopeRef int64    `json:"scope_ref"`
	Signals  []string `json:"signals"`
}

// metricOrphanGrant is one 过授候选：拿到了某能力，但没有任何 entry 需要它。
type metricOrphanGrant struct {
	Cap      string `json:"cap"`
	Scope    string `json:"scope"`
	ScopeRef int64  `json:"scope_ref"`
}

// metricNARecord is one n/a 复核记录：某个面被判 n/a 的原因与它所在的资产。
type metricNARecord struct {
	Entry   string `json:"entry"`
	Name    string `json:"name"`
	Reason  string `json:"reason"`
	AssetID int64  `json:"asset_id"`
	HostID  int64  `json:"host_id"`
}

// metricVersionEvidence is one 版本证据：n/a 复核时人工要看的原文与 fact id。
type metricVersionEvidence struct {
	Product      string `json:"product"`
	Version      string `json:"version"`
	RawQuote     string `json:"raw_quote"`
	SourceFactID int64  `json:"source_fact_id"`
	Confidence   string `json:"confidence"`
}

// metricDetail is the whole per-round detail document.
//
// 四段都必须存在：漏判候选、过授候选、n/a 复核记录、版本证据。缺一段，人工
// 复核就少一条线索；所以空的时候也写 `[]`，不写 null。
type metricDetail struct {
	MissedSignals []metricMissedSignal    `json:"missed_signals"`
	OrphanGrants  []metricOrphanGrant     `json:"orphan_grants"`
	NARecords     []metricNARecord        `json:"na_records"`
	Versions      []metricVersionEvidence `json:"versions"`
	LooseGrants   []metricLooseGrant      `json:"loose_grants"`
}

// metricLooseGrant is a capability that was granted without the worker
// quoting the surface's success criterion.
//
// It is a grant the code trusts on the strength of "the finding was reported
// while working on this surface intent" alone. Listing them keeps that trust
// visible: a ledger full of loose grants means the criterion gate is not
// actually being used, and the grants deserve a second look.
type metricLooseGrant struct {
	Cap       string `json:"cap"`
	Scope     string `json:"scope"`
	ScopeRef  int64  `json:"scope_ref"`
	SurfaceID string `json:"surface_id"`
}

// listLedgerGrants reads the task's capability ledger for the round detail.
//
// A read failure is not fatal: the round's counters still stand, and the
// detail simply carries no ledger view.
func listLedgerGrants(as *db.AssetStore, taskID int64) []db.CapGrant {
	if as == nil {
		return nil
	}
	grants, err := as.ListActiveGrants(taskID)
	if err != nil {
		log.Printf("[knowledge] 读取能力台账失败 task=%d: %v", taskID, err)
		return nil
	}
	return grants
}

// buildMetricDetail turns one measured round into the JSON document that is
// stored alongside the counters.
//
// The counters alone are not enough to act on: a 漏判候选 is only useful if
// you can see which signal rules should have fired, and an n/a verdict is only
// trustworthy if you can look at the version quote that produced it. So the
// detail carries the full candidate lists plus the version evidence (raw
// quote + fact id) a reviewer needs.
//
// It is a pure function: same input → same bytes, so two rounds can be
// diffed and an export is reproducible.
func buildMetricDetail(m *surface.KnowledgeMetrics, versions map[string][]surface.VersionEvidence) (json.RawMessage, error) {
	return buildMetricDetailWithLedger(m, versions, nil)
}

// buildMetricDetailWithLedger is buildMetricDetail plus the ledger view.
//
// The ledger is what tells a reviewer whether the grants in this round were
// verified (the worker quoted the surface's criterion) or merely trusted (the
// finding came from the surface intent but cited nothing). Keeping that in the
// same document means one export answers both "what did the round think" and
// "what did the round grant".
func buildMetricDetailWithLedger(m *surface.KnowledgeMetrics, versions map[string][]surface.VersionEvidence, grants []db.CapGrant) (json.RawMessage, error) {
	detail := metricDetail{
		MissedSignals: []metricMissedSignal{},
		OrphanGrants:  []metricOrphanGrant{},
		NARecords:     []metricNARecord{},
		Versions:      []metricVersionEvidence{},
		LooseGrants:   []metricLooseGrant{},
	}
	if m != nil {
		for _, ms := range m.MissedSignals {
			signals := ms.Signals
			if signals == nil {
				signals = []string{}
			}
			detail.MissedSignals = append(detail.MissedSignals, metricMissedSignal{
				Cap:      ms.Cap,
				Scope:    ms.Scope,
				ScopeRef: ms.ScopeRef,
				Signals:  signals,
			})
		}
		for _, o := range m.OrphanGrants {
			detail.OrphanGrants = append(detail.OrphanGrants, metricOrphanGrant{
				Cap:      o.Cap,
				Scope:    o.Scope,
				ScopeRef: o.ScopeRef,
			})
		}
		for _, na := range m.NARecords {
			detail.NARecords = append(detail.NARecords, metricNARecord{
				Entry:   na.Entry,
				Name:    na.Name,
				Reason:  na.Reason,
				AssetID: na.AssetID,
				HostID:  na.HostID,
			})
		}
	}
	detail.Versions = flattenVersionEvidence(versions)
	for _, g := range grants {
		if !strings.Contains(g.Note, looseGrantMarker) {
			continue
		}
		detail.LooseGrants = append(detail.LooseGrants, metricLooseGrant{
			Cap:       g.Cap,
			Scope:     g.Scope,
			ScopeRef:  g.ScopeRef,
			SurfaceID: g.SurfaceID,
		})
	}

	raw, err := json.Marshal(detail)
	if err != nil {
		return nil, fmt.Errorf("build metric detail: %w", err)
	}
	return json.RawMessage(raw), nil
}

// flattenVersionEvidence flattens the product-keyed version evidence into a
// stable list.
//
// The map is keyed by product, so the iteration order has to be fixed before
// the list can be compared across rounds. Within a product the evidence is
// kept in fact-id order: the fact id is the closest thing to a timestamp we
// have, and the n/a review wants the oldest quote first.
func flattenVersionEvidence(versions map[string][]surface.VersionEvidence) []metricVersionEvidence {
	out := []metricVersionEvidence{}
	for product, evs := range versions {
		for _, ev := range evs {
			name := ev.Product
			if name == "" {
				name = product
			}
			out = append(out, metricVersionEvidence{
				Product:      name,
				Version:      ev.Version,
				RawQuote:     ev.RawQuote,
				SourceFactID: ev.SourceFact,
				Confidence:   ev.Confidence,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Product != out[j].Product {
			return out[i].Product < out[j].Product
		}
		if out[i].SourceFactID != out[j].SourceFactID {
			return out[i].SourceFactID < out[j].SourceFactID
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		return out[i].RawQuote < out[j].RawQuote
	})
	return out
}

// ---------------------------------------------------------------------------
// 采集
// ---------------------------------------------------------------------------

// collectRoundMetrics measures the current round and returns nil when the
// knowledge pack is off — an unmeasured round must not be recorded.
//
// The knowledge switch is the master switch: with it off, the round produces
// no metric at all, so the "on" and "off" task groups stay comparable (the
// off group has no rows, which is exactly what "旁路" means here).
//
// state may be nil; in that case the round's picture is computed here.
func collectRoundMetrics(taskID int64, as *db.AssetStore, ts *db.ExplorationStore, state *knowledgeState) (*knowledgeRoundMetric, error) {
	// 旁路第一道：开关关 → 一行都不落库。
	//
	// 这里直接问开关，而不是问 knowledgeEnabled：knowledgeEnabled 还会去读
	// 一次知识包目录（算文件签名），而开关关闭时那一趟是纯浪费 —— 关着的
	// 任务不该因为度量而多读一次文件系统。
	if as == nil || !as.VulnKnowledgeEnabled(taskID) {
		return nil, nil
	}
	if state == nil {
		st, ok := evaluateKnowledge(taskID, as, ts)
		if !ok {
			return nil, nil
		}
		state = st
	}
	// 知识包不可用（没装 / 解析失败）→ 同样不度量。
	if state.Pack == nil || state.Result == nil {
		return nil, nil
	}

	res := state.Result
	m := state.Pack.Metrics(res.Caps, res.Notes, res.Versions, state.Scopes, res)
	if m == nil {
		return nil, nil
	}

	detail, err := buildMetricDetailWithLedger(m, res.Versions, listLedgerGrants(as, taskID))
	if err != nil {
		return nil, err
	}

	// 被收回的授权数：授予它的 finding 最终被判 false_positive（台账里
	// state='revoked'）。这是设计稿里的「误判信号」之一。
	revoked := 0
	n, err := as.CountRevokedGrants(taskID)
	if err != nil {
		// 计数失败只影响这一个数字，不影响其余度量，也不该让整轮失败。
		log.Printf("[knowledge] 统计被收回授权失败 task=%d: %v", taskID, err)
	} else {
		revoked = n
	}

	return &knowledgeRoundMetric{
		Granted:             m.Granted,
		Armed:               m.Armed,
		Parked:              m.Parked,
		NA:                  m.NA,
		VersionUnknown:      m.VersionUnknown,
		VersionUnknownRatio: m.VersionUnknownRatio,
		MissedSignalCount:   len(m.MissedSignals),
		OrphanGrantCount:    len(m.OrphanGrants),
		RevokedGrantCount:   revoked,
		Detail:              detail,
	}, nil
}

// recordRoundMetrics persists one measured round. Failure must never break
// the round: the metrics are diagnostics, not the point of the task.
//
// With the knowledge switch off this is a complete no-op: no row, no log
// line, no prompt change.
func recordRoundMetrics(taskID int64, as *db.AssetStore, ts *db.ExplorationStore, state *knowledgeState) {
	metric, err := collectRoundMetrics(taskID, as, ts, state)
	if err != nil {
		log.Printf("[knowledge] 度量采集失败 task=%d: %v", taskID, err)
		return
	}
	if metric == nil {
		return
	}
	if err := as.RecordKnowledgeRoundMetrics(taskID, db.KnowledgeRoundMetrics{
		TaskID:              taskID,
		GrantedCount:        metric.Granted,
		ArmedCount:          metric.Armed,
		ParkedCount:         metric.Parked,
		NACount:             metric.NA,
		VersionUnknownCount: metric.VersionUnknown,
		VersionUnknownRatio: metric.VersionUnknownRatio,
		MissedSignalCount:   metric.MissedSignalCount,
		OrphanGrantCount:    metric.OrphanGrantCount,
		RevokedGrantCount:   metric.RevokedGrantCount,
		Detail:              metric.Detail,
	}); err != nil {
		log.Printf("[knowledge] 度量落库失败 task=%d: %v", taskID, err)
	}
}

// ---------------------------------------------------------------------------
// 开/关对比
// ---------------------------------------------------------------------------

// ErrKnowledgeToggleUnavailable is returned when the data layer does not yet
// expose the on/off comparison through the handle the agent layer holds.
//
// The gap is closed: db/knowledge_metrics.go now implements
//
//	func (s *AssetStore) KnowledgeToggleComparison() (KnowledgeComparison, error)
//
// so the assertion below resolves and this path returns real data. The
// interface is kept so an older or stubbed db layer still degrades to a
// clear error instead of a compile failure.
var ErrKnowledgeToggleUnavailable = errors.New("agent: db.AssetStore 尚未提供 KnowledgeToggleComparison（等待 db 层补 AssetStore 方法）")

// knowledgeToggleComparer is the contract the data layer should satisfy on
// *db.AssetStore. Keeping it as an interface (instead of a direct call)
// means the gap above is a runtime condition rather than a compile error:
// the moment db implements the method, this file starts working unchanged.
type knowledgeToggleComparer interface {
	KnowledgeToggleComparison() (db.KnowledgeComparison, error)
}

// KnowledgeToggleComparison compares knowledge-pack-enabled tasks with the
// disabled ones.
//
// The aggregation itself lives in the data layer (db.DB.KnowledgeToggleComparison);
// this is the thin wrapper the server layer calls. It returns the zero value
// when there is nothing to compare.
func KnowledgeToggleComparison(as *db.AssetStore) (db.KnowledgeComparison, error) {
	if as == nil {
		return db.KnowledgeComparison{}, nil
	}
	if c, ok := any(as).(knowledgeToggleComparer); ok {
		return c.KnowledgeToggleComparison()
	}
	return db.KnowledgeComparison{}, ErrKnowledgeToggleUnavailable
}
