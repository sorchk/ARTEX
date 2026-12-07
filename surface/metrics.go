package surface

import "sort"

// 漏洞知识包阶段 6：度量。
//
// 设计稿：knowledge/vuln/DESIGN-v2.md §2.9「度量」。
//
// 这一层是**纯函数**：它只看 (pack, caps, versions, scopes, res)，不碰数据库、
// 不碰 LLM。计数的口径与展示用的 Summary（surface/summary.go）**不同**：
// Summary 是给人看的摘要，会按 summaryMaxArmed/summaryMaxParked/summaryMaxNA
// 截断；度量必须全量统计，否则比率会随展示上限漂移。
//
// 三类信号：
//   - 漏判候选（MissedSignals）：worker 通过普通路径（断言）自己拿到了某能力，
//     而知识包对同一能力有 signal 规则却一条都没命中 → signals.yaml 有缺口。
//   - 过授候选（OrphanGrants）：拿到了某能力，但没有任何 entry 需要它 → 白拿了。
//   - n/a 复核（NARecords）：记录判 n/a 的面与原因，供人工核对版本证据区间。

// MissedSignal is a "false negative" candidate: the worker granted the
// capability by itself, but the knowledge pack has signal rules for it
// and none of them fired this round. It points at a gap in signals.yaml.
type MissedSignal struct {
	Cap      string
	Scope    string
	ScopeRef int64
	Signals  []string // the signal rule ids that should have fired
}

// OrphanGrant is an "over-grant" candidate: the capability was granted but
// no knowledge-pack entry requires it, so holding it unlocked nothing.
type OrphanGrant struct {
	Cap      string
	Scope    string
	ScopeRef int64
}

// NARecord is an n/a verdict with the reason, kept so a human can review
// which version evidence ruled the surface out.
type NARecord struct {
	Entry   string
	Name    string
	Reason  string
	AssetID int64
	HostID  int64
}

// KnowledgeMetrics is one measured planner round.
type KnowledgeMetrics struct {
	Granted             int
	Armed               int
	Parked              int
	NA                  int
	Unknown             int
	VersionUnknown      int
	VersionUnknownRatio float64
	MissedSignals       []MissedSignal
	OrphanGrants        []OrphanGrant
	NARecords           []NARecord
}

// Metrics measures one planning round.
//
// The counters are per (entry, scope) pair: every entry is evaluated against
// every scope, and each pair counts exactly once. That is the unit the DESIGN
// text asks for ("每轮记录 armed / parked / n-a 计数") — a surface parked on
// one asset and armed on another is two data points, not one.
//
// notes is accepted so the caller can hand over the same bundle it gives to
// Summarize; the counters themselves do not depend on it (it is kept for
// call-site symmetry and for future enrichment of the candidate lists).
//
// res may be nil: the missed-signal analysis then simply finds no candidates.
func (p *Pack) Metrics(
	caps *CapSet,
	notes map[CapabilityKey]string,
	versions map[string][]VersionEvidence,
	scopes []AssetScope,
	res *EvalResult,
) *KnowledgeMetrics {
	_ = notes
	m := &KnowledgeMetrics{
		MissedSignals: []MissedSignal{},
		OrphanGrants:  []OrphanGrant{},
		NARecords:     []NARecord{},
	}
	if caps == nil {
		caps = NewCapSet()
	}
	m.Granted = len(caps.Keys())

	// Full counts: one evaluation per (entry, scope).
	for _, entry := range p.Entries {
		for _, scope := range scopes {
			v := p.EvalEntry(entry, scope, caps, versions)
			switch v.Verdict {
			case VerdictArmed:
				m.Armed++
			case VerdictParked:
				m.Parked++
			case VerdictNA:
				m.NA++
				m.NARecords = append(m.NARecords, NARecord{
					Entry:   entry.Entry,
					Name:    entry.Name,
					Reason:  v.NAReason,
					AssetID: scope.AssetID,
					HostID:  scope.HostID,
				})
			case VerdictUnknown:
				m.Unknown++
			}
			if v.VersionUnknown {
				m.VersionUnknown++
			}
		}
	}
	if denom := m.Armed + m.Parked; denom > 0 {
		m.VersionUnknownRatio = float64(m.VersionUnknown) / float64(denom)
	}

	m.MissedSignals = p.missedSignals(res)
	m.OrphanGrants = p.orphanGrants(caps)
	sortNARecords(m.NARecords)
	return m
}

// missedSignals finds the capabilities the worker granted by assertion while
// the knowledge pack's own signal rules for that capability stayed silent.
//
// A capability without any signal rule cannot produce a candidate: there is
// nothing to miss. A capability whose rules all fired is fine too. Only the
// middle case — rules exist, none of them fired — is a candidate.
func (p *Pack) missedSignals(res *EvalResult) []MissedSignal {
	out := []MissedSignal{}
	if res == nil || len(res.AssertionGranted) == 0 {
		return out
	}
	keys := make([]CapabilityKey, 0, len(res.AssertionGranted))
	for key := range res.AssertionGranted {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].Cap != keys[j].Cap {
			return keys[i].Cap < keys[j].Cap
		}
		if keys[i].Scope != keys[j].Scope {
			return keys[i].Scope < keys[j].Scope
		}
		return keys[i].ScopeRef < keys[j].ScopeRef
	})
	for _, key := range keys {
		var ids []string
		for _, s := range p.Signals {
			if s.Cap != key.Cap {
				continue
			}
			ids = append(ids, s.ID)
		}
		if len(ids) == 0 {
			continue
		}
		sort.Strings(ids)
		fired := false
		for _, id := range ids {
			if res.FiredSignals[id] {
				fired = true
				break
			}
		}
		if fired {
			continue
		}
		out = append(out, MissedSignal{
			Cap:      key.Cap,
			Scope:    key.Scope,
			ScopeRef: key.ScopeRef,
			Signals:  ids,
		})
	}
	return out
}

// orphanGrants finds the granted capabilities that no entry asks for.
//
// The comparison is on the capability id only: a clause names a cap and a
// scope, but the pack's scope vocabulary is orthogonal to the requirement —
// an entry that wants db.query_read@asset makes db.query_read@host a
// different (and rarely granted) thing, so scoping the check would produce
// noise. What matters for "holding it unlocked nothing" is the cap id.
//
// both all_of and any_of (every branch) count as "an entry asks for it":
// holding one side of an any_of does unlock that entry.
func (p *Pack) orphanGrants(caps *CapSet) []OrphanGrant {
	out := []OrphanGrant{}
	if caps == nil {
		return out
	}
	required := p.requiredCaps()
	for _, key := range caps.Keys() {
		if _, ok := required[key.Cap]; ok {
			continue
		}
		out = append(out, OrphanGrant{Cap: key.Cap, Scope: key.Scope, ScopeRef: key.ScopeRef})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Cap != out[j].Cap {
			return out[i].Cap < out[j].Cap
		}
		if out[i].Scope != out[j].Scope {
			return out[i].Scope < out[j].Scope
		}
		return out[i].ScopeRef < out[j].ScopeRef
	})
	return out
}

// requiredCaps is the set of capability ids some entry asks for.
func (p *Pack) requiredCaps() map[string]struct{} {
	required := map[string]struct{}{}
	for _, entry := range p.Entries {
		for _, cl := range entry.Requires.AllOf {
			required[cl.Cap] = struct{}{}
		}
		for _, branch := range entry.Requires.AnyOf {
			for _, cl := range branch {
				required[cl.Cap] = struct{}{}
			}
		}
	}
	return required
}

// sortNARecords keeps the n/a review list stable so two runs can be diffed.
func sortNARecords(records []NARecord) {
	sort.Slice(records, func(i, j int) bool {
		if records[i].Entry != records[j].Entry {
			return records[i].Entry < records[j].Entry
		}
		if records[i].AssetID != records[j].AssetID {
			return records[i].AssetID < records[j].AssetID
		}
		return records[i].HostID < records[j].HostID
	})
}
