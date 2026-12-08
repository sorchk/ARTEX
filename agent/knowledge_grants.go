package agent

import (
	"encoding/json"
	"log"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/surface"
)

// 漏洞知识包 → 能力台账（阶段 5 块 3）。
//
// 闭环是这样走的：
//
//	worker 领到一条「利用面意图」（payload 里有 surface_id）
//	  → 按 probe 步骤打
//	  → report_finding 时引用该利用面的 success_criteria 原文
//	  → 代码核对「这条判据确实属于这个利用面」
//	  → 把该利用面 grants 声明的能力写进能力台账
//	  → 下一轮判定层看到这些能力，解锁更深的利用面
//
// 关键点：能力只能由代码授予，模型不能自己声明拿到了能力。模型能做的
// 最多是引用一条判据，而引用还要过核对。
//
// 反过来，普通漏洞（不是来自利用面意图的）什么都不做——不报错，也不授予。

// looseGrantMarker tags a ledger note whose grant did not go through the
// criterion check.
//
// The note is the only place the difference survives (the ledger row itself
// looks the same), so the marker is a single constant shared by the writer and
// the metrics reader.
const looseGrantMarker = "宽松授予"

// grantFromFinding writes the capabilities an exploit surface grants into the
// task's capability ledger.
//
// It is a no-op (nil error) when the finding is not part of the knowledge-pack
// flow: the worker quoted something that belongs to no criterion of this
// surface, or the surface grants nothing in this scope. Those are ordinary
// findings, not failures.
//
// Two grant paths:
//
//   - strict: the worker quoted a criterion of this surface and the quote
//     matched. This is the verified path.
//   - loose: the worker quoted nothing at all. The finding was reported while
//     working on this very surface intent, so the code still grants the
//     surface's own capabilities — but the ledger note says so, and the round
//     metrics count it, so a ledger full of loose grants is visible instead of
//     silently trusted. A quote that is present but wrong never grants.
//
// A real failure (the ledger write itself) is returned as an error, but the
// caller must not let it discard the finding: the vulnerability is already
// recorded, and a failed grant only means the next round does not unlock
// deeper surfaces.
func grantFromFinding(taskID int64, as *db.AssetStore, ts *db.ExplorationStore, pack *surface.Pack, intentID int64, entry surface.Entry, scope surface.AssetScope, successCriteria string, findingID int64) error {
	if as == nil || pack == nil {
		return nil
	}
	// A quote that is present must match one of the surface's own criteria.
	// A model that quotes something unrelated gets nothing.
	quoted := criteriaMatches(entry, successCriteria)
	if !quoted && strings.TrimSpace(successCriteria) != "" {
		return nil
	}
	grants := pack.GrantsFor(entry, scope)
	if len(grants) == 0 {
		return nil
	}
	surfaceID := pack.SurfaceID(entry)
	note := "由漏洞 " + surfaceID + " 的成功判据证实"
	if !quoted {
		note = "由漏洞 " + surfaceID + " 的利用面证实（未附判据引用，" + looseGrantMarker + "）"
	}
	inputs := make([]db.CapGrantInput, 0, len(grants))
	for _, g := range grants {
		inputs = append(inputs, db.CapGrantInput{
			Cap:       g.Cap,
			Scope:     g.Scope,
			ScopeRef:  g.ScopeRef,
			SurfaceID: surfaceID,
			FindingID: &findingID,
			Note:      note,
		})
	}
	return as.GrantCapabilities(taskID, inputs)
}

// criteriaMatches reports whether the worker's quoted success criteria
// really belongs to the exploit surface.
//
// The worker is allowed to quote a fragment of a criterion rather than the
// whole line, so the comparison is bidirectional after normalisation: the
// quote matches when it contains a criterion or when a criterion contains the
// quote. Normalisation removes all whitespace and lowercases both sides, so
// "XPATH 错误, 并回显" and "xpath错误并回显" compare equal.
//
// Both sides must be non-empty: an empty quote never matches, and a surface
// without criteria never matches anything.
func criteriaMatches(entry surface.Entry, quoted string) bool {
	q := normalizeCriteria(quoted)
	if q == "" {
		return false
	}
	for _, c := range entry.SuccessCriteria {
		n := normalizeCriteria(c)
		if n == "" {
			continue
		}
		if strings.Contains(n, q) || strings.Contains(q, n) {
			return true
		}
	}
	return false
}

// normalizeCriteria folds a criteria text into a comparable form: lowercase,
// no whitespace at all.
func normalizeCriteria(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsSpace(r) {
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// grantFromRecordedFinding is the caller-side glue: it turns a recorded
// finding into capability grants, when the finding came from an exploit
// surface intent.
//
// It returns the number of grants written (0 when the finding is not part of
// the knowledge-pack flow). A grant failure is logged, never fatal: the
// finding is already recorded and must not be lost because the ledger write
// failed.
func grantFromRecordedFinding(taskID int64, as *db.AssetStore, ts *db.ExplorationStore, intentID int64, successCriteria string, findingID int64) int {
	if as == nil || ts == nil || intentID <= 0 || findingID <= 0 {
		return 0
	}
	// The knowledge switch is the master switch: with it off nothing is
	// granted, whatever the finding looks like.
	if !as.VulnKnowledgeEnabled(taskID) {
		return 0
	}
	pack, ok := loadKnowledgePack()
	if !ok {
		return 0
	}
	node, err := ts.GetNode(intentID)
	if err != nil || node == nil || node.Kind != db.KindIntent {
		return 0
	}
	scope, surfaceID, ok := surfaceIntentScope(node)
	if !ok {
		return 0 // a planner intent: it carries no surface_id
	}
	entry, ok := pack.EntryBySurfaceID(surfaceID)
	if !ok {
		return 0 // the pack changed under us
	}
	// The scope must be the one the intent was created against — the same
	// AssetScope the surface layer will use at the next evaluation. A host
	// grant is bound to the host id, an asset grant to the asset id; using a
	// different scope here would write a grant the layer can never see.
	if err := grantFromFinding(taskID, as, ts, pack, intentID, entry, scope, successCriteria, findingID); err != nil {
		log.Printf("[knowledge] 能力授予失败 finding=%d intent=%d surface=%s: %v", findingID, intentID, surfaceID, err)
		return 0
	}
	return len(pack.GrantsFor(entry, scope))
}

// surfaceIntentScope reads the surface id and the evaluation scope out of an
// intent node's payload.
//
// The scope comes from the intent itself (asset_id / host_id), because that
// is the scope the surface layer evaluated the surface against when the
// intent was created — and it is the scope the next evaluation will use.
// Recomputing it here (e.g. by re-deriving the host from the asset list)
// could produce a different host id and a grant nobody can see.
func surfaceIntentScope(node *db.Node) (surface.AssetScope, string, bool) {
	if node == nil {
		return surface.AssetScope{}, "", false
	}
	var p map[string]any
	if len(node.Payload) > 0 {
		if err := json.Unmarshal(node.Payload, &p); err != nil {
			return surface.AssetScope{}, "", false
		}
	}
	surfaceID, _ := p["surface_id"].(string)
	surfaceID = strings.TrimSpace(surfaceID)
	if surfaceID == "" {
		return surface.AssetScope{}, "", false
	}
	scope := surface.AssetScope{
		AssetID: payloadInt(p, "asset_id"),
		HostID:  payloadInt(p, "host_id"),
	}
	if scope.AssetID == 0 {
		scope.AssetID = payloadInt(p, "asset_ids")
	}
	if scope.AssetID <= 0 {
		return surface.AssetScope{}, "", false
	}
	return scope, surfaceID, true
}

// payloadInt reads an integer out of a decoded JSON payload. JSON numbers
// arrive as float64, but the value may also have been written as a string.
// An array yields its first element — that is how "asset_ids" is read.
func payloadInt(p map[string]any, key string) int64 {
	if p == nil {
		return 0
	}
	switch v := p[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0
		}
		return n
	case []any:
		if len(v) == 0 {
			return 0
		}
		return payloadInt(map[string]any{"first": v[0]}, "first")
	case string:
		n := 0
		for _, r := range v {
			if r < '0' || r > '9' {
				return 0
			}
			n = n*10 + int(r-'0')
		}
		return int64(n)
	}
	return 0
}
