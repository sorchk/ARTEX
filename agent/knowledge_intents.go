package agent

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/surface"
)

// 漏洞知识包 → 可执行意图（阶段 5 块 1）。
//
// 判定层（surface/）能算出「在当前目标上哪些利用面现在就能打」；这一层把
// 那些利用面变成探索图里真实存在的意图，worker 领到它就知道该按哪套
// probe 步骤去打。
//
// 三条硬约束：
//
//  1. 旁路——开关关闭时这里什么都不做，situational 一个字节都不变。
//  2. 不重复——同一 (asset_id, surface_id) 已有 open/running 意图就不再建，
//     否则 planner 与 worker 会对着同一个利用面重复派工。
//  3. 预算——每资产每轮最多 3 条、全局最多 8 条，与判定层的预算一致。
//  4. 冷却——测败的利用面不是下一轮立刻重排：先冷却若干轮，冷却期满且
//     「能力集/版本证据」确实变了才允许再排（设计稿 §2.6「重试」）。

// armedIntentBudgetPerAsset / armedIntentBudgetTotal mirror the budget the
// surface layer uses when it selects armed candidates (3 per asset, 8 in
// total). They are repeated here because the de-duplication happens after
// Select: a candidate that is skipped (already in flight) frees a slot, but
// Select's budget was computed on the unfiltered list.
const (
	armedIntentBudgetPerAsset = 3
	armedIntentBudgetTotal    = 8
)

// surfaceRetryCooldownRounds is the cooldown a failed exploit surface has to
// sit out before it may be scheduled again (design doc
// knowledge/vuln/DESIGN-v2.md §2.6: 「surface 测败后进入冷却（默认 3 轮）」).
//
// The cooldown is a hard gate: even when the capability set changed, the
// surface is not re-queued until the cooldown has expired — the knowledge
// pack's version evidence can lag behind reality, and re-running the same
// probe too early mostly burns budget.
const surfaceRetryCooldownRounds = 3

// surfaceIntentOrigin is the origin tag written on code-created surface
// intents. It distinguishes them from planner-authored intents ("planner")
// when the graph is inspected.
const surfaceIntentOrigin = "surface"

// existingIntent is the lightweight view of an already-existing intent that
// the de-duplication needs. It is deliberately decoupled from db.Node so the
// scheduling logic can be tested without a database.
type existingIntent struct {
	// SurfaceID is the pack-scoped surface id ("product/entry_id"). Empty
	// for planner-authored intents, which are not surface intents at all.
	SurfaceID string
	// AssetID is the asset the intent targets.
	AssetID int64
	// State is the intent state ("open", "running", "done", …). Only open
	// and running intents block a new one.
	State string
	// Round is the planning round the intent was created in. It is read
	// back from the intent payload ("surface_round") and is 0 for intents
	// created before the retry policy existed.
	//
	// The cooldown is counted in rounds, so the scheduler needs to know
	// *when* the attempt happened: an attempt made in round N may only be
	// repeated once the round number has moved on by the cooldown length.
	Round int
	// Fingerprint is the capability/version fingerprint the intent was
	// created with (payload key "cap_fingerprint"). It is empty for
	// intents created before the retry policy existed.
	//
	// A retry is only worth it when something that feeds the verdict has
	// changed: a new capability was granted, or a version was confirmed.
	// The fingerprint is the digest of exactly those two things.
	Fingerprint string
	// ID is the intent node id. It breaks ties between two attempts that
	// were made in the same round: the newer one wins.
	ID int64
}

// plannedIntent is one armed surface that is ready to become an intent node.
type plannedIntent struct {
	// SurfaceID is pack.SurfaceID(entry) — the stable namespaced id.
	SurfaceID string
	// AssetID / HostID are the scope the surface was evaluated against.
	AssetID int64
	HostID  int64
	// Entry is the knowledge-pack entry (probe steps, criteria, …).
	Entry surface.Entry
	// Priority is the exploration-graph priority (0-10).
	Priority int
	// Why explains, in one sentence, why the surface is armed.
	Why string
	// Payload is the intent payload — the whole information the worker gets.
	Payload map[string]any
}

// activeIntentState reports whether an intent in this state still occupies a
// slot. Only open and running intents are "in flight"; a finished intent
// (done / blocked / exhausted / stopped / deleted) does not block a retry.
func activeIntentState(state string) bool {
	switch state {
	case "open", "running":
		return true
	}
	return false
}

// surfaceIntentPriority maps a knowledge-pack severity onto the exploration
// graph's priority scale.
//
// There are two scales in play and they are not comparable:
//
//   - surface.Candidate.Priority is the surface layer's own ranking score
//     (base 60, +15 for critical, +8 for high, +3 for medium, −3 when the
//     version is unknown). It is a float-ish tie-breaker inside Select and
//     carries no meaning outside the pack.
//   - exploration_nodes.priority is the agent's queue order, a 0-10 ladder
//     where the planner's own intents default to 5.
//
// Mixing them would either flood the queue with numbers nothing else
// understands or bury a critical surface below a routine intent. So the
// severity hint is mapped onto the 0-10 ladder instead: a surface intent
// outranks the planner's default (5), critical outranks high outranks
// medium, and anything unknown sits just above the planner default rather
// than pretending to be urgent.
func surfaceIntentPriority(c surface.Candidate) int {
	switch strings.ToLower(strings.TrimSpace(c.Entry.SeverityHint)) {
	case "critical":
		return 10
	case "high":
		return 9
	case "medium":
		return 8
	case "low":
		return 7
	default:
		return 7
	}
}

// planArmedIntents turns armed candidates into the intents that should be
// created this round.
//
// It is a pure function: no database, no clock, no randomness. That keeps
// the scheduling policy (de-duplication + budget) testable on its own.
//
// Rules:
//
//   - a candidate is skipped when an intent for the same (asset, surface) is
//     already open or running;
//   - at most armedIntentBudgetPerAsset candidates survive per asset and at
//     most armedIntentBudgetTotal survive overall;
//   - the candidates are processed in the order given (the surface layer
//     already sorted them by its own priority score), so the budget keeps the
//     most promising ones.
//
// The surface id is resolved with entrySurfaceID, which mirrors
// pack.SurfaceID. The pack-aware variant (planArmedIntentsWith) is used by
// the caller so the authoritative id is the pack's own.
func planArmedIntents(existing []existingIntent, candidates []surface.Candidate) []plannedIntent {
	return planArmedIntentsWith(existing, candidates, entrySurfaceID)
}

// entrySurfaceID is the pack-free twin of pack.SurfaceID: the product plus
// the entry id ("bladex/bladex_sqli_updatexml"), or the bare entry id when
// the product is unknown.
func entrySurfaceID(e surface.Entry) string {
	if e.Product == "" {
		return e.Entry
	}
	return e.Product + "/" + e.Entry
}

// planArmedIntentsWith is planArmedIntents with an explicit surface-id
// resolver, so the caller can hand in pack.SurfaceID.
//
// It keeps the pre-cooldown behaviour (no cooldown at all) so the existing
// callers and tests are unaffected; the policy-aware variant is
// planArmedIntentsWithPolicy.
func planArmedIntentsWith(existing []existingIntent, candidates []surface.Candidate, surfaceIDOf func(surface.Entry) string) []plannedIntent {
	return planArmedIntentsWithPolicy(existing, candidates, surfaceIDOf, surfaceSchedulingPolicy{})
}

// surfaceSchedulingPolicy is the retry policy the scheduler applies to
// surfaces that were already tried.
//
// Zero values mean "no policy": a CooldownRounds of 0 disables the cooldown
// entirely and a NowRound of 0 disables the round arithmetic (the scheduler
// cannot tell how old an attempt is, so it does not pretend to).
type surfaceSchedulingPolicy struct {
	// NowRound is the planning round that is about to be scheduled. It is
	// one more than the highest round already recorded for the task.
	NowRound int
	// Fingerprint is the current capability/version fingerprint. It is
	// compared against the fingerprint stored on the previous attempt.
	Fingerprint string
	// CooldownRounds is how many rounds an attempt has to sit out before
	// the surface may be scheduled again. 0 = no cooldown.
	CooldownRounds int
}

// completedAttemptState reports whether an intent state means "this surface
// was tried and the attempt is over".
//
// done / blocked / exhausted are finished attempts: the surface was probed
// (successfully or not) and the result is known. stopped / deleted are not —
// those intents were cancelled or removed, so nothing was learned and
// re-queueing them is not a "retry" of a failed attempt.
func completedAttemptState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted":
		return true
	}
	return false
}

// planArmedIntentsWithPolicy turns armed candidates into the intents that
// should be created this round, honouring the retry policy.
//
// It is a pure function: no database, no clock, no randomness. That keeps
// the scheduling policy (de-duplication + cooldown + budget) testable on its
// own.
//
// The rules, in order:
//
//  1. a candidate is skipped when an intent for the same (asset, surface) is
//     already open or running;
//  2. a candidate whose (asset, surface) was already *attempted* is skipped
//     while the cooldown has not expired;
//  3. after the cooldown it is still skipped when the capability/version
//     fingerprint did not change — re-running the same probe against the
//     same picture teaches nothing;
//  4. only when the cooldown has expired AND the fingerprint changed is the
//     surface scheduled again;
//  5. attempts from before the retry policy existed (no round, no
//     fingerprint) never block a re-schedule: the scheduler cannot prove
//     that nothing changed, so it allows the retry.
//
// The surface id is resolved with entrySurfaceID, which mirrors
// pack.SurfaceID. The pack-aware variant (planArmedIntentsWith) is used by
// the caller so the authoritative id is the pack's own.
func planArmedIntentsWithPolicy(existing []existingIntent, candidates []surface.Candidate, surfaceIDOf func(surface.Entry) string, pol surfaceSchedulingPolicy) []plannedIntent {
	if surfaceIDOf == nil {
		surfaceIDOf = entrySurfaceID
	}
	// Index the in-flight intents by (surface, asset).
	inflight := map[string]bool{}
	// Index the latest finished attempt by (surface, asset).
	attempts := map[string]existingIntent{}
	for _, e := range existing {
		if e.SurfaceID == "" {
			continue // a planner intent: it does not cover any surface
		}
		key := surfaceAssetKey(e.SurfaceID, e.AssetID)
		if activeIntentState(e.State) {
			inflight[key] = true
			continue
		}
		if !completedAttemptState(e.State) {
			continue // cancelled or deleted: not an attempt
		}
		if prev, ok := attempts[key]; !ok || newerAttempt(e, prev) {
			attempts[key] = e
		}
	}

	perAsset := map[int64]int{}
	out := make([]plannedIntent, 0, len(candidates))
	for _, c := range candidates {
		if len(out) >= armedIntentBudgetTotal {
			break
		}
		if c.Scope.AssetID <= 0 {
			continue // a surface without an asset is not executable
		}
		surfaceID := surfaceIDOf(c.Entry)
		if surfaceID == "" {
			continue
		}
		key := surfaceAssetKey(surfaceID, c.Scope.AssetID)
		if inflight[key] {
			continue // already in flight
		}
		if attempt, ok := attempts[key]; ok && !retryAllowed(attempt, pol) {
			continue // still cooling down, or nothing changed since the attempt
		}
		if perAsset[c.Scope.AssetID] >= armedIntentBudgetPerAsset {
			continue // per-asset budget exhausted
		}
		perAsset[c.Scope.AssetID]++
		why := armedWhy(c)
		out = append(out, plannedIntent{
			SurfaceID: surfaceID,
			AssetID:   c.Scope.AssetID,
			HostID:    c.Scope.HostID,
			Entry:     c.Entry,
			Priority:  surfaceIntentPriority(c),
			Why:       why,
			Payload:   armedPayload(c, surfaceID, why, pol),
		})
	}
	return out
}

// newerAttempt reports whether a is a more recent attempt than b: a later
// round wins, and within the same round the newer node id wins.
func newerAttempt(a, b existingIntent) bool {
	if a.Round != b.Round {
		return a.Round > b.Round
	}
	return a.ID > b.ID
}

// retryAllowed decides whether a surface that was already attempted may be
// scheduled again.
//
// The retry rule of the design doc (knowledge/vuln/DESIGN-v2.md §2.6) has
// two halves and BOTH must hold:
//
//	cooldown expired  AND  the capability/version fingerprint changed
//
// The cooldown is a hard gate: it is checked first and it blocks the retry
// even when the fingerprint changed. The fingerprint check is the second
// half: re-running the same probe against the same picture is wasted work.
//
// Two escape hatches keep the rule from being a deadlock:
//
//   - an attempt with no round (created before the policy existed) cannot be
//     compared against the current round, so the cooldown does not apply;
//   - an attempt with no fingerprint (same reason) cannot be compared
//     against the current fingerprint, so the fingerprint check does not
//     apply.
//
// In both cases the scheduler cannot prove that nothing changed, so it
// allows the retry — the permissive direction.
//
// The escape hatch is checked FIRST and it covers the whole attempt: an
// intent that carries only one half of the scheduling state is as
// incomplete as one that carries neither, so neither half of the rule may
// be judged from it and it never blocks a re-schedule. (The payload always
// writes both keys, so a partially recorded attempt only exists for
// intents created before the policy existed.)
func retryAllowed(attempt existingIntent, pol surfaceSchedulingPolicy) bool {
	// Legacy attempt: the scheduling state is incomplete → allow the retry.
	if attempt.Round == 0 || attempt.Fingerprint == "" {
		return true
	}
	// Cooldown (hard gate).
	if pol.CooldownRounds > 0 && pol.NowRound > 0 {
		if pol.NowRound-attempt.Round < pol.CooldownRounds {
			return false
		}
	}
	// Fingerprint: unchanged picture → nothing new to try.
	if pol.Fingerprint != "" && attempt.Fingerprint == pol.Fingerprint {
		return false
	}
	return true
}

// surfaceAssetKey is the de-duplication key: one surface on one asset.
func surfaceAssetKey(surfaceID string, assetID int64) string {
	return fmt.Sprintf("%s@%d", surfaceID, assetID)
}

// armedWhy explains why the surface is armed. It names the capabilities that
// made it executable, so the worker and the human reviewer can see the
// reasoning without re-running the evaluation.
//
// For an armed surface every all_of clause holds — those are the
// preconditions that were confirmed. The any_of clauses are left out: only
// one branch of them has to hold and the verdict does not say which, so
// listing them all would overstate what is known. The verdict's own reasons
// (for instance "版本未知，按 probe 策略仍可测试") are appended when there
// are any.
func armedWhy(c surface.Candidate) string {
	base := "知识包判定该利用面的能力前置已满足"
	var confirmed []string
	for _, cl := range c.Entry.Requires.AllOf {
		confirmed = append(confirmed, cl.Cap+"@"+cl.Scope)
	}
	if len(confirmed) > 0 {
		base += "（已确认能力：" + strings.Join(confirmed, "、") + "）"
	}
	if len(c.Verdict.Reasons) > 0 {
		base += "（" + strings.Join(c.Verdict.Reasons, "；") + "）"
	}
	return base
}

// armedPayload builds the intent payload. The payload is the WHOLE
// information a worker sees (renderIntentTask dumps it verbatim), so the
// probe steps and the success criteria have to be in here.
//
// The payload also carries the two pieces of scheduling state the retry
// policy needs to judge a later round:
//
//   - surface_round: the planning round this intent was created in — the
//     cooldown is counted in rounds;
//   - cap_fingerprint: the digest of the capability set and the version
//     evidence at the time — a retry is only worth it when this changed.
//
// Both keys are always written, even when they are empty (a legacy intent
// created before the policy existed has no round and no fingerprint). The
// scheduler reads them back with the same "0 / empty means unknown"
// interpretation, so an unknown value never blocks a retry.
func armedPayload(c surface.Candidate, surfaceID, why string, pol surfaceSchedulingPolicy) map[string]any {
	e := c.Entry
	probe := make([]map[string]any, 0, len(e.Probe))
	for _, step := range e.Probe {
		probe = append(probe, map[string]any{
			"id":     step.ID,
			"title":  step.Title,
			"action": step.Action,
			"expect": step.Expect,
		})
	}
	payload := map[string]any{
		"summary":          e.Name,
		"surface_id":       surfaceID,
		"surface":          e.Surface,
		"cves":             e.CVEs,
		"severity":         e.SeverityHint,
		"asset_id":         c.Scope.AssetID,
		"host_id":          c.Scope.HostID,
		"probe":            probe,
		"success_criteria": e.SuccessCriteria,
		"why":              why,
		"asset_ids":        []int64{c.Scope.AssetID},
		"surface_round":    pol.NowRound,
		"cap_fingerprint":  pol.Fingerprint,
	}
	if e.References != nil {
		payload["references"] = e.References
	}
	if e.EvidenceTemplate != "" {
		payload["evidence_template"] = e.EvidenceTemplate
	}
	return payload
}

// buildArmedIntents creates the intent nodes for the armed candidates.
//
// It returns the number of intents actually created. Errors are returned but
// are not fatal for the caller: one bad asset must not stop the round.
//
// The knowledge switch is checked here as well as at the call site, so the
// function is safe to call from anywhere: with the switch off it touches
// neither the pack nor the database.
//
// pol carries the retry policy (current round + capability fingerprint +
// cooldown length). It is written into every payload it creates, so the next
// round can tell how old the attempt is and whether anything changed.
func buildArmedIntents(taskID int64, as *db.AssetStore, ts *db.ExplorationStore, pack *surface.Pack, candidates []surface.Candidate, pol surfaceSchedulingPolicy) (int, error) {
	// The caller is expected to have checked the switch already; check again
	// here so the function is safe to call from anywhere.
	if as == nil || !as.VulnKnowledgeEnabled(taskID) {
		return 0, nil
	}
	if pack == nil || ts == nil || len(candidates) == 0 {
		return 0, nil
	}

	existing, err := existingSurfaceIntents(ts)
	if err != nil {
		return 0, err
	}

	// The pack's own SurfaceID is authoritative — it is the same id the
	// worker will see in the payload and the same one the grant ledger
	// records, so the two must not drift apart.
	planned := planArmedIntentsWithPolicy(existing, candidates, pack.SurfaceID, pol)
	if len(planned) == 0 {
		return 0, nil
	}

	created := 0
	for _, p := range planned {
		if err := checkSurfaceIntentAsset(as, taskID, p.AssetID); err != nil {
			log.Printf("[knowledge] 利用面意图跳过 asset=%d surface=%s: %v", p.AssetID, p.SurfaceID, err)
			continue
		}
		id, err := ts.AddIntent(p.Payload, p.Priority, []int64{p.AssetID}, surfaceIntentOrigin)
		if err != nil {
			log.Printf("[knowledge] 利用面意图创建失败 asset=%d surface=%s: %v", p.AssetID, p.SurfaceID, err)
			continue
		}
		// A surface intent is derived from the confirmed capabilities the
		// surface layer matched, which in turn came from facts. The graph
		// expects every intent to trace back to a fact node, so the intent is
		// linked to the task's origin fact — the same link a planner intent
		// without explicit parents gets.
		if origin, _ := ts.OriginFactID(); origin > 0 {
			_ = ts.Link(origin, db.RelDerivedFrom, id)
		}
		created++
	}
	return created, nil
}

// existingSurfaceIntents reads the task's intents and extracts the surface
// intents among them.
//
// Only intents whose payload carries a surface_id belong to the knowledge
// pack; planner-authored intents are ignored. A payload that cannot be
// parsed is ignored too — a broken node must not stop the round.
//
// TWO reads, because the two kinds of records have opposite requirements:
//
//   - The in-flight intents (open / running) are the de-duplication basis and
//     they must be enumerated *completely*: a truncated window would hide an
//     older open surface intent and the scheduler would rebuild the same
//     surface. So they are read without a limit.
//   - The finished attempts (done / blocked / exhausted) are what the retry
//     policy judges. They are read from the newest 500 intents, which keeps
//     a very long task from loading its whole history into memory. Only the
//     newest attempt per (surface, asset) is ever used, and the newest
//     attempts are the newest intents — so the window does not lose the
//     attempt that decides.
//
// The in-flight read is a subset of the all-states read, so the two are
// merged by node id and nothing is parsed twice.
func existingSurfaceIntents(ts *db.ExplorationStore) ([]existingIntent, error) {
	// In-flight intents: complete enumeration, no window.
	inflightNodes, err := ts.ListByKindAndStates(db.KindIntent, []string{"open", "running"}, 0)
	if err != nil {
		return nil, err
	}
	// All states: the finished attempts the retry policy judges.
	allNodes, err := ts.ListByKindAndStates(db.KindIntent, nil, 500)
	if err != nil {
		return nil, err
	}

	seen := make(map[int64]bool, len(allNodes))
	out := make([]existingIntent, 0, len(allNodes))
	appendNode := func(n *db.Node) {
		if n == nil || seen[n.ID] {
			return
		}
		seen[n.ID] = true
		var p map[string]any
		if len(n.Payload) > 0 {
			if err := json.Unmarshal(n.Payload, &p); err != nil {
				return
			}
		}
		surfaceID, _ := p["surface_id"].(string)
		surfaceID = strings.TrimSpace(surfaceID)
		if surfaceID == "" {
			return // a planner intent
		}
		assetID := payloadInt(p, "asset_id")
		if assetID == 0 {
			assetID = payloadInt(p, "asset_ids")
		}
		out = append(out, existingIntent{
			SurfaceID:   surfaceID,
			AssetID:     assetID,
			State:       n.State,
			Round:       int(payloadInt(p, "surface_round")),
			Fingerprint: strings.TrimSpace(payloadString(p, "cap_fingerprint")),
			ID:          n.ID,
		})
	}
	for _, n := range allNodes {
		appendNode(n)
	}
	// The in-flight intents are the older ones a bounded window may have cut
	// off — they still have to block a duplicate.
	for _, n := range inflightNodes {
		appendNode(n)
	}
	return out, nil
}

// payloadString reads a string out of a decoded JSON payload. A non-string
// value yields the empty string — the caller treats that as "unknown", which
// is the permissive direction for the retry policy.
func payloadString(p map[string]any, key string) string {
	if p == nil {
		return ""
	}
	s, _ := p[key].(string)
	return s
}

// checkSurfaceIntentAsset mirrors the intent creation checks the planner
// tool performs: the asset must be inside the task's scope and must not hit
// an interception rule. A surface intent is code-created, so it must obey
// the same scope rules as a model-created one — otherwise the knowledge pack
// would become a way around the user's scope and interception settings.
func checkSurfaceIntentAsset(as *db.AssetStore, taskID int64, assetID int64) error {
	if as == nil || assetID <= 0 {
		return nil
	}
	if taskID > 0 {
		visible, err := as.GetByIDsInScope(taskID, []int64{assetID})
		if err != nil {
			return fmt.Errorf("资产可见范围校验失败：%w", err)
		}
		if len(visible) == 0 {
			return fmt.Errorf("资产 %d 不属于本任务或直接关联任务", assetID)
		}
	}
	hits, err := as.CheckAssetsIntercept(taskID, []int64{assetID})
	if err != nil {
		return fmt.Errorf("资产拦截校验失败：%w", err)
	}
	if len(hits) > 0 {
		return fmt.Errorf("资产命中拦截规则：%s", hits[0].Describe())
	}
	return nil
}
