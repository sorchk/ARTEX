package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/surface"
)

// The vuln knowledge pack (knowledge/vuln) is pure data: a capability
// vocabulary, signal rules, exploit playbooks and CVE records. This file is
// the runtime that turns that data into the planner's situational view.
//
// Two rules govern everything here:
//
//  1. The task switch is the master switch. When it is off — which is the
//     default — the whole surface layer is a no-op: no pack is read, no
//     capability is computed, no prompt is touched. A task behaves exactly as
//     it did before the pack existed.
//  2. A missing or broken pack is also a no-op. The pack is an enhancement;
//     it must never be able to break a run. If the directory is missing, a
//     file fails to parse or the vocabulary is empty, we log one line and
//     behave as if the pack were not installed.
//
// The pack is re-read when its files change (signature = path+mtime+size of
// every file), so editing a playbook takes effect on the next planner round
// without a restart.

var (
	knowledgeMu   sync.Mutex
	knowledgeDir  string
	knowledgeSig  string
	knowledgePack *surface.Pack
)

// knowledgeLimits bound how much of the task state is read for one
// evaluation. A task can hold thousands of facts and hundreds of assets;
// the newest ones are the ones that describe the current situation.
const (
	knowledgeMaxFacts  = 400
	knowledgeMaxAssets = 400
)

// knowledgeFileSignature fingerprints the pack directory. Two evaluations
// with the same signature see the same bytes, so the parsed pack can be
// reused.
func knowledgeFileSignature(dir string) string {
	h := sha256.New()
	var entries []string
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			// 草稿区（"." 开头的目录，如 .drafts/）不是知识包的内容：
			// 它的变化不得触发知识包重载。根目录自身不算（它可能就叫
			// ".something"）。
			if path != dir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		rel, rerr := filepath.Rel(dir, path)
		if rerr != nil {
			rel = path
		}
		entries = append(entries, fmt.Sprintf("%s|%d|%d", rel, info.Size(), info.ModTime().UnixNano()))
		return nil
	})
	sort.Strings(entries)
	for _, e := range entries {
		h.Write([]byte(e))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// loadKnowledgePack returns the parsed pack, reloading it when the directory
// changed. The second return value is false when no usable pack is available.
func loadKnowledgePack() (*surface.Pack, bool) {
	dir := config.KnowledgeDir()
	if dir == "" {
		// Not installed. Nothing to do, and nothing to complain about.
		knowledgeMu.Lock()
		knowledgeDir, knowledgeSig, knowledgePack = "", "", nil
		knowledgeMu.Unlock()
		return nil, false
	}

	sig := knowledgeFileSignature(dir)

	knowledgeMu.Lock()
	if knowledgePack != nil && knowledgeDir == dir && knowledgeSig == sig {
		pack := knowledgePack
		knowledgeMu.Unlock()
		return pack, true
	}

	pack, err := surface.Load(dir)
	if err != nil {
		// Keep the previous pack if we had one: a transient parse error
		// (someone is mid-edit) should not disarm a running task.
		if knowledgePack != nil {
			log.Printf("[knowledge] 重新解析失败，沿用上一份知识包: %v", err)
			knowledgeSig = sig
			prev := knowledgePack
			knowledgeMu.Unlock()
			return prev, true
		}
		log.Printf("[knowledge] 知识包不可用，跳过增强: %v", err)
		knowledgePack = nil
		knowledgeSig = sig
		knowledgeMu.Unlock()
		return nil, false
	}
	knowledgeDir = dir
	knowledgeSig = sig
	knowledgePack = pack
	knowledgeMu.Unlock()

	// The pack changed under us: the cached picture may refer to entries that
	// no longer exist.
	invalidateKnowledgeCache()
	return pack, true
}

// knowledgeEnabled reports whether the surface layer may run for this task.
// Both conditions must hold: the task switch is on and a pack is available.
func knowledgeEnabled(taskID int64, as *db.AssetStore) bool {
	if as == nil {
		return false
	}
	if !as.VulnKnowledgeEnabled(taskID) {
		return false
	}
	_, ok := loadKnowledgePack()
	return ok
}

// factPayload is the shape of a fact node's payload as written by
// record_fact.
type factPayload struct {
	Summary    string              `json:"summary"`
	Detail     string              `json:"detail"`
	Evidence   string              `json:"evidence"`
	Confidence string              `json:"confidence"`
	Assertions []surface.Assertion `json:"assertions"`
}

// knowledgeFacts reads the task's facts out of the exploration graph.
//
// A fact carries its asset ids in the anchor table, not in the payload, so
// the assets are fetched separately and joined here.
func knowledgeFacts(ts *db.ExplorationStore) ([]surface.Fact, error) {
	if ts == nil {
		return nil, nil
	}
	nodes, err := ts.ListByKind(db.KindFact, knowledgeMaxFacts)
	if err != nil {
		return nil, err
	}
	if len(nodes) == 0 {
		return nil, nil
	}
	ids := make([]int64, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
	}
	anchorMap, err := ts.NodeAssets(ids)
	if err != nil {
		// Anchors are an enrichment; without them the facts still carry
		// their text, they just lose the asset binding.
		anchorMap = map[int64][]int64{}
	}

	out := make([]surface.Fact, 0, len(nodes))
	for _, n := range nodes {
		var p factPayload
		if len(n.Payload) > 0 {
			_ = json.Unmarshal(n.Payload, &p)
		}
		if strings.TrimSpace(p.Summary) == "" {
			continue
		}
		f := surface.Fact{
			ID:         n.ID,
			Summary:    p.Summary,
			Detail:     p.Detail,
			Evidence:   p.Evidence,
			Confidence: p.Confidence,
			AssetIDs:   anchorMap[n.ID],
			Assertions: p.Assertions,
		}
		out = append(out, f)
	}
	return out, nil
}

// knowledgeAssets reads the task's assets and turns them into the flat form
// the surface layer evaluates.
func knowledgeAssets(as *db.AssetStore, taskID int64) ([]surface.AssetInfo, error) {
	if as == nil {
		return nil, nil
	}
	assets, err := as.QueryByTask(taskID, "", knowledgeMaxAssets, 0)
	if err != nil {
		return nil, err
	}
	out := make([]surface.AssetInfo, 0, len(assets))
	for _, a := range assets {
		info := surface.AssetInfo{
			ID:           a.ID,
			Type:         a.Type,
			IP:           a.IP,
			URL:          a.URL,
			ServiceType:  a.ServiceType,
			ServiceName:  a.ServiceName,
			Technologies: a.Technologies,
			Auth:         a.Auth,
			Params:       a.Params,
			OpenPorts:    a.OpenPorts,
		}
		if a.StatusCode != nil {
			info.StatusCode = *a.StatusCode
			info.HasStatus = true
		}
		out = append(out, info)
	}
	return out, nil
}

// knowledgeLedger reads the capability ledger: capabilities proven by
// confirmed findings.
func knowledgeLedger(as *db.AssetStore, taskID int64) ([]surface.LedgerGrant, error) {
	if as == nil {
		return nil, nil
	}
	grants, err := as.ListActiveGrants(taskID)
	if err != nil {
		return nil, err
	}
	out := make([]surface.LedgerGrant, 0, len(grants))
	for _, g := range grants {
		out = append(out, surface.LedgerGrant{
			Cap:      g.Cap,
			Scope:    g.Scope,
			ScopeRef: g.ScopeRef,
			Surface:  g.SurfaceID,
		})
	}
	return out, nil
}

// knowledgeVersions reads the persisted version evidence. It is kept in its
// own table because a version fact can be folded into a digest, and the
// version is exactly what decides whether a surface is in range.
func knowledgeVersions(as *db.AssetStore, taskID int64) ([]surface.VersionEvidence, error) {
	if as == nil {
		return nil, nil
	}
	rows, err := as.ListVersionEvidence(taskID)
	if err != nil {
		return nil, err
	}
	out := make([]surface.VersionEvidence, 0, len(rows))
	for _, r := range rows {
		ev := surface.VersionEvidence{
			Product:    r.Product,
			Version:    r.Version,
			RawQuote:   r.RawQuote,
			Confidence: r.Confidence,
		}
		if r.SourceFactID != nil {
			ev.SourceFact = *r.SourceFactID
		}
		out = append(out, ev)
	}
	return out, nil
}

// knowledgeState is everything the surface layer knows about one task.
type knowledgeState struct {
	Pack    *surface.Pack
	Summary *surface.Summary
	Result  *surface.EvalResult
	// Candidates are the armed surfaces: the exploit surfaces whose
	// preconditions already hold on some asset of this task, i.e. the ones
	// that can be executed right now. They are computed together with the
	// rest of the picture and cached with it, so a planner round and the
	// workers it spawns share one evaluation.
	Candidates []surface.Candidate
	// Scopes are the (asset, host) pairs the picture was evaluated against.
	// They are kept so the measurement layer (阶段 6) can count per
	// (entry, scope) without computing them a second time.
	Scopes []surface.AssetScope
}

// The evaluation result is cached for a short while so that a planner round
// and the workers it spawns share one computation instead of each re-reading
// the graph. The cache is keyed by task id and invalidated when the pack
// changes.
var (
	knowledgeCacheMu    sync.Mutex
	knowledgeCacheTask  int64
	knowledgeCacheAt    time.Time
	knowledgeCacheState *knowledgeState
	// knowledgeCacheGeneration counts how often the cached picture was really
	// dropped. It exists because invalidation has no other observable effect
	// (the next evaluation simply recomputes the same picture), so a caller
	// that forgets to invalidate is invisible to tests. Guarded by
	// knowledgeCacheMu like the rest of the cache state.
	knowledgeCacheGeneration uint64
)

// knowledgeCacheTTL bounds how stale the cached picture may be. A round is
// short, so a few seconds is enough to collapse the duplicate reads while
// still letting a new fact show up almost immediately.
const knowledgeCacheTTL = 5 * time.Second

// evaluateKnowledge computes the capability picture of a task.
//
// The budgets mirror the scheduling policy in the design: at most three
// armed surfaces per asset per round, and at most eight in total.
func evaluateKnowledge(taskID int64, as *db.AssetStore, ts *db.ExplorationStore) (*knowledgeState, bool) {
	pack, ok := loadKnowledgePack()
	if !ok {
		return nil, false
	}

	knowledgeCacheMu.Lock()
	if knowledgeCacheState != nil && knowledgeCacheTask == taskID && time.Since(knowledgeCacheAt) < knowledgeCacheTTL {
		state := knowledgeCacheState
		knowledgeCacheMu.Unlock()
		return state, true
	}
	knowledgeCacheMu.Unlock()

	facts, err := knowledgeFacts(ts)
	if err != nil {
		log.Printf("[knowledge] 读取事实失败，跳过增强: %v", err)
		return nil, false
	}
	assets, err := knowledgeAssets(as, taskID)
	if err != nil {
		log.Printf("[knowledge] 读取资产失败，跳过增强: %v", err)
		return nil, false
	}
	ledger, err := knowledgeLedger(as, taskID)
	if err != nil {
		log.Printf("[knowledge] 读取台账失败，跳过增强: %v", err)
		return nil, false
	}
	versions, err := knowledgeVersions(as, taskID)
	if err != nil {
		log.Printf("[knowledge] 读取版本证据失败，跳过增强: %v", err)
		return nil, false
	}

	res := pack.Evaluate(surface.EvalInput{
		Facts:   facts,
		Assets:  assets,
		Ledger:  ledger,
		Version: versions,
	})
	scopes := pack.Scopes(assets)
	summary := pack.Summarize(res.Caps, res.Notes, res.Versions, scopes, 3, 8)
	// The armed candidates are the surfaces that can be executed right now.
	// The budget (3 per asset, 8 in total) mirrors the scheduling policy in
	// the design and is the same one Summarize uses.
	candidates := pack.Select(res.Caps, res.Versions, scopes, 3, 8)
	state := &knowledgeState{Pack: pack, Summary: summary, Result: res, Candidates: candidates, Scopes: scopes}

	knowledgeCacheMu.Lock()
	knowledgeCacheTask = taskID
	knowledgeCacheAt = time.Now()
	knowledgeCacheState = state
	knowledgeCacheMu.Unlock()
	return state, true
}

// invalidateKnowledgeCache drops the cached picture. It is called when the
// pack files change so the next evaluation picks the new data up at once.
func invalidateKnowledgeCache() {
	knowledgeCacheMu.Lock()
	knowledgeCacheState = nil
	knowledgeCacheTask = 0
	knowledgeCacheGeneration++
	knowledgeCacheMu.Unlock()
}

// KnowledgeCacheGeneration returns how many times the knowledge cache has been
// invalidated. It is an observability hook for callers outside this package
// (the server's pack write-back endpoint asserts that a successful write
// really drops the cache); it carries no behaviour of its own.
func KnowledgeCacheGeneration() uint64 {
	knowledgeCacheMu.Lock()
	defer knowledgeCacheMu.Unlock()
	return knowledgeCacheGeneration
}

// InvalidateKnowledgeCache drops the cached knowledge picture. It is the
// exported entry point for callers outside this package: the server calls it
// after a draft is adopted, because the pack files changed under us and the
// next evaluation must not reuse the stale picture.
func InvalidateKnowledgeCache() {
	invalidateKnowledgeCache()
}

// knowledgeArmedCandidates returns the exploit surfaces that can be executed
// right now: for every asset of the task, the surfaces whose preconditions
// already hold.
//
// The second return value is false when the surface layer is off for this
// task or no pack is available — the caller must then do nothing at all.
func knowledgeArmedCandidates(taskID int64, as *db.AssetStore, ts *db.ExplorationStore) ([]surface.Candidate, bool) {
	if as == nil || !as.VulnKnowledgeEnabled(taskID) {
		return nil, false
	}
	state, ok := evaluateKnowledge(taskID, as, ts)
	if !ok {
		return nil, false
	}
	return state.Candidates, true
}

// knowledgeSituational returns the planner's situational block, or "" when the
// surface layer is off or has nothing to say.
func knowledgeSituational(taskID int64, as *db.AssetStore, ts *db.ExplorationStore) string {
	if as == nil || !as.VulnKnowledgeEnabled(taskID) {
		return ""
	}
	state, ok := evaluateKnowledge(taskID, as, ts)
	if !ok {
		return ""
	}
	text := state.Pack.RenderSummary(state.Summary)
	if text == "" {
		return ""
	}
	return "\n\n" + text
}

// knowledgeCapabilityHints returns the capability vocabulary a worker may
// use when it attaches an assertion to a fact. Without this the worker cannot
// name a capability correctly and the assertion path stays unused.
func knowledgeCapabilityHints(taskID int64, as *db.AssetStore, ts *db.ExplorationStore) string {
	if as == nil || !as.VulnKnowledgeEnabled(taskID) {
		return ""
	}
	state, ok := evaluateKnowledge(taskID, as, ts)
	if !ok {
		return ""
	}
	return state.Pack.RenderCapabilityHints(state.Pack.RelevantCaps(state.Summary))
}

// ---------------------------------------------------------------------------
// 指纹（重试策略）
// ---------------------------------------------------------------------------

// knowledgeFingerprint digests the two things that feed the exploit-surface
// verdict: the capability set and the version evidence.
//
// The retry policy of the design doc (knowledge/vuln/DESIGN-v2.md §2.6)
// allows a failed surface to be scheduled again only when the capability set
// or the version evidence changed. "Changed" has to be decided from the
// picture, not from a counter, so the picture is reduced to one digest:
//
//	capabilities: "cap|scope|scope_ref" per granted instance, in the stable
//	              order CapSet.Keys() produces;
//	versions:     "product|version|raw_quote|source_fact_id" per evidence
//	              row, products sorted, rows inside a product sorted.
//
// Both parts are concatenated and hashed with sha256. The result is stable
// for the same picture and changes as soon as one capability is added, one
// is dropped, or one version string changes — which is exactly the "did
// anything change" question the scheduler asks.
//
// An empty result (nil input) is the empty string: the caller treats an
// unknown fingerprint as "cannot compare", which allows the retry.
func knowledgeFingerprint(res *surface.EvalResult) string {
	if res == nil {
		return ""
	}
	h := sha256.New()
	// The capability set.
	if res.Caps != nil {
		for _, k := range res.Caps.Keys() {
			h.Write([]byte(fmt.Sprintf("%s|%s|%d", k.Cap, k.Scope, k.ScopeRef)))
			h.Write([]byte{'\n'})
		}
	}
	// The version evidence: products sorted, rows inside a product sorted.
	for _, product := range sortedVersionProducts(res.Versions) {
		rows := append([]surface.VersionEvidence(nil), res.Versions[product]...)
		sort.SliceStable(rows, func(i, j int) bool {
			if rows[i].Version != rows[j].Version {
				return rows[i].Version < rows[j].Version
			}
			if rows[i].RawQuote != rows[j].RawQuote {
				return rows[i].RawQuote < rows[j].RawQuote
			}
			return rows[i].SourceFact < rows[j].SourceFact
		})
		for _, ev := range rows {
			name := ev.Product
			if name == "" {
				name = product
			}
			h.Write([]byte(fmt.Sprintf("%s|%s|%s|%d", name, ev.Version, ev.RawQuote, ev.SourceFact)))
			h.Write([]byte{'\n'})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// sortedVersionProducts returns the product names of the version evidence
// in a stable order. The map iteration order is random in Go, so the order
// has to be fixed before the digest can be compared across rounds.
func sortedVersionProducts(versions map[string][]surface.VersionEvidence) []string {
	out := make([]string, 0, len(versions))
	for product := range versions {
		out = append(out, product)
	}
	sort.Strings(out)
	return out
}

// knowledgeCapabilityFingerprint returns the capability/version fingerprint
// of the task's current picture.
//
// It goes through evaluateKnowledge, so it shares the 5s cache with the
// planner's own evaluation: the planner calls it in the same round and does
// not pay for a second read of facts, assets, ledger and versions.
//
// The second return value is false when the surface layer is off for this
// task or no pack is available — the caller must then do nothing at all.
func knowledgeCapabilityFingerprint(taskID int64, as *db.AssetStore, ts *db.ExplorationStore) (string, bool) {
	if as == nil || !as.VulnKnowledgeEnabled(taskID) {
		return "", false
	}
	state, ok := evaluateKnowledge(taskID, as, ts)
	if !ok || state == nil || state.Result == nil {
		return "", false
	}
	fp := knowledgeFingerprint(state.Result)
	if fp == "" {
		return "", false
	}
	return fp, true
}

// recordKnowledgeVersion stores the product version a fact mentions.
//
// A fact is folded into a digest once the graph grows, and the folded text is
// a lossy summary: the version may well be gone by the next round. The
// version decides whether an exploit surface is in range, so it is kept in its
// own table — that table is also what lets a surface ruled out as "out of
// range" come back when a newer version shows up.
//
// Failures are silent on purpose: not being able to store a version must not
// fail the fact that was already recorded.
func recordKnowledgeVersion(taskID int64, as *db.AssetStore, fact surface.Fact) {
	if as == nil || taskID <= 0 {
		return
	}
	pack, ok := loadKnowledgePack()
	if !ok {
		return
	}
	for _, ev := range pack.ExtractVersions(fact) {
		factID := fact.ID
		if err := as.RecordVersionEvidence(taskID, ev.Product, ev.Version, ev.RawQuote, &factID, ev.Confidence); err != nil {
			log.Printf("[knowledge] 版本证据落库失败 task=%d %s %s: %v", taskID, ev.Product, ev.Version, err)
		}
	}
}
