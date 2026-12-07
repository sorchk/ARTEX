package surface

import (
	"fmt"
	"sort"
	"strings"
)

// Verdict is the result of evaluating one exploit surface.
type Verdict string

const (
	// VerdictArmed means every precondition holds: the surface can be
	// executed right now.
	VerdictArmed Verdict = "armed"
	// VerdictParked means a precondition does not hold yet. The surface
	// stays a candidate until the missing capability shows up.
	VerdictParked Verdict = "parked"
	// VerdictNA means the surface provably does not apply (version out of
	// range, or an explicit none_of exclusion). It is *not* final: a new
	// version or exclusion fact can revive it.
	VerdictNA Verdict = "n/a"
	// VerdictUnknown means the precondition cannot be decided yet (the
	// version is not known).
	VerdictUnknown Verdict = "unknown"
)

// EntryVerdict is the evaluation of one surface plus the reasons behind it.
type EntryVerdict struct {
	EntryID string
	Verdict Verdict
	Reasons []string
	// Missing lists the capabilities the surface still needs.
	Missing []CapabilityKey
	// VersionUnknown is set when the version could not be established.
	VersionUnknown bool
	// NAReason explains why the surface was ruled out.
	NAReason string
}

// AssetScope is the scope an entry is evaluated against. An entry is
// evaluated per asset: the capabilities it needs must exist for that
// asset (or its host).
type AssetScope struct {
	AssetID int64
	// HostID is the host that owns the asset, 0 when unknown.
	HostID int64
}

// EvalEntry evaluates one surface against one capability set.
//
// The algorithm (DESIGN-v2 §2.2, revised five steps):
//
//  1. the capability set is the union of live judgment, the ledger and
//     structured asset signals — all already merged by Evaluate;
//  2. an all_of clause with a missing capability parks the surface;
//  3. an any_of clause where every branch is missing parks the surface;
//  4. the version condition is evaluated with a three-valued table;
//  5. everything satisfied → armed.
//
// A none_of hit rules the surface out (n/a), but n/a is not final: it is
// re-evaluated whenever new facts arrive.
func (p *Pack) EvalEntry(entry Entry, scope AssetScope, caps *CapSet, versions map[string][]VersionEvidence) EntryVerdict {
	v := EntryVerdict{EntryID: entry.Entry}

	// Step 2: all_of.
	for _, cl := range entry.Requires.AllOf {
		if !p.satisfied(cl, scope, caps) {
			v.Missing = append(v.Missing, CapabilityKey{Cap: cl.Cap, Scope: cl.Scope})
			v.Reasons = append(v.Reasons, fmt.Sprintf("缺少前置能力 %s@%s", cl.Cap, cl.Scope))
		}
	}
	if len(v.Missing) > 0 {
		v.Verdict = VerdictParked
		return v
	}

	// Step 3: any_of — every branch must be satisfiable, but only one has
	// to hold. A branch that is neither satisfied nor satisfiable keeps the
	// surface parked and hands the planner a "how do I get this" gap.
	if len(entry.Requires.AnyOf) > 0 {
		satisfied := false
		for _, branch := range entry.Requires.AnyOf {
			if p.branchSatisfied(branch, scope, caps) {
				satisfied = true
				break
			}
		}
		if !satisfied {
			for _, branch := range entry.Requires.AnyOf {
				for _, cl := range branch {
					v.Missing = append(v.Missing, CapabilityKey{Cap: cl.Cap, Scope: cl.Scope})
					v.Reasons = append(v.Reasons, fmt.Sprintf("任一分支未满足：%s@%s", cl.Cap, cl.Scope))
				}
			}
			v.Verdict = VerdictParked
			return v
		}
	}

	// Step 3b: none_of — an explicitly excluded capability rules the
	// surface out.
	for _, cl := range entry.Requires.NoneOf {
		if p.satisfied(cl, scope, caps) {
			v.Verdict = VerdictNA
			v.NAReason = fmt.Sprintf("命中排除条件 %s@%s", cl.Cap, cl.Scope)
			return v
		}
	}

	// Step 4: the version condition.
	if entry.Requires.Version != nil {
		verdict, reason := p.evalVersion(*entry.Requires.Version, versions)
		switch verdict {
		case VerdictNA:
			v.Verdict = VerdictNA
			v.NAReason = reason
			return v
		case VerdictUnknown:
			v.VersionUnknown = true
			switch policy(entry.UnknownVersionPolicy) {
			case PolicySkip:
				v.Verdict = VerdictParked
				v.Reasons = append(v.Reasons, reason)
				return v
			default: // probe
				v.Reasons = append(v.Reasons, reason+"，按 probe 策略仍可测试")
			}
		}
	}

	v.Verdict = VerdictArmed
	return v
}

// satisfied reports whether one requirement clause holds for the scope.
func (p *Pack) satisfied(cl Clause, scope AssetScope, caps *CapSet) bool {
	switch cl.Scope {
	case ScopeAsset:
		return caps.Has(cl.Cap, ScopeAsset, scope.AssetID)
	case ScopeHost:
		if scope.HostID == 0 {
			return false
		}
		return caps.Has(cl.Cap, ScopeHost, scope.HostID)
	case ScopeNetwork:
		return caps.Has(cl.Cap, ScopeNetwork, scope.AssetID) || caps.HasAnyScope(cl.Cap, scope.AssetID)
	case ScopeOrigin:
		return caps.Has(cl.Cap, ScopeOrigin, 0)
	default:
		return false
	}
}

// branchSatisfied reports whether an any_of branch holds. A branch holds
// when every clause in it holds.
func (p *Pack) branchSatisfied(branch []Clause, scope AssetScope, caps *CapSet) bool {
	for _, cl := range branch {
		if !p.satisfied(cl, scope, caps) {
			return false
		}
	}
	return true
}

// policy normalizes the unknown-version policy of an entry.
func policy(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case PolicySkip:
		return PolicySkip
	default:
		return PolicyProbe
	}
}

// evalVersion applies the three-valued version table.
//
//	confirmed in range   → satisfied
//	confirmed out of range → n/a (revivable when a new version shows up)
//	unknown / no evidence → unknown; the caller decides probe vs skip
func (p *Pack) evalVersion(cond VersionCond, versions map[string][]VersionEvidence) (Verdict, string) {
	evs := versions[cond.Product]
	if len(evs) == 0 {
		// The product alias may differ from the evidence product name.
		for product, list := range versions {
			if strings.EqualFold(product, cond.Product) {
				evs = list
				break
			}
		}
	}
	if len(evs) == 0 {
		return VerdictUnknown, fmt.Sprintf("未知 %s 版本", cond.Product)
	}
	ranges, ok := ParseVersionRanges(cond.Ranges)
	if !ok {
		return VerdictUnknown, fmt.Sprintf("%s 的版本区间无法解析", cond.Product)
	}

	known := make([]VersionEvidence, 0, len(evs))
	for _, ev := range evs {
		if VersionKnown(ev.Version) {
			known = append(known, ev)
		}
	}
	if len(known) == 0 {
		return VerdictUnknown, fmt.Sprintf("%s 版本不精确（两段版本或带后缀）", cond.Product)
	}
	if len(known) > 1 {
		// Conflicting evidence: the versions must agree, otherwise we do
		// not know which one is real. Compare the parsed tuples.
		first, _ := parseVersionTuple(known[0].Version)
		for _, ev := range known[1:] {
			tup, ok := parseVersionTuple(ev.Version)
			if !ok || compareVersion(tup, first) != 0 {
				return VerdictUnknown, fmt.Sprintf("%s 版本证据冲突：%s / %s", cond.Product, known[0].Version, ev.Version)
			}
		}
	}
	tup, _ := parseVersionTuple(known[0].Version)
	if InRanges(tup, ranges) {
		return VerdictArmed, ""
	}
	return VerdictNA, fmt.Sprintf("%s 版本 %s 不在区间 %s 内", cond.Product, known[0].Version, strings.Join(cond.Ranges, " "))
}

// ---------------------------------------------------------------------
// Surface selection
// ---------------------------------------------------------------------

// Candidate is one surface evaluated against one asset.
//
// The exported fields carry everything the caller needs: the entry (with
// its probe steps, success criteria and grants), the scope it was evaluated
// against and the verdict. The pack pointer is unexported and exists only
// so the convenience methods below can resolve pack-namespaced identifiers;
// a Candidate built by hand (not by Select) simply has a nil pack and the
// methods degrade gracefully.
type Candidate struct {
	Entry    Entry
	Scope    AssetScope
	Verdict  EntryVerdict
	Priority int

	// pack is the pack the candidate was selected from. It is nil for a
	// hand-built candidate.
	pack *Pack
}

// SurfaceID returns the pack-namespaced identifier of the candidate's entry
// ("h2/jdbc_url_init_runscript"). It is the same string Pack.SurfaceID
// produces, so the caller can look the entry up with
// Pack.EntryBySurfaceID without depending on Entry's internal fields.
//
// When the candidate was not produced by Select there is no pack to ask,
// so the bare entry id is returned instead.
func (c Candidate) SurfaceID() string {
	if c.pack != nil {
		return c.pack.SurfaceID(c.Entry)
	}
	// SurfaceID only depends on the entry's Product, which is filled in when
	// the pack is loaded. Falling back to the bare entry id here would make
	// the id diverge from Pack.SurfaceID / EntryBySurfaceID and from the ids
	// written into the capability ledger — the same surface would then be
	// recorded under two different names.
	if c.Entry.Product == "" {
		return c.Entry.Entry
	}
	return c.Entry.Product + "/" + c.Entry.Entry
}

// ProbeSteps returns the entry's probe steps as a copy. The copy matters:
// the caller builds an executable intent out of these steps and must not be
// able to mutate the loaded knowledge pack by accident.
func (c Candidate) ProbeSteps() []ProbeStep {
	if len(c.Entry.Probe) == 0 {
		return nil
	}
	out := make([]ProbeStep, len(c.Entry.Probe))
	copy(out, c.Entry.Probe)
	return out
}

// AssetScope returns the scope the candidate was evaluated against: the
// asset it belongs to and the host that owns it.
func (c Candidate) AssetScope() AssetScope {
	return c.Scope
}

// Select evaluates every entry of the pack against every asset scope and
// returns the armed candidates, highest priority first.
//
// The budget limits how many candidates are returned: at most budgetPerAsset
// per asset and budgetTotal overall. The probe group de-duplication keeps
// only the highest-priority entry of a group; when that entry fails, the
// next one in the group is tried.
//
// Probe-group de-duplication is scoped per asset, not globally. A probe
// group means "these entries share one probing path" (h2:
// jdbc_url_init_runscript and sql_alias_exec both end in exec.cmd@host;
// log4j: log4j_jndi_rce and log4j_jndi_local are the same result reached
// two ways). The path is spent on the asset it was run against — probing
// the H2 instance on asset A tells you nothing about the one on asset B, so
// a group used up on A must not suppress the same group on B.
//
// An entry may declare several groups. It is skipped only when *all* of the
// groups it declares are already spent: an entry that declares two groups
// with only one of them taken still has a free path and stays schedulable.
//
// De-duplication runs over the *sorted* candidate list, so the surviving
// entry of a group is the highest-priority one — the contract the schedule
// documentation states. The sort is stable, so entries of equal priority
// keep pack order.
func (p *Pack) Select(caps *CapSet, versions map[string][]VersionEvidence, scopes []AssetScope, budgetPerAsset, budgetTotal int) []Candidate {
	var armed []Candidate
	for _, e := range p.Entries {
		for _, sc := range scopes {
			v := p.EvalEntry(e, sc, caps, versions)
			if v.Verdict != VerdictArmed {
				continue
			}
			armed = append(armed, Candidate{Entry: e, Scope: sc, Verdict: v, Priority: p.priority(e, v), pack: p})
		}
	}
	sort.SliceStable(armed, func(i, j int) bool {
		if armed[i].Priority != armed[j].Priority {
			return armed[i].Priority > armed[j].Priority
		}
		if armed[i].Entry.SeverityHint != armed[j].Entry.SeverityHint {
			return severityRank(armed[i].Entry.SeverityHint) > severityRank(armed[j].Entry.SeverityHint)
		}
		return armed[i].Entry.Entry < armed[j].Entry.Entry
	})

	// Probe-group de-duplication, per asset.
	groupUsed := map[groupKey]bool{}
	var deduped []Candidate
	for _, c := range armed {
		if groupsSpent(c.Entry, c.Scope, groupUsed) {
			continue
		}
		for _, g := range c.Entry.ProbeGroup {
			if g == "" {
				continue
			}
			groupUsed[groupKey{assetID: c.Scope.AssetID, group: g}] = true
		}
		deduped = append(deduped, c)
	}

	perAsset := map[int64]int{}
	var out []Candidate
	for _, c := range deduped {
		if budgetTotal > 0 && len(out) >= budgetTotal {
			break
		}
		if budgetPerAsset > 0 && perAsset[c.Scope.AssetID] >= budgetPerAsset {
			continue
		}
		perAsset[c.Scope.AssetID]++
		out = append(out, c)
	}
	return out
}

// groupKey identifies one probe group on one asset. The asset id is part
// of the key: a group is spent per asset, not globally.
type groupKey struct {
	assetID int64
	group   string
}

// groupsSpent reports whether every probe group the entry declares is
// already spent on this asset.
//
// An entry with no probe group is never suppressed by group de-duplication.
// An entry with several groups is suppressed only when *all* of them are
// taken — declaring two groups and finding one free still leaves a path
// the scheduler may take.
func groupsSpent(e Entry, sc AssetScope, groupUsed map[groupKey]bool) bool {
	if len(e.ProbeGroup) == 0 {
		return false
	}
	declared := 0
	for _, g := range e.ProbeGroup {
		if g == "" {
			continue
		}
		declared++
		if !groupUsed[groupKey{assetID: sc.AssetID, group: g}] {
			// At least one declared group is still free.
			return false
		}
	}
	// Every declared group is spent (and there is at least one).
	return declared > 0
}

// priority scores a candidate.
//
// The base is 60. Severity adds, the cost of the entry subtracts, an
// unknown version subtracts a little:
//
//	base 60
//	  + severity: critical +15 / high +8 / medium +3
//	  - cost: needs credentials −5
//	  - version_unknown: −3
//
// The score only orders the queue; it never decides whether a surface is
// armed.
func (p *Pack) priority(e Entry, v EntryVerdict) int {
	score := 60
	switch strings.ToLower(e.SeverityHint) {
	case "critical":
		score += 15
	case "high":
		score += 8
	case "medium":
		score += 3
	}
	if requiresCredentials(e) {
		score -= credentialCostPenalty
	}
	if v.VersionUnknown {
		score -= 3
	}
	return score
}

// credentialCostPenalty is the score a surface loses when it needs
// credentials. Fetching, verifying and injecting a credential costs more
// rounds than a purely technical probe, so the scheduler prefers the
// surface that needs no identity first (DESIGN-v2 §2.6).
const credentialCostPenalty = 5

// credentialCapabilities are the capability ids that mean "this surface
// needs an identity or a key to run".
//
// The list is explicit on purpose: the set of credential-bearing
// capabilities is a policy decision (what counts as "expensive"), and a
// hidden if-chain would make the policy invisible and impossible to audit.
// A new credential capability is added here, not hidden in a condition.
//
// Membership is tested on the capability id alone, ignoring the scope: a
// session at asset scope and a session at host scope are both "you are
// logged in", and both cost the same to obtain.
var credentialCapabilities = []string{
	"auth.session_admin",  // an administrator session
	"auth.session_user",   // an ordinary user session
	"auth.password_known", // a usable credential pair
	"auth.api_key",        // a valid API key
	"auth.jwt_sign_key",   // the JWT signing key
}

// credentialCapabilitySet is the lookup form of credentialCapabilities.
var credentialCapabilitySet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(credentialCapabilities))
	for _, c := range credentialCapabilities {
		m[c] = struct{}{}
	}
	return m
}()

// requiresCredentials reports whether the entry needs an identity or a key
// before it can be probed.
//
// It looks at every clause of the entry: the all_of clauses, and every
// branch of the any_of clauses. An any_of branch that mentions a
// credential capability makes the entry credential-bearing even when
// another branch would not need one — the scheduler cannot know in advance
// which branch will be taken, so it must assume the worst.
//
// none_of clauses are deliberately ignored: a none_of clause names
// something that must *not* be present, so requiring it costs nothing.
func requiresCredentials(e Entry) bool {
	for _, cl := range e.Requires.AllOf {
		if isCredentialCapability(cl.Cap) {
			return true
		}
	}
	for _, branch := range e.Requires.AnyOf {
		for _, cl := range branch {
			if isCredentialCapability(cl.Cap) {
				return true
			}
		}
	}
	return false
}

// isCredentialCapability reports whether a capability id is one of the
// credential-bearing capabilities.
func isCredentialCapability(cap string) bool {
	_, ok := credentialCapabilitySet[cap]
	return ok
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}
