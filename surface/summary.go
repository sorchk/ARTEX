package surface

import (
	"fmt"
	"sort"
	"strings"
)

// This file is the presentation layer of the knowledge pack: it turns the
// evaluation result into the short, actionable text the planner and the
// worker read. It holds no state and performs no I/O.

// CapabilityBrief is the short form of a capability: what it is called and
// how it is obtained. "How" comes from the vocabulary's granted_by field,
// which is written as "how it is proven｜判定规则：<signal id>" — exactly the
// hint a planner needs to go and get it.
type CapabilityBrief struct {
	Cap  string
	Name string
	How  string
}

// Brief returns the short form of a capability. An unknown capability yields
// a brief with just the id.
func (p *Pack) Brief(cap string) CapabilityBrief {
	c, ok := p.Capability(cap)
	if !ok {
		return CapabilityBrief{Cap: cap}
	}
	return CapabilityBrief{Cap: cap, Name: c.Name, How: c.GrantedBy}
}

// GrantedCapability is one capability instance the task currently holds.
type GrantedCapability struct {
	Cap      string
	Scope    string
	ScopeRef int64
	Name     string
	// Note says where the grant came from ("断言: …", "sig_xxx: …",
	// "已由确认漏洞证实").
	Note string
}

// MissingNeed is a capability an exploit surface still needs, together with
// the hint of how to obtain it.
type MissingNeed struct {
	Cap   string
	Scope string
	Name  string
	How   string
}

// ArmedSurface is an exploit surface whose preconditions all hold right now.
type ArmedSurface struct {
	Entry    string
	Name     string
	Surface  string
	CVEs     []string
	Severity string
	// Steps are the probe step titles, in order.
	Steps    []string
	AssetID  int64
	HostID   int64
	ProbeIDs []string
}

// ParkedSurface is an exploit surface waiting for a capability.
type ParkedSurface struct {
	Entry          string
	Name           string
	Surface        string
	CVEs           []string
	AssetID        int64
	HostID         int64
	Missing        []MissingNeed
	VersionUnknown bool
}

// Summary is the planner-facing picture of the knowledge pack for one task.
type Summary struct {
	Granted []GrantedCapability
	Armed   []ArmedSurface
	Parked  []ParkedSurface
	// NA lists the surfaces ruled out (version out of range or an explicit
	// exclusion). They are not final: a new version fact can revive them.
	NA []string
	// MissingCaps is the union of the capabilities that every parked
	// evaluation asked for, taken over all (entry, scope) pairs — not only
	// over the pairs that made it into Parked.
	//
	// It exists because Parked is a *display* list: it is aggregated per
	// entry and truncated to summaryMaxParked, so reading the missing
	// capabilities off it would shrink the vocabulary the worker is
	// allowed to assert. The union is kept separately so that vocabulary
	// stays as large as it was before the aggregation.
	MissingCaps []string
}

// summaryLimits bound the volume of the situational text. A task can hold
// hundreds of assets and the pack has dozens of entries; the planner only
// needs the top of the list.
const (
	summaryMaxArmed  = 8
	summaryMaxParked = 12
	summaryMaxNA     = 8
	summaryMaxGrant  = 30
)

// parkedPick is the parked record of one entry: the scope the entry is
// parked on, and what is missing there.
type parkedPick struct {
	entry          Entry
	scope          AssetScope
	missing        []MissingNeed
	versionUnknown bool
}

// Summarize builds the situational summary of a task.
//
// armed comes from Select (probe-group de-duplication and the per-asset /
// overall budget already applied there); parked is collected separately
// because the planner's job is to close those gaps.
//
// parked is aggregated per entry, not per (entry, scope): a surface parked
// on three assets is one gap the planner has to close, not three. Listing
// it per pair tripled the planner prompt on a real task (69KB against 17KB)
// without telling the planner anything new. The record keeps the scope with
// the fewest missing capabilities — the asset closest to unlocking the
// surface — and ties are broken by the smallest asset id so the output is
// stable across runs.
func (p *Pack) Summarize(caps *CapSet, notes map[CapabilityKey]string, versions map[string][]VersionEvidence, scopes []AssetScope, budgetPerAsset, budgetTotal int) *Summary {
	s := &Summary{}
	if caps != nil {
		for _, k := range caps.Keys() {
			brief := p.Brief(k.Cap)
			s.Granted = append(s.Granted, GrantedCapability{
				Cap:      k.Cap,
				Scope:    k.Scope,
				ScopeRef: k.ScopeRef,
				Name:     brief.Name,
				Note:     notes[k],
			})
		}
	}
	if len(s.Granted) > summaryMaxGrant {
		s.Granted = s.Granted[:summaryMaxGrant]
	}

	// Armed surfaces.
	for _, c := range p.Select(caps, versions, scopes, budgetPerAsset, budgetTotal) {
		if len(s.Armed) >= summaryMaxArmed {
			break
		}
		as := ArmedSurface{
			Entry:    c.Entry.Entry,
			Name:     c.Entry.Name,
			Surface:  c.Entry.Surface,
			CVEs:     c.Entry.CVEs,
			Severity: c.Entry.SeverityHint,
			AssetID:  c.Scope.AssetID,
			HostID:   c.Scope.HostID,
		}
		for _, st := range c.Entry.Probe {
			as.Steps = append(as.Steps, st.Title)
			as.ProbeIDs = append(as.ProbeIDs, st.ID)
		}
		s.Armed = append(s.Armed, as)
	}

	// Parked and ruled-out surfaces.
	naSeen := map[string]bool{}
	// An entry that is armed can be attacked right now: the planner does
	// not need to be told what is missing for it, listing it a second time
	// is pure noise. The comparison is on the entry id alone — the same
	// surface on another asset is the same surface.
	//
	// The set is collected over the whole evaluation and not just read off
	// the armed list: that list is truncated to summaryMaxArmed, so a
	// surface that is armed but ranked out of the top would come back as
	// "parked" and contradict the very line that says it is playable.
	armedEntries := map[string]bool{}
	for _, a := range s.Armed {
		armedEntries[a.Entry] = true
	}
	// Parked is aggregated per entry. The order of the picks follows the
	// pack order so the planner always sees the same list for the same task.
	parkedByEntry := map[string]*parkedPick{}
	missingUnion := map[string]bool{}
	for _, e := range p.Entries {
		for _, sc := range scopes {
			v := p.EvalEntry(e, sc, caps, versions)
			switch v.Verdict {
			case VerdictArmed:
				armedEntries[e.Entry] = true
			case VerdictParked:
				// The union of everything the parked evaluations asked for
				// is kept apart from the display list: it is the worker's
				// vocabulary, and the display list is truncated.
				for _, mk := range v.Missing {
					missingUnion[mk.Cap] = true
				}
				pick := parkedPick{entry: e, scope: sc, versionUnknown: v.VersionUnknown}
				// The same capability can be asked for twice in one
				// evaluation (an all_of clause and an any_of branch of the
				// same entry). It is one gap, so it is listed once.
				seenNeed := map[string]bool{}
				for _, mk := range v.Missing {
					brief := p.Brief(mk.Cap)
					key := mk.Cap + "@" + mk.Scope
					if seenNeed[key] {
						continue
					}
					seenNeed[key] = true
					pick.missing = append(pick.missing, MissingNeed{
						Cap:   mk.Cap,
						Scope: mk.Scope,
						Name:  brief.Name,
						How:   brief.How,
					})
				}
				cur, ok := parkedByEntry[e.Entry]
				if !ok || betterPick(pick, *cur) {
					parkedByEntry[e.Entry] = &pick
				}
			case VerdictNA:
				if naSeen[e.Entry] || len(s.NA) >= summaryMaxNA {
					continue
				}
				naSeen[e.Entry] = true
				s.NA = append(s.NA, e.Entry+"（"+e.Name+"）："+v.NAReason)
			}
		}
	}
	for _, e := range p.Entries {
		pick, ok := parkedByEntry[e.Entry]
		if !ok || armedEntries[e.Entry] {
			continue
		}
		if len(s.Parked) >= summaryMaxParked {
			break
		}
		s.Parked = append(s.Parked, ParkedSurface{
			Entry:          pick.entry.Entry,
			Name:           pick.entry.Name,
			Surface:        pick.entry.Surface,
			CVEs:           pick.entry.CVEs,
			AssetID:        pick.scope.AssetID,
			HostID:         pick.scope.HostID,
			Missing:        pick.missing,
			VersionUnknown: pick.versionUnknown,
		})
	}
	s.MissingCaps = sortedKeys(missingUnion)
	return s
}

// betterPick reports whether a is the better representative of a parked
// entry than b.
//
// Fewer missing capabilities wins: that scope is the closest to unlocking
// the surface, so it is the one worth telling the planner about. A tie goes
// to the smaller asset id, which keeps the rendered text identical across
// runs even when the scopes are equivalent.
func betterPick(a, b parkedPick) bool {
	if len(a.missing) != len(b.missing) {
		return len(a.missing) < len(b.missing)
	}
	if a.scope.AssetID != b.scope.AssetID {
		return a.scope.AssetID < b.scope.AssetID
	}
	return a.scope.HostID < b.scope.HostID
}

// sortedKeys returns the keys of a set in ascending order.
func sortedKeys(set map[string]bool) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// RelevantCaps returns the capabilities the task should care about: the ones
// it already holds plus the ones the surfaces around it need. It is the
// vocabulary a worker may assert in a fact.
//
// The missing half is read from Summary.MissingCaps — the union over every
// parked evaluation — instead of from the parked list. The parked list is
// aggregated per entry and truncated, so reading the gaps off it would hand
// the worker a smaller vocabulary than before. MissingCaps holds the whole
// union, so the set of capabilities is exactly the one the parked list used
// to yield.
//
// The parked list is still read as well: a Summary that was not produced by
// Summarize (a hand-built one in a test, say) has no MissingCaps, and the
// gaps it carries must not be dropped from the vocabulary.
func (p *Pack) RelevantCaps(s *Summary) []CapabilityBrief {
	seen := map[string]bool{}
	var out []CapabilityBrief
	add := func(cap string) {
		if cap == "" || seen[cap] {
			return
		}
		seen[cap] = true
		out = append(out, p.Brief(cap))
	}
	for _, g := range s.Granted {
		add(g.Cap)
	}
	for _, cap := range s.MissingCaps {
		add(cap)
	}
	for _, ps := range s.Parked {
		for _, m := range ps.Missing {
			add(m.Cap)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Cap < out[j].Cap })
	return out
}

// RenderSummary renders the summary as the situational block the planner
// reads. It is deliberately short: the planner needs to know what it can
// attack and what it must go and get first, not the whole pack.
func (p *Pack) RenderSummary(s *Summary) string {
	if s == nil || (len(s.Armed) == 0 && len(s.Parked) == 0 && len(s.Granted) == 0) {
		return ""
	}
	var b strings.Builder
	b.WriteString("【漏洞知识包 · 能力态势】\n")
	if len(s.Granted) > 0 {
		b.WriteString("已确认能力：\n")
		for _, g := range s.Granted {
			b.WriteString(fmt.Sprintf("  · %s@%s#%d %s", g.Cap, g.Scope, g.ScopeRef, g.Name))
			if g.Note != "" {
				b.WriteString(" —— " + g.Note)
			}
			b.WriteString("\n")
		}
	}
	if len(s.Armed) > 0 {
		b.WriteString("现在就能打的利用面（引擎会排测试，不用你重复建意图）：\n")
		for _, a := range s.Armed {
			b.WriteString(fmt.Sprintf("  · %s（%s / %s）%s\n", a.Entry, a.Surface, a.Severity, a.Name))
			if len(a.CVEs) > 0 {
				b.WriteString("    " + strings.Join(a.CVEs, ", ") + "\n")
			}
		}
	}
	if len(s.Parked) > 0 {
		b.WriteString("还差前置能力（先补这些，补上就解锁）：\n")
		for _, ps := range s.Parked {
			b.WriteString(fmt.Sprintf("  · %s（%s）%s\n", ps.Entry, ps.Surface, ps.Name))
			for _, m := range ps.Missing {
				b.WriteString(fmt.Sprintf("    缺 %s@%s %s", m.Cap, m.Scope, m.Name))
				if m.How != "" {
					b.WriteString(" —— 怎么拿：" + m.How)
				}
				b.WriteString("\n")
			}
			if ps.VersionUnknown {
				b.WriteString("    （版本未知，按 probe 策略仍可试探）\n")
			}
		}
	}
	if len(s.NA) > 0 {
		b.WriteString("已排除（n/a，拿到新版本证据可复活）：\n")
		for _, n := range s.NA {
			b.WriteString("  · " + n + "\n")
		}
	}
	return b.String()
}

// RenderCapabilityHints renders the capability vocabulary a worker may use
// when it attaches an assertion to a fact. Without this the worker cannot
// name a capability correctly and the assertion path stays unused.
func (p *Pack) RenderCapabilityHints(caps []CapabilityBrief) string {
	if len(caps) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("【可断言的能力（record_fact 的 assertions 用 cap_id；只写你真的看到的）】\n")
	for _, c := range caps {
		b.WriteString(fmt.Sprintf("  · %s：%s", c.Cap, c.Name))
		if c.How != "" {
			b.WriteString(" —— 判定：" + c.How)
		}
		b.WriteString("\n")
	}
	return b.String()
}
