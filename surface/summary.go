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

// Summarize builds the situational summary of a task.
//
// armed comes from Select (probe-group de-duplication and the per-asset /
// overall budget already applied there); parked is collected separately
// because the planner's job is to close those gaps.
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
	for _, e := range p.Entries {
		for _, sc := range scopes {
			v := p.EvalEntry(e, sc, caps, versions)
			switch v.Verdict {
			case VerdictParked:
				if len(s.Parked) >= summaryMaxParked {
					continue
				}
				ps := ParkedSurface{
					Entry:          e.Entry,
					Name:           e.Name,
					Surface:        e.Surface,
					CVEs:           e.CVEs,
					AssetID:        sc.AssetID,
					HostID:         sc.HostID,
					VersionUnknown: v.VersionUnknown,
				}
				for _, mk := range v.Missing {
					brief := p.Brief(mk.Cap)
					ps.Missing = append(ps.Missing, MissingNeed{
						Cap:   mk.Cap,
						Scope: mk.Scope,
						Name:  brief.Name,
						How:   brief.How,
					})
				}
				s.Parked = append(s.Parked, ps)
			case VerdictNA:
				if naSeen[e.Entry] || len(s.NA) >= summaryMaxNA {
					continue
				}
				naSeen[e.Entry] = true
				s.NA = append(s.NA, e.Entry+"（"+e.Name+"）："+v.NAReason)
			}
		}
	}
	return s
}

// RelevantCaps returns the capabilities the task should care about: the ones
// it already holds plus the ones the surfaces around it need. It is the
// vocabulary a worker may assert in a fact.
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
