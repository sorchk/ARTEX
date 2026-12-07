package surface

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Fact is an observed fact as recorded by a worker. Only observed facts
// grant capabilities — a model's speculation must never turn into attack
// traffic.
type Fact struct {
	ID         int64
	Summary    string
	Detail     string
	Evidence   string
	Confidence string
	AssetIDs   []int64
	// Assertions are capability claims the worker attached to this fact.
	// They are the primary judgment path: the worker says "this fact proves
	// db.query_read" and points at the words that prove it. The code checks
	// that the quoted words really are in the fact and then grants the
	// capability without asking a regex to guess.
	Assertions []Assertion
}

// Assertion is one capability claim attached to a fact.
type Assertion struct {
	// CapID is the capability id, e.g. "db.query_read".
	CapID string `json:"cap_id"`
	// Scope is asset, host, network or origin. Empty means the scope the
	// capability normally carries.
	Scope string `json:"scope"`
	// ScopeRef pins the assertion to one asset. Zero means "every asset
	// this fact is anchored to".
	ScopeRef int64 `json:"scope_ref"`
	// EvidenceQuote is a verbatim excerpt of the fact that justifies the
	// claim. An empty quote is rejected: an unbacked assertion is just an
	// assertion.
	EvidenceQuote string `json:"evidence_quote"`
	// Polarity is "positive" (this capability is held) or "negative" (it is
	// not). A negative assertion vetoes the capability even when a regex
	// would have matched.
	Polarity string `json:"polarity"`
}

// Polarity values for an assertion.
const (
	PolarityPositive = "positive"
	PolarityNegative = "negative"
)

// Text returns the fact fields a signal may read.
func (f Fact) Text(fields []string) string {
	if len(fields) == 0 {
		return strings.Join([]string{f.Summary, f.Detail, f.Evidence}, "\n")
	}
	var b strings.Builder
	for _, field := range fields {
		switch field {
		case "summary":
			b.WriteString(f.Summary)
		case "detail":
			b.WriteString(f.Detail)
		case "evidence":
			b.WriteString(f.Evidence)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// Confidence values the fact schema recognises.
const (
	// ConfidenceObserved means the worker saw the conclusion directly in
	// tool output. Only an observed fact may grant a capability.
	ConfidenceObserved = "observed"
	// ConfidenceInferred means the worker deduced the conclusion from
	// indirect evidence. An inferred fact grants nothing and also vetoes
	// nothing: it is neither a capability nor a negative observation.
	ConfidenceInferred = "inferred"
)

// NormalizeConfidence maps a raw confidence value onto the two values the
// fact schema allows. Anything unrecognised — including "verified", which
// the current schema still accepts — becomes inferred, so a bogus value can
// never be stronger than an observed one.
func NormalizeConfidence(c string) string {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case ConfidenceObserved:
		return ConfidenceObserved
	default:
		return ConfidenceInferred
	}
}

// AcceptableConfidence reports whether a fact's confidence may grant a
// capability. Only an observed fact may: an inferred fact is the model's
// deduction, and turning a deduction into attack traffic is how a
// hallucination becomes a real request.
func AcceptableConfidence(c string) bool {
	return NormalizeConfidence(c) == ConfidenceObserved
}

// ValidateAssertion checks one assertion against its fact.
//
// The evidence quote must appear verbatim in the fact text, and the
// capability must exist in the vocabulary. An assertion that fails either
// check is dropped: the worker's claim is not trusted on its own.
func (p *Pack) ValidateAssertion(f Fact, a Assertion) error {
	if strings.TrimSpace(a.CapID) == "" {
		return fmt.Errorf("断言缺少 cap_id")
	}
	if _, ok := p.Capability(a.CapID); !ok {
		return fmt.Errorf("断言引用了未知能力 %q", a.CapID)
	}
	quote := strings.TrimSpace(a.EvidenceQuote)
	if quote == "" {
		return fmt.Errorf("断言缺少 evidence_quote")
	}
	if !strings.Contains(f.Text(nil), quote) {
		return fmt.Errorf("断言的 evidence_quote 不是该事实的原文")
	}
	switch strings.ToLower(strings.TrimSpace(a.Polarity)) {
	case "", PolarityPositive, PolarityNegative:
		return nil
	default:
		return fmt.Errorf("断言的 polarity 只能是 positive 或 negative")
	}
}

// AssertionPolarity returns the normalised polarity of an assertion.
func AssertionPolarity(a Assertion) string {
	switch strings.ToLower(strings.TrimSpace(a.Polarity)) {
	case PolarityNegative:
		return PolarityNegative
	default:
		return PolarityPositive
	}
}

// CapabilityKey identifies one granted capability instance: the capability
// itself plus the object it applies to.
type CapabilityKey struct {
	Cap      string
	Scope    string
	ScopeRef int64 // asset id for asset/host/network, 0 for origin
}

func (k CapabilityKey) String() string {
	return k.Cap + "@" + k.Scope + "#" + itoa(k.ScopeRef)
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var buf [24]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// CapSet is a set of granted capabilities.
type CapSet struct {
	items map[CapabilityKey]struct{}
}

// NewCapSet returns an empty capability set.
func NewCapSet() *CapSet { return &CapSet{items: map[CapabilityKey]struct{}{}} }

// Add grants a capability. It reports whether the key was new.
func (s *CapSet) Add(key CapabilityKey) bool {
	if _, ok := s.items[key]; ok {
		return false
	}
	s.items[key] = struct{}{}
	return true
}

// Has reports whether the exact capability instance is granted.
func (s *CapSet) Has(cap, scope string, scopeRef int64) bool {
	_, ok := s.items[CapabilityKey{Cap: cap, Scope: scope, ScopeRef: scopeRef}]
	return ok
}

// Remove revokes a capability instance. It reports whether the key was
// present.
func (s *CapSet) Remove(key CapabilityKey) bool {
	if _, ok := s.items[key]; !ok {
		return false
	}
	delete(s.items, key)
	return true
}

// HasAnyScope reports whether the capability is granted in any scope for the
// given scope reference.
func (s *CapSet) HasAnyScope(cap string, scopeRef int64) bool {
	for k := range s.items {
		if k.Cap == cap && k.ScopeRef == scopeRef {
			return true
		}
	}
	return false
}

// Len returns the number of granted capability instances.
func (s *CapSet) Len() int { return len(s.items) }

// Keys returns the granted capability keys in a stable order.
func (s *CapSet) Keys() []CapabilityKey {
	out := make([]CapabilityKey, 0, len(s.items))
	for k := range s.items {
		out = append(out, k)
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

// ---------------------------------------------------------------------
// Negation guard
// ---------------------------------------------------------------------

// negationWords are the prefixes that turn a positive observation into a
// negative conclusion. They are matched inside the same clause as the
// positive keyword, within a short window before it.
var negationWords = []string{
	"未", "不", "无法", "未能", "没有", "失败", "超时", "拒绝", "不可", "无响应",
	"filtered", "refused", "denied", "timeout",
}

// negationWindow is how many characters before a positive hit we look for a
// negation prefix.
const negationWindow = 12

// clauseSplitter splits a fact text into clauses. A clause boundary ends a
// sentence or a clause; a negation in another clause must not veto a
// positive observation.
//
// A period only ends a clause when it is followed by whitespace or the end
// of the text. Splitting on every period would cut "application.java",
// "1.4.197" and "192.168.1.1" in half — and then a positive keyword that
// sits after the dot ("下载到 x.java" → the extension ends up in the next
// clause) would silently stop matching.
var clauseSplitter = regexp.MustCompile(`[。！？；;!?\n\r]+|\.(?:\s+|$)`)

// splitClauses splits text into clauses, keeping the text as-is.
func splitClauses(text string) []string {
	parts := clauseSplitter.Split(text, -1)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// hasNegationPrefix reports whether the text immediately before a positive
// hit (within negationWindow characters, inside the same clause) carries a
// negation.
func hasNegationPrefix(clause string, hitStart int) bool {
	lo := hitStart - negationWindow
	if lo < 0 {
		lo = 0
	}
	if lo >= hitStart {
		return false
	}
	prefix := clause[lo:hitStart]
	for _, w := range negationWords {
		if strings.Contains(prefix, w) {
			return true
		}
	}
	return false
}

// signalHit reports whether a signal rule fires on the given text, and
// returns the clause that produced the hit so callers can attribute it.
//
// A rule fires when match hits a clause and exclude does not veto that same
// clause. Both the match and the exclude must live in the same clause: a
// cross-clause exclude cannot veto, and a cross-clause match is still a hit
// because match is checked clause by clause.
func signalHit(s Signal, text string) (clause string, ok bool) {
	for _, c := range splitClauses(text) {
		loc := s.matchRe.FindStringIndex(c)
		if loc == nil {
			continue
		}
		if hasNegationPrefix(c, loc[0]) {
			continue
		}
		if s.excludeRe != nil {
			if eloc := s.excludeRe.FindStringIndex(c); eloc != nil {
				// The exclude must be adjacent to the positive hit: an
				// exclude elsewhere in the same clause belongs to a
				// different observation.
				if eloc[1] <= loc[0] && loc[0]-eloc[1] <= negationWindow ||
					eloc[0] >= loc[1] && eloc[0]-loc[1] <= negationWindow ||
					eloc[0] < loc[1] && loc[0] < eloc[1] {
					continue
				}
			}
		}
		return c, true
	}
	return "", false
}

// ---------------------------------------------------------------------
// Product / version extraction
// ---------------------------------------------------------------------

// VersionEvidence is one observed statement about a product version.
type VersionEvidence struct {
	Product    string
	Version    string
	RawQuote   string
	SourceFact int64
	Confidence string
}

// ProductMatch reports whether a fact text identifies the given product.
func (p *Pack) ProductMatch(product string, text string) bool {
	t, ok := p.tech(product)
	if !ok {
		return false
	}
	for _, re := range t.nameRe {
		if re.MatchString(text) {
			return true
		}
	}
	return false
}

// tech finds a tech rule by product name or alias.
func (p *Pack) tech(product string) (Tech, bool) {
	for _, t := range p.Techs {
		if strings.EqualFold(t.Product, product) {
			return t, true
		}
	}
	return Tech{}, false
}

// ExtractVersions returns the version evidence a fact carries for every
// product it fingerprints.
func (p *Pack) ExtractVersions(f Fact) []VersionEvidence {
	if !AcceptableConfidence(f.Confidence) {
		return nil
	}
	text := f.Text(nil)
	var out []VersionEvidence
	for _, t := range p.Techs {
		matched := false
		for _, re := range t.nameRe {
			if re.MatchString(text) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		for _, re := range t.versionRe {
			loc := re.FindStringSubmatchIndex(text)
			if loc == nil {
				continue
			}
			if len(loc) < 4 || loc[2] < 0 || loc[3] < 0 {
				continue
			}
			raw := text[loc[0]:loc[1]]
			out = append(out, VersionEvidence{
				Product:    t.Product,
				Version:    text[loc[2]:loc[3]],
				RawQuote:   raw,
				SourceFact: f.ID,
				Confidence: f.Confidence,
			})
			break
		}
	}
	return out
}

// VersionKnown reports whether a version string is precise enough to decide
// a range. Two-segment versions ("1.4") are rejected on purpose: the engine
// pads them with zeroes, so 1.4 would compare as 1.4.0 and fall outside
// ">=1.4.197" — a false negative that is treated as final.
func VersionKnown(v string) bool {
	tup, ok := parseVersionTuple(v)
	if !ok {
		return false
	}
	segments := strings.Count(strings.TrimSpace(v), ".") + 1
	if segments < 3 {
		return false
	}
	_ = tup
	return true
}

// ---------------------------------------------------------------------
// Capability evaluation
// ---------------------------------------------------------------------

// AssetInfo is the subset of an asset the surface layer reads.
type AssetInfo struct {
	ID           int64
	Type         string
	IP           string
	URL          string
	ServiceType  string
	ServiceName  string
	StatusCode   int
	HasStatus    bool
	Technologies []string
	Auth         []map[string]any
	Params       []map[string]any
	OpenPorts    []map[string]any
}

// LedgerGrant is one capability already granted by a confirmed finding.
type LedgerGrant struct {
	Cap      string
	Scope    string
	ScopeRef int64
	Surface  string
}

// EvalInput is everything the evaluation needs.
type EvalInput struct {
	Facts   []Fact
	Assets  []AssetInfo
	Ledger  []LedgerGrant
	Version []VersionEvidence
}

// EvalResult is the outcome of evaluating the capability set.
type EvalResult struct {
	Caps     *CapSet
	Versions map[string][]VersionEvidence
	// Notes explains what was granted, keyed by capability instance. It is
	// used to build the situational summary shown to the planner.
	Notes map[CapabilityKey]string
	// FiredSignals records which signal rules matched at least one fact this
	// round. A rule that never fires while the same capability is granted by
	// an assertion points at a gap in the signal rules.
	FiredSignals map[string]bool
	// AssertionGranted records the capability instances the worker granted
	// through its own assertions.
	AssertionGranted map[CapabilityKey]struct{}
}

// signalGrants returns the capability instances a fact would grant,
// ignoring scope resolution. It exists so callers (and tests) can ask a
// narrow question about one capability without building a full evaluation.
func (p *Pack) signalGrants(cap, scope string, f Fact) []CapabilityKey {
	if !AcceptableConfidence(f.Confidence) {
		return nil
	}
	var out []CapabilityKey
	for _, s := range p.Signals {
		if s.Cap != cap || s.Scope != scope {
			continue
		}
		if _, ok := signalHit(s, f.Text(s.Fields)); !ok {
			continue
		}
		out = append(out, CapabilityKey{Cap: s.Cap, Scope: s.Scope, ScopeRef: 0})
	}
	return out
}

// Evaluate computes the capability set from facts, structured asset signals
// and the ledger of previously granted capabilities.
//
// The result is the union of:
//   - assertions the worker attached to observed facts (the primary path),
//   - live judgment (signal rules over observed facts, the fallback path),
//   - the ledger (capabilities granted by confirmed findings),
//   - structured asset signals (an HTTP service on an asset is a fact you
//     already have; you should not need a fact for it),
//   - intelligence signals (verified credentials).
//
// A negative assertion vetoes a capability even when a regex would have
// matched it: the worker looked at the evidence and says the capability is
// not there.
func (p *Pack) Evaluate(in EvalInput) *EvalResult {
	caps := NewCapSet()
	notes := map[CapabilityKey]string{}
	versions := map[string][]VersionEvidence{}
	vetoed := map[CapabilityKey]struct{}{}
	firedSignals := map[string]bool{}
	assertionGranted := map[CapabilityKey]struct{}{}

	add := func(key CapabilityKey, note string) bool {
		if !caps.Add(key) {
			return false
		}
		if note != "" {
			notes[key] = note
		}
		return true
	}

	// 1. Assertions: the worker's own reading of the evidence.
	for _, f := range in.Facts {
		if !AcceptableConfidence(f.Confidence) {
			continue
		}
		for _, a := range f.Assertions {
			if err := p.ValidateAssertion(f, a); err != nil {
				continue
			}
			cap, ok := p.Capability(a.CapID)
			if !ok {
				continue
			}
			scope := strings.TrimSpace(a.Scope)
			if scope == "" {
				if len(cap.Scopes) == 0 {
					continue
				}
				scope = cap.Scopes[0]
			}
			var refs []int64
			if a.ScopeRef != 0 {
				refs = []int64{a.ScopeRef}
			} else {
				refs = p.scopeRefsFor(scope, f.AssetIDs, in.Assets)
			}
			for _, ref := range refs {
				key := CapabilityKey{Cap: a.CapID, Scope: scope, ScopeRef: ref}
				if AssertionPolarity(a) == PolarityNegative {
					vetoed[key] = struct{}{}
					continue
				}
				if add(key, "断言: "+a.EvidenceQuote) {
					assertionGranted[key] = struct{}{}
				}
			}
		}
	}

	// 2. Live judgment from observed facts.
	for _, f := range in.Facts {
		if !AcceptableConfidence(f.Confidence) {
			continue
		}
		for _, s := range p.Signals {
			clause, ok := signalHit(s, f.Text(s.Fields))
			if !ok {
				continue
			}
			firedSignals[s.ID] = true
			for _, ref := range p.scopeRefsFor(s.Scope, f.AssetIDs, in.Assets) {
				add(CapabilityKey{Cap: s.Cap, Scope: s.Scope, ScopeRef: ref}, s.ID+": "+clause)
			}
		}
		for _, ev := range p.ExtractVersions(f) {
			versions[ev.Product] = append(versions[ev.Product], ev)
			for _, ref := range f.AssetIDs {
				add(CapabilityKey{Cap: "info.version", Scope: ScopeAsset, ScopeRef: ref}, ev.RawQuote)
				add(CapabilityKey{Cap: "info.banner", Scope: ScopeAsset, ScopeRef: ref}, ev.RawQuote)
			}
		}
	}

	// 3. Structured asset signals.
	for _, a := range in.Assets {
		for _, g := range p.assetSignals(a) {
			add(CapabilityKey{Cap: g.Cap, Scope: g.Scope, ScopeRef: a.ID}, g.Reason)
		}
	}

	// 4. The ledger: capabilities proven by confirmed findings.
	for _, g := range in.Ledger {
		add(CapabilityKey{Cap: g.Cap, Scope: g.Scope, ScopeRef: g.ScopeRef}, "已由确认漏洞证实")
	}

	// 5. Version evidence supplied by the caller (persisted table).
	for _, ev := range in.Version {
		versions[ev.Product] = append(versions[ev.Product], ev)
	}

	// 6. Implied capabilities: holding a stronger capability implies holding
	// the weaker one. db.query_write implies db.query_read, so a surface that
	// needs db.query_read must not stay parked just because the worker only
	// ever proved the stronger statement. Expansion is transitive and stays
	// in the scope the capability was granted in.
	p.expandImplies(caps, notes)

	// A veto beats every grant that came before it.
	for key := range vetoed {
		caps.Remove(key)
		delete(notes, key)
		// The capability is not granted any more, so it must not count as an
		// assertion grant either — the metrics read this map as "the worker
		// got this one by itself".
		delete(assertionGranted, key)
	}

	return &EvalResult{
		Caps:             caps,
		Versions:         versions,
		Notes:            notes,
		FiredSignals:     firedSignals,
		AssertionGranted: assertionGranted,
	}
}

// expandImplies adds every capability implied by an already granted one.
//
// The implication keeps the scope and the scope reference of the capability
// that implies it: an asset-scoped db.query_write implies an asset-scoped
// db.query_read on the same asset, and a host-scoped file.read implies
// nothing else. An implied capability whose own scopes do not include the
// scope of the implication is skipped — the vocabulary decides where a
// capability can live, and the implication must not smuggle it into a scope
// it was never allowed in.
func (p *Pack) expandImplies(caps *CapSet, notes map[CapabilityKey]string) {
	// The vocabulary is small and acyclic (validate.py checks it), but a
	// hand-edited pack could still contain a cycle. Bound the walk.
	for round := 0; round < 16; round++ {
		changed := false
		for _, key := range caps.Keys() {
			cap, ok := p.Capability(key.Cap)
			if !ok {
				continue
			}
			for _, implied := range cap.Implies {
				target, ok := p.Capability(implied)
				if !ok {
					continue
				}
				if !scopeAllowed(target.Scopes, key.Scope) {
					continue
				}
				impliedKey := CapabilityKey{Cap: implied, Scope: key.Scope, ScopeRef: key.ScopeRef}
				if caps.Add(impliedKey) {
					notes[impliedKey] = "由 " + key.Cap + " 蕴含"
					changed = true
				}
			}
		}
		if !changed {
			return
		}
	}
}

// scopeAllowed reports whether a scope is one of a capability's scopes. A
// capability without scopes is not usable in any scope.
func scopeAllowed(scopes []string, scope string) bool {
	for _, s := range scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// scopeRefsFor resolves the scope reference a grant binds to.
//
//   - asset   → each anchored asset id
//   - host    → the host that owns the anchored asset (0 when unknown: the
//     grant is not made at all, because a host capability without a host
//     cannot be exercised)
//   - network → the anchored asset id (the network view of it)
//   - origin  → 0 (us)
func (p *Pack) scopeRefsFor(scope string, assetIDs []int64, assets []AssetInfo) []int64 {
	switch scope {
	case ScopeOrigin:
		return []int64{0}
	case ScopeHost:
		var out []int64
		for _, id := range assetIDs {
			if host, ok := hostRefFor(id, assets); ok {
				out = append(out, host)
			}
		}
		return dedup(out)
	case ScopeAsset, ScopeNetwork:
		return dedup(assetIDs)
	default:
		return nil
	}
}

func dedup(in []int64) []int64 {
	seen := map[int64]struct{}{}
	out := make([]int64, 0, len(in))
	for _, v := range in {
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// hostRefFor maps an asset to the host that owns it. An asset with an IP is
// its own host; an endpoint or service inherits the host of its IP.
func hostRefFor(assetID int64, assets []AssetInfo) (int64, bool) {
	var self AssetInfo
	found := false
	for _, a := range assets {
		if a.ID == assetID {
			self = a
			found = true
			break
		}
	}
	if !found {
		return 0, false
	}
	if self.IP != "" {
		for _, a := range assets {
			if a.Type == "ip" && a.IP == self.IP {
				return a.ID, true
			}
		}
		// The IP itself is the host when no ip-typed asset exists.
		return self.ID, true
	}
	return 0, false
}

// assetSignals derives capabilities from the structured fields of an asset.
func (p *Pack) assetSignals(a AssetInfo) []Grant {
	var out []Grant
	reason := func(s string) string { return s }
	if a.ServiceType == "http" && a.HasStatus {
		out = append(out, Grant{Cap: "net.http_service", Scope: ScopeAsset, Reason: reason("资产登记了 HTTP 服务与状态码")})
	}
	for _, port := range a.OpenPorts {
		svc, _ := port["service"].(string)
		switch strings.ToLower(svc) {
		case "jdbc", "mysql", "postgresql", "postgres", "oracle", "mariadb", "sqlserver", "mssql":
			out = append(out, Grant{Cap: "svc.jdbc_exposed", Scope: ScopeAsset, Reason: reason("开放端口登记为数据库服务: " + svc)})
		case "ssh", "telnet", "rdp", "vnc", "redis", "mongodb", "memcached", "docker", "kubernetes":
			// These are network reach facts, not catalogued capabilities
			// on their own; keep them out of the vocabulary.
		}
	}
	for _, t := range a.Technologies {
		if t != "" {
			out = append(out, Grant{Cap: "info.banner", Scope: ScopeAsset, Reason: reason("技术栈登记: " + t)})
			break
		}
	}
	return out
}
