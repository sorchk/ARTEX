// Package surface loads the ARTEX vuln knowledge pack and turns observed
// facts into a capability set and a set of armed/parked exploit surfaces.
//
// The pack is pure data, in one of two layouts: layered (root capabilities.yaml
// + signals.yaml, one <product>/ directory per product) or legacy
// (playbooks/*.yaml + vulns/*.jsonl). Nothing in this package talks to the
// database or to an LLM: it is a deterministic function of (pack, facts,
// assets, ledger). That keeps the "knowledge pack off" path a no-op — the
// caller simply never calls in here.
//
// Loading is cheap but not free, so callers should reuse a loaded pack. The
// loader is safe for concurrent use once loaded (all regexes are compiled
// eagerly).
package surface

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Scope values. A capability never exists globally: it is always bound to a
// scope and, for asset/host/network, to a scope reference.
const (
	ScopeAsset   = "asset"
	ScopeHost    = "host"
	ScopeNetwork = "network"
	ScopeOrigin  = "origin"
)

// UnknownVersionPolicy decides what happens when the product version is not
// known with confidence.
const (
	// PolicyProbe treats an unknown version as "possibly in range" so the
	// surface stays testable; the verdict is flagged version_unknown.
	PolicyProbe = "probe"
	// PolicySkip parks the surface until the version is known.
	PolicySkip = "skip"
)

// Capability is one entry of the capability vocabulary.
type Capability struct {
	ID         string   `yaml:"id"`
	Name       string   `yaml:"name"`
	Category   string   `yaml:"category"`
	Scopes     []string `yaml:"scopes"`
	Implies    []string `yaml:"implies"`
	GrantedBy  string   `yaml:"granted_by"`
	Grants     string   `yaml:"grants"`
	Negative   bool     `yaml:"negative"`
	Deprecated bool     `yaml:"deprecated"`
}

// Grant is a (capability, scope) pair. It appears in tech rules, entry
// requirements and entry grants.
type Grant struct {
	Cap   string `yaml:"cap"`
	Scope string `yaml:"scope"`
	// Reason explains where the grant came from. It is not read from YAML —
	// it is filled by the engine when it derives a grant.
	Reason string `yaml:"-"`
}

// Tech is a product fingerprint rule.
type Tech struct {
	Product         string   `yaml:"product"`
	NamePatterns    []string `yaml:"name_patterns"`
	VersionPatterns []string `yaml:"version_patterns"`
	Grants          []Grant  `yaml:"grants"`

	nameRe    []*regexp.Regexp
	versionRe []*regexp.Regexp
}

// Signal is one fact-text → capability rule.
type Signal struct {
	ID               string   `yaml:"id"`
	Cap              string   `yaml:"cap"`
	Scope            string   `yaml:"scope"`
	Match            string   `yaml:"match"`
	Exclude          string   `yaml:"exclude"`
	Fields           []string `yaml:"fields"`
	EvidenceRequired bool     `yaml:"evidence_required"`
	Note             string   `yaml:"note"`

	matchRe   *regexp.Regexp
	excludeRe *regexp.Regexp
}

// Clause is one capability requirement with its scope.
type Clause struct {
	Cap   string `yaml:"cap"`
	Scope string `yaml:"scope"`
}

// VersionCond is the version requirement of a surface.
type VersionCond struct {
	Product string   `yaml:"product"`
	Ranges  []string `yaml:"ranges"`
}

// Requires is the precondition set of a surface.
type Requires struct {
	AllOf   []Clause     `yaml:"all_of"`
	AnyOf   [][]Clause   `yaml:"any_of"`
	NoneOf  []Clause     `yaml:"none_of"`
	Version *VersionCond `yaml:"version"`
}

// ProbeStep is one step of a surface's probe plan.
type ProbeStep struct {
	ID     string `yaml:"id"`
	Title  string `yaml:"title"`
	Action string `yaml:"action"`
	Expect string `yaml:"expect"`
}

// EntrySource 是单个利用面的结构化证据来源。
// 与 References（自由文本引用）不同：Sources 是可机检的证据，
// 必须带 URL 与检索日期，缺失时校验器（检查 26）会报问题。
type EntrySource struct {
	URL       string `yaml:"url" json:"url"`
	FetchedAt string `yaml:"fetched_at" json:"fetched_at"`
	Kind      string `yaml:"kind" json:"kind"` // vendor_advisory | cve_db | blog | poc_repo
	Verified  bool   `yaml:"verified" json:"verified"`
}

// Entry is one exploit surface (a playbook entry).
type Entry struct {
	Entry                string      `yaml:"entry"`
	Name                 string      `yaml:"name"`
	Surface              string      `yaml:"surface"`
	CVEs                 []string    `yaml:"cves"`
	SeverityHint         string      `yaml:"severity_hint"`
	Requires             Requires    `yaml:"requires"`
	UnknownVersionPolicy string      `yaml:"unknown_version_policy"`
	ProbeGroup           []string    `yaml:"probe_group"`
	Detect               []string    `yaml:"detect"`
	Probe                []ProbeStep `yaml:"probe"`
	SuccessCriteria      []string    `yaml:"success_criteria"`
	Grants               []Grant     `yaml:"grants"`
	EvidenceTemplate     string      `yaml:"evidence_template"`
	References           []string    `yaml:"references"`
	// Sources 是可机检的结构化证据来源（与自由文本的 References 不同）。
	Sources []EntrySource `yaml:"sources" json:"sources"`

	// Product is filled from the playbook file header.
	Product string `yaml:"-"`
	// SourceFile is the playbook file the entry came from.
	SourceFile string `yaml:"-"`
}

// Playbook is one playbook file.
type Playbook struct {
	Product        string   `yaml:"product"`
	ProductAliases []string `yaml:"product_aliases"`
	Entries        []Entry  `yaml:"entries"`
}

// Vuln is one CVE snapshot record.
type Vuln struct {
	CVE              string   `json:"cve"`
	Product          string   `json:"product"`
	Aliases          []string `json:"aliases"`
	AffectedVersions []string `json:"affected_versions"`
	Severity         string   `json:"severity"`
	Surface          string   `json:"surface"`
	Summary          string   `json:"summary"`
	Refs             []string `json:"refs"`
	PlaybookEntry    string   `json:"playbook_entry"`
}

// VulnFile is the on-disk shape of one jsonl line. The playbook entry may be
// a single id or a list of ids: one CVE can be exploited through more than
// one surface (for example "unauthorized import" and "import that escalates
// privileges" are two different probes of the same CVE).
type VulnFile struct {
	CVE              string    `json:"cve"`
	Product          string    `json:"product"`
	Aliases          []string  `json:"aliases"`
	AffectedVersions []string  `json:"affected_versions"`
	Severity         string    `json:"severity"`
	Surface          string    `json:"surface"`
	Summary          string    `json:"summary"`
	Refs             []string  `json:"refs"`
	PlaybookEntry    entryList `json:"playbook_entry"`
}

// entryList accepts either a string or a list of strings.
type entryList []string

// UnmarshalJSON accepts "x" or ["x","y"].
func (e *entryList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*e = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []string
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		*e = list
		return nil
	}
	var one string
	if err := json.Unmarshal(data, &one); err != nil {
		return err
	}
	*e = []string{one}
	return nil
}

// Entries returns the playbook entries a CVE is reachable through.
func (v VulnFile) Entries() []string {
	return v.PlaybookEntry
}

// Pack is a loaded knowledge pack.
type Pack struct {
	Dir string
	// Layout is the on-disk layout the pack was read from.
	Layout PackLayout
	// Products lists the product directories of a layered pack that actually
	// loaded, in ascending name order. It is empty for a legacy pack.
	//
	// 被判作废（fatal issue）的产品**不**在这里：早先它列的是「发现到的产品
	// 目录」，于是按 Products 遍历的代码会把一个已经连利用面、CVE、tech 一起
	// 撤掉的产品当成在线产品。作废的产品名在 SkippedProducts，明细在 Issues。
	Products []string
	// SkippedProducts lists the product directories that were discovered but
	// skipped because of a fatal issue, in ascending name order. 只报告，不参与
	// 加载：它存在的意义就是让「跳过」这件事对消费者可见。
	//
	// 这是「被作废的产品集合」的**唯一定义**（两种布局都由 Load 填好）：
	// 调用方直接用它，不要再从 Issues 反推一份（评审 N3）。
	SkippedProducts []string
	// DisabledProducts lists the product directories that were switched off
	// by the user, in ascending name order. 停用的产品**不加载**：利用面、CVE、
	// tech 规则、能力覆盖与 signal 覆盖一条都不进包。
	//
	// 停用不是坏包，所以它不进 SkippedProducts（那边是"被判作废"，页面要标红），
	// 也不进 Products（那边是"真的加载了"）。它是**第三种**状态：用户主动关掉，
	// 页面显示「已停用」，还能点回来。
	//
	// 这是「被停用的产品集合」的**唯一定义**（只有分层布局才有这个概念：
	// 老布局没有产品目录）。调用方用 ProductDisabled 问单个产品。
	DisabledProducts []string
	// Issues records what was skipped or rejected while loading. A bad
	// product is one issue, never a failed load.
	Issues []PackIssue

	Capabilities map[string]Capability
	Techs        []Tech
	Signals      []Signal
	Entries      []Entry
	Vulns        []Vuln

	// ProductCapabilities is the effective capability table of one product,
	// merged from its <product>/capabilities.yaml override file. A product
	// with no override file has no key here: readers fall back to the
	// baseline Capabilities.
	ProductCapabilities map[string]map[string]Capability
	// Overridden maps a baseline capability id to the products that override
	// it, so the page can say "此能力被 N 个产品覆盖".
	Overridden map[string][]string
	// OverriddenSignals maps a baseline signal id to the products that override
	// it, so the page can say "这条判定规则被 N 个产品改过". A product-private
	// signal is an addition, not an override, and is not listed here.
	OverriddenSignals map[string][]string

	// capabilityOrder keeps a stable iteration order for capability ids.
	capabilityOrder []string
}

// Capability returns the capability with the given id.
func (p *Pack) Capability(id string) (Capability, bool) {
	c, ok := p.Capabilities[id]
	return c, ok
}

// CapabilityFor returns the capability with the given id as seen by one
// product: the product's effective table first, the baseline second.
//
// A product without an override file has no entry in ProductCapabilities, so
// the lookup simply falls through to the baseline. The fallback also covers a
// product whose effective table is missing the id: the effective table is the
// full baseline plus private and overridden entries, so a miss means the id is
// unknown to this pack either way.
func (p *Pack) CapabilityFor(product, id string) (Capability, bool) {
	if table, ok := p.ProductCapabilities[product]; ok {
		if c, ok := table[id]; ok {
			return c, true
		}
	}
	return p.Capability(id)
}

// EntryByID finds a surface by its entry id.
func (p *Pack) EntryByID(id string) (Entry, bool) {
	for _, e := range p.Entries {
		if e.Entry == id {
			return e, true
		}
	}
	return Entry{}, false
}

// SurfaceID is the stable identifier of an entry inside the pack. It is the
// product plus the entry id ("h2/jdbc_url_init_runscript") so two products
// may reuse the same entry id without colliding in the capability ledger.
func (p *Pack) SurfaceID(e Entry) string {
	if e.Product == "" {
		return e.Entry
	}
	return e.Product + "/" + e.Entry
}

// EntryBySurfaceID finds a surface by the identifier produced by SurfaceID.
func (p *Pack) EntryBySurfaceID(surfaceID string) (Entry, bool) {
	for _, e := range p.Entries {
		if p.SurfaceID(e) == surfaceID {
			return e, true
		}
	}
	return Entry{}, false
}

// FindEntryByName finds a surface by its human-readable name. The match is
// exact: two entries of different products may share a name, and the
// caller that needs a disambiguation should look the surface up by id
// (EntryByID) or by surface id (EntryBySurfaceID) instead.
//
// The first match in pack order wins, so the result is deterministic.
func (p *Pack) FindEntryByName(name string) (Entry, bool) {
	for _, e := range p.Entries {
		if e.Name == name {
			return e, true
		}
	}
	return Entry{}, false
}

// EntriesForProduct returns every entry of one product, in pack order.
//
// It is how the caller narrows the pack down before picking entries: a
// fingerprint of "h2" turns into the three h2 surfaces, and the caller does
// not have to know which product a surface id belongs to.
func (p *Pack) EntriesForProduct(product string) []Entry {
	var out []Entry
	for _, e := range p.Entries {
		if e.Product == product {
			out = append(out, e)
		}
	}
	return out
}

// GrantsFor resolves the capabilities an entry grants, scoped to one asset.
//
// A grant is declared as (cap, scope) without a scope reference; the
// reference comes from the scope the entry was evaluated against: an asset
// scope resolves to the asset id, a host scope to the host id, an origin
// scope to 0. A host grant on an asset with no resolvable host is dropped —
// the capability cannot be granted against nothing.
func (p *Pack) GrantsFor(e Entry, scope AssetScope) []CapabilityKey {
	out := make([]CapabilityKey, 0, len(e.Grants))
	for _, g := range e.Grants {
		switch g.Scope {
		case ScopeAsset:
			out = append(out, CapabilityKey{Cap: g.Cap, Scope: ScopeAsset, ScopeRef: scope.AssetID})
		case ScopeNetwork:
			out = append(out, CapabilityKey{Cap: g.Cap, Scope: ScopeNetwork, ScopeRef: scope.AssetID})
		case ScopeHost:
			if scope.HostID == 0 {
				continue
			}
			out = append(out, CapabilityKey{Cap: g.Cap, Scope: ScopeHost, ScopeRef: scope.HostID})
		case ScopeOrigin:
			out = append(out, CapabilityKey{Cap: g.Cap, Scope: ScopeOrigin, ScopeRef: 0})
		default:
			continue
		}
	}
	return out
}

// VersionRange is a parsed version interval. An empty range means
// "unconstrained".
//
// The bounds are kept verbatim and their inclusivity is tracked separately.
// Decrementing an exclusive bound ("<2.0.206" → hi = 2.0.205) looks
// equivalent but is not: it silently changes which versions the interval
// admits at the boundary, which is exactly where a version-based
// vulnerability decision is made.
type VersionRange struct {
	Lo    [3]int
	Hi    [3]int
	HasLo bool
	HasHi bool
	// loInclusive/hiInclusive distinguish ">=2.0.0" from ">2.0.0" and
	// "<=2.0.0" from "<2.0.0".
	loInclusive bool
	hiInclusive bool
}

// Contains reports whether version v falls inside the range.
func (r VersionRange) Contains(v [3]int) bool {
	if r.HasLo {
		cmp := compareVersion(v, r.Lo)
		if cmp < 0 || (cmp == 0 && !r.loInclusive) {
			return false
		}
	}
	if r.HasHi {
		cmp := compareVersion(v, r.Hi)
		if cmp > 0 || (cmp == 0 && !r.hiInclusive) {
			return false
		}
	}
	return true
}

// hiInclusive distinguishes "<2.0.0" (exclusive) from "<=2.0.0" (inclusive).

var versionRangeRe = regexp.MustCompile(`^\s*(>=|<=|>|<|=)?\s*([0-9][0-9A-Za-z.\-+]*)\s*$`)

// ParseVersionRange parses a single version interval such as ">=1.4.197" or
// "<2.0.206". A bare version means an exact match.
func ParseVersionRange(spec string) (VersionRange, bool) {
	m := versionRangeRe.FindStringSubmatch(spec)
	if m == nil {
		return VersionRange{}, false
	}
	op, ver := m[1], m[2]
	tup, ok := parseVersionTuple(ver)
	if !ok {
		return VersionRange{}, false
	}
	r := VersionRange{Lo: tup, Hi: tup}
	switch op {
	case ">=":
		r.HasLo = true
		r.loInclusive = true
	case ">":
		r.HasLo = true
		r.loInclusive = false
	case "<=":
		r.HasHi = true
		r.hiInclusive = true
	case "<":
		r.HasHi = true
		r.hiInclusive = false
	default: // "=" or empty
		r.HasLo, r.HasHi = true, true
		r.loInclusive, r.hiInclusive = true, true
	}
	return r, true
}

// ParseVersionRanges parses a list of intervals and returns them plus a flag
// telling whether every interval parsed.
func ParseVersionRanges(specs []string) ([]VersionRange, bool) {
	out := make([]VersionRange, 0, len(specs))
	all := true
	for _, s := range specs {
		r, ok := ParseVersionRange(s)
		if !ok {
			all = false
			continue
		}
		out = append(out, r)
	}
	return out, all
}

// InRanges reports whether version v falls inside any of the intervals.
func InRanges(v [3]int, ranges []VersionRange) bool {
	if len(ranges) == 0 {
		return true
	}
	for _, r := range ranges {
		if r.Contains(v) {
			return true
		}
	}
	return false
}

func parseVersionTuple(s string) ([3]int, bool) {
	var out [3]int
	parts := strings.SplitN(s, ".", 3)
	if len(parts) == 0 {
		return out, false
	}
	for i, p := range parts {
		n := 0
		digits := 0
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				break
			}
			n = n*10 + int(ch-'0')
			digits++
		}
		if digits == 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func compareVersion(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// Load reads a knowledge pack from dir. It returns an error when the
// directory does not exist or the core files are malformed; a caller that
// gets an error must behave exactly as if no pack were installed.
//
// The layout is sniffed: a pack with <product>/playbook.yaml directories is
// read as layered, anything else as the legacy playbooks/ + vulns/ layout.
// The two layouts produce a Pack whose remaining fields mean the same thing
// (Layout, Products and each Entry's SourceFile necessarily differ). A broken
// product never fails the load: it is skipped and recorded in Pack.Issues.
func Load(dir string) (*Pack, error) {
	if dir == "" {
		return nil, fmt.Errorf("surface: 空的知识包目录")
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("surface: 知识包目录不存在: %s", dir)
	}
	p := &Pack{
		Dir:                 dir,
		Capabilities:        map[string]Capability{},
		ProductCapabilities: map[string]map[string]Capability{},
		Overridden:          map[string][]string{},
		OverriddenSignals:   map[string][]string{},
	}

	p.Layout = detectLayout(dir)
	var err error
	switch p.Layout {
	case LayoutLayered:
		err = p.loadLayered(dir)
	default:
		// 嗅探回落成老布局：若根下仍有产品形状的目录，说明这可能是一个
		// 分层包（或全部产品都坏掉的分层包），要标红而不是静默加载成空包。
		p.noteLayoutIssues(dir)
		err = p.loadLegacy(dir)
	}
	if err != nil {
		return nil, err
	}
	// SkippedProducts 由 surface 统一给出（两种布局同一口径）。调用方不再
	// 自己从 Issues 里反推一份——同一个概念两处定义，迟早分家（评审 N3）。
	p.SkippedProducts = skippedProductNames(p.skippedProducts())
	return p, nil
}

type capabilityFile struct {
	Version      int          `yaml:"version"`
	Capabilities []Capability `yaml:"capabilities"`
}

func (p *Pack) loadCapabilities(path string) error {
	var f capabilityFile
	if err := readYAML(path, &f); err != nil {
		return err
	}
	for _, c := range f.Capabilities {
		if c.ID == "" {
			continue
		}
		if _, dup := p.Capabilities[c.ID]; dup {
			return fmt.Errorf("surface: 能力 id 重复: %s", c.ID)
		}
		p.Capabilities[c.ID] = c
		p.capabilityOrder = append(p.capabilityOrder, c.ID)
	}
	if len(p.Capabilities) == 0 {
		return fmt.Errorf("surface: 能力词表为空: %s", path)
	}
	return nil
}

type signalFile struct {
	Version int      `yaml:"version"`
	Techs   []Tech   `yaml:"techs"`
	Caps    []Signal `yaml:"caps"`
}

func (p *Pack) loadSignals(path string) error {
	var f signalFile
	if err := readYAML(path, &f); err != nil {
		return err
	}
	for i := range f.Techs {
		t := &f.Techs[i]
		var err error
		if t.nameRe, err = compileAll(t.NamePatterns, t.Product+".name_patterns"); err != nil {
			return err
		}
		if t.versionRe, err = compileAll(t.VersionPatterns, t.Product+".version_patterns"); err != nil {
			return err
		}
		p.Techs = append(p.Techs, *t)
	}
	for i := range f.Caps {
		s := &f.Caps[i]
		if s.Match == "" {
			return fmt.Errorf("surface: 信号规则 %s 缺少 match", s.ID)
		}
		re, err := regexp.Compile(s.Match)
		if err != nil {
			return fmt.Errorf("surface: 信号规则 %s 的 match 无法编译: %w", s.ID, err)
		}
		s.matchRe = re
		if strings.TrimSpace(s.Exclude) != "" {
			re, err := regexp.Compile(s.Exclude)
			if err != nil {
				return fmt.Errorf("surface: 信号规则 %s 的 exclude 无法编译: %w", s.ID, err)
			}
			s.excludeRe = re
		}
		p.Signals = append(p.Signals, *s)
	}
	return nil
}

func (p *Pack) loadPlaybooks(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // no playbooks: pack still usable, just no surfaces
		}
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") && !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(dir, name)
		var pb Playbook
		if err := readYAML(path, &pb); err != nil {
			return err
		}
		for i := range pb.Entries {
			e := pb.Entries[i]
			if e.Entry == "" {
				return fmt.Errorf("surface: %s 里有 entry 缺少 entry id", path)
			}
			if e.Product == "" {
				e.Product = pb.Product
			}
			e.SourceFile = name
			p.Entries = append(p.Entries, e)
		}
	}
	return nil
}

func (p *Pack) loadVulns(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		if err := p.loadVulnFile(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

// loadVulnFile appends the CVE records of one jsonl file. It is shared by the
// legacy reader (vulns/*.jsonl) and the layered reader
// (<product>/vulns.jsonl) so both layouts parse records identically.
func (p *Pack) loadVulnFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var v VulnFile
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			return fmt.Errorf("surface: %s:%d 不是合法 JSON: %w", path, i+1, err)
		}
		p.Vulns = append(p.Vulns, Vuln{
			CVE:              v.CVE,
			Product:          v.Product,
			Aliases:          v.Aliases,
			AffectedVersions: v.AffectedVersions,
			Severity:         v.Severity,
			Surface:          v.Surface,
			Summary:          v.Summary,
			Refs:             v.Refs,
			PlaybookEntry:    strings.Join(v.Entries(), ","),
		})
	}
	return nil
}

func readYAML(path string, out any) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("surface: 读取 %s 失败: %w", path, err)
	}
	if err := yaml.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("surface: 解析 %s 失败: %w", path, err)
	}
	return nil
}

func compileAll(pats []string, where string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(pats))
	for _, pat := range pats {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, fmt.Errorf("surface: %s 的正则无法编译 %q: %w", where, pat, err)
		}
		out = append(out, re)
	}
	return out, nil
}
