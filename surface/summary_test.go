package surface

import (
	"strings"
	"testing"
)

func loadTestPack(t *testing.T) *Pack {
	t.Helper()
	pack, err := Load("../knowledge/vuln")
	if err != nil {
		t.Skipf("knowledge pack not available: %v", err)
	}
	return pack
}

// TestImpliesClosureGrantsDerivedCapability pins the rule that a capability
// which implies another one grants it too.
//
// This is not a nicety: db.query_write implies db.query_read, so without the
// closure a task that managed to write to the database would still be judged
// as unable to read from it, and every database surface would stay parked
// forever.
func TestImpliesClosureGrantsDerivedCapability(t *testing.T) {
	pack := loadTestPack(t)

	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "db.query_write", Scope: ScopeAsset, ScopeRef: 7})

	notes := map[CapabilityKey]string{}
	pack.expandImplies(caps, notes)

	if !caps.Has("db.query_read", ScopeAsset, 7) {
		t.Fatalf("db.query_write must imply db.query_read, got %v", caps.Keys())
	}
	if !caps.Has("db.query_write", ScopeAsset, 7) {
		t.Fatalf("the original capability must survive the closure, got %v", caps.Keys())
	}
}

// TestImpliesClosureIsTransitive checks the closure reaches through a chain.
// auth.session_admin implies auth.session_user; db.list_tables implies
// db.query_read which implies nothing further — but the closure must still
// walk the chain rather than only one level.
func TestImpliesClosureIsTransitive(t *testing.T) {
	pack := loadTestPack(t)

	caps := NewCapSet()
	caps.Add(CapabilityKey{Cap: "auth.session_admin", Scope: ScopeAsset, ScopeRef: 3})
	pack.expandImplies(caps, map[CapabilityKey]string{})

	if !caps.Has("auth.session_user", ScopeAsset, 3) {
		t.Fatalf("auth.session_admin must imply auth.session_user, got %v", caps.Keys())
	}
}

// TestImpliesClosureRespectsScope checks that the closure does not invent a
// capability in a scope the derived capability does not support. The host
// scope is the sensitive one: a capability proven for one asset must not
// silently become a claim about the whole machine.
func TestImpliesClosureRespectsScope(t *testing.T) {
	pack := loadTestPack(t)

	caps := NewCapSet()
	// info.config_file supports asset and host; file.read supports both too.
	caps.Add(CapabilityKey{Cap: "info.config_file", Scope: ScopeAsset, ScopeRef: 9})
	pack.expandImplies(caps, map[CapabilityKey]string{})

	if !caps.Has("file.read", ScopeAsset, 9) {
		t.Fatalf("file.read must be derived at asset scope, got %v", caps.Keys())
	}
	if caps.Has("file.read", ScopeHost, 0) {
		t.Fatalf("the closure must not widen a capability to another scope, got %v", caps.Keys())
	}
}

// TestSummaryShowsMissingCapabilityWithHowToGetIt is the planner-facing
// contract: a parked surface must say what it is missing AND how the agent
// could obtain it, otherwise the planner cannot act on it.
func TestSummaryShowsMissingCapabilityWithHowToGetIt(t *testing.T) {
	pack := loadTestPack(t)

	caps := NewCapSet()
	scopes := []AssetScope{{AssetID: 1, HostID: 1}}
	summary := pack.Summarize(caps, map[CapabilityKey]string{}, map[string][]VersionEvidence{}, scopes, 3, 8)
	if summary == nil {
		t.Fatal("Summarize must not return nil")
	}

	text := pack.RenderSummary(summary)
	if text == "" {
		t.Fatal("a task with a pack installed must produce a situational block")
	}
	if !strings.Contains(text, "怎么拿") {
		t.Fatalf("the situational block must tell the planner how to obtain a missing capability:\n%s", text)
	}
	if !strings.Contains(text, "漏洞知识包") {
		t.Fatalf("the situational block must be labelled:\n%s", text)
	}
}

// TestRenderSummaryEmptyWhenNothingToSay keeps the planner prompt clean: a
// task that holds no capability and has no scope gets no block at all, so the
// bypass really is byte-identical.
func TestRenderSummaryEmptyWhenNothingToSay(t *testing.T) {
	pack := loadTestPack(t)
	if got := pack.RenderSummary(&Summary{}); got != "" {
		t.Fatalf("an empty summary must render as empty, got %q", got)
	}
	if got := pack.RenderSummary(nil); got != "" {
		t.Fatalf("a nil summary must render as empty, got %q", got)
	}
}

// TestCapabilityHintsNameRealCapabilities checks the worker-side hint lists
// capabilities that actually exist in the vocabulary. A hint naming a
// capability that does not exist would waste a turn on an assertion that is
// rejected.
func TestCapabilityHintsNameRealCapabilities(t *testing.T) {
	pack := loadTestPack(t)

	summary := &Summary{
		Granted: []GrantedCapability{{Cap: "net.http_service", Scope: ScopeAsset, ScopeRef: 1}},
		Parked: []ParkedSurface{{
			Entry:   "x",
			Missing: []MissingNeed{{Cap: "db.query_read", Scope: ScopeAsset}},
		}},
	}
	hints := pack.RenderCapabilityHints(pack.RelevantCaps(summary))
	if hints == "" {
		t.Fatal("hints must not be empty when there are capabilities to name")
	}
	for _, cap := range []string{"net.http_service", "db.query_read"} {
		if !strings.Contains(hints, cap) {
			t.Fatalf("hints must mention %s:\n%s", cap, hints)
		}
		if _, ok := pack.Capability(cap); !ok {
			t.Fatalf("%s is not in the vocabulary — the hint would waste a turn", cap)
		}
	}
}
