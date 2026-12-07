package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/surface"
)

// The knowledge pack is an enhancement with a bypass switch. The whole design
// rests on one property: with the switch off, the agent behaves exactly as it
// did before the pack existed. These tests pin that property down.

// TestRecordFactSchemaUnchangedWhenKnowledgeOff is the bypass guarantee at
// the prompt level: with the switch off the record_fact schema must not even
// mention assertions, so the model's input is byte-identical to a build
// without the knowledge pack.
func TestRecordFactSchemaUnchangedWhenKnowledgeOff(t *testing.T) {
	off := NewToolSet(nil, "planner")
	off.SetKnowledgeEnabled(false)
	on := NewToolSet(nil, "planner")
	on.SetKnowledgeEnabled(true)

	offSchema := off.recordFact().InputSchema()
	onSchema := on.recordFact().InputSchema()

	if _, ok := offSchema["assertions"]; ok {
		t.Fatalf("record_fact schema must not expose assertions when the knowledge pack is off")
	}
	if _, ok := onSchema["assertions"]; !ok {
		t.Fatalf("record_fact schema must expose assertions when the knowledge pack is on")
	}

	// Every other key must be identical — the switch adds exactly one field
	// and changes nothing else.
	if len(offSchema) != len(onSchema)-1 {
		t.Fatalf("knowledge switch changed more than the assertions field: off=%d on=%d", len(offSchema), len(onSchema))
	}
	for k, v := range offSchema {
		other, ok := onSchema[k]
		if !ok {
			t.Fatalf("knowledge switch removed schema key %q", k)
		}
		a, _ := json.Marshal(v)
		b, _ := json.Marshal(other)
		if string(a) != string(b) {
			t.Fatalf("knowledge switch changed schema key %q: off=%s on=%s", k, a, b)
		}
	}
}

// TestKnowledgeDisabledIsTheZeroValue guards the default. Every ToolSet that
// was built before the feature existed has the zero value, and the zero value
// must mean "off" — matching the database default (false).
func TestKnowledgeDisabledIsTheZeroValue(t *testing.T) {
	ts := NewToolSet(nil, "worker")
	if ts.KnowledgeEnabled() {
		t.Fatalf("a ToolSet built without SetKnowledgeEnabled must default to knowledge disabled")
	}
}

// TestAssertionPayloadDroppedWhenKnowledgeOff checks the write path, not just
// the schema: even if a model invents an assertions field, it must not reach
// the stored fact while the switch is off. Otherwise a task could silently
// accumulate capability claims it never asked for.
func TestAssertionPayloadDroppedWhenKnowledgeOff(t *testing.T) {
	payload := buildFactPayload(map[string]any{
		"summary":    "目标站点为 SpringBlade 3.7.1",
		"detail":     "响应头含 X-Powered-By: SpringBlade",
		"evidence":   "curl -I http://target/ | grep -i blade",
		"confidence": "observed",
	}, false)
	if _, ok := payload["assertions"]; ok {
		t.Fatalf("assertions must not be stored when the knowledge pack is off: %v", payload)
	}

	payload = buildFactPayload(map[string]any{
		"summary":    "目标站点为 SpringBlade 3.7.1",
		"detail":     "响应头含 X-Powered-By: SpringBlade",
		"evidence":   "curl -I http://target/ | grep -i blade",
		"confidence": "observed",
		"assertions": []any{
			map[string]any{
				"cap_id":         "net.http_service",
				"evidence_quote": "X-Powered-By: SpringBlade",
				"polarity":       "positive",
			},
		},
	}, true)
	claims, ok := payload["assertions"].([]map[string]any)
	if !ok || len(claims) != 1 {
		t.Fatalf("assertions must be stored when the knowledge pack is on: %v", payload)
	}
	if claims[0]["cap_id"] != "net.http_service" {
		t.Fatalf("unexpected assertion payload: %v", claims[0])
	}
}

// TestConfidenceWhitelistDowngradesUnknownValues keeps a model from inventing
// a confidence level that outranks observation. Only observed and inferred are
// stored; anything else (including "verified") becomes inferred.
func TestConfidenceWhitelistDowngradesUnknownValues(t *testing.T) {
	cases := map[string]string{
		"observed":  "observed",
		"OBSERVED":  "observed",
		" inferred": "inferred",
		"verified":  "inferred",
		"confirmed": "inferred",
		"":          "",
	}
	for in, want := range cases {
		payload := buildFactPayload(map[string]any{
			"summary":    "x",
			"confidence": in,
		}, true)
		got, _ := payload["confidence"].(string)
		if got != want {
			t.Fatalf("confidence %q stored as %q, want %q", in, got, want)
		}
	}
}

// TestAssertionRequiresQuoteInFact is the anti-hallucination check. A claim
// whose quote does not appear in the fact is not a claim; the surface layer
// rejects it, and the test asserts that the rejection actually happens.
func TestAssertionRequiresQuoteInFact(t *testing.T) {
	pack, err := surface.Load("../knowledge/vuln")
	if err != nil {
		t.Skipf("knowledge pack not available: %v", err)
	}
	f := surface.Fact{
		ID:         1,
		Summary:    "管理后台可访问",
		Detail:     "GET /blade-auth/oauth/token 返回 200 与管理员 token",
		Evidence:   "curl -i /blade-auth/oauth/token",
		Confidence: "observed",
	}

	good := surface.Assertion{CapID: "auth.session_admin", Scope: "asset", EvidenceQuote: "返回 200 与管理员 token"}
	if err := pack.ValidateAssertion(f, good); err != nil {
		t.Fatalf("a quote that really is in the fact must be accepted: %v", err)
	}

	bad := surface.Assertion{CapID: "auth.session_admin", Scope: "asset", EvidenceQuote: "我成功提权到 root"}
	if err := pack.ValidateAssertion(f, bad); err == nil {
		t.Fatalf("a quote that is not in the fact must be rejected")
	}

	unknown := surface.Assertion{CapID: "not.a.capability", Scope: "asset", EvidenceQuote: "返回 200 与管理员 token"}
	if err := pack.ValidateAssertion(f, unknown); err == nil {
		t.Fatalf("a capability outside the vocabulary must be rejected")
	}
}
