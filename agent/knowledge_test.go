package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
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

// knowledgeSigWriteFile 写一个文件（含父目录）。
func knowledgeSigWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("创建目录 %s 失败: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatalf("写文件 %s 失败: %v", path, err)
	}
}

// TestKnowledgeFileSignatureIgnoresDrafts 守住签名的口径：草稿区（"." 开头
// 的目录，如 .drafts/）不是知识包内容，它的变化不得触发知识包重载。
//
// 这条规则是 Task 12 写回产品目录的前提：PUT 写回前会把原产品目录挪进
// .drafts/<product>.bak.<ts>/，若签名把它算进去，每写一次就要多一次重载。
func TestKnowledgeFileSignatureIgnoresDrafts(t *testing.T) {
	dir := t.TempDir()
	knowledgeSigWriteFile(t, filepath.Join(dir, "alpha", "playbook.yaml"), "product: alpha\n")
	knowledgeSigWriteFile(t, filepath.Join(dir, ".drafts", "beta", "playbook.yaml"), "product: beta\n")

	base := knowledgeFileSignature(dir)
	if base == "" {
		t.Fatalf("签名不该是空串")
	}

	// 草稿区里的文件改了：签名不能变。
	knowledgeSigWriteFile(t, filepath.Join(dir, ".drafts", "beta", "playbook.yaml"), "product: beta\n# 改过了\n")
	if got := knowledgeFileSignature(dir); got != base {
		t.Errorf("改了 .drafts 里的文件后签名变了: %s → %s", base, got)
	}

	// 草稿区里多出一个产品目录：签名也不能变。
	knowledgeSigWriteFile(t, filepath.Join(dir, ".drafts", "gamma", "playbook.yaml"), "product: gamma\n")
	if got := knowledgeFileSignature(dir); got != base {
		t.Errorf("在 .drafts 里新增产品目录后签名变了: %s → %s", base, got)
	}

	// 基线内容变了：签名必须变，否则改了包也不重载。
	knowledgeSigWriteFile(t, filepath.Join(dir, "alpha", "playbook.yaml"), "product: alpha\n# 改过了\n")
	if got := knowledgeFileSignature(dir); got == base {
		t.Errorf("改了基线文件后签名没变，重载不会发生")
	}
}

// TestKnowledgeCacheGenerationIncrements 守住缓存失效的可观测性：失效必须
// 真的发生（计数自增），而不是被删掉之后测试仍然全绿。
//
// 背景（Task 12 评审 Important-4）：失效的可见效果只是「下一轮重算一遍、结果
// 一样」，没有任何可断言的副作用，所以把 server 侧的 InvalidateKnowledgeCache()
// 调用删掉时知识包测试全绿——零覆盖。这个计数器把失效变成事实。
func TestKnowledgeCacheGenerationIncrements(t *testing.T) {
	before := KnowledgeCacheGeneration()
	InvalidateKnowledgeCache()
	after := KnowledgeCacheGeneration()
	if after != before+1 {
		t.Fatalf("InvalidateKnowledgeCache 之后计数 = %d, want %d", after, before+1)
	}
	// 内部入口是真正的失效动作，同样要计数（导出入口只是转调它）。
	invalidateKnowledgeCache()
	if got := KnowledgeCacheGeneration(); got != after+1 {
		t.Fatalf("invalidateKnowledgeCache 之后计数 = %d, want %d", got, after+1)
	}
}
