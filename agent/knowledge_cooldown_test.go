package agent

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/surface"
)

// 漏洞知识包阶段 5 块 1：利用面重排的冷却策略。
//
// 设计稿 knowledge/vuln/DESIGN-v2.md §2.6「重试」要求：
//
//	「surface 测败后进入冷却（默认 3 轮），且仅当『能力集哈希或版本证据
//	  发生变化』时才允许重排，避免无变化重复消耗。」
//
// 真机 A/B 演示暴露的缺陷就是这一条没落地：意图 46（exhausted）之后下一轮
// 又建出 53（同名 designer_xxe），意图 61（done）之后又建出 68（同名）——
// 失败利用面被反复重排。这组测试把冷却口径钉死。
//
// 判定顺序（与 planArmedIntentsWithPolicy 一致）：
//
//  1. 在飞（open/running）同 (surface, asset) → 跳过；
//  2. 有已完成的尝试（done/blocked/exhausted）时：
//     a. 冷却未满 → 跳过（硬门槛，指纹变了也一样）；
//     b. 冷却已满但指纹没变 → 跳过；
//     c. 冷却已满且指纹变了 → 允许重排。
//  3. 老意图（Round=0 或 Fingerprint=""）不阻止重排。

// cooldownPolicy builds the policy used by most tests: the current round, a
// fingerprint and the 3-round cooldown of the design doc.
func cooldownPolicy(nowRound int, fingerprint string) surfaceSchedulingPolicy {
	return surfaceSchedulingPolicy{
		NowRound:       nowRound,
		Fingerprint:    fingerprint,
		CooldownRounds: surfaceRetryCooldownRounds,
	}
}

// TestRetryAllowedDuringCooldown is case 1: the attempt was made two rounds
// ago and the cooldown is three rounds, so the surface is still cooling down
// and must not be scheduled again.
func TestRetryAllowedDuringCooldown(t *testing.T) {
	attempt := existingIntent{
		SurfaceID:   "h2/entry_a",
		AssetID:     1,
		State:       "exhausted",
		Round:       5,
		Fingerprint: "fp-old",
		ID:          46,
	}
	// NowRound 7 - attempt.Round 5 = 2 < 3 → still cooling down.
	pol := cooldownPolicy(7, "fp-old")
	if retryAllowed(attempt, pol) {
		t.Fatalf("a surface inside the cooldown window must not be retried (round diff %d)", 7-5)
	}
}

// TestRetryBlockedWhenFingerprintUnchanged is case 2: the cooldown has
// expired but the capability set and the version evidence did not change, so
// re-running the same probe teaches nothing.
func TestRetryBlockedWhenFingerprintUnchanged(t *testing.T) {
	attempt := existingIntent{
		SurfaceID:   "h2/entry_a",
		AssetID:     1,
		State:       "done",
		Round:       5,
		Fingerprint: "fp-same",
		ID:          61,
	}
	// NowRound 9 - attempt.Round 5 = 4 >= 3 → cooldown expired.
	// But the fingerprint is unchanged → still no retry.
	pol := cooldownPolicy(9, "fp-same")
	if retryAllowed(attempt, pol) {
		t.Fatalf("a surface whose fingerprint did not change must not be retried after the cooldown")
	}
}

// TestRetryAllowedAfterCooldownWithNewFingerprint is case 3: the cooldown has
// expired AND the fingerprint changed, so the surface may be scheduled again.
func TestRetryAllowedAfterCooldownWithNewFingerprint(t *testing.T) {
	attempt := existingIntent{
		SurfaceID:   "h2/entry_a",
		AssetID:     1,
		State:       "exhausted",
		Round:       5,
		Fingerprint: "fp-old",
		ID:          46,
	}
	pol := cooldownPolicy(9, "fp-new")
	if !retryAllowed(attempt, pol) {
		t.Fatalf("a surface must be retried once the cooldown expired and the fingerprint changed")
	}
}

// TestCooldownIsAHardGate is case 4: the fingerprint changed, but the
// cooldown has not expired. The cooldown wins — the surface is not
// re-queued yet.
func TestCooldownIsAHardGate(t *testing.T) {
	attempt := existingIntent{
		SurfaceID:   "h2/entry_a",
		AssetID:     1,
		State:       "exhausted",
		Round:       8,
		Fingerprint: "fp-old",
		ID:          46,
	}
	// NowRound 9 - attempt.Round 8 = 1 < 3 → still cooling down, even
	// though the fingerprint changed.
	pol := cooldownPolicy(9, "fp-new")
	if retryAllowed(attempt, pol) {
		t.Fatalf("the cooldown must be a hard gate: a changed fingerprint must not shorten it")
	}
}

// TestPlanArmedIntentsWithPolicyCooldownBlocksReschedule is the end-to-end
// version of cases 1-4: the scheduler must not re-queue a surface whose
// attempt is still cooling down, and must re-queue it once the cooldown
// expired and the fingerprint changed.
func TestPlanArmedIntentsWithPolicyCooldownBlocksReschedule(t *testing.T) {
	cands := []surface.Candidate{testCandidate("h2", "entry_a", 1)}
	existing := []existingIntent{{
		SurfaceID:   "h2/entry_a",
		AssetID:     1,
		State:       "exhausted",
		Round:       5,
		Fingerprint: "fp-old",
		ID:          46,
	}}

	// Inside the cooldown → nothing scheduled.
	planned := planArmedIntentsWithPolicy(existing, cands, entrySurfaceID, cooldownPolicy(6, "fp-new"))
	if len(planned) != 0 {
		t.Fatalf("a surface inside the cooldown must not be re-queued, got %+v", planned)
	}

	// Cooldown expired but fingerprint unchanged → nothing scheduled.
	planned = planArmedIntentsWithPolicy(existing, cands, entrySurfaceID, cooldownPolicy(9, "fp-old"))
	if len(planned) != 0 {
		t.Fatalf("a surface with an unchanged fingerprint must not be re-queued, got %+v", planned)
	}

	// Cooldown expired and fingerprint changed → re-queued.
	planned = planArmedIntentsWithPolicy(existing, cands, entrySurfaceID, cooldownPolicy(9, "fp-new"))
	if len(planned) != 1 {
		t.Fatalf("a surface must be re-queued after the cooldown with a changed fingerprint, got %d", len(planned))
	}
	if planned[0].SurfaceID != "h2/entry_a" {
		t.Fatalf("wrong surface re-queued: %q", planned[0].SurfaceID)
	}
}

// TestPlanArmedIntentsWithPolicyInflightStillBlocks is case 5: an open or
// running intent blocks the surface regardless of the policy. This is the
// regression guard for the original de-duplication.
func TestPlanArmedIntentsWithPolicyInflightStillBlocks(t *testing.T) {
	cands := []surface.Candidate{
		testCandidate("h2", "entry_a", 1),
		testCandidate("h2", "entry_b", 1),
	}
	existing := []existingIntent{
		{SurfaceID: "h2/entry_a", AssetID: 1, State: "open", Round: 1, Fingerprint: "fp", ID: 10},
		{SurfaceID: "h2/entry_b", AssetID: 1, State: "running", Round: 1, Fingerprint: "fp", ID: 11},
	}
	// A generous policy (no cooldown, no fingerprint) must not resurrect a
	// surface that is still in flight.
	planned := planArmedIntentsWithPolicy(existing, cands, entrySurfaceID, surfaceSchedulingPolicy{})
	if len(planned) != 0 {
		t.Fatalf("in-flight intents must block the surface, got %+v", planned)
	}
}

// TestPlanArmedIntentsWithPolicyLegacyIntentDoesNotBlock is case 6: an
// intent created before the retry policy existed carries neither a round nor
// a fingerprint. The scheduler cannot prove that nothing changed, so it
// takes the permissive direction and allows the re-schedule.
func TestPlanArmedIntentsWithPolicyLegacyIntentDoesNotBlock(t *testing.T) {
	cands := []surface.Candidate{testCandidate("h2", "entry_a", 1)}
	cases := []struct {
		name    string
		attempt existingIntent
	}{
		{"no round, no fingerprint", existingIntent{SurfaceID: "h2/entry_a", AssetID: 1, State: "done", ID: 1}},
		{"round but no fingerprint", existingIntent{SurfaceID: "h2/entry_a", AssetID: 1, State: "done", Round: 5, ID: 1}},
		{"fingerprint but no round", existingIntent{SurfaceID: "h2/entry_a", AssetID: 1, State: "done", Fingerprint: "fp", ID: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			planned := planArmedIntentsWithPolicy([]existingIntent{tc.attempt}, cands, entrySurfaceID, cooldownPolicy(6, "fp"))
			if len(planned) != 1 {
				t.Fatalf("a legacy intent must not block the re-schedule, got %d planned", len(planned))
			}
		})
	}
}

// TestPlanArmedIntentsWithPolicyUsesLatestAttempt is case 7: when several
// attempts exist for the same (surface, asset), the one with the highest
// round decides — and within the same round the newest node id decides.
//
// The scenario is the real one: intent 46 was made in round 5, intent 53 in
// round 9 (a rebuild that happened before this fix). The latest attempt is
// the one in round 9, so it is the one the cooldown is counted from.
func TestPlanArmedIntentsWithPolicyUsesLatestAttempt(t *testing.T) {
	cands := []surface.Candidate{testCandidate("h2", "entry_a", 1)}
	existing := []existingIntent{
		{SurfaceID: "h2/entry_a", AssetID: 1, State: "exhausted", Round: 5, Fingerprint: "fp-old", ID: 46},
		{SurfaceID: "h2/entry_a", AssetID: 1, State: "exhausted", Round: 9, Fingerprint: "fp-old", ID: 53},
	}
	// NowRound 10 - latest attempt round 9 = 1 < 3 → the latest attempt is
	// still cooling down, so nothing is scheduled even though the older
	// attempt (round 5) would be out of cooldown.
	planned := planArmedIntentsWithPolicy(existing, cands, entrySurfaceID, cooldownPolicy(10, "fp-new"))
	if len(planned) != 0 {
		t.Fatalf("the latest attempt must decide the cooldown, got %+v", planned)
	}

	// Same round, different ids: the bigger id wins.
	sameRound := []existingIntent{
		{SurfaceID: "h2/entry_a", AssetID: 1, State: "done", Round: 5, Fingerprint: "fp-old", ID: 46},
		{SurfaceID: "h2/entry_a", AssetID: 1, State: "done", Round: 5, Fingerprint: "fp-new", ID: 68},
	}
	// The newest attempt (id 68) carries "fp-new" — the same fingerprint as
	// the current picture → the surface is NOT retried. If the older attempt
	// (id 46, "fp-old") had been used, it would have been retried.
	planned = planArmedIntentsWithPolicy(sameRound, cands, entrySurfaceID, cooldownPolicy(9, "fp-new"))
	if len(planned) != 0 {
		t.Fatalf("the newest attempt of a round must decide, got %+v", planned)
	}
}

// TestPlanArmedIntentsWithPolicyStoppedAndDeletedDoNotCount checks that a
// cancelled ("stopped") or removed ("deleted") intent is not an attempt:
// nothing was learned from it, so it must not cool the surface down.
func TestPlanArmedIntentsWithPolicyStoppedAndDeletedDoNotCount(t *testing.T) {
	cands := []surface.Candidate{testCandidate("h2", "entry_a", 1)}
	for _, state := range []string{"stopped", "deleted"} {
		existing := []existingIntent{{
			SurfaceID:   "h2/entry_a",
			AssetID:     1,
			State:       state,
			Round:       9,
			Fingerprint: "fp-old",
			ID:          70,
		}}
		planned := planArmedIntentsWithPolicy(existing, cands, entrySurfaceID, cooldownPolicy(10, "fp-new"))
		if len(planned) != 1 {
			t.Fatalf("state %q is not an attempt and must not block the re-schedule, got %d planned", state, len(planned))
		}
	}
}

// TestCompletedAttemptState pins which states count as a finished attempt.
func TestCompletedAttemptState(t *testing.T) {
	for _, s := range []string{"done", "blocked", "exhausted"} {
		if !completedAttemptState(s) {
			t.Fatalf("state %q must count as a completed attempt", s)
		}
	}
	for _, s := range []string{"open", "running", "stopped", "deleted", "paused", ""} {
		if completedAttemptState(s) {
			t.Fatalf("state %q must not count as a completed attempt", s)
		}
	}
}

// TestPlanArmedIntentsWithPolicyKeepsLegacyBehaviour makes sure the
// policy-aware variant without a policy behaves exactly like the old
// planArmedIntentsWith: a finished attempt may be queued again.
func TestPlanArmedIntentsWithPolicyKeepsLegacyBehaviour(t *testing.T) {
	cands := []surface.Candidate{testCandidate("h2", "entry_a", 1)}
	existing := []existingIntent{{SurfaceID: "h2/entry_a", AssetID: 1, State: "done"}}
	planned := planArmedIntentsWith(existing, cands, entrySurfaceID)
	if len(planned) != 1 {
		t.Fatalf("without a policy a finished surface may be queued again, got %d planned", len(planned))
	}
}

// ---------------------------------------------------------------------------
// 指纹
// ---------------------------------------------------------------------------

// fingerprintFixture builds an evaluation result with two capabilities and
// one version evidence row.
func fingerprintFixture() *surface.EvalResult {
	caps := surface.NewCapSet()
	caps.Add(surface.CapabilityKey{Cap: "db.query_read", Scope: "asset", ScopeRef: 1})
	caps.Add(surface.CapabilityKey{Cap: "net.dns_control", Scope: "origin", ScopeRef: 0})
	return &surface.EvalResult{
		Caps: caps,
		Versions: map[string][]surface.VersionEvidence{
			"h2": {{
				Product:    "h2",
				Version:    "1.4.100",
				RawQuote:   "响应头 Server: H2/1.4.100",
				SourceFact: 42,
				Confidence: "observed",
			}},
		},
	}
}

// TestKnowledgeFingerprintIsStable checks the fingerprint of the same
// picture is always the same value — the scheduler compares two fingerprints
// across rounds, so a drifting digest would break the retry policy.
func TestKnowledgeFingerprintIsStable(t *testing.T) {
	a := knowledgeFingerprint(fingerprintFixture())
	b := knowledgeFingerprint(fingerprintFixture())
	if a == "" {
		t.Fatalf("the fingerprint must not be empty")
	}
	if a != b {
		t.Fatalf("the fingerprint must be stable: %q vs %q", a, b)
	}
}

// TestKnowledgeFingerprintChangesWithCapability checks that one extra
// capability changes the fingerprint — a new capability may unblock a
// surface, so the surface may be retried.
func TestKnowledgeFingerprintChangesWithCapability(t *testing.T) {
	base := knowledgeFingerprint(fingerprintFixture())

	res := fingerprintFixture()
	res.Caps.Add(surface.CapabilityKey{Cap: "web.file_upload", Scope: "asset", ScopeRef: 1})
	if got := knowledgeFingerprint(res); got == base {
		t.Fatalf("adding a capability must change the fingerprint")
	}
}

// TestKnowledgeFingerprintChangesWithVersion checks that one changed
// version number changes the fingerprint — a confirmed version may move a
// surface into range.
func TestKnowledgeFingerprintChangesWithVersion(t *testing.T) {
	base := knowledgeFingerprint(fingerprintFixture())

	res := fingerprintFixture()
	res.Versions["h2"][0].Version = "1.4.197"
	if got := knowledgeFingerprint(res); got == base {
		t.Fatalf("changing a version must change the fingerprint")
	}
}

// TestKnowledgeFingerprintChangesWithCapabilityRemoval checks that losing a
// capability changes the fingerprint too.
func TestKnowledgeFingerprintChangesWithCapabilityRemoval(t *testing.T) {
	base := knowledgeFingerprint(fingerprintFixture())

	res := fingerprintFixture()
	res.Caps.Remove(surface.CapabilityKey{Cap: "db.query_read", Scope: "asset", ScopeRef: 1})
	if got := knowledgeFingerprint(res); got == base {
		t.Fatalf("removing a capability must change the fingerprint")
	}
}

// TestKnowledgeFingerprintIgnoresMapOrder checks that the digest does not
// depend on the (random) Go map iteration order of the version evidence.
func TestKnowledgeFingerprintIgnoresMapOrder(t *testing.T) {
	res := fingerprintFixture()
	res.Versions["h2-console"] = []surface.VersionEvidence{{
		Product:    "h2-console",
		Version:    "2.0",
		RawQuote:   "console 2.0",
		SourceFact: 43,
		Confidence: "observed",
	}}
	first := knowledgeFingerprint(res)
	for i := 0; i < 20; i++ {
		if got := knowledgeFingerprint(res); got != first {
			t.Fatalf("the fingerprint must not depend on the map order: %q vs %q", first, got)
		}
	}
}

// TestKnowledgeFingerprintNilResult checks the degenerate input: a nil
// result yields the empty string, which the scheduler reads as "unknown" and
// therefore never blocks a retry.
func TestKnowledgeFingerprintNilResult(t *testing.T) {
	if got := knowledgeFingerprint(nil); got != "" {
		t.Fatalf("a nil result must yield the empty fingerprint, got %q", got)
	}
}

// ---------------------------------------------------------------------------
// payload
// ---------------------------------------------------------------------------

// TestArmedPayloadCarriesRoundAndFingerprint is the round-trip contract:
// the scheduler has to read the round and the fingerprint back from the
// payload of the intent it created, so both keys must be written.
func TestArmedPayloadCarriesRoundAndFingerprint(t *testing.T) {
	c := testCandidate("h2", "entry_a", 1)
	pol := surfaceSchedulingPolicy{NowRound: 7, Fingerprint: "fp-abc", CooldownRounds: surfaceRetryCooldownRounds}
	payload := armedPayload(c, "h2/entry_a", "why", pol)

	round, ok := payload["surface_round"]
	if !ok {
		t.Fatalf("the payload must carry surface_round: %v", payload)
	}
	if got := payloadInt(map[string]any{"surface_round": round}, "surface_round"); got != 7 {
		t.Fatalf("surface_round must be the policy round, got %d", got)
	}
	fp, ok := payload["cap_fingerprint"]
	if !ok {
		t.Fatalf("the payload must carry cap_fingerprint: %v", payload)
	}
	if s, _ := fp.(string); s != "fp-abc" {
		t.Fatalf("cap_fingerprint must be the policy fingerprint, got %v", fp)
	}
}

// TestArmedPayloadRoundTripThroughJSON covers the real path: the payload is
// stored as JSON and read back with json.Unmarshal, so the round has to
// survive as a number and the fingerprint as a string.
func TestArmedPayloadRoundTripThroughJSON(t *testing.T) {
	c := testCandidate("h2", "entry_a", 1)
	pol := surfaceSchedulingPolicy{NowRound: 7, Fingerprint: "fp-abc"}
	payload := armedPayload(c, "h2/entry_a", "why", pol)

	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("the payload must be JSON-serialisable: %v", err)
	}
	var back map[string]any
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("the payload must round-trip: %v", err)
	}
	if got := payloadInt(back, "surface_round"); got != 7 {
		t.Fatalf("surface_round must survive the JSON round-trip, got %d", got)
	}
	if got := payloadString(back, "cap_fingerprint"); got != "fp-abc" {
		t.Fatalf("cap_fingerprint must survive the JSON round-trip, got %q", got)
	}
}
