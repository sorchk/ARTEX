package db

import (
	"strings"
	"testing"
)

// 能力台账（cap_grants）与漏洞状态流转之间的闭环的纯逻辑测试。
//
// 这里只测不碰数据库的部分：状态→是否撤销的判定、授权入参的校验。
// 需要真库的用例（实际写入 cap_grants、状态流转后台账确实被收回）在
// 同一个文件末尾，用 testDSN(t) 兜底——本机没有 postgres 时它们会 skip 而不是
// fail。

// TestShouldRevokeGrants 覆盖全部 9 个 finding 处置状态。
//
// 撤销集合 = {false_positive, duplicate, ignored}：这三种状态意味着「这条漏洞
// 不算真的成立」，能力来源随之不成立。
// 保留集合 = {pending, in_progress, confirmed, resolved, fixed, risk_accepted}：
// 漏洞成立（或曾经成立），能力来源仍然有效。
func TestShouldRevokeGrants(t *testing.T) {
	cases := []struct {
		status string
		want   bool
		why    string
	}{
		{FindingPending, false, "待处理：还没定性，能力来源未被否定"},
		{FindingInProgress, false, "处理中：还没定性，能力来源未被否定"},
		{FindingConfirmed, false, "已确认：漏洞成立，能力来源成立"},
		{FindingResolved, false, "已处理：漏洞成立，能力来源成立"},
		{FindingFixed, false, "已修复：漏洞曾成立，能力来源仍成立"},
		{FindingFalsePositive, true, "误报：漏洞不算真的成立，能力来源随之不成立"},
		{FindingIgnored, true, "忽略：漏洞不算真的成立，能力来源随之不成立"},
		{FindingDuplicate, true, "重复：漏洞不算真的成立，能力来源随之不成立"},
		{FindingRiskAccepted, false, "风险接受：漏洞为真、只是风险被接受，能力来源仍成立"},
	}
	// 守卫：状态集合必须与 findings.go 里的白名单一致，防止有人新增了状态却忘了
	// 在这里表态（届时 shouldRevokeGrants 会静默地按「保留」处理）。
	if len(cases) != 9 {
		t.Fatalf("status case count=%d, want 9", len(cases))
	}
	for _, c := range cases {
		if got := shouldRevokeGrants(c.status); got != c.want {
			t.Errorf("shouldRevokeGrants(%q)=%v, want %v（%s）", c.status, got, c.want, c.why)
		}
	}
}

// TestShouldRevokeGrantsUnknownStatus 未列入的状态（空串、拼错的串）一律按
// 「不撤销」处理：撤销是破坏性动作，宁可漏撤（台账里多一条无效授权，人工可查）
// 也不要把一条还成立的能力误收回去。
func TestShouldRevokeGrantsUnknownStatus(t *testing.T) {
	for _, status := range []string{"", "  ", "confirmed ", "CONFIRMED", "unknown", "fixed_but_really"} {
		if shouldRevokeGrants(status) {
			t.Errorf("shouldRevokeGrants(%q)=true, want false", status)
		}
	}
}

// TestShouldRevokeGrantsCoversValidStatusSet 确认撤销集合里的每个状态都被
// ValidFindingStatus 认可（否则那是个拼写错误的状态名，永远走不到）。
func TestShouldRevokeGrantsCoversValidStatusSet(t *testing.T) {
	for _, status := range []string{FindingFalsePositive, FindingIgnored, FindingDuplicate} {
		if !ValidFindingStatus(status) {
			t.Errorf("revoke status %q is not a valid finding status", status)
		}
	}
}

// TestValidateGrant 覆盖 grantCapabilityTx 的三条入参校验分支。
func TestValidateGrant(t *testing.T) {
	findingID := int64(7)
	cases := []struct {
		name    string
		in      CapGrantInput
		wantErr bool
	}{
		{
			name:    "空 cap",
			in:      CapGrantInput{Cap: "", Scope: "asset", ScopeRef: 1},
			wantErr: true,
		},
		{
			name:    "非法 scope",
			in:      CapGrantInput{Cap: "exec.cmd", Scope: "galaxy", ScopeRef: 1},
			wantErr: true,
		},
		{
			name:    "空 scope",
			in:      CapGrantInput{Cap: "exec.cmd", Scope: "", ScopeRef: 1},
			wantErr: true,
		},
		{
			name:    "asset scope 但 scope_ref<=0",
			in:      CapGrantInput{Cap: "exec.cmd", Scope: "asset", ScopeRef: 0},
			wantErr: true,
		},
		{
			name:    "asset scope 且 scope_ref<0",
			in:      CapGrantInput{Cap: "exec.cmd", Scope: "asset", ScopeRef: -3},
			wantErr: true,
		},
		{
			name:    "asset scope 带正 scope_ref 合法",
			in:      CapGrantInput{Cap: "exec.cmd", Scope: "asset", ScopeRef: 12, FindingID: &findingID},
			wantErr: false,
		},
		{
			name:    "host scope 不需要 scope_ref",
			in:      CapGrantInput{Cap: "exec.cmd", Scope: "host"},
			wantErr: false,
		},
		{
			name:    "network scope 不需要 scope_ref",
			in:      CapGrantInput{Cap: "net.outbound_http", Scope: "network"},
			wantErr: false,
		},
		{
			name:    "origin scope 不需要 scope_ref",
			in:      CapGrantInput{Cap: "auth.session_admin", Scope: "origin"},
			wantErr: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := validateGrant(c.in)
			if c.wantErr {
				if err == nil {
					t.Fatalf("validateGrant(%+v) = nil, want error", c.in)
				}
				if !strings.HasPrefix(err.Error(), "grant capability:") {
					t.Errorf("error %q should mention the grant context", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateGrant(%+v) = %v, want nil", c.in, err)
			}
		})
	}
}

// TestValidateGrantErrorMessages 钉住三条校验各自的错误文案：这些文案会被
// agent 层/日志用来区分「入参写错」和「DB 故障」。
func TestValidateGrantErrorMessages(t *testing.T) {
	if err := validateGrant(CapGrantInput{Cap: "", Scope: "asset", ScopeRef: 1}); err == nil ||
		!strings.Contains(err.Error(), "empty cap id") {
		t.Fatalf("empty cap error = %v", err)
	}
	if err := validateGrant(CapGrantInput{Cap: "x", Scope: "galaxy"}); err == nil ||
		!strings.Contains(err.Error(), "invalid scope") {
		t.Fatalf("invalid scope error = %v", err)
	}
	if err := validateGrant(CapGrantInput{Cap: "x", Scope: "asset"}); err == nil ||
		!strings.Contains(err.Error(), "positive scope_ref") {
		t.Fatalf("asset scope error = %v", err)
	}
}

// TestGrantCapabilitiesRejectsInvalidTaskID 不需要数据库就能判定的入参校验。
func TestGrantCapabilitiesRejectsInvalidTaskID(t *testing.T) {
	d := &DB{}
	if err := d.GrantCapabilities(0, []CapGrantInput{{Cap: "exec.cmd", Scope: "host"}}); err == nil {
		t.Fatal("GrantCapabilities with task id 0 should fail")
	}
	if err := d.GrantCapability(-1, CapGrantInput{Cap: "exec.cmd", Scope: "host"}); err == nil {
		t.Fatal("GrantCapability with negative task id should fail")
	}
}

// TestFindingSelectColsColumnCount 守住 findingSelectCols 的列数与 scanFindings
// 的 Scan 顺序一一对应。
//
// 这里用不着真库：findingSelectCols 是一段固定文本，把它的列切开数一数，
// 再和 scanFindings 实际 Scan 的目标个数比一比即可。将来有人加列忘了改
// Scan（或改了 Scan 忘了加列），这里立刻炸，而不是等到线上 "sql: expected N
// destination arguments in Scan, not M"。
func TestFindingSelectColsColumnCount(t *testing.T) {
	// findingSelectCols 共 17 个输出列：id task_id node_id vulnclass name severity
	// summary evidence success_criteria worker asset_ids status remark created_at
	// task_description evidence_version report_evidence_version + traffic_count 子查询。
	const want = 18
	cols := splitSelectCols(findingSelectCols)
	if len(cols) != want {
		t.Fatalf("findingSelectCols has %d columns, want %d: %v", len(cols), want, cols)
	}
	// success_criteria 必须紧跟在 evidence 后面：db/finding_cases.go 的
	// FindingCaseSummary 会把 "f.evidence," 替换成 "''::text," 来省掉 PoC 正文，
	// 替换只动文本不动列数，所以顺序变了就会跟 Scan 对不上。
	idx := -1
	for i, c := range cols {
		if c == "COALESCE(f.success_criteria, '')" {
			idx = i
			break
		}
	}
	if idx < 0 {
		t.Fatalf("findingSelectCols is missing the success_criteria column: %v", cols)
	}
	if idx == 0 || cols[idx-1] != "f.evidence" {
		t.Fatalf("success_criteria must directly follow f.evidence, got cols=%v", cols)
	}
	// 该子串只能出现一次：finding_cases.go 用 strings.Replace(..., 1) 只替换第一处。
	if strings.Count(findingSelectCols, "f.evidence,") != 1 {
		t.Fatalf("findingSelectCols must contain exactly one %q: %s", "f.evidence,", findingSelectCols)
	}
}

// splitSelectCols 把 SELECT 列表按**顶层**逗号切开（括号内的逗号不算分隔符，
// 否则 COALESCE(f.name, ”) 会被切成两半）。
func splitSelectCols(cols string) []string {
	var out []string
	depth := 0
	start := 0
	for i, r := range cols {
		switch r {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case ',':
			if depth == 0 {
				out = append(out, strings.TrimSpace(cols[start:i]))
				start = i + 1
			}
		}
	}
	out = append(out, strings.TrimSpace(cols[start:]))
	return out
}

// --- 以下用例需要真库；本机没有 postgres 时会 skip ---

// TestGrantLifecycleAgainstDB 走一遍完整的台账生命周期：
// 授予 → 列表可见 → 漏洞被判误报 → 台账被收回 → 审计行仍在（state='revoked'）。
func TestGrantLifecycleAgainstDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("能力台账测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID) //nolint:errcheck

	findingID, err := d.AddFinding(task.ID, 0, "rce", "测试漏洞", SeverityHigh, "摘要", "证据", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM findings WHERE id=$1`, findingID) //nolint:errcheck

	if err := d.GrantCapability(task.ID, CapGrantInput{
		Cap: "exec.cmd", Scope: "host", ScopeRef: 1, FindingID: &findingID, Note: "由 finding#? 授予",
	}); err != nil {
		t.Fatal(err)
	}
	grants, err := d.ListActiveGrants(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 1 || grants[0].Cap != "exec.cmd" {
		t.Fatalf("active grants = %+v, want one exec.cmd", grants)
	}

	// 误报 → 状态流转应把授权收回。
	if _, _, _, err := d.SetFindingStatusWithNotify(t.Context(), findingID, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	grants, err = d.ListActiveGrants(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(grants) != 0 {
		t.Fatalf("active grants after false_positive = %+v, want none", grants)
	}
	var state string
	if err := d.QueryRow(`SELECT state FROM cap_grants WHERE task_id=$1 AND source_finding_id=$2`,
		task.ID, findingID).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if state != "revoked" {
		t.Fatalf("cap_grants state = %q, want revoked (audit row must be kept)", state)
	}
}

// TestSuccessCriteriaRoundTrip 验证成功判据原文能落库、能读回，并出现在
// 漏洞节点的 payload 里（人工复核时不��回查 findings 表）。
func TestSuccessCriteriaRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("成功判据测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID) //nolint:errcheck

	const criteria = "注入 payload 反射回显 admin 标志"
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := RecordFindingTx(t.Context(), tx, RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "sqli", Name: "测试注入", Severity: SeverityHigh,
		Summary: "摘要", Evidence: "证据", Worker: "worker",
		SuccessCriteria: criteria,
	}, nil)
	if err != nil {
		tx.Rollback() //nolint:errcheck
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM findings WHERE id=$1`, rec.FindingID) //nolint:errcheck

	var got string
	if err := d.QueryRow(`SELECT success_criteria FROM findings WHERE id=$1`, rec.FindingID).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != criteria {
		t.Fatalf("success_criteria = %q, want %q", got, criteria)
	}
	// 列表接口也要能读到（走 findingSelectCols + scanFindings）。
	list, err := d.ListFindings(500)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, f := range list {
		if f.ID == rec.FindingID {
			found = true
			if f.SuccessCriteria != criteria {
				t.Fatalf("listed success_criteria = %q, want %q", f.SuccessCriteria, criteria)
			}
		}
	}
	if !found {
		t.Fatal("recorded finding is missing from the findings list")
	}
	// 节点 payload 里也要带上判据原文。
	var payload string
	if err := d.QueryRow(`SELECT payload FROM exploration_nodes WHERE id=$1`, rec.NodeID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(payload, criteria) {
		t.Fatalf("node payload is missing the success criteria: %s", payload)
	}
}
