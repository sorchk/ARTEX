package db

import (
	"context"
	"database/sql"
	"fmt"
)

// 能力台账的写入原语（grants 授予闭环的持久化底座）。
//
// 设计见 knowledge/vuln/DESIGN-v2.md §2.3 / §2.4。
//
// 关键约束：grants 只能由代码写入，模型不能声明"我拿到了某能力"。
// 模型要获得能力，必须先产出一条被代码判定为成立的 finding。

// validateGrant 检查一条授权请求的入参是否合法。它是纯函数（不碰 DB），
// 抽出来是为了让"哪些入参非法"这件事可以被单测直接覆盖，而不是只能靠真库。
//
// 语义与 grantCapabilityTx 的历史校验逐字一致：cap 不能为空；scope 必须是
// asset/host/network/origin（cap_grants.scope 上还有同样的 CHECK 约束兜底）；
// asset 作用域必须带一个正的 scope_ref（指向 assets.id），否则这条授权指代
// 不了任何具体资产，写进台账只是一条无法解释的记录。
func validateGrant(in CapGrantInput) error {
	if in.Cap == "" {
		return fmt.Errorf("grant capability: empty cap id")
	}
	switch in.Scope {
	case "asset", "host", "network", "origin":
	default:
		return fmt.Errorf("grant capability: invalid scope %q", in.Scope)
	}
	if in.Scope == "asset" && in.ScopeRef <= 0 {
		return fmt.Errorf("grant capability: asset scope requires a positive scope_ref")
	}
	return nil
}

// shouldRevokeGrants 判断某个 finding 处置状态是否要让这个漏洞带来的能力授权
// 失效（收回台账）。
//
// 撤销集合 = {false_positive, duplicate, ignored}：这三种状态的共同点是
// 「这条漏洞不算真的成立」——误报、重复、忽略。既然漏洞本身不成立，它当初
// 证明出来的能力来源也不成立，留着授权等于让 agent 拿着一条不成立的证据继续
// 往下打（例如凭一个误报的越权去提权）。
//
// 保留集合 = {pending, in_progress, confirmed, resolved, fixed, risk_accepted}：
// 这些状态里漏洞仍然（或曾经）成立，能力来源继续有效。特别注意 risk_accepted
// ——它的含义是「漏洞为真、只是风险被接受」，能力照样是真实拿到过的，撤销它
// 会让复测结论反过来否定一次真实的观测。
//
// 与 knowledge/vuln/DESIGN-v2.md §2.3 的差异：设计稿把 risk_accepted 与上面
// 三个状态并列在同一侧（不授予、已授予则撤销）。本实现按任务约定把
// risk_accepted 留在保留集合（漏洞为真 → 能力来源成立）。两者不一致，需要
// 上游拍板后统一；改动只涉及本函数。
func shouldRevokeGrants(status string) bool {
	switch status {
	case FindingFalsePositive, FindingDuplicate, FindingIgnored:
		return true
	}
	return false
}

// grantCapabilityTx upserts one grant inside an existing transaction.
func grantCapabilityTx(tx *sql.Tx, taskID int64, in CapGrantInput) error {
	if err := validateGrant(in); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO cap_grants(task_id, cap, scope, scope_ref, surface_id, source_finding_id, source_fact_id, state, granted_at, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,'active',now(),$8)
ON CONFLICT (task_id, cap, scope, scope_ref, surface_id) DO UPDATE
SET state='active', revoked_at=NULL,
    source_finding_id=COALESCE(EXCLUDED.source_finding_id, cap_grants.source_finding_id),
    source_fact_id=COALESCE(EXCLUDED.source_fact_id, cap_grants.source_fact_id),
    granted_at=now(),
    note=CASE WHEN EXCLUDED.note<>'' THEN EXCLUDED.note ELSE cap_grants.note END`,
		taskID, in.Cap, in.Scope, in.ScopeRef, in.SurfaceID, in.FindingID, in.FactID, in.Note)
	return err
}

// GrantCapabilities writes a batch of grants for one task in a single
// transaction: either every grant lands or none does. A half-written ledger
// would let the agent believe it holds capabilities that were never granted.
func (d *DB) GrantCapabilities(taskID int64, grants []CapGrantInput) error {
	if taskID <= 0 {
		return fmt.Errorf("grant capabilities: invalid task id %d", taskID)
	}
	if len(grants) == 0 {
		return nil
	}
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, in := range grants {
		if err := grantCapabilityTx(tx, taskID, in); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GrantCapability records one capability grant, from the asset store's
// perspective (the agent holds an AssetStore, not a DB).
func (s *AssetStore) GrantCapability(taskID int64, in CapGrantInput) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("grant capability: no database")
	}
	return s.db.GrantCapability(taskID, in)
}

// GrantCapabilities writes a batch of capability grants, from the asset
// store's perspective.
func (s *AssetStore) GrantCapabilities(taskID int64, grants []CapGrantInput) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("grant capabilities: no database")
	}
	return s.db.GrantCapabilities(taskID, grants)
}

// revokeGrantsForFindingTx 在**调用方的事务**内收回某个漏洞带来的全部活跃授权，
// 返回受影响的行数（0 是正常情况：这个漏洞本来就没授权过任何能力）。
//
// 不物理删除：cap_grants 是审计台账，收回一条授权必须留痕（谁、什么时候、
// 因为哪条漏洞被判不成立而收回）。这与 knowledge/vuln/DESIGN-v2.md §2.3 的
// 「置 state='revoked' 并记 revoked_at（不物理删除，保留审计）」一致。
//
// 只动 source_finding_id 指向该漏洞的行：能力台账里还有别的来源（同一 task 的
// 其它 finding 授予的能力），不能连坐。
func revokeGrantsForFindingTx(tx *sql.Tx, findingID int64) (int64, error) {
	if findingID <= 0 {
		return 0, nil
	}
	res, err := tx.Exec(`UPDATE cap_grants SET state='revoked', revoked_at=now()
WHERE source_finding_id=$1 AND state='active'`, findingID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RevokeGrantsForFinding revokes every active grant that was granted by the
// given finding, from the asset store's perspective.
func (s *AssetStore) RevokeGrantsForFinding(findingID int64) (int64, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	return s.db.RevokeGrantsForFinding(findingID)
}
