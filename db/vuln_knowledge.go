package db

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// 漏洞知识包(knowledge/vuln)的能力台账与版本证据。
// 详见 knowledge/vuln/DESIGN-v2.md §2.2 / §2.4。
//
// 这里的写入只允许来自代码（grants 授予闭环），模型不能直接声明自己拿到了能力。

// CapGrant is one active or revoked capability grant for a task.
type CapGrant struct {
	ID        int64      `json:"id"`
	TaskID    int64      `json:"task_id"`
	Cap       string     `json:"cap"`
	Scope     string     `json:"scope"`
	ScopeRef  int64      `json:"scope_ref"`
	SurfaceID string     `json:"surface_id"`
	FindingID *int64     `json:"finding_id,omitempty"`
	FactID    *int64     `json:"fact_id,omitempty"`
	State     string     `json:"state"`
	GrantedAt time.Time  `json:"granted_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	Note      string     `json:"note"`
}

// CapGrantInput describes one capability the caller claims was actually
// observed on a target (i.e. a confirmed finding proved it).
type CapGrantInput struct {
	Cap       string
	Scope     string
	ScopeRef  int64
	SurfaceID string
	FindingID *int64
	FactID    *int64
	Note      string
}

// VersionEvidence records one observed product version for a task.
type VersionEvidence struct {
	ID           int64     `json:"id"`
	TaskID       int64     `json:"task_id"`
	Product      string    `json:"product"`
	Version      string    `json:"version"`
	RawQuote     string    `json:"raw_quote"`
	SourceFactID *int64    `json:"fact_id,omitempty"`
	Confidence   string    `json:"confidence"`
	CreatedAt    time.Time `json:"created_at"`
}

// VulnKnowledgeEnabled reports whether a task opted into the vuln knowledge
// pack (tasks.vuln_knowledge_enabled). Missing row / error → false (fail
// closed): wrongly enabling the enhancement mutates the agent's behaviour,
// while wrongly disabling it only loses the enhancement. taskID<=0 → false.
func (d *DB) VulnKnowledgeEnabled(taskID int64) bool {
	if taskID <= 0 {
		return false
	}
	var enabled bool
	if err := d.QueryRow(`SELECT COALESCE(vuln_knowledge_enabled,false) FROM tasks WHERE id=$1`, taskID).Scan(&enabled); err != nil {
		return false
	}
	return enabled
}

// VulnKnowledgeEnabled reports whether a task opted into the vuln knowledge
// pack, from the asset store's perspective (mirrors CoverageEnabled).
func (s *AssetStore) VulnKnowledgeEnabled(taskID int64) bool {
	if s == nil || s.db == nil {
		return false
	}
	return s.db.VulnKnowledgeEnabled(taskID)
}

// GrantCapability records (or refreshes) one capability grant. Re-granting the
// same (task, cap, scope, scope_ref, surface_id) is idempotent: the existing
// row is reactivated instead of duplicated.
func (d *DB) GrantCapability(taskID int64, in CapGrantInput) error {
	if taskID <= 0 {
		return fmt.Errorf("grant capability: invalid task id %d", taskID)
	}
	cap := strings.TrimSpace(in.Cap)
	if cap == "" {
		return fmt.Errorf("grant capability: empty cap id")
	}
	scope := strings.TrimSpace(in.Scope)
	switch scope {
	case "asset", "host", "network", "origin":
	default:
		return fmt.Errorf("grant capability: invalid scope %q", in.Scope)
	}
	if scope == "asset" && in.ScopeRef <= 0 {
		return fmt.Errorf("grant capability: asset scope requires a positive scope_ref")
	}
	_, err := d.Exec(`INSERT INTO cap_grants(task_id, cap, scope, scope_ref, surface_id, source_finding_id, source_fact_id, state, granted_at, note)
VALUES ($1,$2,$3,$4,$5,$6,$7,'active',now(),$8)
ON CONFLICT (task_id, cap, scope, scope_ref, surface_id) DO UPDATE
SET state='active', revoked_at=NULL,
    source_finding_id=COALESCE(EXCLUDED.source_finding_id, cap_grants.source_finding_id),
    source_fact_id=COALESCE(EXCLUDED.source_fact_id, cap_grants.source_fact_id),
    granted_at=now(),
    note=CASE WHEN EXCLUDED.note<>'' THEN EXCLUDED.note ELSE cap_grants.note END`,
		taskID, cap, scope, in.ScopeRef, in.SurfaceID, in.FindingID, in.FactID, in.Note)
	return err
}

// RevokeCapability marks one grant revoked (keeps the audit row). It returns
// false when no matching active row existed.
func (d *DB) RevokeCapability(taskID int64, cap, scope string, scopeRef int64, surfaceID string) (bool, error) {
	res, err := d.Exec(`UPDATE cap_grants SET state='revoked', revoked_at=now()
WHERE task_id=$1 AND cap=$2 AND scope=$3 AND scope_ref=$4 AND surface_id=$5 AND state='active'`,
		taskID, cap, scope, scopeRef, surfaceID)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

// ListActiveGrants returns the active capability grants of a task.
func (d *DB) ListActiveGrants(taskID int64) ([]CapGrant, error) {
	rows, err := d.Query(`SELECT id, task_id, cap, scope, scope_ref, surface_id,
       source_finding_id, source_fact_id, state, granted_at, revoked_at, note
FROM cap_grants WHERE task_id=$1 AND state='active'
ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CapGrant{}
	for rows.Next() {
		var g CapGrant
		if err := rows.Scan(&g.ID, &g.TaskID, &g.Cap, &g.Scope, &g.ScopeRef, &g.SurfaceID,
			&g.FindingID, &g.FactID, &g.State, &g.GrantedAt, &g.RevokedAt, &g.Note); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// ListActiveGrants returns the active capability grants of a task, from the
// asset store's perspective (the planner holds an AssetStore, not a DB).
func (s *AssetStore) ListActiveGrants(taskID int64) ([]CapGrant, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	return s.db.ListActiveGrants(taskID)
}

// ListVersionEvidence returns the recorded version evidence of a task, from the
// asset store's perspective.
func (s *AssetStore) ListVersionEvidence(taskID int64) ([]VersionEvidence, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	return s.db.ListVersionEvidence(taskID)
}

// RevokeGrantsForFinding revokes every active grant that was granted by the
// given finding. Used when a finding is re-classified (false positive,
// duplicate, ignored) — the capability was never really held.
//
// 复用 revokeGrantsForFindingTx（见 db/knowledge_grants.go）：状态流转那条路径
// 需要在**调用方的事务**里收回授权，本函数是同一条 SQL 的独立事务版本。
func (d *DB) RevokeGrantsForFinding(findingID int64) (int64, error) {
	if findingID <= 0 {
		return 0, nil
	}
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // 提交成功后是 no-op
	n, err := revokeGrantsForFindingTx(tx, findingID)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// RecordVersionEvidence appends one observed product version for a task.
// Repeated observations of the same (product, version) are kept: the latest
// one wins at evaluation time, and each row keeps its own raw quote.
func (d *DB) RecordVersionEvidence(taskID int64, product, version, rawQuote string, factID *int64, confidence string) error {
	if taskID <= 0 {
		return fmt.Errorf("record version evidence: invalid task id %d", taskID)
	}
	product = strings.TrimSpace(product)
	version = strings.TrimSpace(version)
	if product == "" || version == "" {
		return fmt.Errorf("record version evidence: product and version are required")
	}
	if confidence == "" {
		confidence = "observed"
	}
	if confidence != "observed" && confidence != "inferred" {
		return fmt.Errorf("record version evidence: invalid confidence %q", confidence)
	}
	_, err := d.Exec(`INSERT INTO surface_version_evidence(task_id, product, version, raw_quote, source_fact_id, confidence)
VALUES ($1,$2,$3,$4,$5,$6)`, taskID, product, version, rawQuote, factID, confidence)
	return err
}

// RecordVersionEvidence stores one version observation of a task. The agent
// writes it when a fact carries a product version; it is what survives the
// folding of the fact into a digest and what lets a surface ruled out as
// "out of range" come back when a newer version shows up.
func (s *AssetStore) RecordVersionEvidence(taskID int64, product, version, rawQuote string, factID *int64, confidence string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("record version evidence: no database")
	}
	return s.db.RecordVersionEvidence(taskID, product, version, rawQuote, factID, confidence)
}

// ListVersionEvidence returns the recorded version evidence of a task, newest
// first. It is the only durable record of why a surface was judged n/a, so a
// later observation can revive it.
func (d *DB) ListVersionEvidence(taskID int64) ([]VersionEvidence, error) {
	rows, err := d.Query(`SELECT id, task_id, product, version, raw_quote, source_fact_id, confidence, created_at
FROM surface_version_evidence WHERE task_id=$1 ORDER BY created_at DESC, id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VersionEvidence{}
	for rows.Next() {
		var e VersionEvidence
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Product, &e.Version, &e.RawQuote, &e.SourceFactID, &e.Confidence, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
