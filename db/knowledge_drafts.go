package db

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// 漏洞知识包 Task 10：草稿存取层。
//
// 「草稿」是知识包作者的半成品：一行 = 一次草稿创建，指向磁盘上的
// <PACK_ROOT>/.drafts/<product> 目录。库只负责记账，目录本身由 HTTP 层
// （server/knowledge_drafts.go）创建与清理。
//
// 口径约定：
//   - dir 存**绝对路径**；
//   - status 由数据库 CHECK 约束钉死在
//     editing/validated/adopted/discarded 四态；
//   - 同一产品可以有多行（重复创建复用同一目录），每行 id 独立。

// 草稿列表的默认条数与上限。
const (
	knowledgeDraftDefaultLimit = 50
	knowledgeDraftMaxLimit     = 200
)

// KnowledgeDraft is one knowledge-pack draft record.
type KnowledgeDraft struct {
	ID             string    `json:"id"`
	Product        string    `json:"product"`
	ConversationID string    `json:"conversation_id"`
	Status         string    `json:"status"`
	Dir            string    `json:"dir"`
	Validation     string    `json:"validation"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// CreateKnowledgeDraft inserts one draft row.
//
// status 为空时按 'editing' 落库；非法状态（如 'bogus'）会被表上的 CHECK
// 约束直接拒绝。conversation_id / validation 为空串时存 NULL。
func (d *DB) CreateKnowledgeDraft(dr KnowledgeDraft) error {
	if dr.ID == "" {
		return errors.New("create knowledge draft: empty id")
	}
	if dr.Product == "" {
		return errors.New("create knowledge draft: empty product")
	}
	status := dr.Status
	if status == "" {
		status = "editing"
	}
	_, err := d.Exec(`INSERT INTO knowledge_drafts(
    id, product, conversation_id, status, dir, validation, created_at, updated_at)
VALUES ($1,$2,NULLIF($3,''),$4,$5,NULLIF($6,''),now(),now())`,
		dr.ID, dr.Product, dr.ConversationID, status, dr.Dir, dr.Validation)
	if err != nil {
		return fmt.Errorf("create knowledge draft %q: %w", dr.ID, err)
	}
	return nil
}

// GetKnowledgeDraft reads one draft row. The bool reports whether the row
// exists; a missing row is not an error.
func (d *DB) GetKnowledgeDraft(id string) (KnowledgeDraft, bool, error) {
	var dr KnowledgeDraft
	var conversationID, validation sql.NullString
	err := d.QueryRow(`SELECT id, product, conversation_id, status, dir, validation, created_at, updated_at
FROM knowledge_drafts WHERE id=$1`, id).
		Scan(&dr.ID, &dr.Product, &conversationID, &dr.Status, &dr.Dir, &validation, &dr.CreatedAt, &dr.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return KnowledgeDraft{}, false, nil
	}
	if err != nil {
		return KnowledgeDraft{}, false, fmt.Errorf("get knowledge draft %q: %w", id, err)
	}
	dr.ConversationID = conversationID.String
	dr.Validation = validation.String
	return dr, true, nil
}

// GetLatestKnowledgeDraftByProductDir returns the newest draft row of one
// (product, dir) pair. The bool reports whether such a row exists.
//
// This is the **precise** lookup used by the knowledge-pack author tools: one
// product maps to exactly one draft directory (<PACK_ROOT>/.drafts/<product>),
// so the tools need the row of that product, not a scan over the whole table.
//
// Rows in status 'discarded' are ignored: a discarded draft is a tombstone
// and must not be resurrected by a later write.
func (d *DB) GetLatestKnowledgeDraftByProductDir(product, dir string) (KnowledgeDraft, bool, error) {
	if product == "" || dir == "" {
		return KnowledgeDraft{}, false, nil
	}
	var dr KnowledgeDraft
	var conversationID, validation sql.NullString
	err := d.QueryRow(`SELECT id, product, conversation_id, status, dir, validation, created_at, updated_at
FROM knowledge_drafts
WHERE product=$1 AND dir=$2 AND status <> 'discarded'
ORDER BY created_at DESC, updated_at DESC
LIMIT 1`, product, dir).
		Scan(&dr.ID, &dr.Product, &conversationID, &dr.Status, &dr.Dir, &validation, &dr.CreatedAt, &dr.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return KnowledgeDraft{}, false, nil
	}
	if err != nil {
		return KnowledgeDraft{}, false, fmt.Errorf("get latest knowledge draft for product %q: %w", product, err)
	}
	dr.ConversationID = conversationID.String
	dr.Validation = validation.String
	return dr, true, nil
}

// ListKnowledgeDrafts returns the most recent drafts, newest first.
//
// limit<=0 means the default (50); anything above 200 is capped at 200.
// The returned slice is never nil, so callers can encode it as a JSON array.
func (d *DB) ListKnowledgeDrafts(limit int) ([]KnowledgeDraft, error) {
	if limit <= 0 {
		limit = knowledgeDraftDefaultLimit
	}
	if limit > knowledgeDraftMaxLimit {
		limit = knowledgeDraftMaxLimit
	}
	rows, err := d.Query(`SELECT id, product, conversation_id, status, dir, validation, created_at, updated_at
FROM knowledge_drafts ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("list knowledge drafts: %w", err)
	}
	defer rows.Close()
	out := []KnowledgeDraft{}
	for rows.Next() {
		var dr KnowledgeDraft
		var conversationID, validation sql.NullString
		if err := rows.Scan(&dr.ID, &dr.Product, &conversationID, &dr.Status, &dr.Dir, &validation, &dr.CreatedAt, &dr.UpdatedAt); err != nil {
			return nil, fmt.Errorf("list knowledge drafts: %w", err)
		}
		dr.ConversationID = conversationID.String
		dr.Validation = validation.String
		out = append(out, dr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list knowledge drafts: %w", err)
	}
	return out, nil
}

// ListKnowledgeDraftsByDir returns every draft row that refers to dir, newest
// first. Rows in status 'discarded' are excluded: a discarded draft is a
// tombstone and must not keep a directory alive.
//
// 为什么需要这个查询：两个草稿**共用**一个目录是设计行为（同一产品重复创建
// 复用 .drafts/<product>），所以删除目录前必须知道还有没有别的行指着它——
// 否则丢弃其中一份会把另一份的 playbook.yaml / vulns.jsonl 一起删掉。
//
// SQL 只按 dir 列做等值过滤，绝对化/词法清理后的比较由调用方做（PG 里算不了
// filepath.Clean 的语义）。
func (d *DB) ListKnowledgeDraftsByDir(dir string) ([]KnowledgeDraft, error) {
	if dir == "" {
		return []KnowledgeDraft{}, nil
	}
	rows, err := d.Query(`SELECT id, product, conversation_id, status, dir, validation, created_at, updated_at
FROM knowledge_drafts WHERE dir=$1 AND status <> 'discarded'
ORDER BY created_at DESC, updated_at DESC`, dir)
	if err != nil {
		return nil, fmt.Errorf("list knowledge drafts by dir %q: %w", dir, err)
	}
	defer rows.Close()
	out := []KnowledgeDraft{}
	for rows.Next() {
		var dr KnowledgeDraft
		var conversationID, validation sql.NullString
		if err := rows.Scan(&dr.ID, &dr.Product, &conversationID, &dr.Status, &dr.Dir, &validation, &dr.CreatedAt, &dr.UpdatedAt); err != nil {
			return nil, fmt.Errorf("list knowledge drafts by dir %q: %w", dir, err)
		}
		dr.ConversationID = conversationID.String
		dr.Validation = validation.String
		out = append(out, dr)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list knowledge drafts by dir %q: %w", dir, err)
	}
	return out, nil
}

// UpdateKnowledgeDraft updates the status and the validation report of one
// draft. An empty status or validation leaves the current value untouched
// (so "only attach the report" does not reset the state). It returns an
// error when the row does not exist.
func (d *DB) UpdateKnowledgeDraft(id, status, validation string) error {
	res, err := d.Exec(`UPDATE knowledge_drafts
SET status = COALESCE(NULLIF($2,''), status),
    validation = COALESCE(NULLIF($3,''), validation),
    updated_at = now()
WHERE id = $1`, id, status, validation)
	if err != nil {
		return fmt.Errorf("update knowledge draft %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("update knowledge draft %q: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("update knowledge draft %q: not found", id)
	}
	return nil
}

// ClearKnowledgeDraftValidation clears the stored validation report of one
// draft and optionally moves the row to another status.
//
// Why this exists: UpdateKnowledgeDraft treats an empty validation string as
// "leave the current report untouched" (the SQL is COALESCE(NULLIF($3, empty),
// validation)).
// That is the right default for "attach a report", but it makes it impossible
// to *drop* a stale report. The concrete failure mode: a draft that was
// validated OK gets re-validated and fails — if the handler then only rewrites
// the status, the row keeps a report saying ok=true while its status is
// editing, and that stale report could still be picked up elsewhere.
//
// An empty status leaves the current status untouched (same convention as
// UpdateKnowledgeDraft). The validation column is always set to NULL.
func (d *DB) ClearKnowledgeDraftValidation(id, status string) error {
	res, err := d.Exec(`UPDATE knowledge_drafts
SET status = COALESCE(NULLIF($2,''), status),
    validation = NULL,
    updated_at = now()
WHERE id = $1`, id, status)
	if err != nil {
		return fmt.Errorf("clear knowledge draft validation %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("clear knowledge draft validation %q: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("clear knowledge draft validation %q: not found", id)
	}
	return nil
}

// DeleteKnowledgeDraft removes one draft row. It returns an error when the
// row does not exist.
func (d *DB) DeleteKnowledgeDraft(id string) error {
	res, err := d.Exec(`DELETE FROM knowledge_drafts WHERE id=$1`, id)
	if err != nil {
		return fmt.Errorf("delete knowledge draft %q: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete knowledge draft %q: %w", id, err)
	}
	if n == 0 {
		return fmt.Errorf("delete knowledge draft %q: not found", id)
	}
	return nil
}
