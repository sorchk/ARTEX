package db

import (
	"fmt"
	"testing"
	"time"
)

// 漏洞知识包 Task 10：草稿存取层的测试。
//
// 草稿是「知识包草稿目录」的落库记录：一行 = 一次草稿创建，指向
// <PACK_ROOT>/.drafts/<product>。这里守三件事：
//   - 生命周期闭环（建 → 读 → 改 → 列 → 删）；
//   - status 的 CHECK 约束真的生效（不能塞进 'bogus'）；
//   - 同产品重复创建是**两行**（复用同一目录，但不覆盖旧行）。
//
// 连接复用同包 sharedDB(t) —— 每例各开一条会把 PG 的 max_connections 耗尽。

// draftTestID 造一个本次运行内唯一的草稿 id，避免与并行用例撞主键。
func draftTestID(t *testing.T, tag string) string {
	t.Helper()
	return fmt.Sprintf("t10-%s-%d", tag, time.Now().UnixNano())
}

// TestKnowledgeDraftLifecycle 守住草稿的完整生命周期。
func TestKnowledgeDraftLifecycle(t *testing.T) {
	d := sharedDB(t)

	id := draftTestID(t, "lifecycle")
	dr := KnowledgeDraft{
		ID:             id,
		Product:        "weblogic",
		ConversationID: "conv-123",
		Status:         "editing",
		Dir:            "/tmp/pack/.drafts/weblogic",
	}
	if err := d.CreateKnowledgeDraft(dr); err != nil {
		t.Fatalf("create draft: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteKnowledgeDraft(id) })

	got, ok, err := d.GetKnowledgeDraft(id)
	if err != nil {
		t.Fatalf("get draft: %v", err)
	}
	if !ok {
		t.Fatalf("draft %q not found right after create", id)
	}
	if got.Product != dr.Product || got.Dir != dr.Dir {
		t.Fatalf("draft fields mismatch: %+v", got)
	}
	if got.ConversationID != dr.ConversationID {
		t.Fatalf("conversation_id = %q, want %q", got.ConversationID, dr.ConversationID)
	}
	if got.Status != "editing" {
		t.Fatalf("status = %q, want editing", got.Status)
	}
	if got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
		t.Fatalf("timestamps not populated: %+v", got)
	}

	// 更新 status 与 validation。
	if err := d.UpdateKnowledgeDraft(id, "validated", `{"ok":true}`); err != nil {
		t.Fatalf("update draft: %v", err)
	}
	got, ok, err = d.GetKnowledgeDraft(id)
	if err != nil || !ok {
		t.Fatalf("get after update: ok=%v err=%v", ok, err)
	}
	if got.Status != "validated" {
		t.Fatalf("status after update = %q, want validated", got.Status)
	}
	if got.Validation != `{"ok":true}` {
		t.Fatalf("validation after update = %q", got.Validation)
	}
	if !got.UpdatedAt.After(got.CreatedAt) && got.UpdatedAt.Before(got.CreatedAt) {
		t.Fatalf("updated_at (%v) should be >= created_at (%v)", got.UpdatedAt, got.CreatedAt)
	}

	// 列表里必须能看到它。
	list, err := d.ListKnowledgeDrafts(50)
	if err != nil {
		t.Fatalf("list drafts: %v", err)
	}
	found := false
	for _, item := range list {
		if item.ID == id {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("draft %q missing from list of %d", id, len(list))
	}

	// 删除后读不回来。
	if err := d.DeleteKnowledgeDraft(id); err != nil {
		t.Fatalf("delete draft: %v", err)
	}
	if _, ok, err := d.GetKnowledgeDraft(id); err != nil {
		t.Fatalf("get after delete: %v", err)
	} else if ok {
		t.Fatalf("draft %q still readable after delete", id)
	}
}

// TestKnowledgeDraftStatusConstraint 守住 status 的 CHECK 约束：'bogus'
// 必须被数据库拒绝，不能悄悄存进去。
func TestKnowledgeDraftStatusConstraint(t *testing.T) {
	d := sharedDB(t)

	id := draftTestID(t, "status")
	if err := d.CreateKnowledgeDraft(KnowledgeDraft{
		ID:      id,
		Product: "weblogic",
		Status:  "bogus",
		Dir:     "/tmp/pack/.drafts/weblogic",
	}); err == nil {
		_ = d.DeleteKnowledgeDraft(id)
		t.Fatalf("create draft with status='bogus' succeeded — CHECK constraint is not enforced")
	}

	// 合法状态必须能存。
	for _, st := range []string{"editing", "validated", "adopted", "discarded"} {
		sid := draftTestID(t, "status-"+st)
		if err := d.CreateKnowledgeDraft(KnowledgeDraft{
			ID:      sid,
			Product: "weblogic",
			Status:  st,
			Dir:     "/tmp/pack/.drafts/weblogic",
		}); err != nil {
			t.Fatalf("create draft with status=%q: %v", st, err)
		}
		_ = d.DeleteKnowledgeDraft(sid)
	}
}

// TestKnowledgeDraftSameProductTwoRows 守住「同产品重复创建复用同一目录、
// 但产生两行」：旧行不能被新行覆盖。
func TestKnowledgeDraftSameProductTwoRows(t *testing.T) {
	d := sharedDB(t)

	dir := "/tmp/pack/.drafts/weblogic"
	first := draftTestID(t, "dup1")
	second := draftTestID(t, "dup2")
	t.Cleanup(func() {
		_ = d.DeleteKnowledgeDraft(first)
		_ = d.DeleteKnowledgeDraft(second)
	})

	if err := d.CreateKnowledgeDraft(KnowledgeDraft{ID: first, Product: "weblogic", Dir: dir}); err != nil {
		t.Fatalf("create first: %v", err)
	}
	if err := d.CreateKnowledgeDraft(KnowledgeDraft{ID: second, Product: "weblogic", Dir: dir}); err != nil {
		t.Fatalf("create second: %v", err)
	}

	got, ok, err := d.GetKnowledgeDraft(first)
	if err != nil || !ok {
		t.Fatalf("first draft disappeared: ok=%v err=%v", ok, err)
	}
	if got.Dir != dir {
		t.Fatalf("first draft dir = %q, want %q", got.Dir, dir)
	}
	if _, ok, err := d.GetKnowledgeDraft(second); err != nil || !ok {
		t.Fatalf("second draft missing: ok=%v err=%v", ok, err)
	}
}

// TestClearKnowledgeDraftValidation 守住「能把旧的校验报告清空」：
// UpdateKnowledgeDraft 的空串语义是"保留旧值"，所以清空报告必须走
// 单独的方法。清空后 validation 列为 NULL，且 status 可以同时改。
func TestClearKnowledgeDraftValidation(t *testing.T) {
	d := sharedDB(t)

	id := draftTestID(t, "clear")
	if err := d.CreateKnowledgeDraft(KnowledgeDraft{
		ID:         id,
		Product:    "weblogic",
		Status:     "validated",
		Dir:        "/tmp/pack/.drafts/weblogic",
		Validation: `{"ok":true,"exit_code":0}`,
	}); err != nil {
		t.Fatalf("create draft: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteKnowledgeDraft(id) })

	// 清空报告 + 把状态打回 editing。
	if err := d.ClearKnowledgeDraftValidation(id, "editing"); err != nil {
		t.Fatalf("clear validation: %v", err)
	}
	got, ok, err := d.GetKnowledgeDraft(id)
	if err != nil || !ok {
		t.Fatalf("get after clear: ok=%v err=%v", ok, err)
	}
	if got.Validation != "" {
		t.Fatalf("validation after clear = %q, want empty", got.Validation)
	}
	if got.Status != "editing" {
		t.Fatalf("status after clear = %q, want editing", got.Status)
	}

	// status 传空串 ⇒ 状态保持不变，只有报告被清空。
	if err := d.UpdateKnowledgeDraft(id, "validated", `{"ok":true}`); err != nil {
		t.Fatalf("update draft: %v", err)
	}
	if err := d.ClearKnowledgeDraftValidation(id, ""); err != nil {
		t.Fatalf("clear validation (keep status): %v", err)
	}
	got, _, err = d.GetKnowledgeDraft(id)
	if err != nil {
		t.Fatalf("get after second clear: %v", err)
	}
	if got.Validation != "" {
		t.Fatalf("validation after second clear = %q, want empty", got.Validation)
	}
	if got.Status != "validated" {
		t.Fatalf("status after second clear = %q, want validated (empty status keeps it)", got.Status)
	}

	// 行不存在 ⇒ 报错。
	if err := d.ClearKnowledgeDraftValidation("does-not-exist-"+id, "editing"); err == nil {
		t.Fatalf("ClearKnowledgeDraftValidation: want an error for a missing row")
	}
}

// TestKnowledgeDraftListLimit 守住列表的截断与默认条数。
func TestKnowledgeDraftListLimit(t *testing.T) {
	d := sharedDB(t)

	ids := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		id := draftTestID(t, fmt.Sprintf("limit%d", i))
		ids = append(ids, id)
		if err := d.CreateKnowledgeDraft(KnowledgeDraft{
			ID:      id,
			Product: "weblogic",
			Dir:     "/tmp/pack/.drafts/weblogic",
		}); err != nil {
			t.Fatalf("create: %v", err)
		}
	}
	t.Cleanup(func() {
		for _, id := range ids {
			_ = d.DeleteKnowledgeDraft(id)
		}
	})

	one, err := d.ListKnowledgeDrafts(1)
	if err != nil {
		t.Fatalf("list limit=1: %v", err)
	}
	if len(one) != 1 {
		t.Fatalf("ListKnowledgeDrafts(1) returned %d rows, want 1", len(one))
	}

	// 默认条数上限：limit<=0 走默认 50，上限 200。
	all, err := d.ListKnowledgeDrafts(0)
	if err != nil {
		t.Fatalf("list limit=0: %v", err)
	}
	if len(all) > 200 {
		t.Fatalf("ListKnowledgeDrafts(0) returned %d rows, want <= 200 (default cap)", len(all))
	}
}
