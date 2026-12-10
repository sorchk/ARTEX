package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Autumn-27/artex/db"
)

// 漏洞知识包最终修复轮 N7：草稿 id 连续撞主键、重试用尽时应该回 409，不是 500。
//
// 语义理由：重试用尽意味着「同一产品正在被并发创建」——请求可重试，跟
// PostgreSQL 23505 是同一类冲突；500 会让客户端以为后端崩了、不敢重发。
//
// 这条路径在真实并发里几乎构造不出来（5 次全新随机 id 全撞上），所以
// insertKnowledgeDraftWithRetry 的 INSERT 尝试被抽成了 draftInsertAttempt 这个
// 可替换的函数变量，本用例用它确定性地造出「5 次全撞」。
func TestDraftInsertRetryExhaustedIsMappedTo409(t *testing.T) {
	prev := draftInsertAttempt
	t.Cleanup(func() { draftInsertAttempt = prev })

	var calls int
	draftInsertAttempt = func(pg *db.DB, dr db.KnowledgeDraft) error {
		calls++
		// 只造 23505：其它错误不会被重试，走不到「用尽」那条分支。
		return &pgconn.PgError{Code: "23505"}
	}

	_, err := insertKnowledgeDraftWithRetry(nil, db.KnowledgeDraft{ID: "weblogic-x", Product: "weblogic"})
	if !errors.Is(err, ErrDraftIDExhausted) {
		t.Fatalf("重试用尽时 err = %v, want ErrDraftIDExhausted（否则 REST 层无法把它映射成 409）", err)
	}
	// 必须真的把 draftCreateAttempts 次机会用完才放弃（少试一次就报错＝并发下更容易假失败）。
	if calls != draftCreateAttempts {
		t.Fatalf("重试次数 = %d, want %d", calls, draftCreateAttempts)
	}
	// 报错要带上最后一次尝试的 id 与已重试次数，方便对着日志查是哪一份草稿。
	if msg := err.Error(); !strings.Contains(msg, "weblogic-") || !strings.Contains(msg, "已重试") {
		t.Fatalf("用尽错误没带上草稿 id / 重试次数: %q", msg)
	}

	// 映射一：重试用尽 ⇒ 409。
	rec := httptest.NewRecorder()
	writeDraftInsertErr(rec, err)
	if rec.Code != http.StatusConflict {
		t.Fatalf("重试用尽应回 409，实际 %d: %s", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); !strings.Contains(body, "连续冲突") {
		t.Fatalf("409 文案没说清是 id 连续冲突: %s", body)
	}

	// 映射二：其它插入错误仍是 500（口径没被顺手放宽）。
	rec = httptest.NewRecorder()
	writeDraftInsertErr(rec, errors.New("connection reset by peer"))
	if rec.Code != 500 {
		t.Fatalf("非冲突类插入错误应仍回 500，实际 %d: %s", rec.Code, rec.Body.String())
	}

	// 非 23505 的错误一次就返回：不重试、也不会被误判成「用尽」。
	calls = 0
	draftInsertAttempt = func(pg *db.DB, dr db.KnowledgeDraft) error {
		calls++
		return errors.New(`null value in column "product" violates not-null constraint`)
	}
	_, err = insertKnowledgeDraftWithRetry(nil, db.KnowledgeDraft{ID: "p-1", Product: "p"})
	if err == nil {
		t.Fatal("非法插入应返回错误")
	}
	if errors.Is(err, ErrDraftIDExhausted) {
		t.Fatalf("非冲突错误不该被判定成「重试用尽」: %v", err)
	}
	if calls != 1 {
		t.Fatalf("非冲突错误不该重试，实际尝试 %d 次", calls)
	}
}
