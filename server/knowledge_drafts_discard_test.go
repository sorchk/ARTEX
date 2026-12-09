package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 漏洞知识包 Task 10 · 终审修复：共用目录的丢弃语义。
//
// 设计上「同一产品重复创建草稿」**复用**同一个目录 .drafts/<product>
// （见 createKnowledgeDraft 与 TestCreateDraftTwiceSameProduct），所以两行草稿
// 可以指向同一个目录。旧实现 discard 时无条件 os.RemoveAll(dr.Dir)：丢弃 A 会把
// B 的 playbook.yaml / vulns.jsonl 一起删掉，而 B 还是 editing 状态——B 变成
// 一个"有行、无文件"的僵尸草稿。
//
// 这里钉住：有同目录兄弟行 ⇒ 只删行、留目录（并显式说明目录被保留）；
// 没有兄弟行（或被剩下的只是 tombstone）⇒ 照旧删目录。

// discardDraftCreate 建一个草稿并返回它的行。
func discardDraftCreate(t *testing.T, h http.Handler, tok, product string) draftPayload {
	t.Helper()
	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": product})
	if code != 201 {
		t.Fatalf("create draft %q: %d (%s)", product, code, body)
	}
	var got draftPayload
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode draft payload: %v (%s)", err, body)
	}
	if got.ID == "" || got.Dir == "" {
		t.Fatalf("draft payload without id/dir: %+v", got)
	}
	t.Cleanup(func() { _ = os.RemoveAll(got.Dir) })
	return got
}

// discardDraftRaw 发 discard 请求并把响应头也返回（响应要能说明"目录已保留"）。
func discardDraftRaw(t *testing.T, h http.Handler, tok, id string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "/api/knowledge/drafts/"+id+"/discard", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// discardDraftListed 报告某个草稿行是否还在列表里。
func discardDraftListed(t *testing.T, h http.Handler, tok, id string) bool {
	t.Helper()
	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/drafts?limit=200", nil)
	if code != 200 {
		t.Fatalf("list drafts: %d (%s)", code, body)
	}
	var list []draftPayload
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode draft list: %v (%s)", err, body)
	}
	for _, d := range list {
		if d.ID == id {
			return true
		}
	}
	return false
}

// TestDiscardDraftKeepsSiblingDraftFiles 守住"丢弃一份不毁另一份"：
// 同产品两个草稿共用一个目录，丢弃 A 之后 B 的行还在、文件也还在；
// 再丢弃 B，目录才被真正删掉。
func TestDiscardDraftKeepsSiblingDraftFiles(t *testing.T) {
	h, tok, _ := draftTestEnv(t)

	a := discardDraftCreate(t, h, tok, "sharedprod")
	b := discardDraftCreate(t, h, tok, "sharedprod")
	if a.Dir != b.Dir {
		t.Fatalf("同产品两个草稿的目录不同（%q vs %q）：本用例的前提是共用目录", a.Dir, b.Dir)
	}
	// B 写下的"成果物"。
	playbook := filepath.Join(b.Dir, "playbook.yaml")
	vulns := filepath.Join(b.Dir, "vulns.jsonl")
	if err := os.WriteFile(playbook, []byte("product: sharedprod\n"), 0o640); err != nil {
		t.Fatalf("write playbook: %v", err)
	}
	if err := os.WriteFile(vulns, []byte("{}\n"), 0o640); err != nil {
		t.Fatalf("write vulns: %v", err)
	}

	rec := discardDraftRaw(t, h, tok, a.ID)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("discard A: %d (%s)", rec.Code, rec.Body.String())
	}
	// 响应要显式说明目录被保留（204 没有响应体，只能走响应头 + 日志）。
	if got := rec.Header().Get("X-Knowledge-Dir-Kept"); got != "1" {
		t.Fatalf("X-Knowledge-Dir-Kept = %q, want %q（丢弃 A 时目录应被保留）", got, "1")
	}
	if got := rec.Header().Get("X-Knowledge-Dir-Kept-By"); got != b.ID {
		t.Fatalf("X-Knowledge-Dir-Kept-By = %q, want %q", got, b.ID)
	}

	if discardDraftListed(t, h, tok, a.ID) {
		t.Fatalf("draft A 行没被删除")
	}
	if !discardDraftListed(t, h, tok, b.ID) {
		t.Fatalf("draft B 行被误删（丢弃 A 不该影响 B 的行）")
	}
	for _, f := range []string{playbook, vulns} {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("丢弃 A 之后 B 的文件 %s 不见了: %v", filepath.Base(f), err)
		}
	}

	// 现在 B 是唯一的活草稿 ⇒ 丢弃它时目录应当被真正删掉。
	rec = discardDraftRaw(t, h, tok, b.ID)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("discard B: %d (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Knowledge-Dir-Kept"); got != "" {
		t.Fatalf("丢弃最后一个草稿时仍报目录被保留（%q）", got)
	}
	if _, err := os.Stat(b.Dir); !os.IsNotExist(err) {
		t.Fatalf("丢弃最后一个草稿后目录 %q 仍在: %v", b.Dir, err)
	}
}

// TestDiscardSoleDraftRemovesItsDir 守住原有行为：只有一份草稿时丢弃仍删目录。
func TestDiscardSoleDraftRemovesItsDir(t *testing.T) {
	h, tok, _ := draftTestEnv(t)

	d := discardDraftCreate(t, h, tok, "soleprod")
	if err := os.WriteFile(filepath.Join(d.Dir, "playbook.yaml"), []byte("product: soleprod\n"), 0o640); err != nil {
		t.Fatalf("write playbook: %v", err)
	}
	rec := discardDraftRaw(t, h, tok, d.ID)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("discard: %d (%s)", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(d.Dir); !os.IsNotExist(err) {
		t.Fatalf("唯一草稿被丢弃后目录 %q 仍在: %v", d.Dir, err)
	}
}

// TestDiscardDraftIgnoresDiscardedTombstoneSibling 守住"tombstone 不占目录"：
// 唯一还活着的草稿指向的目录，若另一个同目录行已是 discarded（墓碑），
// 目录仍应被删——墓碑不能把目录永久钉在磁盘上。
func TestDiscardDraftIgnoresDiscardedTombstoneSibling(t *testing.T) {
	pg := draftExtraPool(t)
	h, tok, _ := draftTestEnv(t)

	live := discardDraftCreate(t, h, tok, "tombprod")
	// 同目录的墓碑行：状态是 DB CHECK 允许的 'discarded'，不参与"占用目录"。
	if _, err := pg.Exec(`INSERT INTO knowledge_drafts(id, product, conversation_id, status, dir, validation, created_at, updated_at)
VALUES ($1,$2,NULL,'discarded',$3,NULL,$4,$4)`, "tombstone-probe", "tombprod", live.Dir, time.Now().UTC()); err != nil {
		t.Fatalf("insert tombstone row: %v", err)
	}
	t.Cleanup(func() { pg.Exec(`DELETE FROM knowledge_drafts WHERE id = 'tombstone-probe'`) })

	rec := discardDraftRaw(t, h, tok, live.ID)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("discard: %d (%s)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Knowledge-Dir-Kept"); got != "" {
		t.Fatalf("墓碑行被当成了活草稿（X-Knowledge-Dir-Kept=%q），目录被错误保留", got)
	}
	if _, err := os.Stat(live.Dir); !os.IsNotExist(err) {
		t.Fatalf("目录 %q 仍在（墓碑行不该占住目录）: %v", live.Dir, err)
	}
}
