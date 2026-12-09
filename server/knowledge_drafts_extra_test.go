package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 漏洞知识包 Task 10 · 评审修复轮 R1 的补充测试。
//
// 评审（.superpowers/sdd/PLAN-A-backend/task-10-report-review.md）指出：
// 旧测试在 4 组变异（MUT-B/C/D/E）上**全部保持绿**，说明越界测试没有牙齿。
// 本文件补上能真正钉住实现的用例，每一条都对着评审给的判据：
//
//	I-1 并发创建同产品草稿 ⇒ 全部 2xx，不得有 500（MUT-E）
//	I-2 discard 的 .drafts 归属 ⇒ 包外路径 / .drafts 自身必须拒绝删除（MUT-A）
//	I-3 顺序 created_at DESC、limit 上限 200、空串不改字段、503/400/404
//
// 每个用例都**自己**准备数据（显式 created_at / 显式 dir / 直接 SQL 批量插入），
// 不依赖「新建的行恰好落在 LIMIT 之内」这种假红。

// draftExtraPG 让本文件的用例共用**一个** 2 连接的 PG 池。
//
// 整包测试里几十个用例各自开池会把 PostgreSQL 的 max_connections 顶穿
// （曾出现 `FATAL: sorry, too many clients already`），所以这里只开一个
// 小池；它只用于直接 SQL（造数据、查状态），HTTP 侧复用 Task 10 的共享服务。
var draftExtraPG struct {
	once sync.Once
	pg   *db.DB
	err  error
}

// draftExtraPool 返回共享的 PG 句柄（2 连接池）。
func draftExtraPool(t *testing.T) *db.DB {
	t.Helper()
	draftExtraPG.once.Do(func() {
		dsn, _, err := db.DSN()
		if err != nil {
			draftExtraPG.err = err
			return
		}
		pg, err := db.Open(dsn)
		if err != nil {
			draftExtraPG.err = err
			return
		}
		pg.DB.SetMaxOpenConns(2)
		pg.DB.SetMaxIdleConns(2)
		draftExtraPG.pg = pg
	})
	if draftExtraPG.err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", draftExtraPG.err)
	}
	return draftExtraPG.pg
}

// draftInsertRow 直接插一行草稿（created_at 可指定），返回 id。
func draftInsertRow(t *testing.T, pg *db.DB, id, product, dir string, createdAt time.Time) {
	t.Helper()
	_, err := pg.Exec(`INSERT INTO knowledge_drafts(id, product, conversation_id, status, dir, validation, created_at, updated_at)
VALUES ($1,$2,NULL,'editing',$3,NULL,$4,$4)`, id, product, dir, createdAt)
	if err != nil {
		t.Fatalf("insert draft row %q: %v", id, err)
	}
}

// draftCountRows 数一数某个产品的草稿行数。
func draftCountRows(t *testing.T, pg *db.DB, product string) int {
	t.Helper()
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM knowledge_drafts WHERE product=$1`, product).Scan(&n); err != nil {
		t.Fatalf("count drafts of %q: %v", product, err)
	}
	return n
}

// draftDoRequest 发一个已构造好的请求并返回状态码与响应体。
func draftDoRequest(t *testing.T, h http.Handler, tok string, r *http.Request) (int, []byte) {
	t.Helper()
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code, rec.Body.Bytes()
}

// ---------------------------------------------------------------------------
// I-3.1 顺序：ListKnowledgeDrafts 必须按 created_at DESC
// ---------------------------------------------------------------------------

// TestKnowledgeDraftListOrdersByCreatedAtDesc 钉住列表顺序。
//
// 数据是**显式**写的 created_at（2027/2026/2025），插入顺序与期望顺序**不同**
// （故意先插最老的一行）——去掉 ORDER BY created_at DESC 时列表会退化成插入
// 顺序，本用例必然变红；这不是「新建行恰好落在 LIMIT 内」的假红。
func TestKnowledgeDraftListOrdersByCreatedAtDesc(t *testing.T) {
	pg := draftExtraPool(t)
	h, tok, _ := draftTestEnv(t)

	// 先插最老的，再插中间的，最后插最新的。
	//
	// created_at 取**未来**的年份（2999/2998/2997）：这样这三行必定排在
	// 列表最前面（不会被别的用例造的 200+ 行挤出 LIMIT），断言只看它们
	// 之间的相对顺序——去掉 ORDER BY 时它们会退化成插入顺序 ⇒ 必然变红。
	draftInsertRow(t, pg, "orderprobe-old", "orderprobe", "/tmp/old", time.Date(2997, 1, 1, 0, 0, 0, 0, time.UTC))
	draftInsertRow(t, pg, "orderprobe-mid", "orderprobe", "/tmp/mid", time.Date(2998, 1, 1, 0, 0, 0, 0, time.UTC))
	draftInsertRow(t, pg, "orderprobe-new", "orderprobe", "/tmp/new", time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC))
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM knowledge_drafts WHERE id LIKE 'orderprobe-%'`)
	})

	want := []string{"orderprobe-new", "orderprobe-mid", "orderprobe-old"}

	// db 层：ListKnowledgeDrafts 的顺序。
	list, err := pg.ListKnowledgeDrafts(200)
	if err != nil {
		t.Fatalf("ListKnowledgeDrafts: %v", err)
	}
	dbIDs := make([]string, 0, len(list))
	for _, d := range list {
		dbIDs = append(dbIDs, d.ID)
	}
	if got := draftRelativeOrder(t, dbIDs, "orderprobe-new", "orderprobe-mid", "orderprobe-old"); !equalStrings(got, want) {
		t.Fatalf("db order = %v, want %v (created_at DESC)", got, want)
	}

	// HTTP 层：同一个顺序。
	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/drafts?limit=200", nil)
	if code != 200 {
		t.Fatalf("list: %d (%s)", code, body)
	}
	var httpList []draftPayload
	if err := json.Unmarshal(body, &httpList); err != nil {
		t.Fatalf("decode list: %v (%s)", err, body)
	}
	ids := make([]string, 0, len(httpList))
	for _, d := range httpList {
		ids = append(ids, d.ID)
	}
	if got := draftRelativeOrder(t, ids, "orderprobe-new", "orderprobe-mid", "orderprobe-old"); !equalStrings(got, want) {
		t.Fatalf("http order = %v, want %v (created_at DESC)", got, want)
	}
}

// draftRelativeOrder 返回给定 id 在列表中的相对顺序（按出现位置升序）。
//
// 返回值与传入的 want 相同 ⇒ 说明这批 id 在列表里就是 want 那个顺序。
func draftRelativeOrder(t *testing.T, ids []string, want ...string) []string {
	t.Helper()
	pos := map[string]int{}
	for i, id := range ids {
		if _, ok := pos[id]; !ok {
			pos[id] = i
		}
	}
	type entry struct {
		pos int
		id  string
	}
	entries := make([]entry, 0, len(want))
	for _, id := range want {
		p, ok := pos[id]
		if !ok {
			t.Fatalf("id %q missing from the list (%d entries)", id, len(ids))
		}
		entries = append(entries, entry{pos: p, id: id})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].pos < entries[j].pos })
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.id)
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// I-3.2 limit：上限 200、默认 50、非法值回落 50
// ---------------------------------------------------------------------------

// TestKnowledgeDraftListLimitIsCapped 钉住 limit 的三档语义。
//
// 直接 SQL 造 250 行（不走 HTTP，避免被默认 limit=50 截断），然后断言：
//   - db 层 ListKnowledgeDrafts(1000000) ⇒ ≤ 200 行；
//   - HTTP ?limit=1000000 ⇒ ≤ 200 行；
//   - 不给 limit / ?limit=-1 / ?limit=abc / ?limit=0 ⇒ 50 行（回落默认）；
//   - ?limit=1 ⇒ 1 行。
//
// 去掉任何一处的上限钳制，本用例必然变红。
func TestKnowledgeDraftListLimitIsCapped(t *testing.T) {
	pg := draftExtraPool(t)
	h, tok, _ := draftTestEnv(t)

	// 造 250 行。
	_, err := pg.Exec(`INSERT INTO knowledge_drafts(id, product, conversation_id, status, dir, validation, created_at, updated_at)
SELECT 'limitprobe-'||g, 'limitprobe', NULL, 'editing', '/tmp/limitprobe', NULL, now(), now()
FROM generate_series(1, 250) g`)
	if err != nil {
		t.Fatalf("insert 250 probe rows: %v", err)
	}
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM knowledge_drafts WHERE id LIKE 'limitprobe-%'`)
	})

	// db 层：上限 200。
	list, err := pg.ListKnowledgeDrafts(1000000)
	if err != nil {
		t.Fatalf("ListKnowledgeDrafts(1000000): %v", err)
	}
	if len(list) > 200 {
		t.Fatalf("ListKnowledgeDrafts(1000000) returned %d rows, want <= 200", len(list))
	}
	if len(list) != 200 {
		t.Fatalf("ListKnowledgeDrafts(1000000) returned %d rows, want 200 (there are >250 rows)", len(list))
	}

	// HTTP 层：上限 200。
	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/drafts?limit=1000000", nil)
	if code != 200 {
		t.Fatalf("list limit=1000000: %d (%s)", code, body)
	}
	var httpList []draftPayload
	if err := json.Unmarshal(body, &httpList); err != nil {
		t.Fatalf("decode list: %v (%s)", err, body)
	}
	if len(httpList) > 200 {
		t.Fatalf("GET ?limit=1000000 returned %d rows, want <= 200", len(httpList))
	}
	if len(httpList) != 200 {
		t.Fatalf("GET ?limit=1000000 returned %d rows, want 200", len(httpList))
	}

	// 默认 50 与非法值回落 50。
	for _, q := range []string{"", "?limit=-1", "?limit=abc", "?limit=0"} {
		path := "/api/knowledge/drafts" + q
		code, body := draftDo(t, h, tok, "GET", path, nil)
		if code != 200 {
			t.Fatalf("GET %s: %d (%s)", path, code, body)
		}
		var l []draftPayload
		if err := json.Unmarshal(body, &l); err != nil {
			t.Fatalf("decode %s: %v (%s)", path, err, body)
		}
		if len(l) != 50 {
			t.Fatalf("GET %s returned %d rows, want 50 (default limit)", path, len(l))
		}
	}

	// ?limit=1 ⇒ 1 行。
	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/drafts?limit=1", nil)
	if code != 200 {
		t.Fatalf("GET ?limit=1: %d (%s)", code, body)
	}
	var one []draftPayload
	if err := json.Unmarshal(body, &one); err != nil {
		t.Fatalf("decode: %v (%s)", err, body)
	}
	if len(one) != 1 {
		t.Fatalf("GET ?limit=1 returned %d rows, want 1", len(one))
	}
}

// ---------------------------------------------------------------------------
// I-2 .drafts 归属：包外路径 / .drafts 自身 / 符号链接 ⇒ 拒绝删除
// ---------------------------------------------------------------------------

// TestDiscardDraftRejectsDirOutsidePack 钉住「目录归属」的第一条边界：
// 草稿行的 dir 指向**包外**的 `…/outside/.drafts/victim` 时，discard 必须
// 拒绝（4xx），受害目录**不得**被删除，行也不该被删掉。
//
// 旧实现只判「父目录名叫 .drafts」，这条路径会被直接 RemoveAll ⇒ 本用例变红。
func TestKnowledgeDraftDiscardRejectsDirOutsidePack(t *testing.T) {
	pg := draftExtraPool(t)
	h, tok, _ := draftTestEnv(t)

	outside := t.TempDir()
	victim := filepath.Join(outside, ".drafts", "victim")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(victim, "keep.txt")
	if err := os.WriteFile(secret, []byte("KEEP"), 0o644); err != nil {
		t.Fatal(err)
	}
	draftInsertRow(t, pg, "outsideprobe-1", "outsideprobe", victim, time.Now())
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM knowledge_drafts WHERE id LIKE 'outsideprobe-%'`)
	})

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/outsideprobe-1/discard", nil)
	if code < 400 || code > 499 {
		t.Fatalf("discard of an out-of-pack dir: status = %d, want 4xx (body %s)", code, body)
	}
	if _, err := os.Stat(secret); err != nil {
		t.Fatalf("victim file %q was deleted by discard: %v", secret, err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("victim dir %q was deleted by discard: %v", victim, err)
	}
	if _, ok, err := pg.GetKnowledgeDraft("outsideprobe-1"); err != nil {
		t.Fatal(err)
	} else if !ok {
		t.Fatalf("rejected discard must not delete the draft row")
	}
}

// TestDiscardDraftRejectsDraftsRootItself 钉住「目录归属」的第二条边界：
// dir 指向 `<PACK_ROOT>/.drafts` 自身（尾斜杠 / 指向 .drafts 本身）时，
// discard 必须拒绝（4xx），且 .drafts 下的**其它**产品目录不得消失。
//
// 旧实现会把整棵 .drafts 树删掉 ⇒ 本用例变红。
func TestKnowledgeDraftDiscardRejectsDraftsRootItself(t *testing.T) {
	pg := draftExtraPool(t)
	h, tok, packRoot := draftTestEnv(t)

	draftsRoot := filepath.Join(packRoot, ".drafts")
	sibling := filepath.Join(draftsRoot, "siblingproduct")
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatal(err)
	}
	siblingFile := filepath.Join(sibling, "data.txt")
	if err := os.WriteFile(siblingFile, []byte("SIBLING"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 带尾斜杠的 .drafts 目录。
	draftInsertRow(t, pg, "outsideprobe-2", "outsideprobe", draftsRoot+string(filepath.Separator), time.Now())
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM knowledge_drafts WHERE id LIKE 'outsideprobe-%'`)
	})

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/outsideprobe-2/discard", nil)
	if code < 400 || code > 499 {
		t.Fatalf("discard of the .drafts root: status = %d, want 4xx (body %s)", code, body)
	}
	if _, err := os.Stat(siblingFile); err != nil {
		t.Fatalf("sibling draft %q was deleted: %v", siblingFile, err)
	}
	if _, err := os.Stat(draftsRoot); err != nil {
		t.Fatalf(".drafts root %q was deleted: %v", draftsRoot, err)
	}
}

// TestDiscardDraftRejectsSymlinkedDirOutsidePack 钉住「符号链接」这一层：
// `.drafts/<product>` 本身是指向包外的符号链接时，discard 必须拒绝，
// 包外的目标目录不得被删。
func TestKnowledgeDraftDiscardRejectsSymlinkedDirOutsidePack(t *testing.T) {
	pg := draftExtraPool(t)
	h, tok, packRoot := draftTestEnv(t)

	outside := t.TempDir()
	outsideTarget := filepath.Join(outside, "outsideproduct")
	if err := os.MkdirAll(outsideTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideTarget, "data.txt")
	if err := os.WriteFile(outsideFile, []byte("OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(packRoot, ".drafts", "linkedproduct")
	if err := os.MkdirAll(filepath.Join(packRoot, ".drafts"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideTarget, linkDir); err != nil {
		t.Skipf("当前环境不支持创建符号链接（%v），跳过", err)
	}

	draftInsertRow(t, pg, "outsideprobe-3", "outsideprobe", linkDir, time.Now())
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM knowledge_drafts WHERE id LIKE 'outsideprobe-%'`)
	})

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/outsideprobe-3/discard", nil)
	if code < 400 || code > 499 {
		t.Fatalf("discard of a symlinked out-of-pack dir: status = %d, want 4xx (body %s)", code, body)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("out-of-pack target %q was deleted: %v", outsideFile, err)
	}
}

// TestDiscardDraftRemovesOnlyItsOwnProductDir 钉住「归属」的正向面：
// 正常的 `<PACK_ROOT>/.drafts/<product>` 仍能被删掉（204），
// 且**同包其它产品**的目录不受影响。
func TestKnowledgeDraftDiscardRemovesOnlyItsOwnProductDir(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)

	draftsRoot := filepath.Join(packRoot, ".drafts")
	sibling := filepath.Join(draftsRoot, "keepproduct")
	if err := os.MkdirAll(sibling, 0o755); err != nil {
		t.Fatal(err)
	}
	siblingFile := filepath.Join(sibling, "data.txt")
	if err := os.WriteFile(siblingFile, []byte("KEEP"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": "discardme"})
	if code != 201 {
		t.Fatalf("create: %d (%s)", code, body)
	}
	var got draftPayload
	_ = json.Unmarshal(body, &got)

	code, body = draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+got.ID+"/discard", nil)
	if code != 204 {
		t.Fatalf("discard: %d (%s)", code, body)
	}
	if _, err := os.Stat(got.Dir); err == nil {
		t.Fatalf("draft dir %q still exists after discard", got.Dir)
	}
	if _, err := os.Stat(siblingFile); err != nil {
		t.Fatalf("sibling product dir %q was deleted by another product's discard: %v", siblingFile, err)
	}
}

// ---------------------------------------------------------------------------
// I-1 并发创建：8 个 goroutine 同时 POST 同一产品 ⇒ 全部 2xx
// ---------------------------------------------------------------------------

// TestConcurrentDraftCreationAllSucceed 钉住「同产品重复创建不报错」。
//
// 8 个 goroutine 同时 POST 同一个产品：全部必须返回 2xx（不得有 500），
// id 必须互不相同，库里的行数必须与成功数一致。
//
// 旧实现（秒级时间戳 + 先查后插）会让并发请求算出同一个 id ⇒
// 第二个 INSERT 撞主键 ⇒ HTTP 500 ⇒ 本用例变红。
func TestKnowledgeDraftConcurrentCreationAllSucceed(t *testing.T) {
	pg := draftExtraPool(t)
	h, tok, _ := draftTestEnv(t)

	const workers = 8
	product := "concurrentprobe"
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM knowledge_drafts WHERE product=$1`, product)
	})

	codes := make([]int, workers)
	ids := make([]string, workers)
	bodies := make([]string, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": product})
			codes[i] = code
			bodies[i] = string(body)
			var p draftPayload
			if json.Unmarshal(body, &p) == nil {
				ids[i] = p.ID
			}
		}(i)
	}
	wg.Wait()

	for i, code := range codes {
		if code < 200 || code > 299 {
			t.Fatalf("concurrent create #%d: status = %d, want 2xx (body %s)", i, code, bodies[i])
		}
	}
	seen := map[string]bool{}
	for i, id := range ids {
		if id == "" {
			t.Fatalf("concurrent create #%d returned no id (body %s)", i, bodies[i])
		}
		if seen[id] {
			t.Fatalf("concurrent create returned duplicate id %q", id)
		}
		seen[id] = true
	}
	if n := draftCountRows(t, pg, product); n != workers {
		t.Fatalf("db has %d rows for product %q, want %d", n, product, workers)
	}
}

// ---------------------------------------------------------------------------
// I-3.4 空串不改字段
// ---------------------------------------------------------------------------

// TestUpdateKnowledgeDraftEmptyStringKeepsFields 钉住「空串不改字段」。
//
// 先写 status/validation，再用空串更新：status 与 validation 都必须保持原值；
// 再只改 status：validation 必须保持原值。
//
// 若把 COALESCE(NULLIF($2,”), status) 改成直接覆盖，本用例变红。
func TestKnowledgeDraftUpdateEmptyStringKeepsFields(t *testing.T) {
	pg := draftExtraPool(t)

	draftInsertRow(t, pg, "emptyprobe-1", "emptyprobe", "/tmp/emptyprobe", time.Now())
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM knowledge_drafts WHERE id LIKE 'emptyprobe-%'`)
	})

	if err := pg.UpdateKnowledgeDraft("emptyprobe-1", "validated", "report-body"); err != nil {
		t.Fatalf("update: %v", err)
	}
	dr, ok, err := pg.GetKnowledgeDraft("emptyprobe-1")
	if err != nil || !ok {
		t.Fatalf("get: %v (ok=%v)", err, ok)
	}
	if dr.Status != "validated" || dr.Validation != "report-body" {
		t.Fatalf("after first update: status=%q validation=%q, want validated/report-body", dr.Status, dr.Validation)
	}

	// 空串 ⇒ 不改任何字段。
	if err := pg.UpdateKnowledgeDraft("emptyprobe-1", "", ""); err != nil {
		t.Fatalf("update with empty strings: %v", err)
	}
	dr, ok, err = pg.GetKnowledgeDraft("emptyprobe-1")
	if err != nil || !ok {
		t.Fatalf("get: %v (ok=%v)", err, ok)
	}
	if dr.Status != "validated" || dr.Validation != "report-body" {
		t.Fatalf("empty-string update changed fields: status=%q validation=%q, want validated/report-body", dr.Status, dr.Validation)
	}

	// 只改 status ⇒ validation 保持不变。
	if err := pg.UpdateKnowledgeDraft("emptyprobe-1", "adopted", ""); err != nil {
		t.Fatalf("update status only: %v", err)
	}
	dr, ok, err = pg.GetKnowledgeDraft("emptyprobe-1")
	if err != nil || !ok {
		t.Fatalf("get: %v (ok=%v)", err, ok)
	}
	if dr.Status != "adopted" {
		t.Fatalf("status = %q, want adopted", dr.Status)
	}
	if dr.Validation != "report-body" {
		t.Fatalf("validation = %q, want report-body (unchanged)", dr.Validation)
	}
}

// ---------------------------------------------------------------------------
// I-3.6 503 / 400 / 404 分支
// ---------------------------------------------------------------------------

// TestCreateDraftUninstalledPackIs503 钉住「未安装知识包 ⇒ 503」。
func TestKnowledgeDraftCreateUninstalledPackIs503(t *testing.T) {
	h, tok, _ := draftTestEnv(t)
	// 指向一个不存在的目录 ⇒ config.KnowledgeDir() 返回 ""。
	t.Setenv("ARTEX_KNOWLEDGE_DIR", filepath.Join(t.TempDir(), "not-installed"))

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": "weblogic"})
	if code != 503 {
		t.Fatalf("create without an installed pack: status = %d, want 503 (body %s)", code, body)
	}
}

// TestCreateDraftBadRequestCases 钉住 400 分支：非法 JSON、非法产品名、
// 超长产品名（>255 字符的路径段会让建目录报 `file name too long` ⇒ 500）。
func TestKnowledgeDraftCreateBadRequestCases(t *testing.T) {
	h, tok, _ := draftTestEnv(t)

	// 非法 JSON。
	r := httptest.NewRequest("POST", "/api/knowledge/drafts", strings.NewReader("{not json"))
	r.Header.Set("Content-Type", "application/json")
	code, body := draftDoRequest(t, h, tok, r)
	if code != 400 {
		t.Fatalf("invalid JSON: status = %d, want 400 (body %s)", code, body)
	}

	// 非法产品名。
	for _, product := range []string{"WeBlogic", "../evil", "with space", ""} {
		code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": product})
		if code != 400 {
			t.Fatalf("product %q: status = %d, want 400 (body %s)", product, code, body)
		}
	}

	// 超长产品名 ⇒ 400（不是 500）。
	long := strings.Repeat("a", 300)
	code, body = draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": long})
	if code != 400 {
		t.Fatalf("300-char product name: status = %d, want 400 (body %s)", code, body)
	}
}

// ---------------------------------------------------------------------------
// 复审 rr-task10-r1 遗留 Minor：判定路径与删除路径必须一致 / 请求体上限无覆盖
// ---------------------------------------------------------------------------

// TestKnowledgeDraftDiscardDeletesTheClassifiedPathNotTheRawOne 钉住
// 「判 A 删 B」这条漏洞（复审 rr-task10-r1 的 Minor 1）。
//
// 攻击面：草稿行的 dir 存的是**原始字符串** `<root>/.drafts/link/../victim`，
// 其中 `<root>/.drafts/link` 是指向包外 `<base>/elsewhere` 的符号链接。
//   - 词法判定（filepath.Clean）把 `link/..` 折叠掉 ⇒ 得到 `<root>/.drafts/victim`，
//     落在 `.drafts` 之下 ⇒ 判定 owned；
//   - 但内核解析是**先解符号链接再处理 `..`** ⇒ 真实目标是 `<base>/victim`（包外）。
//
// 于是：判定说「在包内」，删除却打到了包外。
// 修法：删除必须用**判定时用的那个路径**（绝对化 + 词法清理），不是原始字符串。
//
// 旧实现（`os.RemoveAll(dr.Dir)`）会删掉包外的 `<base>/victim` ⇒ 本用例变红。
func TestKnowledgeDraftDiscardDeletesTheClassifiedPathNotTheRawOne(t *testing.T) {
	pg := draftExtraPool(t)
	h, tok, packRoot := draftTestEnv(t)

	base := t.TempDir()
	elsewhere := filepath.Join(base, "elsewhere")
	if err := os.MkdirAll(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	// 包外的受害目录：内核会把 link/.. 解析到这里。
	outsideVictim := filepath.Join(base, "victim")
	if err := os.MkdirAll(outsideVictim, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideVictim, "keep.txt")
	if err := os.WriteFile(outsideFile, []byte("KEEP"), 0o644); err != nil {
		t.Fatal(err)
	}

	draftsRoot := filepath.Join(packRoot, ".drafts")
	if err := os.MkdirAll(draftsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	// 包内的 victim —— 词法判定看到的就是它。
	insideVictim := filepath.Join(draftsRoot, "victim")
	if err := os.MkdirAll(insideVictim, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(draftsRoot, "link")
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Skipf("当前环境不支持创建符号链接（%v），跳过", err)
	}

	// 原始路径：先解 link 再回退，内核落在包外。
	// 注意必须用字符串拼接构造 —— filepath.Join 会先 Clean 掉 `link/..`，
	// 那样就构不出「词法折叠与内核解析不一致」的路径了。
	rawDir := draftsRoot + string(filepath.Separator) + "link" +
		string(filepath.Separator) + ".." + string(filepath.Separator) + "victim"
	draftInsertRow(t, pg, "outsideprobe-4", "outsideprobe", rawDir, time.Now())
	t.Cleanup(func() {
		pg.Exec(`DELETE FROM knowledge_drafts WHERE id LIKE 'outsideprobe-%'`)
	})

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/outsideprobe-4/discard", nil)
	if code != 204 {
		t.Fatalf("discard of a symlink-relative dir: status = %d, want 204 (body %s)", code, body)
	}
	// 关键断言：包外的受害目录**不得**被删。
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("out-of-pack victim %q was deleted by discard: %v", outsideFile, err)
	}
	// 包内被判定 owned 的目录应当真的被删掉。
	if _, err := os.Stat(insideVictim); !os.IsNotExist(err) {
		t.Fatalf("in-pack draft dir %q should have been removed, stat err = %v", insideVictim, err)
	}
}

// TestKnowledgeDraftCreateRejectsOversizeBody 钉住请求体上限（复审 rr-task10-r1
// 的 Minor 4：8 KiB 上限此前零覆盖）。
//
// 超限的 body 必须被拒（4xx），且**不得**落库成草稿行。
func TestKnowledgeDraftCreateRejectsOversizeBody(t *testing.T) {
	pg := draftExtraPool(t)
	h, tok, _ := draftTestEnv(t)

	const oversizeProduct = "oversizeprobe"
	before := draftCountRows(t, pg, oversizeProduct)

	body := map[string]string{
		"product":         oversizeProduct,
		"conversation_id": strings.Repeat("x", 16*1024),
	}
	code, resp := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", body)
	if code < 400 || code > 499 {
		t.Fatalf("oversize body: status = %d, want 4xx (body %s)", code, resp)
	}
	if after := draftCountRows(t, pg, oversizeProduct); after != before {
		t.Fatalf("oversize body created %d draft row(s), want 0", after-before)
	}
}

// TestEnsureDraftRowForProductUsesRetryHelper 守住 F11：knowledge_draft_write
// 建草稿行必须和 REST 路径一样走 insertKnowledgeDraftWithRetry，不能直接
// pg.CreateKnowledgeDraft —— 否则 draftIDFor 撞上主键的那一次就是 500
// （评审 I-1 在工具路径上留下的漏网之鱼，注释还谎称「Task 10 已统一处理」）。
//
// 做法：给本用例专用的产品建一条**部分唯一索引**，让它第二次插入必然 23505。
// 于是「连续冲突」这条错误只可能由重试助手产生；直接 CreateKnowledgeDraft
// 只会把 Postgres 的 duplicate key 原样吐出来。
func TestEnsureDraftRowForProductUsesRetryHelper(t *testing.T) {
	s, _, _, _ := validateServerEnv(t)
	pg := s.m.pg
	const product = "vretryprobe"
	const idx = "knowledge_drafts_vretryprobe_uniq"

	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := pg.Exec(q, args...); err != nil {
			t.Fatalf("exec %q: %v", q, err)
		}
	}
	_, _ = pg.Exec(`DROP INDEX IF EXISTS ` + idx)
	mustExec(`DELETE FROM knowledge_drafts WHERE product=$1`, product)
	mustExec(`CREATE UNIQUE INDEX ` + idx + ` ON knowledge_drafts (product) WHERE product='` + product + `'`)
	t.Cleanup(func() {
		_, _ = pg.Exec(`DROP INDEX IF EXISTS ` + idx)
		_, _ = pg.Exec(`DELETE FROM knowledge_drafts WHERE product=$1`, product)
	})

	// 先塞一行 validated：ensureDraftRowForProduct 复用的只有 editing 行，
	// 所以它一定会尝试插入第二行 ⇒ 必然撞上面那条唯一索引。
	draftInsertRow(t, pg, "vretryprobe-seed", product, "/tmp/vretryprobe", time.Now())

	dir := filepath.Join(t.TempDir(), product)
	id, err := s.ensureDraftRowForProduct(product, dir)
	if err == nil {
		t.Fatalf("在「本产品只能有一行」的约束下居然插成功了（id=%q）——说明没走重试助手", id)
	}
	if !strings.Contains(err.Error(), "连续冲突") {
		t.Fatalf("错误 %q 不是重试助手的口径（「草稿 id … 连续冲突，无法插入」）——"+
			"直接调 CreateKnowledgeDraft 只会吐出 Postgres 的 duplicate key", err.Error())
	}
	if got := draftCountRows(t, pg, product); got != 1 {
		t.Fatalf("产品 %q 的草稿行数 = %d, want 1（被拒的插入不得留下半行）", product, got)
	}
}
