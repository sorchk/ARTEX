package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// 漏洞知识包 Task 10：草稿 HTTP 层的测试。
//
// 草稿目录固定在 <PACK_ROOT>/.drafts/<product>，PACK_ROOT 的唯一口径是
// config.KnowledgeDir()（这里用 ARTEX_KNOWLEDGE_DIR 指向临时目录）。
// 这里守三件事：
//   - 产品名非法（"../evil"）必须 400，且**不能**在 .drafts 下建出目录；
//   - 合法产品名 → 201，dir 以 <PACK_ROOT>/.drafts/ 开头且目录真的建出来了；
//   - 同产品重复创建 → 两行、共用同一目录；discard → 204 且目录与行都没了。

// draftSharedServer 让本文件的用例共用**一套**服务与 PG 连接池：每例各
// NewManager 一次会在整包并行时把 PostgreSQL 的 max_connections 逼近上限
// （曾出现 `FATAL: sorry, too many clients already`）。连接在进程退出时由
// PG 侧回收。
var draftSharedServer struct {
	once sync.Once
	h    http.Handler
	tok  string
	err  error
}

// draftTestEnv 搭一套带 PG 的服务与临时 PACK_ROOT。
func draftTestEnv(t *testing.T) (http.Handler, string, string) {
	t.Helper()
	draftSharedServer.once.Do(func() {
		dir, err := os.MkdirTemp("", "artex-t10-drafts")
		if err != nil {
			draftSharedServer.err = err
			return
		}
		m, err := NewManager(dir, "")
		if err != nil {
			draftSharedServer.err = err
			return
		}
		td, err := os.MkdirTemp("", "artex-t10-server")
		if err != nil {
			draftSharedServer.err = err
			return
		}
		s := New(context.Background(), m, td, td, td)
		tok, err := signJWT(s.jwtKey)
		if err != nil {
			draftSharedServer.err = err
			return
		}
		draftSharedServer.h = s.Handler()
		draftSharedServer.tok = tok
	})
	if draftSharedServer.err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", draftSharedServer.err)
	}
	packRoot := t.TempDir()
	t.Setenv("ARTEX_KNOWLEDGE_DIR", packRoot)
	return draftSharedServer.h, draftSharedServer.tok, packRoot
}

// draftDo 发一个带 JWT 的请求并返回状态码与响应体。
func draftDo(t *testing.T, h http.Handler, tok, method, path string, body any) (int, []byte) {
	t.Helper()
	var r *http.Request
	if body != nil {
		b, _ := json.Marshal(body)
		r = httptest.NewRequest(method, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Code, rec.Body.Bytes()
}

// draftPayload 是创建接口返回的草稿体。
type draftPayload struct {
	ID             string `json:"id"`
	Product        string `json:"product"`
	ConversationID string `json:"conversation_id"`
	Status         string `json:"status"`
	Dir            string `json:"dir"`
	Validation     string `json:"validation"`
}

// TestCreateDraftRejectsBadProductName 守住产品名校验：越界的产品名必须
// 400，且 .drafts 下不能出现任何新目录。
func TestCreateDraftRejectsBadProductName(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)

	for _, product := range []string{"../evil", "..", "a/b", "WeBlogic", "", " with space"} {
		code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": product})
		if code != 400 {
			t.Fatalf("product %q: status = %d, want 400 (body %s)", product, code, body)
		}
	}

	draftsRoot := filepath.Join(packRoot, ".drafts")
	if entries, err := os.ReadDir(draftsRoot); err == nil && len(entries) > 0 {
		t.Fatalf(".drafts must stay empty for invalid product names, got %v", entries)
	}
	// 非法产品名不得在 .drafts 下、也不得在 PACK_ROOT 里、也不得在 PACK_ROOT
	// 之外落目录（"../evil" 一旦放行就会落到 PACK_ROOT 的父目录）。
	for _, p := range []string{
		filepath.Join(draftsRoot, "evil"),
		filepath.Join(packRoot, "evil"),
		filepath.Join(filepath.Dir(packRoot), "evil"),
	} {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("invalid product name created directory %q", p)
		}
	}
}

// TestDraftDirForRejectsBadProductName 直接守住目录计算：非法产品名必须报错，
// 合法产品名必须落在 <PACK_ROOT>/.drafts/<product>（绝对路径）。
func TestDraftDirForRejectsBadProductName(t *testing.T) {
	root := t.TempDir()
	for _, product := range []string{"", "..", "../evil", "a/b", "WeBlogic", " with space", ".hidden", "-lead"} {
		if dir, err := draftDirFor(root, product); err == nil {
			t.Fatalf("draftDirFor(%q) = %q, want error", product, dir)
		}
	}
	dir, err := draftDirFor(root, "weblogic-12.3")
	if err != nil {
		t.Fatalf("draftDirFor(valid): %v", err)
	}
	want := filepath.Join(root, ".drafts", "weblogic-12.3")
	if dir != want {
		t.Fatalf("draftDirFor(valid) = %q, want %q", dir, want)
	}
	if !filepath.IsAbs(dir) {
		t.Fatalf("draftDirFor(valid) = %q, want an absolute path", dir)
	}
}

// TestCreateDraftCreatesDotDraftsDir 守住成功路径：201 + dir 前缀 + 目录已建。
func TestCreateDraftCreatesDotDraftsDir(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{
		"product":         "weblogic",
		"conversation_id": "conv-1",
	})
	if code != 201 {
		t.Fatalf("create draft: status = %d, want 201 (body %s)", code, body)
	}
	var got draftPayload
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode draft: %v (body %s)", err, body)
	}
	if got.Product != "weblogic" {
		t.Fatalf("product = %q, want weblogic", got.Product)
	}
	if got.ConversationID != "conv-1" {
		t.Fatalf("conversation_id = %q, want conv-1", got.ConversationID)
	}
	if got.Status != "editing" {
		t.Fatalf("status = %q, want editing", got.Status)
	}
	if !strings.HasPrefix(got.Dir, filepath.Join(packRoot, ".drafts")+string(filepath.Separator)) {
		t.Fatalf("dir = %q, want prefix %q", got.Dir, filepath.Join(packRoot, ".drafts")+string(filepath.Separator))
	}
	if !strings.HasPrefix(got.ID, "weblogic-") {
		t.Fatalf("id = %q, want prefix weblogic-", got.ID)
	}
	info, err := os.Stat(got.Dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("draft dir %q not created: %v", got.Dir, err)
	}
}

// TestCreateDraftTwiceSameProduct 守住「同产品重复创建复用同一目录但产生两行」。
func TestCreateDraftTwiceSameProduct(t *testing.T) {
	h, tok, _ := draftTestEnv(t)

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": "weblogic"})
	if code != 201 {
		t.Fatalf("first create: %d (%s)", code, body)
	}
	var first draftPayload
	_ = json.Unmarshal(body, &first)

	code, body = draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": "weblogic"})
	if code != 201 {
		t.Fatalf("second create: %d (%s)", code, body)
	}
	var second draftPayload
	_ = json.Unmarshal(body, &second)

	if first.ID == second.ID {
		t.Fatalf("second create reused id %q — expected a distinct row", first.ID)
	}
	if first.Dir != second.Dir {
		t.Fatalf("dirs differ: %q vs %q — same product must reuse one directory", first.Dir, second.Dir)
	}

	// 列表里必须有两行该产品。
	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/drafts?limit=200", nil)
	if code != 200 {
		t.Fatalf("list: %d (%s)", code, body)
	}
	var list []draftPayload
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode list: %v (%s)", err, body)
	}
	n := 0
	for _, d := range list {
		if d.Product == "weblogic" {
			n++
		}
	}
	if n < 2 {
		t.Fatalf("list contains %d rows for product weblogic, want >= 2", n)
	}
}

// TestListDraftsReturnsArray 守住列表返回 JSON 数组（空时也是 [] 而非 null）。
func TestListDraftsReturnsArray(t *testing.T) {
	h, tok, _ := draftTestEnv(t)

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/drafts", nil)
	if code != 200 {
		t.Fatalf("list: %d (%s)", code, body)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(body)), "[") {
		t.Fatalf("list body = %s, want a JSON array", body)
	}
}

// TestDiscardDraftRemovesRowAndDir 守住 discard：204 + 行没了 + 目录没了。
func TestDiscardDraftRemovesRowAndDir(t *testing.T) {
	h, tok, _ := draftTestEnv(t)

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": "tomcat"})
	if code != 201 {
		t.Fatalf("create: %d (%s)", code, body)
	}
	var got draftPayload
	_ = json.Unmarshal(body, &got)

	code, body = draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+got.ID+"/discard", nil)
	if code != 204 {
		t.Fatalf("discard: %d (%s)", code, body)
	}

	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/drafts?limit=200", nil)
	if code != 200 {
		t.Fatalf("list after discard: %d (%s)", code, body)
	}
	var list []draftPayload
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode list: %v (%s)", err, body)
	}
	for _, d := range list {
		if d.ID == got.ID {
			t.Fatalf("draft %q still listed after discard", got.ID)
		}
	}
	if _, err := os.Stat(got.Dir); err == nil {
		t.Fatalf("draft dir %q still exists after discard", got.Dir)
	}
}

// TestDraftRoutesRequireAuth 守住草稿接口挂在受 JWT 保护的 /api/* 之下：
// 不带 token 必须 401，而不是落到 handler。
func TestDraftRoutesRequireAuth(t *testing.T) {
	h, _, _ := draftTestEnv(t)

	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/knowledge/drafts"},
		{"GET", "/api/knowledge/drafts"},
		{"POST", "/api/knowledge/drafts/some-id/discard"},
	} {
		var r *http.Request
		if tc.method == "POST" {
			r = httptest.NewRequest(tc.method, tc.path, bytes.NewReader([]byte(`{"product":"weblogic"}`)))
			r.Header.Set("Content-Type", "application/json")
		} else {
			r = httptest.NewRequest(tc.method, tc.path, nil)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != 401 {
			t.Fatalf("%s %s without token: status = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
}

// TestDiscardUnknownDraftIs404 守住不存在草稿的 404。
func TestDiscardUnknownDraftIs404(t *testing.T) {
	h, tok, _ := draftTestEnv(t)

	code, _ := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/does-not-exist/discard", nil)
	if code != 404 {
		t.Fatalf("discard unknown: %d, want 404", code)
	}
}
