package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// 漏洞知识包 Task 10：草稿 HTTP 层。
//
// 草稿是「知识包草稿目录」的对外接口：
//
//	POST   /api/knowledge/drafts                 → 201 + KnowledgeDraft
//	GET    /api/knowledge/drafts?limit=50        → []KnowledgeDraft
//	POST   /api/knowledge/drafts/{id}/discard    → 204
//
// 目录口径必须与知识包作者工具（knowledge_draft_write）一致：
// <PACK_ROOT>/.drafts/<product>，PACK_ROOT 的唯一口径是 config.KnowledgeDir()。
// 产品名只允许小写字母、数字与 . _ -（且首字符必须是字母或数字），
// 解析后的绝对路径必须仍落在 <PACK_ROOT>/.drafts 之下，越界一律 400。

const (
	// draftsDirName 是草稿目录在 PACK_ROOT 下的固定名字。
	draftsDirName = ".drafts"
	// draftDefaultLimit / draftMaxLimit 是列表的默认条数与上限。
	draftDefaultLimit = 50
	draftMaxLimit     = 200
)

// draftProductRe 校验产品名：首字符必须是小写字母或数字，后续可含小写字母、
// 数字与 . _ -。它拒绝一切路径分隔符与 '..'，是草稿目录不越界的第一道闸。
var draftProductRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// draftDirFor returns the absolute directory of a product's draft:
// <packRoot>/.drafts/<product>.
//
// The product name must match draftProductRe and the resolved path must stay
// directly under <packRoot>/.drafts (checked with filepath.Rel) — otherwise
// the draft could be written outside the knowledge pack.
func draftDirFor(packRoot, product string) (string, error) {
	if product == "" {
		return "", fmt.Errorf("产品名不能为空")
	}
	if !draftProductRe.MatchString(product) {
		return "", fmt.Errorf("产品名 %q 非法：只允许小写字母、数字与 . _ -，且首字符不能是 . _ -", product)
	}
	root, err := filepath.Abs(packRoot)
	if err != nil {
		return "", fmt.Errorf("解析知识包目录失败: %w", err)
	}
	draftsRoot := filepath.Join(root, draftsDirName)
	dir := filepath.Join(draftsRoot, product)
	rel, err := filepath.Rel(draftsRoot, dir)
	if err != nil {
		return "", fmt.Errorf("解析草稿目录失败: %w", err)
	}
	// 越界判定：相对路径必须正好是产品名本身（不能是 '..'、不能含分隔符）。
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) ||
		strings.ContainsRune(rel, filepath.Separator) {
		return "", fmt.Errorf("草稿目录越界：%q 不在 %s 之下", product, draftsRoot)
	}
	return dir, nil
}

// draftIDFor builds the draft id: <product>-<UTC yyyymmddhhmmss>.
//
// Same product created twice within the same second would collide on the
// primary key, so a numeric suffix is appended until the id is free. The
// result always starts with "<product>-<yyyymmddhhmmss>".
func draftIDFor(pg *db.DB, product string) (string, error) {
	base := product + "-" + time.Now().UTC().Format("20060102150405")
	id := base
	for i := 2; i < 1000; i++ {
		_, ok, err := pg.GetKnowledgeDraft(id)
		if err != nil {
			return "", err
		}
		if !ok {
			return id, nil
		}
		id = fmt.Sprintf("%s-%d", base, i)
	}
	return "", fmt.Errorf("无法为产品 %q 生成唯一草稿 id", product)
}

// createKnowledgeDraft handles POST /api/knowledge/drafts.
//
// The draft directory is reused when it already exists (same product, repeated
// creation is not an error) — but every creation is a separate row.
func (s *Server) createKnowledgeDraft(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var in struct {
		Product        string `json:"product"`
		ConversationID string `json:"conversation_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON")
		return
	}
	packRoot := config.KnowledgeDir()
	if packRoot == "" {
		writeErr(w, 503, "未安装知识包")
		return
	}
	dir, err := draftDirFor(packRoot, in.Product)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		writeErr(w, 500, "创建草稿目录失败: "+err.Error())
		return
	}
	id, err := draftIDFor(pg, in.Product)
	if err != nil {
		writeErr(w, 500, "生成草稿 id 失败: "+err.Error())
		return
	}
	if err := pg.CreateKnowledgeDraft(db.KnowledgeDraft{
		ID:             id,
		Product:        in.Product,
		ConversationID: in.ConversationID,
		Status:         "editing",
		Dir:            dir,
	}); err != nil {
		writeErr(w, 500, "写入草稿失败: "+err.Error())
		return
	}
	stored, ok, err := pg.GetKnowledgeDraft(id)
	if err != nil {
		writeErr(w, 500, "读取草稿失败: "+err.Error())
		return
	}
	if !ok {
		writeErr(w, 500, "草稿写入后读不回来")
		return
	}
	writeJSON(w, 201, stored)
}

// listKnowledgeDrafts handles GET /api/knowledge/drafts.
func (s *Server) listKnowledgeDrafts(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	limit := draftDefaultLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > draftMaxLimit {
		limit = draftMaxLimit
	}
	list, err := pg.ListKnowledgeDrafts(limit)
	if err != nil {
		writeErr(w, 500, "读取草稿列表失败: "+err.Error())
		return
	}
	if list == nil {
		list = []db.KnowledgeDraft{}
	}
	writeJSON(w, 200, list)
}

// discardKnowledgeDraft handles POST /api/knowledge/drafts/{id}/discard:
// the draft row and its directory are removed.
func (s *Server) discardKnowledgeDraft(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id := r.PathValue("id")
	dr, ok, err := pg.GetKnowledgeDraft(id)
	if err != nil {
		writeErr(w, 500, "读取草稿失败: "+err.Error())
		return
	}
	if !ok {
		writeErr(w, 404, "草稿不存在")
		return
	}
	// 只删 .drafts 下的目录：目录的父目录名必须是 .drafts，否则宁可不删。
	if dr.Dir != "" && filepath.Base(filepath.Dir(dr.Dir)) == draftsDirName {
		if err := os.RemoveAll(dr.Dir); err != nil {
			writeErr(w, 500, "删除草稿目录失败: "+err.Error())
			return
		}
	}
	if err := pg.DeleteKnowledgeDraft(id); err != nil {
		writeErr(w, 500, "删除草稿失败: "+err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
