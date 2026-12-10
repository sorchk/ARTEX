package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/jackc/pgx/v5/pgconn"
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
//
// 两条安全边界（评审 I-1 / I-2 的修复）：
//   - 并发创建同产品草稿不得因主键冲突而 500：id 带毫秒 + 随机后缀，
//     插入时还有唯一键冲突重试。
//   - discard 只能删「恰在 <PACK_ROOT>/.drafts/ 之下、且是单层产品名」的目录；
//     包外路径、嵌套路径、.drafts 自身、经符号链接指向包外的路径一律拒绝。

const (
	// draftsDirName 是草稿目录在 PACK_ROOT 下的固定名字。
	draftsDirName = ".drafts"
	// draftDefaultLimit / draftMaxLimit 是列表的默认条数与上限。
	draftDefaultLimit = 50
	draftMaxLimit     = 200
	// draftMaxProductLen 是产品名长度上限。产品名会成为一个路径段，
	// 超长会在建目录时得到 `file name too long`（500）；这里提前拦成 400。
	draftMaxProductLen = 64
	// draftMaxBodyBytes 是请求体上限（与仓库其它 handler 的惯例一致）。
	draftMaxBodyBytes = 8 << 10
	// draftCreateAttempts 是并发创建时插入主键冲突后的重试次数上限。
	draftCreateAttempts = 5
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
	if len(product) > draftMaxProductLen {
		return "", fmt.Errorf("产品名过长（%d 字符）：最多 %d 字符", len(product), draftMaxProductLen)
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

// draftIDSuffix 返回 n 字节的随机十六进制串（用于给草稿 id 加随机后缀）。
//
// crypto/rand 失败时退化为纳秒时间戳的十六进制：这种极端情况下 id 依然唯一。
func draftIDSuffix(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

// draftIDFor builds the draft id: <product>-<UTC yyyymmddhhmmss><毫秒>-<随机>.
//
// 评审 I-1：旧实现用**秒级**时间戳 + 「先查后插」的存在性探测，同一秒内的
// 并发创建会算出同一个 id，第二个 INSERT 直接撞主键 ⇒ HTTP 500。
// 现在 id 里带毫秒与 4 位随机后缀，同毫秒的并发几乎不会撞；即便撞了，
// insertKnowledgeDraftWithRetry 还会换一个全新 id 重试。
//
// 形如 weblogic-20261209040213-a7f3：前缀仍是 "<product>-<yyyymmddhhmmss>"，
// 额外多了毫秒与随机段，任务书「冲突追加 -2/-3」的语义由重试逻辑承担。
//
// 不带 *db.DB 参数：本函数不再做存在性探测（那正是 TOCTOU 的来源），只按
// product + 时钟 + 随机后缀生成 id；撞主键由 insertKnowledgeDraftWithRetry 承担。
func draftIDFor(product string) (string, error) {
	now := time.Now().UTC()
	return fmt.Sprintf("%s-%s%03d-%s",
		product,
		now.Format("20060102150405"),
		now.Nanosecond()/1e6,
		draftIDSuffix(2),
	), nil
}

// isUniqueViolationErr 判断 err 是否是主键/唯一键冲突（PostgreSQL SQLSTATE 23505）。
//
// 它用于「并发创建撞主键」的重试判定。
//
// 别被名字骗了：这不是全仓唯一的一份判定。db 包里有**两份同名私有副本**——
// taskCategoryUniqueViolation（db/task_categories.go）与 taskTemplateUniqueViolation
// （db/task_templates.go），各自只服务一个写入口；db 包**没有**导出
// IsUniqueViolation（`grep 'func IsUniqueViolation' db/*.go` 无命中），所以
// server 层要判 23505 只能自己写一份。合并成公共 helper 属于跨包重构，不在
// 本次修复范围内；这里只把「全仓唯一」这个错误说法纠正掉。
func isUniqueViolationErr(err error) bool {
	if err == nil {
		return false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	return strings.Contains(err.Error(), "duplicate key value")
}

// draftInsertAttempt 是一次 INSERT 尝试，单独抽出来只为让测试能确定性地
// 模拟「每次都撞 23505」——真实并发下要连续撞 5 次随机 id 基本构造不出来，
// 而「重试用尽 ⇒ 409」这条映射必须被断言钉住（见
// TestDraftInsertRetryExhaustedIsMappedTo409）。生产路径就是
// pg.CreateKnowledgeDraft，没有别的实现。
var draftInsertAttempt = func(pg *db.DB, dr db.KnowledgeDraft) error {
	return pg.CreateKnowledgeDraft(dr)
}

// ErrDraftIDExhausted 表示「草稿 id 连续撞主键、重试用尽」。
//
// 这是**请求可重试**的冲突，不是服务端故障：draftCreateAttempts（5）次全新的
// 随机 id 全部撞上同一产品的并发写入，语义上等同于「同一资源正在被并发创建」，
// 与 23505 的语义一致 ⇒ REST 层回 409（旧实现回 500，客户端会当成后端崩了，
// 实际上重发一次就可能成功）。
var ErrDraftIDExhausted = errors.New("草稿 id 连续冲突，无法插入")

// insertKnowledgeDraftWithRetry inserts one draft row and returns the id that
// was actually stored.
//
// 评审 I-1：草稿 id 的生成与 INSERT 之间天然存在竞态——两个并发写入者可能
// 挑到同一个 id。这里在**唯一键冲突**时换一个**全新**的随机 id 重试，
// 最多 draftCreateAttempts（5）次；其它错误（例如 CHECK 约束失败）直接返回。
// 全部重试都冲突才返回错误，正常并发下不会走到这里。那种错误包了
// ErrDraftIDExhausted，REST 层据此回 409（不是 500，见该变量的注释）。
func insertKnowledgeDraftWithRetry(pg *db.DB, dr db.KnowledgeDraft) (string, error) {
	id := dr.ID
	for attempt := 1; attempt <= draftCreateAttempts; attempt++ {
		err := draftInsertAttempt(pg, dr)
		if err == nil {
			return id, nil
		}
		if !isUniqueViolationErr(err) {
			return "", err
		}
		next, genErr := draftIDFor(dr.Product)
		if genErr != nil {
			return "", genErr
		}
		if attempt > 1 {
			next = fmt.Sprintf("%s-%d", next, attempt)
		}
		dr.ID = next
		id = next
	}
	return "", fmt.Errorf("%w（草稿 id %q，已重试 %d 次）", ErrDraftIDExhausted, dr.ID, draftCreateAttempts)
}

// writeDraftInsertErr 把「插入草稿失败」映射成 HTTP 状态码。
//
// 重试用尽（ErrDraftIDExhausted）＝同一产品的高并发创建争到了同一个 id，
// 语义等同 PostgreSQL 23505：**请求可重试**，不是后端崩了 ⇒ 409。旧实现一律
// 500，客户端把它当服务端故障、不敢重发，而重发一次往往就成功。
// 其它错误保持 500，口径不变。
func writeDraftInsertErr(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrDraftIDExhausted) {
		writeErr(w, 409, err.Error())
		return
	}
	writeErr(w, 500, "写入草稿失败: "+err.Error())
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
	// 请求体上限：与仓库其它 handler 一致，避免超大 body 被整体读进内存。
	r.Body = http.MaxBytesReader(w, r.Body, draftMaxBodyBytes)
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
	id, err := draftIDFor(in.Product)
	if err != nil {
		writeErr(w, 500, "生成草稿 id 失败: "+err.Error())
		return
	}
	// 插入时若撞主键（并发创建同产品时 id 撞车），换一个全新 id 重试，
	// 并拿到真正落库的 id。并发下不得因此返回 500。
	storedID, err := insertKnowledgeDraftWithRetry(pg, db.KnowledgeDraft{
		ID:             id,
		Product:        in.Product,
		ConversationID: in.ConversationID,
		Status:         "editing",
		Dir:            dir,
	})
	if err != nil {
		writeDraftInsertErr(w, err)
		return
	}
	stored, ok, err := pg.GetKnowledgeDraft(storedID)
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
//
// limit 语义（评审 M-4，这里写清楚）：
//   - 未给 limit、limit<=0、limit 不是数字 ⇒ 一律回落到默认 50（不报错）；
//   - limit>200 ⇒ 钳到 200（server 与 db 两层各钳一次）。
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

// draftDirOwnership 描述一个草稿目录相对知识包的归属判定结果。
type draftDirOwnership int

const (
	// draftDirOwned：目录恰在 <PACK_ROOT>/.drafts/<product> 之下，可以删除。
	draftDirOwned draftDirOwnership = iota
	// draftDirOutside：目录不在 .drafts 之下（包外、嵌套多层、指向 .drafts
	// 自身、或经符号链接指向包外）⇒ 拒绝删除。
	draftDirOutside
	// draftDirMissing：目录不存在 ⇒ 没有东西可删（数据库行照常删除）。
	draftDirMissing
)

// classifyDraftDir 判定草稿目录是否真的属于本知识包的 .drafts 目录。
//
// 评审 I-2：旧实现只判「父目录名叫 .drafts」，于是
//   - <包外>/.drafts/victim ⇒ 被删（越界）；
//   - <PACK_ROOT>/.drafts/（尾斜杠）⇒ 整棵 .drafts 树被删（误伤其它产品）。
//
// draftAbsPath 规范化草稿目录路径：绝对路径 + 词法清理。
//
// **判定归属与实际删除必须用同一个路径**。否则「判 A 删 B」的漏洞成立：
// 内核对含符号链接分量的路径（`<root>/.drafts/link/../victim`）的解析结果
// 与词法清理结果不一致——符号链接先解到别处，`..` 再回退，得到的是包外的
// 路径；词法清理却认为它就在 .drafts 之下。于是「判定说 owned、删除打在
// 包外」。
func draftAbsPath(dir string) (string, error) {
	return filepath.Abs(filepath.Clean(dir))
}

// 现在的判定分两步：
//  1. 词法：相对 <PACK_ROOT>/.drafts 的路径必须**恰好一段**（产品名）：
//     不能是 "."（指向 .drafts 自身）、不能是 ".."、不能含分隔符（不能嵌套）。
//  2. 符号链接：解析真实路径后再判一次——.drafts 本身必须仍在包根之下，
//     产品目录必须仍在解析后的 .drafts 之下且只有一段。目录不存在 ⇒ missing。
func classifyDraftDir(packRoot, dir string) (draftDirOwnership, error) {
	if packRoot == "" {
		return draftDirOutside, errors.New("未安装知识包")
	}
	absRoot, err := filepath.Abs(packRoot)
	if err != nil {
		return draftDirOutside, err
	}
	absDir, err := draftAbsPath(dir)
	if err != nil {
		return draftDirOutside, err
	}
	draftsRoot := filepath.Join(absRoot, draftsDirName)
	rel, err := filepath.Rel(draftsRoot, absDir)
	if err != nil {
		return draftDirOutside, nil
	}
	if rel == "" || rel == "." || rel == ".." ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) ||
		strings.ContainsRune(rel, filepath.Separator) {
		return draftDirOutside, nil
	}
	// 词法通过：再看目录是否真的存在、以及符号链接是否指向包外。
	if _, err := os.Lstat(absDir); err != nil {
		if os.IsNotExist(err) {
			return draftDirMissing, nil
		}
		return draftDirOutside, nil
	}
	realPack, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return draftDirOutside, nil
	}
	realDrafts, err := filepath.EvalSymlinks(draftsRoot)
	if err != nil {
		return draftDirOutside, nil
	}
	realDir, err := filepath.EvalSymlinks(absDir)
	if err != nil {
		return draftDirOutside, nil
	}
	// .drafts 本身不能是通向包外的符号链接。
	if r, err := filepath.Rel(realPack, realDrafts); err != nil || r != draftsDirName {
		return draftDirOutside, nil
	}
	// 产品目录必须仍在解析后的 .drafts 之下，且只有一段。
	r, err := filepath.Rel(realDrafts, realDir)
	if err != nil {
		return draftDirOutside, nil
	}
	if r == "" || r == "." || r == ".." ||
		strings.HasPrefix(r, ".."+string(filepath.Separator)) ||
		strings.ContainsRune(r, filepath.Separator) {
		return draftDirOutside, nil
	}
	return draftDirOwned, nil
}

// discardKnowledgeDraft handles POST /api/knowledge/drafts/{id}/discard:
// the draft row and its directory are removed.
//
// 目录删除只允许发生在 <PACK_ROOT>/.drafts/<product>（单层产品目录）之内；
// 包外路径、.drafts 自身、嵌套路径、经符号链接指向包外的路径一律拒绝（400），
// 此时**行与目录都不删**。目录本就不存在时只删行。
//
// 共用目录：同一产品重复创建草稿**复用**同一个目录（见 createKnowledgeDraft），
// 所以「删目录」前必须确认没有**别的**活着的草稿行还指着它——否则丢弃 A 会把
// B 的 playbook.yaml / vulns.jsonl 一起删掉，而 B 仍是 editing 状态。
// 有同目录兄弟行 ⇒ 只删行、留下目录（响应头 X-Knowledge-Dir-Kept: 1 说明原因）。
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
	// keptSiblings 是「还指着同一个目录、所以目录故意没删」的兄弟草稿行。
	var keptSiblings []db.KnowledgeDraft
	if dr.Dir != "" {
		packRoot := config.KnowledgeDir()
		if packRoot == "" {
			// 未安装知识包 ⇒ 不得删除任何东西。
			writeErr(w, 503, "未安装知识包")
			return
		}
		ownership, err := classifyDraftDir(packRoot, dr.Dir)
		if err != nil {
			writeErr(w, 500, "校验草稿目录失败: "+err.Error())
			return
		}
		switch ownership {
		case draftDirOwned:
			// 删除的必须是**判定时用的那个路径**（绝对化+词法清理过的）。
			// 直接删原始字符串会踩到内核解析与词法清理不一致的坑：
			// `<root>/.drafts/link/../victim` 词法上在 .drafts 之下，
			// 内核却把它解析成包外的 <base>/victim。
			absDir, err := draftAbsPath(dr.Dir)
			if err != nil {
				writeErr(w, 500, "校验草稿目录失败: "+err.Error())
				return
			}
			// 还有别的活草稿行指着这个目录 ⇒ 目录不能删（行照常删）。
			siblings, err := knowledgeDraftsSharingDir(pg, id, dr.Dir, absDir)
			if err != nil {
				// 判断不出来就不删：宁可不清理目录，也不能误删兄弟草稿的文件。
				writeErr(w, 500, "读取同目录草稿失败: "+err.Error())
				return
			}
			if len(siblings) > 0 {
				keptSiblings = siblings
			} else if err := os.RemoveAll(absDir); err != nil {
				writeErr(w, 500, "删除草稿目录失败: "+err.Error())
				return
			}
		case draftDirMissing:
			// 目录已经不存在 ⇒ 没有东西可删，行照常删除。
		default:
			writeErr(w, 400, "草稿目录不在知识包的 "+draftsDirName+" 之下，拒绝删除")
			return
		}
	}
	if err := pg.DeleteKnowledgeDraft(id); err != nil {
		writeErr(w, 500, "删除草稿失败: "+err.Error())
		return
	}
	if len(keptSiblings) > 0 {
		ids := make([]string, 0, len(keptSiblings))
		for _, sib := range keptSiblings {
			ids = append(ids, sib.ID)
		}
		log.Printf("[knowledge] 丢弃草稿 %s：目录 %s 被草稿 %s 共用，已保留目录不删",
			id, dr.Dir, strings.Join(ids, "、"))
		// 204 不能带响应体，所以用响应头把「目录已保留及其原因」说清楚。
		w.Header().Set("X-Knowledge-Dir-Kept", "1")
		w.Header().Set("X-Knowledge-Dir-Kept-By", strings.Join(ids, ","))
	}
	w.WriteHeader(http.StatusNoContent)
}

// knowledgeDraftsSharingDir 返回除 selfID 之外、仍然指向 absDir 的草稿行。
//
// 「同一目录被多行共用」是设计行为（重复创建同产品草稿复用 .drafts/<product>，
// 见 createKnowledgeDraft），所以删目录前必须问一句：还有没有别人在用。
//
// 目录身份一律按**绝对化 + 词法清理**后的路径比较，不比较原始字符串：同一个
// 目录可能被写成 `<root>/.drafts/x`、`<root>/.drafts/./x` 等不同字面量。
// 查询用原始串与绝对串两个键取并集（SQL 里算不了 filepath.Clean 的语义），
// 再在 Go 侧统一按绝对路径过滤。
func knowledgeDraftsSharingDir(pg *db.DB, selfID, rawDir, absDir string) ([]db.KnowledgeDraft, error) {
	if absDir == "" {
		return nil, nil
	}
	seenID := map[string]bool{}
	seenKey := map[string]bool{}
	out := []db.KnowledgeDraft{}
	for _, key := range []string{absDir, rawDir} {
		if key == "" || seenKey[key] {
			continue
		}
		seenKey[key] = true
		rows, err := pg.ListKnowledgeDraftsByDir(key)
		if err != nil {
			return nil, err
		}
		for _, dr := range rows {
			if dr.ID == selfID || dr.Dir == "" || seenID[dr.ID] {
				continue
			}
			other, aerr := draftAbsPath(dr.Dir)
			if aerr != nil || other != absDir {
				continue
			}
			seenID[dr.ID] = true
			out = append(out, dr)
		}
	}
	return out, nil
}
