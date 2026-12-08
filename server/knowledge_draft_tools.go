package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// 漏洞知识包 Task 9：知识包作者（knowledge_author）的三个 host 工具。
//
// 这三个工具是 knowledge_author **唯一**能碰到知识包目录的入口：
//
//	knowledge_pack_read   {path}                  只读读 PACK_ROOT 下的基线文件
//	knowledge_draft_write {product, path, content} 写 PACK_ROOT/.drafts/<product>/ 下的白名单文件
//	knowledge_draft_list  {product}               列出某个产品的草稿文件与大小
//
// 三条硬护栏（与 server/knowledge_drafts.go 的草稿目录口径完全一致）：
//
//  1. path 必须是相对路径、不含 ".."，且解析后的绝对路径必须仍在允许根目录内
//     （用 filepath.Rel 判定）；
//  2. knowledge_draft_write 的目标文件名只允许 playbook.yaml / vulns.jsonl /
//     capabilities.yaml / signals.yaml（复用 adoptableFileNames 白名单）；
//  3. 单次写入上限 1 MiB。
//
// PACK_ROOT 的唯一口径是 config.KnowledgeDir()（env ARTEX_KNOWLEDGE_DIR 优先，
// 目录不存在时返回 "" —— 视作「没装知识包」，此时工具直接报错而不是建目录）。

const (
	// knowledgeDraftMaxBytes 是单次写入的内容上限（1 MiB）。
	knowledgeDraftMaxBytes = 1 << 20
	// knowledgePackReadMaxBytes 是单次读取的基线文件大小上限（1 MiB）。
	knowledgePackReadMaxBytes = 1 << 20
)

// toolErrf builds an error tool result (actool.Errorf only takes a plain string).
func toolErrf(format string, args ...any) actool.Result {
	return actool.Errorf(fmt.Sprintf(format, args...))
}

// knowledgePackRoot returns the knowledge pack root (PACK_ROOT).
//
// The only source of truth is config.KnowledgeDir(); it returns "" when the
// directory does not exist, which means "the pack is not installed" — the
// tools must not create it.
func knowledgePackRoot() (string, error) {
	root := strings.TrimSpace(config.KnowledgeDir())
	if root == "" {
		return "", fmt.Errorf("未找到漏洞知识包目录（ARTEX_KNOWLEDGE_DIR / knowledge_dir 未配置或目录不存在）")
	}
	return root, nil
}

// resolveUnderRoot resolves rel against root and refuses to leave root.
//
// Rules (all three must hold):
//   - rel must not be empty;
//   - rel must be a relative path (no absolute path, no drive letter);
//   - the cleaned path must not escape root (checked with filepath.Rel).
func resolveUnderRoot(root, rel string) (string, error) {
	trimmed := strings.TrimSpace(rel)
	if trimmed == "" {
		return "", fmt.Errorf("path 不能为空")
	}
	if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) {
		return "", fmt.Errorf("path 必须是相对路径，收到: %s", rel)
	}
	clean := filepath.Clean(trimmed)
	if clean == "." {
		return "", fmt.Errorf("path 不能是目录本身")
	}
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path 不允许包含 ..，收到: %s", rel)
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("解析根目录失败: %w", err)
	}
	full := filepath.Join(absRoot, clean)
	relOut, err := filepath.Rel(absRoot, full)
	if err != nil {
		return "", fmt.Errorf("解析路径失败: %w", err)
	}
	if relOut == ".." || strings.HasPrefix(relOut, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path 越界，不在允许的目录内: %s", rel)
	}
	return full, nil
}

// draftFileAllowed reports whether name is one of the four draft file names.
//
// The whitelist comes from the adoption layer (adoptableFileNames in
// server/knowledge_validate.go) so that "what may be written" and "what may be
// adopted" can never drift apart.
func draftFileAllowed(name string) bool {
	for _, ok := range adoptableFileNames {
		if ok == name {
			return true
		}
	}
	return false
}

// toolKnowledgePackRead reads a baseline file from the knowledge pack root.
func (s *Server) toolKnowledgePackRead() actool.CoreTool {
	return roTool("knowledge_pack_read",
		"只读读取漏洞知识包的基线文件（capabilities.yaml / signals.yaml / README 等），用来对齐能力 id、scope 与已有信号规则。path 是相对知识包根目录的相对路径，不能含 \"..\" 或绝对路径。",
		objSchema(map[string]any{
			"path": strParam("相对知识包根目录的路径，如 capabilities.yaml、signals.yaml、tomcat/playbook.yaml"),
		}, "path"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Path string }
			_ = json.Unmarshal(in, &a)
			root, err := knowledgePackRoot()
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			full, err := resolveUnderRoot(root, a.Path)
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			info, err := os.Stat(full)
			if err != nil {
				return toolErrf("读取失败: %s", err.Error()), nil
			}
			if info.IsDir() {
				return toolErrf("路径是目录，不是文件: %s", a.Path), nil
			}
			if info.Size() > knowledgePackReadMaxBytes {
				return toolErrf("文件过大（%d 字节，上限 %d）: %s", info.Size(), knowledgePackReadMaxBytes, a.Path), nil
			}
			b, err := os.ReadFile(full)
			if err != nil {
				return toolErrf("读取失败: %s", err.Error()), nil
			}
			return jsonResult(map[string]any{
				"path":    filepath.ToSlash(a.Path),
				"bytes":   len(b),
				"content": string(b),
			})
		})
}

// toolKnowledgeDraftWrite writes one whitelisted draft file.
//
// The target is always <PACK_ROOT>/.drafts/<product>/<path> — the draft
// directory is built by draftDirFor (server/knowledge_drafts.go), which already
// validates the product name and keeps the directory inside the pack.
//
// The write also registers (or reuses) the matching knowledge_drafts row, so
// the result carries a draft_id that can be handed to
// POST /api/knowledge/drafts/{id}/validate — the file and the row are created
// together, never one without the other.
func (s *Server) toolKnowledgeDraftWrite() actool.CoreTool {
	return wrTool("knowledge_draft_write",
		"写入漏洞知识包草稿文件。只能写 <PACK_ROOT>/.drafts/<产品>/ 下的 "+strings.Join(adoptableFileNames, " / ")+"，不能写其它路径、其它文件名，也不能写子目录。返回值里的 draft_id 是这次草稿的 id，可以直接用来触发校验。",
		objSchema(map[string]any{
			"product": strParam("产品目录名，例如 weblogic"),
			"path":    strParam("草稿文件名，只允许 " + strings.Join(adoptableFileNames, " / ")),
			"content": strParam("文件的完整内容（整体覆盖）"),
		}, "product", "path", "content"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Product, Path, Content string }
			_ = json.Unmarshal(in, &a)
			root, err := knowledgePackRoot()
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			name := strings.TrimSpace(a.Path)
			if name == "" {
				return toolErrf("path 不能为空"), nil
			}
			// 草稿文件名必须是白名单里的**裸文件名**：不能带目录成分。
			if name != filepath.Base(name) || strings.ContainsAny(name, `/\`) {
				return toolErrf("path 只能是文件名，不能带目录: %s", a.Path), nil
			}
			if !draftFileAllowed(name) {
				return toolErrf("草稿只允许写 %s，收到: %s", strings.Join(adoptableFileNames, " / "), name), nil
			}
			if len(a.Content) > knowledgeDraftMaxBytes {
				return toolErrf("内容过大（%d 字节，上限 %d）", len(a.Content), knowledgeDraftMaxBytes), nil
			}
			product := strings.TrimSpace(a.Product)
			dir, err := draftDirFor(root, product)
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			full, err := resolveUnderRoot(dir, name)
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			// Task 11 的端到端集成：写盘之前先保证库里有一行对应的草稿。
			// 少了这行，后面的 POST /api/knowledge/drafts/{id}/validate 按 id
			// 查不到这个草稿，「写 → 校验 → 采纳」这条链会在第一步断掉。
			draftID, err := s.ensureDraftRowForProduct(product, dir)
			if err != nil {
				return toolErrf("登记草稿行失败: %s", err.Error()), nil
			}
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				return toolErrf("创建草稿目录失败: %s", err.Error()), nil
			}
			if err := os.WriteFile(full, []byte(a.Content), 0o644); err != nil {
				return toolErrf("写入失败: %s", err.Error()), nil
			}
			out := map[string]any{
				"product": product,
				"path":    name,
				"bytes":   len(a.Content),
				"dir":     dir,
			}
			// 没有 PG 时不登记，也就没有 draft_id —— 写盘本身照做。
			if draftID != "" {
				out["draft_id"] = draftID
			}
			return jsonResult(out)
		})
}

// ensureDraftRowForProduct 保证产品在库里有一行对应的草稿，返回草稿 id。
//
// Task 11 的端到端集成：knowledge_draft_write 原本只往磁盘写文件，库里没有
// knowledge_drafts 行，于是后续按 id 校验/采纳时根本查不到这个草稿。
//
// 复用规则（同一产品 = 同一个草稿目录）：
//
//   - 已有 editing 行 ⇒ 直接复用它的 id（不要每次写盘都新建一行，否则库里会
//     堆出一串同产品的空草稿行）；
//   - 已有其它状态的行（validated / adopted）⇒ 复用这一行但把状态打回
//     editing：内容变了必须重新校验，否则旧报告会被当成新内容的报告；
//   - 目录对不上（PACK_ROOT 换过）⇒ 新建一行。
//
// 没有 PG（例如纯单元测试里的 &Server{}）时返回空 id：写盘照做，只是不登记。
func (s *Server) ensureDraftRowForProduct(product, draftDir string) (string, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", nil
	}
	pg := s.m.pg
	drafts, err := pg.ListKnowledgeDrafts(200)
	if err != nil {
		return "", err
	}
	for _, dr := range drafts {
		if dr.Product != product || dr.Dir != draftDir {
			continue
		}
		if dr.Status == "discarded" {
			continue
		}
		if dr.Status != "editing" {
			// 复用这一行，但把状态打回 editing：改过内容就得重新校验。
			if err := pg.UpdateKnowledgeDraft(dr.ID, "editing", ""); err != nil {
				return "", err
			}
		}
		return dr.ID, nil
	}
	id, err := draftIDFor(pg, product)
	if err != nil {
		return "", err
	}
	if err := pg.CreateKnowledgeDraft(db.KnowledgeDraft{
		ID:      id,
		Product: product,
		Status:  "editing",
		Dir:     draftDir,
	}); err != nil {
		return "", err
	}
	return id, nil
}

// toolKnowledgeDraftList lists the files of one product's draft directory.
func (s *Server) toolKnowledgeDraftList() actool.CoreTool {
	return roTool("knowledge_draft_list",
		"列出某个产品的漏洞知识包草稿文件（文件名与字节数），用于确认上一轮写进去了哪些文件。",
		objSchema(map[string]any{
			"product": strParam("产品目录名，例如 weblogic"),
		}, "product"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Product string }
			_ = json.Unmarshal(in, &a)
			root, err := knowledgePackRoot()
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			dir, err := draftDirFor(root, strings.TrimSpace(a.Product))
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				if os.IsNotExist(err) {
					return jsonResult(map[string]any{
						"product": strings.TrimSpace(a.Product),
						"files":   []map[string]any{},
					})
				}
				return toolErrf("读取草稿目录失败: %s", err.Error()), nil
			}
			files := make([]map[string]any, 0, len(entries))
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				size := int64(0)
				if info, err := e.Info(); err == nil {
					size = info.Size()
				}
				files = append(files, map[string]any{"name": e.Name(), "bytes": size})
			}
			return jsonResult(map[string]any{
				"product": strings.TrimSpace(a.Product),
				"files":   files,
			})
		})
}

// knowledgeDraftTools returns the three knowledge-pack authoring host tools.
//
// They are host tools (not per-task tools) because the knowledge pack lives on
// the server, not in a task store. Per-agent visibility is decided by the
// tools table: the three keys are seeded and bound to knowledge_author only
// (see db.SeedKnowledgeAuthorTools).
func (s *Server) knowledgeDraftTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolKnowledgePackRead(),
		s.toolKnowledgeDraftWrite(),
		s.toolKnowledgeDraftList(),
	}
}
