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
// 四条硬护栏（与 server/knowledge_drafts.go 的草稿目录口径完全一致）：
//
//  1. path 必须是相对路径、不含 ".."，且解析后的绝对路径必须仍在允许根目录内
//     （用 filepath.Rel 判定）；
//  2. **路径里不允许出现符号链接**：词法判定看不见 symlink，PACK_ROOT 里一个
//     指向根外的链接会让读工具读到根外文件、让写工具覆盖宿主机上的文件
//     （见 rejectSymlinkComponents / rejectSymlinkTarget）；
//  3. knowledge_draft_write 的目标文件名只允许 playbook.yaml / vulns.jsonl /
//     capabilities.yaml / signals.yaml（复用 adoptableFileNames 白名单）；
//  4. 单次写入上限 1 MiB。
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

// cleanRelPath validates rel as a *relative* path that may stay inside a root
// directory and returns its cleaned form.
//
// The checks are purely lexical — they never touch the filesystem, so they
// cannot see symbolic links. The symlink-aware layer is
// rejectSymlinkComponents / rejectSymlinkTarget.
func cleanRelPath(rel string) (string, error) {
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
	return clean, nil
}

// resolveUnderRoot resolves rel against root and refuses to leave root.
//
// Rules (all three must hold):
//   - rel must not be empty;
//   - rel must be a relative path (no absolute path, no drive letter);
//   - the cleaned path must not escape root (checked with filepath.Rel).
//
// Relationship between the two escape checks (they are not the same gate):
// the ".." check in cleanRelPath is the **input-shape** gate — it rejects the
// caller input that *tries* to walk up. The filepath.Rel check below is the
// **result-shape** gate — it states the invariant "the joined path is still
// under root" instead of trusting the shape of the input. For a cleaned
// relative path the two agree (Join(root, clean) can only leave root when
// clean starts with "..", which cleanRelPath already rejected), so the Rel
// check is redundant for well-formed input — but it is kept because it is the
// check that survives a future change of the input rules, and because it is
// what makes the boundary check testable on its own (see
// TestResolveUnderRootRejectsEscape).
//
// IMPORTANT: this is a purely lexical check — it never resolves symbolic
// links. A caller that opens the returned path must additionally run
// rejectSymlinkComponents / rejectSymlinkTarget (or open it through
// os.Root), otherwise a symlink inside PACK_ROOT could point outside it.
func resolveUnderRoot(root, rel string) (string, error) {
	clean, err := cleanRelPath(rel)
	if err != nil {
		return "", err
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

// symlinkBase returns the directory the symlink walk starts from.
//
// The root itself may legitimately be reached through a symbolic link (e.g.
// /tmp -> /private/tmp on macOS, or an operator's soft link to the pack), so
// the root is resolved with filepath.EvalSymlinks first: the walk then looks
// at the *real* directory while the paths we open are the lexical ones —
// both refer to the same inodes.
func symlinkBase(root string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("解析根目录失败: %w", err)
	}
	real, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		// The root may not exist yet (a draft directory that was never
		// created). Fall back to the lexical path; the Lstat walk below
		// then simply stops at the first missing component.
		return absRoot, nil
	}
	return real, nil
}

// rejectSymlinkComponents fails when any component of rel under root is a
// symbolic link.
//
// Every component is checked one by one with os.Lstat (which does **not**
// follow the link). A component that does not exist ends the walk: nothing
// below a missing directory can be a symbolic link either.
//
// Why: the lexical checks of resolveUnderRoot cannot see symbolic links, so
// a link inside PACK_ROOT pointing outside it would let the tools read (or
// write through) files outside the knowledge pack.
func rejectSymlinkComponents(root, rel string) error {
	clean, err := cleanRelPath(rel)
	if err != nil {
		return err
	}
	base, err := symlinkBase(root)
	if err != nil {
		return err
	}
	cur := base
	for _, part := range strings.Split(clean, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("检查路径失败: %s", sanitizeRootPath(base, err.Error()))
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("路径包含符号链接，拒绝访问（可能指向知识包之外）: %s", filepath.ToSlash(clean))
		}
	}
	return nil
}

// rejectSymlinkTarget fails when path itself is a symbolic link.
//
// This is the write-side guard: os.WriteFile **follows** symbolic links, so a
// draft file that is a link to ~/.ssh/authorized_keys (or any other host
// file) would be overwritten in place. The check uses os.Lstat, which does
// not follow the link.
func rejectSymlinkTarget(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // the file will be created
		}
		return fmt.Errorf("检查目标文件失败: %s", err.Error())
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("目标文件是符号链接，拒绝写入: %s", filepath.Base(path))
	}
	return nil
}

// sanitizeRootPath removes the absolute root path from an error message.
//
// Tool errors are handed to the model and may end up in a report, so they
// must only echo the *relative* path — never the host directory layout.
func sanitizeRootPath(root, msg string) string {
	if root == "" {
		return msg
	}
	return strings.ReplaceAll(msg, root, "")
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
		"只读读取漏洞知识包的基线文件（capabilities.yaml / signals.yaml / README 等），用来对齐能力 id、scope 与已有信号规则。path 是相对知识包根目录的相对路径，不能含 \"..\" 或绝对路径，也不能经过符号链接。",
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
			clean, err := cleanRelPath(a.Path)
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			// 符号链接防护：路径里任何一段是符号链接就拒绝（逐段 Lstat，不跟随）。
			if err := rejectSymlinkComponents(root, clean); err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			absRoot, err := filepath.Abs(root)
			if err != nil {
				return toolErrf("解析知识包目录失败"), nil
			}
			// 第二道防线：os.Root（Go 1.24+）打开的目录句柄**不跟随指向根外的
			// 符号链接** —— 即使 Lstat 与 open 之间发生 TOCTOU，也读不到
			// PACK_ROOT 之外的内容（go doc os.Root: "Methods on Root will
			// follow symbolic links, but symbolic links may not reference a
			// location outside the root"）。
			r, err := os.OpenRoot(absRoot)
			if err != nil {
				return toolErrf("打开知识包目录失败: %s", sanitizeRootPath(absRoot, err.Error())), nil
			}
			defer r.Close()
			info, err := r.Stat(clean)
			if err != nil {
				return toolErrf("读取失败: %s", sanitizeRootPath(absRoot, err.Error())), nil
			}
			if info.IsDir() {
				return toolErrf("路径是目录，不是文件: %s", filepath.ToSlash(clean)), nil
			}
			if info.Size() > knowledgePackReadMaxBytes {
				return toolErrf("文件过大（%d 字节，上限 %d）: %s", info.Size(), knowledgePackReadMaxBytes, filepath.ToSlash(clean)), nil
			}
			b, err := r.ReadFile(clean)
			if err != nil {
				return toolErrf("读取失败: %s", sanitizeRootPath(absRoot, err.Error())), nil
			}
			return jsonResult(map[string]any{
				"path":    filepath.ToSlash(clean),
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
//
// Symlink safety: the draft directory chain and the target file are both
// checked with os.Lstat before anything is written. os.WriteFile follows
// symbolic links, so without those checks a draft file that is a link to a
// host file would be overwritten in place (write-through).
func (s *Server) toolKnowledgeDraftWrite() actool.CoreTool {
	return wrTool("knowledge_draft_write",
		"写入漏洞知识包草稿文件。只能写 <PACK_ROOT>/.drafts/<产品>/ 下的 "+strings.Join(adoptableFileNames, " / ")+"，不能写其它路径、其它文件名，也不能写子目录；目标是符号链接时会拒绝写入。返回值里的 draft_id 是这次草稿的 id，可以直接用来触发校验。",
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
			// 符号链接防护 1：草稿目录链（.drafts/<product>）的每一段都不能是
			// 符号链接，否则建目录/写文件会穿透到知识包之外。
			if err := rejectSymlinkComponents(root, filepath.Join(draftsDirName, product)); err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			// 符号链接防护 2：目标文件本身也不能是符号链接 —— os.WriteFile 会
			// 跟随它写穿到宿主机上的任意文件。
			if err := rejectSymlinkTarget(full); err != nil {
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
//   - 用**精确查询**按 (product, dir) 找那一行，不再全表扫 200 行——排在
//     200 名之外的草稿行以前会被漏掉，导致库里出现重复的孤儿行；
//   - 已有 editing 行 ⇒ 直接复用它的 id（不要每次写盘都新建一行，否则库里会
//     堆出一串同产品的空草稿行）；
//   - 已有 validated / adopted 行 ⇒ **不复用**，另建新行：内容变了必须重新
//     校验，但把已采纳的草稿静默打回 editing 会把用户的采纳态清掉。
//
// 没有 PG（例如纯单元测试里的 &Server{}）时返回空 id：写盘照做，只是不登记。
func (s *Server) ensureDraftRowForProduct(product, draftDir string) (string, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return "", nil
	}
	pg := s.m.pg
	dr, ok, err := pg.GetLatestKnowledgeDraftByProductDir(product, draftDir)
	if err != nil {
		return "", err
	}
	if ok && dr.Status == "editing" {
		return dr.ID, nil
	}
	id, err := draftIDFor(pg, product)
	if err != nil {
		return "", err
	}
	// 和 REST 路径（createKnowledgeDraft）走**同一个**重试助手：draftIDFor 生成的
	// id 在并发下仍有极小概率撞主键（评审 I-1），直接 CreateKnowledgeDraft 会把
	// 那次碰撞变成 500。这里统一交给 insertKnowledgeDraftWithRetry，
	// 工具路径与 REST 路径的错误语义因此保持一致。
	//
	// （旧注释说「唯一性由 Task 10 的 draftIDFor 统一处理，本轮不重复修」——
	// 那是错的：draftIDFor 只负责把碰撞概率压低，撞上了还得靠这个助手换 id 重试。）
	return insertKnowledgeDraftWithRetry(pg, db.KnowledgeDraft{
		ID:      id,
		Product: product,
		Status:  "editing",
		Dir:     draftDir,
	})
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
			product := strings.TrimSpace(a.Product)
			dir, err := draftDirFor(root, product)
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			// 符号链接防护：草稿目录本身不能是符号链接，否则会列出知识包
			// 之外的文件名。
			if err := rejectSymlinkComponents(root, filepath.Join(draftsDirName, product)); err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				if os.IsNotExist(err) {
					return jsonResult(map[string]any{
						"product": product,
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
				"product": product,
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
