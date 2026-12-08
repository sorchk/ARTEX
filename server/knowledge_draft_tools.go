package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/config"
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
func (s *Server) toolKnowledgeDraftWrite() actool.CoreTool {
	return wrTool("knowledge_draft_write",
		"写入漏洞知识包草稿文件。只能写 <PACK_ROOT>/.drafts/<产品>/ 下的 "+strings.Join(adoptableFileNames, " / ")+"，不能写其它路径、其它文件名，也不能写子目录。",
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
			dir, err := draftDirFor(root, strings.TrimSpace(a.Product))
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			full, err := resolveUnderRoot(dir, name)
			if err != nil {
				return toolErrf("%s", err.Error()), nil
			}
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				return toolErrf("创建草稿目录失败: %s", err.Error()), nil
			}
			if err := os.WriteFile(full, []byte(a.Content), 0o644); err != nil {
				return toolErrf("写入失败: %s", err.Error()), nil
			}
			return jsonResult(map[string]any{
				"product": strings.TrimSpace(a.Product),
				"path":    name,
				"bytes":   len(a.Content),
			})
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
