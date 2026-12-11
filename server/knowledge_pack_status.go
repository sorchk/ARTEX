package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/surface"
)

// 产品知识包的启用 / 停用开关（PLAN-C）。
//
// 状态只有一个存储：<PACK_ROOT>/<产品>/status.yaml。
//
//	PUT /api/knowledge/packs/{product}/status   {"enabled": true|false}
//
//   - enabled=false ⇒ 写 status.yaml（status: disabled）⇒ 停用
//   - enabled=true  ⇒ 删掉 status.yaml ⇒ 启用
//
// 为什么要一个专用端点，而不是走文件读写接口：
//
//   - status.yaml **不进**可读写白名单（knowledgeWritableFiles），也不进草稿
//     采纳白名单（adoptableFileNames）：否则草稿采纳会把用户手改的停用状态
//     冲掉，文件编辑器也能把状态改坏。状态只有这一个改法。
//   - 切换要**立刻**生效：写完重载整包自检，再失效判定层的知识包缓存，
//     下一轮规划就用新状态。

// knowledgePackStatusRequest 是切换请求体。
//
// enabled 用指针：缺字段与 false 意思不同，缺字段必须报错而不是"当作停用"。
type knowledgePackStatusRequest struct {
	Enabled *bool `json:"enabled"`
}

// knowledgeStatusDisabledYAML 是停用时写进 status.yaml 的内容。
//
// 写死内容而不是回显用户输入：状态文件只有一个合法形状。
const knowledgeStatusDisabledYAML = "# 该产品知识包已停用：不参与加载、匹配与计数。\n" +
	"# 删掉本文件即恢复启用。\nstatus: disabled\n"

// knowledgePackStatus 切换产品知识包的启用 / 停用。
func (s *Server) knowledgePackStatus(w http.ResponseWriter, r *http.Request) {
	packRoot := config.KnowledgeDir()
	if packRoot == "" {
		writeErr(w, http.StatusServiceUnavailable, "未安装知识包")
		return
	}
	product := r.PathValue("product")
	// 产品目录必须真实存在（knowledgePackProductDir 顺带挡掉软链与容器目录）。
	dir, err := knowledgePackProductDir(packRoot, product)
	if err != nil {
		knowledgeWritePathError(w, err)
		return
	}

	var in knowledgePackStatusRequest
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体不是合法 JSON")
		return
	}
	if in.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "请求体缺少 enabled 字段")
		return
	}
	enabled := *in.Enabled

	// 产品级写锁：与写回 / 采纳共用同一把锁，避免并发切换互相覆盖。
	unlock := s.lockKnowledgeProduct(product)
	defer unlock()

	statusPath := filepath.Join(dir, surface.ProductStatusFileName)
	// 记住原状：写后自检不过要能原样退回去。
	previous, hadPrevious, err := readKnowledgeFileIfExists(statusPath)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取产品状态失败: "+err.Error())
		return
	}

	if enabled {
		// 启用 = 删掉状态文件（存在即停用）。
		if err := os.Remove(statusPath); err != nil && !os.IsNotExist(err) {
			writeErr(w, http.StatusInternalServerError, "恢复启用失败: "+err.Error())
			return
		}
	} else {
		if err := knowledgeAtomicWrite(dir, statusPath, knowledgeStatusDisabledYAML); err != nil {
			writeErr(w, http.StatusInternalServerError, "停用失败: "+err.Error())
			return
		}
	}

	// 写后自检：重载整包，看该产品的停用状态是否与预期一致。不一致就回滚
	// （状态改坏了却回 200，页面与实际就会错位）。
	p, err := surface.Load(packRoot)
	if err != nil {
		s.rollbackKnowledgePackStatus(w, product, statusPath, previous, hadPrevious,
			"切换后重载知识包失败")
		return
	}
	if p.ProductDisabled(product) == enabled {
		s.rollbackKnowledgePackStatus(w, product, statusPath, previous, hadPrevious,
			"切换后知识包状态与预期不一致")
		return
	}

	// 立刻生效：判定层下一轮就用新状态。
	agent.InvalidateKnowledgeCache()

	writeJSON(w, http.StatusOK, knowledgePackDTOOf(p, product))
}

// rollbackKnowledgePackStatus 把状态文件恢复成切换前的样子，并回一句错。
//
// 恢复启用时文件本来不存在 ⇒ 删掉它；本来存在 ⇒ 原样写回。
func (s *Server) rollbackKnowledgePackStatus(w http.ResponseWriter, product, statusPath string,
	previous []byte, hadPrevious bool, reason string) {
	if hadPrevious {
		if err := knowledgeAtomicWrite(filepath.Dir(statusPath), statusPath, string(previous)); err != nil {
			log.Printf("[knowledge] 恢复 %s 的状态文件失败: %v", product, err)
			writeErr(w, http.StatusInternalServerError, reason+"，且恢复原状态失败")
			return
		}
	} else if err := os.Remove(statusPath); err != nil && !os.IsNotExist(err) {
		log.Printf("[knowledge] 删除 %s 的状态文件失败: %v", product, err)
		writeErr(w, http.StatusInternalServerError, reason+"，且恢复原状态失败")
		return
	}
	writeErr(w, http.StatusUnprocessableEntity, reason+"，已回滚")
}

// readKnowledgeFileIfExists 读一个可选文件：不存在时返回 (nil, false, nil)。
func readKnowledgeFileIfExists(path string) ([]byte, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("读取 %s 失败: %w", filepath.Base(path), err)
	}
	return data, true, nil
}
