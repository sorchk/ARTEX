package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
)

// 漏洞知识包 Task 11：服务端校验动作与草稿采纳。
//
// 校验为什么放在服务端而不是 agent 侧：无 shell 的 agent（no_shell 门控）拿不到
// 跑脚本的能力，校验能力必须由服务端提供。于是：
//
//	POST /api/knowledge/drafts/{id}/validate → 跑校验器，把报告写回草稿行
//	POST /api/knowledge/drafts/{id}/adopt   → 把通过校验的草稿合并进产品目录
//
// 校验器的唯一口径是 <PACK_ROOT>/validate.py（知识包内的规范源）；技能目录里的
// 只读副本 skills/vuln-knowledge-authoring/scripts/validate.py 是同步过去的备份，
// 规范源不在时才用它。两条路径都由 resolveValidator 解析，测试可注入临时目录。
//
// 校验器输出契约（与 knowledge/vuln/validate.py 一致，不要单方面改格式）：
//
//	ERROR <消息>   → errors
//	WARN  <消息>   → warnings
//	退出码 0 = 通过，1 = 有 error（--strict 时 warning 也算），2 = 用法/环境错误

const (
	// validatorOutputLimit 是校验器合并输出的截断上限（64 KiB）。
	validatorOutputLimit = 64 * 1024
	// validatorTimeoutDefault 是跑校验器的默认时限。
	validatorTimeoutDefault = 30 * time.Second
	// validatorUsageExitCode 是校验器的「用法/环境错误」退出码。
	validatorUsageExitCode = 2
)

// validatorTimeout 是跑校验器的时限（包级变量：测试可以改小，不必真等 30 秒）。
var validatorTimeout = validatorTimeoutDefault

// adoptableFileNames 是采纳时允许从草稿目录拷进产品目录的文件白名单。
// 与知识包作者工具 knowledge_draft_write 保持一致；出现白名单之外的文件名 ⇒
// 400 且不采纳（草稿目录可能混进了不该进产品目录的东西）。
var adoptableFileNames = []string{"playbook.yaml", "vulns.jsonl", "capabilities.yaml", "signals.yaml"}

// validationResult 是校验器的运行结果，也是写回草稿行 validation 列的 JSON。
type validationResult struct {
	OK        bool     `json:"ok"`
	ExitCode  int      `json:"exit_code"`
	Errors    []string `json:"errors"`
	Warnings  []string `json:"warnings"`
	Output    string   `json:"output"`
	Truncated bool     `json:"truncated"`
}

// resolveValidator 找到校验器脚本：先 <PACK_ROOT>/validate.py（规范源），
// 再 <skillDir>/vuln-knowledge-authoring/scripts/validate.py（技能只读副本）。
// 两个都没有时返回错误，错误文案里带上两条尝试过的路径。
func resolveValidator(packRoot, skillDir string) (string, error) {
	// 候选路径始终是两条，错误文案里也要说得清楚（哪怕知识包没装，技能副本
	// 仍然可能可用）。
	type candidate struct {
		path string
		real bool
	}
	cands := []candidate{}
	if strings.TrimSpace(packRoot) != "" {
		cands = append(cands, candidate{path: filepath.Join(packRoot, "validate.py"), real: true})
	} else {
		cands = append(cands, candidate{path: "<PACK_ROOT>/validate.py（知识包根目录未安装）"})
	}
	if strings.TrimSpace(skillDir) != "" {
		cands = append(cands, candidate{path: filepath.Join(skillDir, "vuln-knowledge-authoring", "scripts", "validate.py"), real: true})
	} else {
		cands = append(cands, candidate{path: "<SKILL_DIR>/vuln-knowledge-authoring/scripts/validate.py（技能目录未配置）"})
	}
	paths := make([]string, 0, len(cands))
	for _, c := range cands {
		paths = append(paths, c.path)
		if c.real && validatorRegularFile(c.path) {
			return c.path, nil
		}
	}
	return "", fmt.Errorf("未找到校验器：尝试过 %s", strings.Join(paths, " 与 "))
}

// validatorRegularFile 报告 path 是否是一个存在的普通文件。
func validatorRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// validatorPythonBin 返回 python3 可执行名：优先 PATH 上的 python3，找不到时退回
// /usr/bin/python3（服务端可能跑在 PATH 很干净的环境里）。
func validatorPythonBin() string {
	if _, err := exec.LookPath("python3"); err == nil {
		return "python3"
	}
	return "/usr/bin/python3"
}

// runValidator 跑一次校验器并解析其输出。
//
// 命令行固定为 python3 <validator> --dir <draftDir> --base <packRoot> --strict：
// --base 让校验器用知识包根目录里的基线词表（capabilities.yaml / signals.yaml），
// --strict 让 warning 也导致非 0 退出码。
//
// 退出码语义：0 ⇒ ok=true；1 ⇒ 有 error（ok=false）；2 ⇒ 用法/环境错误
// （ok=false，输出前缀说明「校验器用法错误」）；其它（含超时、起不来）⇒ ok=false。
// 注意 --strict 下 warning 会让退出码变 1 而 errors 为空，此时 ok 仍然是 false。
func runValidator(ctx context.Context, validator, packRoot, draftDir string) validationResult {
	res := validationResult{Errors: []string{}, Warnings: []string{}}

	ctx, cancel := context.WithTimeout(ctx, validatorTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, validatorPythonBin(), validator, "--dir", draftDir, "--base", packRoot, "--strict")
	// PYTHONIOENCODING：服务端跑在 C locale 下时，python3 的 stdout 默认可能是
	// ASCII，中文报告会被编码错误打断。
	cmd.Env = append(os.Environ(), "PYTHONIOENCODING=utf-8")
	out, runErr := cmd.CombinedOutput()
	if len(out) > validatorOutputLimit {
		out = out[:validatorOutputLimit]
		res.Truncated = true
	}
	text := string(out)

	// 先判超时与启动失败：这两种没有退出码。
	// 注意顺序：ctx 超时时 cmd 会被杀掉，CombinedOutput 返回的是
	// *exec.ExitError（signal: killed），所以必须先看 ctx.Err()。
	var notice string
	exitCode := 0
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		exitCode = -1
		notice = fmt.Sprintf("校验器超时：执行超过 %s 未返回，已终止。", validatorTimeout)
	case errors.Is(ctx.Err(), context.Canceled):
		exitCode = -1
		notice = "校验器被取消：请求已结束。"
	default:
		var ee *exec.ExitError
		if runErr != nil {
			if errors.As(runErr, &ee) {
				exitCode = ee.ExitCode()
			} else {
				exitCode = -1
				notice = "校验器启动失败：" + runErr.Error()
			}
		}
	}
	res.ExitCode = exitCode

	// 按行前缀切分：ERROR → errors，WARN → warnings，其余进 Output。
	var plain []string
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(line, "ERROR "):
			res.Errors = append(res.Errors, strings.TrimSpace(strings.TrimPrefix(line, "ERROR ")))
		case strings.HasPrefix(line, "WARN "):
			res.Warnings = append(res.Warnings, strings.TrimSpace(strings.TrimPrefix(line, "WARN ")))
		default:
			plain = append(plain, line)
		}
	}
	res.Output = strings.Join(plain, "\n")

	switch {
	case notice != "":
		res.OK = false
		res.Output = notice + "\n" + res.Output
	case exitCode == 0:
		res.OK = true
	case exitCode == 1:
		res.OK = false
	case exitCode == validatorUsageExitCode:
		res.OK = false
		res.Output = fmt.Sprintf("校验器用法错误（退出码 %d）：校验器的用法或环境有问题，请检查校验器与知识包目录。\n%s", exitCode, res.Output)
	default:
		res.OK = false
	}
	return res
}

// knowledgeDraftValidate 处理 POST /api/knowledge/drafts/{id}/validate。
//
// 流程：查草稿（404）→ 解析校验器（503）→ 跑校验 → 把报告写回草稿行 →
// **只有校验通过才把状态置 validated**，否则保持 editing → 200 + 报告。
func (s *Server) knowledgeDraftValidate(w http.ResponseWriter, r *http.Request) {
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
	// 知识包根目录没装（config.KnowledgeDir() 返回 ""）时不直接失败：校验器
	// 还有技能目录里的只读副本这一条路，解析不到才算 503。
	packRoot := config.KnowledgeDir()
	validator, err := resolveValidator(packRoot, config.SkillDir())
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	draftDir := dr.Dir
	if draftDir == "" {
		if packRoot == "" {
			writeErr(w, 503, "未安装知识包：无法确定草稿目录")
			return
		}
		draftDir, err = draftDirFor(packRoot, dr.Product)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}

	res := runValidator(r.Context(), validator, packRoot, draftDir)
	blob, err := json.Marshal(res)
	if err != nil {
		writeErr(w, 500, "序列化校验结果失败: "+err.Error())
		return
	}
	// 只有 ok=true 才置 validated；校验没过时保持 editing（曾经是 validated 的
	// 行要降回 editing，免得拿着旧报告去采纳）。
	status := ""
	switch {
	case res.OK:
		status = "validated"
	case dr.Status == "validated":
		status = "editing"
	}
	if err := pg.UpdateKnowledgeDraft(id, status, string(blob)); err != nil {
		writeErr(w, 500, "更新草稿失败: "+err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// knowledgeDraftAdopt 处理 POST /api/knowledge/drafts/{id}/adopt。
//
// 流程：查草稿（404）→ 状态不是 validated（409）→ 报告里 ok 不为 true（409）→
// 备份原产品目录 → 把草稿文件拷进产品目录（未知文件名 ⇒ 400，不采纳）→
// 失败回滚（500）→ 成功则热重载知识包并置状态 adopted → 200。
func (s *Server) knowledgeDraftAdopt(w http.ResponseWriter, r *http.Request) {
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
	if dr.Status != "validated" {
		writeErr(w, 409, "草稿未通过校验，不能采纳")
		return
	}
	var report validationResult
	if err := json.Unmarshal([]byte(dr.Validation), &report); err != nil {
		writeErr(w, 409, "草稿未通过校验，不能采纳")
		return
	}
	if !report.OK {
		writeErr(w, 409, "草稿未通过校验，不能采纳")
		return
	}
	packRoot := config.KnowledgeDir()
	if packRoot == "" {
		writeErr(w, 503, "未安装知识包")
		return
	}
	product := dr.Product
	// 产品名口径复用 draftDirFor（越界/非法一律拒）。
	if _, err := draftDirFor(packRoot, product); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	draftDir := dr.Dir
	if draftDir == "" {
		draftDir, err = draftDirFor(packRoot, product)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	files, err := adoptableFilesIn(draftDir)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if len(files) == 0 {
		writeErr(w, 400, "草稿目录里没有可采纳的文件")
		return
	}

	productDir := filepath.Join(packRoot, product)
	backup := ""
	if info, err := os.Stat(productDir); err == nil && info.IsDir() {
		backup, err = backupProductDir(packRoot, product)
		if err != nil {
			writeErr(w, 500, "备份产品目录失败: "+err.Error())
			return
		}
	}
	if err := os.MkdirAll(productDir, 0o750); err != nil {
		rollbackProductDir(productDir, backup)
		writeErr(w, 500, "创建产品目录失败: "+err.Error())
		return
	}
	for _, name := range files {
		if err := copyKnowledgeFileTo(filepath.Join(draftDir, name), filepath.Join(productDir, name)); err != nil {
			rollbackProductDir(productDir, backup)
			writeErr(w, 500, "拷贝草稿文件失败: "+err.Error())
			return
		}
	}
	if err := pg.UpdateKnowledgeDraft(id, "adopted", ""); err != nil {
		rollbackProductDir(productDir, backup)
		writeErr(w, 500, "更新草稿状态失败: "+err.Error())
		return
	}
	// 产品目录变了：让 agent 侧的知识包缓存立刻失效，下一轮用新数据。
	agent.InvalidateKnowledgeCache()
	writeJSON(w, 200, map[string]any{"adopted": true, "backup": backup})
}

// adoptableFilesIn 列出草稿目录里可以采纳的文件，并守住白名单：
// 出现白名单之外的文件名（或子目录）⇒ 报错（⇒ 400，不采纳）。
// 点开头的名字当元数据处理，既不采纳也不拦下。
func adoptableFilesIn(draftDir string) ([]string, error) {
	entries, err := os.ReadDir(draftDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("草稿目录不存在: %s", draftDir)
		}
		return nil, fmt.Errorf("读取草稿目录失败: %w", err)
	}
	allowed := make(map[string]bool, len(adoptableFileNames))
	for _, n := range adoptableFileNames {
		allowed[n] = true
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if !allowed[name] {
			return nil, fmt.Errorf("草稿目录含未知文件 %q，不能采纳（只允许 %s）", name, strings.Join(adoptableFileNames, "、"))
		}
		if e.IsDir() {
			return nil, fmt.Errorf("草稿目录含未知目录 %q，不能采纳（只允许 %s）", name, strings.Join(adoptableFileNames, "、"))
		}
		out = append(out, name)
	}
	return out, nil
}
