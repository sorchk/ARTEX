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
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// 漏洞知识包 Task 11：服务端校验动作与草稿采纳。
//
// 校验为什么放在服务端而不是 agent 侧：无 shell 的 agent（no_shell 门控）拿不到
// 跑脚本的能力，校验能力必须由服务端提供。于是：
//
//	POST /api/knowledge/drafts/{id}/validate → 跑校验器，把报告写回草稿行
//	POST /api/knowledge/drafts/{id}/adopt   → 把通过校验的草稿合并进产品目录
//
// 校验器的**唯一**口径是 <PACK_ROOT>/validate.py（知识包内的规范源）。
// 技能目录里的副本 skills/vuln-knowledge-authoring/scripts/validate.py 是同步过去
// 的备份，服务端**不再**执行它：技能目录是 agent 可写目录，让服务端去执行那里的
// 脚本等于把任意代码执行的口子开给 agent（评审 C-1）。
//
// 校验为什么要「暂存包」：知识包是分层布局，校验器 sniff_layout() 只在「一级子
// 目录里有 playbook.yaml」时才按分层校验；草稿目录里的 playbook.yaml 在**根上**，
// 校验器会当成老单包布局 ⇒ 一律 exit 2 ⇒ 生产上永远校验不过。
// 于是：复制整个知识包到临时目录 → 把草稿里可采纳的文件覆盖到 <tmp>/<product>/
// → 对 <tmp> 跑校验器。得到的正是「采纳之后」的包状态。
//
// 校验器输出契约（与 knowledge/vuln/validate.py 一致，不要单方面改格式）：
//
//	ERROR <消息>   → errors
//	WARN  <消息>   → warnings
//	退出码 0 = 通过，1 = 有 error，2 = 用法/环境错误
//
// 本轮不用 --strict：基线包本身带大量 warning，--strict 会让任何草稿都必然失败。

const (
	// validatorOutputLimit 是校验器合并输出的截断上限（64 KiB）。
	validatorOutputLimit = 64 * 1024
	// validatorTimeoutDefault 是跑校验器的默认时限。
	validatorTimeoutDefault = 30 * time.Second
	// validatorUsageExitCode 是校验器的「用法/环境错误」退出码。
	validatorUsageExitCode = 2
	// validatorWaitDelay 是 cmd.Wait 的额外等待上限：管道被孙进程攥住时，
	// 超时后最多再等这么久就强行收尾并让 Wait 返回。
	validatorWaitDelay = 2 * time.Second
	// validatorRuntimeHealthyTTL 是「服务端跑得起校验器」这个预检结论的缓存时长。
	validatorRuntimeHealthyTTL = time.Minute
)

// validatorCapability 是「校验器脚本支持哪些命令行参数」的探测结论。
//
// 为什么要有它：服务端与校验器分处两层，**版本会错位**——服务端二进制会被
// 自更新换新（selfupdate 只换可执行文件），而知识包里的 validate.py 是**数据**，
// 不会被换。于是新服务端（认识 --base/--layout）可能对上旧校验器（只认识
// --dir/--strict），argparse 直接 exit 2，界面上只剩一句「用法/环境错误」。
//
// 探测结论有三种，不能混为一谈：
//
//   - conclusive=false：探测本身不可信（脚本里没有 argparse 声明，或读不到）。
//     此时**按老办法跑**，让运行期错误自己说话——不能因为一个探针失败就把校验
//     功能整体打死。
//   - conclusive=true 且 layered=false：脚本确实有 argparse 声明，但里面没有
//     --base ⇒ 它**不认识**分层校验参数。此时**拒绝校验**：旧校验器对着分层
//     暂存包会去读根层的 playbooks/、vulns/，根本看不到本次草稿的
//     <product>/playbook.yaml ⇒ 「零产品零错误」的假通过比报错更危险。
//   - conclusive=true 且 layered=true：脚本认识分层校验参数，可以正常跑。
type validatorCapability struct {
	// conclusive 为真表示探测拿到了可信的结论（脚本里确实有 argparse 声明）。
	conclusive bool
	// layered 为真表示校验器认识 --base/--layout（能按分层布局校验）。
	layered bool
	// args 是探测到的参数名列表（给人看的，失败时为空）。
	args []string
}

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
	// Fingerprint 是「校验时看到的那个暂存包」的指纹。采纳时重新算一次，
	// 对不上就要求重新校验（TOCTOU 守卫）。
	Fingerprint string `json:"fingerprint,omitempty"`
}

// resolveValidator 找到校验器脚本：<PACK_ROOT>/validate.py。
//
// 只有这一条路径：技能目录是 agent 可写目录，服务端执行那里的脚本等于给 agent
// 开任意代码执行的口子（评审 C-1）。找不到或不可信 ⇒ 报错（调用方转 503）。
//
// 可信性检查（评审 C-1）：
//   - 必须是普通文件（os.Lstat，**不**跟随符号链接）；
//   - 权限不允许 **other** 写（mode&0o002 == 0）——否则同机任何用户改一改就能
//     换掉我们要执行的脚本。
//
// 为什么只卡 other 写、不卡 group 写（评审 F6）：validate.py 在仓库里是 100644，
// 但常见的 umask 002 检出会变成 0664 ⇒ 原来的 mode&0o022 检查会把「正常的检出」
// 判成「权限过宽（0664）」，于是校验永远 503、采纳永远 409，报错还像安全事件。
// group 写意味着「该文件的所属组可以改它」，在正常部署里就是维护者自己；
// other 写才是不特定第三方。所有权检查（owner == 进程 uid）没有加：生产环境
// 里知识包可能是 root 装的、服务以别的用户跑，那会直接把正常部署打死。
func resolveValidator(packRoot string) (string, error) {
	if strings.TrimSpace(packRoot) == "" {
		return "", fmt.Errorf("未找到校验器：请把 validate.py 放到 <PACK_ROOT>/validate.py（当前知识包根目录未安装）")
	}
	path := filepath.Join(packRoot, "validate.py")
	if reason := validatorTrustIssue(path); reason != "" {
		return "", fmt.Errorf("未找到可用的校验器 %s：%s；请把 validate.py 放到 <PACK_ROOT>/validate.py", path, reason)
	}
	return path, nil
}

// validatorTrustIssue 报告 path 作为校验器脚本为什么不可信；空串＝可信。
func validatorTrustIssue(path string) string {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "文件不存在"
		}
		return "读取失败: " + err.Error()
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "是符号链接（必须是普通文件）"
	}
	if !info.Mode().IsRegular() {
		return "不是普通文件"
	}
	if info.Mode().Perm()&0o002 != 0 {
		return fmt.Sprintf("权限过宽（%04o）：不允许 other 可写", info.Mode().Perm())
	}
	return ""
}

// validatorPythonBin 返回 python3 可执行名：优先 PATH 上的 python3，找不到时退回
// /usr/bin/python3（服务端可能跑在 PATH 很干净的环境里）。
func validatorPythonBin() string {
	if _, err := exec.LookPath("python3"); err == nil {
		return "python3"
	}
	return "/usr/bin/python3"
}

// validatorCapabilityProbe 缓存「校验器脚本支持哪些参数」的探测结论。
//
// 缓存键含路径 + 大小 + 修改时间：包里的 validate.py 被换掉（更新知识包）后，
// 结论必须跟着失效，否则「换新校验器就好了」这条最直接的修法会被缓存挡住。
var validatorCapabilityProbe struct {
	mu      sync.Mutex
	path    string
	size    int64
	modTime time.Time
	result  validatorCapability
	valid   bool
}

// validatorCapabilityFor 探测校验器脚本的命令行契约（缓存）。
//
// 探测手段是**静态读脚本源码**：找出 argparse 的 `add_argument("…")` 声明，
// 看里面有没有 "--base"。于是「脚本认不认识 --base」变成一次文本判定。
//
// 为什么用静态探测而不是跑一次 `--help`：
//
//  1. **不执行**包里的脚本。校验器是数据（agent 可写目录之外的包，但仍是
//     第三方内容），服务端没必要为了「看一眼用法」去执行它；而且校验器可能有
//     副作用（跑一次就睡 5 秒、fork 孙进程——仓库自己的测试假校验器就是
//     这样的），跑一次 --help 会把「超时/杀进程组」那条路的语义搅乱。
//  2. 静态读不依赖脚本「配合」：脚本不支持 --help、或者压根不是 argparse
//     脚本时，结论就是**不可信**（conclusive=false），调用方按老办法跑——
//     **不能**因为一个探针失败就把校验功能整体打死。
//
// 判定口径：
//   - 找到 add_argument 声明且里面有 "--base" ⇒ 支持分层校验（layered=true）。
//   - 找到 add_argument 声明但**没有** "--base" ⇒ 旧版（conclusive=true,
//     layered=false）⇒ 明确拒绝（见 validatorCapabilityIssue）。
//   - 一条 add_argument 声明都找不到 ⇒ 不可信（conclusive=false）⇒ 不拦，
//     交给运行期的 argparse 报错兜底。
func validatorCapabilityFor(validator string) validatorCapability {
	info, err := os.Stat(validator)
	if err != nil {
		return validatorCapability{}
	}
	validatorCapabilityProbe.mu.Lock()
	defer validatorCapabilityProbe.mu.Unlock()
	if validatorCapabilityProbe.valid &&
		validatorCapabilityProbe.path == validator &&
		validatorCapabilityProbe.size == info.Size() &&
		validatorCapabilityProbe.modTime.Equal(info.ModTime()) {
		return validatorCapabilityProbe.result
	}
	result := probeValidatorCapability(validator)
	validatorCapabilityProbe.path = validator
	validatorCapabilityProbe.size = info.Size()
	validatorCapabilityProbe.modTime = info.ModTime()
	validatorCapabilityProbe.result = result
	validatorCapabilityProbe.valid = true
	return result
}

// validatorSourceLimit 是探测时读入脚本源码的大小上限：校验器脚本是几 KB 的
// Python 文件，1 MiB 足够；超了就不信这个脚本（结论不可信 ⇒ 不拦）。
const validatorSourceLimit = 1 << 20

// addArgumentPattern 匹配 argparse 的参数声明：`add_argument("--base", …)`。
//
// 允许 `(` 与参数名之间有换行与空白（仓库里的真实校验器就是这么写的：
// `ap.add_argument(\n    "--base",\n    default=None,`）。
var addArgumentPattern = regexp.MustCompile(`add_argument\(\s*['"](--[^'"]+)['"]`)

// probeValidatorCapability 静态读脚本源码并解读它的参数声明。
func probeValidatorCapability(validator string) validatorCapability {
	data, err := os.ReadFile(validator)
	if err != nil || len(data) == 0 || len(data) > validatorSourceLimit {
		return validatorCapability{}
	}
	matches := addArgumentPattern.FindAllSubmatch(data, -1)
	if len(matches) == 0 {
		// 没有 argparse 声明 ⇒ 判不出它认不认识 --base ⇒ 不可信。
		return validatorCapability{}
	}
	var args []string
	layered := false
	for _, m := range matches {
		name := string(m[1])
		args = append(args, name)
		if name == "--base" {
			layered = true
		}
	}
	return validatorCapability{
		conclusive: true,
		layered:    layered,
		args:       args,
	}
}

// validatorCapabilityIssue 返回「校验器与知识包版本错位」的可照做提示；没问题时
// 返回空串。
//
// 触发条件只有一个：探测结论**可信**（脚本里确实有 argparse 声明）且声明里
// 没有 --base —— 即包里的校验器是**不认识分层校验参数**的旧版。
//
// 为什么必须在这里拦下来（而不是让 argparse 自己报错）：
//
//  1. argparse 的原话（"unrecognized arguments: --base"）对人没有可操作性；
//     它只说明「版本对不上」，不说「该换哪个文件、换到哪」。
//  2. 更要命的是：**去掉 --base 就能跑**的旧校验器对着暂存包会**假通过**。
//     暂存包是分层布局（<product>/playbook.yaml），旧校验器只认老单包布局
//     （playbooks/ + vulns/），它看到的是包里原封不动的旧文件，**根本看不到本次
//     草稿** ⇒「零产品零错误」。这比报错危险得多：报告说通过了，实际没校验。
//
// 所以口径是：**能力对不上就明确报错，绝不放行**。探测不可信（conclusive=false）
// 时**不拦**——探针失败不等于校验器不行，不能因为探针坏了就把校验功能打死。
func validatorCapabilityIssue(validator string) string {
	cap := validatorCapabilityFor(validator)
	if !cap.conclusive || cap.layered {
		return ""
	}
	return staleValidatorNotice(validator, cap.args)
}

// staleValidatorNotice 是「包里的校验器过旧、不认识分层校验参数」的可照做提示。
//
// 这段话是**同一个事实的两个入口**共用的一份文案：
//   - 预检发现（探测到参数声明里没有 --base）⇒ 压根不跑校验器，直接报这句；
//   - 运行期发现（校验器自己 exit 2 并说「unrecognized arguments: --base」）⇒
//     校验器已经跑过了，报告里补这句。
//
// 两条路径必须说同一件事，否则用户会看到两种口径的「版本错位」。
func staleValidatorNotice(validator string, knownArgs []string) string {
	usage := "（未能读取其参数声明）"
	if len(knownArgs) > 0 {
		usage = "已声明的参数：" + strings.Join(knownArgs, "、")
	}
	return fmt.Sprintf(
		"知识包里的校验器过旧，不支持分层校验（不认识 --base），已拒绝校验。\n"+
			"校验器：%s\n"+
			"当前能力：%s\n"+
			"为什么必须停下来：服务端把草稿覆盖到暂存包的**分层布局**"+
			"（<product>/playbook.yaml）之后再校验，旧校验器只认老单包布局"+
			"（playbooks/ + vulns/），它看不到本次草稿，会「零产品零错误」地假通过。\n"+
			"怎么修：把该文件更新成支持 --base 的版本"+
			"（仓库规范源是 knowledge/vuln/validate.py，技能目录里的副本是它的同步副本）；"+
			"若它在镜像里，重建派生镜像（Dockerfile.artex-deps 会把 knowledge/vuln/ 装进镜像）后重新部署，再校验一次。",
		validator, usage)
}

// validatorRuntimeProbe 缓存「服务端跑得起校验器」这个预检结论。
var validatorRuntimeProbe struct {
	mu          sync.Mutex
	healthyAt   time.Time
	yamlMissing bool
	yamlChecked time.Time
}

// validatorRuntimeIssue 报告服务端**跑不起校验器**的原因；空串＝环境可用。
//
// 校验器是 Python 脚本（<PACK_ROOT>/validate.py）：没有 python3 时它压根起不来，
// 报告里就只剩一句「校验器没有给出具体错误」，用户完全无从下手。运行镜像
// （debian:bookworm-slim）默认不带 python3 ⇒ 这不是假想场景。
//
// 这里**只**查 python3 本身，不查 PyYAML：PyYAML 缺失时校验器自己会打印
// 「需要 PyYAML: pip install pyyaml」并 exit 2，那条原文会进报告，由
// explainValidationFailure 兜住；在服务端硬查 PyYAML 会把「环境少个包」变成
// 「校验功能直接不可用」，而那句原文已经够用户照着装了。
// （PyYAML 只在**已经失败且退出码是 2**时由 validatorPyYAMLMissing 补一句
// 安装提示，那属于「锦上添花的解释」，不属于准入条件。）
//
// 结论为「可用」时缓存 validatorRuntimeHealthyTTL（省掉每次校验的 LookPath）；
// 结论为「不可用」时**不缓存** ⇒ 用户刚装好 python3 就能立刻重试，不用等。
func validatorRuntimeIssue() string {
	validatorRuntimeProbe.mu.Lock()
	defer validatorRuntimeProbe.mu.Unlock()
	if !validatorRuntimeProbe.healthyAt.IsZero() &&
		time.Since(validatorRuntimeProbe.healthyAt) < validatorRuntimeHealthyTTL {
		return ""
	}
	if !validatorPythonAvailable() {
		return "找不到 python3：校验器是 Python 脚本（<PACK_ROOT>/validate.py），" +
			"请在服务端安装 python3 与 PyYAML（Debian/Ubuntu：apt install python3 python3-yaml）"
	}
	validatorRuntimeProbe.healthyAt = time.Now()
	return ""
}

// validatorPythonAvailable 报告 python3 是否真的可用：PATH 上有，或者
// /usr/bin/python3 在且可执行。
func validatorPythonAvailable() bool {
	if _, err := exec.LookPath("python3"); err == nil {
		return true
	}
	info, err := os.Stat("/usr/bin/python3")
	if err != nil || info.IsDir() {
		return false
	}
	return info.Mode().Perm()&0o111 != 0
}

// validatorPyYAMLMissing 报告校验器用的那个 python3 能不能 import yaml。
//
// 用途只有一个：校验失败且退出码是 2 时补一句可操作的提示。退出码 2 是校验器
// 的「用法/环境错误」口径，而**缺 PyYAML** 是它最常见的原因（validate.py 打印
// 「需要 PyYAML: pip install pyyaml」后 exit 2，既不打 ERROR 行也不打 WARN 行）。
//
// 这里**不**拿它当准入条件：缺 PyYAML 不该让整个校验功能变成不可用，校验器自己
// 的话已经够用户照着装；只有退出码 2 时才用它把话补全。
//
// 结论缓存 validatorRuntimeHealthyTTL：装好 PyYAML 后最多等一分钟就能生效。
func validatorPyYAMLMissing() bool {
	validatorRuntimeProbe.mu.Lock()
	defer validatorRuntimeProbe.mu.Unlock()
	if !validatorRuntimeProbe.yamlChecked.IsZero() &&
		time.Since(validatorRuntimeProbe.yamlChecked) < validatorRuntimeHealthyTTL {
		return validatorRuntimeProbe.yamlMissing
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, validatorPythonBin(), "-c", "import yaml")
	missing := cmd.Run() != nil
	validatorRuntimeProbe.yamlMissing = missing
	validatorRuntimeProbe.yamlChecked = time.Now()
	return missing
}

// boundedBuffer 是一个有上限的输出缓冲区：写到上限就停止接收并记下 truncated，
// 但**不**阻塞写入方（孙进程继续写，管道被丢弃的数据不会撑爆内存）。
type boundedBuffer struct {
	mu        sync.Mutex
	buf       []byte
	limit     int
	truncated bool
}

// Write 实现 io.Writer：超出上限的数据被丢弃并标记 truncated。
func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.buf) >= b.limit {
		b.truncated = true
		return len(p), nil
	}
	room := b.limit - len(b.buf)
	if len(p) > room {
		b.buf = append(b.buf, p[:room]...)
		b.truncated = true
		return len(p), nil
	}
	b.buf = append(b.buf, p...)
	return len(p), nil
}

// String 返回已收集的内容。
func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// Truncated 报告内容是否被截断过。
func (b *boundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

// runValidator 跑一次校验器并解析其输出。
//
// 命令行固定为 python3 <validator> --dir <stageDir> --base <stageDir>：
// 两个都指暂存包 ⇒ 校验器嗅探出分层布局（<tmp>/<product>/playbook.yaml 存在），
// 基线词表也取自同一份暂存包。
//
// 不带 --strict：基线包自带大量 warning，--strict 会让任何草稿都必然失败。
// 退出码语义：0 ⇒ ok=true；1 ⇒ 有 error（ok=false）；2 ⇒ 用法/环境错误
// （ok=false，输出前缀说明「校验器用法错误」）；其它（含超时、起不来）⇒ ok=false。
//
// 返回三份东西：
//   - res：退出码、ok、输出（不含 notice 前缀）；
//   - rawText：校验器的原始合并输出（供调用方按产品过滤 error/warning）；
//   - notice：超时/取消/用法错误这类「人话说明」，由调用方拼到 Output 前面
//     （调用方会重算 res.Output，过早写进去会被覆盖）。
func runValidator(ctx context.Context, validator, stageDir string, timeout time.Duration) (validationResult, string, string) {
	res := validationResult{Errors: []string{}, Warnings: []string{}}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	out := &boundedBuffer{limit: validatorOutputLimit}
	cmd := exec.CommandContext(ctx, validatorPythonBin(), validator, "--dir", stageDir, "--base", stageDir)
	// PYTHONIOENCODING：服务端跑在 C locale 下时，python3 的 stdout 默认可能是
	// ASCII，中文报告会被编码错误打断。
	cmd.Env = append(os.Environ(), "PYTHONIOENCODING=utf-8")
	// 管道：stdout/stderr 合并到同一个有界 writer。
	cmd.Stdout = out
	cmd.Stderr = out
	// 孙进程可能攥着管道不放（cmd.Wait 会一直等）：给 Wait 一个额外的上限，
	// 超时后 Wait 返回，进程被杀掉。
	cmd.WaitDelay = validatorWaitDelay
	// 自己开进程组：超时时能杀掉**整个进程组**（校验器 fork 出来的孙进程）。
	setProcessGroup(cmd)
	// ctx 到期时，默认行为只杀主进程——孙进程（fork 出来的）会活下来并继续
	// 攥着管道。这里改成先杀整个进程组，再杀主进程。
	cmd.Cancel = func() error {
		killProcessGroup(cmd)
		if cmd.Process != nil {
			return cmd.Process.Kill()
		}
		return nil
	}

	runErr := cmd.Run()
	if out.Truncated() {
		res.Truncated = true
	}
	text := out.String()

	// 先判超时与启动失败：这两种没有退出码。
	// 注意顺序：ctx 超时时 cmd 会被杀掉，Run 返回的是 *exec.ExitError
	// （signal: killed），所以必须先看 ctx.Err()。
	var notice string
	exitCode := 0
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		exitCode = -1
		notice = fmt.Sprintf("校验器超时：执行超过 %s 未返回，已终止（整个进程组已杀掉）。", timeout)
	case errors.Is(ctx.Err(), context.Canceled):
		exitCode = -1
		notice = "校验器被取消：请求已结束。"
	default:
		var ee *exec.ExitError
		if runErr != nil {
			if errors.As(runErr, &ee) {
				exitCode = ee.ExitCode()
				if exitCode < 0 {
					// ExitCode() 在「进程被信号杀死」时返回 -1：这不是校验器
					// 自己报出来的退出码，而是进程被外部干掉（最常见：被系统
					// 的 OOM killer 杀掉，或被 supervisor 杀掉）。没有这句
					// 提示的话，报告里就只剩「退出码 -1」一个谜。
					notice = "校验器被信号终止（退出码 -1）：进程可能被系统 OOM 杀掉或被外部中断，" +
						"请检查服务端内存与运行环境。"
				}
			} else {
				exitCode = -1
				notice = "校验器启动失败：" + runErr.Error()
			}
		}
	}
	res.ExitCode = exitCode

	// 报错/警告的切分与过滤由调用方做（filterValidatorOutput）：只有它知道
	// 本次草稿的产品名。这里只把「非 ERROR/WARN 的行」放进 Output。
	var plain []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "ERROR ") || strings.HasPrefix(line, "WARN ") {
			continue
		}
		plain = append(plain, line)
	}
	res.Output = strings.Join(plain, "\n")

	switch {
	case notice != "":
		res.OK = false
	case exitCode == 0:
		res.OK = true
	case exitCode == 1:
		res.OK = false
	case exitCode == validatorUsageExitCode:
		res.OK = false
		notice = fmt.Sprintf("校验器用法错误（退出码 %d）：校验器的用法或环境有问题，请检查校验器与知识包目录。", exitCode)
	default:
		res.OK = false
	}
	return res, text, notice
}

// filterValidatorOutput 按「只关心本次草稿」的口径过滤校验器输出：
//   - ERROR 行**全部**保留（可能有全局口径的错误）；
//   - WARN 行只保留定位（where）以 <product> 开头的（基线包的噪音警告丢掉）；
//   - 其余（汇总行等）进 Output。
//
// where 是冒号前的部分：`log4j2/playbook.yaml`、`log4j2` 这样的产品相对定位。
func filterValidatorOutput(text, product string) (errorsOut, warningsOut []string, plain string) {
	var plainLines []string
	for _, line := range strings.Split(text, "\n") {
		switch {
		case strings.HasPrefix(line, "ERROR "):
			errorsOut = append(errorsOut, strings.TrimSpace(strings.TrimPrefix(line, "ERROR ")))
		case strings.HasPrefix(line, "WARN "):
			msg := strings.TrimSpace(strings.TrimPrefix(line, "WARN "))
			if warningBelongsToProduct(msg, product) {
				warningsOut = append(warningsOut, msg)
			}
		default:
			plainLines = append(plainLines, line)
		}
	}
	return errorsOut, warningsOut, strings.Join(plainLines, "\n")
}

// explainValidationFailure 在「校验没通过、但校验器没产出任何 ERROR 行」时，
// 拼出一条**能照着改**的原因。
//
// 为什么必须有这一步：前端只渲染 errors，errors 为空 ⇒ 界面上只剩「校验器没有
// 给出具体错误」这句话，而真实原因（超时 / 被信号杀掉 / 退出码 2 的环境问题 /
// PyYAML 缺失的原文）其实躺在 Output 里没人看。
//
// 覆盖的真实场景：
//   - 退出码 2：校验器的「用法/环境错误」。最常见的是缺 PyYAML ——
//     knowledge/vuln/validate.py 会打印「需要 PyYAML: pip install pyyaml」后
//     exit 2，既不是 0 也不是 1，且**没有 ERROR 行**。
//   - 退出码 -1：超时、被取消、被信号终止（OOM）。
//   - 其它非零退出码：校验器自己说了不算，但没打出 ERROR 行。
func explainValidationFailure(res validationResult, notice string) string {
	reason := ""
	switch {
	case res.ExitCode < 0:
		reason = fmt.Sprintf("校验器异常退出（退出码 %d）", res.ExitCode)
	case res.ExitCode == validatorUsageExitCode:
		reason = fmt.Sprintf("校验器用法/环境错误（退出码 %d）", res.ExitCode)
		// argparse 的「不认识这个参数」是版本错位最常见的形态：服务端固定传
		// --base，包里的校验器若还是旧版就会这样报。把参数名挑出来，用户才
		// 知道是「校验器太旧」而不是「包写错了」。
		if args := argparseUnknownArgs(res.Output); len(args) > 0 {
			reason = fmt.Sprintf("校验器用法/环境错误（退出码 %d）：校验器不认识参数 %s",
				res.ExitCode, strings.Join(args, "、"))
		}
	case res.ExitCode != 0:
		reason = fmt.Sprintf("校验器以退出码 %d 结束，但没有输出错误明细", res.ExitCode)
	default:
		reason = "校验器没有通过"
	}
	// 细节 = notice（超时/取消/用法错误的原话）+ 输出尾部几行。
	var details []string
	if strings.TrimSpace(notice) != "" {
		details = append(details, strings.TrimSpace(notice))
	}
	if tail := summarizeValidatorOutput(res.Output); tail != "" {
		details = append(details, tail)
	}
	if len(details) == 0 {
		return reason
	}
	return reason + "：" + strings.Join(details, "；")
}

// argparseUnknownArgs 从 argparse 的报错里挑出「它不认识」的参数名。
//
// argparse 的形态是 `prog: error: unrecognized arguments: --base /tmp/xxx`。
// 认出它就能把「用法错误」翻译成「版本错位，参数不认识」。
func argparseUnknownArgs(output string) []string {
	const marker = "unrecognized arguments:"
	idx := strings.Index(output, marker)
	if idx < 0 {
		return nil
	}
	rest := output[idx+len(marker):]
	if nl := strings.IndexAny(rest, "\r\n"); nl >= 0 {
		rest = rest[:nl]
	}
	fields := strings.Fields(rest)
	var out []string
	for _, f := range fields {
		if strings.HasPrefix(f, "-") {
			out = append(out, f)
		}
	}
	return out
}

// summarizeValidatorOutput 从校验器输出里摘出**最有信息量的几行**当细节。
//
// 只取尾部几行：validate.py 的顺序是「先 WARN 后 ERROR」，尾部才是结论；
// 头部通常是一堆环境信息（python 版本、路径）。每行截断、总量截断，避免把
// 整份输出塞进一条错误里。
func summarizeValidatorOutput(output string) string {
	lines := strings.Split(output, "\n")
	var picked []string
	for i := len(lines) - 1; i >= 0 && len(picked) < 3; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		picked = append([]string{line}, picked...)
	}
	const maxLine = 200
	for i, line := range picked {
		if len(line) > maxLine {
			picked[i] = line[:maxLine] + "…"
		}
	}
	detail := strings.Join(picked, "；")
	const maxDetail = 500
	if len(detail) > maxDetail {
		detail = detail[:maxDetail] + "…"
	}
	return detail
}

// warningBelongsToProduct 报告一条警告是不是本次草稿产品的。
// where = 冒号前的路径或产品名（`log4j2/playbook.yaml`、`log4j2`、
// `log4j2/playbook.yaml#entries[0]`）。属于本产品 ⇔ where 的第一段等于产品名。
func warningBelongsToProduct(msg, product string) bool {
	if product == "" {
		return false
	}
	where := msg
	if i := strings.Index(where, ":"); i >= 0 {
		where = where[:i]
	}
	where = strings.TrimSpace(where)
	if where == "" {
		return false
	}
	// 第一段（产品名）匹配即可。
	head := where
	if i := strings.IndexAny(head, "/#"); i >= 0 {
		head = head[:i]
	}
	return head == product
}

// knowledgeDraftValidate 处理 POST /api/knowledge/drafts/{id}/validate。
//
// 流程：查草稿（404）→ 解析校验器（503）→ 暂存知识包并覆盖草稿（400）→
// 跑校验 → 把报告写回草稿行 → **只有校验通过才把状态置 validated**，
// 否则保持 editing（曾经是 validated 的行要降回 editing 并**清空旧报告**）。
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
	packRoot := config.KnowledgeDir()
	if packRoot == "" {
		writeErr(w, 503, "未安装知识包")
		return
	}
	validator, err := resolveValidator(packRoot)
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	// 校验器是 Python 脚本：环境不全（没有 python3）时它压根跑不起来，而
	// 「跑不起来」在报告里只是一句没有细节的失败。先查环境，给一句能照做的
	// 提示（503 ⇒ 前端 toast 直接把这句话显示出来）。
	if issue := validatorRuntimeIssue(); issue != "" {
		writeErr(w, 503, "校验器运行环境不可用："+issue)
		return
	}
	// 草稿目录必须落在 <PACK_ROOT>/.drafts/<product> 之下（归属守卫）。
	draftDir, err := s.resolveDraftDir(packRoot, dr)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 草稿必须有 playbook.yaml：没有它，暂存包里的 <product>/ 不会被校验器当成
	// 产品目录，校验器会「零产品零错误」地假通过。
	if !draftHasPlaybook(draftDir) {
		writeErr(w, 400, "草稿缺少 playbook.yaml：无法校验（没有 playbook.yaml 的产品目录不会被校验器识别）")
		return
	}
	// **校验器与知识包的版本要对得上**：服务端固定传 --base（分层校验口径），
	// 包里的校验器若还是不认识 --base 的旧版，argparse 会直接 exit 2，界面上
	// 只剩一句「用法/环境错误」。更糟的是：旧校验器对着分层暂存包根本看不到
	// 本次草稿的 <product>/playbook.yaml ⇒「零产品零错误」的假通过。
	// 所以这里在跑之前就把版本错位挑明，而不是等 argparse 报天书。
	if issue := validatorCapabilityIssue(validator); issue != "" {
		writeErr(w, 503, issue)
		return
	}

	stageDir, fingerprint, err := stageKnowledgePack(packRoot, dr.Product, draftDir)
	if err != nil {
		writeErr(w, 500, "暂存知识包失败: "+err.Error())
		return
	}
	defer os.RemoveAll(stageDir)

	res, rawText, notice := runValidator(r.Context(), validator, stageDir, s.validatorTimeout())
	res.Fingerprint = fingerprint
	// 过滤输出：只关心本次草稿产品的噪音警告。
	res.Errors, res.Warnings, res.Output = filterValidatorOutput(rawText, dr.Product)
	// 过滤之后 errors 变了 ⇒ ok 要按过滤后的口径重算。
	res.OK = len(res.Errors) == 0 && res.ExitCode == 0
	// **失败必须有原因**：校验器非零退出却没产出 ERROR 行时（缺 PyYAML ⇒
	// exit 2、被信号杀掉、超时、输出被截断……），errors 会是空的 ⇒ 前端只剩
	// 一句「校验器没有给出具体错误」。这里把原因提升成一条 error，让界面上
	// 出现的是**能照着改**的话。
	if !res.OK && len(res.Errors) == 0 {
		res.Errors = append(res.Errors, explainValidationFailure(res, notice))
	}
	// 退出码 2 是校验器的「用法/环境错误」口径，缺 PyYAML 是它最常见的原因：
	// 补一句能照着装的提示（不装的话用户只能自己猜）。
	if !res.OK && res.ExitCode == validatorUsageExitCode && validatorPyYAMLMissing() {
		res.Errors = append(res.Errors,
			"提示：校验器需要 PyYAML 才能运行，请在服务端安装它"+
				"（Debian/Ubuntu：apt install python3-yaml；或 pip install pyyaml）")
	}
	// 运行期才发现「不认识 --base」⇒ 预检当时没能判定（探针不可信），
	// 但校验器自己说清楚了。此时补同一份「校验器过旧」的提示，两条路径口径一致。
	//
	// 只认 --base：服务端只传这一个新参数（--dir/--strict 旧版也认），所以
	// 「不认识 --base」精确地等价于「校验器过旧」；别的参数名一律不算。
	if !res.OK && res.ExitCode == validatorUsageExitCode && slices.Contains(argparseUnknownArgs(rawText), "--base") {
		res.Errors = append(res.Errors, staleValidatorNotice(validator, nil))
	}
	// notice（超时/取消/用法错误）排在输出最前面。
	if notice != "" {
		res.Output = notice + "\n" + res.Output
	}
	// 输出被截断 ⇒ 校验器后面打的 ERROR 行可能整段丢了（validate.py 是先打
	// WARN 再打 ERROR），必须说清楚，否则「没错误」会被误读成「没问题」。
	if !res.OK && res.Truncated {
		res.Errors = append(res.Errors, fmt.Sprintf(
			"校验器输出超过 %d KiB 被截断，错误明细可能不完整（完整输出请看服务端日志）",
			validatorOutputLimit/1024))
	}

	blob, err := json.Marshal(res)
	if err != nil {
		writeErr(w, 500, "序列化校验结果失败: "+err.Error())
		return
	}
	// 只有 ok=true 才置 validated；校验没过时保持 editing（曾经是 validated 的
	// 行要降回 editing，免得拿着旧报告去采纳）。
	switch {
	case res.OK:
		if err := pg.UpdateKnowledgeDraft(id, "validated", string(blob)); err != nil {
			writeErr(w, 500, "更新草稿失败: "+err.Error())
			return
		}
	case dr.Status == "validated":
		// 曾经通过、这次没过 ⇒ 状态降回 editing，并**清空旧的报告**
		// （否则库里留着一份 ok=true 的旧报告）。
		if err := pg.ClearKnowledgeDraftValidation(id, "editing"); err != nil {
			writeErr(w, 500, "更新草稿失败: "+err.Error())
			return
		}
	default:
		if err := pg.UpdateKnowledgeDraft(id, "", string(blob)); err != nil {
			writeErr(w, 500, "更新草稿失败: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, res)
}

// resolveDraftDir 解析草稿目录，并守住「必须落在 <PACK_ROOT>/.drafts/<product>
// 之下」这条归属边界。
//
// 归属判定复用 knowledge_drafts.go 的 classifyDraftDir 口径（词法 + 符号链接
// 解析都判）：草稿目录在包外、嵌套多层、指向 .drafts 自身、经符号链接指向包外
// ⇒ 一律拒绝（评审 I-5）。
func (s *Server) resolveDraftDir(packRoot string, dr db.KnowledgeDraft) (string, error) {
	want, err := draftDirFor(packRoot, dr.Product)
	if err != nil {
		return "", err
	}
	dir := dr.Dir
	if strings.TrimSpace(dir) == "" {
		return want, nil
	}
	ownership, err := classifyDraftDir(packRoot, dir)
	if err != nil {
		return "", fmt.Errorf("校验草稿目录失败: %w", err)
	}
	switch ownership {
	case draftDirOwned:
		return dir, nil
	case draftDirMissing:
		return "", fmt.Errorf("草稿目录不存在: %s", dir)
	default:
		return "", fmt.Errorf("草稿目录不在知识包的 %s 之下，拒绝操作", draftsDirName)
	}
}

// draftHasPlaybook 报告草稿目录里有没有 playbook.yaml。
func draftHasPlaybook(draftDir string) bool {
	info, err := os.Lstat(filepath.Join(draftDir, "playbook.yaml"))
	return err == nil && info.Mode().IsRegular()
}

// knowledgeDraftAdopt 处理 POST /api/knowledge/drafts/{id}/adopt。
//
// 流程：查草稿（404）→ 状态不是 validated（409）→ 报告里 ok 不为 true（409）→
// 归属守卫（400）→ **重算指纹比对**（409）→ 备份原产品目录 → 把草稿文件拷进
// 产品目录（未知文件名 ⇒ 400，不采纳）→ 失败回滚（500）→ 成功则热重载知识包
// 并置状态 adopted → 200。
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
	// 归属守卫：草稿目录必须落在 <PACK_ROOT>/.drafts/<product> 之下。
	draftDir, err := s.resolveDraftDir(packRoot, dr)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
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

	// 产品级写锁：采纳与写回共用（见 knowledge_lock.go）。
	//
	// 锁从**暂存之前**就开始持有：暂存会把当前产品目录复制进暂存树，采纳
	// 之后又要覆盖产品目录；不串行化的话，写回可能正好在「暂存完成」与
	// 「覆盖目录」之间插进来，于是采纳覆盖掉写回的结果、写回的回滚又覆盖
	// 掉已采纳（已指纹校验）的树。
	productDir := filepath.Join(packRoot, product)
	unlock := s.lockKnowledgeProduct(product)
	defer unlock()
	if s.knowledgeFaultHook != nil {
		s.knowledgeFaultHook("locked", product, productDir, "")
	}

	// TOCTOU 守卫：重新暂存一次并重算指纹，与报告里的不一致 ⇒ 要求重新校验。
	//
	// stageDir 一路留到拷贝阶段：指纹算在**这棵暂存树**上，那么被采纳的字节就
	// 必须来自这棵树。之前这里在 if 里 defer 掉 stageDir，拷贝阶段又从**活的
	// 草稿目录** draftDir 读 ⇒ 校验的是快照 A、采纳的是当时的 B（评审 F4：
	// 守卫验的是一份它并不消费的快照）。暂存树一直活到拷贝结束，两边才是同一份。
	stageDir := ""
	if report.Fingerprint != "" {
		dir, fingerprint, err := stageKnowledgePack(packRoot, product, draftDir)
		if err != nil {
			writeErr(w, 500, "暂存知识包失败: "+err.Error())
			return
		}
		defer os.RemoveAll(dir)
		if fingerprint != report.Fingerprint {
			writeErr(w, 409, "草稿或知识包已变更，请重新校验")
			return
		}
		stageDir = dir
	}

	backup := ""
	if info, err := os.Stat(productDir); err == nil && info.IsDir() {
		backup, err = backupProductDir(packRoot, product)
		if err != nil {
			writeErr(w, 500, "备份产品目录失败: "+err.Error())
			return
		}
	}
	if err := os.MkdirAll(productDir, 0o750); err != nil {
		if rerr := s.rollbackProductDir(product, productDir, backup); rerr != nil {
			s.knowledgeRollbackFailed(w, product, backup, "创建产品目录失败", rerr)
			return
		}
		writeErr(w, 500, "创建产品目录失败: "+err.Error())
		return
	}
	srcDir := adoptSourceDir(stageDir, product, draftDir)
	for _, name := range files {
		src := filepath.Join(srcDir, name)
		if stageDir != "" {
			// 暂存树里没有它 ⇒ 暂存之后草稿目录又变了（新增、或被换成软链）。
			// 绝不能回退去读草稿目录，否则又回到「校验一份、采纳另一份」。
			if _, serr := os.Lstat(src); serr != nil {
				if rerr := s.rollbackProductDir(product, productDir, backup); rerr != nil {
					s.knowledgeRollbackFailed(w, product, backup, "草稿已变更", rerr)
					return
				}
				writeErr(w, 409, "草稿已变更（"+name+" 不在校验过的快照里），请重新校验")
				return
			}
		}
		if err := copyKnowledgeFileTo(src, filepath.Join(productDir, name)); err != nil {
			if rerr := s.rollbackProductDir(product, productDir, backup); rerr != nil {
				s.knowledgeRollbackFailed(w, product, backup, "拷贝草稿文件失败", rerr)
				return
			}
			writeErr(w, 500, "拷贝草稿文件失败: "+err.Error())
			return
		}
	}
	if err := pg.UpdateKnowledgeDraft(id, "adopted", ""); err != nil {
		if rerr := s.rollbackProductDir(product, productDir, backup); rerr != nil {
			s.knowledgeRollbackFailed(w, product, backup, "更新草稿状态失败", rerr)
			return
		}
		writeErr(w, 500, "更新草稿状态失败: "+err.Error())
		return
	}
	// 产品目录变了：让 agent 侧的知识包缓存立刻失效，下一轮用新数据。
	agent.InvalidateKnowledgeCache()
	writeJSON(w, 200, map[string]any{"adopted": true, "backup": backup})
}

// validatorTimeout 返回跑校验器的时限。
func (s *Server) validatorTimeout() time.Duration {
	if s.validatorTimeoutOverride > 0 {
		return s.validatorTimeoutOverride
	}
	return validatorTimeoutDefault
}

// adoptSourceDir 返回采纳时**读取字节**的那棵树。
//
// 有暂存包时就是暂存包里的产品目录——它正是算指纹的那棵树，采纳它才等于「采纳
// 校验过的内容」；没有指纹（老报告）时才退回活的草稿目录，那是唯一的来源。
func adoptSourceDir(stageDir, product, draftDir string) string {
	if stageDir == "" {
		return draftDir
	}
	return filepath.Join(stageDir, product)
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
