package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// 漏洞知识包 Task 11 修复轮：草稿校验的「暂存包」与「指纹」。
//
// 为什么需要暂存（而不是直接把草稿目录丢给校验器）：
//
//  1. 知识包是**分层布局**——校验器 sniff_layout() 只在「一级子目录里有
//     playbook.yaml」时才按分层校验。草稿目录 <PACK_ROOT>/.drafts/<product>
//     里的 playbook.yaml 在**根上**，校验器会把它当成老单包布局，
//     于是找不到 capabilities.yaml ⇒ 一律 exit 2（用法错误）。
//     评审实测：validate 永远不置 validated、adopt 永远 409 ⇒ 生产不可用。
//  2. 校验器要看到的是「**采纳之后**的包状态」：草稿文件覆盖到产品目录上，
//     草稿没给的文件保持包里原样。这样校验结果才是真正要采纳的那份内容。
//
// 所以流程是：复制整个知识包到临时目录 → 把草稿里可采纳的文件覆盖到
// <tmp>/<product>/ → 对 <tmp> 跑校验器。
//
// 为什么需要指纹（TOCTOU）：
//
// 校验通过之后、采纳之前，草稿文件或知识包里的任何文件都可能被人（或工具）
// 改过；库里那份「ok=true」的报告已经不能代表磁盘现状。指纹把「校验时看到的
// 那份包」固化下来，采纳时重算一次，对不上就要求重新校验。
//
// 指纹覆盖**整个暂存包**（含其它产品）：跨产品检查（检查 22–24）依赖全包，
// 别的产品被采纳后本产品的校验结论可能不再成立——这是有意的。

const (
	// stagedPackDirPerm 是暂存包里新建目录的权限位。
	stagedPackDirPerm = 0o750
	// stagedPackFilePerm 是暂存包里拷贝文件的权限位。
	stagedPackFilePerm = 0o640
)

// stageExcludedDirNames 是暂存包**不**拷贝的目录名（点开头的目录另外整体跳过）：
// 这些是缓存/元数据目录，拷进去只会让指纹漂移。
var stageExcludedDirNames = map[string]bool{
	"__pycache__": true,
}

// stageKnowledgePack 复制知识包到临时目录并把草稿覆盖上去，返回暂存目录与
// 暂存包的指纹。
//
// 覆盖规则：草稿目录里**白名单内**的文件（playbook.yaml / vulns.jsonl /
// capabilities.yaml / signals.yaml）覆盖 <tmp>/<product>/ 下的同名文件；
// 草稿里其它文件（白名单外的名字）一律**不**拷进暂存包——它们在采纳阶段
// 会被 400 拒掉，没必要让它们参与校验。
//
// 暂存包里不存在的文件名保持包里原样 ⇒ 得到的正是「采纳之后」的包状态。
func stageKnowledgePack(packRoot, product, draftDir string) (stageDir, fingerprint string, err error) {
	tmp, err := os.MkdirTemp("", "artex-knowledge-stage-")
	if err != nil {
		return "", "", fmt.Errorf("创建暂存目录失败: %w", err)
	}
	// 出错时清掉暂存目录；成功时由调用方负责清理（校验完就删）。
	defer func() {
		if err != nil {
			_ = os.RemoveAll(tmp)
		}
	}()

	if err = copyPackTree(packRoot, tmp); err != nil {
		return "", "", err
	}

	productDir := filepath.Join(tmp, product)
	if err = os.MkdirAll(productDir, stagedPackDirPerm); err != nil {
		return "", "", fmt.Errorf("创建暂存产品目录失败: %w", err)
	}
	for _, name := range draftFilesToOverlay(draftDir) {
		if err = copyKnowledgeFileTo(filepath.Join(draftDir, name), filepath.Join(productDir, name)); err != nil {
			return "", "", fmt.Errorf("拷贝草稿文件 %s 到暂存包失败: %w", name, err)
		}
	}

	fingerprint, err = knowledgePackFingerprint(tmp)
	if err != nil {
		return "", "", fmt.Errorf("计算暂存包指纹失败: %w", err)
	}
	return tmp, fingerprint, nil
}

// draftFilesToOverlay 列出草稿目录里**白名单内**、且是普通文件的名字。
//
// 白名单外的名字被忽略（不报错）：校验阶段不必替采纳阶段拒绝它们。
func draftFilesToOverlay(draftDir string) []string {
	allowed := make(map[string]bool, len(adoptableFileNames))
	for _, n := range adoptableFileNames {
		allowed[n] = true
	}
	entries, err := os.ReadDir(draftDir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") || !allowed[name] || e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// copyPackTree 把知识包根目录复制到 dst：跳过所有点开头的目录（含 .drafts、
// .git）、__pycache__，符号链接既不跟随也不复制。
func copyPackTree(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return fmt.Errorf("读取知识包目录 %s 失败: %w", src, err)
	}
	if err := os.MkdirAll(dst, stagedPackDirPerm); err != nil {
		return fmt.Errorf("创建暂存目录 %s 失败: %w", dst, err)
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		if e.IsDir() {
			if stageExcludedDirNames[name] {
				continue
			}
			if err := copyPackTree(filepath.Join(src, name), filepath.Join(dst, name)); err != nil {
				return err
			}
			continue
		}
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := copyPackFile(filepath.Join(src, name), filepath.Join(dst, name), info.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}

// copyPackFile 拷贝一个普通文件（不跟随软链——调用方已经用 Lstat 判过）。
func copyPackFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("打开 %s 失败: %w", src, err)
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), stagedPackDirPerm); err != nil {
		return fmt.Errorf("创建目录 %s 失败: %w", filepath.Dir(dst), err)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return fmt.Errorf("写入 %s 失败: %w", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("拷贝 %s → %s 失败: %w", src, dst, err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("关闭 %s 失败: %w", dst, err)
	}
	return nil
}

// knowledgePackFingerprint 计算暂存包的内容指纹。
//
// 算法（validate 与 adopt 必须完全一致）：
//
//	遍历暂存根下所有**普通文件**，跳过所有点开头的目录（含 .drafts）、
//	__pycache__、.git；
//	按相对路径（相对暂存根，斜杠分隔）升序排序；
//	依次把「相对路径 + "\x00" + 文件内容 sha256 的 hex + "\n"」喂进一个 sha256；
//	最终 hex 就是指纹。
func knowledgePackFingerprint(root string) (string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if strings.HasPrefix(name, ".") {
				return fs.SkipDir
			}
			if stageExcludedDirNames[name] {
				return fs.SkipDir
			}
			return nil
		}
		// 符号链接与其它特殊文件不参与指纹（内容不固定）。
		if !d.Type().IsRegular() {
			return nil
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(files)

	h := sha256.New()
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(data)
		h.Write([]byte(rel))
		h.Write([]byte{0})
		h.Write([]byte(hex.EncodeToString(sum[:])))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
