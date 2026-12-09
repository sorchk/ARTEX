package server

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// 漏洞知识包 Task 11：产品目录备份。
//
// 采纳草稿前，原来的 <PACK_ROOT>/<product> 会被整个挪到
// <PACK_ROOT>/.drafts/<product>.bak.<UTC yyyymmddhhmmss>，这样：
//   - 采纳出问题时可以把备份挪回去（回滚）；
//   - 人也可以手动比对/回退。
//
// 这个函数独立成文件是因为 Task 12（PUT 直接写回产品目录）要用同一套备份机制，
// 两边必须落在一处，否则备份目录的命名会漂移。

// backupProductDir 把 <packRoot>/<product> 备份到
// <packRoot>/.drafts/<product>.bak.<UTC yyyymmddhhmmss>，返回备份目录的绝对路径。
//
// 优先用 os.Rename（同盘时是原子的）；跨设备时退化为「复制后删除」。
// 产品名口径复用 draftDirFor，非法/越界的名字一律拒绝。
func backupProductDir(packRoot, product string) (string, error) {
	if _, err := draftDirFor(packRoot, product); err != nil {
		return "", err
	}
	src := filepath.Join(packRoot, product)
	info, err := os.Stat(src)
	if err != nil {
		return "", fmt.Errorf("产品目录 %s 不存在: %w", src, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("产品路径 %s 不是目录", src)
	}
	draftsRoot := filepath.Join(packRoot, draftsDirName)
	if err := os.MkdirAll(draftsRoot, 0o750); err != nil {
		return "", fmt.Errorf("创建备份根目录失败: %w", err)
	}
	base := product + ".bak." + time.Now().UTC().Format("20060102150405")
	dst := filepath.Join(draftsRoot, base)
	// 撞名**不**补序号（评审 D-10）：补序号会把备份散成
	// <product>.bak.<ts>-2 / -3，人根本认不出哪份才是最新的一次备份，
	// 回滚时容易挑错。之前的行为是静默改名 ⇒ 备份目录名不可预测。
	if _, err := os.Lstat(dst); err == nil {
		return "", fmt.Errorf("备份目录 %s 已存在：请稍后重试或手动清理旧备份", dst)
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("检查备份目录 %s 失败: %w", dst, err)
	}
	if err := os.Rename(src, dst); err != nil {
		// 跨设备（EXDEV）等失败：复制后删除。
		if cerr := copyKnowledgeTree(src, dst); cerr != nil {
			return "", fmt.Errorf("备份产品目录失败: %w", err)
		}
		if rerr := os.RemoveAll(src); rerr != nil {
			return "", fmt.Errorf("清理原产品目录失败: %w", rerr)
		}
	}
	return dst, nil
}

// rollbackProductDir 在采纳失败时把产品目录恢复原状：
// 有备份 ⇒ 删掉写了一半的产品目录并把备份挪回去；没有备份 ⇒ 删掉新建的产品目录。
func rollbackProductDir(productDir, backup string) {
	if backup != "" {
		_ = os.RemoveAll(productDir)
		if err := os.Rename(backup, productDir); err != nil {
			// 跨设备：复制回去再删备份。
			if cerr := copyKnowledgeTree(backup, productDir); cerr == nil {
				_ = os.RemoveAll(backup)
			}
		}
		return
	}
	_ = os.RemoveAll(productDir)
}

// copyKnowledgeFileTo 把 src 的内容拷到 dst（保留权限位）。
//
// 源必须是**普通文件**：符号链接一律拒绝（评审 D-7）。
// 之前这里用 os.Open + Stat（跟随软链），软链会把包外的内容拷进知识包，
// 绕过「文件必须在包里」的边界。
func copyKnowledgeFileTo(src, dst string) error {
	// Lstat：不跟随软链，先看 src 本身是什么。
	lst, err := os.Lstat(src)
	if err != nil {
		return fmt.Errorf("读取 %s 属性失败: %w", src, err)
	}
	if lst.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("拒绝拷贝符号链接: %s 是符号链接", src)
	}
	if !lst.Mode().IsRegular() {
		return fmt.Errorf("拒绝拷贝非普通文件: %s 不是普通文件", src)
	}
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("打开 %s 失败: %w", src, err)
	}
	defer in.Close()
	info := lst
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return fmt.Errorf("创建目录 %s 失败: %w", filepath.Dir(dst), err)
	}
	// 目标也不能是符号链接：否则 O_TRUNC 会写穿到包外。
	if dstInfo, derr := os.Lstat(dst); derr == nil && dstInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("拒绝写入符号链接: %s 是符号链接", dst)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, info.Mode().Perm())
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

// copyKnowledgeTree 递归复制目录树（跨设备备份时用）。
func copyKnowledgeTree(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return copyKnowledgeFileTo(src, dst)
	}
	if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
		return err
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range entries {
		s := filepath.Join(src, e.Name())
		d := filepath.Join(dst, e.Name())
		if e.IsDir() {
			if err := copyKnowledgeTree(s, d); err != nil {
				return err
			}
			continue
		}
		if e.Type()&os.ModeSymlink != 0 {
			// 符号链接不跟随也不复制（知识包里不该有链接）。
			continue
		}
		if err := copyKnowledgeFileTo(s, d); err != nil {
			return err
		}
	}
	return nil
}
