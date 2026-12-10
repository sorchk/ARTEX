package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// 漏洞知识包 Task 11：产品目录备份。
//
// 采纳草稿前，原来的 <PACK_ROOT>/<product> 会被整个挪到
// <PACK_ROOT>/.drafts/<product>.bak.<UTC yyyymmddhhmmss.ffffff>Z-<4 位随机十六进制>，
// 例如 weblogic.bak.20261209T040213.123456Z-a7f3（格式见 backupStampLayout 与
// backupBaseName），这样：
//   - 采纳出问题时可以把备份挪回去（回滚）；
//   - 人也可以手动比对/回退。
//
// 这个函数独立成文件是因为 Task 12（PUT 直接写回产品目录）要用同一套备份机制，
// 两边必须落在一处，否则备份目录的命名会漂移。

const (
	// backupStampLayout 是备份目录名里的时间戳格式：微秒精度 + 尾部 Z。
	//
	// 原来是秒级（20060102150405），而同一个 agent 连写 capabilities.yaml 与
	// signals.yaml、或「写回」紧跟「采纳」时，两次备份会落在同一秒 ⇒ 第二次
	// 直接 500「备份目录已存在：请稍后重试」。秒级对人类友好，但对「一次操作
	// 一份备份」这个约定来说粒度太粗了。
	backupStampLayout = "20060102T150405.000000Z"
	// backupNameAttempts 是撞名时的重试次数（随机后缀 + 微秒时间戳下几乎不会用满）。
	backupNameAttempts = 5
)

// backupBaseName 生成一个备份目录基名：<product>.bak.<UTC 微秒>Z-<4 位十六进制>。
//
// 后缀随机、**不**补序号（评审 D-10 反对的是把备份散成 -2 / -3 那种序号）：
// 名字仍然从时间戳一眼看出是哪一次操作，随机后缀只负责让同一微秒的两次操作
// 不撞车。撞车的极端情况下由调用方重试并换一个新后缀。
func backupBaseName(product string, now time.Time) (string, error) {
	var raw [2]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("生成备份目录随机后缀失败: %w", err)
	}
	return product + ".bak." + now.UTC().Format(backupStampLayout) + "-" + hex.EncodeToString(raw[:]), nil
}

// backupProductDir 把 <packRoot>/<product> 备份到
// <packRoot>/.drafts/<product>.bak.<UTC 微秒>Z-<4hex>，返回备份目录的绝对路径。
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
	// 撞名**不**静默覆盖、也**不**在同一份备份上补序号（评审 D-10）：补序号会把
	// 备份散成 <product>.bak.<ts>-2 / -3，人根本认不出哪份才是最新的一次备份。
	// 这里改为「每次操作重新取一个随机后缀再试」，命中已存在的名字就换一个。
	dst := ""
	for attempt := 0; attempt < backupNameAttempts && dst == ""; attempt++ {
		base, berr := backupBaseName(product, time.Now())
		if berr != nil {
			return "", berr
		}
		candidate := filepath.Join(draftsRoot, base)
		switch _, lerr := os.Lstat(candidate); {
		case os.IsNotExist(lerr):
			dst = candidate
		case lerr != nil:
			return "", fmt.Errorf("检查备份目录 %s 失败: %w", candidate, lerr)
		}
	}
	if dst == "" {
		return "", fmt.Errorf("备份目录重名次数过多（%d 次）：请稍后重试或手动清理旧备份", backupNameAttempts)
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

// rollbackProductDir 在写回/采纳失败时把产品目录恢复原状：
// 有备份 ⇒ 删掉写了一半的产品目录并把备份挪回去；没有备份 ⇒ 删掉新建的产品目录。
//
// 它**返回 error，而且必须返回**。
//
// 早先这个函数把 os.RemoveAll / os.Rename 的错误全吞了（返回 void），于是
// 「RemoveAll 成功 + Rename 失败 + 跨设备复制也失败」这条路径上：产品目录已经
// 没了，唯一完好的副本是 .drafts 下的备份快照，而调用方一律回答「已回滚」。
// 磁盘上的事故事实上被汇报成了成功——这是本轮修复要拔掉的那根刺。
//
// 现在的约定：
//   - 每一步失败都进错误信息；
//   - Rename 失败且复制也失败时，错误里必须写明「产品目录可能已缺失」和
//     完好的备份在哪（运维要靠这条信息把数据捞回来）；
//   - 只有**确实恢复成功**之后才清备份，残留只记 WARN。
func (s *Server) rollbackProductDir(product, productDir, backup string) error {
	// 故障注入点（测试用）：让「回滚失败」这条路径在测试里真的能被触发。
	// 默认 nil ⇒ 什么都不做。
	if s.knowledgeFaultHook != nil {
		s.knowledgeFaultHook("rollback", product, productDir, backup)
	}
	if backup == "" {
		// 本来就没有备份（采纳一个新产品目录）：回滚就是删掉它。
		if err := os.RemoveAll(productDir); err != nil {
			return fmt.Errorf("删除新建的产品目录 %s 失败（没有写前备份可恢复，产品目录可能残缺）: %w", productDir, err)
		}
		return nil
	}

	var errs []string
	if err := os.RemoveAll(productDir); err != nil {
		// 写了一半的目录删不掉 ⇒ 此刻产品目录既不是写前状态也不是写后状态，
		// 不能再往里面挪备份（会把半成品和备份混在一起）。
		errs = append(errs, fmt.Sprintf("删除写了一半的产品目录 %s 失败: %v", productDir, err))
	} else if err := os.Rename(backup, productDir); err != nil {
		// 跨设备（EXDEV）等失败：复制回去再删备份。
		if cerr := copyKnowledgeTree(backup, productDir); cerr != nil {
			errs = append(errs, fmt.Sprintf("把备份 %s 挪回 %s 失败（改名: %v；复制: %v）", backup, productDir, err, cerr))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("回滚失败：%s；产品目录 %s 可能已缺失，写前备份保留在 %s",
			strings.Join(errs, "；"), productDir, backup)
	}
	// 恢复成功：备份目录已经没用了，清掉它；清不掉只记 WARN，不影响回滚结论。
	if err := os.RemoveAll(backup); err != nil {
		log.Printf("WARN [knowledge] 回滚成功但清理备份目录 %s 失败: %v", backup, err)
	}
	return nil
}

// knowledgeRollbackFailed 是「回滚失败」的唯一出口：报警、失效缓存、把
// 写前备份的路径告诉用户。
//
// 磁盘此时既不是写前状态也不是写后状态，任何基于内存缓存的判定都可能给出
// 过期结论，所以必须失效缓存（agent.InvalidateKnowledgeCache）。
//
// backup 为空表示这次本来就没有写前备份（采纳一个新产品目录），那时的话术
// 里不能提「备份保留在 …」。
func (s *Server) knowledgeRollbackFailed(w http.ResponseWriter, product, backup, cause string, rerr error) {
	log.Printf("ERROR [knowledge] 回滚 %s 失败（%s），产品目录处于未知状态；写前备份保留在 %s: %v",
		product, cause, backup, rerr)
	agent.InvalidateKnowledgeCache()
	msg := fmt.Sprintf("回滚失败（%s），产品目录 %s 处于未知状态；写前备份保留在 %s: %v", cause, product, backup, rerr)
	if backup == "" {
		msg = fmt.Sprintf("回滚失败（%s），产品目录 %s 处于未知状态（没有写前备份可恢复）: %v", cause, product, rerr)
	}
	writeErr(w, http.StatusInternalServerError, msg)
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
