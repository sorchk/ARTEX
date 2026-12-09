package server

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// 漏洞知识包 Task 11 修复轮：备份与拷贝的边界守卫。
//
// 这里守两件事：
//   - D-7：拷贝文件时**拒绝符号链接**（跟随软链会把包外内容拷进知识包）；
//   - D-10：备份目录名不静默补 -2/-3 序号（备份名必须可预测）；同一秒内的两次
//     备份要各自落地（F5），靠微秒时间戳 + 随机后缀做到，不靠秒级撞名报错。

// TestCopyKnowledgeFileToRejectsSymlink 守住 D-7：源是符号链接时必须报错，
// 且**不写目标文件**。
func TestCopyKnowledgeFileToRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(dir, "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o640); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	dst := filepath.Join(dir, "dst.txt")

	err := copyKnowledgeFileTo(link, dst)
	if err == nil {
		t.Fatalf("copyKnowledgeFileTo: want an error for a symlink source")
	}
	if !strings.Contains(err.Error(), "符号链接") {
		t.Fatalf("error %q does not mention 符号链接", err.Error())
	}
	// 目标不得被创建（不许写一半）。
	if _, statErr := os.Stat(dst); statErr == nil {
		t.Fatalf("dst %q must not exist after a rejected copy", dst)
	}
}

// TestCopyKnowledgeFileToRejectsSymlinkTarget 守住 D-7 的另一半：目标是符号
// 链接时也必须拒绝（否则 O_TRUNC 会写穿到包外的真实文件）。
func TestCopyKnowledgeFileToRejectsSymlinkTarget(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src.txt")
	if err := os.WriteFile(src, []byte("payload"), 0o640); err != nil {
		t.Fatalf("write src: %v", err)
	}
	outside := filepath.Join(dir, "outside.txt")
	if err := os.WriteFile(outside, []byte("original"), 0o640); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	dst := filepath.Join(dir, "dst.txt")
	if err := os.Symlink(outside, dst); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	err := copyKnowledgeFileTo(src, dst)
	if err == nil {
		t.Fatalf("copyKnowledgeFileTo: want an error for a symlink target")
	}
	// 链接指向的真实文件不得被改写。
	got, err := os.ReadFile(outside)
	if err != nil {
		t.Fatalf("read outside: %v", err)
	}
	if string(got) != "original" {
		t.Fatalf("outside file = %q, want %q (符号链接目标不得被写穿)", got, "original")
	}
}

// TestBackupDirNamesAreUniqueWithinTheSameSecond 守住 F5：同一秒内的两次备份
// 不再是 500，而是两份名字不同、互不覆盖的备份。
//
// 场景是真实存在的：agent 连写 capabilities.yaml 与 signals.yaml，或「写回」
// 紧跟「采纳」，都会在一秒内各备份一次。旧名字是秒级时间戳（20060102150405），
// 第二次直接「备份目录已存在：请稍后重试」⇒ 500。
//
// 名字口径不变：仍是 <product>.bak.<UTC 微秒>Z-<4hex>，仍然**不**补 -2/-3
// 序号（D-10：序号会让人分不清哪份才是最新的一次备份）。
func TestBackupDirNamesAreUniqueWithinTheSameSecond(t *testing.T) {
	packRoot := t.TempDir()
	productDir := filepath.Join(packRoot, "vcollide")

	backupOnce := func(content string) string {
		t.Helper()
		if err := os.MkdirAll(productDir, 0o750); err != nil {
			t.Fatalf("mkdir product dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(productDir, "playbook.yaml"), []byte(content), 0o640); err != nil {
			t.Fatalf("write product file: %v", err)
		}
		dst, err := backupProductDir(packRoot, "vcollide")
		if err != nil {
			t.Fatalf("同一秒内的备份（内容 %q）失败: %v", content, err)
		}
		if _, err := os.Stat(dst); err != nil {
			t.Fatalf("backup %q missing: %v", dst, err)
		}
		got, err := os.ReadFile(filepath.Join(dst, "playbook.yaml"))
		if err != nil || string(got) != content {
			t.Fatalf("backup %q 内容 = %q (err %v), want %q", dst, got, err, content)
		}
		return dst
	}

	first := backupOnce("x")
	second := backupOnce("y") // 同一秒内（很可能同一微秒内）第二次备份
	if first == second {
		t.Fatalf("两次备份落到同一个目录 %q：第二次会把第一份备份覆盖掉", first)
	}
	for _, name := range []string{filepath.Base(first), filepath.Base(second)} {
		if !backupNameRE.MatchString(name) {
			t.Fatalf("备份目录名 %q 不符合 <product>.bak.<UTC 微秒>Z-<4hex>", name)
		}
	}
}

// backupNameRE 是备份目录名的形状：微秒时间戳 + 4 位十六进制随机后缀。
var backupNameRE = regexp.MustCompile(`^vcollide\.bak\.\d{8}T\d{6}\.\d{6}Z-[0-9a-f]{4}$`)

// TestBackupBaseNameIsUniqueWithinOneMicrosecond 是天平的另一半：同一**微秒**
// 生成的多次名字必须互不相同（时间戳做不到，随机后缀负责这一点）。
//
// 断言写成"去重后数量 >= 一个高门槛"而不是"绝不重复"：后缀只有 4 位十六进制
// （65536 个值），要求 200 次全不重复本身就是生日悖论 —— 200²/2/65536 ≈ 30%，
// 也就是说这条用例自己会以三成概率诈红（评审阶段的第一次全量跑就撞上了）。
// 门槛 56/64 把"后缀是常量或只跟时间戳走"钉死（那种情况去重后只有 1 个），
// 同时把误报概率压到可以忽略。
func TestBackupBaseNameIsUniqueWithinOneMicrosecond(t *testing.T) {
	now := time.Date(2026, 12, 9, 17, 42, 9, 481123000, time.UTC)
	const draws, wantDistinct = 64, 56
	seen := make(map[string]bool, draws)
	for i := 0; i < draws; i++ {
		name, err := backupBaseName("vcollide", now)
		if err != nil {
			t.Fatalf("backupBaseName: %v", err)
		}
		if !backupNameRE.MatchString(name) {
			t.Fatalf("backupBaseName = %q, want <product>.bak.<UTC 微秒>Z-<4hex>", name)
		}
		seen[name] = true
	}
	if len(seen) < wantDistinct {
		t.Fatalf("同一微秒生成 %d 个名字只有 %d 个互不相同（随机后缀没起作用）", draws, len(seen))
	}
}
