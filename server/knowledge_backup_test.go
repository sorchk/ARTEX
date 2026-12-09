package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 漏洞知识包 Task 11 修复轮：备份与拷贝的边界守卫。
//
// 这里守两件事：
//   - D-7：拷贝文件时**拒绝符号链接**（跟随软链会把包外内容拷进知识包）；
//   - D-10：备份目录名撞名时**直接失败**，不静默补 -2/-3（备份名必须可预测）。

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

// TestBackupDirNameCollisionFails 守住 D-10：备份目录名撞名时必须失败，
// 不能静默补 -2/-3（那样人根本认不出哪份备份是最新的）。
func TestBackupDirNameCollisionFails(t *testing.T) {
	packRoot := t.TempDir()
	productDir := filepath.Join(packRoot, "vcollide")
	if err := os.MkdirAll(productDir, 0o750); err != nil {
		t.Fatalf("mkdir product dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(productDir, "playbook.yaml"), []byte("x"), 0o640); err != nil {
		t.Fatalf("write product file: %v", err)
	}

	// 第一次备份：成功。
	first, err := backupProductDir(packRoot, "vcollide")
	if err != nil {
		t.Fatalf("first backup: %v", err)
	}
	if _, err := os.Stat(first); err != nil {
		t.Fatalf("first backup %q missing: %v", first, err)
	}

	// 第二次备份：产品目录被重建，但备份名会撞上 ⇒ 必须失败。
	if err := os.MkdirAll(productDir, 0o750); err != nil {
		t.Fatalf("recreate product dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(productDir, "playbook.yaml"), []byte("y"), 0o640); err != nil {
		t.Fatalf("rewrite product file: %v", err)
	}
	_, err = backupProductDir(packRoot, "vcollide")
	if err == nil {
		t.Fatalf("second backup: want an error on a name collision")
	}
	if !strings.Contains(err.Error(), "已存在") {
		t.Fatalf("error %q does not mention 已存在", err.Error())
	}
	// 不得出现 -2 / -3 这种补出来的备份名。
	draftsRoot := filepath.Join(packRoot, draftsDirName)
	entries, err := os.ReadDir(draftsRoot)
	if err != nil {
		t.Fatalf("read drafts root: %v", err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "-2") || strings.Contains(e.Name(), "-3") {
			t.Fatalf("unexpected suffixed backup dir %q — a collision must fail, not get a suffix", e.Name())
		}
	}
}
