package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Task 11 修复轮：暂存包与指纹的单元测试（不依赖 PG）。

// TestStageKnowledgePackOverlaysDraftOntoCopy 守住 D-2 的核心：暂存包是
// 「整包拷贝 + 草稿覆盖」，草稿没给的文件保持包里原样。
func TestStageKnowledgePackOverlaysDraftOntoCopy(t *testing.T) {
	packRoot := t.TempDir()
	// 包里：capabilities.yaml + 一个产品目录（playbook.yaml + vulns.jsonl）。
	writeFile(t, filepath.Join(packRoot, "capabilities.yaml"), "caps: base\n")
	prodDir := filepath.Join(packRoot, "log4j2")
	writeFile(t, filepath.Join(prodDir, "playbook.yaml"), "product: log4j2\n")
	writeFile(t, filepath.Join(prodDir, "vulns.jsonl"), "{\"vuln\":\"CVE-2021-44228\"}\n")

	draftDir := filepath.Join(packRoot, ".drafts", "log4j2")
	writeFile(t, filepath.Join(draftDir, "playbook.yaml"), "product: log4j2\n# 新内容\n")

	stageDir, fingerprint, err := stageKnowledgePack(packRoot, "log4j2", draftDir)
	if err != nil {
		t.Fatalf("stageKnowledgePack: %v", err)
	}
	defer os.RemoveAll(stageDir)

	// 草稿覆盖生效。
	got := readFile(t, filepath.Join(stageDir, "log4j2", "playbook.yaml"))
	if !strings.Contains(got, "# 新内容") {
		t.Fatalf("staged playbook.yaml = %q, want the draft content", got)
	}
	// 草稿没给的文件保持包里原样。
	got = readFile(t, filepath.Join(stageDir, "log4j2", "vulns.jsonl"))
	if !strings.Contains(got, "CVE-2021-44228") {
		t.Fatalf("staged vulns.jsonl = %q, want the pack original", got)
	}
	// 根级文件也拷过来了。
	got = readFile(t, filepath.Join(stageDir, "capabilities.yaml"))
	if !strings.Contains(got, "caps: base") {
		t.Fatalf("staged capabilities.yaml = %q, want the pack original", got)
	}
	// .drafts 不该被拷进去。
	if _, err := os.Stat(filepath.Join(stageDir, ".drafts")); err == nil {
		t.Fatalf("staged pack must not contain .drafts")
	}
	if fingerprint == "" {
		t.Fatalf("fingerprint is empty")
	}
}

// TestStageKnowledgePackSkipsUnknownDraftFiles 守住 D-2 的边界：草稿里白名单
// 外的文件不参与暂存（它们在采纳阶段被 400 拒掉）。
func TestStageKnowledgePackSkipsUnknownDraftFiles(t *testing.T) {
	packRoot := t.TempDir()
	prodDir := filepath.Join(packRoot, "log4j2")
	writeFile(t, filepath.Join(prodDir, "playbook.yaml"), "product: log4j2\n")

	draftDir := filepath.Join(packRoot, ".drafts", "log4j2")
	writeFile(t, filepath.Join(draftDir, "playbook.yaml"), "product: log4j2\n")
	writeFile(t, filepath.Join(draftDir, "evil.sh"), "boom\n")

	stageDir, _, err := stageKnowledgePack(packRoot, "log4j2", draftDir)
	if err != nil {
		t.Fatalf("stageKnowledgePack: %v", err)
	}
	defer os.RemoveAll(stageDir)

	if _, err := os.Stat(filepath.Join(stageDir, "log4j2", "evil.sh")); err == nil {
		t.Fatalf("staged pack must not contain the unknown draft file")
	}
}

// TestKnowledgePackFingerprintChangesWithContent 守住 D-3：指纹必须随内容变化。
func TestKnowledgePackFingerprintChangesWithContent(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a.yaml"), "one\n")

	fp1, err := knowledgePackFingerprint(root)
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	// 同样内容 ⇒ 同样指纹（可重复）。
	fp2, err := knowledgePackFingerprint(root)
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	if fp1 != fp2 {
		t.Fatalf("fingerprint is not stable: %q vs %q", fp1, fp2)
	}

	writeFile(t, filepath.Join(root, "a.yaml"), "two\n")
	fp3, err := knowledgePackFingerprint(root)
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	if fp3 == fp1 {
		t.Fatalf("fingerprint did not change after editing a file")
	}

	// 新增文件也要改指纹。
	writeFile(t, filepath.Join(root, "b.yaml"), "new\n")
	fp4, err := knowledgePackFingerprint(root)
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	if fp4 == fp3 {
		t.Fatalf("fingerprint did not change after adding a file")
	}
}

// TestKnowledgePackFingerprintSkipsDotDirs 守住 D-3：点开头的目录与
// __pycache__ 不参与指纹（否则 .drafts 里的东西一改指纹就漂）。
func TestKnowledgePackFingerprintSkipsDotDirs(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a.yaml"), "one\n")
	fp1, err := knowledgePackFingerprint(root)
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}

	writeFile(t, filepath.Join(root, ".drafts", "x", "playbook.yaml"), "draft\n")
	writeFile(t, filepath.Join(root, "__pycache__", "m.pyc"), "cache\n")
	fp2, err := knowledgePackFingerprint(root)
	if err != nil {
		t.Fatalf("fingerprint: %v", err)
	}
	if fp1 != fp2 {
		t.Fatalf("fingerprint changed by dot dirs / __pycache__: %q vs %q", fp1, fp2)
	}
}

// writeFile 在测试里写一个文件（必要时建目录）。
func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// readFile 在测试里读一个文件。
func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}
