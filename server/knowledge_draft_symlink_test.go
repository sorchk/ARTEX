package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 漏洞知识包 Task 9 R1：符号链接绕过路径边界的回归测试。
//
// 背景：resolveUnderRoot 原本是**纯词法**判定（filepath.Abs + Join + Rel），
// 从不解析符号链接。于是：
//
//  1. PACK_ROOT 里放一个指向根外的符号链接 ⇒ knowledge_pack_read 会把**根外**
//     的文件内容读出来（读越界）；
//  2. `.drafts/<product>/playbook.yaml` 是指向根外文件的符号链接 ⇒
//     knowledge_draft_write 走 os.WriteFile（**跟随**符号链接）⇒ 宿主机上那个
//     根外文件被就地覆盖（写穿透）。
//
// 这里逐条钉死修复后的行为：必须报错，且**根外内容不得出现在结果里 /
// 根外目标文件不得被改动**。

// symlinkOutsideFixture 造一个 PACK_ROOT 与一个位于 PACK_ROOT **之外**的
// 探针目录，并返回 (server, PACK_ROOT, 探针目录)。
//
// 探针目录放在 PACK_ROOT 的父目录下——这样它一定在知识包之外。
func symlinkOutsideFixture(t *testing.T) (*Server, string, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("ARTEX_KNOWLEDGE_DIR", root)
	outside := t.TempDir()
	return &Server{}, root, outside
}

// mustSymlink 建一个符号链接；不支持符号链接的平台直接跳过。
func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("当前环境不支持创建符号链接（%v），跳过", err)
	}
}

// TestKnowledgePackReadRejectsSymlinkToOutsideFile 守住「读越界」：
// PACK_ROOT 里有一个指向根外文件的符号链接，knowledge_pack_read 必须报错，
// 且结果里**不得出现**根外文件的内容。
func TestKnowledgePackReadRejectsSymlinkToOutsideFile(t *testing.T) {
	s, root, outside := symlinkOutsideFixture(t)

	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("TOP-SECRET-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, secret, filepath.Join(root, "link.txt"))

	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_pack_read")
	res := callKnowledgeTool(t, tl, map[string]any{"path": "link.txt"})
	if !res.IsError {
		t.Fatalf("pack_read must reject a symlink pointing outside the pack, got: %s", res.Flatten())
	}
	if strings.Contains(res.Flatten(), "TOP-SECRET-OUTSIDE") {
		t.Fatalf("pack_read leaked content through a symlink: %s", res.Flatten())
	}
}

// TestKnowledgePackReadRejectsSymlinkToOutsideDir 守住「读越界（目录链）」：
// 路径的**中间一段**是指向根外目录的符号链接时，同样必须报错且不泄漏内容。
func TestKnowledgePackReadRejectsSymlinkToOutsideDir(t *testing.T) {
	s, root, outside := symlinkOutsideFixture(t)

	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("DIR-SECRET-OUTSIDE"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outside, filepath.Join(root, "dirlink"))

	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_pack_read")
	res := callKnowledgeTool(t, tl, map[string]any{"path": "dirlink/secret.txt"})
	if !res.IsError {
		t.Fatalf("pack_read must reject a symlinked directory component, got: %s", res.Flatten())
	}
	if strings.Contains(res.Flatten(), "DIR-SECRET-OUTSIDE") {
		t.Fatalf("pack_read leaked content through a symlinked directory: %s", res.Flatten())
	}
}

// TestKnowledgeDraftWriteRejectsSymlinkTarget 守住「写穿透」：
// `.drafts/<product>/playbook.yaml` 是指向根外文件的符号链接时，
// knowledge_draft_write 必须报错，且**根外目标文件的内容不得被改动**。
func TestKnowledgeDraftWriteRejectsSymlinkTarget(t *testing.T) {
	s, root, outside := symlinkOutsideFixture(t)

	victim := filepath.Join(outside, "victim.conf")
	const original = "ORIGINAL-CONTENT-MUST-SURVIVE\n"
	if err := os.WriteFile(victim, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	draftDir := filepath.Join(root, ".drafts", "weblogic")
	if err := os.MkdirAll(draftDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, victim, filepath.Join(draftDir, "playbook.yaml"))

	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_draft_write")
	res := callKnowledgeTool(t, tl, map[string]any{
		"product": "weblogic",
		"path":    "playbook.yaml",
		"content": "PWNED\n",
	})
	if !res.IsError {
		t.Fatalf("draft_write must reject writing through a symlink, got: %s", res.Flatten())
	}
	got, err := os.ReadFile(victim)
	if err != nil {
		t.Fatalf("read victim file: %v", err)
	}
	if string(got) != original {
		t.Fatalf("victim file outside the pack was modified: got %q, want %q", string(got), original)
	}
}

// TestKnowledgeDraftWriteRejectsSymlinkedDraftDir 守住「写穿透（目录链）」：
// `.drafts/<product>` 本身是指向根外目录的符号链接时，写入不得落到根外。
func TestKnowledgeDraftWriteRejectsSymlinkedDraftDir(t *testing.T) {
	s, root, outside := symlinkOutsideFixture(t)

	if err := os.MkdirAll(filepath.Join(root, ".drafts"), 0o755); err != nil {
		t.Fatal(err)
	}
	outsideProductDir := filepath.Join(outside, "weblogic")
	if err := os.MkdirAll(outsideProductDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outsideProductDir, filepath.Join(root, ".drafts", "weblogic"))

	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_draft_write")
	res := callKnowledgeTool(t, tl, map[string]any{
		"product": "weblogic",
		"path":    "playbook.yaml",
		"content": "PWNED\n",
	})
	if !res.IsError {
		t.Fatalf("draft_write must reject a symlinked draft directory, got: %s", res.Flatten())
	}
	if _, err := os.Stat(filepath.Join(outsideProductDir, "playbook.yaml")); !os.IsNotExist(err) {
		t.Fatalf("draft_write wrote through a symlinked draft directory")
	}
}

// TestKnowledgePackReadStillReadsRegularFiles 守住修复没有误伤：PACK_ROOT
// 下的普通文件、以及 `.drafts/` 下的普通文件都仍然读得到。
func TestKnowledgePackReadStillReadsRegularFiles(t *testing.T) {
	s, root := knowledgeToolFixture(t)

	if err := os.WriteFile(filepath.Join(root, "capabilities.yaml"), []byte("id: demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	draftFile := filepath.Join(root, ".drafts", "tomcat", "playbook.yaml")
	if err := os.MkdirAll(filepath.Dir(draftFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(draftFile, []byte("id: tomcat\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tl := knowledgeToolByName(t, s.knowledgeDraftTools(), "knowledge_pack_read")
	for path, want := range map[string]string{
		"capabilities.yaml":            "id: demo",
		".drafts/tomcat/playbook.yaml": "id: tomcat",
	} {
		res := callKnowledgeTool(t, tl, map[string]any{"path": path})
		if res.IsError {
			t.Fatalf("pack_read(%q) should succeed: %s", path, res.Flatten())
		}
		if !strings.Contains(res.Flatten(), want) {
			t.Fatalf("pack_read(%q) content missing %q: %s", path, want, res.Flatten())
		}
	}
}

// TestResolveUnderRootRejectsEscape 直接针对 resolveUnderRoot 本身做单测
// （不靠上层工具间接覆盖）——任务书点名要求这条路径边界判定要有自己的测试。
func TestResolveUnderRootRejectsEscape(t *testing.T) {
	root := t.TempDir()

	// 正向：普通相对路径必须落在 root 之下。
	got, err := resolveUnderRoot(root, "capabilities.yaml")
	if err != nil {
		t.Fatalf("resolveUnderRoot must accept a plain relative path: %v", err)
	}
	if want := filepath.Join(root, "capabilities.yaml"); got != want {
		t.Fatalf("resolveUnderRoot = %q, want %q", got, want)
	}
	// 清理后的路径仍在 root 之下（"a/../b" ⇒ "<root>/b"）。
	got, err = resolveUnderRoot(root, "sub/../capabilities.yaml")
	if err != nil {
		t.Fatalf("resolveUnderRoot must accept a path that stays inside: %v", err)
	}
	if want := filepath.Join(root, "capabilities.yaml"); got != want {
		t.Fatalf("resolveUnderRoot = %q, want %q", got, want)
	}

	// 反向：越界、绝对路径、空路径都必须被拒。
	for _, bad := range []string{
		"../escape.yaml",
		"../../etc/passwd",
		"..",
		"/etc/passwd",
		"",
		"   ",
	} {
		if out, err := resolveUnderRoot(root, bad); err == nil {
			t.Fatalf("resolveUnderRoot must reject %q, got %q", bad, out)
		}
	}
}

// TestRejectSymlinkComponentsDetectsSymlink 直接针对符号链接分段检查做单测。
func TestRejectSymlinkComponentsDetectsSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt"))
	mustSymlink(t, outside, filepath.Join(root, "dirlink"))

	if err := rejectSymlinkComponents(root, "link.txt"); err == nil {
		t.Fatalf("rejectSymlinkComponents must reject a symlinked file")
	}
	if err := rejectSymlinkComponents(root, "dirlink/secret.txt"); err == nil {
		t.Fatalf("rejectSymlinkComponents must reject a symlinked directory component")
	}
	// 普通文件与不存在的路径都必须放行（不存在 ⇒ 其下不可能是符号链接）。
	if err := os.WriteFile(filepath.Join(root, "plain.txt"), []byte("y"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := rejectSymlinkComponents(root, "plain.txt"); err != nil {
		t.Fatalf("rejectSymlinkComponents must accept a regular file: %v", err)
	}
	if err := rejectSymlinkComponents(root, "not/created/yet.txt"); err != nil {
		t.Fatalf("rejectSymlinkComponents must accept a missing path: %v", err)
	}
}

// TestRejectSymlinkTargetDetectsSymlink 直接针对写目标检查做单测。
func TestRejectSymlinkTargetDetectsSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	victim := filepath.Join(outside, "victim.conf")
	if err := os.WriteFile(victim, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "playbook.yaml")
	mustSymlink(t, victim, link)

	if err := rejectSymlinkTarget(link); err == nil {
		t.Fatalf("rejectSymlinkTarget must reject a symlinked target")
	}
	plain := filepath.Join(dir, "vulns.jsonl")
	if err := os.WriteFile(plain, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := rejectSymlinkTarget(plain); err != nil {
		t.Fatalf("rejectSymlinkTarget must accept a regular file: %v", err)
	}
	if err := rejectSymlinkTarget(filepath.Join(dir, "missing.yaml")); err != nil {
		t.Fatalf("rejectSymlinkTarget must accept a missing file (it will be created): %v", err)
	}
}
