package server

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// 漏洞知识包（修复轮 N1）：回滚不许谎报成功，产品级写锁不许被绕过。
//
// 这组用例守三件事：
//   - 回滚失败必须**报出来**。早先 rollbackProductDir 把 os.RemoveAll /
//     os.Rename 的错误全吞了，于是「产品目录已经没了、备份也没挪回去」这种
//     事故会被上层当成「已回滚」报给用户，而完好的写前备份在哪从来没人说。
//   - 接口层不许在回滚失败时还说「已回滚」：要么 500 并把备份路径告诉运维，
//     要么就别动磁盘。
//   - 写回与采纳撞在同一产品上会丢写、误报 409，所以要按产品加锁，而且
//     写前基线必须在锁内采样。

// knowledgeRollbackFixture 造一个「写坏了一半的产品目录 + 一份完好的备份」。
func knowledgeRollbackFixture(t *testing.T) (productDir, backup string) {
	t.Helper()
	root := t.TempDir()
	productDir = filepath.Join(root, "h2")
	backup = filepath.Join(root, ".drafts", "h2.bak.test")
	knowledgeFixtureWrite(t, filepath.Join(backup, "playbook.yaml"), "product: h2\n")
	knowledgeFixtureWrite(t, filepath.Join(productDir, "playbook.yaml"), "product: h2\n# 写坏了一半\n")
	return productDir, backup
}

// TestRollbackProductDirRestoresBackup 守住回滚的正面路径：备份还在时，
// 回滚必须把产品目录恢复成备份内容，并把备份清掉。
func TestRollbackProductDirRestoresBackup(t *testing.T) {
	productDir, backup := knowledgeRollbackFixture(t)
	const product = "h2"
	s := &Server{}
	if err := s.rollbackProductDir(product, productDir, backup); err != nil {
		t.Fatalf("备份完好时回滚应成功，却报错: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(productDir, "playbook.yaml"))
	if err != nil {
		t.Fatalf("回滚后产品目录里应有 playbook.yaml: %v", err)
	}
	if strings.Contains(string(b), "写坏了一半") {
		t.Errorf("回滚后产品目录应恢复成备份内容，实际内容: %q", string(b))
	}
}

// TestRollbackProductDirReportsFailure 守住回滚的失败路径：备份不在了
// （被清理任务扫掉、或运维误删），回滚必然失败——这时必须返回错误，
// 而且错误里必须写明「产品目录可能已缺失」和写前备份在哪。
//
// 这条是本轮修复的核心：回滚失败如果被吞掉，用户会拿到一句「已回滚」，
// 而磁盘上的产品目录已经没了。
func TestRollbackProductDirReportsFailure(t *testing.T) {
	productDir, backup := knowledgeRollbackFixture(t)
	const product = "h2"
	if err := os.RemoveAll(backup); err != nil {
		t.Fatalf("删除备份目录失败: %v", err)
	}
	s := &Server{}
	err := s.rollbackProductDir(product, productDir, backup)
	if err == nil {
		t.Fatal("回滚失败时必须返回错误，不能谎称已回滚")
	}
	if !strings.Contains(err.Error(), backup) {
		t.Errorf("错误信息里必须写明写前备份在哪，实际: %v", err)
	}
	if !strings.Contains(err.Error(), "可能已缺失") {
		t.Errorf("错误信息里必须说明产品目录可能已缺失，实际: %v", err)
	}
}

// TestRollbackProductDirWithoutBackup 守住「本来就没有备份」的分支：
// 采纳一个新产品目录时（目录原先不存在），回滚就是删掉它；删不掉必须报错。
func TestRollbackProductDirWithoutBackup(t *testing.T) {
	root := t.TempDir()
	productDir := filepath.Join(root, "brandnew")
	const product = "brandnew"
	if err := os.MkdirAll(productDir, 0o750); err != nil {
		t.Fatalf("创建产品目录失败: %v", err)
	}
	s := &Server{}
	if err := s.rollbackProductDir(product, productDir, ""); err != nil {
		t.Fatalf("没有备份时的回滚应成功（删掉新建目录），却报错: %v", err)
	}
	if _, err := os.Stat(productDir); !os.IsNotExist(err) {
		t.Error("没有备份时的回滚应删掉新建出来的产品目录")
	}
}

// TestKnowledgePackWriteReportsRollbackFailure 守住接口层：回滚失败时，
// 不能回 422「已回滚」，必须回 500 并把写前备份的路径告诉运维。
//
// 故障用 knowledgeFaultHook 注入（删掉写前备份），走的是真实回滚代码路径。
func TestKnowledgePackWriteReportsRollbackFailure(t *testing.T) {
	s, h, tok, packRoot := validateServerEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"hookfault": {Severity: "high"},
	})
	// 故障注入：回滚前把写前备份删掉 ⇒ 真实回滚必然失败。
	s.knowledgeFaultHook = func(step, product, productDir, backup string) {
		if step == "rollback" && product == "hookfault" && backup != "" {
			_ = os.RemoveAll(backup)
		}
	}
	t.Cleanup(func() { s.knowledgeFaultHook = nil })

	// 这份内容会触发「overrides 声明了 cap.absent，但文件里没有该条目」，
	// 该产品包在写后重载时被判作废 ⇒ 走进回滚分支。
	body := map[string]any{
		"content": "version: 1\noverrides:\n  - id: cap.absent\n    reason: 触发回滚\ncapabilities:\n  - id: cap.exec\n    name: 命令执行\n    category: exec\n    scopes: [host]\n",
	}
	code, resp := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/hookfault/files/capabilities.yaml", body)
	if code != http.StatusInternalServerError {
		t.Fatalf("回滚失败必须回 500，实际 %d: %s", code, resp)
	}
	if !strings.Contains(string(resp), "回滚失败") {
		t.Errorf("响应里必须说明回滚失败，实际: %s", resp)
	}
	if !strings.Contains(string(resp), ".drafts") {
		t.Errorf("响应里必须给出写前备份的路径，实际: %s", resp)
	}
}

// TestKnowledgePackWriteSerializesSameProduct 守住产品级写锁：
// 同一产品的两次写不许交叉——写回与采纳撞在一起会丢写、误报 409。
//
// 判据是「第二个写不许在第一个写的临界区里完成」。第一个写进了临界区就
// 停在故障钩子里不放；这时第二个写必须**还没**完成（它得等第一把锁）。
//
// 顺序必须由测试自己钉死：先等第一个写报「我进临界区了」，再发第二个写。
// 否则两个写谁先抢到钩子不确定——先发出去的那个未必先到，于是断言会随机
// 变成「第二个写就是持锁的那个」，白通过。
func TestKnowledgePackWriteSerializesSameProduct(t *testing.T) {
	s, h, tok, packRoot := validateServerEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"lockprod": {Severity: "high"},
	})

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	s.knowledgeFaultHook = func(step, product, productDir, backup string) {
		if step != "locked" || product != "lockprod" {
			return
		}
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	t.Cleanup(func() { s.knowledgeFaultHook = nil })

	type writeResult struct {
		code int
		body []byte
	}
	firstDone := make(chan writeResult, 1)
	go func() {
		code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/lockprod/files/capabilities.yaml",
			map[string]any{"content": "version: 1\n"})
		firstDone <- writeResult{code, body}
	}()

	// 等第一个写进临界区（它会在里面一直待到我们放它出来）。
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("第一个写没有进入临界区，测试本身失效")
	}

	secondDone := make(chan writeResult, 1)
	go func() {
		code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/lockprod/files/signals.yaml",
			map[string]any{"content": "version: 1\n"})
		secondDone <- writeResult{code, body}
	}()

	// 第一个写还在临界区里 ⇒ 第二个写必须还没完成。
	select {
	case r := <-secondDone:
		t.Fatalf("第二个写在第一个写的临界区里就完成了（%d %s）⇒ 没有按产品串行化", r.code, string(r.body))
	case <-time.After(300 * time.Millisecond):
	}

	// 放第一个写出来，之后两个写都得成功。
	close(release)
	select {
	case r := <-firstDone:
		if r.code != http.StatusOK {
			t.Fatalf("第一个写应当成功，实际 %d: %s", r.code, string(r.body))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("第一个写没有结束")
	}
	select {
	case r := <-secondDone:
		if r.code != http.StatusOK {
			t.Fatalf("第二个写应当成功，实际 %d: %s", r.code, string(r.body))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("第二个写没有结束")
	}
}

// TestKnowledgeProductLockSerializesSameProduct 直接盯锁本身：
// 同一产品的第二把锁必须等第一把释放，不同产品的锁不许互相挡。
//
// 这条比接口层的用例更硬：接口层要靠时序，锁层是确定的。
func TestKnowledgeProductLockSerializesSameProduct(t *testing.T) {
	s := &Server{}
	unlock := s.lockKnowledgeProduct("p")

	got := make(chan struct{})
	go func() {
		u := s.lockKnowledgeProduct("p")
		close(got)
		u()
	}()
	select {
	case <-got:
		t.Fatal("同一产品的第二把锁在第一把释放前就拿到了 ⇒ 没有按产品串行化")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("释放第一把锁之后，第二把锁必须拿到")
	}
}

// TestKnowledgeProductLockAllowsDifferentProducts 守住粒度：锁是**按产品**的，
// 不同产品之间不许互相阻塞（否则一个产品的慢写会把别的产品全堵住）。
func TestKnowledgeProductLockAllowsDifferentProducts(t *testing.T) {
	s := &Server{}
	unlock := s.lockKnowledgeProduct("p1")
	defer unlock()

	got := make(chan struct{})
	go func() {
		u := s.lockKnowledgeProduct("p2")
		close(got)
		u()
	}()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("不同产品的写锁互相阻塞了 ⇒ 锁粒度太粗")
	}
}
