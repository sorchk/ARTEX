package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// 漏洞知识包 Task 11：服务端校验动作与草稿采纳的测试。
//
// 这里守四件事：
//   - validate 会真的跑校验器脚本，并把结果写回草稿行（validation 字段）；
//   - 校验没通过时草稿状态保持 editing（不许偷偷置 validated）；
//   - 未通过校验的草稿不许被采纳（409）；
//   - 采纳前备份原产品目录，采纳后产品目录内容等于草稿内容。
//
// 测试环境复用 Task 10 的共享服务与 PG 连接池（draftTestEnv），避免整包并行
// 时把 PostgreSQL 的 max_connections 顶穿；PACK_ROOT 与技能目录都用临时目录，
// 并把 ARTEX_SKILL_DIR 指到空目录，杜绝误用仓库里真实的技能校验器副本。

// 假校验器脚本：报一个 error 并以 1 退出（对应 validate.py 的契约）。
const fakeValidatorFailScript = `#!/usr/bin/env python3
import sys
sys.stdout.write("ERROR 某处有问题\n")
sys.exit(1)
`

// 假校验器脚本：每个产品目录报一条 warning，退出码 0。
//
// warning 的定位（where）按真实校验器的口径写成 `<product>/playbook.yaml: ...`，
// 这样服务端按产品过滤 warning 的逻辑能被测到。
const fakeValidatorOKScript = `#!/usr/bin/env python3
import os, sys
args = sys.argv[1:]
root = ""
for i, a in enumerate(args):
    if a == "--dir" and i + 1 < len(args):
        root = args[i + 1]
if root and os.path.isdir(root):
    for name in sorted(os.listdir(root)):
        p = os.path.join(root, name)
        if os.path.isdir(p) and os.path.exists(os.path.join(p, "playbook.yaml")):
            sys.stdout.write("WARN  %s/playbook.yaml: 一点小提示\n" % name)
sys.exit(0)
`

// 假校验器脚本：睡 5 秒，用来触发服务端超时。
const fakeValidatorSleepScript = `#!/usr/bin/env python3
import time
time.sleep(5)
sys.exit(0)
`

// 假校验器脚本：fork 一个孙进程（长睡 60 秒）并让父进程睡 5 秒。
//
// 孙进程会继承 stdout 管道 ⇒ 只杀父进程时 cmd.Wait 会一直阻塞
// （评审 D-5 实测：1s 超时实际 20.2s 才返回）。
const fakeValidatorForkScript = `#!/usr/bin/env python3
import os, sys, time
pid = os.fork()
if pid == 0:
    # 孙进程：睡很久，把 stdout 管道攥住。
    time.sleep(60)
    os._exit(0)
sys.stdout.write("grandchild %d\n" % pid)
sys.stdout.flush()
time.sleep(5)
sys.exit(0)
`

// validateSharedServer 让本文件的用例共用**一套**服务与 PG 连接池。
//
// 为什么要自己一套（不复用 Task 10 的 draftSharedServer）：本文件要往 Server
// 上注入校验器时限（validatorTimeoutOverride），而时限只对**跑校验请求的那个
// Server 实例**生效 ⇒ 必须拿到 handler 背后的同一个 *Server。
var validateSharedServer struct {
	once sync.Once
	s    *Server
	h    http.Handler
	tok  string
	err  error
}

// validateTestEnv 返回共享服务、JWT、临时 PACK_ROOT 与临时技能目录。
func validateTestEnv(t *testing.T) (http.Handler, string, string, string) {
	t.Helper()
	_, h, tok, packRoot := validateServerEnv(t)
	skillDir := t.TempDir()
	t.Setenv("ARTEX_SKILL_DIR", skillDir)
	return h, tok, packRoot, skillDir
}

// validateServerEnv 返回共享的 *Server、它的 handler、JWT 与临时 PACK_ROOT。
//
// PG 连接池只开一份（max 2 连接）：整包测试里几十个用例各自开池、池子又从不
// 关闭，很容易把 PG 的 max_connections 顶穿。
func validateServerEnv(t *testing.T) (*Server, http.Handler, string, string) {
	t.Helper()
	validateSharedServer.once.Do(func() {
		dir, err := os.MkdirTemp("", "artex-t11-validate")
		if err != nil {
			validateSharedServer.err = err
			return
		}
		m, err := NewManager(dir, "")
		if err != nil {
			validateSharedServer.err = err
			return
		}
		m.pg.DB.SetMaxOpenConns(2)
		m.pg.DB.SetMaxIdleConns(2)
		td, err := os.MkdirTemp("", "artex-t11-validate-server")
		if err != nil {
			validateSharedServer.err = err
			return
		}
		s := New(context.Background(), m, td, td, td)
		tok, err := signJWT(s.jwtKey)
		if err != nil {
			validateSharedServer.err = err
			return
		}
		validateSharedServer.s = s
		validateSharedServer.h = s.Handler()
		validateSharedServer.tok = tok
	})
	if validateSharedServer.err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", validateSharedServer.err)
	}
	packRoot := t.TempDir()
	t.Setenv("ARTEX_KNOWLEDGE_DIR", packRoot)
	return validateSharedServer.s, validateSharedServer.h, validateSharedServer.tok, packRoot
}

// writeFakeValidator 在 dir 下写一个假的 validate.py 并返回其路径。
func writeFakeValidator(t *testing.T, dir, body string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", dir, err)
	}
	p := filepath.Join(dir, "validate.py")
	if err := os.WriteFile(p, []byte(body), 0o640); err != nil {
		t.Fatalf("write fake validator: %v", err)
	}
	return p
}

// writeDraftPlaybook 在草稿目录里写一个最小 playbook.yaml。
//
// 校验要求草稿里有 playbook.yaml：没有它，暂存包里的 <product>/ 不会被校验器
// 认成产品目录 ⇒ 校验器「零产品零错误」地假通过。
func writeDraftPlaybook(t *testing.T, draftDir, product string) {
	t.Helper()
	body := "product: " + product + "\nentries: []\n"
	if err := os.WriteFile(filepath.Join(draftDir, "playbook.yaml"), []byte(body), 0o640); err != nil {
		t.Fatalf("write draft playbook: %v", err)
	}
}

// createDraftViaHTTP 建一个草稿并返回它的 id 与目录。
func createDraftViaHTTP(t *testing.T, h http.Handler, tok, product string) (string, string) {
	t.Helper()
	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts", map[string]string{"product": product})
	if code != 201 {
		t.Fatalf("create draft %q: status = %d, want 201 (body %s)", product, code, body)
	}
	var d draftPayload
	if err := json.Unmarshal(body, &d); err != nil {
		t.Fatalf("decode draft: %v (body %s)", err, body)
	}
	return d.ID, d.Dir
}

// findDraftByID 在草稿列表里找一行。
func findDraftByID(t *testing.T, h http.Handler, tok, id string) draftPayload {
	t.Helper()
	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/drafts?limit=200", nil)
	if code != 200 {
		t.Fatalf("list drafts: status = %d (body %s)", code, body)
	}
	var list []draftPayload
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("decode draft list: %v (body %s)", err, body)
	}
	for _, d := range list {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("draft %q not found in list", id)
	return draftPayload{}
}

// TestValidateDraftRunsValidatorAndStoresResult 守住 validate 的主路径：
// 校验器输出 ERROR 且退出码 1 时，接口 200、ok=false、errors 里带着消息，
// 草稿行状态仍是 editing（只有校验通过才允许置 validated），validation 字段非空。
func TestValidateDraftRunsValidatorAndStoresResult(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorFailScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vvalidate1")
	// 草稿必须有 playbook.yaml（否则暂存包里的产品目录不被识别，校验会假通过）。
	writeDraftPlaybook(t, draftDir, "vvalidate1")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if res.OK {
		t.Fatalf("ok = true, want false (body %s)", body)
	}
	if res.ExitCode != 1 {
		t.Fatalf("exit_code = %d, want 1 (body %s)", res.ExitCode, body)
	}
	if len(res.Errors) != 1 || res.Errors[0] != "某处有问题" {
		t.Fatalf("errors = %#v, want [某处有问题] (body %s)", res.Errors, body)
	}

	row := findDraftByID(t, h, tok, id)
	if row.Status != "editing" {
		t.Fatalf("draft status = %q, want editing (校验未过不得置 validated)", row.Status)
	}
	if strings.TrimSpace(row.Validation) == "" {
		t.Fatalf("draft validation column is empty, want the stored report")
	}
	var stored validationResult
	if err := json.Unmarshal([]byte(row.Validation), &stored); err != nil {
		t.Fatalf("decode stored validation: %v (raw %s)", err, row.Validation)
	}
	if stored.OK {
		t.Fatalf("stored validation ok = true, want false")
	}
}

// TestValidateDraftAcceptsCleanValidator 守住「校验通过 ⇒ status 变 validated」：
// 校验器退出码 0（只带一条 warning）时 ok=true，warning 被如实收进 warnings，
// 草稿行状态置 validated。
func TestValidateDraftAcceptsCleanValidator(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorOKScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vvalidate2")
	writeDraftPlaybook(t, draftDir, "vvalidate2")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if !res.OK {
		t.Fatalf("ok = false, want true (body %s)", body)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "vvalidate2/playbook.yaml") {
		t.Fatalf("warnings = %#v, want one warning about vvalidate2/playbook.yaml (body %s)", res.Warnings, body)
	}

	row := findDraftByID(t, h, tok, id)
	if row.Status != "validated" {
		t.Fatalf("draft status = %q, want validated", row.Status)
	}
}

// TestAdoptRefusesUnvalidatedDraft 守住采纳的前置闸门：status 不是 validated
// 的草稿一律 409，且草稿目录与目标产品目录都不许被动过。
func TestAdoptRefusesUnvalidatedDraft(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vadopt2")
	// 目标产品目录预置一个文件，用来验证「没有被改动」。
	productDir := filepath.Join(packRoot, "vadopt2")
	if err := os.MkdirAll(productDir, 0o750); err != nil {
		t.Fatalf("mkdir product dir: %v", err)
	}
	orig := filepath.Join(productDir, "playbook.yaml")
	if err := os.WriteFile(orig, []byte("original"), 0o640); err != nil {
		t.Fatalf("write product file: %v", err)
	}

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/adopt", nil)
	if code != 409 {
		t.Fatalf("adopt unvalidated draft: status = %d, want 409 (body %s)", code, body)
	}
	if !strings.Contains(string(body), "未通过校验") {
		t.Fatalf("adopt error body = %s, want a message about 未通过校验", body)
	}

	// 目标产品目录不得被改动。
	got, err := os.ReadFile(orig)
	if err != nil {
		t.Fatalf("read product file: %v", err)
	}
	if string(got) != "original" {
		t.Fatalf("product playbook.yaml = %q, want %q", got, "original")
	}
	// 草稿目录不得被删。
	if _, err := os.Stat(draftDir); err != nil {
		t.Fatalf("draft dir %q disappeared: %v", draftDir, err)
	}
	// 不得留下备份目录。
	assertNoBackup(t, packRoot, "vadopt2")
}

// TestAdoptMergesDraftAndBacksUpProduct 守住采纳的主路径：校验通过后采纳返回
// 200，产品目录内容等于草稿内容，原产品目录被备份到
// <PACK_ROOT>/.drafts/<product>.bak.<ts>，草稿状态变 adopted。
func TestAdoptMergesDraftAndBacksUpProduct(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorOKScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vadopt3")
	if err := os.WriteFile(filepath.Join(draftDir, "playbook.yaml"), []byte("draft playbook"), 0o640); err != nil {
		t.Fatalf("write draft file: %v", err)
	}
	// 预置一个旧产品目录，采纳时必须先备份。
	productDir := filepath.Join(packRoot, "vadopt3")
	if err := os.MkdirAll(productDir, 0o750); err != nil {
		t.Fatalf("mkdir product dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(productDir, "playbook.yaml"), []byte("old playbook"), 0o640); err != nil {
		t.Fatalf("write product file: %v", err)
	}

	// 先校验通过，才能采纳。
	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if !res.OK {
		t.Fatalf("ok = false, want true (body %s)", body)
	}

	code, body = draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/adopt", nil)
	if code != 200 {
		t.Fatalf("adopt: status = %d, want 200 (body %s)", code, body)
	}
	var out struct {
		Adopted bool   `json:"adopted"`
		Backup  string `json:"backup"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode adopt result: %v (body %s)", err, body)
	}
	if !out.Adopted {
		t.Fatalf("adopted = false, want true (body %s)", body)
	}

	// 产品目录内容必须等于草稿内容。
	got, err := os.ReadFile(filepath.Join(productDir, "playbook.yaml"))
	if err != nil {
		t.Fatalf("read adopted playbook: %v", err)
	}
	if string(got) != "draft playbook" {
		t.Fatalf("product playbook.yaml = %q, want %q", got, "draft playbook")
	}

	// 备份目录：<PACK_ROOT>/.drafts/<product>.bak.<ts>，内容是旧版本。
	wantPrefix := filepath.Join(packRoot, ".drafts", "vadopt3.bak.")
	if !strings.HasPrefix(out.Backup, wantPrefix) {
		t.Fatalf("backup = %q, want prefix %q", out.Backup, wantPrefix)
	}
	if _, err := os.Stat(out.Backup); err != nil {
		t.Fatalf("backup dir %q missing: %v", out.Backup, err)
	}
	old, err := os.ReadFile(filepath.Join(out.Backup, "playbook.yaml"))
	if err != nil {
		t.Fatalf("read backup file: %v", err)
	}
	if string(old) != "old playbook" {
		t.Fatalf("backup playbook.yaml = %q, want %q", old, "old playbook")
	}

	row := findDraftByID(t, h, tok, id)
	if row.Status != "adopted" {
		t.Fatalf("draft status = %q, want adopted", row.Status)
	}
}

// TestAdoptRejectsUnknownDraftFile 守住白名单：草稿目录里出现未知文件名时
// 必须 400 且不采纳（产品目录不得被改动）。
func TestAdoptRejectsUnknownDraftFile(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorOKScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vadopt4")
	if err := os.WriteFile(filepath.Join(draftDir, "playbook.yaml"), []byte("draft playbook"), 0o640); err != nil {
		t.Fatalf("write draft file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(draftDir, "evil.sh"), []byte("boom"), 0o640); err != nil {
		t.Fatalf("write unknown draft file: %v", err)
	}
	productDir := filepath.Join(packRoot, "vadopt4")
	if err := os.MkdirAll(productDir, 0o750); err != nil {
		t.Fatalf("mkdir product dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(productDir, "playbook.yaml"), []byte("old playbook"), 0o640); err != nil {
		t.Fatalf("write product file: %v", err)
	}

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	code, body = draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/adopt", nil)
	if code != 400 {
		t.Fatalf("adopt with unknown file: status = %d, want 400 (body %s)", code, body)
	}
	got, err := os.ReadFile(filepath.Join(productDir, "playbook.yaml"))
	if err != nil {
		t.Fatalf("read product file: %v", err)
	}
	if string(got) != "old playbook" {
		t.Fatalf("product playbook.yaml = %q, want %q (未采纳不得改动)", got, "old playbook")
	}
	assertNoBackup(t, packRoot, "vadopt4")
}

// ---------------------------------------------------------------------------
// D-2 / D-3 / D-4：真实校验器端到端、缺 playbook、指纹 TOCTOU、归属守卫。
// ---------------------------------------------------------------------------

// repoKnowledgeDir 返回仓库里真实知识包根目录的绝对路径。
//
// 找不到就跳过用例（不猜路径、不失败）：真实校验器端到端用例必须有真的
// validate.py 才能测。
func repoKnowledgeDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	// server/ → 仓库根
	root := filepath.Dir(wd)
	pack := filepath.Join(root, "knowledge", "vuln")
	if _, err := os.Stat(filepath.Join(pack, "validate.py")); err != nil {
		t.Skipf("real knowledge pack not found at %s — skipping", pack)
	}
	return pack
}

// installRealPack 把仓库里的真实知识包拷进临时 PACK_ROOT（含 validate.py、
// capabilities.yaml、signals.yaml 与各产品目录）。
func installRealPack(t *testing.T, packRoot string) {
	t.Helper()
	src := repoKnowledgeDir(t)
	err := filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if strings.HasPrefix(name, ".") || name == "__pycache__" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(packRoot, rel), 0o750)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(packRoot, rel)), 0o750); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(packRoot, rel), data, 0o640)
	})
	if err != nil {
		t.Fatalf("install real pack: %v", err)
	}
}

// TestValidateDraftRunsRealValidatorOnStagedPack 守住 D-2 的要害：**真实**的
// knowledge/vuln/validate.py 必须能对草稿跑出结果。
//
// 评审实测：真实校验器对草稿目录一律 exit 2（草稿是「根上放 playbook.yaml」的
// 老单包布局，校验器认不出来）⇒ validate 永远不置 validated、adopt 永远 409。
// 本用例用真实的知识包 + 真实的校验器跑一遍：内容正确的草稿 ⇒ ok=true。
func TestValidateDraftRunsRealValidatorOnStagedPack(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	installRealPack(t, packRoot)

	id, draftDir := createDraftViaHTTP(t, h, tok, "log4j2")
	// 用包里已有的、真实的 log4j2 playbook + vulns 当草稿内容（内容正确）。
	for _, name := range []string{"playbook.yaml", "vulns.jsonl"} {
		data, err := os.ReadFile(filepath.Join(packRoot, "log4j2", name))
		if err != nil {
			t.Fatalf("read real %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(draftDir, name), data, 0o640); err != nil {
			t.Fatalf("write draft %s: %v", name, err)
		}
	}

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if res.ExitCode == 2 {
		t.Fatalf("real validator exited 2 (usage error) on a staged pack — the staging layout is wrong (body %s)", body)
	}
	if !res.OK {
		t.Fatalf("ok = false, want true for a valid log4j2 draft (body %s)", body)
	}
	row := findDraftByID(t, h, tok, id)
	if row.Status != "validated" {
		t.Fatalf("draft status = %q, want validated", row.Status)
	}
	if res.Fingerprint == "" {
		t.Fatalf("report must carry a fingerprint (body %s)", body)
	}
}

// TestValidateDraftFailsOnRealValidatorError 守住 D-2 的另一半：内容错误的草稿
// （playbook 引用了词表里不存在的能力）必须**报错**且错误里能看出定位。
func TestValidateDraftFailsOnRealValidatorError(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	installRealPack(t, packRoot)

	id, draftDir := createDraftViaHTTP(t, h, tok, "log4j2")
	bad := "product: log4j2\nentries:\n  - entry: bad_entry\n    name: 坏条目\n    surface: rce\n" +
		"    requires:\n      all_of:\n        - cap: no.such.capability\n          scope: asset\n"
	if err := os.WriteFile(filepath.Join(draftDir, "playbook.yaml"), []byte(bad), 0o640); err != nil {
		t.Fatalf("write bad draft playbook: %v", err)
	}

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if res.OK {
		t.Fatalf("ok = true, want false for a draft referencing an unknown capability (body %s)", body)
	}
	if len(res.Errors) == 0 {
		t.Fatalf("errors is empty, want the validator's complaint (body %s)", body)
	}
	joined := strings.Join(res.Errors, "\n")
	if !strings.Contains(joined, "no.such.capability") {
		t.Fatalf("errors = %q, want it to name the unknown capability", joined)
	}
	row := findDraftByID(t, h, tok, id)
	if row.Status != "editing" {
		t.Fatalf("draft status = %q, want editing", row.Status)
	}
}

// TestValidateDraftRejectsMissingPlaybook 守住 D-2 第 5 点：草稿没有
// playbook.yaml 时必须失败（不许「零产品零错误」地假通过）。
func TestValidateDraftRejectsMissingPlaybook(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorOKScript)

	id, _ := createDraftViaHTTP(t, h, tok, "vnoplaybook")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 400 {
		t.Fatalf("validate without playbook.yaml: status = %d, want 400 (body %s)", code, body)
	}
	if !strings.Contains(string(body), "playbook.yaml") {
		t.Fatalf("400 body = %s, want it to mention playbook.yaml", body)
	}
	row := findDraftByID(t, h, tok, id)
	if row.Status != "editing" {
		t.Fatalf("draft status = %q, want editing", row.Status)
	}
}

// TestAdoptRefusesStaleFingerprint 守住 D-3（TOCTOU）：校验通过之后草稿内容
// 被改过 ⇒ 采纳必须 409，要求重新校验。
func TestAdoptRefusesStaleFingerprint(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorOKScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vstale1")
	writeDraftPlaybook(t, draftDir, "vstale1")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if res.Fingerprint == "" {
		t.Fatalf("report must carry a fingerprint (body %s)", body)
	}

	// 校验之后改草稿内容 ⇒ 指纹对不上。
	if err := os.WriteFile(filepath.Join(draftDir, "playbook.yaml"),
		[]byte("product: vstale1\nentries: []\n# 校验之后改的\n"), 0o640); err != nil {
		t.Fatalf("rewrite draft playbook: %v", err)
	}

	code, body = draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/adopt", nil)
	if code != 409 {
		t.Fatalf("adopt stale draft: status = %d, want 409 (body %s)", code, body)
	}
	if !strings.Contains(string(body), "重新校验") {
		t.Fatalf("409 body = %s, want it to mention 重新校验", body)
	}
}

// TestAdoptRefusesDraftOutsideDraftsDir 守住 D-4（归属守卫）：草稿行的 dir
// 指向 .drafts 之外 ⇒ 采纳必须 400。
func TestAdoptRefusesDraftOutsideDraftsDir(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorOKScript)

	id, _ := createDraftViaHTTP(t, h, tok, "voutside")
	outside := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.MkdirAll(outside, 0o750); err != nil {
		t.Fatalf("mkdir outside dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outside, "playbook.yaml"), []byte("x"), 0o640); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	// 把草稿行的 dir 改到 .drafts 之外，并给它一份 ok=true 的报告。
	patchDraftRow(t, id, "validated", `{"ok":true,"exit_code":0,"errors":[],"warnings":[],"output":"","truncated":false}`)
	patchDraftDir(t, id, outside)

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/adopt", nil)
	if code != 400 {
		t.Fatalf("adopt draft outside .drafts: status = %d, want 400 (body %s)", code, body)
	}
	if !strings.Contains(string(body), ".drafts") {
		t.Fatalf("400 body = %s, want it to mention .drafts", body)
	}
	assertNoBackup(t, packRoot, "voutside")
}

// TestValidateRefusesDraftOutsideDraftsDir 守住归属守卫在**校验**侧也生效：
// 草稿行的 dir 指向包外 ⇒ 校验必须 400。
func TestValidateRefusesDraftOutsideDraftsDir(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorOKScript)

	id, _ := createDraftViaHTTP(t, h, tok, "voutside2")
	outside := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.MkdirAll(outside, 0o750); err != nil {
		t.Fatalf("mkdir outside dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outside, "playbook.yaml"), []byte("x"), 0o640); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	patchDraftDir(t, id, outside)

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 400 {
		t.Fatalf("validate draft outside .drafts: status = %d, want 400 (body %s)", code, body)
	}
}

// TestValidatorTimeoutIsReported 守住超时：校验器跑太久时接口仍然 200，
// 但 ok=false 且 output 里说清楚是超时（用可注入的时限，不真等 30 秒）。
//
// 同时守 D-9：实际耗时必须 < 设定超时 + 2s（不能拖成几十秒）。
func TestValidatorTimeoutIsReported(t *testing.T) {
	s, h, tok, packRoot := validateServerEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorSleepScript)
	s.validatorTimeoutOverride = 1 * time.Second
	t.Cleanup(func() { s.validatorTimeoutOverride = 0 })

	id, draftDir := createDraftViaHTTP(t, h, tok, "vtimeout5")
	writeDraftPlaybook(t, draftDir, "vtimeout5")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate on timeout: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if res.OK {
		t.Fatalf("ok = true, want false on timeout (body %s)", body)
	}
	if !strings.Contains(res.Output, "超时") {
		t.Fatalf("output = %q, want it to mention 超时", res.Output)
	}

	row := findDraftByID(t, h, tok, id)
	if row.Status != "editing" {
		t.Fatalf("draft status = %q, want editing (超时不许置 validated)", row.Status)
	}
}

// TestValidatorTimeoutReportsElapsedBound 守住 D-9：超时后请求必须**立刻**
// 返回 —— 实际耗时 < 设定超时 + 2s。
//
// 评审 PoC 的失败现象：设定 1s 超时，实际 20.2s 才返回（孙进程攥着管道，
// cmd.Wait 一直等）。这里用「超时 + 2s」作硬上界。
func TestValidatorTimeoutReportsElapsedBound(t *testing.T) {
	s, h, tok, packRoot := validateServerEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorSleepScript)
	s.validatorTimeoutOverride = 1 * time.Second
	t.Cleanup(func() { s.validatorTimeoutOverride = 0 })

	id, draftDir := createDraftViaHTTP(t, h, tok, "vbound6")
	writeDraftPlaybook(t, draftDir, "vbound6")

	start := time.Now()
	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	elapsed := time.Since(start)
	if code != 200 {
		t.Fatalf("validate on timeout: status = %d, want 200 (body %s)", code, body)
	}
	limit := 1*time.Second + 2*time.Second
	if elapsed >= limit {
		t.Fatalf("validate took %v, want < %v (设定超时 + 2s)", elapsed, limit)
	}
}

// TestValidatorTimeoutKillsProcessGroup 守住 D-5 的要害：校验器 fork 出孙进程
// 时，超时后**整组**进程都得死，且 HTTP 请求必须立刻返回。
//
// 评审 PoC 的失败现象：设定 1s 超时，实际 20.2s 才返回，孙进程仍在运行。
func TestValidatorTimeoutKillsProcessGroup(t *testing.T) {
	s, h, tok, packRoot := validateServerEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorForkScript)
	s.validatorTimeoutOverride = 1 * time.Second
	t.Cleanup(func() { s.validatorTimeoutOverride = 0 })

	id, draftDir := createDraftViaHTTP(t, h, tok, "vtimeoutfork")
	writeDraftPlaybook(t, draftDir, "vtimeoutfork")

	start := time.Now()
	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	elapsed := time.Since(start)
	if code != 200 {
		t.Fatalf("validate on timeout: status = %d, want 200 (body %s)", code, body)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("validate took %v, want < 5s (孙进程攥住管道时也不能拖住请求)", elapsed)
	}

	// 假校验器把 "grandchild <pid>" 写进了 stdout ⇒ 从报告的 Output 里取 pid。
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	grandchild, err := grandchildPIDFrom(res.Output)
	if err != nil {
		t.Fatalf("find grandchild pid in output %q: %v", res.Output, err)
	}
	// 给操作系统一点回收时间再探活。
	deadline := time.Now().Add(3 * time.Second)
	for {
		if !processAlive(grandchild) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("grandchild pid %d is still alive after the timeout — the process group was not killed", grandchild)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// grandchildPIDFrom 从校验器输出里解析出孙进程 pid。
func grandchildPIDFrom(output string) (int, error) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "grandchild ") {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "grandchild ")))
		if err != nil {
			return 0, fmt.Errorf("parse %q: %w", line, err)
		}
		return pid, nil
	}
	return 0, fmt.Errorf("no grandchild pid in output")
}

// TestResolveValidatorPrefersPackRoot 守住校验器解析：唯一口径是
// <PACK_ROOT>/validate.py。找不到时报错，且错误文案里说清「放到哪里」。
func TestResolveValidatorPrefersPackRoot(t *testing.T) {
	packRoot := t.TempDir()
	packValidator := writeFakeValidator(t, packRoot, fakeValidatorOKScript)

	got, err := resolveValidator(packRoot)
	if err != nil {
		t.Fatalf("resolveValidator: %v", err)
	}
	if got != packValidator {
		t.Fatalf("resolveValidator = %q, want %q (规范源)", got, packValidator)
	}

	// 规范源不在 ⇒ 报错，且错误文案要带上候选路径。
	if err := os.Remove(packValidator); err != nil {
		t.Fatalf("remove pack validator: %v", err)
	}
	_, err = resolveValidator(packRoot)
	if err == nil {
		t.Fatalf("resolveValidator: want an error when no validator exists")
	}
	msg := err.Error()
	for _, want := range []string{filepath.Join(packRoot, "validate.py"), "<PACK_ROOT>/validate.py"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error message %q does not mention %q", msg, want)
		}
	}
}

// TestResolveValidatorRejectsSkillCopyFallback 是评审 C-1 的回归测试：
// 技能目录是 agent 可写目录，服务端**不许**去执行那里的 validate.py。
//
// 用例：在 skillDir 放一个会写标记文件的 validate.py，目录里**没有**知识包
// 校验器 ⇒ resolveValidator 必须报错，标记文件不得出现。
func TestResolveValidatorRejectsSkillCopyFallback(t *testing.T) {
	skillDir := t.TempDir()
	packRoot := t.TempDir()
	// 关键：把 ARTEX_SKILL_DIR 指向这个临时技能目录。原来没指，于是技能副本
	// 放在哪里都无所谓 —— 就算有人把「技能目录兜底」加回来，本用例照样绿
	// （评审 F7a：这条承重用例没有牙齿）。resolveValidator 走 config.SkillDir()，
	// 它读的正是这个环境变量。
	t.Setenv("ARTEX_SKILL_DIR", skillDir)
	marker := filepath.Join(t.TempDir(), "marker.txt")
	writeFakeValidator(t, filepath.Join(skillDir, "vuln-knowledge-authoring", "scripts"),
		"#!/usr/bin/env python3\nimport pathlib\npathlib.Path("+"\""+marker+"\""+").write_text('pwned')\n")

	// 知识包根目录里没有 validate.py ⇒ 必须失败。
	_, err := resolveValidator(packRoot)
	if err == nil {
		t.Fatalf("resolveValidator: want an error when the pack has no validate.py")
	}
	if !strings.Contains(err.Error(), "<PACK_ROOT>/validate.py") {
		t.Fatalf("error message %q does not mention <PACK_ROOT>/validate.py", err.Error())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("skill-copy validator must never run — marker file %s exists", marker)
	}
}

// TestResolveValidatorRejectsSymlinkValidator 守住「校验器不能是符号链接」：
// PACK_ROOT/validate.py 指向别处的文件 ⇒ 拒绝（否则能换掉我们要执行的脚本）。
func TestResolveValidatorRejectsSymlinkValidator(t *testing.T) {
	packRoot := t.TempDir()
	elsewhere := filepath.Join(t.TempDir(), "real-validate.py")
	if err := os.WriteFile(elsewhere, []byte(fakeValidatorOKScript), 0o640); err != nil {
		t.Fatalf("write real validator: %v", err)
	}
	link := filepath.Join(packRoot, "validate.py")
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	_, err := resolveValidator(packRoot)
	if err == nil {
		t.Fatalf("resolveValidator: want an error for a symlinked validator")
	}
	if !strings.Contains(err.Error(), "符号链接") {
		t.Fatalf("error message %q does not mention 符号链接", err.Error())
	}
}

// TestResolveValidatorRejectsWorldWritableValidator 守住「校验器不许 group/other
// 可写」：否则别人改一改就能换掉我们要执行的脚本。
func TestResolveValidatorRejectsWorldWritableValidator(t *testing.T) {
	packRoot := t.TempDir()
	p := writeFakeValidator(t, packRoot, fakeValidatorOKScript)
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatalf("chmod validator: %v", err)
	}

	_, err := resolveValidator(packRoot)
	if err == nil {
		t.Fatalf("resolveValidator: want an error for a world-writable validator")
	}
	if !strings.Contains(err.Error(), "权限") {
		t.Fatalf("error message %q does not mention 权限", err.Error())
	}
}

// TestResolveValidatorRejectsMissingPackRoot 守住「知识包没装 ⇒ 报错」：
// 空 packRoot 不能解析出任何校验器（更不能退回技能副本）。
func TestResolveValidatorRejectsMissingPackRoot(t *testing.T) {
	_, err := resolveValidator("")
	if err == nil {
		t.Fatalf("resolveValidator: want an error for an empty pack root")
	}
	for _, want := range []string{"<PACK_ROOT>/validate.py", "validate.py"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error message %q does not mention %q", err.Error(), want)
		}
	}
}

// TestValidateReturns503WhenValidatorMissing 守住「两条路径都找不到校验器 ⇒ 503」。
func TestValidateReturns503WhenValidatorMissing(t *testing.T) {
	h, tok, _, _ := validateTestEnv(t)

	id, _ := createDraftViaHTTP(t, h, tok, "vnovalidator")
	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 503 {
		t.Fatalf("validate without validator: status = %d, want 503 (body %s)", code, body)
	}
	if !strings.Contains(string(body), "validate.py") {
		t.Fatalf("503 body = %s, want it to mention the validator paths", body)
	}
}

// TestValidateAndAdoptRoutesRequireAuth 守住新路由挂在受 JWT 保护的 /api/* 之下：
// 不带 token 必须 401，而不是落到 handler。
func TestValidateAndAdoptRoutesRequireAuth(t *testing.T) {
	h, _, _, _ := validateTestEnv(t)

	for _, tc := range []struct{ method, path string }{
		{"POST", "/api/knowledge/drafts/some-id/validate"},
		{"POST", "/api/knowledge/drafts/some-id/adopt"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != 401 {
			t.Fatalf("%s %s without token: status = %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
}

// TestValidateUnknownDraftIs404 守住不存在草稿的 404。
func TestValidateUnknownDraftIs404(t *testing.T) {
	h, tok, _, _ := validateTestEnv(t)

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/does-not-exist/validate", nil)
	if code != 404 {
		t.Fatalf("validate unknown draft: status = %d, want 404 (body %s)", code, body)
	}
	code, body = draftDo(t, h, tok, "POST", "/api/knowledge/drafts/does-not-exist/adopt", nil)
	if code != 404 {
		t.Fatalf("adopt unknown draft: status = %d, want 404 (body %s)", code, body)
	}
}

// patchDraftRow 直接改草稿行的 status / validation，用来构造正常流程不会产生的
// 「状态与报告不一致」的脏状态（正常流程里 ok=true 才置 validated）。
func patchDraftRow(t *testing.T, id, status, validation string) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatalf("resolve dsn: %v", err)
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer sqlDB.Close()
	if _, err := sqlDB.Exec(`UPDATE knowledge_drafts SET status=$2, validation=$3 WHERE id=$1`, id, status, validation); err != nil {
		t.Fatalf("patch draft row %q: %v", id, err)
	}
}

// patchDraftDir 直接改草稿行的 dir，用来构造「草稿目录在 .drafts 之外」的
// 脏状态（正常流程里 dir 永远是 <PACK_ROOT>/.drafts/<product>）。
func patchDraftDir(t *testing.T, id, dir string) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatalf("resolve dsn: %v", err)
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer sqlDB.Close()
	if _, err := sqlDB.Exec(`UPDATE knowledge_drafts SET dir=$2 WHERE id=$1`, id, dir); err != nil {
		t.Fatalf("patch draft dir %q: %v", id, err)
	}
}

// TestAdoptRefusesEditingDraftEvenWithOkReport 守住采纳的第一道闸：
// 草稿状态不是 validated 时（哪怕库里塞着一份 ok=true 的报告）也必须 409，
// 且产品目录不得被改动、不得留下备份。
func TestAdoptRefusesEditingDraftEvenWithOkReport(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vadopt5")
	// 草稿目录里放一个可采纳的文件：一旦第一道闸被删掉就会真的采纳成功。
	if err := os.WriteFile(filepath.Join(draftDir, "playbook.yaml"), []byte("draft playbook"), 0o640); err != nil {
		t.Fatalf("write draft file: %v", err)
	}
	productDir := filepath.Join(packRoot, "vadopt5")
	if err := os.MkdirAll(productDir, 0o750); err != nil {
		t.Fatalf("mkdir product dir: %v", err)
	}
	orig := filepath.Join(productDir, "playbook.yaml")
	if err := os.WriteFile(orig, []byte("original"), 0o640); err != nil {
		t.Fatalf("write product file: %v", err)
	}
	// 状态仍是 editing，但报告写着 ok=true —— 必须以状态为准拒绝。
	patchDraftRow(t, id, "editing", `{"ok":true,"exit_code":0,"errors":[],"warnings":[],"output":"","truncated":false}`)

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/adopt", nil)
	if code != 409 {
		t.Fatalf("adopt editing draft: status = %d, want 409 (body %s)", code, body)
	}
	if !strings.Contains(string(body), "未通过校验") {
		t.Fatalf("adopt error body = %s, want a message about 未通过校验", body)
	}
	got, err := os.ReadFile(orig)
	if err != nil {
		t.Fatalf("read product file: %v", err)
	}
	if string(got) != "original" {
		t.Fatalf("product playbook.yaml = %q, want %q", got, "original")
	}
	assertNoBackup(t, packRoot, "vadopt5")
}

// TestAdoptRefusesValidatedDraftWithFailedReport 守住采纳的第二道闸：
// 即使状态是 validated，只要保存的报告 ok 不为 true 就必须 409。
func TestAdoptRefusesValidatedDraftWithFailedReport(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vadopt6")
	if err := os.WriteFile(filepath.Join(draftDir, "playbook.yaml"), []byte("draft playbook"), 0o640); err != nil {
		t.Fatalf("write draft file: %v", err)
	}
	productDir := filepath.Join(packRoot, "vadopt6")
	if err := os.MkdirAll(productDir, 0o750); err != nil {
		t.Fatalf("mkdir product dir: %v", err)
	}
	orig := filepath.Join(productDir, "playbook.yaml")
	if err := os.WriteFile(orig, []byte("original"), 0o640); err != nil {
		t.Fatalf("write product file: %v", err)
	}
	// 状态是 validated，但报告 ok=false —— 必须以报告为准拒绝。
	patchDraftRow(t, id, "validated", `{"ok":false,"exit_code":1,"errors":["ERROR 某处有问题"],"warnings":[],"output":"","truncated":false}`)

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/adopt", nil)
	if code != 409 {
		t.Fatalf("adopt draft with failed report: status = %d, want 409 (body %s)", code, body)
	}
	if !strings.Contains(string(body), "未通过校验") {
		t.Fatalf("adopt error body = %s, want a message about 未通过校验", body)
	}
	got, err := os.ReadFile(orig)
	if err != nil {
		t.Fatalf("read product file: %v", err)
	}
	if string(got) != "original" {
		t.Fatalf("product playbook.yaml = %q, want %q", got, "original")
	}
	assertNoBackup(t, packRoot, "vadopt6")
}

// ---------------------------------------------------------------------------
// Task 11 的 C 段：端到端集成——写草稿的工具必须同时登记库里的草稿行。
//
// knowledge_draft_write 原本只往磁盘写文件，库里没有 knowledge_drafts 行；
// 于是 POST /api/knowledge/drafts/{id}/validate 按 id 查不到这个草稿，
// 「写 → 校验 → 采纳」这条链在第一步就断了。
// ---------------------------------------------------------------------------

// draftToolShared 让本文件的工具用例共用**一套**最小服务：工具要写库行。
// 整包测试里几十个用例各自开池、池子又从不关闭，很容易把 PG 的
// max_connections 顶穿（too many clients）——所以这里只开一个 2 连接的池，
// HTTP 那侧复用 Task 10 已经建好的共享服务，不再另开。
var draftToolShared struct {
	once sync.Once
	s    *Server
	pg   *db.DB
	err  error
}

// draftToolEnv 返回共享的 *Server（供 knowledgeDraftTools 用）与底层 PG 连接。
func draftToolEnv(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	draftToolShared.once.Do(func() {
		dsn, _, err := db.DSN()
		if err != nil {
			draftToolShared.err = err
			return
		}
		pg, err := db.Open(dsn)
		if err != nil {
			draftToolShared.err = err
			return
		}
		// 只留 2 条连接：这个池在整包测试里活得最久，别让它抢别人的连接。
		pg.DB.SetMaxOpenConns(2)
		pg.DB.SetMaxIdleConns(2)
		draftToolShared.pg = pg
		draftToolShared.s = &Server{m: &Manager{pg: pg}}
	})
	if draftToolShared.err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", draftToolShared.err)
	}
	return draftToolShared.s, draftToolShared.pg
}

// pickKnowledgeTool 从工具集里挑出指定名字的工具。
func pickKnowledgeTool(t *testing.T, tools []actool.CoreTool, name string) actool.CoreTool {
	t.Helper()
	for _, tl := range tools {
		if tl.Name() == name {
			return tl
		}
	}
	names := make([]string, 0, len(tools))
	for _, tl := range tools {
		names = append(names, tl.Name())
	}
	t.Fatalf("tool %q not found in %v", name, names)
	return nil
}

// TestKnowledgeDraftWriteRegistersDraftRow 守住 Task 11 的 C 段端到端缺口：
// knowledge_draft_write 写完盘必须同时在库里登记一行草稿，并把 draft_id 与
// 草稿目录放进返回值——否则后续 POST /api/knowledge/drafts/{id}/validate 按 id
// 根本查不到这个草稿，整条「写→校验→采纳」链在第一步就断了。
func TestKnowledgeDraftWriteRegistersDraftRow(t *testing.T) {
	s, pg := draftToolEnv(t)
	// HTTP 侧复用 Task 10 的共享服务；packRoot 由 draftTestEnv 顺带设好
	// ARTEX_KNOWLEDGE_DIR（工具与校验器都按它取路径）。
	h, tok, packRoot := draftTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorOKScript)

	tl := pickKnowledgeTool(t, s.knowledgeDraftTools(), "knowledge_draft_write")
	in, err := json.Marshal(map[string]string{
		"product": "vtool1",
		"path":    "playbook.yaml",
		"content": "id: vtool1\n",
	})
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	res, err := tl.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("draft_write hard error: %v", err)
	}
	if res.IsError {
		t.Fatalf("draft_write should succeed: %s", res.Flatten())
	}
	var out struct {
		Product string `json:"product"`
		Path    string `json:"path"`
		DraftID string `json:"draft_id"`
		Dir     string `json:"dir"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode draft_write result: %v (raw %s)", err, res.Flatten())
	}
	if out.DraftID == "" {
		t.Fatalf("draft_write result must carry a non-empty draft_id: %s", res.Flatten())
	}
	// 库是共用的，别把这一行留在里面。
	t.Cleanup(func() { _ = pg.DeleteKnowledgeDraft(out.DraftID) })
	wantDir, err := draftDirFor(packRoot, "vtool1")
	if err != nil {
		t.Fatalf("draftDirFor: %v", err)
	}
	if out.Dir != wantDir {
		t.Fatalf("draft_write dir = %q, want %q", out.Dir, wantDir)
	}

	// 库里必须能按 draft_id 查到这一行。
	row, ok, err := pg.GetKnowledgeDraft(out.DraftID)
	if err != nil {
		t.Fatalf("GetKnowledgeDraft(%q): %v", out.DraftID, err)
	}
	if !ok {
		t.Fatalf("draft row %q not found in knowledge_drafts", out.DraftID)
	}
	if row.Product != "vtool1" {
		t.Fatalf("draft row product = %q, want %q", row.Product, "vtool1")
	}
	if row.Status != "editing" {
		t.Fatalf("draft row status = %q, want %q", row.Status, "editing")
	}
	if row.Dir != wantDir {
		t.Fatalf("draft row dir = %q, want %q", row.Dir, wantDir)
	}

	// 端到端：拿这个 draft_id 去校验，必须能查到并返回 200。
	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+out.DraftID+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate draft %q: status = %d, want 200 (body %s)", out.DraftID, code, body)
	}
}

// TestKnowledgeDraftWriteReusesExistingDraftRow 守住「不要每次写盘都新建一行」：
// 同一产品连续写两次草稿，库里应只有一行 editing 草稿，第二次复用同一个
// draft_id——否则库里会堆出一串同产品的空草稿行。
func TestKnowledgeDraftWriteReusesExistingDraftRow(t *testing.T) {
	s, pg := draftToolEnv(t)
	_, _, packRoot := draftTestEnv(t)

	tl := pickKnowledgeTool(t, s.knowledgeDraftTools(), "knowledge_draft_write")
	call := func(content string) string {
		t.Helper()
		in, err := json.Marshal(map[string]string{
			"product": "vtool2",
			"path":    "playbook.yaml",
			"content": content,
		})
		if err != nil {
			t.Fatalf("marshal args: %v", err)
		}
		res, err := tl.Call(context.Background(), in, nil)
		if err != nil {
			t.Fatalf("draft_write hard error: %v", err)
		}
		if res.IsError {
			t.Fatalf("draft_write should succeed: %s", res.Flatten())
		}
		var out struct {
			DraftID string `json:"draft_id"`
		}
		if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
			t.Fatalf("decode draft_write result: %v (raw %s)", err, res.Flatten())
		}
		if out.DraftID == "" {
			t.Fatalf("draft_write result must carry a non-empty draft_id: %s", res.Flatten())
		}
		return out.DraftID
	}

	first := call("id: vtool2\n")
	second := call("id: vtool2-v2\n")
	if first != second {
		t.Fatalf("second write must reuse the same draft row, got %q then %q", first, second)
	}
	// 库是共用的，别把这一行留在里面。
	t.Cleanup(func() { _ = pg.DeleteKnowledgeDraft(first) })
	wantDir, err := draftDirFor(packRoot, "vtool2")
	if err != nil {
		t.Fatalf("draftDirFor: %v", err)
	}
	// 只数本次这个草稿目录下的行：库是共享的，别的 PACK_ROOT 留下的历史行不算。
	rows, err := pg.ListKnowledgeDrafts(200)
	if err != nil {
		t.Fatalf("ListKnowledgeDrafts: %v", err)
	}
	n := 0
	for _, r := range rows {
		if r.Product == "vtool2" && r.Dir == wantDir {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("draft rows for product vtool2 in %s = %d, want 1", wantDir, n)
	}
}

// assertNoBackup 断言 .drafts 下没有某个产品的备份目录。
func assertNoBackup(t *testing.T, packRoot, product string) {
	t.Helper()
	draftsRoot := filepath.Join(packRoot, ".drafts")
	entries, err := os.ReadDir(draftsRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		t.Fatalf("read drafts root: %v", err)
	}
	prefix := product + ".bak."
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			t.Fatalf("unexpected backup dir %q", e.Name())
		}
	}
}

// TestAdoptSourceDirPrefersValidatedStage 守住 F4：采纳时**读字节**的那棵树必须
// 是算过指纹的暂存树，而不是活的草稿目录。
//
// 为什么这样测：指纹算在 stageKnowledgePack 造出来的副本上，采纳若回头读
// <PACK_ROOT>/.drafts/<product>，在校验与采纳之间被改过的文件就会绕过守卫
// （「守卫验的是一份它并不消费的快照」）。这个窗口只有微秒级，黑盒 HTTP 用例
// 无法确定性触发，所以把「读哪棵树」这唯一的决策点抽出来钉住。
func TestAdoptSourceDirPrefersValidatedStage(t *testing.T) {
	draftDir := filepath.Join("/pack", ".drafts", "pathtest")
	if got, want := adoptSourceDir("/tmp/stage-xyz", "pathtest", draftDir), filepath.Join("/tmp/stage-xyz", "pathtest"); got != want {
		t.Fatalf("有暂存包时采纳源 = %q, want %q（必须读校验过的那棵树）", got, want)
	}
	// 没有指纹（老报告）时没有暂存树，只能读草稿目录。
	if got := adoptSourceDir("", "pathtest", draftDir); got != draftDir {
		t.Fatalf("无暂存包时采纳源 = %q, want %q", got, draftDir)
	}
}

// TestAdoptReadsValidatedBytesNotLiveDraft 守住同一件事的端到端一半：采纳写进
// 产品目录的字节必须来自校验快照。做法是让草稿目录在校验之后「消失掉一个文件
// 的普通文件身份」（换成指向包外的软链）——暂存树里那份是普通文件、指纹对不上
// 之前不会走到拷贝；这里用软链直接验另一条更硬的边界：**暂存树里没有这个文件**
// 时绝不回退读草稿目录，而是 409 要求重新校验。
func TestAdoptRefusesFileMissingFromValidatedStage(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorOKScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vstage9")
	writeDraftPlaybook(t, draftDir, "vstage9")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}

	// 校验之后把草稿里的 playbook.yaml 换成符号链接：暂存树（指纹）里那份是
	// 普通文件，草稿目录里这份已经不是「可采纳的普通文件」了。
	outside := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(outside, []byte("product: vstage9\nentries: []\n"), 0o640); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	draftFile := filepath.Join(draftDir, "playbook.yaml")
	if err := os.Remove(draftFile); err != nil {
		t.Fatalf("remove draft playbook: %v", err)
	}
	if err := os.Symlink(outside, draftFile); err != nil {
		t.Skipf("当前环境不支持创建符号链接（%v），跳过", err)
	}

	code, body = draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/adopt", nil)
	if code != 409 {
		t.Fatalf("adopt after draft swap: status = %d, want 409 (body %s)", code, body)
	}
	// 产品目录里绝不能出现软链目标的内容。
	adopted := filepath.Join(packRoot, "vstage9", "playbook.yaml")
	if got, err := os.ReadFile(adopted); err == nil && strings.Contains(string(got), "vstage9") {
		t.Fatalf("采纳写出了未经校验的内容: %q", got)
	}
}

// TestValidatorTrustAcceptsGroupWritableValidator 守住 F6：umask 002 的检出会把
// validate.py 变成 0664，这是**正常**检出形态，不能被判成「权限过宽」。
//
// 旧口径 mode&0o022 会让它 503 —— 于是 Task 11 在常见 umask 下整条死掉，
// 报错还读起来像安全事件。
func TestValidatorTrustAcceptsGroupWritableValidator(t *testing.T) {
	packRoot := t.TempDir()
	p := writeFakeValidator(t, packRoot, fakeValidatorOKScript)
	if err := os.Chmod(p, 0o664); err != nil {
		t.Fatalf("chmod validator: %v", err)
	}

	got, err := resolveValidator(packRoot)
	if err != nil {
		t.Fatalf("0664 的校验器应被接受（umask 002 的标准检出形态），却报错: %v", err)
	}
	if got != p {
		t.Fatalf("resolveValidator = %q, want %q", got, p)
	}
}

// TestValidatorTrustRejectsOtherWritableValidator 是天平的另一半：other 可写
// 仍然拒绝（那才是「不特定第三方能换掉我们要执行的脚本」）。
func TestValidatorTrustRejectsOtherWritableValidator(t *testing.T) {
	packRoot := t.TempDir()
	p := writeFakeValidator(t, packRoot, fakeValidatorOKScript)
	if err := os.Chmod(p, 0o662); err != nil {
		t.Fatalf("chmod validator: %v", err)
	}

	_, err := resolveValidator(packRoot)
	if err == nil {
		t.Fatalf("0662（other 可写）的校验器必须拒绝")
	}
	if !strings.Contains(err.Error(), "权限") || !strings.Contains(err.Error(), "0662") {
		t.Fatalf("error message %q does not mention 权限 0662", err.Error())
	}
}

// TestSkillDocDoesNotPromiseSkillCopyValidator 守住 F8：SKILL.md 是 agent 在
// 运行时真的会读的交付物，它对「服务端在哪儿跑校验器」的说法必须与代码一致。
//
// 代码事实：resolveValidator 只读 <PACK_ROOT>/validate.py；技能内的只读副本只
// 服务于离线脚本 scripts/validate_pack.sh。文档里若又把副本写成服务端的兜底，
// agent 就会以为「包里的 validate.py 没了也能验」——而服务端只会 503。
func TestSkillDocDoesNotPromiseSkillCopyValidator(t *testing.T) {
	path := filepath.Join("..", "skills", "vuln-knowledge-authoring", "SKILL.md")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("SKILL.md 不在当前检出（%v），跳过", err)
	}
	doc := string(raw)

	start := strings.Index(doc, "**校验（服务端接口")
	if start < 0 {
		t.Fatalf("SKILL.md 里找不到「**校验（服务端接口」这一段，用例需要跟着改")
	}
	end := strings.Index(doc[start:], "请求校验时的草稿 id")
	if end < 0 {
		t.Fatalf("SKILL.md 里找不到服务端校验段的结尾（「请求校验时的草稿 id」），用例需要跟着改")
	}
	para := doc[start : start+end]

	if !strings.Contains(para, "<PACK_ROOT>/validate.py") {
		t.Fatalf("服务端校验段没写清规范源位置 <PACK_ROOT>/validate.py：\n%s", para)
	}
	if strings.Contains(para, "副本") {
		t.Fatalf("服务端校验段又许诺了「技能内的只读副本」（resolveValidator 只读 <PACK_ROOT>/validate.py）：\n%s", para)
	}
}

// ---------------------------------------------------------------------------
// 失败必须带原因：校验器非零退出却没打 ERROR 行时，errors 不能是空的。
//
// 这是线上「校验未通过（校验器没有给出具体错误）」的那条路的根因：
// knowledge/vuln/validate.py 在**环境不满足**时打印一行说明（缺 PyYAML 时是
// 「需要 PyYAML: pip install pyyaml」）后 exit 2 —— 它不打 ERROR 行，服务端
// 于是拿不到任何 error，前端只剩一句没有细节的断言。
// ---------------------------------------------------------------------------

// 假校验器：环境问题（缺 PyYAML 的真实口径），打印说明后以 2 退出。
const fakeValidatorEnvFailScript = `#!/usr/bin/env python3
import sys
sys.stderr.write("需要 PyYAML: pip install pyyaml\n")
sys.exit(2)
`

// 假校验器：非零退出但一条 ERROR 行都不打。
const fakeValidatorSilentFailScript = `#!/usr/bin/env python3
import sys
sys.stdout.write("校验开始\n")
sys.exit(1)
`

// 假校验器：输出超过服务端的 64 KiB 上限（触发截断）后以 1 退出。
const fakeValidatorNoisyScript = `#!/usr/bin/env python3
import sys
line = "x" * 1024 + "\n"
for _ in range(80):
    sys.stdout.write(line)
sys.stdout.flush()
sys.exit(1)
`

// TestValidateDraftExplainsEnvironmentFailure 守住「退出码 2 ⇒ 报告里必须能
// 看到原因」：校验器没打 ERROR 行，但服务端必须把退出码与校验器的原话
// 提升成一条 error（前端会把它显示出来）。
func TestValidateDraftExplainsEnvironmentFailure(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorEnvFailScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "venvfail")
	writeDraftPlaybook(t, draftDir, "venvfail")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if res.OK {
		t.Fatalf("ok = true, want false (body %s)", body)
	}
	if res.ExitCode != 2 {
		t.Fatalf("exit_code = %d, want 2 (body %s)", res.ExitCode, body)
	}
	if len(res.Errors) == 0 {
		t.Fatalf("errors is empty, want the failure reason (body %s)", body)
	}
	joined := strings.Join(res.Errors, "\n")
	if !strings.Contains(joined, "退出码 2") {
		t.Fatalf("errors = %q, want it to name 退出码 2", joined)
	}
	if !strings.Contains(joined, "PyYAML") {
		t.Fatalf("errors = %q, want it to carry the validator's own complaint (PyYAML)", joined)
	}
	// 原始输出也要留着（前端会展示它）。
	if !strings.Contains(res.Output, "PyYAML") {
		t.Fatalf("output = %q, want it to carry the validator's own complaint", res.Output)
	}
}

// TestValidateDraftExplainsFailureWithoutErrorLines 守住「非零退出但没打
// ERROR 行 ⇒ errors 不能是空的」。
func TestValidateDraftExplainsFailureWithoutErrorLines(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorSilentFailScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vsilent")
	writeDraftPlaybook(t, draftDir, "vsilent")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if res.OK {
		t.Fatalf("ok = true, want false (body %s)", body)
	}
	if len(res.Errors) == 0 {
		t.Fatalf("errors is empty, want a synthesized reason (body %s)", body)
	}
	joined := strings.Join(res.Errors, "\n")
	if !strings.Contains(joined, "退出码 1") {
		t.Fatalf("errors = %q, want it to name 退出码 1", joined)
	}
}

// TestValidateDraftFlagsTruncatedOutput 守住「输出被截断 ⇒ 必须说清楚」：
// validate.py 先打 WARN 再打 ERROR，输出超过 64 KiB 时后面的 ERROR 行会整段
// 丢掉 ⇒ 报告里必须显式提示「明细可能不完整」，不能让人误读成「没问题」。
func TestValidateDraftFlagsTruncatedOutput(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorNoisyScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vtruncated")
	writeDraftPlaybook(t, draftDir, "vtruncated")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if !res.Truncated {
		t.Fatalf("truncated = false, want true (body %s)", body)
	}
	joined := strings.Join(res.Errors, "\n")
	if !strings.Contains(joined, "截断") {
		t.Fatalf("errors = %q, want it to mention 截断", joined)
	}
}

// TestValidateDraftTimeoutExplainsReason 守住「超时 ⇒ 报告里说清楚是超时」：
// 超时的 notice 之前只躺在 Output 里，现在必须也进 errors（前端把 errors
// 当成「失败原因」渲染）。
func TestValidateDraftTimeoutExplainsReason(t *testing.T) {
	s, h, tok, packRoot := validateServerEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorSleepScript)
	s.validatorTimeoutOverride = 1 * time.Second
	t.Cleanup(func() { s.validatorTimeoutOverride = 0 })

	id, draftDir := createDraftViaHTTP(t, h, tok, "vtimeoutreason")
	writeDraftPlaybook(t, draftDir, "vtimeoutreason")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if res.OK {
		t.Fatalf("ok = true, want false on timeout (body %s)", body)
	}
	joined := strings.Join(res.Errors, "\n")
	if !strings.Contains(joined, "超时") {
		t.Fatalf("errors = %q, want it to mention 超时", joined)
	}
}

// TestValidatorRuntimeIssueIsEmptyWhenPythonPresent 守住「环境预检不误伤」：
// 机器上有 python3 时，预检必须放行（否则会把所有校验打成 503）。
func TestValidatorRuntimeIssueIsEmptyWhenPythonPresent(t *testing.T) {
	if !validatorPythonAvailable() {
		t.Skipf("本机没有 python3，跳过（该用例要求有 python3）")
	}
	if issue := validatorRuntimeIssue(); issue != "" {
		t.Fatalf("validatorRuntimeIssue = %q, want empty when python3 exists", issue)
	}
}

// ---------------------------------------------------------------------------
// 校验器与知识包的版本错位（2026-12-11 线上故障的直接原因）。
//
// 线上现象：草稿点「校验」⇒ 报告里是
//
//	校验器用法/环境错误（退出码 2）：… usage: validate.py [-h] [--dir DIR] [--strict] ;
//	validate.py: error: unrecognized arguments: --base /tmp/artex-knowledge-stage-xxx
//
// 根因：服务端固定传 --base（分层校验口径），而**运行实例里的** validate.py
// 还是 2026-12-08 之前的旧版（只认 --dir/--strict）。二进制会被 selfupdate 换
// 新，知识包里的 validate.py 是数据、不会被换 ⇒ 两层版本错位。
//
// 更危险的是：旧校验器**去掉 --base 就能跑**，而它对着分层暂存包看不到本次
// 草稿 ⇒「零产品零错误」地假通过。所以正确口径是：**能力对不上就明确报错，
// 绝不放行**。
// ---------------------------------------------------------------------------

// 旧版校验器：只有 --dir/--strict，不认识 --base（2026-12-08 之前的形态）。
const fakeValidatorLegacyScript = `#!/usr/bin/env python3
import argparse, sys
ap = argparse.ArgumentParser(description="旧版校验器")
ap.add_argument("--dir", default="knowledge/vuln")
ap.add_argument("--strict", action="store_true")
args = ap.parse_args()
sys.stdout.write("WARN  legacy/playbook.yaml: 一点小提示\n")
sys.exit(0)
`

// 新版校验器：认识 --base（2026-12-08 起的形态）。
const fakeValidatorLayeredScript = `#!/usr/bin/env python3
import argparse, os, sys
ap = argparse.ArgumentParser(description="分层校验器")
ap.add_argument("--dir", default="knowledge/vuln")
ap.add_argument("--base", default=None)
ap.add_argument("--layout", choices=["auto", "legacy", "layered"], default="auto")
ap.add_argument("--strict", action="store_true")
args = ap.parse_args()
root = args.dir
if os.path.isdir(root):
    for name in sorted(os.listdir(root)):
        p = os.path.join(root, name)
        if os.path.isdir(p) and os.path.exists(os.path.join(p, "playbook.yaml")):
            sys.stdout.write("WARN  %s/playbook.yaml: 一点小提示\n" % name)
sys.exit(0)
`

// TestValidatorCapabilityProbeDetectsLayeredSupport 守住探测本身：
// 旧版脚本被判成「可判定但不支持分层」，新版被判成「支持分层」。
func TestValidatorCapabilityProbeDetectsLayeredSupport(t *testing.T) {
	dir := t.TempDir()

	legacy := writeFakeValidator(t, dir, fakeValidatorLegacyScript)
	cap := validatorCapabilityFor(legacy)
	if !cap.conclusive {
		t.Fatalf("legacy probe not conclusive: %+v", cap)
	}
	if cap.layered {
		t.Fatalf("legacy probe says layered=true, want false (%+v)", cap)
	}
	if !slices.Contains(cap.args, "--dir") {
		t.Fatalf("args = %v, want it to carry the declared flags", cap.args)
	}

	layered := writeFakeValidator(t, filepath.Join(dir, "new"), fakeValidatorLayeredScript)
	cap = validatorCapabilityFor(layered)
	if !cap.conclusive {
		t.Fatalf("layered probe not conclusive: %+v", cap)
	}
	if !cap.layered {
		t.Fatalf("layered probe says layered=false, want true (%+v)", cap)
	}
}

// TestValidatorCapabilityProbeIgnoresUnhelpfulValidator 守住「探针不误伤」：
// 脚本里没有 argparse 声明（老式脚本、或者压根不是 argparse）时，探测结论必须
// **不可信**（conclusive=false）——不能凭猜就断言它不支持分层。
func TestValidatorCapabilityProbeIgnoresUnhelpfulValidator(t *testing.T) {
	dir := t.TempDir()
	script := `#!/usr/bin/env python3
import sys
sys.stdout.write("这不是 argparse 脚本\n")
sys.exit(0)
`
	p := writeFakeValidator(t, dir, script)
	cap := validatorCapabilityFor(p)
	if cap.conclusive {
		t.Fatalf("probe must not be conclusive for a non-argparse validator: %+v", cap)
	}
	if issue := validatorCapabilityIssue(p); issue != "" {
		t.Fatalf("validatorCapabilityIssue = %q, want empty (probe was inconclusive)", issue)
	}
}

// TestValidatorCapabilityProbeDoesNotExecuteTheValidator 守住「探测不执行脚本」：
// 校验器是包里的第三方内容，服务端不该为了「看一眼参数」去跑它；而且仓库的
// 测试假校验器有的会 sleep/fork，跑一次 --help 会把「超时/杀进程组」那条路的
// 语义搅乱。
func TestValidatorCapabilityProbeDoesNotExecuteTheValidator(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "executed.marker")
	script := "#!/usr/bin/env python3\nimport sys, os\n" +
		"open(" + strconv.Quote(marker) + ", " + strconv.Quote("w") + ").close()\n" +
		"sys.exit(0)\n"
	p := writeFakeValidator(t, dir, script)
	validatorCapabilityFor(p)
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("probe executed the validator script (marker created) — it must only read the source")
	}
}

// TestValidatorCapabilityIssueNamesTheStaleValidator 守住「版本错位 ⇒ 给出可照做
// 的提示」：提示必须点名校验器路径、说出「旧」，并给出修法（更新哪个文件）。
func TestValidatorCapabilityIssueNamesTheStaleValidator(t *testing.T) {
	dir := t.TempDir()
	p := writeFakeValidator(t, dir, fakeValidatorLegacyScript)
	issue := validatorCapabilityIssue(p)
	if issue == "" {
		t.Fatalf("validatorCapabilityIssue = %q, want an issue for a legacy validator", issue)
	}
	for _, want := range []string{p, "过旧", "--base", "knowledge/vuln/validate.py"} {
		if !strings.Contains(issue, want) {
			t.Fatalf("issue = %q, want it to mention %q", issue, want)
		}
	}
}

// TestValidateDraftRejectsStaleValidator 守住「旧校验器 ⇒ 明确报错，且**不**
// 假通过」：接口必须返回 503 + 说清原因，绝不能返回 200/ok=true。
//
// 这是本次线上故障的核心防线：旧校验器去掉 --base 就能跑，对着分层暂存包
// 会「零产品零错误」⇒ 报告说通过，实际根本没校验本次草稿。
func TestValidateDraftRejectsStaleValidator(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorLegacyScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vstale")
	writeDraftPlaybook(t, draftDir, "vstale")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 503 {
		t.Fatalf("validate: status = %d, want 503 (body %s)", code, body)
	}
	if !strings.Contains(string(body), "过旧") {
		t.Fatalf("body = %s, want it to explain the validator is too old", body)
	}
	// 草稿行**不能**被置成 validated：没校验过就不许有「通过」的报告。
	stored := findDraftByID(t, h, tok, id)
	if stored.Status == "validated" {
		t.Fatalf("draft status = %q, want not validated (the stale validator never checked it)", stored.Status)
	}
}

// TestValidateDraftRunsWithLayeredValidator 守住「能力对得上 ⇒ 正常校验」：
// 新版校验器（含 --base）必须照常跑完并按产品过滤 warning。
func TestValidateDraftRunsWithLayeredValidator(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorLayeredScript)

	id, draftDir := createDraftViaHTTP(t, h, tok, "vlayered")
	writeDraftPlaybook(t, draftDir, "vlayered")

	code, body := draftDo(t, h, tok, "POST", "/api/knowledge/drafts/"+id+"/validate", nil)
	if code != 200 {
		t.Fatalf("validate: status = %d, want 200 (body %s)", code, body)
	}
	var res validationResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("decode validation result: %v (body %s)", err, body)
	}
	if !res.OK {
		t.Fatalf("ok = false, want true (body %s)", body)
	}
	if !strings.Contains(res.Output+strings.Join(res.Warnings, "\n"), "vlayered") {
		t.Fatalf("report = %+v, want the product's warning to survive filtering", res)
	}
}

// TestArgparseUnknownArgsPicksTheOffendingFlag 守住「argparse 报错 ⇒ 点名参数」：
// 用户看到的错误必须说清是哪个参数不被认识，而不是一段天书。
func TestArgparseUnknownArgsPicksTheOffendingFlag(t *testing.T) {
	out := "usage: validate.py [-h] [--dir DIR] [--strict]\n" +
		"validate.py: error: unrecognized arguments: --base /tmp/artex-knowledge-stage-123\n"
	got := argparseUnknownArgs(out)
	if len(got) != 1 || got[0] != "--base" {
		t.Fatalf("argparseUnknownArgs = %v, want [--base]", got)
	}
	if argparseUnknownArgs("完全不是 argparse 的输出") != nil {
		t.Fatalf("argparseUnknownArgs must return nil for unrelated output")
	}
}

// TestExplainValidationFailureNamesUnknownArgument 守住「失败原因要可照做」：
// 退出码 2 且校验器说「不认识 --base」时，原因里必须点名 --base。
func TestExplainValidationFailureNamesUnknownArgument(t *testing.T) {
	res := validationResult{
		ExitCode: validatorUsageExitCode,
		Output: "usage: validate.py [-h] [--dir DIR] [--strict]\n" +
			"validate.py: error: unrecognized arguments: --base /tmp/x\n",
	}
	reason := explainValidationFailure(res, "")
	if !strings.Contains(reason, "--base") {
		t.Fatalf("reason = %q, want it to name the offending argument", reason)
	}
}
