package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// 假校验器脚本：只有一条 warning，退出码 0。
const fakeValidatorOKScript = `#!/usr/bin/env python3
import sys
sys.stdout.write("WARN 一点小提示\n")
sys.exit(0)
`

// 假校验器脚本：睡 5 秒，用来触发服务端超时。
const fakeValidatorSleepScript = `#!/usr/bin/env python3
import time
time.sleep(5)
sys.exit(0)
`

// validateTestEnv 返回共享服务、JWT、临时 PACK_ROOT 与临时技能目录。
func validateTestEnv(t *testing.T) (http.Handler, string, string, string) {
	t.Helper()
	h, tok, packRoot := draftTestEnv(t)
	skillDir := t.TempDir()
	t.Setenv("ARTEX_SKILL_DIR", skillDir)
	return h, tok, packRoot, skillDir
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

	id, _ := createDraftViaHTTP(t, h, tok, "vvalidate1")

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

	id, _ := createDraftViaHTTP(t, h, tok, "vvalidate2")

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
	if len(res.Warnings) != 1 || res.Warnings[0] != "一点小提示" {
		t.Fatalf("warnings = %#v, want [一点小提示] (body %s)", res.Warnings, body)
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

// TestValidatorTimeoutIsReported 守住超时：校验器跑太久时接口仍然 200，
// 但 ok=false 且 output 里说清楚是超时（用可注入的时长变量，不真等 30 秒）。
func TestValidatorTimeoutIsReported(t *testing.T) {
	h, tok, packRoot, _ := validateTestEnv(t)
	writeFakeValidator(t, packRoot, fakeValidatorSleepScript)

	old := validatorTimeout
	validatorTimeout = 1 * time.Second
	defer func() { validatorTimeout = old }()

	id, _ := createDraftViaHTTP(t, h, tok, "vtimeout5")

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

// TestResolveValidatorPrefersPackRoot 守住校验器解析顺序：先 <PACK_ROOT>/validate.py，
// 再 <skillDir>/vuln-knowledge-authoring/scripts/validate.py，两个都没有时报错并
// 在错误里说明两条路径。
func TestResolveValidatorPrefersPackRoot(t *testing.T) {
	packRoot := t.TempDir()
	skillDir := t.TempDir()
	packValidator := writeFakeValidator(t, packRoot, fakeValidatorOKScript)
	skillValidator := writeFakeValidator(t, filepath.Join(skillDir, "vuln-knowledge-authoring", "scripts"), fakeValidatorFailScript)

	got, err := resolveValidator(packRoot, skillDir)
	if err != nil {
		t.Fatalf("resolveValidator: %v", err)
	}
	if got != packValidator {
		t.Fatalf("resolveValidator = %q, want %q (规范源优先)", got, packValidator)
	}

	// 规范源不在时退回技能副本。
	if err := os.Remove(packValidator); err != nil {
		t.Fatalf("remove pack validator: %v", err)
	}
	got, err = resolveValidator(packRoot, skillDir)
	if err != nil {
		t.Fatalf("resolveValidator (skill fallback): %v", err)
	}
	if got != skillValidator {
		t.Fatalf("resolveValidator = %q, want %q", got, skillValidator)
	}

	// 两个都没有 ⇒ 报错，且错误文案要带上两条路径。
	if err := os.Remove(skillValidator); err != nil {
		t.Fatalf("remove skill validator: %v", err)
	}
	_, err = resolveValidator(packRoot, skillDir)
	if err == nil {
		t.Fatalf("resolveValidator: want an error when no validator exists")
	}
	msg := err.Error()
	for _, want := range []string{filepath.Join(packRoot, "validate.py"), filepath.Join(skillDir, "vuln-knowledge-authoring", "scripts", "validate.py")} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error message %q does not mention %q", msg, want)
		}
	}
}

// TestResolveValidatorFallsBackToSkillCopyWhenPackMissing 守住「知识包没装时
// 技能副本仍然可用」：packRoot 为空时不能直接失败，要退回技能目录里的只读副本。
func TestResolveValidatorFallsBackToSkillCopyWhenPackMissing(t *testing.T) {
	skillDir := t.TempDir()
	skillValidator := writeFakeValidator(t, filepath.Join(skillDir, "vuln-knowledge-authoring", "scripts"), fakeValidatorOKScript)

	got, err := resolveValidator("", skillDir)
	if err != nil {
		t.Fatalf("resolveValidator with empty pack root: %v", err)
	}
	if got != skillValidator {
		t.Fatalf("resolveValidator = %q, want %q (退回技能副本)", got, skillValidator)
	}

	// 两条候选路径都要出现在错误文案里。
	_, err = resolveValidator("", t.TempDir())
	if err == nil {
		t.Fatalf("resolveValidator: want an error when no validator exists")
	}
	msg := err.Error()
	for _, want := range []string{"<PACK_ROOT>/validate.py", "vuln-knowledge-authoring"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error message %q does not mention %q", msg, want)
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
