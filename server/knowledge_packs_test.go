package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 漏洞知识包 Task 12：只读 API、统计卡与实战度量的测试。
//
// 这些用例守四件事：
//   - 统计卡的口径：产品数、利用面数、严重度分布、能力数必须按包里的真实
//     数据算出来，不是常量也不是空表；
//   - 坏产品在列表里看得见（带 issue），但不计入「已加载产品」——被作废的
//     产品包不能一边标红一边继续生效；
//   - 文件接口不许越界：路径逃逸与非白名单文件名一律 400，磁盘上不许出现
//     包目录以外的文件；
//   - 写回必须先备份：原产品目录整体挪进 .drafts/<product>.bak.<ts>/，
//     写坏了能退回去。
//
// PACK_ROOT 用 t.TempDir() 并指向 ARTEX_KNOWLEDGE_DIR（config.KnowledgeDir()
// 的 env 优先口径）；服务端与 PG 连接复用同一套，避免整包并行时把
// PostgreSQL 的 max_connections 顶穿。

// ---------- fixture ----------

// knowledgeFixtureProduct 描述一个产品目录的 fixture 内容。
type knowledgeFixtureProduct struct {
	// Severity 是该产品利用面的 severity_hint。
	Severity string
	// Override 是产品级 capabilities.yaml 的内容；空表示不写覆盖文件。
	Override string
	// Vulns 是 vulns.jsonl 的内容；空表示不写该文件。
	Vulns string
}

// knowledgeFixtureBaseline 是根层基线词表：2 条能力。
const knowledgeFixtureBaseline = `version: 1
capabilities:
  - id: cap.exec
    name: 命令执行
    category: exec
    scopes: [host]
  - id: cap.read
    name: 敏感文件读取
    category: read
    scopes: [host]
`

// knowledgeFixtureSignals 是根层信号表：1 条技术指纹 + 1 条信号。
const knowledgeFixtureSignals = `version: 1
techs:
  - product: alpha
    name_patterns: ["AlphaServer"]
    version_patterns: []
    grants: []
caps:
  - id: sig.alpha
    cap: cap.exec
    scope: host
    match: "alpha"
`

// knowledgeFixtureUndeclaredOverride 覆盖了基线能力 cap.exec 但没在 overrides
// 里声明（内容与基线不同）⇒ 该产品包必须被判作废。
const knowledgeFixtureUndeclaredOverride = `version: 1
capabilities:
  - id: cap.exec
    name: 命令执行（alpha 私有口径）
    category: exec
    scopes: [host]
`

// knowledgeFixtureWrite 写一个文件（含父目录）。
func knowledgeFixtureWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatalf("创建目录 %s 失败: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatalf("写文件 %s 失败: %v", path, err)
	}
}

// knowledgePackFixture 写出一个分层知识包：根层基线词表 + 信号表，
// 加上每个产品一个目录（playbook.yaml 必写，vulns.jsonl 按需）。
func knowledgePackFixture(t *testing.T, packRoot string, products map[string]knowledgeFixtureProduct) {
	t.Helper()
	knowledgeFixtureWrite(t, filepath.Join(packRoot, "capabilities.yaml"), knowledgeFixtureBaseline)
	knowledgeFixtureWrite(t, filepath.Join(packRoot, "signals.yaml"), knowledgeFixtureSignals)
	for name, p := range products {
		dir := filepath.Join(packRoot, name)
		playbook := fmt.Sprintf(`product: %s
entries:
  - entry: %s_entry
    name: %s 利用面
    surface: rce
    cves: []
    severity_hint: %s
`, name, name, name, p.Severity)
		knowledgeFixtureWrite(t, filepath.Join(dir, "playbook.yaml"), playbook)
		if p.Override != "" {
			knowledgeFixtureWrite(t, filepath.Join(dir, "capabilities.yaml"), p.Override)
		}
		if p.Vulns != "" {
			knowledgeFixtureWrite(t, filepath.Join(dir, "vulns.jsonl"), p.Vulns)
		}
	}
}

// ---------- 响应体 ----------

// knowledgeIssuePayload 是一条 PackIssue。surface.PackIssue 没有 json tag，
// 编码出来是 Go 字段名（Product/Kind/Ref/Message）；Go 的解码器对 tag 做
// 大小写不敏感匹配，所以两边都能对上。
type knowledgeIssuePayload struct {
	Product string `json:"product"`
	Kind    string `json:"kind"`
	Ref     string `json:"ref"`
	Message string `json:"message"`
}

// knowledgeEntryPayload 是一个利用面（surface.Entry 同样没有 json tag）。
type knowledgeEntryPayload struct {
	Entry        string `json:"Entry"`
	Name         string `json:"Name"`
	SeverityHint string `json:"SeverityHint"`
	Product      string `json:"Product"`
}

// knowledgeMetricsPayload 是一个时间窗的实战度量。
type knowledgeMetricsPayload struct {
	Tasks         int     `json:"tasks"`
	Rounds        int     `json:"rounds"`
	AvgArmed      float64 `json:"avg_armed"`
	AvgParked     float64 `json:"avg_parked"`
	AvgNA         float64 `json:"avg_na"`
	MissedSignals int     `json:"missed_signals"`
	OrphanGrants  int     `json:"orphan_grants"`
	RevokedGrants int     `json:"revoked_grants"`
}

// knowledgeOverviewPayload 是统计卡。
type knowledgeOverviewPayload struct {
	Layout        string                  `json:"layout"`
	Products      int                     `json:"products"`
	ProductsTotal int                     `json:"products_total"`
	Entries       int                     `json:"entries"`
	Capabilities  int                     `json:"capabilities"`
	Signals       int                     `json:"signals"`
	Vulns         int                     `json:"vulns"`
	Techs         int                     `json:"techs"`
	Severity      map[string]int          `json:"severity"`
	Issues        []knowledgeIssuePayload `json:"issues"`
	Metrics       struct {
		Window7  knowledgeMetricsPayload `json:"window_7d"`
		Window30 knowledgeMetricsPayload `json:"window_30d"`
	} `json:"metrics"`
}

// knowledgePackPayload 是单个产品的明细。
type knowledgePackPayload struct {
	Product   string                  `json:"product"`
	Entries   []knowledgeEntryPayload `json:"entries"`
	Severity  map[string]int          `json:"severity"`
	Overrides []string                `json:"overrides"`
	Issues    []knowledgeIssuePayload `json:"issues"`
}

// knowledgePacksPayload 是产品列表。
type knowledgePacksPayload struct {
	Loaded   int                    `json:"loaded"`
	Total    int                    `json:"total"`
	Products []knowledgePackPayload `json:"products"`
}

// knowledgeFilesPayload 是产品目录的文件清单。
type knowledgeFilesPayload struct {
	Product string                      `json:"product"`
	Files   []knowledgeFilesPayloadItem `json:"files"`
}

// knowledgeFilesPayloadItem 是一个文件条目。
type knowledgeFilesPayloadItem struct {
	Path     string `json:"path"`
	Size     int64  `json:"size"`
	Editable bool   `json:"editable"`
}

// knowledgeFileContentPayload 是单文件内容。
type knowledgeFileContentPayload struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

// ---------- 用例 ----------

// TestKnowledgeOverviewCountsPack 守住统计卡的口径：产品数、利用面数、
// 严重度分布与能力数都必须从包里真读出来。
func TestKnowledgeOverviewCountsPack(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
		"beta":  {Severity: "low"},
	})

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/overview", nil)
	if code != http.StatusOK {
		t.Fatalf("overview: status = %d, want 200 (body %s)", code, body)
	}
	var got knowledgeOverviewPayload
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("overview 响应不是合法 JSON: %v (body %s)", err, body)
	}

	if got.Layout != "layered" {
		t.Errorf("layout = %q, want %q", got.Layout, "layered")
	}
	if got.Products != 2 {
		t.Errorf("products = %d, want 2", got.Products)
	}
	if got.ProductsTotal != 2 {
		t.Errorf("products_total = %d, want 2", got.ProductsTotal)
	}
	if got.Entries != 2 {
		t.Errorf("entries = %d, want 2", got.Entries)
	}
	if got.Capabilities != 2 {
		t.Errorf("capabilities = %d, want 2（基线条目数）", got.Capabilities)
	}
	if got.Severity["high"] != 1 {
		t.Errorf("severity[high] = %d, want 1", got.Severity["high"])
	}
	if got.Severity["low"] != 1 {
		t.Errorf("severity[low] = %d, want 1", got.Severity["low"])
	}
	if got.Signals != 1 {
		t.Errorf("signals = %d, want 1", got.Signals)
	}
	if got.Techs != 1 {
		t.Errorf("techs = %d, want 1", got.Techs)
	}
	if got.Vulns != 0 {
		t.Errorf("vulns = %d, want 0", got.Vulns)
	}
	if len(got.Issues) != 0 {
		t.Errorf("干净的知识包不该有 issue, got %+v", got.Issues)
	}
	// 实战度量：两个窗口都得在（没有数据时是零值，不是缺字段）。
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("overview 响应不是合法 JSON: %v", err)
	}
	metrics, ok := raw["metrics"].(map[string]any)
	if !ok {
		t.Fatalf("统计卡里没有 metrics 段: %s", body)
	}
	for _, key := range []string{"window_7d", "window_30d"} {
		if _, ok := metrics[key].(map[string]any); !ok {
			t.Errorf("metrics 里没有 %s 窗口: %s", key, body)
		}
	}
}

// TestKnowledgePacksListsProductIssues 守住「坏产品可见但不算数」：
// 写了未声明覆盖的产品必须带 issue，且不计入已加载产品数。
func TestKnowledgePacksListsProductIssues(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high", Override: knowledgeFixtureUndeclaredOverride},
		"beta":  {Severity: "low"},
	})

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/packs", nil)
	if code != http.StatusOK {
		t.Fatalf("packs: status = %d, want 200 (body %s)", code, body)
	}
	var got knowledgePacksPayload
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("packs 响应不是合法 JSON: %v (body %s)", err, body)
	}

	if got.Total != 2 {
		t.Errorf("total = %d, want 2", got.Total)
	}
	if got.Loaded != 1 {
		t.Errorf("loaded = %d, want 1（alpha 判作废，只剩 beta）", got.Loaded)
	}
	if len(got.Products) != 2 {
		t.Fatalf("products 条数 = %d, want 2（作废的产品也要列出来标红）", len(got.Products))
	}

	var alpha *knowledgePackPayload
	for i := range got.Products {
		if got.Products[i].Product == "alpha" {
			alpha = &got.Products[i]
		}
	}
	if alpha == nil {
		t.Fatalf("产品列表里没有 alpha: %+v", got.Products)
	}
	found := false
	for _, is := range alpha.Issues {
		if is.Kind == "override_undeclared" {
			found = true
			if is.Product != "alpha" {
				t.Errorf("issue.Product = %q, want %q", is.Product, "alpha")
			}
		}
	}
	if !found {
		t.Fatalf("alpha 的 issue 里没有 override_undeclared: %+v", alpha.Issues)
	}
	if len(alpha.Entries) != 0 {
		t.Errorf("被判作废的产品不该带利用面, got %d 条", len(alpha.Entries))
	}
}

// TestKnowledgePackFilesRead 守住文件只读接口：清单列得全、单文件内容与
// 磁盘一致、不存在的路径 404。
func TestKnowledgePackFilesRead(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/packs/alpha/files", nil)
	if code != http.StatusOK {
		t.Fatalf("files: status = %d, want 200 (body %s)", code, body)
	}
	var list knowledgeFilesPayload
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("files 响应不是合法 JSON: %v (body %s)", err, body)
	}
	hasPlaybook := false
	for _, f := range list.Files {
		if f.Path == "playbook.yaml" {
			hasPlaybook = true
		}
	}
	if !hasPlaybook {
		t.Fatalf("文件清单里没有 playbook.yaml: %+v", list.Files)
	}

	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/packs/alpha/files/playbook.yaml", nil)
	if code != http.StatusOK {
		t.Fatalf("读文件: status = %d, want 200 (body %s)", code, body)
	}
	var content knowledgeFileContentPayload
	if err := json.Unmarshal(body, &content); err != nil {
		t.Fatalf("读文件响应不是合法 JSON: %v (body %s)", err, body)
	}
	onDisk, err := os.ReadFile(filepath.Join(packRoot, "alpha", "playbook.yaml"))
	if err != nil {
		t.Fatalf("读磁盘上的 playbook.yaml 失败: %v", err)
	}
	if content.Content != string(onDisk) {
		t.Errorf("返回的内容与磁盘不一致:\n got %q\nwant %q", content.Content, string(onDisk))
	}

	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/packs/alpha/files/vulns.jsonl", nil)
	if code != http.StatusNotFound {
		t.Errorf("读不存在的文件: status = %d, want 404 (body %s)", code, body)
	}
}

// TestKnowledgePackFileWriteMakesBackup 守住写回的备份语义：整个产品目录
// 先挪进 .drafts/<product>.bak.<ts>/，再写新内容；备份里是原文，
// 同一目录的其它文件不能丢。
func TestKnowledgePackFileWriteMakesBackup(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {
			Severity: "high",
			Vulns:    "{\"cve\":\"CVE-2024-0001\",\"product\":\"alpha\"}\n",
		},
	})
	original := "product: alpha\nentries:\n  - entry: alpha_entry\n    name: 原始\n    surface: rce\n    severity_hint: high\n"
	productFile := filepath.Join(packRoot, "alpha", "playbook.yaml")
	knowledgeFixtureWrite(t, productFile, original)

	written := "product: alpha\nentries:\n  - entry: alpha_entry\n    name: 改后\n    surface: rce\n    severity_hint: critical\n"
	code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/playbook.yaml",
		map[string]string{"content": written})
	if code != http.StatusOK {
		t.Fatalf("PUT: status = %d, want 200 (body %s)", code, body)
	}

	got, err := os.ReadFile(productFile)
	if err != nil {
		t.Fatalf("写回后读产品文件失败: %v", err)
	}
	if string(got) != written {
		t.Fatalf("写回的内容不对:\n got %q\nwant %q", got, written)
	}

	matches, err := filepath.Glob(filepath.Join(packRoot, ".drafts", "alpha.bak.*"))
	if err != nil {
		t.Fatalf("扫备份目录失败: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("备份目录数量 = %d, want 1 (%v)", len(matches), matches)
	}
	backupFile := filepath.Join(matches[0], "playbook.yaml")
	backup, err := os.ReadFile(backupFile)
	if err != nil {
		t.Fatalf("备份目录里没有 playbook.yaml: %v", err)
	}
	if string(backup) != original {
		t.Fatalf("备份里不是原文:\n got %q\nwant %q", backup, original)
	}
	if _, err := os.Stat(filepath.Join(packRoot, "alpha", "vulns.jsonl")); err != nil {
		t.Fatalf("写回后同目录的 vulns.jsonl 丢了: %v", err)
	}
}

// TestKnowledgePackFileWriteRejectsPathEscape 守住路径越界：包目录之外的
// 路径一律 400，磁盘上不许出现任何新文件。
func TestKnowledgePackFileWriteRejectsPathEscape(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})
	escape := filepath.Join(packRoot, "..", "escape.yaml")

	for _, path := range []string{
		"..%2F..%2Fescape.yaml",
		"..%2Fescape.yaml",
		"%2Fetc%2Fpasswd",
	} {
		code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/"+path,
			map[string]string{"content": "evil"})
		if code != http.StatusBadRequest {
			t.Errorf("写越界路径 %q: status = %d, want 400 (body %s)", path, code, body)
		}
	}
	if _, err := os.Stat(escape); err == nil {
		t.Errorf("越界写出了 %s，必须没有这个文件", escape)
	}
	if _, err := os.Stat(filepath.Join(packRoot, "alpha", "playbook.yaml")); err != nil {
		t.Errorf("越界写把产品目录里的文件弄没了: %v", err)
	}
}

// TestKnowledgePackFileWriteRejectsUnknownFileName 守住白名单：不在
// playbook.yaml/vulns.jsonl/capabilities.yaml/signals.yaml 里的文件名
// 一律 400。
func TestKnowledgePackFileWriteRejectsUnknownFileName(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})

	for _, name := range []string{"secrets.txt", "README.md", "notes.yaml"} {
		code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/"+name,
			map[string]string{"content": "x"})
		if code != http.StatusBadRequest {
			t.Errorf("写非白名单文件 %q: status = %d, want 400 (body %s)", name, code, body)
		}
		if _, err := os.Stat(filepath.Join(packRoot, "alpha", name)); err == nil {
			t.Errorf("非白名单文件 %q 被写出来了，必须没有", name)
		}
	}
}

// TestKnowledgePackDetailUnknownProduct404 守住产品明细的 404 口径。
func TestKnowledgePackDetailUnknownProduct404(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/packs/nosuch", nil)
	if code != http.StatusNotFound {
		t.Errorf("读不存在的产品: status = %d, want 404 (body %s)", code, body)
	}
}

// TestKnowledgePacksRoutesRequireAuth 守住认证：这些路由挂在 mux 上但路径
// 是 /api/*，必须过 JWT。没带 token 一律 401。
func TestKnowledgePacksRoutesRequireAuth(t *testing.T) {
	h, _, _ := draftTestEnv(t)

	for _, path := range []string{
		"/api/knowledge/overview",
		"/api/knowledge/packs",
		"/api/knowledge/packs/alpha",
		"/api/knowledge/packs/alpha/files",
		"/api/knowledge/packs/alpha/files/playbook.yaml",
	} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("无 token 访问 %s: status = %d, want 401 (body %s)", path, rec.Code, rec.Body.String())
		}
	}
}

// TestKnowledgePacksOverviewReportsPackIssues 守住统计卡上的 issue 透传：
// 有问题的包必须在统计卡里看得见，不能只出现在产品列表里。
func TestKnowledgePacksOverviewReportsPackIssues(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high", Override: knowledgeFixtureUndeclaredOverride},
		"beta":  {Severity: "low"},
	})

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/overview", nil)
	if code != http.StatusOK {
		t.Fatalf("overview: status = %d, want 200 (body %s)", code, body)
	}
	var got knowledgeOverviewPayload
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("overview 响应不是合法 JSON: %v (body %s)", err, body)
	}
	if !strings.Contains(strings.ToLower(fmt.Sprint(got.Issues)), "override_undeclared") {
		t.Fatalf("统计卡里没有 override_undeclared issue: %+v", got.Issues)
	}
	if got.Products != 1 {
		t.Errorf("products = %d, want 1（alpha 判作废，只剩 beta）", got.Products)
	}
	if got.ProductsTotal != 2 {
		t.Errorf("products_total = %d, want 2", got.ProductsTotal)
	}
}
