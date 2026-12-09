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

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/surface"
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

// knowledgeEntryPayload 是一个利用面。surface.Entry 没有 json tag，线上是
// 服务端 DTO 的小写 key（Minor-1）。
type knowledgeEntryPayload struct {
	Entry        string `json:"entry"`
	Name         string `json:"name"`
	SeverityHint string `json:"severity_hint"`
	Product      string `json:"product"`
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
//
// products_loaded 是「已加载产品数」——旧名字 products 被读成「产品总数」是
// 误读的根源（Minor-4）。
type knowledgeOverviewPayload struct {
	Layout         string                  `json:"layout"`
	ProductsLoaded int                     `json:"products_loaded"`
	ProductsTotal  int                     `json:"products_total"`
	Entries        int                     `json:"entries"`
	Capabilities   int                     `json:"capabilities"`
	Signals        int                     `json:"signals"`
	Vulns          int                     `json:"vulns"`
	Techs          int                     `json:"techs"`
	Severity       map[string]int          `json:"severity"`
	Issues         []knowledgeIssuePayload `json:"issues"`
	Metrics        struct {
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
	if got.ProductsLoaded != 2 {
		t.Errorf("products_loaded = %d, want 2", got.ProductsLoaded)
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

// TestKnowledgePackFileWriteRejectsBreakingOtherProduct 守住写回的跨产品底线。
//
// 写 alpha 的文件，却让 beta 被判作废：只校验"被写的产品"时接口会回 200，而
// beta 当场从在线包里消失（它自己的文件一个都没坏，所以没有任何报错）。
// 作废集合变大 ⇒ 回滚 + 409，磁盘回到写前状态。
func TestKnowledgePackFileWriteRejectsBreakingOtherProduct(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
		"beta":  {Severity: "high"},
	})
	// beta 的利用面引用了一条还不是基线能力的 id：写前它只是"解析不到"的普通
	// 引用（旧词表允许），alpha 一旦把它声明成自己的私有能力，beta 就变成
	// "引用别人的私有能力"，按 private_cap_shared 整包作废。
	betaPlaybook := `product: beta
entries:
  - entry: beta_entry
    name: beta 利用面
    surface: rce
    cves: []
    severity_hint: high
    grants:
      - cap: cap.alpha_only
        scope: host
`
	betaFile := filepath.Join(packRoot, "beta", "playbook.yaml")
	knowledgeFixtureWrite(t, betaFile, betaPlaybook)

	// 前提自检：写前整包干净，没有产品被判作废。
	before, err := surface.Load(packRoot)
	if err != nil {
		t.Fatalf("写前加载失败: %v", err)
	}
	if len(before.Issues) != 0 {
		t.Fatalf("写前不该有 issue，实际 %+v", before.Issues)
	}

	// alpha 声明一条私有能力，正好被 beta 引用。
	written := `version: 1
capabilities:
  - id: cap.alpha_only
    name: alpha 私有能力
    scopes: [host]
`
	code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/capabilities.yaml",
		map[string]string{"content": written})
	if code != http.StatusConflict {
		t.Fatalf("PUT 应回 409（把别的产品写废了），实际 %d (body %s)", code, body)
	}
	if !strings.Contains(string(body), "beta") {
		t.Errorf("错误文案应点出被写废的产品 beta，实际 %s", body)
	}

	// 回滚：alpha 的 capabilities.yaml 不该留下，beta 的 playbook 也不该变。
	if _, err := os.Stat(filepath.Join(packRoot, "alpha", "capabilities.yaml")); !os.IsNotExist(err) {
		t.Errorf("写入应被回滚，alpha/capabilities.yaml 仍存在 (err=%v)", err)
	}
	got, err := os.ReadFile(betaFile)
	if err != nil {
		t.Fatalf("回滚后读 beta playbook 失败: %v", err)
	}
	if string(got) != betaPlaybook {
		t.Errorf("beta 的 playbook 不该被改动")
	}

	// 写后整包仍干净。
	after, err := surface.Load(packRoot)
	if err != nil {
		t.Fatalf("写后加载失败: %v", err)
	}
	if len(after.Issues) != 0 {
		t.Errorf("回滚后不该留下 issue，实际 %+v", after.Issues)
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

	// 响应里的 backup 只回目录名：绝对路径会把服务器上的知识包根目录
	// （以及部署结构）回显给调用方，而调用方只需要知道"退了哪个备份"。
	var result knowledgeFileWriteResultDTO
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("解析写回响应失败: %v", err)
	}
	if result.Backup == "" {
		t.Fatal("响应里没有 backup")
	}
	if filepath.IsAbs(result.Backup) || strings.ContainsRune(result.Backup, filepath.Separator) {
		t.Errorf("backup 应是目录名而不是路径，实际 %q", result.Backup)
	}
	if want := filepath.Base(matches[0]); result.Backup != want {
		t.Errorf("backup = %q, want %q", result.Backup, want)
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
	if got.ProductsLoaded != 1 {
		t.Errorf("products_loaded = %d, want 1（alpha 判作废，只剩 beta）", got.ProductsLoaded)
	}
	if got.ProductsTotal != 2 {
		t.Errorf("products_total = %d, want 2", got.ProductsTotal)
	}
}

// ---------- 修复轮 R1：软链逃逸 / 产品真实性 / 体积上限 / 写回校验 ----------

// knowledgeSymlink 建一个符号链接；本机不支持时跳过用例（不是失败：
// 这组用例守的是「软链能不能突破包边界」，没有软链就没得守）。
func knowledgeSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("本机不支持创建符号链接: %v", err)
	}
}

// knowledgeProductFatal 报告该产品在包里是否被判作废（出现 fatal 类 issue）。
func knowledgeProductFatal(p *surface.Pack, product string) bool {
	for _, is := range p.Issues {
		if is.Product == product && surface.IsFatalIssueKind(is.Kind) {
			return true
		}
	}
	return false
}

// TestKnowledgePackFilesRejectSymlinkProductDir 守住 Critical-1 的读侧第一道
// 闸：产品目录本身是软链 ⇒ 400，且响应体里不能出现包外内容（评审实测能读出
// 包外 JWT_SECRET / /etc/passwd）。
func TestKnowledgePackFilesRejectSymlinkProductDir(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})

	// 包外目录：形状像一个产品（有 playbook.yaml），另放一份「机密」。
	outside := t.TempDir()
	knowledgeFixtureWrite(t, filepath.Join(outside, "playbook.yaml"), "product: beta\nentries: []\n")
	knowledgeFixtureWrite(t, filepath.Join(outside, "secret.env"), "TOP-SECRET-OUTSIDE-PACK\n")
	knowledgeSymlink(t, outside, filepath.Join(packRoot, "beta"))

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/packs/beta/files", nil)
	if code != http.StatusBadRequest {
		t.Fatalf("软链产品目录: status = %d, want 400 (body %s)", code, body)
	}
	if strings.Contains(string(body), "TOP-SECRET-OUTSIDE-PACK") {
		t.Fatalf("响应体泄漏了包外内容: %s", body)
	}
}

// TestKnowledgePackFileReadRejectsSymlinkFile 守住读侧第二道闸：产品文件本身
// 是软链 ⇒ 400，不许顺着它把包外文件读出来。
func TestKnowledgePackFileReadRejectsSymlinkFile(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})

	outside := filepath.Join(t.TempDir(), "id_rsa")
	knowledgeFixtureWrite(t, outside, "TOP-SECRET-KEY-MATERIAL\n")
	productFile := filepath.Join(packRoot, "alpha", "playbook.yaml")
	if err := os.Remove(productFile); err != nil {
		t.Fatalf("删掉 fixture 的 playbook.yaml 失败: %v", err)
	}
	knowledgeSymlink(t, outside, productFile)

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/packs/alpha/files/playbook.yaml", nil)
	if code != http.StatusBadRequest {
		t.Fatalf("软链文件: status = %d, want 400 (body %s)", code, body)
	}
	if strings.Contains(string(body), "TOP-SECRET-KEY-MATERIAL") {
		t.Fatalf("响应体泄漏了包外内容: %s", body)
	}

	// 清单也不许把它列出来：列出来就等于承认它可读。
	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/packs/alpha/files", nil)
	if code != http.StatusOK {
		t.Fatalf("读文件清单: status = %d, want 200 (body %s)", code, body)
	}
	var list knowledgeFilesPayload
	if err := json.Unmarshal(body, &list); err != nil {
		t.Fatalf("解文件清单失败: %v (body %s)", err, body)
	}
	for _, f := range list.Files {
		if f.Path == "playbook.yaml" {
			t.Fatalf("软链文件出现在清单里: %s", body)
		}
	}
}

// TestKnowledgePackFileWriteRejectsSymlinkTarget 守住写侧闸：目标文件是软链
// ⇒ 400，且包外文件的内容一个字都不能变（os.WriteFile 会跟随软链写穿）。
func TestKnowledgePackFileWriteRejectsSymlinkTarget(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})

	outside := filepath.Join(t.TempDir(), "authorized_keys")
	const outsideOriginal = "TOP-SECRET-KEY-MATERIAL\n"
	knowledgeFixtureWrite(t, outside, outsideOriginal)
	productFile := filepath.Join(packRoot, "alpha", "playbook.yaml")
	if err := os.Remove(productFile); err != nil {
		t.Fatalf("删掉 fixture 的 playbook.yaml 失败: %v", err)
	}
	knowledgeSymlink(t, outside, productFile)

	code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/playbook.yaml",
		map[string]string{"content": "product: alpha\nentries: []\n"})
	if code != http.StatusBadRequest {
		t.Fatalf("写软链目标: status = %d, want 400 (body %s)", code, body)
	}
	got, err := os.ReadFile(outside)
	if err != nil {
		t.Fatalf("读包外文件失败: %v", err)
	}
	if string(got) != outsideOriginal {
		t.Fatalf("包外文件被写穿改写了:\n got %q\nwant %q", got, outsideOriginal)
	}
	if strings.Contains(string(body), outside) {
		t.Fatalf("响应体泄漏了包外绝对路径: %s", body)
	}
}

// TestKnowledgePackFilesRejectNonProductDir 守住 Important-1：只有「真实存在、
// 有 playbook.yaml、且不是容器目录」的目录才算产品。
//   - 普通目录（无 playbook.yaml）⇒ 404，绝不列文件、绝不接受写入；
//   - 容器目录（tests/）⇒ 400，PUT 不许在里面造出 playbook.yaml。
func TestKnowledgePackFilesRejectNonProductDir(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})
	// secret/：普通目录，没有 playbook.yaml ⇒ 不是产品。
	knowledgeFixtureWrite(t, filepath.Join(packRoot, "secret", "secret.env"), "API_KEY=TOP-SECRET\n")
	// tests/：容器目录（校验器的存放处）⇒ 从来不是产品。
	if err := os.MkdirAll(filepath.Join(packRoot, "tests"), 0o750); err != nil {
		t.Fatalf("建 tests/ 失败: %v", err)
	}

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/packs/secret/files", nil)
	if code != http.StatusNotFound {
		t.Errorf("非产品目录 secret/: status = %d, want 404 (body %s)", code, body)
	}
	if strings.Contains(string(body), "TOP-SECRET") {
		t.Errorf("响应体列出了非产品目录里的内容: %s", body)
	}

	code, body = draftDo(t, h, tok, "GET", "/api/knowledge/packs/tests/files", nil)
	if code != http.StatusBadRequest {
		t.Errorf("容器目录 tests/: status = %d, want 400 (body %s)", code, body)
	}

	code, body = draftDo(t, h, tok, "PUT", "/api/knowledge/packs/tests/files/playbook.yaml",
		map[string]string{"content": "product: tests\nentries: []\n"})
	if code != http.StatusBadRequest {
		t.Errorf("往容器目录写: status = %d, want 400 (body %s)", code, body)
	}
	if _, err := os.Stat(filepath.Join(packRoot, "tests", "playbook.yaml")); err == nil {
		t.Errorf("tests/ 下出现了 playbook.yaml，容器目录不许写产品文件")
	}

	// 读写口径一致：非产品目录的 PUT 也是 404（不是 400，也不是 500）。
	code, body = draftDo(t, h, tok, "PUT", "/api/knowledge/packs/secret/files/playbook.yaml",
		map[string]string{"content": "product: secret\nentries: []\n"})
	if code != http.StatusNotFound {
		t.Errorf("往非产品目录写: status = %d, want 404 (body %s)", code, body)
	}
	if _, err := os.Stat(filepath.Join(packRoot, "secret", "playbook.yaml")); err == nil {
		t.Errorf("secret/ 下出现了 playbook.yaml，非产品目录不许写产品文件")
	}
}

// TestKnowledgePackFilesRejectUppercaseProduct 守住 Minor-3：读侧产品名口径
// 统一到写侧的 draftProductRe，大写产品名读写都是 400（不再 GET 200 / PUT 400）。
func TestKnowledgePackFilesRejectUppercaseProduct(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})

	code, body := draftDo(t, h, tok, "GET", "/api/knowledge/packs/Alpha/files", nil)
	if code != http.StatusBadRequest {
		t.Errorf("大写产品名 GET: status = %d, want 400 (body %s)", code, body)
	}
	code, body = draftDo(t, h, tok, "PUT", "/api/knowledge/packs/Alpha/files/playbook.yaml",
		map[string]string{"content": "product: Alpha\nentries: []\n"})
	if code != http.StatusBadRequest {
		t.Errorf("大写产品名 PUT: status = %d, want 400 (body %s)", code, body)
	}
	if _, err := os.Stat(filepath.Join(packRoot, "Alpha", "playbook.yaml")); err == nil {
		t.Errorf("大写产品名居然写出了文件")
	}
}

// TestKnowledgePackFileWriteRejectsOversizeBody 守住 Important-2 的体积上限：
// 请求体超过 1 MiB ⇒ 400，且产品目录里的原文件逐字未变。
func TestKnowledgePackFileWriteRejectsOversizeBody(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})
	productFile := filepath.Join(packRoot, "alpha", "playbook.yaml")
	original, err := os.ReadFile(productFile)
	if err != nil {
		t.Fatalf("读原文件失败: %v", err)
	}

	big := strings.Repeat("x", knowledgeDraftMaxBytes)
	code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/playbook.yaml",
		map[string]string{"content": big})
	if code != http.StatusBadRequest {
		t.Fatalf("超大请求体: status = %d, want 400 (body %s)", code, body)
	}
	if !strings.Contains(string(body), "上限") {
		t.Errorf("文案没说清是超上限: %s", body)
	}

	got, err := os.ReadFile(productFile)
	if err != nil {
		t.Fatalf("读回产品文件失败: %v", err)
	}
	if string(got) != string(original) {
		t.Fatalf("超限请求改动了磁盘上的文件:\n got %q\nwant %q", got, original)
	}
}

// TestKnowledgePackFileWriteRejectsMismatchedProductField 守住写前自检：
// playbook.yaml 的 product 字段与目录名不一致 ⇒ 400，磁盘不动。
//
// 这类内容语法合法但会让该产品被 product_load_failed 判废（利用面全丢），
// 所以必须在写盘之前就挡下来。
func TestKnowledgePackFileWriteRejectsMismatchedProductField(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})
	productFile := filepath.Join(packRoot, "alpha", "playbook.yaml")
	original, err := os.ReadFile(productFile)
	if err != nil {
		t.Fatalf("读原文件失败: %v", err)
	}

	for _, content := range []string{
		"product: other\nentries: []\n",    // 指向别的产品
		"product: alpha\nentries: [oops\n", // YAML 语法错
	} {
		code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/playbook.yaml",
			map[string]string{"content": content})
		if code != http.StatusBadRequest {
			t.Errorf("内容 %q: status = %d, want 400 (body %s)", content, code, body)
		}
		got, err := os.ReadFile(productFile)
		if err != nil {
			t.Fatalf("读回产品文件失败: %v", err)
		}
		if string(got) != string(original) {
			t.Fatalf("被拒的内容改动了磁盘:\n got %q\nwant %q", got, original)
		}
	}

	// vulns.jsonl 逐行校验：坏行 ⇒ 400，磁盘上不该出现这个文件。
	code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/vulns.jsonl",
		map[string]string{"content": "{\"cve\":\"CVE-2024-0001\"}\nnot json\n"})
	if code != http.StatusBadRequest {
		t.Errorf("坏 jsonl 行: status = %d, want 400 (body %s)", code, body)
	}
	if _, err := os.Stat(filepath.Join(packRoot, "alpha", "vulns.jsonl")); err == nil {
		t.Errorf("坏 jsonl 被写到了磁盘上")
	}
}

// TestKnowledgePackFileWriteRollsBackInvalidPack 守住 Important-3：写前自检放行、
// 写后重载判废的内容必须回滚（422），磁盘回到写前状态，产品仍然可用。
//
// 这里故意用「语法合法但覆盖未声明」的 capabilities.yaml：写前自检看不见它，
// 只有 surface.Load 重载才会把它判成 override_undeclared（fatal）。
func TestKnowledgePackFileWriteRollsBackInvalidPack(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
		"beta":  {Severity: "low"},
	})
	productFile := filepath.Join(packRoot, "alpha", "playbook.yaml")
	original, err := os.ReadFile(productFile)
	if err != nil {
		t.Fatalf("读原文件失败: %v", err)
	}
	overridePath := filepath.Join(packRoot, "alpha", "capabilities.yaml")

	code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/capabilities.yaml",
		map[string]string{"content": knowledgeFixtureUndeclaredOverride})
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("写入让产品判废的内容: status = %d, want 422 (body %s)", code, body)
	}
	if !strings.Contains(string(body), "回滚") {
		t.Errorf("文案没说清已回滚: %s", body)
	}

	// 回滚后磁盘必须回到写前：新写的文件不存在，原有文件逐字未变。
	if _, err := os.Stat(overridePath); err == nil {
		t.Errorf("回滚后 capabilities.yaml 仍然存在，磁盘没回到写前状态")
	}
	got, err := os.ReadFile(productFile)
	if err != nil {
		t.Fatalf("回滚后读产品文件失败: %v", err)
	}
	if string(got) != string(original) {
		t.Fatalf("回滚后 playbook.yaml 不是原文:\n got %q\nwant %q", got, original)
	}
	if strings.Contains(string(body), packRoot) {
		t.Errorf("响应体泄漏了知识包绝对路径: %s", body)
	}

	// 产品必须仍然可用：重载整包，alpha 不该有 fatal issue，利用面还在。
	p, err := surface.Load(packRoot)
	if err != nil {
		t.Fatalf("重载知识包失败: %v", err)
	}
	if knowledgeProductFatal(p, "alpha") {
		t.Fatalf("回滚后 alpha 仍被判作废: %+v", p.Issues)
	}
	entries := 0
	for _, e := range p.Entries {
		if e.Product == "alpha" {
			entries++
		}
	}
	if entries == 0 {
		t.Fatalf("回滚后 alpha 的利用面没回来")
	}
}

// TestKnowledgePackFileWriteInvalidatesKnowledgeCache 守住 Important-4：写回
// 成功必须真的让知识包缓存失效（否则规划侧还会用旧图）。
func TestKnowledgePackFileWriteInvalidatesKnowledgeCache(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})

	before := agent.KnowledgeCacheGeneration()
	written := "product: alpha\nentries:\n  - entry: alpha_entry\n    name: 改后\n    surface: rce\n    severity_hint: critical\n"
	code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/playbook.yaml",
		map[string]string{"content": written})
	if code != http.StatusOK {
		t.Fatalf("PUT: status = %d, want 200 (body %s)", code, body)
	}
	if got := agent.KnowledgeCacheGeneration(); got <= before {
		t.Fatalf("写回成功后缓存失效计数没变: %d → %d", before, got)
	}
}

// TestKnowledgePackDTOsUseLowercaseKeys 守住 Minor-1：surface 的结构体没有
// json tag，直接编码出来是 PascalCase；线上必须是小写 key。
func TestKnowledgePackDTOsUseLowercaseKeys(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {
			Severity: "high",
			Override: knowledgeFixtureUndeclaredOverride,
			Vulns:    "{\"cve\":\"CVE-2024-0001\",\"product\":\"alpha\",\"severity\":\"high\",\"surface\":\"rce\",\"summary\":\"示例\",\"playbook_entry\":\"alpha_entry\"}\n",
		},
	})

	// 不允许出现的 PascalCase key（surface 结构体的 Go 字段名）。
	forbidden := map[string]bool{
		"Product": true, "Kind": true, "Ref": true, "Message": true,
		"Entry": true, "Name": true, "Surface": true, "CVEs": true,
		"SeverityHint": true, "SourceFile": true, "CVE": true,
		"Severity": true, "Summary": true, "PlaybookEntry": true,
		"AffectedVersions": true,
	}

	for _, path := range []string{
		"/api/knowledge/overview",
		"/api/knowledge/packs",
		"/api/knowledge/packs/alpha",
	} {
		code, body := draftDo(t, h, tok, "GET", path, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200 (body %s)", path, code, body)
		}
		var raw any
		if err := json.Unmarshal(body, &raw); err != nil {
			t.Fatalf("%s 响应不是合法 JSON: %v", path, err)
		}
		var bad []string
		collectPascalKeys(raw, "", forbidden, &bad)
		if len(bad) > 0 {
			t.Errorf("%s 的响应体里还有 PascalCase key: %v (body %s)", path, bad, body)
		}
	}
}

// collectPascalKeys 递归收集响应体里命中的 PascalCase key。
func collectPascalKeys(v any, prefix string, forbidden map[string]bool, bad *[]string) {
	switch node := v.(type) {
	case map[string]any:
		for k, child := range node {
			if forbidden[k] {
				*bad = append(*bad, prefix+k)
			}
			collectPascalKeys(child, prefix+k+".", forbidden, bad)
		}
	case []any:
		for _, child := range node {
			collectPascalKeys(child, prefix, forbidden, bad)
		}
	}
}

// TestKnowledgePackFileWriteRejectsMalformedCapabilitiesOverride 守住写回前的
// 结构自检（F9）：加载器对空 id / 重复 id / id 形状非法是静默容忍的，校验器
// 是硬拒，所以写回接口必须先 400，别让这些内容进磁盘。
func TestKnowledgePackFileWriteRejectsMalformedCapabilitiesOverride(t *testing.T) {
	h, tok, packRoot := draftTestEnv(t)
	knowledgePackFixture(t, packRoot, map[string]knowledgeFixtureProduct{
		"alpha": {Severity: "high"},
	})
	target := filepath.Join(packRoot, "alpha", "capabilities.yaml")

	cases := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "空 id 条目",
			content: "version: 1\ncapabilities:\n  - name: 没有 id\n    scopes: [host]\n",
			want:    "缺少 id",
		},
		{
			name:    "同一文件里重复 id",
			content: "version: 1\ncapabilities:\n  - id: cap.dup\n    name: 一\n    scopes: [host]\n  - id: cap.dup\n    name: 二\n    scopes: [host]\n",
			want:    "重复出现",
		},
		{
			name:    "id 形状非法",
			content: "version: 1\ncapabilities:\n  - id: BadId\n    name: 形状\n    scopes: [host]\n",
			want:    "形状非法",
		},
	}
	for _, c := range cases {
		code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/capabilities.yaml",
			map[string]string{"content": c.content})
		if code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400 (body %s)", c.name, code, body)
			continue
		}
		if !strings.Contains(string(body), c.want) {
			t.Errorf("%s: 文案应包含 %q，实际 %s", c.name, c.want, body)
		}
		if _, err := os.Stat(target); !os.IsNotExist(err) {
			t.Errorf("%s: 被拒的写入不该落盘 (err=%v)", c.name, err)
		}
	}

	// 合法内容仍要能写进去（别把门守成 400 一切）。
	good := "version: 1\ncapabilities:\n  - id: cap.extra\n    name: 合法\n    scopes: [host]\n"
	code, body := draftDo(t, h, tok, "PUT", "/api/knowledge/packs/alpha/files/capabilities.yaml",
		map[string]string{"content": good})
	if code != http.StatusOK {
		t.Fatalf("合法内容应写成功: status = %d (body %s)", code, body)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("读回写后的 capabilities.yaml 失败: %v", err)
	}
	if string(got) != good {
		t.Errorf("写入内容不对:\n got %q\nwant %q", got, good)
	}
}
