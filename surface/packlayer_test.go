package surface

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

// writeFile writes body to path, creating the parent directories first.
func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("建目录失败 %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatalf("写文件失败 %s: %v", path, err)
	}
}

const (
	testCapabilitiesYAML = "version: 1\ncapabilities:\n  - id: t.c1\n    name: 基线能力\n    scopes: [web]\n"
	testSignalsYAML      = "version: 1\ntechs: []\ncaps: []\n"
	testPlaybookYAML     = "product: alpha\nentries:\n  - entry: alpha-1\n    name: A1\n    surface: web\n"
	testVulnsJSONL       = `{"cve":"CVE-2020-0001","product":"alpha","severity":"high"}` + "\n"
)

// TestLoadLayeredLayout 覆盖新布局：根层基线 + 每产品一个目录。
func TestLoadLayeredLayout(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "signals.yaml"), testSignalsYAML)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载分层布局失败: %v", err)
	}
	if p.Layout != LayoutLayered {
		t.Errorf("布局应为 %q，实际 %q", LayoutLayered, p.Layout)
	}
	if want := []string{"alpha"}; !reflect.DeepEqual(p.Products, want) {
		t.Errorf("产品列表应为 %v，实际 %v", want, p.Products)
	}
	if len(p.Entries) != 1 {
		t.Fatalf("利用面应为 1 个，实际 %d 个", len(p.Entries))
	}
	if p.Entries[0].Product != "alpha" {
		t.Errorf("利用面产品应为 alpha，实际 %q", p.Entries[0].Product)
	}
	if want := filepath.Join("alpha", "playbook.yaml"); p.Entries[0].SourceFile != want {
		t.Errorf("SourceFile 应为 %q，实际 %q", want, p.Entries[0].SourceFile)
	}
	if len(p.Vulns) != 1 {
		t.Fatalf("CVE 应为 1 条，实际 %d 条", len(p.Vulns))
	}
	if p.Vulns[0].CVE != "CVE-2020-0001" {
		t.Errorf("CVE id 错误: %q", p.Vulns[0].CVE)
	}
	if _, ok := p.Capability("t.c1"); !ok {
		t.Error("根层基线能力 t.c1 应可查到")
	}
	if len(p.Issues) != 0 {
		t.Errorf("干净的包不应有 issue，实际 %+v", p.Issues)
	}
}

// TestLoadLegacyLayoutStillWorks 覆盖老布局：playbooks/ + vulns/ 子目录，
// 结果必须与改造前一致。
func TestLoadLegacyLayoutStillWorks(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "signals.yaml"), testSignalsYAML)
	writeFile(t, filepath.Join(root, "playbooks", "alpha.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "vulns", "alpha.jsonl"), testVulnsJSONL)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载老布局失败: %v", err)
	}
	if p.Layout != LayoutLegacy {
		t.Errorf("布局应为 %q，实际 %q", LayoutLegacy, p.Layout)
	}
	if len(p.Products) != 0 {
		t.Errorf("老布局不应报告产品列表，实际 %v", p.Products)
	}
	if len(p.Entries) != 1 {
		t.Fatalf("利用面应为 1 个，实际 %d 个", len(p.Entries))
	}
	if p.Entries[0].Entry != "alpha-1" || p.Entries[0].Product != "alpha" {
		t.Errorf("利用面内容错误: %+v", p.Entries[0])
	}
	if p.Entries[0].SourceFile != "alpha.yaml" {
		t.Errorf("老布局 SourceFile 应保持文件名，实际 %q", p.Entries[0].SourceFile)
	}
	if len(p.Vulns) != 1 || p.Vulns[0].CVE != "CVE-2020-0001" {
		t.Fatalf("CVE 加载错误: %+v", p.Vulns)
	}
	if len(p.Issues) != 0 {
		t.Errorf("干净的包不应有 issue，实际 %+v", p.Issues)
	}
}

// TestLoadSkipsDotDirs 覆盖草稿区：. 开头目录一律跳过。
func TestLoadSkipsDotDirs(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)
	writeFile(t, filepath.Join(root, ".drafts", "beta", "playbook.yaml"),
		"product: beta\nentries:\n  - entry: beta-1\n    name: B1\n    surface: web\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if p.Layout != LayoutLayered {
		t.Errorf("布局应为 %q，实际 %q", LayoutLayered, p.Layout)
	}
	if want := []string{"alpha"}; !reflect.DeepEqual(p.Products, want) {
		t.Errorf("产品列表应跳过草稿区，期望 %v，实际 %v", want, p.Products)
	}
	for _, e := range p.Entries {
		if e.Product == "beta" {
			t.Errorf("草稿区的利用面不应被加载: %+v", e)
		}
	}
	if len(p.Entries) != 1 {
		t.Errorf("利用面应只有 alpha 的 1 个，实际 %d 个", len(p.Entries))
	}
}

// TestLoadLayeredMissingBaseline 基线缺失视为空基线，产品包照常可用。
func TestLoadLayeredMissingBaseline(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("基线缺失不应报错: %v", err)
	}
	if p.Layout != LayoutLayered {
		t.Errorf("布局应为 %q，实际 %q", LayoutLayered, p.Layout)
	}
	if len(p.Capabilities) != 0 {
		t.Errorf("基线缺失应视为空基线，实际 %d 条能力", len(p.Capabilities))
	}
	if len(p.Entries) != 1 || len(p.Vulns) != 1 {
		t.Errorf("产品包应照常加载，实际利用面 %d / CVE %d", len(p.Entries), len(p.Vulns))
	}
	if len(p.Issues) != 0 {
		t.Errorf("基线缺失不是产品错误，不应记 issue，实际 %+v", p.Issues)
	}
}

// TestLoadLayeredProductFailureIsolated 一个坏产品只跳过该产品，其余照常加载。
func TestLoadLayeredProductFailureIsolated(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)
	// gamma 目录在，但缺 playbook.yaml：该产品记 issue 并跳过。
	writeFile(t, filepath.Join(root, "gamma", "vulns.jsonl"),
		`{"cve":"CVE-2021-0002","product":"gamma","severity":"low"}`+"\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("坏产品不应打挂全局: %v", err)
	}
	// 作废的 gamma **不**算已加载产品（F12）：Products 只列真的加载了的，
	// 它单独出现在 SkippedProducts 里，明细在 Issues。
	if want := []string{"alpha"}; !reflect.DeepEqual(p.Products, want) {
		t.Errorf("已加载产品列表应为 %v，实际 %v", want, p.Products)
	}
	if want := []string{"gamma"}; !reflect.DeepEqual(p.SkippedProducts, want) {
		t.Errorf("跳过产品列表应为 %v，实际 %v", want, p.SkippedProducts)
	}
	if len(p.Entries) != 1 || p.Entries[0].Product != "alpha" {
		t.Errorf("alpha 应照常加载，实际 %+v", p.Entries)
	}
	if len(p.Vulns) != 1 {
		t.Errorf("缺 playbook 的产品应整体跳过（含其 CVE），实际 %d 条 CVE", len(p.Vulns))
	}
	if len(p.Issues) != 1 {
		t.Fatalf("应记 1 条 issue，实际 %d 条: %+v", len(p.Issues), p.Issues)
	}
	if p.Issues[0].Product != "gamma" || p.Issues[0].Kind != IssueProductLoadFailed {
		t.Errorf("issue 应指向 gamma 的 %q，实际 %+v", IssueProductLoadFailed, p.Issues[0])
	}
	if p.Issues[0].Message == "" {
		t.Error("issue 应带错误信息")
	}
}

// TestLoadLayeredProductWithoutVulns 产品没有 vulns.jsonl 时按"该产品无 CVE"
// 处理，不是产品加载失败：playbook 的利用面必须照常进包。
func TestLoadLayeredProductWithoutVulns(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("缺 vulns.jsonl 不应报错: %v", err)
	}
	if p.Layout != LayoutLayered {
		t.Errorf("布局应为 %q，实际 %q", LayoutLayered, p.Layout)
	}
	if len(p.Entries) != 1 {
		t.Fatalf("playbook 应照常加载，利用面应为 1 个，实际 %d 个", len(p.Entries))
	}
	if len(p.Vulns) != 0 {
		t.Errorf("没有 vulns.jsonl 就没有 CVE，实际 %d 条", len(p.Vulns))
	}
	if len(p.Issues) != 0 {
		t.Errorf("缺 vulns.jsonl 不是产品错误，不应记 issue，实际 %+v", p.Issues)
	}
}

// TestLoadLayeredBadVulnsFileIsIsolated vulns.jsonl 存在但内容坏掉仍走 issue
// 路径（与"缺失"区分开）：该产品整体跳过，整包不失败。
func TestLoadLayeredBadVulnsFileIsIsolated(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), "{ 不是合法 JSON }\n")
	writeFile(t, filepath.Join(root, "gamma", "playbook.yaml"),
		"product: gamma\nentries:\n  - entry: gamma-1\n    name: G1\n    surface: web\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("坏 vulns.jsonl 不应打挂整包: %v", err)
	}
	if len(p.Entries) != 1 || p.Entries[0].Product != "gamma" {
		t.Errorf("只应剩 gamma 的利用面，实际 %+v", p.Entries)
	}
	if len(p.Issues) != 1 || p.Issues[0].Product != "alpha" || p.Issues[0].Kind != IssueProductLoadFailed {
		t.Fatalf("应记 1 条 alpha 的 %q，实际 %+v", IssueProductLoadFailed, p.Issues)
	}
	if p.Issues[0].Ref != "alpha/vulns.jsonl" {
		t.Errorf("issue 应指向 alpha/vulns.jsonl，实际 %q", p.Issues[0].Ref)
	}
}

// TestLoadAllProductsBrokenFlagsLayout 分层包的所有产品都缺 playbook.yaml 时，
// 嗅探只能回落成老布局并加载出空包——此时必须留一条 IssueLayout 标红，
// 不能静默成功。
func TestLoadAllProductsBrokenFlagsLayout(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "signals.yaml"), testSignalsYAML)
	// alpha 还剩产品级文件，但 playbook.yaml 没了。
	writeFile(t, filepath.Join(root, "alpha", "vulns.jsonl"), testVulnsJSONL)

	p, err := Load(root)
	if err != nil {
		t.Fatalf("全部产品坏掉也不应打挂整包: %v", err)
	}
	if p.Layout != LayoutLegacy {
		t.Errorf("没有任何 <product>/playbook.yaml 时只能回落老布局，实际 %q", p.Layout)
	}
	if len(p.Entries) != 0 {
		t.Errorf("没有 playbook 就没有利用面，实际 %d 个", len(p.Entries))
	}
	if len(p.Issues) != 1 {
		t.Fatalf("应记 1 条布局 issue，实际 %d 条: %+v", len(p.Issues), p.Issues)
	}
	if p.Issues[0].Kind != IssueLayout || p.Issues[0].Product != "alpha" {
		t.Errorf("issue 应为 alpha 的 %q，实际 %+v", IssueLayout, p.Issues[0])
	}
	if p.Issues[0].Message == "" {
		t.Error("issue 应带说明")
	}
}

// TestLoadLegacyIgnoresDocDirs 只放文档的目录（真实老包里的 examples/）不是
// 产品目录，不应产生布局 issue。
func TestLoadLegacyIgnoresDocDirs(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "signals.yaml"), testSignalsYAML)
	writeFile(t, filepath.Join(root, "playbooks", "alpha.yaml"), testPlaybookYAML)
	writeFile(t, filepath.Join(root, "vulns", "alpha.jsonl"), testVulnsJSONL)
	writeFile(t, filepath.Join(root, "examples", "walkthrough.md"), "# 示例\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if p.Layout != LayoutLegacy {
		t.Errorf("布局应为 %q，实际 %q", LayoutLegacy, p.Layout)
	}
	if len(p.Entries) != 1 {
		t.Errorf("老布局应照常加载，实际 %d 个利用面", len(p.Entries))
	}
	if len(p.Issues) != 0 {
		t.Errorf("playbooks/、vulns/、examples/ 都不是产品目录，不应记 issue，实际 %+v", p.Issues)
	}
}

// TestLoadLayeredAndLegacyParity 是"两种布局必须加载结果一致"的对等性回归：
// 同一份内容分别按两种布局落盘，加载后比较 entry / CVE / 能力 / 信号集合。
// SourceFile 按布局天然不同（"alpha.yaml" vs "alpha/playbook.yaml"），不比较。
func TestLoadLayeredAndLegacyParity(t *testing.T) {
	const capabilitiesYAML = "version: 1\n" +
		"capabilities:\n" +
		"  - id: t.c1\n    name: 基线能力\n    scopes: [web]\n" +
		"  - id: t.c2\n    name: 第二能力\n    scopes: [asset]\n"
	const signalsYAML = "version: 1\n" +
		"techs:\n" +
		"  - product: alpha\n" +
		"    name_patterns: [\"Alpha\"]\n" +
		"    grants:\n" +
		"      - cap: t.c1\n        scope: web\n" +
		"caps:\n" +
		"  - id: s1\n    cap: t.c2\n    scope: asset\n    match: \"alpha admin\"\n"
	const playbookYAML = "product: alpha\n" +
		"entries:\n" +
		"  - entry: alpha-1\n    name: A1\n    surface: web\n" +
		"  - entry: alpha-2\n    name: A2\n    surface: web\n"
	const vulnsJSONL = `{"cve":"CVE-2020-0001","product":"alpha","playbook_entry":["alpha-1","alpha-2"]}` + "\n" +
		`{"cve":"CVE-2020-0002","product":"alpha"}` + "\n"
	// gamma 只有 playbook、没有 CVE：缺 vulns 在两种布局下都必须等价（无 CVE）。
	const gammaPlaybookYAML = "product: gamma\n" +
		"entries:\n" +
		"  - entry: gamma-1\n    name: G1\n    surface: web\n"

	legacyDir := t.TempDir()
	writeFile(t, filepath.Join(legacyDir, "capabilities.yaml"), capabilitiesYAML)
	writeFile(t, filepath.Join(legacyDir, "signals.yaml"), signalsYAML)
	writeFile(t, filepath.Join(legacyDir, "playbooks", "alpha.yaml"), playbookYAML)
	writeFile(t, filepath.Join(legacyDir, "playbooks", "gamma.yaml"), gammaPlaybookYAML)
	writeFile(t, filepath.Join(legacyDir, "vulns", "alpha.jsonl"), vulnsJSONL)

	layeredDir := t.TempDir()
	writeFile(t, filepath.Join(layeredDir, "capabilities.yaml"), capabilitiesYAML)
	writeFile(t, filepath.Join(layeredDir, "signals.yaml"), signalsYAML)
	writeFile(t, filepath.Join(layeredDir, "alpha", "playbook.yaml"), playbookYAML)
	writeFile(t, filepath.Join(layeredDir, "alpha", "vulns.jsonl"), vulnsJSONL)
	writeFile(t, filepath.Join(layeredDir, "gamma", "playbook.yaml"), gammaPlaybookYAML)

	legacyPack, err := Load(legacyDir)
	if err != nil {
		t.Fatalf("加载老布局失败: %v", err)
	}
	layeredPack, err := Load(layeredDir)
	if err != nil {
		t.Fatalf("加载分层布局失败: %v", err)
	}
	if legacyPack.Layout != LayoutLegacy || layeredPack.Layout != LayoutLayered {
		t.Fatalf("布局嗅探错误: legacy=%q layered=%q", legacyPack.Layout, layeredPack.Layout)
	}
	if len(layeredPack.Issues) != 0 || len(legacyPack.Issues) != 0 {
		t.Fatalf("对等性用包不应有 issue: legacy=%+v layered=%+v", legacyPack.Issues, layeredPack.Issues)
	}

	cases := []struct {
		name string
		get  func(*Pack) []string
	}{
		{"entry id", func(p *Pack) []string { return entryIDs(p) }},
		{"CVE", func(p *Pack) []string { return vulnCVEs(p) }},
		{"能力 id", capabilityIDs},
		{"信号 id", signalIDs},
	}
	for _, tc := range cases {
		got, want := tc.get(layeredPack), tc.get(legacyPack)
		if len(want) == 0 {
			t.Fatalf("%s 集合为空，对等性测试没有比较到东西", tc.name)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s 集合不一致: legacy=%v layered=%v", tc.name, want, got)
		}
	}
	// 逐条记录也要一致：CVE 的利用面关联不能因为布局而丢。
	if len(layeredPack.Vulns) != len(legacyPack.Vulns) {
		t.Fatalf("CVE 数量不一致: legacy=%d layered=%d", len(legacyPack.Vulns), len(layeredPack.Vulns))
	}
	for i := range legacyPack.Vulns {
		if !reflect.DeepEqual(layeredPack.Vulns[i], legacyPack.Vulns[i]) {
			t.Errorf("CVE 记录不一致: legacy=%+v layered=%+v", legacyPack.Vulns[i], layeredPack.Vulns[i])
		}
	}
}

func entryIDs(p *Pack) []string {
	out := make([]string, 0, len(p.Entries))
	for _, e := range p.Entries {
		out = append(out, e.Entry)
	}
	sort.Strings(out)
	return out
}

func vulnCVEs(p *Pack) []string {
	out := make([]string, 0, len(p.Vulns))
	for _, v := range p.Vulns {
		out = append(out, v.CVE)
	}
	sort.Strings(out)
	return out
}

func capabilityIDs(p *Pack) []string {
	out := make([]string, 0, len(p.Capabilities))
	for id := range p.Capabilities {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func signalIDs(p *Pack) []string {
	out := make([]string, 0, len(p.Signals))
	for _, s := range p.Signals {
		out = append(out, s.ID)
	}
	sort.Strings(out)
	return out
}

// TestLoadLayeredSkippedProductGrantsNothing 守住 F12：产品被判作废后，
// 它的基线 tech 不许再指纹、不许再授能力，产品名也不许留在 Products 里。
//
// tech 不是纯注释——Evaluate 的 ExtractVersions 会给匹配上的 tech 授出
// info.version / info.banner 并落版本证据。只撤利用面与 CVE 而留着 tech，
// 跳过就只跳了一半：被判作废的产品照样能被「产品名 + 版本」的事实命中。
func TestLoadLayeredSkippedProductGrantsNothing(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "capabilities.yaml"), testCapabilitiesYAML)
	writeFile(t, filepath.Join(root, "signals.yaml"), `version: 1
techs:
  - product: alpha
    name_patterns: ["Alpha Server"]
    version_patterns: ["Alpha/([0-9.]+)"]
    grants:
      - cap: t.c1
  - product: gamma
    name_patterns: ["Gamma Server"]
    version_patterns: ["Gamma/([0-9.]+)"]
    grants:
      - cap: t.c1
caps: []
`)
	writeFile(t, filepath.Join(root, "alpha", "playbook.yaml"), testPlaybookYAML)
	// gamma 目录在但缺 playbook.yaml ⇒ product_load_failed ⇒ 整体作废。
	writeFile(t, filepath.Join(root, "gamma", "vulns.jsonl"),
		`{"cve":"CVE-2021-0002","product":"gamma","severity":"low"}`+"\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("坏产品不应打挂全局: %v", err)
	}
	if want := []string{"alpha"}; !reflect.DeepEqual(p.Products, want) {
		t.Fatalf("已加载产品列表应为 %v，实际 %v（作废的产品不许留在 Products 里）", want, p.Products)
	}
	if want := []string{"gamma"}; !reflect.DeepEqual(p.SkippedProducts, want) {
		t.Fatalf("跳过产品列表应为 %v，实际 %v（跳过必须可见）", want, p.SkippedProducts)
	}
	if len(p.Techs) != 1 || p.Techs[0].Product != "alpha" {
		t.Fatalf("tech 规则应只剩 alpha 的 1 条，实际 %+v", p.Techs)
	}

	// alpha 的 tech 照常工作：别把过滤做成「谁都指纹不了」。
	alphaFact := Fact{ID: 1, Summary: "Alpha Server Alpha/1.2.3 running", Confidence: ConfidenceObserved}
	if ev := p.ExtractVersions(alphaFact); len(ev) != 1 || ev[0].Product != "alpha" {
		t.Fatalf("alpha 应照常指纹出版本证据，实际 %+v", ev)
	}
	// gamma 的 tech 撤掉了：既不指纹，也不授 info.version。
	gammaFact := Fact{ID: 2, Summary: "Gamma Server Gamma/1.2.3 running", Confidence: ConfidenceObserved}
	if ev := p.ExtractVersions(gammaFact); len(ev) != 0 {
		t.Fatalf("作废产品的 tech 不许再指纹，实际 %+v", ev)
	}
	if p.ProductMatch("gamma", gammaFact.Summary) {
		t.Fatalf("作废产品不该再被 tech 匹配")
	}
}
