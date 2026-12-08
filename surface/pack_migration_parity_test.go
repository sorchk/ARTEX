package surface

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// 本文件是 Task 6 的权威等价性检查。
//
// config.KnowledgeDir() 默认指向仓库里的 knowledge/vuln，也就是说仓库这个包
// 就是真实加载的包。把它迁到分层布局之后，必须能证明「迁移前后加载出来的是
// 同一份数据」——否则页面上的利用面与 CVE 会静默变样。
//
// 做法：把分层布局的包在临时目录里还原成老布局视图（<product>/playbook.yaml
// → playbooks/<product>.yaml，<product>/vulns.jsonl → vulns/<product>.jsonl，
// 根层基线词表照抄），两侧都用 Load() 加载，然后逐个集合比对。

// repoRootFromSurface 返回仓库根目录：go test 的工作目录是包目录 surface/。
func repoRootFromSurface(t *testing.T) string {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("取工作目录失败: %v", err)
	}
	return filepath.Dir(cwd)
}

// buildLegacyView 把分层布局的包还原成老布局视图，返回临时目录路径。
//
// 还原规则与 Task 6 的迁移规则互为逆运算：每个 <product>/playbook.yaml 变成
// playbooks/<product>.yaml，每个 <product>/vulns.jsonl 变成
// vulns/<product>.jsonl，根层 capabilities.yaml 与 signals.yaml 原样照抄。
func buildLegacyView(t *testing.T, layeredDir string) string {
	t.Helper()
	out := t.TempDir()
	for _, name := range []string{"capabilities.yaml", "signals.yaml"} {
		src := filepath.Join(layeredDir, name)
		body, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("读取基线词表 %s 失败: %v", src, err)
		}
		writeFile(t, filepath.Join(out, name), string(body))
	}
	entries, err := os.ReadDir(layeredDir)
	if err != nil {
		t.Fatalf("读分层包目录失败: %v", err)
	}
	products := 0
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(layeredDir, name, "playbook.yaml"))
		if err != nil {
			continue // 不是产品目录（容器目录没有 playbook.yaml）
		}
		products++
		writeFile(t, filepath.Join(out, "playbooks", name+".yaml"), string(body))
		vuln, err := os.ReadFile(filepath.Join(layeredDir, name, "vulns.jsonl"))
		if err == nil {
			writeFile(t, filepath.Join(out, "vulns", name+".jsonl"), string(vuln))
		}
	}
	if products == 0 {
		t.Fatalf("%s 里没有任何 <product>/playbook.yaml：仓库知识包还没迁到分层布局", layeredDir)
	}
	return out
}

// TestRepositoryPackLayeredMatchesLegacyView 是迁移前后等价性的权威检查：
// 仓库里真实加载的知识包，分层布局与还原出的老布局视图必须加载出一样的
// 利用面、CVE、能力词表与信号规则，且两侧都没有 issue。
func TestRepositoryPackLayeredMatchesLegacyView(t *testing.T) {
	layeredDir := filepath.Join(repoRootFromSurface(t), "knowledge", "vuln")
	legacyDir := buildLegacyView(t, layeredDir)

	layeredPack, err := Load(layeredDir)
	if err != nil {
		t.Fatalf("加载分层布局的知识包失败: %v", err)
	}
	legacyPack, err := Load(legacyDir)
	if err != nil {
		t.Fatalf("加载老布局视图失败: %v", err)
	}
	if layeredPack.Layout != LayoutLayered {
		t.Fatalf("仓库知识包应被嗅探成分层布局，实际 %q", layeredPack.Layout)
	}
	if legacyPack.Layout != LayoutLegacy {
		t.Fatalf("还原出的老布局视图应被嗅探成老布局，实际 %q", legacyPack.Layout)
	}
	// 两侧都必须干净：知识包一旦有 issue，页面上整个包会标红。
	if len(layeredPack.Issues) != 0 {
		t.Fatalf("分层布局的知识包不该有 issue，实际 %+v", layeredPack.Issues)
	}
	if len(legacyPack.Issues) != 0 {
		t.Fatalf("老布局视图不该有 issue，实际 %+v", legacyPack.Issues)
	}

	// 数据零丢失：迁移前是 19(bladex)+3(h2)+3(log4j2) 条利用面、
	// 18(bladex)+9(sample) 条 CVE。
	if len(layeredPack.Entries) != 25 {
		t.Errorf("分层布局的利用面应为 25 条，实际 %d 条", len(layeredPack.Entries))
	}
	if len(layeredPack.Vulns) != 27 {
		t.Errorf("分层布局的 CVE 应为 27 条，实际 %d 条", len(layeredPack.Vulns))
	}
	if len(legacyPack.Entries) != len(layeredPack.Entries) {
		t.Errorf("利用面数量不一致: legacy=%d layered=%d", len(legacyPack.Entries), len(layeredPack.Entries))
	}
	if len(legacyPack.Vulns) != len(layeredPack.Vulns) {
		t.Errorf("CVE 数量不一致: legacy=%d layered=%d", len(legacyPack.Vulns), len(layeredPack.Vulns))
	}

	cases := []struct {
		name string
		get  func(*Pack) []string
	}{
		{"entry id", func(p *Pack) []string { return entryIDs(p) }},
		{"entry 归属", func(p *Pack) []string { return surfaceEntryIDs(p) }},
		{"CVE", func(p *Pack) []string { return vulnCVEs(p) }},
		{"能力 id", capabilityIDs},
		{"信号 id", signalIDs},
	}
	for _, tc := range cases {
		got, want := tc.get(layeredPack), tc.get(legacyPack)
		if len(want) == 0 {
			t.Fatalf("%s 集合为空，等价性测试没比较到东西", tc.name)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s 集合不一致: legacy=%v layered=%v", tc.name, want, got)
		}
	}
}

// surfaceEntryIDs 返回带产品归属的利用面标识（product/entry）。
//
// 它比裸 entry id 更严：分层布局用目录名当产品键，老布局用 playbook 里的
// product 字段。两者相等，说明「目录名 == product 字段」这条映射规则没被
// 破坏（例如 log4j.yaml 的 product 是 log4j2，目录就必须叫 log4j2）。
func surfaceEntryIDs(p *Pack) []string {
	out := make([]string, 0, len(p.Entries))
	for _, e := range p.Entries {
		out = append(out, p.SurfaceID(e))
	}
	sort.Strings(out)
	return out
}
