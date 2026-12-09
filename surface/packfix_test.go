package surface

// Task 6 修复轮 R2 的回归测试（N2 容器目录 + N5 产品名口径）。
//
// 这两个问题的共同形状：某个「不该参与判定」的东西参与了判定，于是合法产品包
// 被打成冲突并被整体作废：
//   - N2：容器目录（tests/ examples/ playbooks/ vulns/ __pycache__/）里的
//     capabilities.yaml 被当成产品覆盖文件 → 真实产品的利用面被连带清空；
//   - N5：跳过集合按 issue.Product（目录名）建、过滤却按 e.Product（playbook
//     字段）→ 被判作废的产品的利用面撤不掉（22 条变 25 条）。

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// containerDirNames 列出知识包里「装东西」而不是「装产品」的一级目录名。
// 必须与 packlayer.go 的 packContainerDirs 一致（这里再钉一遍，防止有人只改
// 其中一处）。
var containerDirNames = []string{"playbooks", "vulns", "tests", "examples", "__pycache__"}

// TestProductDirNamesSkipsContainerDirs 容器目录不是产品。
func TestProductDirNamesSkipsContainerDirs(t *testing.T) {
	root := t.TempDir()
	for _, name := range append([]string{"alpha"}, containerDirNames...) {
		if err := os.MkdirAll(filepath.Join(root, name), 0o755); err != nil {
			t.Fatalf("建目录失败: %v", err)
		}
	}
	if err := os.MkdirAll(filepath.Join(root, ".drafts"), 0o755); err != nil {
		t.Fatalf("建目录失败: %v", err)
	}

	names, err := productDirNames(root)
	if err != nil {
		t.Fatalf("枚举产品目录失败: %v", err)
	}
	want := []string{"alpha"}
	if !reflect.DeepEqual(names, want) {
		t.Errorf("产品目录应只有 %v（容器目录与草稿区都不算），实际 %v", want, names)
	}
}

// TestContainerDirOverrideDoesNotVoidRealProduct 容器目录里的覆盖文件不得把
// 真实产品打成跨产品冲突、也不得连带作废它的利用面。
func TestContainerDirOverrideDoesNotVoidRealProduct(t *testing.T) {
	root := baseImpactPack(t)
	writeImpactProduct(t, root, "alpha", "")
	writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), overrideC1("alpha 版 t.c1", true))
	// 容器目录里的覆盖文件：内容与 alpha 的覆盖不同（真正的冲突内容），
	// 但它不是产品覆盖，不该参与判定。
	writeFile(t, filepath.Join(root, "tests", "capabilities.yaml"), overrideC1("tests 版 t.c1", true))

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if issues := issuesOfKind(p, IssueOverrideCrossProduct); len(issues) != 0 {
		t.Errorf("容器目录不该产生跨产品冲突 issue，实际 %+v", issues)
	}
	if issues := issuesOfKind(p, IssueProductLoadFailed); len(issues) != 0 {
		t.Errorf("容器目录不该产生加载失败 issue，实际 %+v", issues)
	}
	if got := entryProducts(p); !reflect.DeepEqual(got, []string{"alpha"}) {
		t.Errorf("真实产品的利用面不该被容器目录的覆盖文件清空，期望 [alpha]，实际 %v", got)
	}
}

// TestProductNameMismatchIsReported 目录名与 playbook 的 product 字段不一致
// 必须显式报错（硬纪律落地）。
func TestProductNameMismatchIsReported(t *testing.T) {
	root := baseImpactPack(t)
	writeFile(t, filepath.Join(root, "h2", "playbook.yaml"),
		"product: H2\nentries:\n  - entry: h2-1\n    name: H2 的利用面\n    surface: web\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	issues := issuesOfKind(p, IssueProductLoadFailed)
	if len(issues) != 1 {
		t.Fatalf("目录名与 product 字段不一致应记 1 条 %q，实际 %d 条: %+v",
			IssueProductLoadFailed, len(issues), p.Issues)
	}
	if issues[0].Product != "h2" {
		t.Errorf("issue 的产品应记目录名 h2，实际 %q", issues[0].Product)
	}
	if !strings.Contains(issues[0].Message, "H2") || !strings.Contains(issues[0].Message, "h2") {
		t.Errorf("issue 文案应同时点出字段值与目录名，实际 %q", issues[0].Message)
	}
}

// TestMismatchedProductNameLeavesNoEntries 被判作废的产品包不该留下利用面
// 与 CVE（口径不一致时的残留：22 条变 25 条）。
func TestMismatchedProductNameLeavesNoEntries(t *testing.T) {
	root := baseImpactPack(t)
	writeFile(t, filepath.Join(root, "h2", "playbook.yaml"),
		"product: H2\nentries:\n"+
			"  - entry: h2-1\n    name: H2 的利用面\n    surface: web\n"+
			"  - entry: h2-2\n    name: H2 的利用面二\n    surface: web\n")
	writeFile(t, filepath.Join(root, "h2", "vulns.jsonl"),
		`{"cve":"CVE-2020-0001","product":"H2"}`+"\n")

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(p.Entries) != 0 {
		t.Errorf("被判作废的产品包不该留下利用面，实际 %d 条: %+v", len(p.Entries), p.Entries)
	}
	if len(p.Vulns) != 0 {
		t.Errorf("被判作废的产品包不该留下 CVE，实际 %d 条: %+v", len(p.Vulns), p.Vulns)
	}
}

// TestSkippedProductEntriesUseDirectoryIdentity 回归锁：被判作废的产品，它的
// 利用面与 CVE 都要被撤掉（跳过集合与过滤口径必须是同一个产品身份）。
func TestSkippedProductEntriesUseDirectoryIdentity(t *testing.T) {
	root := baseImpactPack(t)
	writeImpactProduct(t, root, "alpha", "")
	writeImpactProduct(t, root, "beta", "")
	writeFile(t, filepath.Join(root, "alpha", "capabilities.yaml"), overrideC1("alpha 版 t.c1", true))
	writeFile(t, filepath.Join(root, "beta", "capabilities.yaml"), overrideC1("beta 版 t.c1", true))

	p, err := Load(root)
	if err != nil {
		t.Fatalf("加载失败: %v", err)
	}
	if len(issuesOfKind(p, IssueOverrideCrossProduct)) != 2 {
		t.Fatalf("冲突双方应各留一条 issue，实际 %+v", p.Issues)
	}
	if got := entryProducts(p); len(got) != 0 {
		t.Errorf("被判作废的产品不该留下利用面，实际 %v", got)
	}
	if len(p.Vulns) != 0 {
		t.Errorf("被判作废的产品不该留下 CVE，实际 %+v", p.Vulns)
	}
}

// TestRealPackProductIdentityMatchesDirName 把「目录名 == playbook 的 product
// 字段」这条硬纪律钉在仓库真实包上：仓库里这 5 个产品目录
// （bladex/ h2/ log4j2/ struts2/ tomcat/）的 playbook product 字段必须与目录名
// 完全一致，否则加载器会把整个产品包判为 product_load_failed。
//
// 纪律落地（不一致即报错）是有代价的：真实包一旦目录名与字段值不一致就会
// 整个产品不加载。所以这条测试同时是「纪律落地」的验收线。
func TestRealPackProductIdentityMatchesDirName(t *testing.T) {
	p, err := Load("../knowledge/vuln")
	if err != nil {
		t.Skipf("knowledge pack 不可用: %v", err)
	}
	for _, is := range p.Issues {
		if is.Kind == IssueProductLoadFailed {
			t.Errorf("仓库真实包不该有产品加载失败 issue（目录名与 product 字段必须一致）: %+v", is)
		}
	}
	for _, e := range p.Entries {
		dir := e.SourceFile
		if i := strings.Index(dir, "/"); i >= 0 {
			dir = dir[:i]
		}
		if e.Product != dir {
			t.Errorf("利用面 %q 的产品身份 %q 与目录名 %q 不一致（产品身份口径必须是目录名）", e.Entry, e.Product, dir)
		}
	}
}
