package surface

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// parityCase 是 Go 与 Python 共用的期望清单（knowledge/vuln/tests/data/*_expected.json）。
// 两个引擎各读同一份文件：谁的口径变了、或者两个引擎对同一个夹具给出不同的结论，
// 都会有一边红。这是「两边不许悄悄分家」的牙齿。
type parityCase struct {
	Name        string `json:"name"`
	Dir         string `json:"dir"`
	Issues      []struct {
		Product        string `json:"product"`
		Kind           string `json:"kind"`
		MessageContain string `json:"message_contains"`
	} `json:"issues"`
	KindTotals map[string]int `json:"kind_totals"`
}

// parityRoot 定位仓库根下的 knowledge/vuln/tests/data（用测试文件自身位置推，
// 不依赖跑测试时的当前目录）。
func parityRoot(t *testing.T) string {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("拿不到测试文件路径")
	}
	return filepath.Join(filepath.Dir(thisFile), "..", "knowledge", "vuln", "tests", "data")
}

// TestPackParityWithPythonValidator 用共享期望清单钉住 Go 加载器的口径。
func TestPackParityWithPythonValidator(t *testing.T) {
	root := parityRoot(t)
	oracle := filepath.Join(root, "18b_expected.json")
	raw, err := os.ReadFile(oracle)
	if err != nil {
		t.Fatalf("读期望清单失败: %v", err)
	}
	var doc struct {
		Cases []parityCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("期望清单不是合法 JSON: %v", err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("期望清单里一个用例都没有")
	}
	for _, tc := range doc.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			packDir := filepath.Join(root, tc.Dir)
			p, err := Load(packDir)
			if err != nil {
				t.Fatalf("加载夹具 %s 失败: %v", packDir, err)
			}
			for _, want := range tc.Issues {
				n := 0
				for _, is := range p.Issues {
					if is.Product != want.Product || is.Kind != want.Kind {
						continue
					}
					if !strings.Contains(is.Message, want.MessageContain) {
						continue
					}
					n++
				}
				if n != 1 {
					t.Errorf("期望恰好 1 条 product=%s kind=%s 且消息含 %q 的问题，实得 %d 条",
						want.Product, want.Kind, want.MessageContain, n)
				}
			}
			for kind, total := range tc.KindTotals {
				n := 0
				for _, is := range p.Issues {
					if is.Kind == kind {
						n++
					}
				}
				if n != total {
					t.Errorf("kind=%s 的问题总数应为 %d，实得 %d", kind, total, n)
				}
			}
		})
	}
}
