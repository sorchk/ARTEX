package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/surface"
)

// rr-final 复审的四个跟进项（N2/N3/N4/N6）的回归测试。
//
// 背景：这四项都是「话没说准 / 口径分家 / 话没说人话」类问题——功能大体是
// 对的，但用户会被误导、或者两处定义同一件事迟早分家。测试钉住这些行为。

// TestKnowledgeNewlySkippedMessage 守住 N2：写前基线没加载到时，报错文案
// 不能一口咬定「是这次写入把别的产品写废了」——那时报出的作废产品可能写前
// 就那样，锅要扣对地方。
func TestKnowledgeNewlySkippedMessage(t *testing.T) {
	added := []string{"beta", "gamma"}

	known := knowledgeNewlySkippedMessage(added, true)
	if !strings.Contains(known, "写回后这些产品包被判作废：beta、gamma，已回滚") {
		t.Fatalf("基线已知时的文案不对: %q", known)
	}

	unknown := knowledgeNewlySkippedMessage(added, false)
	if !strings.Contains(unknown, "无法判断是不是这次写入造成的") {
		t.Fatalf("基线未知时必须说清「不知道是不是这次写入造成的」: %q", unknown)
	}
	if strings.Contains(unknown, "写回后这些产品包被判作废：") {
		t.Fatalf("基线未知时不能把锅直接扣在这次写入上: %q", unknown)
	}
	if !strings.Contains(unknown, "beta、gamma") {
		t.Fatalf("基线未知时仍要报出作废产品名: %q", unknown)
	}
}

// TestKnowledgeSkippedProductsUsesSurfaceSet 守住 N3：「被作废的产品集合」只有
// 一个定义——surface 的 Pack.SkippedProducts。服务层不许再从 issue 反推一份
// （两处定义同一件事，迟早分家）。
func TestKnowledgeSkippedProductsUsesSurfaceSet(t *testing.T) {
	p := &surface.Pack{
		SkippedProducts: []string{"alpha"},
		Issues: []surface.PackIssue{
			{Product: "alpha", Kind: surface.IssueProductLoadFailed},
			// beta 带了一条 fatal 类 issue，但 surface 没把它算进
			// SkippedProducts。服务层若自己从 issue 反推，就会把 beta 也算成
			// 作废——那正是「两处定义同一件事」的裂缝。
			{Product: "beta", Kind: surface.IssueProductLoadFailed},
		},
	}
	skipped := knowledgeSkippedProducts(p)
	if !skipped["alpha"] {
		t.Fatalf("surface 标明的作废产品 alpha 应在集合里，实际 %v", skipped)
	}
	if skipped["beta"] {
		t.Fatalf("服务层不该再从 issue 反推一份（surface 才是唯一定义），实际 %v", skipped)
	}
	if !knowledgePackProductFatal(p, "alpha") {
		t.Error("alpha 应被判作废")
	}
	if knowledgePackProductFatal(p, "beta") {
		t.Error("beta 未被 surface 判作废")
	}
}

// TestReporterBrowserScreenshotOnNoShellAgentSaysWhy 守住 N4：reporter 开着
// 「不执行任何命令」时，浏览器 MCP 绑不上去（连 MCP 会拉起子进程）。这时接口
// 必须回 400 + 人话（说清是哪个 agent、为什么不行、怎么办），而不是 500 +
// 一条 DB 原始错误。
func TestReporterBrowserScreenshotOnNoShellAgentSaysWhy(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping reporter screenshot gate test", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("PUT", "/api/settings", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}

	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || reporter == nil {
		s.seedReporterAgent()
		reporter, err = s.m.pg.GetAgentByKey("reporter")
		if err != nil || reporter == nil {
			t.Skipf("reporter agent 不可用 (%v) - skipping", err)
		}
	}
	// 记住原值，测完还原（共享库里别留脏配置）。
	//
	// 修复轮起「MCP 绑定」与「no_shell」两个方向都互斥
	// （db.ErrNoShellAgentHasMCPBindings），而 reporter 默认就绑着 browser MCP
	// （seedBuiltins 给报告截图用）。所以本用例必须先解绑 MCP 才能把 no_shell
	// 打开；还原顺序也一样受门禁约束：先关 no_shell，再把 MCP 绑回去，否则
	// 还原本身会被拦。
	origNoShell := reporter.NoShell
	origMCP, _ := s.m.pg.AgentVisible(reporter.ID, "mcp")
	t.Cleanup(func() {
		_ = s.m.pg.SetAgentNoShell("reporter", origNoShell)
		_ = s.m.pg.SetAgentVisibilityKind(reporter.ID, "mcp", origMCP)
	})
	if err := s.m.pg.SetAgentVisibilityKind(reporter.ID, "mcp", nil); err != nil {
		t.Fatalf("解绑 reporter 的 MCP（打开 no_shell 的前置条件）: %v", err)
	}
	if err := s.m.pg.SetAgentNoShell("reporter", true); err != nil {
		t.Fatal(err)
	}

	w := request(`{"browser_screenshot_enabled":true}`)
	if w.Code != 400 {
		t.Fatalf("no_shell 的 agent 绑不了浏览器 MCP，应回 400，实际 %d: %s", w.Code, w.Body)
	}
	body := w.Body.String()
	if !strings.Contains(body, "不执行任何命令") {
		t.Fatalf("报错要说明是「不执行任何命令」挡住了: %s", body)
	}
	if !strings.Contains(body, "浏览器") {
		t.Fatalf("报错要说明是浏览器 MCP 的问题: %s", body)
	}
	if strings.Contains(body, "ErrNoShellMCPBinding") {
		t.Fatalf("报错不该把内部 sentinel 直接甩给用户: %s", body)
	}
}
