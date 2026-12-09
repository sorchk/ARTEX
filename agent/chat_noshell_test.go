package agent

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// 漏洞知识包 Task 8：no_shell 兜底层。
//
// 装配层（server/assembly.go）已经把 Bash / shell_* 从工具集里剔掉了，但那是
// 「装配期」的判断；运行时如果还有别的路径把工具塞进来，模型依然可能发起命令
// 执行。这里守住第二层：no_shell 的 agent 在 agentcore.Options 里必须带
// DisallowedTools —— norma 的 permission Stage 1 deny 规则绝对优先于 ModeBypass，
// 所以即使全局开了 bypass，这些工具也会被硬拒。

// noShellBannedTools 是 no_shell agent 必须被拒绝的全部工具名。
var noShellBannedTools = []string{"Bash", "shell_open", "shell_send", "shell_read", "shell_close", "shell_list"}

func TestBuildChatOptionsDisallowsShell(t *testing.T) {
	c := &ChatAgent{}
	opts := c.buildChatOptions(chatOptsInput{
		agentKey:  "knowledge_author",
		sessionID: "conv-1",
		noShell:   true,
	})
	got := map[string]bool{}
	for _, n := range opts.DisallowedTools {
		got[n] = true
	}
	for _, want := range noShellBannedTools {
		if !got[want] {
			t.Errorf("no_shell agent: DisallowedTools missing %q (got %v)", want, opts.DisallowedTools)
		}
	}
}

func TestBuildChatOptionsKeepsShellForNormalAgent(t *testing.T) {
	c := &ChatAgent{}
	opts := c.buildChatOptions(chatOptsInput{
		agentKey:  "worker",
		sessionID: "conv-2",
		noShell:   false,
	})
	if len(opts.DisallowedTools) != 0 {
		t.Errorf("normal agent: DisallowedTools = %v, want empty", opts.DisallowedTools)
	}
}

// TestBuildChatOptionsKeepsWebSearch 守住「去 shell 不影响联网」：no_shell 的
// 知识包作者仍然要能 web_search，联网开关与 shell 门控必须彼此独立。
func TestBuildChatOptionsKeepsWebSearch(t *testing.T) {
	c := &ChatAgent{}
	opts := c.buildChatOptions(chatOptsInput{
		agentKey:  "knowledge_author",
		sessionID: "conv-3",
		webSearch: true,
		noShell:   true,
		ws:        WebSearchOpts{Enabled: true, Backend: "brave"},
	})
	if !opts.EnableWebSearch {
		t.Errorf("EnableWebSearch = false, want true (no_shell must not disable web search)")
	}
}

// noShellAllowedTools 是 norma 注册表里**不会拉起子进程**的工具白名单。
//
// 判据只有一条：这个工具的 Run 会不会执行命令 / 驱动交互式 shell。会，
// 就必须出现在 NoShellToolNames() 里；不会（纯文件与等待类），才允许留在
// no_shell agent 的工具集里。白名单是"显式列出"而不是"黑名单减法"，
// 因为新增工具时最危险的动作是"默认放行"。
var noShellAllowedTools = []string{
	"Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep",
	// sleep 是 norma 里的名字（小写）：一个可取消的等待，不起子进程。
	"sleep",
}

// TestNoShellToolNamesCoversNormaRegistry 是 no_shell 清单的安全网。
//
// agent.NoShellToolNames() 是手抄的（注释里也这么写），而 norma 的工具注册表
// 在别人的模块里：norma 升版加一个能执行命令的工具，server 装配期的剔除和
// 运行期的 DisallowedTools 会一起漏掉它，no_shell 的承诺当场破功，而且不会有
// 任何测试变红。这里把两边钉在一起：注册表（DefaultTools + ShellSessionTools）
// 里除了白名单，剩下的必须**恰好**等于 NoShellToolNames()。
func TestNoShellToolNamesCoversNormaRegistry(t *testing.T) {
	allowed := map[string]bool{}
	for _, name := range noShellAllowedTools {
		allowed[name] = true
	}

	registry := map[string]bool{}
	var order []string
	for _, tl := range actool.DefaultTools() {
		if !registry[tl.Name()] {
			order = append(order, tl.Name())
		}
		registry[tl.Name()] = true
	}
	for _, tl := range actool.ShellSessionTools() {
		if !registry[tl.Name()] {
			order = append(order, tl.Name())
		}
		registry[tl.Name()] = true
	}

	banned := map[string]bool{}
	for _, name := range NoShellToolNames() {
		banned[name] = true
		if !registry[name] {
			t.Errorf("NoShellToolNames() 里的 %q 已不在 norma 注册表里（工具改名或下线了？清单过期）", name)
		}
	}

	// 注册表里每一个"会执行命令"的工具都必须被禁。
	for _, name := range order {
		if allowed[name] || banned[name] {
			continue
		}
		t.Errorf("norma 工具 %q 不在 no_shell 白名单里，但也不在 NoShellToolNames() 里："+
			"no_shell 的 agent 会拿到一个能执行命令的工具", name)
	}
	// 反向：禁掉的名字必须是真的"会执行命令"的工具，不能被塞进白名单两头下注。
	for _, name := range noShellAllowedTools {
		if banned[name] {
			t.Errorf("%q 同时在白名单和 NoShellToolNames() 里，清单语义矛盾", name)
		}
	}
}

// TestNoShellBannedToolsMatchesProduction 守住本文件里的测试副本不再各说各话：
// noShellBannedTools 与 agent.NoShellToolNames() 必须完全一致，否则改了一边
// 的清单，断言还在拿旧清单自证清白。
func TestNoShellBannedToolsMatchesProduction(t *testing.T) {
	prod := NoShellToolNames()
	got := map[string]bool{}
	for _, name := range noShellBannedTools {
		got[name] = true
	}
	want := map[string]bool{}
	for _, name := range prod {
		want[name] = true
	}
	for name := range want {
		if !got[name] {
			t.Errorf("测试副本 noShellBannedTools 少了 %q（生产清单：%v）", name, prod)
		}
	}
	for name := range got {
		if !want[name] {
			t.Errorf("测试副本 noShellBannedTools 多了 %q（生产清单：%v）", name, prod)
		}
	}
}
