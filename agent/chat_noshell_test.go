package agent

import "testing"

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
