package db

import "testing"

// 漏洞知识包 Task 7：内置 knowledge_author agent 的种子旗标。
//
// knowledge_author 是「知识包作者」——联网检索产品漏洞与利用面信息，把结论写成
// 知识包草稿，但**不执行任何命令**（no_shell=true）。它必须同时满足：
//   - 建行即带 web_search=true / no_shell=true；
//   - 一次性补种只针对 key='knowledge_author'，不得误伤其它 agent；
//   - 重复 seedBuiltins() 幂等（不产生重复行、也不回写 flag）。

// TestKnowledgeAuthorSeedFlags 守住 knowledge_author 的种子旗标与角色。
func TestKnowledgeAuthorSeedFlags(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	a, err := d.GetAgentByKey("knowledge_author")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("knowledge_author agent was not seeded")
	}
	if !a.NoShell {
		t.Fatal("knowledge_author.no_shell = false, want true")
	}
	if !a.WebSearch {
		t.Fatal("knowledge_author.web_search = false, want true")
	}
	if a.Role != "assistant" {
		t.Fatalf("knowledge_author.role = %q, want assistant", a.Role)
	}
	if !a.Builtin {
		t.Fatal("knowledge_author.builtin = false, want true")
	}
}

// TestOtherAgentsHaveNoShellFalse 守住「一次性补种只命中 knowledge_author」：
// 其它内置 agent 的 no_shell 必须保持默认 false。
func TestOtherAgentsHaveNoShellFalse(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	for _, key := range []string{"worker", "auto", "pentest"} {
		a, err := d.GetAgentByKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if a == nil {
			t.Fatalf("agent %q was not seeded", key)
		}
		if a.NoShell {
			t.Fatalf("agent %q.no_shell = true, want false (一次性补种误伤了其它 agent)", key)
		}
	}
}

// TestKnowledgeAuthorSeedIsIdempotent 守住重复播种不产生重复行，也不回写 flag。
func TestKnowledgeAuthorSeedIsIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	if err := d.seedBuiltins(); err != nil {
		t.Fatalf("first seedBuiltins: %v", err)
	}
	// 手工关掉旗标，模拟用户在 UI 上的调整。
	if err := d.SetAgentNoShell("knowledge_author", false); err != nil {
		t.Fatal(err)
	}
	// 恢复默认旗标，别把后续用例（共享同一个库）的期望值搅乱。
	t.Cleanup(func() { _ = d.SetAgentNoShell("knowledge_author", true) })
	if err := d.seedBuiltins(); err != nil {
		t.Fatalf("second seedBuiltins: %v", err)
	}
	// 一次性补种（knowledge_author_flags_v1）已跑过，不能把用户的手工调整改回去。
	// 新鲜库上补种已在 TestKnowledgeAuthorSeedFlags 之前跑完（seedBuiltins 由 Open 触发）。

	var n int
	if err := d.QueryRow(`SELECT count(*) FROM agents WHERE key='knowledge_author'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("knowledge_author rows = %d, want 1", n)
	}
	// ON CONFLICT 分支只回写 name/description：用户手工关掉的 flag 不能被种子覆盖回去。
	a, err := d.GetAgentByKey("knowledge_author")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("knowledge_author agent disappeared after re-seed")
	}
	if a.NoShell {
		t.Fatal("knowledge_author.no_shell = true, want false (种子覆盖了用户的手工调整)")
	}
}
