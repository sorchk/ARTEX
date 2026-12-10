package db

import (
	"bytes"
	"database/sql"
	"fmt"
	"log"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// 漏洞知识包 Task 7：内置 knowledge_author agent 的种子旗标。
//
// knowledge_author 是「知识包作者」——联网检索产品漏洞与利用面信息，把结论写成
// 知识包草稿，但**不执行任何命令**（no_shell=true）。它必须同时满足：
//   - 建行即带 web_search=true / no_shell=true；
//   - 一次性补种只针对 key='knowledge_author'，不得误伤其它 agent；
//   - 重复 seedBuiltins() 幂等（不产生重复行、也不回写 flag）；
//   - 老库（升级前已存在 knowledge_author 行）升级后旗标必须被补齐。

// sharedTestDB 让本包的用例共用**一条** *DB 连接：每例各 Open() 一条连接会在
// 整包并行时逼近 PostgreSQL 的 max_connections（曾出现
// `FATAL: sorry, too many clients already`）。连接在进程退出时由 PG 侧回收。
var sharedTestDB = sync.OnceValues(func() (*DB, error) {
	dsn, _, err := DSN()
	if err != nil {
		return nil, err
	}
	return Open(dsn)
})

// sharedDB 返回本包共用的 *DB；PG 不可用时跳过用例。
func sharedDB(t *testing.T) *DB {
	t.Helper()
	d, err := sharedTestDB()
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	return d
}

// TestKnowledgeAuthorSeedFlags 守住 knowledge_author 的种子旗标与角色。
func TestKnowledgeAuthorSeedFlags(t *testing.T) {
	d := sharedDB(t)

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
	d := sharedDB(t)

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
	d := sharedDB(t)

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

// TestKnowledgeAuthorSeedDefaults 锚住**种子条目本身**的旗标（不依赖 DB）。
//
// 种子里的 noShell/webSearch 是「新建行」的真值源；一次性补种块（下面
// TestKnowledgeAuthorFlagsOnOldDBUpgrade 覆盖）在新库上会把它再置一次 true，
// 于是把种子的 noShell 改成 false 时，DB 层面的用例仍然全绿——两个真值源漂移
// 就此埋下。这里直接断言 builtinAgents 变量，钉住种子这一侧。
func TestKnowledgeAuthorSeedDefaults(t *testing.T) {
	for _, a := range builtinAgents {
		if a.key != "knowledge_author" {
			continue
		}
		if !a.noShell {
			t.Fatal("builtinAgents[knowledge_author].noShell = false, want true")
		}
		if !a.webSearch {
			t.Fatal("builtinAgents[knowledge_author].webSearch = false, want true")
		}
		return
	}
	t.Fatal("knowledge_author is missing from builtinAgents")
}

// ---------- I-2：老库升级时的一次性补种 ----------

// preTask7Schema 还原 Task 7 之前的 schema：当前 schema.sql 相对父版本
// （662235e^）只多了 no_shell 的一列定义 + 一条加列迁移（见 662235e 的 diff），
// 把这两处去掉就得到「老库」的样子：agents 表没有 no_shell 列。
func preTask7Schema(t *testing.T) string {
	t.Helper()
	const colLine = "    no_shell          BOOLEAN NOT NULL DEFAULT false,\n"
	const alterBlock = "-- no_shell:该 agent 不执行任何命令(只读/写作型 agent,如知识包作者)。\n" +
		"-- 加列迁移(已发版,旧库升级补列;新库 CREATE 已含)。默认值 false=旧 agent 行为不变。\n" +
		"ALTER TABLE agents ADD COLUMN IF NOT EXISTS no_shell BOOLEAN NOT NULL DEFAULT false;\n"
	s := schemaSQL
	if !strings.Contains(s, colLine) {
		t.Fatalf("schema.sql no longer contains the expected no_shell column definition")
	}
	if !strings.Contains(s, alterBlock) {
		t.Fatalf("schema.sql no longer contains the expected no_shell migration block")
	}
	s = strings.Replace(s, colLine, "", 1)
	s = strings.Replace(s, alterBlock, "", 1)
	if strings.Contains(s, "no_shell") {
		t.Fatal("the reconstructed old schema still mentions no_shell")
	}
	return s
}

// TestKnowledgeAuthorFlagsOnOldDBUpgrade 守住一次性补种块（knowledge_author_flags_v1）。
//
// 一次性补种是**唯一**保证「老库里已存在 knowledge_author 行、但旗标是 false 的
// 库，升级后被补成 true」的代码：种子 INSERT 只在建行时写 flag，ON CONFLICT
// 刻意不回写 flag。这段逻辑被误删 ⇒ 老库升级后 knowledge_author 静默地既无
// no_shell 也无 web_search，安全旗标失效且没有任何报错。
func TestKnowledgeAuthorFlagsOnOldDBUpgrade(t *testing.T) {
	baseDSN, _, err := DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	u, err := url.Parse(baseDSN)
	if err != nil || u.Scheme == "" {
		t.Skipf("ARTEX_PG_DSN is not a postgres URL (%q) — skipping old-DB upgrade test", baseDSN)
	}
	dbName := fmt.Sprintf("artex_ka_upgrade_%d", time.Now().UnixNano())
	u.Path = "/" + dbName
	oldDSN := u.String()

	admin := *u
	admin.Path = "/postgres"
	adminDSN := admin.String()

	// 建库 + 灌「Task 7 之前」的 schema。
	if err := ensureDatabase(oldDSN); err != nil {
		t.Fatalf("ensureDatabase: %v", err)
	}
	t.Cleanup(func() {
		conn, err := sql.Open("pgx", adminDSN)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Exec(`DROP DATABASE IF EXISTS "` + dbName + `" WITH (FORCE)`)
	})

	oldSchema := preTask7Schema(t)
	conn, err := sql.Open("pgx", oldDSN)
	if err != nil {
		t.Fatalf("connect to the old DB: %v", err)
	}
	if _, err := conn.Exec(oldSchema); err != nil {
		conn.Close()
		t.Fatalf("apply the pre-Task-7 schema: %v", err)
	}
	// 预置一行 knowledge_author：老库里没有 no_shell 列，web_search 也是 false。
	if _, err := conn.Exec(`
INSERT INTO agents(key, name, description, role, builtin, enabled, web_search)
VALUES ('knowledge_author', '知识包作者', '老库里的旧行', 'assistant', true, true, false)`); err != nil {
		conn.Close()
		t.Fatalf("seed the pre-existing knowledge_author row: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close the old-DB connection: %v", err)
	}

	// 升级：跑新版本的建库/迁移 + seedBuiltins()。
	d, err := Open(oldDSN)
	if err != nil {
		t.Fatalf("upgrade open: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	// 断言 1：no_shell 列被补上。
	var hasCol bool
	if err := d.QueryRow(`
SELECT EXISTS(SELECT 1 FROM information_schema.columns
               WHERE table_name='agents' AND column_name='no_shell')`).Scan(&hasCol); err != nil {
		t.Fatal(err)
	}
	if !hasCol {
		t.Fatal("agents.no_shell column was not added by the upgrade")
	}

	// 断言 2：老行的两个旗标都被补成 true。
	a, err := d.GetAgentByKey("knowledge_author")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("knowledge_author disappeared after the upgrade")
	}
	if !a.NoShell {
		t.Fatal("knowledge_author.no_shell = false, want true (老库升级后的一次性补种没生效)")
	}
	if !a.WebSearch {
		t.Fatal("knowledge_author.web_search = false, want true (老库升级后的一次性补种没生效)")
	}
	if !a.Builtin {
		t.Fatal("knowledge_author.builtin = false, want true")
	}
	if a.Role != "assistant" {
		t.Fatalf("knowledge_author.role = %q, want assistant", a.Role)
	}

	// 断言 3：一次性补种只命中 knowledge_author，其它 agent 的 no_shell 保持 false。
	for _, key := range []string{"worker", "auto", "pentest"} {
		other, err := d.GetAgentByKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if other == nil {
			t.Fatalf("agent %q was not seeded", key)
		}
		if other.NoShell {
			t.Fatalf("agent %q.no_shell = true, want false (一次性补种误伤了其它 agent)", key)
		}
	}

	// 断言 4：一次性旗标写进了 settings。
	v, ok, err := d.GetSetting("knowledge_author_flags_v1")
	if err != nil {
		t.Fatal(err)
	}
	if !ok || v != "true" {
		t.Fatalf("settings.knowledge_author_flags_v1 = %q (ok=%v), want \"true\"", v, ok)
	}

	// 断言 5：二次启动不重复触发 —— 手工把旗标关掉后再跑一次 seedBuiltins()，
	// 补种块必须被旗标跳过，不能覆盖用户的手工调整。
	if err := d.SetAgentNoShell("knowledge_author", false); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltins(); err != nil {
		t.Fatalf("second seedBuiltins: %v", err)
	}
	a, err = d.GetAgentByKey("knowledge_author")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("knowledge_author disappeared after the second seedBuiltins")
	}
	if a.NoShell {
		t.Fatal("knowledge_author.no_shell = true, want false (二次启动重复触发了补种块)")
	}
}

// TestSeedKnowledgeAuthorNoShellSkippedWhenMCPBound 守住第三条能把 no_shell 置
// true 的路径：db.seedBuiltins 里的一次性补种。
//
// 补种块以前是裸 `UPDATE agents SET no_shell=true`，绕过了 db.SetAgentNoShell
// 的反方向门禁（ErrNoShellAgentHasMCPBindings）。升级场景里「用户早就给
// knowledge_author 绑了 MCP」完全可能，于是那次升级又是一次逃逸口。现在补种
// 走 SetAgentNoShell：撞门禁时只记 WARN、**不**写一次性旗标（下次启动再试），
// 不能既留下逃逸口又把种子标记成已完成。
func TestSeedKnowledgeAuthorNoShellSkippedWhenMCPBound(t *testing.T) {
	d := sharedDB(t)

	// 前置：先解绑（可能残留），把 no_shell 关掉才能绑 MCP。
	if err := d.SetAgentVisibilityKind(mustAgentID(t, d, "knowledge_author"), "mcp", nil); err != nil {
		t.Fatalf("clear mcp bindings: %v", err)
	}
	if err := d.SetAgentNoShell("knowledge_author", false); err != nil {
		t.Fatalf("clear no_shell: %v", err)
	}
	// 无论用例怎么走，最后都把共享库还原成「knowledge_author 是 no_shell、
	// 补种旗标已完成」。顺序受门禁约束：先解绑 → 再开 no_shell → 再落旗标。
	t.Cleanup(func() {
		_ = d.SetAgentVisibilityKind(mustAgentID(t, d, "knowledge_author"), "mcp", nil)
		_ = d.SetAgentNoShell("knowledge_author", true)
		_ = d.SetSetting("knowledge_author_flags_v1", "true")
	})

	mid, err := d.SaveMCP(&MCPServer{
		Name: "seed_noshell_mcp", Transport: "stdio", Command: "npx",
		Args: []byte(`["server-everything"]`), Env: []byte(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("create mcp server: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteMCP(mid) })

	kaID := mustAgentID(t, d, "knowledge_author")
	if err := d.ToggleVisibility(kaID, "mcp", mid, true); err != nil {
		t.Fatalf("bind mcp to knowledge_author: %v", err)
	}

	// 让一次性补种块重新具备触发条件。
	if _, err := d.Exec(`DELETE FROM settings WHERE key='knowledge_author_flags_v1'`); err != nil {
		t.Fatalf("reset seed flag: %v", err)
	}

	var logs bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	if err := d.seedBuiltins(); err != nil {
		t.Fatalf("绑着 MCP 时补种不该整体失败（只该跳过 no_shell）: %v", err)
	}

	// 断言 1：门禁生效 —— no_shell 没被打开。
	a, err := d.GetAgentByKey("knowledge_author")
	if err != nil {
		t.Fatal(err)
	}
	if a == nil {
		t.Fatal("knowledge_author disappeared after seedBuiltins")
	}
	if a.NoShell {
		t.Fatal("knowledge_author.no_shell = true, want false（补种绕过了 MCP 门禁）")
	}
	// 断言 2：一次性旗标**没有**被写成已完成 —— 下次启动要再试一次。
	if v, ok, err := d.GetSetting("knowledge_author_flags_v1"); err != nil {
		t.Fatal(err)
	} else if ok && v == "true" {
		t.Fatal("补种被门禁挡住却把 knowledge_author_flags_v1 标记成 true（逃逸口被永久化了）")
	}
	// 断言 3：留下痕迹，说明为什么没打开。
	if out := logs.String(); !strings.Contains(out, "WARN [seed]") || !strings.Contains(out, "MCP") {
		t.Fatalf("跳过一次 no_shell 补种却没有任何 WARN 痕迹: %q", out)
	}
	// 断言 4：web_search 的补种不受影响（旧实现一个 UPDATE 同时写两列，现在拆开了）。
	if !a.WebSearch {
		t.Fatal("knowledge_author.web_search = false, want true（no_shell 被挡不该连带丢掉 web_search 补种）")
	}
}

// mustAgentID 取 builtin agent 的 id（补种用例里反复要按 id 绑定/解绑）。
func mustAgentID(t *testing.T, d *DB, key string) int64 {
	t.Helper()
	a, err := d.GetAgentByKey(key)
	if err != nil || a == nil {
		t.Fatalf("GetAgentByKey(%q): %v", key, err)
	}
	return a.ID
}
