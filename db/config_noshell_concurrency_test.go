package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"sync"
	"testing"
)

// 本文件钉住「no_shell 与 MCP 绑定互斥」这条不变量的**并发**部分：
// 「给同一个 agent 绑 kind=mcp」与「给同一个 agent 开 no_shell」同时发生时，
// 两个写入口必须被**行锁**串行化 —— 恰好一个成功，最终状态不可能既是
// no_shell=true 又挂着 MCP 绑定。
//
// 为什么需要专门构造这个交错（而不是「两个 goroutine 一起跑」）：
// 两个写入口各自的前置检查都在各自的 UPDATE/INSERT 之前，而那之前是一次
// 普通读（读 no_shell / 读已有绑定）。没有行锁时，两个事务可以**同时**读到
// 对方还没提交的前置状态（no_shell 仍是 false、绑定表仍是空的），于是两边
// 都通过检查 —— 这正是「先绑 MCP、再开 no_shell」能留下一个仍能 exec 子进程
// 的 agent 的那个逃逸口。所以本用例是**构造**那个交错，而不是碰运气等它发生：
//
//	conn B1（blocker-agents）：LOCK TABLE agents IN SHARE ROW EXCLUSIVE MODE
//	    → 挡住「开 no_shell」那侧的 UPDATE agents（写侧要 ROW EXCLUSIVE，
//	      与 SHARE ROW EXCLUSIVE 冲突），但不挡读（读只要 ACCESS SHARE /
//	      ROW SHARE，与 SHARE ROW EXCLUSIVE 兼容）。
//	conn B2（blocker-vis）：LOCK TABLE agent_visibility IN SHARE ROW EXCLUSIVE MODE
//	    → 挡住「绑 MCP」那侧的 DELETE/INSERT，同样不挡读。
//
//	两个 goroutine 用 channel barrier 同时开跑：
//	  - 绑 MCP 侧：读 no_shell（此刻 false）→ 卡在 agent_visibility 的写锁上；
//	  - 开 no_shell 侧：读 MCP 绑定（此刻为空）→ 卡在 agents 的写锁上。
//	⇒ 两侧都读到了「对方还没写」的旧状态，正是无行锁时的逃逸前置条件。
//
//	观测两侧都停到各自的阻塞点之后，**按序**解锁：先放 agents（让「开
//	no_shell」侧先写），再放 agent_visibility（让「绑 MCP」侧后写）。
//	  - **有** FOR UPDATE 行锁：绑 MCP 侧先拿到 agents 行锁并提交，开 no_shell
//	    侧随后才拿到行锁、读到已有绑定 ⇒ 被拒 ⇒ 恰好一个成功。
//	  - **无** FOR UPDATE（把两处 FOR UPDATE 删掉的变异）：两侧互不阻塞 ⇒
//	    两边都成功 ⇒ 断言变红；最终状态同时是 no_shell=true 且有 MCP 绑定 ⇒
//	    逃逸口断言也变红。
//
// 同步手段：channel barrier（让两个 goroutine 同时进入）+ WaitGroup（等两边
// 结束），**没有任何 time.Sleep 参与排序**；等待「两侧都停到阻塞点」这段
// 等待是**服务端**的（一个 DO 块里轮询 pg_locks），Go 侧只发一条语句。
// 哪一侧先拿到行锁由 Postgres 决定，但「哪一侧先写」由本用例的解锁顺序
// 决定，所以结果是确定的、不依赖运气。

// fixdOpenNamed 开一个专用连接池：池里只有一个 backend，且 application_name
// 固定，便于测试在 pg_locks 里分辨「绑 MCP 侧」和「开 no_shell 侧」这两个
// backend 的等待状态。返回该 backend 的 pid。
func fixdOpenNamed(t *testing.T, dsn, name string) (*DB, int64) {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("parse dsn: %v", err)
	}
	q := u.Query()
	q.Set("application_name", name)
	u.RawQuery = q.Encode()
	sqlDB, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatalf("open %s: %v", name, err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	t.Cleanup(func() { sqlDB.Close() })
	d := &DB{DB: sqlDB}
	var pid int64
	if err := d.QueryRow(`SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatalf("读 %s 的 backend pid: %v", name, err)
	}
	return d, pid
}

// fixdHoldTableLock 在一条专用连接上持有目标表的 SHARE ROW EXCLUSIVE 锁：
// 挡写（ROW EXCLUSIVE）不挡读（ACCESS SHARE / ROW SHARE）。
// 返回的 release 释放锁并关连接，可重复调用。
func fixdHoldTableLock(t *testing.T, dsn, table string) func() {
	t.Helper()
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open blocker(%s): %v", table, err)
	}
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	conn, err := sqlDB.Conn(context.Background())
	if err != nil {
		sqlDB.Close()
		t.Fatalf("blocker(%s) 取连接: %v", table, err)
	}
	tx, err := conn.BeginTx(context.Background(), nil)
	if err != nil {
		conn.Close()
		sqlDB.Close()
		t.Fatalf("blocker(%s) 开事务: %v", table, err)
	}
	if _, err := tx.Exec(`LOCK TABLE ` + table + ` IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		tx.Rollback()
		conn.Close()
		sqlDB.Close()
		t.Fatalf("blocker(%s) 加锁: %v", table, err)
	}
	released := false
	release := func() {
		if released {
			return
		}
		released = true
		tx.Rollback()
		conn.Close()
		sqlDB.Close()
	}
	t.Cleanup(release)
	return release
}

// fixdWaitBothBlocked 等两个 backend 都停到各自的阻塞点（在 pg_locks 里表现为
// 未授予的锁），最多等 ~10 秒。等待发生在**服务端**（DO 块内轮询），
// Go 侧不做任何 sleep —— 这样「谁先谁后」完全由 Postgres 的锁决定。
func fixdWaitBothBlocked(t *testing.T, d *DB, pidA, pidB int64) {
	t.Helper()
	stmt := `
DO $$
DECLARE
    n int := 0;
BEGIN
    FOR i IN 1..5000 LOOP
        SELECT count(DISTINCT pid) INTO n
          FROM pg_locks
         WHERE NOT granted AND pid IN (` + fmt.Sprintf("%d, %d", pidA, pidB) + `);
        EXIT WHEN n >= 2;
        PERFORM pg_sleep(0.002);
    END LOOP;
    IF n < 2 THEN
        RAISE EXCEPTION '两个并发写入口没有都停到各自的阻塞点，等待中的 backend 数 = %', n;
    END IF;
END $$;`
	if _, err := d.Exec(stmt); err != nil {
		t.Fatalf("等待两侧进入阻塞点: %v", err)
	}
}

// TestNoShellMCPBindingConcurrentSerialization 是 D-3 的钉：并发场景下
// 「绑 kind=mcp」与「开 no_shell」必须被行锁串行化，恰好一个成功。
func TestNoShellMCPBindingConcurrentSerialization(t *testing.T) {
	d, ag, mid := noShellMCPFixture(t)
	dsn := testDSN(t)

	dBind, pidBind := fixdOpenNamed(t, dsn, "fixd_bind")
	dNoShell, pidNoShell := fixdOpenNamed(t, dsn, "fixd_noshell")

	const iterations = 25
	for i := 1; i <= iterations; i++ {
		// 每轮从干净状态开始。
		if _, err := d.Exec(`DELETE FROM agent_visibility WHERE agent_id=$1`, ag.ID); err != nil {
			t.Fatalf("第 %d 轮 清理可见性: %v", i, err)
		}
		if _, err := d.Exec(`UPDATE agents SET no_shell=false WHERE id=$1`, ag.ID); err != nil {
			t.Fatalf("第 %d 轮 复位 no_shell: %v", i, err)
		}

		// 两个 blocker：表级 SHARE ROW EXCLUSIVE 锁挡写不挡读。
		releaseAgents := fixdHoldTableLock(t, dsn, "agents")
		releaseVis := fixdHoldTableLock(t, dsn, "agent_visibility")

		// 两个并发写入口用 channel barrier 同时进入（不用 time.Sleep 排序）。
		start := make(chan struct{})
		var wg sync.WaitGroup
		var bindErr, noShellErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			bindErr = dBind.SetAgentVisibilityKind(ag.ID, "mcp", []int64{mid})
		}()
		go func() {
			defer wg.Done()
			<-start
			noShellErr = dNoShell.SetAgentNoShell(ag.Key, true)
		}()
		close(start)

		// 等两侧都停到各自的阻塞点：此时两侧都已读到「对方还没写」的旧状态。
		fixdWaitBothBlocked(t, d, pidBind, pidNoShell)

		// 按序解锁：先放「开 no_shell」侧的写，再放「绑 MCP」侧的写。
		releaseAgents()
		releaseVis()

		wg.Wait()

		// 断言一：恰好一个成功（互斥成立）。
		// 这一组断言用 t.Errorf 而不是 t.Fatalf：一条断言红掉时，后面的断言
		// 仍然要跑（否则「后面的断言能不能被打红」就没法验证了）。
		failed := false
		successes := 0
		if bindErr == nil {
			successes++
		}
		if noShellErr == nil {
			successes++
		}
		if successes != 1 {
			t.Errorf("第 %d 轮：「绑 kind=mcp」与「开 no_shell」并发必须恰好一个成功，实际 %d 个成功（bind err=%v, no_shell err=%v）",
				i, successes, bindErr, noShellErr)
			failed = true
		}
		// 断言二：失败的一方必须是因为「冲突」被拒，不是别的原因。
		if bindErr != nil && !errors.Is(bindErr, ErrNoShellMCPBinding) && !errors.Is(bindErr, ErrNoShellAgentHasMCPBindings) {
			t.Errorf("第 %d 轮：绑 MCP 侧失败原因不对: %v", i, bindErr)
			failed = true
		}
		if noShellErr != nil && !errors.Is(noShellErr, ErrNoShellMCPBinding) && !errors.Is(noShellErr, ErrNoShellAgentHasMCPBindings) {
			t.Errorf("第 %d 轮：开 no_shell 侧失败原因不对: %v", i, noShellErr)
			failed = true
		}

		// 断言三：最终状态不可能既是 no_shell=true 又有 MCP 绑定（逃逸口）。
		a, err := d.GetAgentByKey(ag.Key)
		if err != nil || a == nil {
			t.Fatalf("第 %d 轮 读 agent: %v", i, err)
		}
		ids, err := d.AgentVisible(ag.ID, "mcp")
		if err != nil {
			t.Fatalf("第 %d 轮 读 MCP 可见性: %v", i, err)
		}
		if a.NoShell && len(ids) > 0 {
			t.Errorf("第 %d 轮：最终状态既是 no_shell=true 又挂着 MCP 绑定 %v —— 并发逃逸口重现", i, ids)
			failed = true
		}
		// 断言四：胜方留下的状态与败方的拒绝一致（不是「都跑了但都没写」）。
		if bindErr == nil {
			if len(ids) != 1 || ids[0] != mid {
				t.Errorf("第 %d 轮：绑 MCP 侧成功但最终绑定 = %v, want [%d]", i, ids, mid)
				failed = true
			}
			if a.NoShell {
				t.Errorf("第 %d 轮：绑 MCP 侧成功后 no_shell 不该是 true", i)
				failed = true
			}
		} else {
			if len(ids) != 0 {
				t.Errorf("第 %d 轮：绑 MCP 侧被拒却仍然落了绑定 %v", i, ids)
				failed = true
			}
		}
		if noShellErr == nil {
			if !a.NoShell {
				t.Errorf("第 %d 轮：开 no_shell 侧成功但 flag 仍是 false", i)
				failed = true
			}
			if len(ids) != 0 {
				t.Errorf("第 %d 轮：开 no_shell 侧成功后仍挂着 MCP 绑定 %v", i, ids)
				failed = true
			}
		}
		// 一旦某轮红掉就不再往下跑（后面的轮次只会重复同样的失败）。
		if failed {
			break
		}
	}
}
