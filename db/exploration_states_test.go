package db

import "testing"

// TestListByKindAndStates covers the state-filtered node enumeration the
// knowledge pack uses to find its own in-flight surface intents.
//
// Regression: the query is assembled by string concatenation and once missed
// the space between the table name and the WHERE clause
// ("exploration_nodes"+"WHERE" → "exploration_nodesWHERE"), which made every
// call fail with `syntax error at or near "="`. The knowledge scheduler then
// silently stopped creating any exploit-surface intent.
func TestListByKindAndStates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "按状态枚举节点")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	// Two open intents, one running intent, one done intent.
	for range 2 {
		if _, err := es.AddIntent(map[string]any{"summary": "open"}, 5, nil, "planner"); err != nil {
			t.Fatal(err)
		}
	}
	running, err := es.AddIntent(map[string]any{"summary": "running"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	done, err := es.AddIntent(map[string]any{"summary": "done"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentState(running, "running"); err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentState(done, "done"); err != nil {
		t.Fatal(err)
	}

	// open + running → 3 nodes, and the finished one must not be there.
	nodes, err := es.ListByKindAndStates(KindIntent, []string{"open", "running"}, 0)
	if err != nil {
		t.Fatalf("ListByKindAndStates: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("nodes = %d, want 3", len(nodes))
	}
	for _, n := range nodes {
		if n.State != "open" && n.State != "running" {
			t.Fatalf("node %d state = %q, want open|running", n.ID, n.State)
		}
		if n.ID == done {
			t.Fatalf("finished intent %d must not be returned", done)
		}
	}

	// A single state narrows the result.
	only, err := es.ListByKindAndStates(KindIntent, []string{"running"}, 0)
	if err != nil {
		t.Fatalf("ListByKindAndStates(running): %v", err)
	}
	if len(only) != 1 || only[0].ID != running {
		t.Fatalf("running nodes = %d, want 1 (id %d)", len(only), running)
	}

	// An unknown state matches nothing — and must not be a syntax error.
	none, err := es.ListByKindAndStates(KindIntent, []string{"no-such-state"}, 0)
	if err != nil {
		t.Fatalf("ListByKindAndStates(unknown): %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("unknown state returned %d nodes, want 0", len(none))
	}

	// An empty state list means "any state".
	all, err := es.ListByKindAndStates(KindIntent, nil, 0)
	if err != nil {
		t.Fatalf("ListByKindAndStates(any): %v", err)
	}
	if len(all) != 4 {
		t.Fatalf("any-state nodes = %d, want 4", len(all))
	}
}
