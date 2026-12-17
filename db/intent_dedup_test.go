package db

import (
	"encoding/json"
	"sync"
	"testing"
)

func mustIdentity(t *testing.T, expID int64, payload map[string]any, priority int, anchors []int64, origin string) string {
	t.Helper()
	id, err := intentIdentity(expID, payload, priority, anchors, origin)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestIntentIdentityDeterministicAndDigitSensitive(t *testing.T) {
	a := mustIdentity(t, 7, map[string]any{"summary": "  Probe   Port 8080 on Host "}, 5, []int64{3, 1, 3}, "planner")
	b := mustIdentity(t, 7, map[string]any{"summary": "probe port 8080 on host"}, 5, []int64{1, 3}, "planner")
	if a != b {
		t.Fatal("same intent, different identity")
	}
	for _, other := range []string{
		mustIdentity(t, 7, map[string]any{"summary": "probe port 8081 on host"}, 5, []int64{1, 3}, "planner"), // digit differs
		mustIdentity(t, 7, map[string]any{"summary": "probe port 8080 on host"}, 5, []int64{1}, "planner"),    // anchors differ
		mustIdentity(t, 8, map[string]any{"summary": "probe port 8080 on host"}, 5, []int64{1, 3}, "planner"), // exploration differs
		mustIdentity(t, 7, map[string]any{"summary": "probe port 8080 on other"}, 5, []int64{1, 3}, "planner"),
	} {
		if other == a {
			t.Fatal("different intent merged into same identity")
		}
	}
}

// Every field that changes meaning or execution is part of the identity:
// a re-plan differing in any of them is a different intent, never silently
// collapsed into the first row (delivery E1).
func TestIntentIdentitySemanticFields(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{
			"summary":         "probe the login flow",
			"parent_ids":      []int64{11, 12},
			"not_before":      "2027-01-01T00:00:00Z",
			"not_before_unix": int64(1798761600),
			"gains":           []json.RawMessage{json.RawMessage(`{"verb":"read","object":"session"}`), json.RawMessage(`42`)},
			"consumes":        []json.RawMessage{json.RawMessage(`7`)},
			"wait_for_lease":  true,
		}
	}
	want := mustIdentity(t, 7, base(), 5, []int64{1}, "planner")

	// Canonical equivalents must keep the identity: declaration order,
	// repeats, JSONB read-back forms, equivalent schedule spelling, and
	// derived shadow warnings coming or going.
	equiv := base()
	equiv["parent_ids"] = []any{json.Number("12"), json.Number("11"), json.Number("11")}
	equiv["gains"] = []any{json.Number("42"), map[string]any{"object": "session", "verb": "read"}}
	equiv["capability_shadow_warning"] = "derived, not a decision"
	delete(equiv, "not_before_unix")
	equiv["not_before"] = "2027-01-01T01:00:00+01:00" // same instant
	if got := mustIdentity(t, 7, equiv, 5, []int64{1}, "planner"); got != want {
		t.Fatal("canonically identical intent, different identity")
	}

	mutate := map[string]func(map[string]any){
		"not_before differs": func(p map[string]any) {
			p["not_before"] = "2027-01-02T00:00:00Z"
			p["not_before_unix"] = int64(1798848000)
		},
		"not_before dropped":  func(p map[string]any) { delete(p, "not_before"); delete(p, "not_before_unix") },
		"wait_for_lease off":  func(p map[string]any) { delete(p, "wait_for_lease") },
		"gains differ":        func(p map[string]any) { p["gains"] = []json.RawMessage{json.RawMessage(`43`)} },
		"gains dropped":       func(p map[string]any) { delete(p, "gains") },
		"consumes differ":     func(p map[string]any) { p["consumes"] = []json.RawMessage{json.RawMessage(`8`)} },
		"parents differ":      func(p map[string]any) { p["parent_ids"] = []int64{11, 13} },
		"parents dropped":     func(p map[string]any) { delete(p, "parent_ids") },
		"unknown field added": func(p map[string]any) { p["future_field"] = "x" },
	}
	for name, fn := range mutate {
		p := base()
		fn(p)
		if got := mustIdentity(t, 7, p, 5, []int64{1}, "planner"); got == want {
			t.Errorf("%s: merged into same identity", name)
		}
	}
	// Priority rule: different priority is a different intent (no silent
	// mutation, no silent loss). Origin likewise.
	if got := mustIdentity(t, 7, base(), 9, []int64{1}, "planner"); got == want {
		t.Error("priority differs: merged into same identity")
	}
	if got := mustIdentity(t, 7, base(), 5, []int64{1}, "operator"); got == want {
		t.Error("origin differs: merged into same identity")
	}
}

// Concurrent planner rounds submitting the same intent create exactly one
// row; a different intent is never eliminated, and plain AddIntent repeats
// (outside the planner tool path) stay distinct rows. Needs PostgreSQL.
func TestAddPlannerIntentDedupConcurrent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("dedup", "concurrent")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)

	const n = 16
	ids := make([]int64, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ids[i], errs[i] = store.AddPlannerIntent(map[string]any{"summary": "Probe port 8080"}, 5, nil, nil)
		}()
	}
	wg.Wait()
	for i := range n {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if ids[i] != ids[0] {
			t.Fatalf("duplicate intent created: %d vs %d", ids[i], ids[0])
		}
	}
	other, err := store.AddPlannerIntent(map[string]any{"summary": "Probe port 8081"}, 5, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if other == ids[0] {
		t.Fatal("different intent was deduplicated away")
	}
	// Dedup is scoped to the planner tool path: direct AddIntent repeats of
	// the same summary are legitimate distinct intents (paging, delayed
	// observations, claim fixtures) and must not collapse.
	seen := map[int64]bool{ids[0]: true, other: true}
	for range 3 {
		id, err := store.AddIntent(map[string]any{"summary": "Probe port 8080"}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if seen[id] {
			t.Fatalf("plain AddIntent repeat collapsed into intent %d", id)
		}
		seen[id] = true
	}
	// Concurrent claims: exactly one owner wins the lease.
	tokens := make([]string, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tokens[i], errs[i] = store.ClaimIntentToken(ids[0], "work")
		}()
	}
	wg.Wait()
	wins := 0
	for i := range n {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if tokens[i] != "" {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("claim winners = %d, want exactly 1", wins)
	}
}

// Same summary, different Planner decisions: each submission is its own
// intent; an identical retry dedups and unions any missing provenance edge;
// a nonexistent parent fails the whole submission. Needs PostgreSQL.
func TestAddPlannerIntentSemanticSeparation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("dedup", "semantic")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)

	factA, err := store.AddNode(KindFact, map[string]any{"summary": "fact A"}, 0, "confirmed", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	factB, err := store.AddNode(KindFact, map[string]any{"summary": "fact B"}, 0, "confirmed", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	base := func() map[string]any { return map[string]any{"summary": "probe the login flow"} }
	first, err := store.AddPlannerIntent(base(), 5, nil, []int64{factA})
	if err != nil {
		t.Fatal(err)
	}
	// Identical retry dedups to the same row.
	again, err := store.AddPlannerIntent(base(), 5, nil, []int64{factA})
	if err != nil {
		t.Fatal(err)
	}
	if again != first {
		t.Fatalf("identical retry created %d, want dedup to %d", again, first)
	}
	// Provenance union on a dedup hit: drop the edge, retry, it returns.
	if _, err := d.Exec(`DELETE FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND dst_id=$3`, expID, factA, first); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddPlannerIntent(base(), 5, nil, []int64{factA}); err != nil {
		t.Fatal(err)
	}
	var edges int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel='derived_from' AND dst_id=$3`, expID, factA, first).Scan(&edges); err != nil {
		t.Fatal(err)
	}
	if edges != 1 {
		t.Fatalf("provenance edge not unioned back: %d edges", edges)
	}

	distinct := map[string]func() (int64, error){
		"different parents": func() (int64, error) {
			return store.AddPlannerIntent(base(), 5, nil, []int64{factB})
		},
		"different priority": func() (int64, error) {
			return store.AddPlannerIntent(base(), 9, nil, []int64{factA})
		},
		"different not_before": func() (int64, error) {
			p := base()
			p["not_before"] = "2027-01-01T00:00:00Z"
			return store.AddPlannerIntent(p, 5, nil, []int64{factA})
		},
		"different wait_for_lease": func() (int64, error) {
			p := base()
			p["wait_for_lease"] = true
			return store.AddPlannerIntent(p, 5, nil, []int64{factA})
		},
		"different gains": func() (int64, error) {
			p := base()
			p["gains"] = []json.RawMessage{json.RawMessage(`{"verb":"read","object":"session"}`)}
			return store.AddPlannerIntent(p, 5, nil, []int64{factA})
		},
		"different consumes": func() (int64, error) {
			p := base()
			p["consumes"] = []json.RawMessage{json.RawMessage(`7`)}
			return store.AddPlannerIntent(p, 5, nil, []int64{factA})
		},
	}
	seen := map[int64]string{first: "first"}
	for name, submit := range distinct {
		id, err := submit()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if prev, dup := seen[id]; dup {
			t.Fatalf("%s collapsed into %s (intent %d)", name, prev, id)
		}
		seen[id] = name
	}

	// A parent that does not exist fails the submission atomically: no
	// orphan intent row is left behind.
	var before int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, expID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddPlannerIntent(map[string]any{"summary": "orphan direction"}, 5, nil, []int64{1 << 62}); err == nil {
		t.Fatal("nonexistent parent accepted")
	}
	var after int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, expID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("failed submission left rows behind: %d -> %d intents", before, after)
	}
}
