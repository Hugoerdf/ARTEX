package db

import (
	"sync"
	"testing"
)

func TestIntentIdentityDeterministicAndDigitSensitive(t *testing.T) {
	a := intentIdentity(7, "  Probe   Port 8080 on Host ", []int64{3, 1, 3})
	b := intentIdentity(7, "probe port 8080 on host", []int64{1, 3})
	if a != b {
		t.Fatal("same intent, different identity")
	}
	for _, other := range []string{
		intentIdentity(7, "probe port 8081 on host", []int64{1, 3}), // digit differs
		intentIdentity(7, "probe port 8080 on host", []int64{1}),    // anchors differ
		intentIdentity(8, "probe port 8080 on host", []int64{1, 3}), // exploration differs
		intentIdentity(7, "probe port 8080 on other", []int64{1, 3}),
	} {
		if other == a {
			t.Fatal("different intent merged into same identity")
		}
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
			ids[i], errs[i] = store.AddPlannerIntent(map[string]any{"summary": "Probe port 8080"}, 5, nil)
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
	other, err := store.AddPlannerIntent(map[string]any{"summary": "Probe port 8081"}, 5, nil)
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
