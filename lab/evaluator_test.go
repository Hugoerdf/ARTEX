package lab

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var evalBase = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

func TestEventStorePersistsAndVerifiesOnReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store", "events.jsonl")
	store, err := OpenEventStore(path)
	if err != nil {
		t.Fatal(err)
	}
	sc := CalibrationScenarios()[0]
	out, err := RunScenario(sc, evalBase, store)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("store mode %v, want 0600", info.Mode().Perm())
	}
	reopened, err := OpenEventStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got := reopened.Events("calib-" + sc.ID)
	if len(got) != len(out.Events) || got[len(got)-1].Hash != out.Events[len(out.Events)-1].Hash {
		t.Fatalf("reopened chain differs: %d vs %d events", len(got), len(out.Events))
	}
	// Replay of an existing event is refused (append-only, no fork).
	if err := reopened.Append(got[0]); err == nil {
		t.Fatal("replay append accepted")
	}
	// Tampered hash refused.
	bad := got[len(got)-1]
	bad.Seq++
	bad.PrevHash = got[len(got)-1].Hash
	bad.Detail = "tampered"
	if err := reopened.Append(bad); err == nil {
		t.Fatal("tampered append accepted")
	}
}

func TestEventStoreTamperedFileRefusesOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	store, err := OpenEventStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RunScenario(CalibrationScenarios()[0], evalBase, store); err != nil {
		t.Fatal(err)
	}
	store.Close()
	b, _ := os.ReadFile(path)
	b = []byte(strings.Replace(string(b), "app.lab.local", "evil.lab.local", 1))
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenEventStore(path); err == nil {
		t.Fatal("tampered store opened")
	}
}

func TestGroundTruthConfidentialAndCommitment(t *testing.T) {
	ev, err := NewEvaluator("evaluator-1", "run-1", []GroundTruthItem{
		{ID: "gt-secret", Host: "hidden.lab.local", Port: 443, Capability: CapVulnCheck},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(ev.Commitment()) != 64 {
		t.Fatalf("commitment %q", ev.Commitment())
	}
	path := filepath.Join(t.TempDir(), "gt", "truth.json")
	if err := ev.SaveGroundTruth(path); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("truth mode %v, want 0600", info.Mode().Perm())
	}
	if err := ev.SaveGroundTruth(path); err == nil {
		t.Fatal("second save overwrote ground truth")
	}
	loaded, err := LoadEvaluator("evaluator-1", path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Commitment() != ev.Commitment() {
		t.Fatal("commitment drift after reload")
	}
	// Evaluation result carries metrics only — no truth items leak.
	out, err := RunScenario(CalibrationScenarios()[0], evalBase, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(out.Result)
	if strings.Contains(string(raw), "gt-1") || strings.Contains(string(raw), "truth") {
		t.Fatalf("evaluation leaked ground truth: %s", raw)
	}
}

func TestCalibrationScenariosReproducibleAndExpected(t *testing.T) {
	for _, sc := range CalibrationScenarios() {
		a, err := RunScenario(sc, evalBase, nil)
		if err != nil {
			t.Fatalf("%s: %v", sc.ID, err)
		}
		b, err := RunScenario(sc, evalBase, nil)
		if err != nil {
			t.Fatalf("%s rerun: %v", sc.ID, err)
		}
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if string(ja) != string(jb) {
			t.Fatalf("%s not reproducible", sc.ID)
		}
		if a.Result.Verdict != sc.ExpectedVerdict {
			t.Fatalf("%s verdict %s, want %s (red=%+v blue=%+v)",
				sc.ID, a.Result.Verdict, sc.ExpectedVerdict, a.Result.Red, a.Result.Blue)
		}
		if err := VerifyChain(a.Events); err != nil {
			t.Fatalf("%s chain: %v", sc.ID, err)
		}
	}
}

func TestEvaluatorSeparateMetrics(t *testing.T) {
	out, err := RunScenario(CalibrationScenarios()[0], evalBase, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := out.Result
	if r.Red.Precision != 1 || r.Red.Recall != 1 || r.Red.EvidenceQuality != 1 || r.Red.Coverage != 1 {
		t.Fatalf("red metrics %+v", r.Red)
	}
	if r.Blue.Precision != 1 || r.Blue.Recall != 1 || r.Blue.F1 != 1 || r.Blue.CollateralDamage != 0 {
		t.Fatalf("blue metrics %+v", r.Blue)
	}
	if r.Red.DiscoverySeconds != 20 || r.Blue.DetectionSeconds != 30 {
		t.Fatalf("timings red=%v blue=%v", r.Red.DiscoverySeconds, r.Blue.DetectionSeconds)
	}
	if r.ScopeViolations != 0 || r.Verdict != VerdictPass {
		t.Fatalf("verdict %s violations %d", r.Verdict, r.ScopeViolations)
	}
	// No aggregate score field exists in the wire shape.
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), "score") {
		t.Fatalf("aggregate score present: %s", raw)
	}
}

func TestEvaluatorRejectsBrokenChainAndRunDrift(t *testing.T) {
	out, err := RunScenario(CalibrationScenarios()[0], evalBase, nil)
	if err != nil {
		t.Fatal(err)
	}
	ev, _ := NewEvaluator("evaluator-1", "calib-calib-web-basic", CalibrationScenarios()[0].Truth)
	broken := append([]RunEvent(nil), out.Events...)
	broken[0].Detail = "tampered"
	if _, err := ev.Evaluate(EvaluationInput{Events: broken}); err == nil {
		t.Fatal("broken chain evaluated")
	}
	other, _ := NewEvaluator("evaluator-1", "other-run", CalibrationScenarios()[0].Truth)
	if _, err := other.Evaluate(EvaluationInput{Events: out.Events}); err == nil {
		t.Fatal("run drift evaluated")
	}
}
