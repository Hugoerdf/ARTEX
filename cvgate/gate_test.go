package cvgate

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testCommit = "9249f7039249f7039249f7039249f7039249f703"

// fullBundle builds a bundle whose every criterion carries valid evidence
// backed by real log files in dir. Mutations in tests then break one rule
// at a time.
func fullBundle(t *testing.T, dir string) *Bundle {
	t.Helper()
	b := &Bundle{SchemaVersion: 1, Commit: testCommit, GeneratedAt: "2026-12-21T00:00:00Z"}
	for _, crit := range Criteria {
		claim := CriterionClaim{ID: crit.ID, Status: "pass"}
		kinds := crit.Required
		if kinds == nil {
			kinds = crit.Alternatives[0]
		}
		for _, kind := range kinds {
			logName := kind + ".log"
			content := "ok " + kind + "\n"
			if marker, ok := requiredMarkers[kind]; ok {
				content += marker + "\n"
			}
			if err := os.WriteFile(filepath.Join(dir, logName), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256([]byte(content))
			claim.Evidence = append(claim.Evidence, Evidence{
				Kind: kind, SHA: testCommit, Result: "pass",
				Command: "run " + kind, Log: logName,
				LogSHA256: hex.EncodeToString(sum[:]), FinishedAt: "2026-12-21T00:00:00Z",
			})
		}
		b.Criteria = append(b.Criteria, claim)
	}
	return b
}

func result(t *testing.T, rep Report, id string) Result {
	t.Helper()
	for _, r := range rep.Results {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("sem resultado para %s", id)
	return Result{}
}

func TestFullEvidencePasses(t *testing.T) {
	dir := t.TempDir()
	rep := Evaluate(fullBundle(t, dir), dir, testCommit, true)
	if !rep.Pass {
		t.Fatalf("esperado PASS, obtido:\n%s", rep.Markdown())
	}
	if len(rep.Results) != 12 {
		t.Fatalf("esperados 12 critérios, obtidos %d", len(rep.Results))
	}
}

func TestTemplateFails(t *testing.T) {
	dir := t.TempDir()
	b := Template(testCommit)
	rep := Evaluate(&b, dir, testCommit, true)
	if rep.Pass {
		t.Fatal("template sem evidência não pode passar")
	}
	for _, r := range rep.Results {
		if r.Pass {
			t.Fatalf("%s passou sem evidência", r.ID)
		}
	}
}

func TestSkipIsNotPass(t *testing.T) {
	dir := t.TempDir()
	b := fullBundle(t, dir)
	b.Criteria[3].Evidence[0].Skipped = true // CVG-04 docker-dns-egress
	rep := Evaluate(b, dir, testCommit, true)
	if rep.Pass || result(t, rep, "CVG-04").Pass {
		t.Fatal("evidência skipped passou")
	}
}

func TestSkipLineInLogIsNotPass(t *testing.T) {
	dir := t.TempDir()
	b := fullBundle(t, dir)
	ev := &b.Criteria[1].Evidence[0] // CVG-02 ci-go
	content := "--- SKIP: TestReal (0.00s)\n"
	if err := os.WriteFile(filepath.Join(dir, ev.Log), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	ev.LogSHA256 = hex.EncodeToString(sum[:])
	rep := Evaluate(b, dir, testCommit, true)
	if result(t, rep, "CVG-02").Pass {
		t.Fatal("log com SKIP passou")
	}
}

func TestWrongSHAFails(t *testing.T) {
	dir := t.TempDir()
	b := fullBundle(t, dir)
	b.Criteria[2].Evidence[0].SHA = strings.Repeat("a", 40)
	rep := Evaluate(b, dir, testCommit, true)
	if result(t, rep, "CVG-03").Pass {
		t.Fatal("evidência de outro SHA passou")
	}
}

func TestMissingKindAndMarkerFail(t *testing.T) {
	dir := t.TempDir()
	b := fullBundle(t, dir)
	// CVG-05 sem browser-negatives (negativos G2 pendentes)
	b.Criteria[4].Evidence = b.Criteria[4].Evidence[:1]
	rep := Evaluate(b, dir, testCommit, true)
	if result(t, rep, "CVG-05").Pass {
		t.Fatal("CVG-05 passou sem negativos do browser")
	}
	// marcador do Chromium removido do log (hash recalculado)
	dir2 := t.TempDir()
	b2 := fullBundle(t, dir2)
	ev := &b2.Criteria[4].Evidence[0]
	content := "ok sem marcador\n"
	if err := os.WriteFile(filepath.Join(dir2, ev.Log), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	ev.LogSHA256 = hex.EncodeToString(sum[:])
	if result(t, Evaluate(b2, dir2, testCommit, true), "CVG-05").Pass {
		t.Fatal("CVG-05 passou sem marcador ARTEX_E2E_REAL_CHROMIUM=PASS")
	}
}

func TestHashMismatchAndLogEscapeFail(t *testing.T) {
	dir := t.TempDir()
	b := fullBundle(t, dir)
	b.Criteria[0].Evidence[0].LogSHA256 = strings.Repeat("0", 64)
	if result(t, Evaluate(b, dir, testCommit, true), "CVG-01").Pass {
		t.Fatal("hash adulterado passou")
	}
	b2 := fullBundle(t, dir)
	b2.Criteria[0].Evidence[0].Log = "../fora.log"
	if result(t, Evaluate(b2, dir, testCommit, true), "CVG-01").Pass {
		t.Fatal("log fora do bundle passou")
	}
}

func TestRepoUnverifiedDirtyOrWrongHeadFailsCVG01(t *testing.T) {
	dir := t.TempDir()
	b := fullBundle(t, dir)
	if result(t, Evaluate(b, dir, "", false), "CVG-01").Pass {
		t.Fatal("repo não verificado passou")
	}
	if result(t, Evaluate(b, dir, testCommit, false), "CVG-01").Pass {
		t.Fatal("árvore suja passou")
	}
	if result(t, Evaluate(b, dir, strings.Repeat("b", 40), true), "CVG-01").Pass {
		t.Fatal("HEAD diferente passou")
	}
}

func TestOpenP0P1BlockGate(t *testing.T) {
	dir := t.TempDir()
	b := fullBundle(t, dir)
	b.Findings.P1Open = 1
	if Evaluate(b, dir, testCommit, true).Pass {
		t.Fatal("P1 aberto passou")
	}
	b.Findings.P1Open = 0
	b.Findings.P0Open = 1
	b.Findings.RiskAcceptances = []RiskAcceptance{{ID: "X", Approver: "hugi", Reason: "r", Expires: "2027-01-01T00:00:00Z"}}
	if Evaluate(b, dir, testCommit, true).Pass {
		t.Fatal("P0 com risk acceptance passou (P0 nunca é aceitável)")
	}
}

func TestCVG06DockerOnlyAlternative(t *testing.T) {
	dir := t.TempDir()
	b := fullBundle(t, dir)
	ev := b.Criteria[5].Evidence[0]
	ev.Kind = "docker-only-restriction"
	b.Criteria[5].Evidence[0] = ev
	if !result(t, Evaluate(b, dir, testCommit, true), "CVG-06").Pass {
		t.Fatal("alternativa docker-only formal devia satisfazer CVG-06")
	}
	b.Criteria[5].Evidence = nil
	if result(t, Evaluate(b, dir, testCommit, true), "CVG-06").Pass {
		t.Fatal("CVG-06 sem CNI nem restrição formal passou")
	}
}

func TestUnknownDuplicateAndMissingCriteriaFail(t *testing.T) {
	dir := t.TempDir()
	b := fullBundle(t, dir)
	b.Criteria = append(b.Criteria, CriterionClaim{ID: "CVG-99", Status: "pass"})
	if Evaluate(b, dir, testCommit, true).Pass {
		t.Fatal("critério desconhecido passou")
	}
	b2 := fullBundle(t, dir)
	b2.Criteria = b2.Criteria[:11]
	rep := Evaluate(b2, dir, testCommit, true)
	if rep.Pass || result(t, rep, "CVG-12").Pass {
		t.Fatal("critério ausente passou")
	}
}

// CVG-06 (kube) e CVG-07 (sandbox de produção) exigem os marcadores que
// os produtores reais emitem (sandbox/kube_e2e_test.go via
// scripts/e2e-kube-ci.sh; server/e2e_real_chromium_test.go). Sem eles,
// um log qualquer com hash certo satisfazia o critério.
func TestKubeAndSandboxMarkersRequired(t *testing.T) {
	if requiredMarkers["kube-cni-enforcement"] != "ARTEX_E2E_REAL_KUBE=PASS" {
		t.Fatal("marcador kube em falta/errado em requiredMarkers")
	}
	if requiredMarkers["sandbox-production"] != "ARTEX_E2E_REAL_CHROMIUM_SANDBOX=PASS" {
		t.Fatal("marcador sandbox-production em falta/errado em requiredMarkers")
	}
	strip := func(b *Bundle, dir string, critIdx, evIdx int) {
		ev := &b.Criteria[critIdx].Evidence[evIdx]
		content := "ok sem marcador\n"
		if err := os.WriteFile(filepath.Join(dir, ev.Log), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(content))
		ev.LogSHA256 = hex.EncodeToString(sum[:])
	}
	dir := t.TempDir()
	b := fullBundle(t, dir)
	strip(b, dir, 5, 0) // CVG-06 kube-cni-enforcement
	if result(t, Evaluate(b, dir, testCommit, true), "CVG-06").Pass {
		t.Fatal("CVG-06 passou sem marcador ARTEX_E2E_REAL_KUBE=PASS")
	}
	dir2 := t.TempDir()
	b2 := fullBundle(t, dir2)
	strip(b2, dir2, 6, 1) // CVG-07 sandbox-production
	if result(t, Evaluate(b2, dir2, testCommit, true), "CVG-07").Pass {
		t.Fatal("CVG-07 passou sem marcador ARTEX_E2E_REAL_CHROMIUM_SANDBOX=PASS")
	}
	// O marcador de sandbox não satisfaz chromium-egress nem vice-versa.
	dir3 := t.TempDir()
	b3 := fullBundle(t, dir3)
	ev := &b3.Criteria[4].Evidence[0]
	content := "ARTEX_E2E_REAL_CHROMIUM_SANDBOX=PASS\n"
	if err := os.WriteFile(filepath.Join(dir3, ev.Log), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	ev.LogSHA256 = hex.EncodeToString(sum[:])
	if result(t, Evaluate(b3, dir3, testCommit, true), "CVG-05").Pass {
		t.Fatal("marcador sandbox satisfez chromium-egress")
	}
}
