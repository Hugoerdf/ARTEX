// Package cvgate implements the ARTEX Core Validation Gate (CVG-01..12).
//
// The gate is evidence-driven and fail-closed: a criterion is PASS only when
// every required evidence kind is present, bound to the exact commit under
// evaluation, marked pass, not skipped, and backed by a log file whose
// SHA-256 matches the bundle and which contains the required marker (when
// one is defined) and no SKIP line. Anything else — missing, skipped,
// stale-SHA, hash-mismatched or merely declared — is FAIL. There is no
// partial credit and no aggregate score.
package cvgate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Criterion is one binary gate criterion and the evidence it requires.
// Alternatives, when non-empty, lists acceptable evidence-kind sets; the
// criterion passes if any one set is fully satisfied (used by CVG-06:
// prove CNI enforcement, or formally restrict support to Docker).
type Criterion struct {
	ID           string
	Title        string
	Required     []string
	Alternatives [][]string
}

// Criteria is the frozen CVG-01..12 list. Changing it is a gate change and
// must be reviewed as such; evidence bundles cannot redefine it.
var Criteria = []Criterion{
	{ID: "CVG-01", Title: "Integridade da integração (HEAD == SHA avaliado, árvore limpa)", Required: []string{"git-integrity"}},
	{ID: "CVG-02", Title: "CI obrigatório completo no mesmo SHA (incl. F4 shell)", Required: []string{"ci-go", "ci-go-stable", "ci-shell-f4", "ci-govulncheck", "ci-web", "ci-python"}},
	{ID: "CVG-03", Title: "E1 dedup semântica provada com PostgreSQL real", Required: []string{"e1-postgres"}},
	{ID: "CVG-04", Title: "Docker DNS/egress sem fuga (incl. negativos G1)", Required: []string{"docker-dns-egress", "docker-dns-negatives"}},
	{ID: "CVG-05", Title: "Browser: egress por proxy e negativos G2", Required: []string{"chromium-egress", "browser-negatives"}},
	{ID: "CVG-06", Title: "Kubernetes/CNI com enforcement provado, ou suporte formalmente restrito a Docker", Alternatives: [][]string{{"kube-cni-enforcement"}, {"docker-only-restriction"}}},
	{ID: "CVG-07", Title: "Confinamento sandbox (incl. sandbox de produção ligado)", Required: []string{"sandbox-confinement", "sandbox-production"}},
	{ID: "CVG-08", Title: "Identidade CDP separada, segredo fora de argv/environ", Required: []string{"cdp-identity"}},
	{ID: "CVG-09", Title: "Fiabilidade e recuperação (heartbeat, dedup, timeouts, restart)", Required: []string{"reliability-recovery"}},
	{ID: "CVG-10", Title: "Backup/restore round-trip em CI (incl. interrupção abrupta)", Required: []string{"backup-restore-roundtrip", "restore-fault-injection"}},
	{ID: "CVG-11", Title: "Independência de modelo: API-key e reply-by-link", Required: []string{"model-api-key", "model-reply-by-link"}},
	{ID: "CVG-12", Title: "Core funciona sem Advisor; degradação e suspensão high-risk provadas", Required: []string{"core-without-advisor", "advisor-degradation"}},
}

// requiredMarkers binds evidence kinds to a marker that must appear in the
// log, so a green-but-skipped or wrong test cannot satisfy the criterion.
var requiredMarkers = map[string]string{
	"docker-dns-egress":    "ARTEX_E2E_REAL_DOCKER=PASS",
	"chromium-egress":      "ARTEX_E2E_REAL_CHROMIUM=PASS",
	"kube-cni-enforcement": "ARTEX_E2E_REAL_KUBE=PASS",
	"sandbox-production":   "ARTEX_E2E_REAL_CHROMIUM_SANDBOX=PASS",
}

// Evidence is one proof record. Log is a path relative to the bundle file;
// LogSHA256 is the hex SHA-256 of that file's contents.
type Evidence struct {
	Kind       string `json:"kind"`
	SHA        string `json:"sha"`
	Result     string `json:"result"` // "pass" is the only passing value
	Skipped    bool   `json:"skipped"`
	Command    string `json:"command"`
	Log        string `json:"log"`
	LogSHA256  string `json:"log_sha256"`
	FinishedAt string `json:"finished_at"` // RFC 3339
}

// CriterionClaim is the bundle's claim for one criterion. The declared
// status never decides the outcome; it is only cross-checked.
type CriterionClaim struct {
	ID       string     `json:"id"`
	Status   string     `json:"status"` // "pass" or "fail"
	Evidence []Evidence `json:"evidence"`
}

// RiskAcceptance formally accepts a known P1. It never covers a P0.
type RiskAcceptance struct {
	ID       string `json:"id"`
	Approver string `json:"approver"`
	Reason   string `json:"reason"`
	Expires  string `json:"expires"` // RFC 3339, must be after generated_at
}

// Findings counts open defects at evaluation time.
type Findings struct {
	P0Open          int              `json:"p0_open"`
	P1Open          int              `json:"p1_open"`
	RiskAcceptances []RiskAcceptance `json:"risk_acceptances,omitempty"`
}

// Bundle is the evidence bundle evaluated by the gate.
type Bundle struct {
	SchemaVersion int              `json:"schema_version"`
	Commit        string           `json:"commit"`
	GeneratedAt   string           `json:"generated_at"` // RFC 3339
	Findings      Findings         `json:"findings"`
	Criteria      []CriterionClaim `json:"criteria"`
}

// Result is the recomputed verdict for one criterion.
type Result struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Pass    bool     `json:"pass"`
	Reasons []string `json:"reasons,omitempty"` // empty iff Pass
}

// Report is the full gate verdict. Pass is true only if every criterion
// passes and no P0/P1 is open.
type Report struct {
	Commit  string   `json:"commit"`
	Pass    bool     `json:"pass"`
	Results []Result `json:"results"`
	Reasons []string `json:"reasons,omitempty"` // bundle-level failures
}

var shaRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

// LoadBundle reads and strictly decodes a bundle file.
func LoadBundle(path string) (*Bundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var b Bundle
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("bundle inválido: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("bundle inválido: dados após o objeto JSON")
	}
	return &b, nil
}

// Evaluate recomputes the verdict. bundleDir is the directory log paths are
// resolved against. repoHead/repoClean describe the checked-out repository;
// pass repoHead == "" to mean "not verified", which fails CVG-01.
func Evaluate(b *Bundle, bundleDir, repoHead string, repoClean bool) Report {
	rep := Report{Commit: b.Commit, Pass: true}
	if b.SchemaVersion != 1 {
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("schema_version %d não suportado (esperado 1)", b.SchemaVersion))
	}
	if !shaRe.MatchString(b.Commit) {
		rep.Reasons = append(rep.Reasons, "commit não é um SHA completo de 40 hex minúsculos")
	}
	genAt, err := time.Parse(time.RFC3339, b.GeneratedAt)
	if err != nil {
		rep.Reasons = append(rep.Reasons, "generated_at não é RFC 3339")
	}
	if b.Findings.P0Open < 0 || b.Findings.P1Open < 0 {
		rep.Reasons = append(rep.Reasons, "contagem de findings negativa")
	}
	if b.Findings.P0Open > 0 {
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("%d P0 abertos: gate bloqueado", b.Findings.P0Open))
	}
	if b.Findings.P1Open > 0 {
		rep.Reasons = append(rep.Reasons, fmt.Sprintf("%d P1 abertos sem correção: gate bloqueado", b.Findings.P1Open))
	}
	for _, ra := range b.Findings.RiskAcceptances {
		exp, err := time.Parse(time.RFC3339, ra.Expires)
		if ra.ID == "" || ra.Approver == "" || ra.Reason == "" || err != nil || !exp.After(genAt) {
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("risk acceptance %q inválida ou expirada", ra.ID))
		}
	}

	claims := map[string]CriterionClaim{}
	for _, c := range b.Criteria {
		if _, dup := claims[c.ID]; dup {
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("critério duplicado no bundle: %s", c.ID))
		}
		claims[c.ID] = c
	}
	known := map[string]bool{}
	for _, crit := range Criteria {
		known[crit.ID] = true
		res := Result{ID: crit.ID, Title: crit.Title, Pass: true}
		claim, ok := claims[crit.ID]
		if !ok {
			res.Pass = false
			res.Reasons = append(res.Reasons, "critério ausente do bundle")
			rep.Results = append(rep.Results, res)
			continue
		}
		if claim.Status != "pass" {
			res.Pass = false
			res.Reasons = append(res.Reasons, fmt.Sprintf("status declarado %q (não é pass)", claim.Status))
		}
		byKind := map[string]Evidence{}
		for _, ev := range claim.Evidence {
			if _, dup := byKind[ev.Kind]; dup {
				res.Reasons = append(res.Reasons, fmt.Sprintf("evidência duplicada: %s", ev.Kind))
				res.Pass = false
			}
			byKind[ev.Kind] = ev
		}
		sets := crit.Alternatives
		if sets == nil {
			sets = [][]string{crit.Required}
		}
		satisfied := false
		var setReasons []string
		for _, set := range sets {
			var reasons []string
			for _, kind := range set {
				ev, ok := byKind[kind]
				if !ok {
					reasons = append(reasons, fmt.Sprintf("evidência obrigatória ausente: %s", kind))
					continue
				}
				reasons = append(reasons, checkEvidence(b, bundleDir, ev)...)
			}
			if len(reasons) == 0 {
				satisfied = true
				break
			}
			setReasons = append(setReasons, reasons...)
		}
		if !satisfied {
			res.Pass = false
			res.Reasons = append(res.Reasons, setReasons...)
		}
		if crit.ID == "CVG-01" {
			if repoHead == "" {
				res.Pass = false
				res.Reasons = append(res.Reasons, "repositório não verificado (HEAD/árvore limpa por confirmar)")
			} else {
				if repoHead != b.Commit {
					res.Pass = false
					res.Reasons = append(res.Reasons, fmt.Sprintf("HEAD %s != commit avaliado %s", repoHead, b.Commit))
				}
				if !repoClean {
					res.Pass = false
					res.Reasons = append(res.Reasons, "árvore de trabalho suja")
				}
			}
		}
		rep.Results = append(rep.Results, res)
	}
	for id := range claims {
		if !known[id] {
			rep.Reasons = append(rep.Reasons, fmt.Sprintf("critério desconhecido no bundle: %s", id))
		}
	}
	if len(rep.Reasons) > 0 {
		rep.Pass = false
	}
	for _, r := range rep.Results {
		if !r.Pass {
			rep.Pass = false
		}
	}
	return rep
}

func checkEvidence(b *Bundle, bundleDir string, ev Evidence) []string {
	var reasons []string
	prefix := ev.Kind + ": "
	if ev.SHA != b.Commit {
		reasons = append(reasons, prefix+fmt.Sprintf("SHA da evidência %q != commit avaliado (evidência tem de ser do mesmo SHA)", ev.SHA))
	}
	if ev.Skipped {
		reasons = append(reasons, prefix+"teste skipped — skip não é PASS")
	}
	if ev.Result != "pass" {
		reasons = append(reasons, prefix+fmt.Sprintf("result %q (não é pass)", ev.Result))
	}
	if strings.TrimSpace(ev.Command) == "" {
		reasons = append(reasons, prefix+"command vazio")
	}
	if _, err := time.Parse(time.RFC3339, ev.FinishedAt); err != nil {
		reasons = append(reasons, prefix+"finished_at não é RFC 3339")
	}
	if ev.Log == "" || filepath.IsAbs(ev.Log) {
		reasons = append(reasons, prefix+"log tem de ser um caminho relativo ao bundle")
		return reasons
	}
	clean := filepath.Clean(ev.Log)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		reasons = append(reasons, prefix+"log escapa do diretório do bundle")
		return reasons
	}
	data, err := os.ReadFile(filepath.Join(bundleDir, clean))
	if err != nil {
		reasons = append(reasons, prefix+"log ilegível: "+err.Error())
		return reasons
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != strings.ToLower(ev.LogSHA256) {
		reasons = append(reasons, prefix+"log_sha256 não confere com o ficheiro")
	}
	text := string(data)
	if marker, ok := requiredMarkers[ev.Kind]; ok && !strings.Contains(text, marker) {
		reasons = append(reasons, prefix+"marcador obrigatório ausente no log: "+marker)
	}
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "--- SKIP") || strings.HasPrefix(t, "SKIP ") || t == "SKIP" {
			reasons = append(reasons, prefix+"log contém linha SKIP — skip não é PASS")
			break
		}
	}
	return reasons
}

// Template returns a skeleton bundle with every criterion declared fail and
// no evidence. Evaluating it must FAIL; it exists so producers fill real
// evidence instead of inventing the schema.
func Template(commit string) Bundle {
	b := Bundle{SchemaVersion: 1, Commit: commit, GeneratedAt: time.Now().UTC().Format(time.RFC3339)}
	for _, crit := range Criteria {
		b.Criteria = append(b.Criteria, CriterionClaim{ID: crit.ID, Status: "fail"})
	}
	return b
}

// Markdown renders the verdict matrix. It never upgrades a FAIL.
func (r Report) Markdown() string {
	var sb strings.Builder
	verdict := "FAIL"
	if r.Pass {
		verdict = "PASS"
	}
	fmt.Fprintf(&sb, "# Core Validation Gate — %s\n\nCommit avaliado: `%s`\n\n", verdict, r.Commit)
	sb.WriteString("| Critério | Estado | Evidência / limites |\n|---|---|---|\n")
	for _, res := range r.Results {
		state := "FAIL"
		detail := strings.Join(res.Reasons, "; ")
		if res.Pass {
			state = "PASS"
			detail = "evidência completa no mesmo SHA, logs com hash verificado, sem skip"
		}
		fmt.Fprintf(&sb, "| %s — %s | %s | %s |\n", res.ID, res.Title, state, detail)
	}
	if len(r.Reasons) > 0 {
		reasons := append([]string(nil), r.Reasons...)
		sort.Strings(reasons)
		fmt.Fprintf(&sb, "\nBloqueios do bundle: %s\n", strings.Join(reasons, "; "))
	}
	return sb.String()
}
