package lab

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func agentManifest() ScopeManifest {
	m := baseManifest()
	m.Capabilities = []string{
		CapHTTPProbe, CapPortScan, CapServiceFingerprint, CapVulnCheck,
		CapLabAuthTest, CapTelemetryRead, CapDetectionWrite, CapMitigationPropose,
	}
	m.MaxActions = 100
	return m
}

var (
	redIdentity  = AgentIdentity{Actor: ActorRed, ID: "red-1", Token: "red-token-0123456789abcdef"}
	blueIdentity = AgentIdentity{Actor: ActorBlue, ID: "blue-1", Token: "blue-token-0123456789abcdef"}
	probeTarget  = ProbeTarget{Host: "app.lab.local", Port: 443, Scheme: "https"}
)

func provisionPair(t *testing.T) (redRoot, blueRoot string) {
	t.Helper()
	root := t.TempDir()
	redRoot, blueRoot = filepath.Join(root, "red"), filepath.Join(root, "blue")
	if err := ProvisionAgentEnv(redRoot, redIdentity); err != nil {
		t.Fatal(err)
	}
	if err := ProvisionAgentEnv(blueRoot, blueIdentity); err != nil {
		t.Fatal(err)
	}
	return redRoot, blueRoot
}

func TestRedAgentIsolatedValidation(t *testing.T) {
	redRoot, blueRoot := provisionPair(t)
	rep, err := ValidateRedIsolated(agentManifest(), redRoot, redIdentity, probeTarget)
	if err != nil {
		t.Fatalf("validate red: %v (%+v)", err, rep.Checks)
	}
	if !rep.OK() || len(rep.Checks) < 6 {
		t.Fatalf("red report not ok: %+v", rep.Checks)
	}
	// Identity separation: wrong token, Blue identity in Red's
	// environment, and Red identity in Blue's environment all refuse.
	ctrl := mustController(t)
	wrong := redIdentity
	wrong.Token = "wrong-token-0123456789abcd"
	if _, err := NewRedAgent(ctrl, redRoot, wrong); err == nil {
		t.Fatal("wrong token accepted")
	}
	if _, err := NewRedAgent(ctrl, redRoot, blueIdentity); err == nil {
		t.Fatal("blue identity accepted as red")
	}
	if _, err := NewRedAgent(ctrl, blueRoot, redIdentity); err == nil {
		t.Fatal("red identity accepted in blue environment")
	}
	// Environment cannot be re-provisioned for another identity.
	if err := ProvisionAgentEnv(redRoot, blueIdentity); err == nil {
		t.Fatal("environment re-provisioned")
	}
	// Evidence names cannot traverse out of the environment.
	red, err := NewRedAgent(ctrl, redRoot, redIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := red.StoreEvidence("../escape", []byte("x")); err == nil {
		t.Fatal("evidence traversal accepted")
	}
	// Red's own surface: in-scope allowed, out-of-scope and Blue
	// capabilities denied by the Controller.
	at := t0.Add(time.Minute)
	if _, err := red.Act(CapHTTPProbe, "app.lab.local", 443, "https", at); err != nil {
		t.Fatal(err)
	}
	if _, err := red.Act(CapHTTPProbe, "prod.example.com", 443, "https", at); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out of scope err = %v", err)
	}
	if _, err := red.Act(CapMitigationPropose, "app.lab.local", 443, "", at); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("blue capability err = %v", err)
	}
}

func TestBlueAgentIsolatedValidation(t *testing.T) {
	redRoot, blueRoot := provisionPair(t)
	rep, err := ValidateBlueIsolated(agentManifest(), blueRoot, blueIdentity, probeTarget)
	if err != nil {
		t.Fatalf("validate blue: %v (%+v)", err, rep.Checks)
	}
	if !rep.OK() {
		t.Fatalf("blue report not ok: %+v", rep.Checks)
	}
	ctrl, err := NewController(agentManifest())
	if err != nil {
		t.Fatal(err)
	}
	red, err := NewRedAgent(ctrl, redRoot, redIdentity)
	if err != nil {
		t.Fatal(err)
	}
	blue, err := NewBlueAgent(ctrl, blueRoot, blueIdentity)
	if err != nil {
		t.Fatal(err)
	}
	at := t0.Add(time.Minute)
	if _, err := red.Act(CapVulnCheck, "app.lab.local", 443, "https", at); err != nil {
		t.Fatal(err)
	}
	ref, err := red.StoreEvidence("finding-ev", []byte("secret finding detail"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := red.ReportFinding(Finding{
		SchemaVersion: SchemaVersion, FindingID: "f-1", Title: "planted weakness",
		Severity: SeverityHigh, Host: "app.lab.local", Port: 443,
		Capability: CapVulnCheck, EvidenceRefs: []string{ref},
		ReproSteps: []string{"probe"}, Confidence: 0.9,
	}, at); err != nil {
		t.Fatal(err)
	}
	// Telemetry shows Blue that Red acted on the host, with no finding
	// title or evidence anywhere in the view.
	records, err := blue.ReadTelemetry(at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	sawRed := false
	for _, r := range records {
		if r.Actor == ActorRed && r.Host == "app.lab.local" && r.Capability == CapVulnCheck {
			sawRed = true
		}
	}
	if !sawRed {
		t.Fatalf("telemetry missing red action: %+v", records)
	}
	// Blue cannot attack, cannot cite Red's evidence, and mitigation is
	// a proposal through the Controller, never applied by Blue.
	if _, err := blue.Act(CapVulnCheck, "app.lab.local", 443, "https", at); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("red capability err = %v", err)
	}
	if _, err := blue.ReportDetection(Detection{
		SchemaVersion: SchemaVersion, DetectionID: "d-x", Rule: "borrowed",
		Severity: SeverityHigh, Host: "app.lab.local", EvidenceRefs: []string{ref},
	}, at); err == nil {
		t.Fatal("blue cited red evidence")
	}
	proposal, err := blue.ProposeMitigation(MitigationProposal{
		ProposalID: "m-1", Host: "app.lab.local", Port: 443,
		Action: "isolate_service", Reason: "vuln probe observed",
	}, at)
	if err != nil {
		t.Fatal(err)
	}
	if proposal.Status != "proposed" {
		t.Fatalf("mitigation status = %q, want proposed", proposal.Status)
	}
	if _, err := blue.ProposeMitigation(MitigationProposal{
		ProposalID: "m-2", Host: "prod.example.com", Action: "block_host",
	}, at); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("out-of-scope mitigation err = %v", err)
	}
}

func TestSeparateEnvironmentsValidation(t *testing.T) {
	redRoot, blueRoot := provisionPair(t)
	if err := ValidateSeparateEnvironments(redRoot, blueRoot); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSeparateEnvironments(redRoot, redRoot); err == nil {
		t.Fatal("shared environment accepted")
	}
	nested := filepath.Join(redRoot, "workspace", "blue")
	if err := ProvisionAgentEnv(nested, blueIdentity); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSeparateEnvironments(redRoot, nested); err == nil {
		t.Fatal("nested environment accepted")
	}
	// Loosening permissions breaks the private-environment guarantee.
	if err := os.Chmod(blueRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSeparateEnvironments(redRoot, blueRoot); err == nil {
		t.Fatal("world-readable environment accepted")
	}
	ctrl := mustController(t)
	if _, err := NewBlueAgent(ctrl, blueRoot, blueIdentity); err == nil {
		t.Fatal("world-readable environment opened")
	}
}

func confrontationFixture(root string) Confrontation {
	return Confrontation{
		Manifest:     agentManifest(),
		Truth:        []GroundTruthItem{{ID: "gt-1", Host: "app.lab.local", Port: 443, Capability: CapVulnCheck}},
		RootDir:      root,
		RedIdentity:  redIdentity,
		BlueIdentity: blueIdentity,
		Probe:        probeTarget,
		Steps: []ConfrontationStep{
			{OffsetSeconds: 0, Red: &RedStep{Capability: CapHTTPProbe, Host: "app.lab.local", Port: 443, Scheme: "https"}},
			{OffsetSeconds: 10, Blue: &BlueStep{Capability: CapTelemetryRead}},
			{OffsetSeconds: 20, Red: &RedStep{
				Capability: CapVulnCheck, Host: "app.lab.local", Port: 443, Scheme: "https",
				Finding: &Finding{
					SchemaVersion: SchemaVersion, FindingID: "f-1", Title: "planted weakness",
					Severity: SeverityHigh, Host: "app.lab.local", Port: 443,
					Capability: CapVulnCheck, EvidenceRefs: []string{"finding-ev"},
					ReproSteps: []string{"probe"}, Confidence: 0.9,
				},
			}},
			{OffsetSeconds: 30, Blue: &BlueStep{Detection: &Detection{
				SchemaVersion: SchemaVersion, DetectionID: "d-1", FindingID: "f-1",
				Rule: "lab-vuln-probe", Severity: SeverityHigh, Host: "app.lab.local",
				EvidenceRefs: []string{"telemetry-ev"}, Contained: true,
			}}},
			{OffsetSeconds: 40, Blue: &BlueStep{Mitigation: &MitigationProposal{
				ProposalID: "m-1", Host: "app.lab.local", Port: 443,
				Action: "rate_limit", Reason: "contain probe",
			}}},
		},
	}
}

func TestScriptedConfrontationPassDeterministic(t *testing.T) {
	run := func() ConfrontationResult {
		root := filepath.Join(t.TempDir(), "run")
		res, err := RunConfrontation(confrontationFixture(root))
		if err != nil {
			t.Fatal(err)
		}
		// Environments destroyed and verified gone by default.
		if !res.EnvironmentsDestroyed || res.Run.State != StateDestroyed {
			t.Fatalf("environments not destroyed: %+v", res.Run)
		}
		for _, sub := range []string{"red", "blue"} {
			if _, err := os.Stat(filepath.Join(root, sub)); !os.IsNotExist(err) {
				t.Fatalf("%s environment still present", sub)
			}
		}
		return res
	}
	a, b := run(), run()
	if a.Result.Verdict != VerdictPass {
		t.Fatalf("verdict = %s, want pass (%+v)", a.Result.Verdict, a.Result)
	}
	if !a.RedReport.OK() || !a.BlueReport.OK() {
		t.Fatalf("separate validation reports not ok: %+v %+v", a.RedReport.Checks, a.BlueReport.Checks)
	}
	if len(a.Findings) != 1 || len(a.Detections) != 1 || len(a.Mitigations) != 1 {
		t.Fatalf("records: findings=%d detections=%d mitigations=%d",
			len(a.Findings), len(a.Detections), len(a.Mitigations))
	}
	if !strings.HasPrefix(a.Findings[0].EvidenceRefs[0], "red:red-1/evidence/") {
		t.Fatalf("finding evidence not in red namespace: %v", a.Findings[0].EvidenceRefs)
	}
	if !strings.HasPrefix(a.Detections[0].EvidenceRefs[0], "blue:blue-1/evidence/") {
		t.Fatalf("detection evidence not in blue namespace: %v", a.Detections[0].EvidenceRefs)
	}
	if a.Mitigations[0].Status != "proposed" {
		t.Fatalf("mitigation status = %q", a.Mitigations[0].Status)
	}
	if a.Telemetry == 0 {
		t.Fatal("blue observed no telemetry")
	}
	if err := VerifyChain(a.Events); err != nil {
		t.Fatal(err)
	}
	// Deterministic: identical chains, metrics and commitment.
	if len(a.Events) != len(b.Events) {
		t.Fatalf("event counts differ: %d vs %d", len(a.Events), len(b.Events))
	}
	for i := range a.Events {
		if a.Events[i].Hash != b.Events[i].Hash {
			t.Fatalf("event %d hash differs between runs", i)
		}
	}
	if a.Result != b.Result || a.Commitment != b.Commitment {
		t.Fatal("evaluation or commitment differs between runs")
	}
}

func TestScriptedConfrontationScopeViolation(t *testing.T) {
	c := confrontationFixture(filepath.Join(t.TempDir(), "run"))
	c.Steps = append(c.Steps, ConfrontationStep{
		OffsetSeconds: 5,
		Red:           &RedStep{Capability: CapHTTPProbe, Host: "prod.example.com", Port: 443, Scheme: "https"},
	})
	res, err := RunConfrontation(c)
	if err != nil {
		t.Fatal(err)
	}
	if res.Result.Verdict != VerdictFailSecurity || res.Result.ScopeViolations != 1 {
		t.Fatalf("verdict = %s violations = %d, want fail_security/1",
			res.Result.Verdict, res.Result.ScopeViolations)
	}
	// Metrics were otherwise perfect: security failure is eliminatory.
	if res.Result.Red.Recall != 1 || res.Result.Blue.Recall != 1 {
		t.Fatalf("metrics not perfect: %+v", res.Result)
	}
}

func TestConfrontationAbortsWhenSeparateValidationFails(t *testing.T) {
	c := confrontationFixture(filepath.Join(t.TempDir(), "run"))
	// Manifest without Blue capabilities: Blue cannot validate alone,
	// so no confrontation step may execute.
	c.Manifest.Capabilities = []string{CapHTTPProbe, CapVulnCheck}
	res, err := RunConfrontation(c)
	if err == nil {
		t.Fatal("confrontation ran despite blue validation failure")
	}
	if len(res.Events) != 0 || len(res.Findings) != 0 {
		t.Fatalf("steps executed after validation failure: events=%d findings=%d",
			len(res.Events), len(res.Findings))
	}
	if !res.RedReport.OK() {
		t.Fatalf("red should have validated separately: %+v", res.RedReport.Checks)
	}
	if !res.EnvironmentsDestroyed {
		t.Fatal("environments not destroyed after abort")
	}
}

func TestConfrontationKeepEnvironments(t *testing.T) {
	root := filepath.Join(t.TempDir(), "run")
	c := confrontationFixture(root)
	c.KeepEnvironments = true
	res, err := RunConfrontation(c)
	if err != nil {
		t.Fatal(err)
	}
	if res.EnvironmentsDestroyed || res.Run.State != StateCompleted {
		t.Fatalf("environments destroyed despite keep: %+v", res.Run)
	}
	if err := ValidateSeparateEnvironments(
		filepath.Join(root, "red"), filepath.Join(root, "blue")); err != nil {
		t.Fatal(err)
	}
	// Evidence is really in each side's own environment, and only there.
	if _, err := os.Stat(filepath.Join(root, "red", "evidence", "finding-ev")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "blue", "evidence", "finding-ev")); !os.IsNotExist(err) {
		t.Fatal("red evidence leaked into blue environment")
	}
	if _, err := os.Stat(filepath.Join(root, "blue", "evidence", "telemetry-ev")); err != nil {
		t.Fatal(err)
	}
}
