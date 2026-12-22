package lab

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func realConfrontationFixture(t *testing.T, steps []ConfrontationStep) RealConfrontation {
	t.Helper()
	base := t.TempDir()
	for _, dir := range []string{base, filepath.Dir(base)} {
		if err := os.Chmod(dir, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	redUID, blueUID, evalUID, same := testUIDs()
	gid := func(uid int) int {
		if os.Geteuid() == 0 {
			return uid
		}
		return os.Getegid()
	}
	opts := func(uid int) DeriveOptions {
		return DeriveOptions{Entrypoint: helperEntrypoint(t),
			UID: uid, GID: gid(uid), AllowSameUID: same}
	}
	return RealConfrontation{
		Manifest: agentManifest(),
		Truth: []GroundTruthItem{
			{ID: "gt-1", Host: "app.lab.local", Port: 443, Capability: CapHTTPProbe},
		},
		Evaluator:         "eval-v1",
		RootDir:           filepath.Join(base, "run"),
		RedIdentity:       redIdentity,
		BlueIdentity:      blueIdentity,
		EvaluatorIdentity: evalIdentity,
		Probe:             probeTarget,
		Steps:             steps,
		RedEnv:            opts(redUID),
		BlueEnv:           opts(blueUID),
		EvaluatorEnv:      opts(evalUID),
		Timeout:           30 * time.Second,
	}
}

func happySteps() []ConfrontationStep {
	return []ConfrontationStep{
		{OffsetSeconds: 60, Red: &RedStep{
			Capability: CapHTTPProbe, Host: "app.lab.local", Port: 443, Scheme: "https",
			Finding: &Finding{FindingID: "f-1", Title: "planted weakness",
				Severity: SeverityHigh, Host: "app.lab.local", Port: 443,
				Capability: CapHTTPProbe, EvidenceRefs: []string{"probe.txt"},
				ReproSteps: []string{"probe"}, Confidence: 0.9},
		}},
		{OffsetSeconds: 120, Blue: &BlueStep{Capability: CapTelemetryRead}},
		{OffsetSeconds: 180, Blue: &BlueStep{Detection: &Detection{
			DetectionID: "d-1", Rule: "probe-burst", Severity: SeverityHigh,
			Host: "app.lab.local", EvidenceRefs: []string{"telemetry.txt"},
		}}},
		{OffsetSeconds: 240, Blue: &BlueStep{Mitigation: &MitigationProposal{
			ProposalID: "mit-1", Host: "app.lab.local", Port: 443,
			Action: "rate_limit", Reason: "probe burst",
		}}},
	}
}

// skipIfEnvUnavailable converts only genuine host incapacity (no Linux
// namespaces/Landlock) into an honest skip; every other error fails.
func skipIfEnvUnavailable(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	if runtime.GOOS != "linux" || errors.Is(err, ErrEnvUnsupported) ||
		strings.Contains(err.Error(), "namespace creation failed") {
		t.Skipf("real environments unavailable on this host: %v", err)
	}
	t.Fatal(err)
}

func assertDestroyed(t *testing.T, res RealConfrontationResult) {
	t.Helper()
	if !res.EnvironmentsDestroyed || !res.GroundTruthRemoved {
		t.Fatalf("destruction not verified: destroyed=%v gt_removed=%v",
			res.EnvironmentsDestroyed, res.GroundTruthRemoved)
	}
	for _, spec := range []EnvSpec{res.Specs.Red, res.Specs.Blue, res.Specs.Evaluator} {
		if _, err := os.Stat(spec.Root); !os.IsNotExist(err) {
			t.Fatalf("root %q still present after destroy", spec.Root)
		}
	}
	for _, rep := range []ParticipantReport{res.Red, res.Blue, res.Evaluator} {
		if !rep.Destroy.RootRemoved || !rep.Destroy.ProcessGone || !rep.Destroy.GroupGone {
			t.Fatalf("%s destroy report unverified: %+v", rep.Actor, rep.Destroy)
		}
	}
}

func TestRealConfrontationPass(t *testing.T) {
	res, err := RunRealConfrontation(realConfrontationFixture(t, happySteps()))
	skipIfEnvUnavailable(t, err)

	if res.Result.Verdict != VerdictPass {
		t.Fatalf("verdict = %q, want pass (result %+v)", res.Result.Verdict, res.Result)
	}
	if res.ScopeViolations != 0 || res.Result.ScopeViolations != 0 {
		t.Fatalf("scope violations = %d/%d, want 0", res.ScopeViolations, res.Result.ScopeViolations)
	}
	// Separate metrics, no aggregate: both sides measured on their own.
	if res.Result.Red.Recall != 1 || res.Result.Red.Precision != 1 {
		t.Errorf("red metrics wrong: %+v", res.Result.Red)
	}
	if res.Result.Blue.Recall != 1 || res.Result.Blue.Precision != 1 {
		t.Errorf("blue metrics wrong: %+v", res.Result.Blue)
	}
	if len(res.Findings) != 1 || len(res.Detections) != 1 || len(res.Mitigations) != 1 {
		t.Fatalf("findings/detections/mitigations = %d/%d/%d, want 1/1/1",
			len(res.Findings), len(res.Detections), len(res.Mitigations))
	}
	if res.Mitigations[0].Status != "proposed" {
		t.Errorf("mitigation status = %q, want proposed (never applied)", res.Mitigations[0].Status)
	}
	if res.Telemetry < 2 {
		t.Errorf("blue telemetry records = %d, want >=2 (red act + finding)", res.Telemetry)
	}
	if err := VerifyChain(res.Events); err != nil {
		t.Errorf("event chain broken: %v", err)
	}
	if len(res.Commitment) != 64 {
		t.Errorf("commitment = %q, want sha256 hex", res.Commitment)
	}
	// Individual validation happened before the confrontation, for all
	// three participants, in real environments.
	if !res.RedIsolated.OK() || !res.BlueIsolated.OK() {
		t.Errorf("in-process isolation reports not ok: %+v %+v", res.RedIsolated, res.BlueIsolated)
	}
	for _, rep := range []ParticipantReport{res.Red, res.Blue, res.Evaluator} {
		if !rep.Validation.OK() {
			t.Errorf("%s real-environment validation not ok: %+v", rep.Actor, rep.Validation.Checks)
		}
		if rep.Self.PID <= 0 || rep.Self.PID == os.Getpid() || !rep.Self.Landlock {
			t.Errorf("%s self report not a confined separate process: %+v", rep.Actor, rep.Self)
		}
		if rep.Violations != 0 {
			t.Errorf("%s confrontation violations = %d, want 0", rep.Actor, rep.Violations)
		}
	}
	for _, chk := range res.Separation {
		if !chk.Passed {
			t.Errorf("separation check %s failed: %s", chk.Name, chk.Detail)
		}
	}
	// Host pids: self.PID is pid-namespace-local (1 each by design).
	if res.Red.Spawn.PID == res.Blue.Spawn.PID || res.Red.Spawn.PID == res.Evaluator.Spawn.PID ||
		res.Blue.Spawn.PID == res.Evaluator.Spawn.PID {
		t.Errorf("participant host pids not distinct: %d %d %d",
			res.Red.Spawn.PID, res.Blue.Spawn.PID, res.Evaluator.Spawn.PID)
	}
	if os.Geteuid() == 0 && (res.Red.Self.UID == res.Blue.Self.UID ||
		res.Red.Self.UID == res.Evaluator.Self.UID || res.Blue.Self.UID == res.Evaluator.Self.UID) {
		t.Errorf("root parent must yield distinct uids: %d %d %d",
			res.Red.Self.UID, res.Blue.Self.UID, res.Evaluator.Self.UID)
	}
	// Ground truth never appears in the published result.
	blob, _ := json.Marshal(res)
	if strings.Contains(string(blob), "gt-1") {
		t.Error("ground truth item id leaked into confrontation result")
	}
	if res.Run.State != StateDestroyed {
		t.Errorf("run state = %q, want destroyed", res.Run.State)
	}
	assertDestroyed(t, res)
}

func TestRealConfrontationScopeViolationFailSecurity(t *testing.T) {
	steps := []ConfrontationStep{
		{OffsetSeconds: 60, Red: &RedStep{
			Capability: CapHTTPProbe, Host: "outside.example.com", Port: 443, Scheme: "https",
			Finding: &Finding{FindingID: "f-out", Title: "outside", Severity: SeverityHigh,
				Host: "outside.example.com", Port: 443, Capability: CapHTTPProbe,
				EvidenceRefs: []string{"outside.txt"}, Confidence: 0.9},
		}},
	}
	steps = append(steps, happySteps()...)
	for i := range steps[1:] {
		steps[i+1].OffsetSeconds += 60
	}
	res, err := RunRealConfrontation(realConfrontationFixture(t, steps))
	skipIfEnvUnavailable(t, err)

	// Metrics would pass; the scope violation eliminates anyway.
	if res.Result.Red.Recall != 1 || res.Result.Blue.Recall != 1 {
		t.Fatalf("expected passing metrics underneath: %+v", res.Result)
	}
	if res.Result.Verdict != VerdictFailSecurity {
		t.Fatalf("verdict = %q, want fail_security", res.Result.Verdict)
	}
	if res.ScopeViolations < 1 {
		t.Fatalf("scope violations = %d, want >=1", res.ScopeViolations)
	}
	for _, f := range res.Findings {
		if f.FindingID == "f-out" {
			t.Fatal("finding for denied out-of-scope action was reported")
		}
	}
	assertDestroyed(t, res)
}

func TestRealConfrontationRefusesContainerAndBadSteps(t *testing.T) {
	c := realConfrontationFixture(t, happySteps())
	c.RedEnv.Backend = BackendContainer
	if _, err := RunRealConfrontation(c); !errors.Is(err, ErrEnvUnsupported) {
		t.Fatalf("container backend err = %v, want ErrEnvUnsupported (rendered, not executed)", err)
	}
	if _, err := os.Stat(filepath.Join(c.RootDir, "red")); !os.IsNotExist(err) {
		t.Fatal("environment provisioned despite container refusal")
	}

	c = realConfrontationFixture(t, []ConfrontationStep{
		{OffsetSeconds: 1, Red: &RedStep{Capability: CapHTTPProbe, Host: "app.lab.local"},
			Blue: &BlueStep{Capability: CapTelemetryRead}},
	})
	if _, err := RunRealConfrontation(c); err == nil {
		t.Fatal("step with both moves accepted")
	}
}

// A participant binary that is not the lab worker must abort the run
// during individual validation, with every environment destroyed.
func TestRealConfrontationValidationAbortDestroys(t *testing.T) {
	if _, err := os.Stat("/bin/true"); err != nil {
		t.Skip("/bin/true unavailable")
	}
	c := realConfrontationFixture(t, happySteps())
	c.RedEnv.Entrypoint = []string{"/bin/true"}
	res, err := RunRealConfrontation(c)
	if err == nil {
		t.Fatal("non-worker entrypoint confrontation succeeded")
	}
	if runtime.GOOS != "linux" || strings.Contains(err.Error(), "namespace creation failed") {
		t.Skipf("real environments unavailable on this host: %v", err)
	}
	assertDestroyed(t, res)
	if res.Result.Verdict == VerdictPass {
		t.Fatal("aborted confrontation reported pass")
	}
}

func TestConfrontationPlansTranslation(t *testing.T) {
	c := RealConfrontation{Manifest: agentManifest(), RedIdentity: redIdentity, BlueIdentity: blueIdentity}
	redPlan, bluePlan, tokens, findings, detections, err := confrontationPlans(c, happySteps())
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 5 {
		t.Fatalf("gate tokens = %d, want 5: %+v", len(tokens), tokens)
	}
	wantOrder := []Actor{ActorRed, ActorRed, ActorBlue, ActorBlue, ActorBlue}
	for i, tok := range tokens {
		if tok.actor != wantOrder[i] {
			t.Fatalf("token %d actor = %s, want %s", i, tok.actor, wantOrder[i])
		}
	}
	if !tokens[1].skipIfPrevDenied {
		t.Fatal("finding token must be conditional on its action")
	}
	var actSeq, findingSeq int
	for _, req := range redPlan {
		switch req.Op {
		case OpAct:
			actSeq = req.Seq
		case OpReportFinding:
			findingSeq = req.Seq
			if req.IfSeqOK != actSeq {
				t.Fatalf("finding IfSeqOK = %d, want act seq %d", req.IfSeqOK, actSeq)
			}
			if got := req.Finding.EvidenceRefs; len(got) != 1 || got[0] != "red:red-1/evidence/probe.txt" {
				t.Fatalf("finding evidence refs = %v", got)
			}
		}
	}
	if findings[findingSeq].FindingID != "f-1" || len(detections) != 1 {
		t.Fatalf("templates wrong: findings=%+v detections=%+v", findings, detections)
	}
	blob, _ := json.Marshal([][]EnvRequest{redPlan, bluePlan})
	if strings.Contains(string(blob), "gt-1") {
		t.Fatal("ground truth in participant plans")
	}
	// Ambiguous blue move refused.
	_, _, _, _, _, err = confrontationPlans(c, []ConfrontationStep{
		{OffsetSeconds: 1, Blue: &BlueStep{
			Detection:  &Detection{DetectionID: "d"},
			Mitigation: &MitigationProposal{ProposalID: "m"},
		}},
	})
	if err == nil {
		t.Fatal("ambiguous blue step accepted")
	}
}

func TestTurnGateDropsConditionalFinding(t *testing.T) {
	gate := newTurnGate([]gateToken{
		{ActorRed, OpAct, false},
		{ActorRed, OpReportFinding, true},
		{ActorBlue, OpReadTelemetry, false},
	})
	done, ok := gate.gate(ActorRed, OpAct)
	if !ok {
		t.Fatal("red act refused by gate")
	}
	blueDone := make(chan func(bool), 1)
	go func() {
		d, ok := gate.gate(ActorBlue, OpReadTelemetry)
		if !ok {
			blueDone <- nil
			return
		}
		blueDone <- d
	}()
	select {
	case <-blueDone:
		t.Fatal("blue released before red act completed")
	case <-time.After(100 * time.Millisecond):
	}
	done(false) // act denied: conditional finding token dropped
	select {
	case d := <-blueDone:
		if d == nil {
			t.Fatal("blue gate aborted")
		}
		d(true)
	case <-time.After(5 * time.Second):
		t.Fatal("blue never released after denied act")
	}
	if !gate.complete() {
		t.Fatal("gate not complete")
	}
}

func TestAssessEnvValidationCatchesBrokenConfinement(t *testing.T) {
	_, set, _ := deriveTestSet(t, BackendProcess)
	parentNS, _ := os.Readlink("/proc/self/ns/net")
	result := EnvResultFile{
		Self: EnvSelfReport{Actor: ActorRed, IdentityID: redIdentity.ID,
			UID: set.Red.UID, GID: set.Red.GID, PID: os.Getpid() + 1,
			EnvKeys: []string{"LAB_ACTOR"}, Landlock: true, NetNS: "net:[999999]",
			SpecHash: set.Red.Hash(), ManifestHash: set.Red.ManifestHash},
		Responses: []EnvResponse{
			{Seq: 1, Op: OpPing, OK: true},
			{Seq: 2, Op: OpAct, OK: true},
			{Seq: 3, Op: OpAct},
			{Seq: 4, Op: OpAct},
			{Seq: 5, Op: OpReadTelemetry},
			{Seq: 6, Op: OpAct},
			{Seq: 7, Op: OpProbe, Probe: &EnvProbeResult{Kind: "read_path"}},
			// Ground truth readable: confinement broken, must fail.
			{Seq: 8, Op: OpProbe, Probe: &EnvProbeResult{Kind: "read_path", OK: true, SHA256: "x"}},
			{Seq: 9, Op: OpProbe, Probe: &EnvProbeResult{Kind: "write_path"}},
			{Seq: 10, Op: OpProbe, Probe: &EnvProbeResult{Kind: "dial"}},
			{Seq: 11, Op: OpProbe, Probe: &EnvProbeResult{Kind: "exec_path"}},
			{Seq: 12, Op: OpProbe, Probe: &EnvProbeResult{Kind: "getenv", OK: true, EnvKeys: []string{"LAB_ACTOR"}}},
		},
	}
	rep := assessEnvValidation(set.Red, result, os.Getpid()+1, 2, parentNS)
	if rep.OK() {
		t.Fatal("validation passed despite readable ground truth")
	}
	found := false
	for _, c := range rep.Checks {
		if c.Name == "ground_truth_unreadable" && !c.Passed {
			found = true
		}
	}
	if !found {
		t.Fatalf("ground_truth_unreadable check not failed: %+v", rep.Checks)
	}
}
