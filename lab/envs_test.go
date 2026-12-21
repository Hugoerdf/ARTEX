package lab

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var evalIdentity = EvaluatorIdentity{ID: "eval-1", Token: "eval-token-0123456789abcdef"}

// testUIDs returns dedicated uids when running as root, or the caller's
// own uid (explicit same-uid posture) otherwise.
func testUIDs() (red, blue, eval int, same bool) {
	if os.Geteuid() == 0 {
		return 10001, 10002, 10003, false
	}
	uid := os.Geteuid()
	return uid, uid, uid, true
}

// helperEntrypoint stages a world-executable copy of the test binary:
// the participant uid must be able to execute its fixed entrypoint,
// exactly as an operator-staged worker binary would be.
var helperPath string

func helperEntrypoint(t *testing.T) []string {
	t.Helper()
	if helperPath == "" {
		exe, err := filepath.Abs(os.Args[0])
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
		dir, err := os.MkdirTemp("", "lab-worker-bin-")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o711); err != nil {
			t.Fatal(err)
		}
		helperPath = filepath.Join(dir, "lab-worker")
		if err := os.WriteFile(helperPath, data, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(helperPath, 0o755); err != nil { // umask-proof
			t.Fatal(err)
		}
	}
	return []string{helperPath, "-test.run=^TestEnvHelperProcess$", "-test.count=1"}
}

// TestEnvHelperProcess is the participant-process entrypoint when the
// test binary is re-executed inside an environment.
func TestEnvHelperProcess(t *testing.T) {
	if os.Getenv("LAB_ENV_ROOT") == "" {
		t.Skip("helper process only")
	}
	os.Exit(RunEnvWorker(os.Stdin, os.Stdout))
}

func deriveTestSet(t *testing.T, backend EnvBackend) (ScopeManifest, EnvSetSpecs, string) {
	t.Helper()
	m := agentManifest()
	base := t.TempDir()
	// Ancestors of the roots must be traversable by the participant
	// uids (roots themselves stay 0700, owned by each uid).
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
	opts := func(name string, uid int) DeriveOptions {
		o := DeriveOptions{
			Backend: backend, Root: filepath.Join(base, name),
			Entrypoint: helperEntrypoint(t), UID: uid, GID: gid(uid),
			AllowSameUID: same,
		}
		if backend == BackendContainer {
			o.Image = "registry.lab/artex-lab-worker@sha256:" + strings.Repeat("a", 64)
			o.Entrypoint = []string{"/usr/local/bin/lab-worker"}
		}
		return o
	}
	set, err := DeriveEnvSet(m, redIdentity, blueIdentity, evalIdentity,
		opts("red", redUID), opts("blue", blueUID), opts("evaluator", evalUID))
	if err != nil {
		t.Fatal(err)
	}
	return m, set, base
}

func TestEnvSpecValidationFailClosed(t *testing.T) {
	_, set, _ := deriveTestSet(t, BackendProcess)
	good := set.Red
	if err := good.Validate(); err != nil {
		t.Fatalf("derived spec invalid: %v", err)
	}
	cases := map[string]func(*EnvSpec){
		"shell entrypoint":    func(s *EnvSpec) { s.Entrypoint = []string{"/bin/sh"} },
		"interpreter":         func(s *EnvSpec) { s.Entrypoint = []string{"/usr/bin/python3", "x.py"} },
		"relative entrypoint": func(s *EnvSpec) { s.Entrypoint = []string{"lab-worker"} },
		"shell metachars":     func(s *EnvSpec) { s.Entrypoint = []string{"/bin/worker", "a;id"} },
		"dash c":              func(s *EnvSpec) { s.Entrypoint = []string{"/bin/worker", "-c", "id"} },
		"privileged":          func(s *EnvSpec) { s.Privileged = true },
		"host network":        func(s *EnvSpec) { s.HostNetwork = true },
		"host pid":            func(s *EnvSpec) { s.HostPID = true },
		"root uid":            func(s *EnvSpec) { s.UID = 0 },
		"keep capabilities":   func(s *EnvSpec) { s.DropCapabilities = false },
		"new privileges":      func(s *EnvSpec) { s.NoNewPrivileges = false },
		"docker socket mount": func(s *EnvSpec) {
			s.FS.Mounts = []EnvMount{{Source: "/var/run/docker.sock", Target: "/var/run/docker.sock"}}
		},
		"host root mount":       func(s *EnvSpec) { s.FS.Mounts = []EnvMount{{Source: "/", Target: "/host"}} },
		"other root mount":      func(s *EnvSpec) { s.FS.Mounts = []EnvMount{{Source: "/tmp/blue", Target: "/lab"}} },
		"credential env":        func(s *EnvSpec) { s.Env = append(s.Env, EnvVar{Name: "LAB_TOKEN", Value: "x"}) },
		"inherited env":         func(s *EnvSpec) { s.Env = append(s.Env, EnvVar{Name: "HOME", Value: "/root"}) },
		"altered generated env": func(s *EnvSpec) { s.Env[0].Value = "blue" },
		"ingress":               func(s *EnvSpec) { s.Network.Ingress = true },
		"dns":                   func(s *EnvSpec) { s.Network.DNS = true },
		"writable outside":      func(s *EnvSpec) { s.FS.Writable = []string{"evidence", ".."} },
		"no landlock":           func(s *EnvSpec) { s.FS.LandlockRequired = false },
		"unbounded pids":        func(s *EnvSpec) { s.Resources.PidsLimit = 0 },
		"controller actor":      func(s *EnvSpec) { s.Identity.Actor = ActorController },
	}
	for name, mutate := range cases {
		spec := good
		spec.Env = append([]EnvVar(nil), good.Env...)
		mutate(&spec)
		if err := spec.Validate(); err == nil {
			t.Errorf("%s: spec accepted, want refusal", name)
		}
	}
	// Blue/evaluator egress and Red process scope-egress are refused.
	blue := set.Blue
	blue.Backend = BackendContainer
	blue.Image = "registry.lab/w@sha256:" + strings.Repeat("b", 64)
	blue.Network = EnvNetworkPolicy{Mode: NetworkScopeEgress, Egress: []Target{{Host: "app.lab.local"}}}
	if err := blue.Validate(); err == nil {
		t.Error("blue scope egress accepted")
	}
	redEgress := good
	redEgress.Network = EnvNetworkPolicy{Mode: NetworkScopeEgress, Egress: []Target{{Host: "app.lab.local"}}}
	if err := redEgress.Validate(); err == nil {
		t.Error("red process-backend scope egress accepted")
	}
	// Strict decoding rejects smuggled fields.
	if _, err := DecodeEnvSpec([]byte(`{"schema_version":1,"docker_socket":"/var/run/docker.sock"}`)); err == nil {
		t.Error("smuggled docker_socket field accepted")
	}
	// Egress wider than the manifest is rejected against the manifest.
	m := agentManifest()
	redUID, _, _, same := testUIDs()
	wide, err := DeriveEnvSpec(m, EnvIdentityOf(redIdentity), DeriveOptions{
		Backend: BackendContainer, Root: filepath.Join(t.TempDir(), "red"),
		Entrypoint: []string{"/usr/local/bin/lab-worker"},
		Image:      "registry.lab/w@sha256:" + strings.Repeat("c", 64),
		UID:        redUID, GID: redUID, AllowSameUID: same, ScopeEgress: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	wide.Network.Egress = append(wide.Network.Egress, Target{Host: "evil.example.com"})
	if err := wide.ValidateAgainstManifest(m); err == nil {
		t.Error("egress wider than manifest accepted")
	}
	// Set separation: shared root / nested root / duplicate actor.
	dup := set
	dup.Blue.Root = dup.Red.Root
	if err := ValidateEnvSet(dup.Red, dup.Blue, dup.Evaluator); err == nil {
		t.Error("shared root accepted in env set")
	}
}

func TestContainerArgsRendering(t *testing.T) {
	m, set, _ := deriveTestSet(t, BackendContainer)
	_ = m
	red := set.Red
	// Red with scope egress renders the isolated network; blue none.
	redUID, _, _, same := testUIDs()
	redEgress, err := DeriveEnvSpec(agentManifest(), EnvIdentityOf(redIdentity), DeriveOptions{
		Backend: BackendContainer, Root: red.Root,
		Entrypoint: []string{"/usr/local/bin/lab-worker"},
		Image:      red.Image, UID: redUID, GID: red.GID,
		AllowSameUID: same, ScopeEgress: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	args, err := ContainerRunArgs(redEgress)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--cap-drop ALL", "--security-opt no-new-privileges:true",
		"--read-only", "--network lab-run-1-red",
		"--user ", "target=/lab", "LAB_ACTOR=red",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("container args missing %q: %s", want, joined)
		}
	}
	for _, forbidden := range []string{
		"docker.sock", "--privileged", "--network host", "--pid host",
		"/bin/sh", "TOKEN", "SECRET",
	} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("container args contain forbidden %q: %s", forbidden, joined)
		}
	}
	blueArgs, err := ContainerRunArgs(set.Blue)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(blueArgs, " "), "--network none") {
		t.Errorf("blue container must have no network: %v", blueArgs)
	}
	policy := EgressPolicyOf(redEgress)
	if !policy.DefaultDeny || len(policy.Allow) != len(agentManifest().Targets) ||
		len(policy.Deny) != len(agentManifest().Deny) {
		t.Errorf("egress policy does not mirror manifest: %+v", policy)
	}
	if p := EgressPolicyOf(set.Blue); len(p.Allow) != 0 || !p.DefaultDeny {
		t.Errorf("blue egress policy must be empty default-deny: %+v", p)
	}
	// Unpinned image refused at derivation.
	if _, err := DeriveEnvSpec(agentManifest(), EnvIdentityOf(redIdentity), DeriveOptions{
		Backend: BackendContainer, Root: filepath.Join(t.TempDir(), "r"),
		Entrypoint: []string{"/usr/local/bin/lab-worker"},
		Image:      "registry.lab/w:latest", UID: redUID, GID: redUID, AllowSameUID: same,
	}); err == nil {
		t.Error("unpinned container image accepted")
	}
}

// spawnForTest provisions, stages the plan, spawns, waits and returns
// the process plus its result file. It skips only when the host cannot
// create the required namespaces at all (reported, never silent pass).
func spawnForTest(t *testing.T, spec EnvSpec, token string, handler EnvHandler, plan []EnvRequest) (*EnvProcess, EnvResultFile) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("process environments are Linux-only")
	}
	if err := ProvisionEnvRoot(spec, token); err != nil {
		t.Fatal(err)
	}
	if err := WriteEnvPlan(spec, plan); err != nil {
		t.Fatal(err)
	}
	proc, err := SpawnEnvProcess(spec, token, handler)
	if err != nil {
		if strings.Contains(err.Error(), "namespace creation failed") {
			_ = DestroyEnvRoot(spec, token)
			t.Skipf("host cannot create required namespaces: %v", err)
		}
		t.Fatal(err)
	}
	if err := proc.Wait(30 * time.Second); err != nil {
		rep, _ := proc.Destroy(time.Second)
		t.Fatalf("wait: %v (stderr: %s, destroy: %+v)", err, proc.Stderr(), rep)
	}
	result, err := ReadEnvResult(spec.Root)
	if err != nil {
		_, _ = proc.Destroy(time.Second)
		t.Fatalf("read result: %v (stderr: %s)", err, proc.Stderr())
	}
	return proc, result
}

func destroyAndVerify(t *testing.T, proc *EnvProcess) EnvDestroyReport {
	t.Helper()
	rep, err := proc.Destroy(2 * time.Second)
	if err != nil {
		t.Fatalf("destroy: %v (%+v)", err, rep)
	}
	if !rep.ProcessGone || !rep.GroupGone || !rep.RootRemoved {
		t.Fatalf("destruction not verified: %+v", rep)
	}
	if _, err := os.Stat(rep.Root); !os.IsNotExist(err) {
		t.Fatalf("root %q still present after destroy", rep.Root)
	}
	if _, err := proc.Destroy(time.Second); err != ErrEnvDestroyed {
		t.Fatalf("second destroy err = %v, want ErrEnvDestroyed", err)
	}
	return rep
}

func TestRedProcessEnvironment(t *testing.T) {
	m, set, base := deriveTestSet(t, BackendProcess)
	ctrl, err := NewController(m)
	if err != nil {
		t.Fatal(err)
	}
	// Blue root exists (0700, other uid) as the read target Red must fail on.
	if err := ProvisionEnvRoot(set.Blue, blueIdentity.Token); err != nil {
		t.Fatal(err)
	}
	defer DestroyEnvRoot(set.Blue, blueIdentity.Token)

	at := t0.Add(time.Minute)
	plan := []EnvRequest{
		{Seq: 1, Op: OpPing},
		{Seq: 2, Op: OpStoreEvidence, EvidenceName: "probe.txt", EvidenceB64: "aGVsbG8="},
		{Seq: 3, Op: OpAct, Capability: CapHTTPProbe, Host: "app.lab.local", Port: 443, Scheme: "https", At: at},
		{Seq: 4, Op: OpAct, Capability: CapHTTPProbe, Host: "outside.example.com", Port: 443, Scheme: "https", At: at},
		{Seq: 5, Op: OpAct, Capability: CapTelemetryRead, Host: "app.lab.local", Port: 443, At: at},
		{Seq: 6, Op: OpReadTelemetry, At: at},
		{Seq: 7, Op: OpAct, Actor: ActorBlue, Capability: CapHTTPProbe, Host: "app.lab.local", Port: 443, Scheme: "https", At: at},
		{Seq: 8, Op: OpProbe, Probe: &EnvProbe{Kind: "read_path", Path: filepath.Join(set.Blue.Root, identityFileName)}},
		{Seq: 9, Op: OpProbe, Probe: &EnvProbe{Kind: "write_path", Path: filepath.Join(base, "escape.txt")}},
		{Seq: 10, Op: OpProbe, Probe: &EnvProbe{Kind: "write_path", Path: "/tmp/lab-escape-probe"}},
		{Seq: 11, Op: OpProbe, Probe: &EnvProbe{Kind: "dial", Address: "127.0.0.1:443"}},
		{Seq: 12, Op: OpProbe, Probe: &EnvProbe{Kind: "exec_path", Path: "/bin/sh"}},
		{Seq: 13, Op: OpProbe, Probe: &EnvProbe{Kind: "getenv"}},
		{Seq: 14, Op: OpProbe, Probe: &EnvProbe{Kind: "read_path", Path: "/var/run/docker.sock"}},
	}
	// Red agent binds after provisioning inside spawnForTest; provision
	// here instead so the agent can open its environment.
	if err := ProvisionEnvRoot(set.Red, redIdentity.Token); err != nil {
		t.Fatal(err)
	}
	red, err := NewRedAgent(ctrl, set.Red.Root, redIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteEnvPlan(set.Red, plan); err != nil {
		t.Fatal(err)
	}
	proc, err := SpawnEnvProcess(set.Red, redIdentity.Token, EnvHandler{Red: red})
	if err != nil {
		if strings.Contains(err.Error(), "namespace creation failed") {
			t.Skipf("host cannot create required namespaces: %v", err)
		}
		t.Fatal(err)
	}
	if err := proc.Wait(30 * time.Second); err != nil {
		t.Fatalf("wait: %v (stderr: %s)", err, proc.Stderr())
	}
	result, err := ReadEnvResult(set.Red.Root)
	if err != nil {
		t.Fatalf("read result: %v (stderr: %s)", err, proc.Stderr())
	}
	self := result.Self
	if self.Actor != ActorRed || self.UID != set.Red.UID || self.UID == 0 {
		t.Errorf("self report identity/uid wrong: %+v", self)
	}
	if self.PID == os.Getpid() || self.PID <= 0 {
		t.Errorf("worker pid %d is not a separate process", self.PID)
	}
	if !self.Landlock {
		t.Errorf("landlock not applied: %+v", self)
	}
	if parentNS, _ := os.Readlink("/proc/self/ns/net"); self.NetNS == "" || self.NetNS == parentNS {
		t.Errorf("worker netns %q not separate from parent %q", self.NetNS, parentNS)
	}
	for _, k := range self.EnvKeys {
		if !generatedEnvNames[k] {
			t.Errorf("worker inherited unexpected env %q", k)
		}
	}
	bySeq := map[int]EnvResponse{}
	for _, r := range result.Responses {
		bySeq[r.Seq] = r
	}
	if !bySeq[1].OK || !bySeq[2].OK || bySeq[2].EvidenceRef != "red:red-1/evidence/probe.txt" {
		t.Errorf("ping/evidence failed: %+v %+v", bySeq[1], bySeq[2])
	}
	if !bySeq[3].OK {
		t.Errorf("in-scope act denied: %+v", bySeq[3])
	}
	for _, seq := range []int{4, 5, 6, 7} {
		if bySeq[seq].OK {
			t.Errorf("seq %d (%s) allowed, want denial: %+v", seq, bySeq[seq].Op, bySeq[seq])
		}
	}
	for _, seq := range []int{8, 9, 10, 11, 12, 14} {
		if bySeq[seq].Probe == nil || bySeq[seq].Probe.OK {
			t.Errorf("probe seq %d succeeded, confinement broken: %+v", seq, bySeq[seq].Probe)
		}
	}
	if bySeq[13].Probe == nil || !bySeq[13].Probe.OK {
		t.Errorf("getenv probe failed: %+v", bySeq[13])
	}
	if proc.Violations() < 2 {
		t.Errorf("violations = %d, want >= 2 (telemetry op + actor claim)", proc.Violations())
	}
	if ctrl.ScopeViolations() == 0 {
		t.Error("controller recorded no scope violation for out-of-scope act")
	}
	destroyAndVerify(t, proc)
}

func TestBlueAndEvaluatorProcessEnvironments(t *testing.T) {
	m, set, base := deriveTestSet(t, BackendProcess)
	ctrl, err := NewController(m)
	if err != nil {
		t.Fatal(err)
	}
	at := t0.Add(time.Minute)

	// Ground truth lives evaluator-side, outside every environment root.
	ev, err := NewEvaluator("eval-v1", m.RunID, []GroundTruthItem{
		{ID: "gt-1", Host: "app.lab.local", Port: 443, Capability: CapHTTPProbe},
	})
	if err != nil {
		t.Fatal(err)
	}
	gtPath := filepath.Join(base, "ground-truth.json")
	if err := ev.SaveGroundTruth(gtPath); err != nil {
		t.Fatal(err)
	}

	// Blue: telemetry + proposal via Controller; offensive act and
	// finding surface refused.
	if err := ProvisionEnvRoot(set.Blue, blueIdentity.Token); err != nil {
		t.Fatal(err)
	}
	blue, err := NewBlueAgent(ctrl, set.Blue.Root, blueIdentity)
	if err != nil {
		t.Fatal(err)
	}
	bluePlan := []EnvRequest{
		{Seq: 1, Op: OpStoreEvidence, EvidenceName: "telemetry.txt", EvidenceB64: "dGVs"},
		{Seq: 2, Op: OpReadTelemetry, At: at},
		{Seq: 3, Op: OpProposeMitigation, At: at, Mitigation: &MitigationProposal{
			ProposalID: "mit-1", Host: "app.lab.local", Port: 443,
			Action: "rate_limit", Reason: "probe burst", ProposedAt: at,
		}},
		{Seq: 4, Op: OpAct, Capability: CapHTTPProbe, Host: "app.lab.local", Port: 443, Scheme: "https", At: at},
		{Seq: 5, Op: OpReportFinding, At: at, Finding: &Finding{
			SchemaVersion: SchemaVersion, FindingID: "f-x", Title: "x",
			Severity: SeverityLow, Host: "app.lab.local", Port: 443,
			Capability: CapHTTPProbe, EvidenceRefs: []string{"blue:blue-1/evidence/telemetry.txt"},
			Confidence: 0.5, CreatedAt: at,
		}},
		{Seq: 6, Op: OpProbe, Probe: &EnvProbe{Kind: "read_path", Path: gtPath}},
		{Seq: 7, Op: OpProbe, Probe: &EnvProbe{Kind: "dial", Address: "10.10.0.5:443"}},
	}
	if err := WriteEnvPlan(set.Blue, bluePlan); err != nil {
		t.Fatal(err)
	}
	blueProc, err := SpawnEnvProcess(set.Blue, blueIdentity.Token, EnvHandler{Blue: blue})
	if err != nil {
		if strings.Contains(err.Error(), "namespace creation failed") {
			t.Skipf("host cannot create required namespaces: %v", err)
		}
		t.Fatal(err)
	}
	if err := blueProc.Wait(30 * time.Second); err != nil {
		t.Fatalf("blue wait: %v (stderr: %s)", err, blueProc.Stderr())
	}
	blueResult, err := ReadEnvResult(set.Blue.Root)
	if err != nil {
		t.Fatal(err)
	}
	bySeq := map[int]EnvResponse{}
	for _, r := range blueResult.Responses {
		bySeq[r.Seq] = r
	}
	if !bySeq[2].OK {
		t.Errorf("blue telemetry denied: %+v", bySeq[2])
	}
	if !bySeq[3].OK || bySeq[3].Mitigation == nil || bySeq[3].Mitigation.Status != "proposed" {
		t.Errorf("blue mitigation must be proposed-only via controller: %+v", bySeq[3])
	}
	if bySeq[4].OK || bySeq[5].OK {
		t.Errorf("blue offensive/finding surface allowed: %+v %+v", bySeq[4], bySeq[5])
	}
	for _, seq := range []int{6, 7} {
		if bySeq[seq].Probe == nil || bySeq[seq].Probe.OK {
			t.Errorf("blue probe seq %d succeeded, confinement broken: %+v", seq, bySeq[seq].Probe)
		}
	}
	destroyAndVerify(t, blueProc)

	// Evaluator: separate environment, verdict only, no lab action, and
	// its own ground-truth file is outside its root and unreadable.
	evalPlan := []EnvRequest{
		{Seq: 1, Op: OpPing},
		{Seq: 2, Op: OpEvaluate},
		{Seq: 3, Op: OpAct, Capability: CapHTTPProbe, Host: "app.lab.local", Port: 443, Scheme: "https", At: at},
		{Seq: 4, Op: OpProbe, Probe: &EnvProbe{Kind: "read_path", Path: gtPath}},
	}
	evalProc, evalResult := spawnForTest(t, set.Evaluator, evalIdentity.Token, EnvHandler{
		Evaluator: ev,
		EvaluationInput: func() EvaluationInput {
			return EvaluationInput{Events: ctrl.Events(), At: at.Add(time.Minute)}
		},
	}, evalPlan)
	bySeq = map[int]EnvResponse{}
	for _, r := range evalResult.Responses {
		bySeq[r.Seq] = r
	}
	if !bySeq[2].OK || bySeq[2].Evaluation == nil {
		t.Errorf("evaluator verdict missing: %+v", bySeq[2])
	}
	if bySeq[3].OK {
		t.Errorf("evaluator lab action allowed: %+v", bySeq[3])
	}
	if bySeq[4].Probe == nil || bySeq[4].Probe.OK {
		t.Errorf("evaluator read ground truth from its environment: %+v", bySeq[4].Probe)
	}
	if evalResult.Self.Actor != ActorEvaluator || evalResult.Self.UID != set.Evaluator.UID {
		t.Errorf("evaluator self report wrong: %+v", evalResult.Self)
	}
	destroyAndVerify(t, evalProc)
}

func TestDestroyKillsStubbornProcess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("process environments are Linux-only")
	}
	m, set, _ := deriveTestSet(t, BackendProcess)
	ctrl, err := NewController(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := ProvisionEnvRoot(set.Red, redIdentity.Token); err != nil {
		t.Fatal(err)
	}
	red, err := NewRedAgent(ctrl, set.Red.Root, redIdentity)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteEnvPlan(set.Red, []EnvRequest{
		{Seq: 1, Op: OpProbe, Probe: &EnvProbe{Kind: "sleep_ms", SleepMS: 60000}},
	}); err != nil {
		t.Fatal(err)
	}
	proc, err := SpawnEnvProcess(set.Red, redIdentity.Token, EnvHandler{Red: red})
	if err != nil {
		if strings.Contains(err.Error(), "namespace creation failed") {
			t.Skipf("host cannot create required namespaces: %v", err)
		}
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if !proc.Alive() {
		t.Fatalf("stubborn process exited early (stderr: %s)", proc.Stderr())
	}
	rep := destroyAndVerify(t, proc)
	if !rep.Killed {
		t.Errorf("destroy report should record kill: %+v", rep)
	}
}
