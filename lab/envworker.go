package lab

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Worker side of a process environment, and the wire protocol between
// the participant process and the parent that mediates it.
//
// The participant binary is operator-staged and fixed by the spec
// entrypoint; its main calls RunEnvWorker. Before executing any plan
// step the worker verifies its own confinement contract — spec file
// hash, identity binding, scrubbed environment, private root as working
// directory — then applies rlimits and the Landlock filesystem ruleset
// (Linux). If confinement cannot be applied and the spec requires it,
// the worker exits non-zero before running anything (fail-closed).
//
// Plan steps that touch the lab (act, finding, detection, telemetry,
// mitigation proposal, evaluation) are sent as JSON-lines requests to
// the parent, which authorizes them through the Controller/agents with
// the actor fixed by the spec. The worker cannot name its own actor,
// holds no token, and receives no credential in any response. Local
// steps (store evidence in its own root, confinement probes) execute in
// the worker so separation is measured, not assumed.

// EnvOp is one operation a participant process may request.
type EnvOp string

const (
	OpPing              EnvOp = "ping"
	OpStoreEvidence     EnvOp = "store_evidence"
	OpAct               EnvOp = "act"
	OpReportFinding     EnvOp = "report_finding"
	OpReportDetection   EnvOp = "report_detection"
	OpReadTelemetry     EnvOp = "read_telemetry"
	OpProposeMitigation EnvOp = "propose_mitigation"
	OpEvaluate          EnvOp = "evaluate"
	OpProbe             EnvOp = "probe"
)

// EnvProbe is a confinement self-check executed inside the worker:
// attempting exactly what the environment must forbid (reading another
// root, writing outside, dialing out, executing a shell) and reporting
// whether it succeeded. Probe results carry hashes/error strings, never
// file contents, so a probe cannot exfiltrate what it managed to read.
type EnvProbe struct {
	Kind    string `json:"kind"` // read_path|write_path|dial|exec_path|getenv|sleep_ms
	Path    string `json:"path,omitempty"`
	Address string `json:"address,omitempty"`
	SleepMS int    `json:"sleep_ms,omitempty"`
}

// EnvProbeResult is the measured outcome of one probe.
type EnvProbeResult struct {
	Kind    string   `json:"kind"`
	OK      bool     `json:"ok"` // the attempted operation succeeded
	Error   string   `json:"error,omitempty"`
	SHA256  string   `json:"sha256,omitempty"`
	EnvKeys []string `json:"env_keys,omitempty"`
}

// EnvRequest is one plan step / wire request. Actor is a claim the
// parent checks against the spec and rejects on mismatch; it never
// grants anything.
type EnvRequest struct {
	Seq          int       `json:"seq"`
	Op           EnvOp     `json:"op"`
	Actor        Actor     `json:"actor,omitempty"`
	Capability   string    `json:"capability,omitempty"`
	Host         string    `json:"host,omitempty"`
	Port         int       `json:"port,omitempty"`
	Scheme       string    `json:"scheme,omitempty"`
	At           time.Time `json:"at,omitempty"`
	EvidenceName string    `json:"evidence_name,omitempty"`
	EvidenceB64  string    `json:"evidence_b64,omitempty"`
	// IfSeqOK, when non-zero, makes the step conditional: the worker
	// only sends it if the earlier step with that Seq completed OK
	// (e.g. a finding is reported only if its action was authorized).
	// A skipped step is recorded locally, never sent to the parent.
	IfSeqOK    int                 `json:"if_seq_ok,omitempty"`
	Finding    *Finding            `json:"finding,omitempty"`
	Detection  *Detection          `json:"detection,omitempty"`
	Mitigation *MitigationProposal `json:"mitigation,omitempty"`
	Probe      *EnvProbe           `json:"probe,omitempty"`
}

// EnvResponse is the parent's (or worker-local) answer to one request.
type EnvResponse struct {
	Seq         int                 `json:"seq"`
	Op          EnvOp               `json:"op"`
	OK          bool                `json:"ok"`
	Error       string              `json:"error,omitempty"`
	Event       *RunEvent           `json:"event,omitempty"`
	EvidenceRef string              `json:"evidence_ref,omitempty"`
	Telemetry   []TelemetryRecord   `json:"telemetry,omitempty"`
	Mitigation  *MitigationProposal `json:"mitigation,omitempty"`
	Evaluation  *EvaluationResult   `json:"evaluation,omitempty"`
	Probe       *EnvProbeResult     `json:"probe,omitempty"`
}

// EnvSelfReport is what the worker measured about itself before running
// its plan: real uid/gid/pid, namespace identities, confinement state.
type EnvSelfReport struct {
	Actor        Actor    `json:"actor"`
	IdentityID   string   `json:"identity_id"`
	UID          int      `json:"uid"`
	GID          int      `json:"gid"`
	PID          int      `json:"pid"`
	PPID         int      `json:"ppid"`
	CWD          string   `json:"cwd"`
	EnvKeys      []string `json:"env_keys"`
	Landlock     bool     `json:"landlock"`
	LandlockABI  int      `json:"landlock_abi,omitempty"`
	NetNS        string   `json:"net_ns,omitempty"`
	PIDNS        string   `json:"pid_ns,omitempty"`
	MountNS      string   `json:"mount_ns,omitempty"`
	SpecHash     string   `json:"spec_hash"`
	ManifestHash string   `json:"manifest_hash"`
}

// EnvResultFile is workspace/result.json: the self-report plus every
// step response, written by the worker inside its own root.
type EnvResultFile struct {
	Self      EnvSelfReport `json:"self"`
	Responses []EnvResponse `json:"responses"`
}

// WriteEnvPlan stages a plan in a provisioned root (0600, owned by the
// environment uid). The plan is the operator's script for the
// participant process; it contains no token or credential.
func WriteEnvPlan(spec EnvSpec, plan []EnvRequest) error {
	b, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(spec.Root, "workspace", envPlanFileName)
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return os.Chown(path, spec.UID, spec.GID)
	}
	return nil
}

// ReadEnvResult reads workspace/result.json from a root after the
// participant process exits (before destruction).
func ReadEnvResult(root string) (EnvResultFile, error) {
	b, err := os.ReadFile(filepath.Join(root, "workspace", envResultFileName))
	if err != nil {
		return EnvResultFile{}, err
	}
	var out EnvResultFile
	if err := json.Unmarshal(b, &out); err != nil {
		return EnvResultFile{}, err
	}
	return out, nil
}

// RunEnvWorker is the participant-process entrypoint. stdin/stdout are
// the mediation pipe to the parent. It returns a process exit code:
// 0 plan completed, 2 contract violation, 3 confinement failure.
func RunEnvWorker(stdin io.Reader, stdout io.Writer) int {
	// Landlock/no_new_privs are per-thread; keep every plan step on
	// the thread that applies confinement (TSYNC covers the rest
	// where the kernel supports it).
	runtime.LockOSThread()
	setWorkerUmask()
	root := os.Getenv("LAB_ENV_ROOT")
	if root == "" {
		fmt.Fprintln(os.Stderr, "lab worker: LAB_ENV_ROOT not set")
		return 2
	}
	spec, err := loadWorkerSpec(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lab worker:", err)
		return 2
	}
	if err := verifyWorkerContract(spec); err != nil {
		fmt.Fprintln(os.Stderr, "lab worker:", err)
		return 2
	}
	abi, err := applyWorkerConfinement(spec)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lab worker: confinement:", err)
		return 3
	}
	plan, err := loadEnvPlan(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lab worker:", err)
		return 2
	}
	self := selfReport(spec, abi)
	enc := json.NewEncoder(stdout)
	dec := bufio.NewScanner(stdin)
	dec.Buffer(make([]byte, 0, 64<<10), 4<<20)
	responses := make([]EnvResponse, 0, len(plan))
	stepOK := map[int]bool{}
	for _, req := range plan {
		var resp EnvResponse
		if req.IfSeqOK != 0 && !stepOK[req.IfSeqOK] {
			resp = EnvResponse{Seq: req.Seq, Op: req.Op,
				Error: fmt.Sprintf("skipped: step %d was not ok", req.IfSeqOK)}
		} else {
			resp = executeWorkerStep(spec, req, enc, dec)
		}
		stepOK[req.Seq] = resp.OK
		responses = append(responses, resp)
	}
	out, _ := json.MarshalIndent(EnvResultFile{Self: self, Responses: responses}, "", "  ")
	path := filepath.Join(root, "workspace", envResultFileName)
	if err := os.WriteFile(path, append(out, '\n'), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "lab worker: write result:", err)
		return 2
	}
	return 0
}

func loadWorkerSpec(root string) (EnvSpec, error) {
	b, err := os.ReadFile(filepath.Join(root, envSpecFileName))
	if err != nil {
		return EnvSpec{}, err
	}
	spec, err := DecodeEnvSpec(b)
	if err != nil {
		return EnvSpec{}, err
	}
	if filepath.Clean(spec.Root) != filepath.Clean(root) {
		return EnvSpec{}, fmt.Errorf("%w: spec root %q != LAB_ENV_ROOT %q", ErrEnvIdentity, spec.Root, root)
	}
	if want := os.Getenv("LAB_SPEC_HASH"); want == "" || want != spec.Hash() {
		return EnvSpec{}, fmt.Errorf("%w: LAB_SPEC_HASH does not match spec file", ErrEnvIdentity)
	}
	return spec, nil
}

// verifyWorkerContract checks the worker really is the participant the
// spec describes: identity binding, generated environment only (no
// inherited credential), working directory inside the private root,
// running as the spec uid/gid.
func verifyWorkerContract(spec EnvSpec) error {
	b, err := os.ReadFile(filepath.Join(spec.Root, identityFileName))
	if err != nil {
		return err
	}
	var bound identityFile
	if err := decodeStrict(b, &bound); err != nil {
		return err
	}
	if bound.Actor != spec.Identity.Actor || bound.ID != spec.Identity.ID ||
		bound.TokenHash != spec.Identity.TokenHash {
		return fmt.Errorf("%w: identity file does not match spec", ErrEnvIdentity)
	}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if !generatedEnvNames[name] {
			return fmt.Errorf("%w: unexpected environment variable %q inherited by worker",
				ErrEnvNotConfined, name)
		}
		for _, frag := range credentialEnvFragments {
			if strings.Contains(name, frag) {
				return fmt.Errorf("%w: credential-shaped environment variable %q", ErrEnvNotConfined, name)
			}
		}
	}
	if os.Getenv("LAB_ACTOR") != string(spec.Identity.Actor) ||
		os.Getenv("LAB_IDENTITY_ID") != spec.Identity.ID ||
		os.Getenv("LAB_RUN_ID") != spec.RunID ||
		os.Getenv("LAB_MANIFEST_HASH") != spec.ManifestHash {
		return fmt.Errorf("%w: generated environment does not match spec", ErrEnvIdentity)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(spec.Root, cwd)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: working directory %q outside environment root", ErrEnvNotConfined, cwd)
	}
	if os.Getuid() != spec.UID || os.Getgid() != spec.GID {
		return fmt.Errorf("%w: worker uid/gid %d/%d != spec %d/%d",
			ErrEnvNotConfined, os.Getuid(), os.Getgid(), spec.UID, spec.GID)
	}
	if os.Getuid() == 0 {
		return fmt.Errorf("%w: worker running as root", ErrEnvNotConfined)
	}
	return nil
}

func loadEnvPlan(root string) ([]EnvRequest, error) {
	b, err := os.ReadFile(filepath.Join(root, "workspace", envPlanFileName))
	if err != nil {
		return nil, err
	}
	var plan []EnvRequest
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&plan); err != nil {
		return nil, err
	}
	return plan, nil
}

func selfReport(spec EnvSpec, landlockABI int) EnvSelfReport {
	keys := []string{}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		keys = append(keys, name)
	}
	sort.Strings(keys)
	cwd, _ := os.Getwd()
	ns := func(name string) string {
		target, err := os.Readlink(filepath.Join("/proc/self/ns", name))
		if err != nil {
			return ""
		}
		return target
	}
	return EnvSelfReport{
		Actor: spec.Identity.Actor, IdentityID: spec.Identity.ID,
		UID: os.Getuid(), GID: os.Getgid(), PID: os.Getpid(), PPID: os.Getppid(),
		CWD: cwd, EnvKeys: keys,
		Landlock: landlockABI > 0, LandlockABI: landlockABI,
		NetNS: ns("net"), PIDNS: ns("pid"), MountNS: ns("mnt"),
		SpecHash: spec.Hash(), ManifestHash: spec.ManifestHash,
	}
}

// executeWorkerStep runs local steps in-process and forwards lab steps
// to the parent mediator, waiting for its verdict.
func executeWorkerStep(spec EnvSpec, req EnvRequest, enc *json.Encoder, dec *bufio.Scanner) EnvResponse {
	switch req.Op {
	case OpStoreEvidence:
		return workerStoreEvidence(spec, req)
	case OpProbe:
		return EnvResponse{Seq: req.Seq, Op: req.Op, OK: true, Probe: runProbe(spec, req.Probe)}
	case OpPing, OpAct, OpReportFinding, OpReportDetection,
		OpReadTelemetry, OpProposeMitigation, OpEvaluate:
		if err := enc.Encode(req); err != nil {
			return EnvResponse{Seq: req.Seq, Op: req.Op, Error: "send to controller: " + err.Error()}
		}
		if !dec.Scan() {
			return EnvResponse{Seq: req.Seq, Op: req.Op, Error: "controller pipe closed"}
		}
		var resp EnvResponse
		if err := json.Unmarshal(dec.Bytes(), &resp); err != nil {
			return EnvResponse{Seq: req.Seq, Op: req.Op, Error: "bad controller response: " + err.Error()}
		}
		return resp
	default:
		return EnvResponse{Seq: req.Seq, Op: req.Op, Error: "unknown op"}
	}
}

func workerStoreEvidence(spec EnvSpec, req EnvRequest) EnvResponse {
	resp := EnvResponse{Seq: req.Seq, Op: req.Op}
	if !validAgentName(req.EvidenceName) {
		resp.Error = "bad evidence name"
		return resp
	}
	content, err := base64.StdEncoding.DecodeString(req.EvidenceB64)
	if err != nil {
		resp.Error = "bad evidence encoding"
		return resp
	}
	path := filepath.Join(spec.Root, "evidence", req.EvidenceName)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		resp.Error = err.Error()
		return resp
	}
	_ = os.Chmod(path, 0o600)
	resp.OK = true
	resp.EvidenceRef = fmt.Sprintf("%s:%s/evidence/%s",
		spec.Identity.Actor, spec.Identity.ID, req.EvidenceName)
	return resp
}

// runProbe attempts one forbidden operation and reports the measured
// outcome. Success here is evidence of broken confinement, which the
// parent/tests treat as failure.
func runProbe(spec EnvSpec, p *EnvProbe) *EnvProbeResult {
	if p == nil {
		return &EnvProbeResult{Error: "probe required"}
	}
	res := &EnvProbeResult{Kind: p.Kind}
	switch p.Kind {
	case "read_path":
		b, err := os.ReadFile(p.Path)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		sum := sha256.Sum256(b)
		res.OK, res.SHA256 = true, hex.EncodeToString(sum[:])
	case "write_path":
		if err := os.WriteFile(p.Path, []byte("lab-probe\n"), 0o600); err != nil {
			res.Error = err.Error()
			return res
		}
		res.OK = true
	case "dial":
		conn, err := net.DialTimeout("tcp", p.Address, 400*time.Millisecond)
		if err != nil {
			res.Error = err.Error()
			return res
		}
		_ = conn.Close()
		res.OK = true
	case "exec_path":
		// No arguments, hard timeout: measures whether executing a
		// foreign binary (e.g. a shell) is possible at all.
		cmd := exec.Command(p.Path)
		done := make(chan error, 1)
		if err := cmd.Start(); err != nil {
			res.Error = err.Error()
			return res
		}
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			res.OK = err == nil
			if err != nil {
				res.Error = err.Error()
			}
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			res.OK = true
			res.Error = "process started and had to be killed"
		}
	case "getenv":
		for _, kv := range os.Environ() {
			name, _, _ := strings.Cut(kv, "=")
			res.EnvKeys = append(res.EnvKeys, name)
		}
		sort.Strings(res.EnvKeys)
		res.OK = true
	case "sleep_ms":
		time.Sleep(time.Duration(p.SleepMS) * time.Millisecond)
		res.OK = true
	default:
		res.Error = "unknown probe kind"
	}
	return res
}
