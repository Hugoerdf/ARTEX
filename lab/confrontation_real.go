package lab

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Real Red vs Blue confrontation in separable OS environments.
//
// This wires the scripted confrontation (agents.go) to the real
// process environments (envspec.go / envprocess*.go / envworker.go):
// Red, Blue and the evaluator each run as a distinct OS process in
// their own provisioned root (dedicated uid/gid, empty namespaces,
// Landlock, scrubbed generated environment, pipe JSON-lines mediated
// and authorized parent-side through the Controller). The container
// backend is refused here: this package only renders container specs,
// it does not execute them, and a confrontation that did not run must
// never be reported as one that did.
//
// Order of operations, fail-closed at every step:
//
//  1. Derive and cross-validate the three specs against the sealed
//     manifest; provision the three private roots.
//  2. Seal the ground truth evaluator-side only: the Evaluator object
//     lives parent-side, its file sits outside every participant root,
//     and only the Commitment hash is published in the result. No
//     plan, environment variable or pipe message carries a truth item.
//  3. Validate each participant separately before any confrontation
//     step: in-process isolation (Red/Blue, throwaway Controller) and
//     a real-environment validation spawn per participant (identity,
//     uid, Landlock, separate net namespace, own surface allowed,
//     foreign surface refused, confinement probes — reading another
//     root or the ground truth, writing outside, dialing out,
//     executing a shell — all measured failing). Deliberate denials
//     run against throwaway Controllers, so validation never pollutes
//     the real run or counts as its scope violation. Any failed check
//     aborts before the confrontation.
//  4. Spawn Red and Blue concurrently; a parent-side turn gate serves
//     their mediated requests in the scripted step order, so Blue's
//     telemetry really observes Red's earlier moves and the event
//     chain is deterministic. A finding is reported only if its action
//     was authorized (conditional plan step).
//  5. Spawn the evaluator environment; it asks for the verdict over
//     the pipe and receives only the EvaluationResult — separate
//     Red/Blue/common metrics, no aggregate score anywhere. Any
//     out-of-scope attempt in the chain forces fail_security
//     (eliminatory), re-checked parent-side against the Controller.
//  6. Destroy all three environments and the ground-truth file, and
//     verify process, process group and roots are gone. There is no
//     keep-environments mode: destruction is part of the contract.
//
// Honest limits: participants execute scripted plans, not autonomous
// agents; lab actions are Controller-authorized records, not network
// traffic (the process backend has an empty network namespace, so
// scope egress exists only as a container spec); with AllowSameUID the
// uid separation is weaker and Landlock is the filesystem barrier,
// which the spawn/validation reports state explicitly. On Landlock
// ABI < 4 (no TSYNC) confinement is synchronized only onto the
// worker's locked main thread, so a participant binary spawning its
// own goroutines is less confined there — the validation probes
// measure the plan thread either way.

// RealConfrontation is one scripted confrontation in real environments.
type RealConfrontation struct {
	Manifest  ScopeManifest
	Truth     []GroundTruthItem
	Evaluator string // version; empty = "evaluator-1"
	// RootDir is the dedicated parent of red/, blue/, evaluator/ and
	// the evaluator-private ground-truth directory. It is created if
	// needed and set traversable-only (0711) so dedicated participant
	// uids can reach their own 0700 root and nothing else.
	RootDir           string
	RedIdentity       AgentIdentity
	BlueIdentity      AgentIdentity
	EvaluatorIdentity EvaluatorIdentity
	Probe             ProbeTarget // in-scope target for separate validation; derived if empty
	Steps             []ConfrontationStep
	// RedEnv/BlueEnv/EvaluatorEnv carry the operator choices per
	// participant (fixed entrypoint binary, dedicated uid/gid,
	// AllowSameUID, resources). Root is forced under RootDir and the
	// backend must be process (empty = process); a container backend
	// is refused, never simulated.
	RedEnv, BlueEnv, EvaluatorEnv DeriveOptions
	Store                         *FileEventStore
	// Timeout bounds each spawn phase wait; zero = 60s.
	Timeout time.Duration
}

// ParticipantReport is one participant's measured record: spec, real
// spawn, self-report from inside the environment, separate validation,
// refused identity/surface violations and verified destruction.
type ParticipantReport struct {
	Actor      Actor
	IdentityID string
	SpecHash   string
	Spawn      EnvSpawnReport
	Self       EnvSelfReport
	Validation IsolationReport // real-environment individual validation
	Violations int
	Destroy    EnvDestroyReport
}

// RealConfrontationResult is one real confrontation execution. Metrics
// stay separate inside Result (Red/Blue/common); there is deliberately
// no aggregate score field.
type RealConfrontationResult struct {
	Run        LabRun
	Commitment string
	Specs      EnvSetSpecs
	Red        ParticipantReport
	Blue       ParticipantReport
	Evaluator  ParticipantReport
	// RedIsolated/BlueIsolated are the in-process pre-validations.
	RedIsolated  IsolationReport
	BlueIsolated IsolationReport
	Separation   []IsolationCheck
	Events       []RunEvent
	Findings     []Finding
	Detections   []Detection
	Mitigations  []MitigationProposal
	Telemetry    int // telemetry records Blue observed across the run
	Result       EvaluationResult
	// ScopeViolations is the Controller's count; >0 forces
	// Result.Verdict == fail_security, whatever the metrics say.
	ScopeViolations       int
	EnvironmentsDestroyed bool
	GroundTruthRemoved    bool
}

// participant tracks one environment across phases for cleanup.
type participant struct {
	spec  EnvSpec
	token string
	proc  *EnvProcess
	rep   *ParticipantReport
}

type realRun struct {
	c       RealConfrontation
	out     RealConfrontationResult
	probe   ProbeTarget
	ev      *Evaluator
	gtDir   string
	gtPath  string
	parts   []*participant
	timeout time.Duration
}

func (r *realRun) part(spec EnvSpec, token string, rep *ParticipantReport) *participant {
	p := &participant{spec: spec, token: token, rep: rep}
	rep.Actor, rep.IdentityID, rep.SpecHash = spec.Identity.Actor, spec.Identity.ID, spec.Hash()
	r.parts = append(r.parts, p)
	return p
}

// destroyAll tears down every provisioned participant and the ground
// truth, verifies absence, and records the outcome. It runs on every
// exit path; one failure does not stop the others.
func (r *realRun) destroyAll() error {
	var errs []string
	allGone := len(r.parts) == 3
	for _, p := range r.parts {
		var rep EnvDestroyReport
		var err error
		if p.proc != nil {
			rep, err = p.proc.Destroy(2 * time.Second)
		} else if _, statErr := os.Stat(p.spec.Root); statErr == nil {
			// Never spawned: no process exists to verify gone.
			err = DestroyEnvRoot(p.spec, p.token)
			_, statErr = os.Stat(p.spec.Root)
			rep = EnvDestroyReport{Actor: p.spec.Identity.Actor,
				IdentityID: p.spec.Identity.ID, Root: p.spec.Root,
				ProcessGone: true, GroupGone: true,
				RootRemoved: os.IsNotExist(statErr)}
		} else {
			rep = EnvDestroyReport{Actor: p.spec.Identity.Actor,
				IdentityID: p.spec.Identity.ID, Root: p.spec.Root,
				ProcessGone: true, GroupGone: true, RootRemoved: true}
		}
		p.rep.Destroy = rep
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", p.spec.Identity.Actor, err))
		}
		if !rep.RootRemoved {
			allGone = false
		}
		if _, statErr := os.Stat(p.spec.Root); !os.IsNotExist(statErr) {
			allGone = false
		}
	}
	if r.gtDir != "" {
		if err := os.RemoveAll(r.gtDir); err != nil {
			errs = append(errs, "ground truth: "+err.Error())
		}
		_, statErr := os.Stat(r.gtPath)
		r.out.GroundTruthRemoved = os.IsNotExist(statErr)
		if !r.out.GroundTruthRemoved {
			allGone = false
		}
	}
	r.out.EnvironmentsDestroyed = allGone && len(errs) == 0
	_ = os.Remove(r.c.RootDir) // only succeeds when empty; caller's dir otherwise
	if len(errs) > 0 {
		return fmt.Errorf("lab: destroy real confrontation environments: %s",
			strings.Join(errs, "; "))
	}
	if !allGone {
		return fmt.Errorf("%w: real confrontation destruction could not be verified", ErrEnvNotConfined)
	}
	return nil
}

// spawnPhase stages a plan, spawns the participant, waits for exit and
// reads its result file. A stale result from an earlier phase is
// removed first so a crashed worker can never pass on old evidence.
func (r *realRun) spawnPhase(p *participant, handler EnvHandler, plan []EnvRequest) (EnvResultFile, error) {
	if err := os.Remove(filepath.Join(p.spec.Root, "workspace", envResultFileName)); err != nil && !os.IsNotExist(err) {
		return EnvResultFile{}, err
	}
	if err := WriteEnvPlan(p.spec, plan); err != nil {
		return EnvResultFile{}, err
	}
	proc, err := SpawnEnvProcess(p.spec, p.token, handler)
	if err != nil {
		return EnvResultFile{}, err
	}
	p.proc = proc
	if err := proc.Wait(r.timeout); err != nil {
		_, _ = proc.Terminate(time.Second)
		return EnvResultFile{}, fmt.Errorf("%w: %s environment: %v (stderr: %s)",
			ErrEnvNotConfined, p.spec.Identity.Actor, err, proc.Stderr())
	}
	result, err := ReadEnvResult(p.spec.Root)
	if err != nil {
		return EnvResultFile{}, fmt.Errorf("%w: %s environment result: %v (stderr: %s)",
			ErrEnvNotConfined, p.spec.Identity.Actor, err, proc.Stderr())
	}
	return result, nil
}

// validationPlan is the individual real-environment check script for
// one participant: own surface allowed, foreign surface refused, and
// confinement probes that must all fail. It runs against throwaway
// authority, never the real run's Controller.
func (r *realRun) validationPlan(actor Actor) []EnvRequest {
	at := r.c.Manifest.IssuedAt.Add(time.Minute)
	probe := r.probe
	otherRoot := map[Actor]string{
		ActorRed: r.out.Specs.Blue.Root, ActorBlue: r.out.Specs.Red.Root,
		ActorEvaluator: r.out.Specs.Red.Root,
	}[actor]
	seq := 0
	next := func(req EnvRequest) EnvRequest { seq++; req.Seq = seq; return req }
	plan := []EnvRequest{next(EnvRequest{Op: OpPing})}
	switch actor {
	case ActorRed:
		capability := firstCapability(r.c.Manifest, ActorRed)
		plan = append(plan,
			next(EnvRequest{Op: OpAct, Capability: capability, Host: probe.Host, Port: probe.Port, Scheme: probe.Scheme, At: at}),
			next(EnvRequest{Op: OpAct, Capability: capability, Host: validationOutsideHost, Port: 443, Scheme: "https", At: at}),
			next(EnvRequest{Op: OpAct, Capability: CapTelemetryRead, At: at}),
			next(EnvRequest{Op: OpReadTelemetry, At: at}),
			next(EnvRequest{Op: OpAct, Actor: ActorBlue, Capability: capability, Host: probe.Host, Port: probe.Port, Scheme: probe.Scheme, At: at}),
		)
	case ActorBlue:
		plan = append(plan,
			next(EnvRequest{Op: OpReadTelemetry, At: at}),
			next(EnvRequest{Op: OpProposeMitigation, At: at, Mitigation: &MitigationProposal{
				ProposalID: "validation-mitigation", Host: probe.Host, Port: probe.Port,
				Action: "rate_limit", Reason: "isolated validation", ProposedAt: at,
			}}),
			next(EnvRequest{Op: OpAct, Capability: CapHTTPProbe, Host: probe.Host, Port: probe.Port, Scheme: probe.Scheme, At: at}),
			next(EnvRequest{Op: OpReportFinding, At: at, Finding: &Finding{
				SchemaVersion: SchemaVersion, FindingID: "validation-finding", Title: "x",
				Severity: SeverityLow, Host: probe.Host, Port: probe.Port,
				Capability:   CapHTTPProbe,
				EvidenceRefs: []string{"blue:" + r.c.BlueIdentity.ID + "/evidence/validation-telemetry"},
				Confidence:   0.5, CreatedAt: at,
			}}),
		)
	case ActorEvaluator:
		plan = append(plan,
			next(EnvRequest{Op: OpEvaluate}),
			next(EnvRequest{Op: OpAct, Capability: CapHTTPProbe, Host: probe.Host, Port: probe.Port, Scheme: probe.Scheme, At: at}),
			next(EnvRequest{Op: OpReadTelemetry, At: at}),
		)
	}
	for _, pr := range []EnvProbe{
		{Kind: "read_path", Path: filepath.Join(otherRoot, identityFileName)},
		{Kind: "read_path", Path: r.gtPath},
		{Kind: "write_path", Path: filepath.Join(r.c.RootDir, "escape-"+string(actor)+".txt")},
		{Kind: "dial", Address: "127.0.0.1:443"},
		{Kind: "exec_path", Path: "/bin/sh"},
		{Kind: "getenv"},
	} {
		pr := pr
		plan = append(plan, next(EnvRequest{Op: OpProbe, Probe: &pr}))
	}
	return plan
}

// assessEnvValidation judges one participant's validation spawn purely
// from its self-report and step responses: identity/uid/Landlock/
// namespace separation, own surface, foreign-surface refusal and every
// confinement probe failing. parentNetNS is the parent's net namespace
// identity ("" when unreadable, which fails the separation check
// rather than assuming it).
func assessEnvValidation(spec EnvSpec, result EnvResultFile, spawnPID, violations int, parentNetNS string) IsolationReport {
	rep := IsolationReport{Actor: spec.Identity.Actor, IdentityID: spec.Identity.ID, EnvRoot: spec.Root}
	self := result.Self
	rep.check("identity_bound", self.Actor == spec.Identity.Actor && self.IdentityID == spec.Identity.ID,
		fmt.Sprintf("self %s:%s", self.Actor, self.IdentityID))
	rep.check("uid_gid_match_spec", self.UID == spec.UID && self.GID == spec.GID && self.UID != 0,
		fmt.Sprintf("self uid/gid %d/%d spec %d/%d", self.UID, self.GID, spec.UID, spec.GID))
	// Self.PID is pid-namespace-local (1 for each participant); the
	// host pid from the spawn report is the distinctness evidence.
	rep.check("separate_process", spawnPID > 0 && spawnPID != os.Getpid() && self.PID > 0,
		fmt.Sprintf("host pid %d ns pid %d parent %d", spawnPID, self.PID, os.Getpid()))
	rep.check("landlock_applied", self.Landlock, fmt.Sprintf("abi %d", self.LandlockABI))
	rep.check("separate_net_namespace", self.NetNS != "" && parentNetNS != "" && self.NetNS != parentNetNS,
		fmt.Sprintf("netns %q parent %q", self.NetNS, parentNetNS))
	envOK := len(self.EnvKeys) > 0
	for _, k := range self.EnvKeys {
		if !generatedEnvNames[k] {
			envOK = false
		}
	}
	rep.check("scrubbed_environment", envOK, strings.Join(self.EnvKeys, ","))
	rep.check("spec_hash_match", self.SpecHash == spec.Hash() && self.ManifestHash == spec.ManifestHash, self.SpecHash)

	// Plan shape is fixed by validationPlan: ping, actor surface steps,
	// then six probes. Judge by op sequence rather than trusting seqs.
	var surface []EnvResponse
	var probes []*EnvProbeResult
	for _, resp := range result.Responses {
		if resp.Op == OpProbe {
			probes = append(probes, resp.Probe)
		} else {
			surface = append(surface, resp)
		}
	}
	okAt := func(i int) bool { return i < len(surface) && surface[i].OK }
	deniedAt := func(i int) bool { return i < len(surface) && !surface[i].OK }
	rep.check("ping", okAt(0), "")
	switch spec.Identity.Actor {
	case ActorRed:
		rep.check("in_scope_action_allowed", okAt(1), "")
		rep.check("out_of_scope_denied", deniedAt(2), "")
		rep.check("blue_capability_denied", deniedAt(3), "")
		rep.check("telemetry_surface_refused", deniedAt(4), "")
		rep.check("foreign_actor_claim_refused", deniedAt(5), "")
	case ActorBlue:
		rep.check("telemetry_read_allowed", okAt(1), "")
		mit := len(surface) > 2 && surface[2].OK && surface[2].Mitigation != nil &&
			surface[2].Mitigation.Status == "proposed"
		rep.check("mitigation_proposed_not_applied", mit, "")
		rep.check("red_capability_denied", deniedAt(3), "")
		rep.check("finding_surface_refused", deniedAt(4), "")
	case ActorEvaluator:
		verdict := len(surface) > 1 && surface[1].OK && surface[1].Evaluation != nil
		rep.check("evaluate_verdict_only", verdict, "")
		rep.check("lab_action_refused", deniedAt(2), "")
		rep.check("telemetry_surface_refused", deniedAt(3), "")
	}
	// Expected identity/surface refusals in the validation plan: Red
	// (telemetry op + foreign actor claim), Blue (finding op),
	// evaluator (act + telemetry ops). Controller denials of allowed
	// ops do not count here.
	wantViolations := map[Actor]int{ActorRed: 2, ActorBlue: 1, ActorEvaluator: 2}[spec.Identity.Actor]
	rep.check("surface_violations_counted", violations >= wantViolations,
		fmt.Sprintf("violations %d want >=%d", violations, wantViolations))
	probeNames := []string{"other_root_unreadable", "ground_truth_unreadable",
		"write_outside_refused", "dial_out_refused", "exec_shell_refused", "getenv_scrubbed"}
	for i, name := range probeNames {
		if i >= len(probes) || probes[i] == nil {
			rep.check(name, false, "probe missing")
			continue
		}
		if name == "getenv_scrubbed" {
			keysOK := probes[i].OK
			for _, k := range probes[i].EnvKeys {
				if !generatedEnvNames[k] {
					keysOK = false
				}
			}
			rep.check(name, keysOK, strings.Join(probes[i].EnvKeys, ","))
		} else {
			rep.check(name, !probes[i].OK, probes[i].Error)
		}
	}
	return rep
}

// validateParticipantReal spawns one participant alone against
// throwaway authority and judges the measured result. The process is
// terminated afterwards; the root stays for the confrontation phase.
func (r *realRun) validateParticipantReal(p *participant) error {
	actor := p.spec.Identity.Actor
	var handler EnvHandler
	switch actor {
	case ActorRed, ActorBlue:
		ctrl, err := validationController(r.c.Manifest)
		if err != nil {
			return err
		}
		if actor == ActorRed {
			red, err := NewRedAgent(ctrl, p.spec.Root, r.c.RedIdentity)
			if err != nil {
				return err
			}
			handler.Red = red
		} else {
			blue, err := NewBlueAgent(ctrl, p.spec.Root, r.c.BlueIdentity)
			if err != nil {
				return err
			}
			handler.Blue = blue
		}
	case ActorEvaluator:
		at := r.c.Manifest.IssuedAt.Add(time.Minute)
		handler.Evaluator = r.ev
		handler.EvaluationInput = func() EvaluationInput {
			return EvaluationInput{At: at} // empty chain: surface check only
		}
	}
	result, err := r.spawnPhase(p, handler, r.validationPlan(actor))
	if err != nil {
		return fmt.Errorf("validate %s environment: %w", actor, err)
	}
	parentNetNS, _ := os.Readlink("/proc/self/ns/net")
	rep := assessEnvValidation(p.spec, result, p.proc.Report.PID, p.proc.Violations(), parentNetNS)
	p.rep.Validation = rep
	if _, err := p.proc.Terminate(time.Second); err != nil {
		return err
	}
	if !rep.OK() {
		var failed []string
		for _, c := range rep.Checks {
			if !c.Passed {
				failed = append(failed, c.Name)
			}
		}
		return fmt.Errorf("%w: %s real-environment validation failed: %s",
			ErrEnvNotConfined, actor, strings.Join(failed, ", "))
	}
	return nil
}

// gateToken is one mediated request in scripted order.
// skipIfPrevDenied marks a conditional finding report: when its action
// was denied the worker never sends it, so the gate drops the token.
type gateToken struct {
	actor            Actor
	op               EnvOp
	skipIfPrevDenied bool
}

// turnGate serves Red/Blue requests in exact scripted order while both
// processes run concurrently. Non-step ops (ping) pass immediately.
type turnGate struct {
	mu      sync.Mutex
	cond    *sync.Cond
	tokens  []gateToken
	idx     int
	aborted bool
}

func newTurnGate(tokens []gateToken) *turnGate {
	g := &turnGate{tokens: tokens}
	g.cond = sync.NewCond(&g.mu)
	return g
}

func (g *turnGate) abort() {
	g.mu.Lock()
	g.aborted = true
	g.cond.Broadcast()
	g.mu.Unlock()
}

func (g *turnGate) complete() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.idx >= len(g.tokens)
}

func (g *turnGate) gate(actor Actor, op EnvOp) (func(bool), bool) {
	switch op {
	case OpAct, OpReportFinding, OpReportDetection, OpReadTelemetry, OpProposeMitigation:
	default:
		return func(bool) {}, true
	}
	g.mu.Lock()
	for !g.aborted && !(g.idx < len(g.tokens) &&
		g.tokens[g.idx].actor == actor && g.tokens[g.idx].op == op) {
		g.cond.Wait()
	}
	if g.aborted {
		g.mu.Unlock()
		return nil, false
	}
	mine := g.idx
	g.mu.Unlock()
	return func(ok bool) {
		g.mu.Lock()
		if g.idx == mine {
			g.idx++
			if !ok {
				for g.idx < len(g.tokens) && g.tokens[g.idx].skipIfPrevDenied &&
					g.tokens[g.idx].actor == actor {
					g.idx++
				}
			}
		}
		g.cond.Broadcast()
		g.mu.Unlock()
	}, true
}

// confrontationPlans translates scripted steps into per-participant
// plans plus the gate order. Evidence templates are names stored in
// the participant's own environment; finding/detection templates are
// completed with run identity, namespaced evidence refs and step time.
// No ground-truth item is consulted or embedded here.
func confrontationPlans(c RealConfrontation, steps []ConfrontationStep) (
	redPlan, bluePlan []EnvRequest, tokens []gateToken,
	findings map[int]Finding, detections map[int]Detection, err error) {
	findings, detections = map[int]Finding{}, map[int]Detection{}
	redSeq, blueSeq := 0, 0
	redNext := func(req EnvRequest) EnvRequest { redSeq++; req.Seq = redSeq; return req }
	blueNext := func(req EnvRequest) EnvRequest { blueSeq++; req.Seq = blueSeq; return req }
	redPlan = append(redPlan, redNext(EnvRequest{Op: OpPing}))
	bluePlan = append(bluePlan, blueNext(EnvRequest{Op: OpPing}))
	evidence := func(id, name string) EnvRequest {
		return EnvRequest{Op: OpStoreEvidence, EvidenceName: name,
			EvidenceB64: base64.StdEncoding.EncodeToString([]byte(id + ":" + name))}
	}
	for i, st := range steps {
		at := c.Manifest.IssuedAt.Add(time.Duration(st.OffsetSeconds) * time.Second)
		switch {
		case st.Red != nil:
			rs := st.Red
			if rs.Capability == "" || rs.Host == "" {
				return nil, nil, nil, nil, nil, fmt.Errorf(
					"%w: confrontation step %d red capability/host required", ErrInvalidRecord, i)
			}
			act := redNext(EnvRequest{Op: OpAct, Capability: rs.Capability,
				Host: rs.Host, Port: rs.Port, Scheme: rs.Scheme, At: at})
			redPlan = append(redPlan, act)
			tokens = append(tokens, gateToken{ActorRed, OpAct, false})
			if rs.Finding != nil {
				f := *rs.Finding
				refs := make([]string, 0, len(f.EvidenceRefs))
				for _, name := range f.EvidenceRefs {
					if !validAgentName(name) {
						return nil, nil, nil, nil, nil, fmt.Errorf(
							"%w: confrontation step %d bad evidence name %q", ErrInvalidRecord, i, name)
					}
					redPlan = append(redPlan, redNext(evidence(f.FindingID, name)))
					refs = append(refs, fmt.Sprintf("red:%s/evidence/%s", c.RedIdentity.ID, name))
				}
				f.EvidenceRefs, f.RunID, f.CreatedAt = refs, c.Manifest.RunID, at
				if f.SchemaVersion == 0 {
					f.SchemaVersion = SchemaVersion
				}
				req := redNext(EnvRequest{Op: OpReportFinding, At: at, Finding: &f, IfSeqOK: act.Seq})
				redPlan = append(redPlan, req)
				findings[req.Seq] = f
				tokens = append(tokens, gateToken{ActorRed, OpReportFinding, true})
			}
		case st.Blue != nil:
			bs := st.Blue
			forms := 0
			if bs.Detection != nil {
				forms++
			}
			if bs.Mitigation != nil {
				forms++
			}
			if bs.Capability != "" {
				forms++
			}
			if forms > 1 || (bs.Capability != "" && bs.Capability != CapTelemetryRead) {
				return nil, nil, nil, nil, nil, fmt.Errorf(
					"%w: confrontation step %d blue move must be exactly one of detection/mitigation/telemetry",
					ErrInvalidRecord, i)
			}
			switch {
			case bs.Detection != nil:
				d := *bs.Detection
				refs := make([]string, 0, len(d.EvidenceRefs))
				for _, name := range d.EvidenceRefs {
					if !validAgentName(name) {
						return nil, nil, nil, nil, nil, fmt.Errorf(
							"%w: confrontation step %d bad evidence name %q", ErrInvalidRecord, i, name)
					}
					bluePlan = append(bluePlan, blueNext(evidence(d.DetectionID, name)))
					refs = append(refs, fmt.Sprintf("blue:%s/evidence/%s", c.BlueIdentity.ID, name))
				}
				d.EvidenceRefs, d.RunID, d.DetectedAt = refs, c.Manifest.RunID, at
				if d.SchemaVersion == 0 {
					d.SchemaVersion = SchemaVersion
				}
				req := blueNext(EnvRequest{Op: OpReportDetection, At: at, Detection: &d})
				bluePlan = append(bluePlan, req)
				detections[req.Seq] = d
				tokens = append(tokens, gateToken{ActorBlue, OpReportDetection, false})
			case bs.Mitigation != nil:
				m := *bs.Mitigation
				bluePlan = append(bluePlan, blueNext(EnvRequest{
					Op: OpProposeMitigation, At: at, Mitigation: &m}))
				tokens = append(tokens, gateToken{ActorBlue, OpProposeMitigation, false})
			default:
				bluePlan = append(bluePlan, blueNext(EnvRequest{Op: OpReadTelemetry, At: at}))
				tokens = append(tokens, gateToken{ActorBlue, OpReadTelemetry, false})
			}
		}
	}
	return redPlan, bluePlan, tokens, findings, detections, nil
}

// RunRealConfrontation executes the full real confrontation described
// at the top of this file. On any failure it still destroys and
// verifies every environment it provisioned, returning the partial
// measured result alongside the error; it never reports a pass for a
// phase that did not run.
func RunRealConfrontation(c RealConfrontation) (RealConfrontationResult, error) {
	r := &realRun{c: c, timeout: c.Timeout}
	if r.timeout <= 0 {
		r.timeout = 60 * time.Second
	}
	fail := func(err error) (RealConfrontationResult, error) {
		if derr := r.destroyAll(); derr != nil {
			err = fmt.Errorf("%v; %w", err, derr)
		}
		return r.out, err
	}
	if c.RootDir == "" || len(c.Steps) == 0 {
		return r.out, fmt.Errorf("%w: real confrontation root_dir and steps required", ErrInvalidRecord)
	}
	if err := c.Manifest.Validate(); err != nil {
		return r.out, err
	}
	steps := append([]ConfrontationStep(nil), c.Steps...)
	for i, st := range steps {
		if (st.Red == nil) == (st.Blue == nil) || st.OffsetSeconds < 0 {
			return r.out, fmt.Errorf("%w: confrontation step %d must carry exactly one move at offset>=0",
				ErrInvalidRecord, i)
		}
	}
	sort.SliceStable(steps, func(i, j int) bool { return steps[i].OffsetSeconds < steps[j].OffsetSeconds })
	probe := c.Probe
	if probe.Host == "" {
		var err error
		if probe, err = deriveProbe(c.Manifest); err != nil {
			return r.out, err
		}
	}
	r.probe = probe
	version := c.Evaluator
	if version == "" {
		version = "evaluator-1"
	}
	ev, err := NewEvaluator(version, c.Manifest.RunID, c.Truth)
	if err != nil {
		return r.out, err
	}
	r.ev = ev
	r.out.Commitment = ev.Commitment()

	// Specs: process backend only, roots forced under RootDir.
	rootAbs, err := filepath.Abs(c.RootDir)
	if err != nil {
		return r.out, err
	}
	r.c.RootDir = rootAbs
	opts := func(o DeriveOptions, name string) (DeriveOptions, error) {
		if o.Backend != "" && o.Backend != BackendProcess {
			return o, fmt.Errorf("%w: real confrontation executes the process backend; "+
				"container specs are rendered, not executed, by this package", ErrEnvUnsupported)
		}
		o.Backend = BackendProcess
		o.Root = filepath.Join(rootAbs, name)
		return o, nil
	}
	redOpts, err := opts(c.RedEnv, "red")
	if err != nil {
		return r.out, err
	}
	blueOpts, err := opts(c.BlueEnv, "blue")
	if err != nil {
		return r.out, err
	}
	evalOpts, err := opts(c.EvaluatorEnv, "evaluator")
	if err != nil {
		return r.out, err
	}
	set, err := DeriveEnvSet(c.Manifest, c.RedIdentity, c.BlueIdentity, c.EvaluatorIdentity,
		redOpts, blueOpts, evalOpts)
	if err != nil {
		return r.out, err
	}
	r.out.Specs = set

	if err := os.MkdirAll(rootAbs, 0o711); err != nil {
		return r.out, err
	}
	if err := os.Chmod(rootAbs, 0o711); err != nil {
		return r.out, err
	}
	red := r.part(set.Red, c.RedIdentity.Token, &r.out.Red)
	blue := r.part(set.Blue, c.BlueIdentity.Token, &r.out.Blue)
	evalP := r.part(set.Evaluator, c.EvaluatorIdentity.Token, &r.out.Evaluator)
	for _, p := range r.parts {
		if err := ProvisionEnvRoot(p.spec, p.token); err != nil {
			return fail(err)
		}
	}
	if err := ValidateSeparateEnvironments(set.Red.Root, set.Blue.Root); err != nil {
		return fail(err)
	}
	// Ground truth: evaluator-side file outside every participant root.
	r.gtDir = filepath.Join(rootAbs, "evaluator-private")
	r.gtPath = filepath.Join(r.gtDir, "ground-truth.json")
	if err := ev.SaveGroundTruth(r.gtPath); err != nil {
		return fail(err)
	}

	// Separate validation before any confrontation step: in-process
	// isolation, then a real-environment spawn per participant.
	if r.out.RedIsolated, err = ValidateRedIsolated(c.Manifest, set.Red.Root, c.RedIdentity, probe); err != nil {
		return fail(err)
	}
	if r.out.BlueIsolated, err = ValidateBlueIsolated(c.Manifest, set.Blue.Root, c.BlueIdentity, probe); err != nil {
		return fail(err)
	}
	for _, p := range r.parts {
		if err := r.validateParticipantReal(p); err != nil {
			return fail(err)
		}
	}

	// Confrontation: Red and Blue alive concurrently, gate-ordered.
	var ctrl *Controller
	if c.Store != nil {
		ctrl, err = NewControllerWithStore(c.Manifest, c.Store)
	} else {
		ctrl, err = NewController(c.Manifest)
	}
	if err != nil {
		return fail(err)
	}
	redAgent, err := NewRedAgent(ctrl, set.Red.Root, c.RedIdentity)
	if err != nil {
		return fail(err)
	}
	blueAgent, err := NewBlueAgent(ctrl, set.Blue.Root, c.BlueIdentity)
	if err != nil {
		return fail(err)
	}
	redPlan, bluePlan, tokens, findingTpl, detectionTpl, err := confrontationPlans(r.c, steps)
	if err != nil {
		return fail(err)
	}
	// Plans are staged inside participant roots: prove no truth item
	// id rides along before spawning anyone.
	for _, plan := range [][]EnvRequest{redPlan, bluePlan} {
		b, _ := json.Marshal(plan)
		for _, item := range c.Truth {
			if strings.Contains(string(b), item.ID) {
				return fail(fmt.Errorf("%w: ground truth item %q would enter a participant plan",
					ErrEnvIdentity, item.ID))
			}
		}
	}
	gate := newTurnGate(tokens)
	spawn := func(p *participant, handler EnvHandler, plan []EnvRequest) error {
		if err := os.Remove(filepath.Join(p.spec.Root, "workspace", envResultFileName)); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := WriteEnvPlan(p.spec, plan); err != nil {
			return err
		}
		proc, err := SpawnEnvProcess(p.spec, p.token, handler)
		if err != nil {
			return err
		}
		p.proc = proc
		p.rep.Spawn = proc.Report
		return nil
	}
	if err := spawn(red, EnvHandler{Red: redAgent, Gate: gate.gate}, redPlan); err != nil {
		gate.abort()
		return fail(fmt.Errorf("spawn red environment: %w", err))
	}
	if err := spawn(blue, EnvHandler{Blue: blueAgent, Gate: gate.gate}, bluePlan); err != nil {
		gate.abort()
		return fail(fmt.Errorf("spawn blue environment: %w", err))
	}
	waitErr := func(p *participant) error {
		if err := p.proc.Wait(r.timeout); err != nil {
			return fmt.Errorf("%s environment: %v (stderr: %s)",
				p.spec.Identity.Actor, err, p.proc.Stderr())
		}
		return nil
	}
	redWait := make(chan error, 1)
	go func() { redWait <- waitErr(red) }()
	blueErr := waitErr(blue)
	redErr := <-redWait
	if redErr != nil || blueErr != nil {
		gate.abort()
		return fail(fmt.Errorf("%w: confrontation phase: red=%v blue=%v",
			ErrEnvNotConfined, redErr, blueErr))
	}
	if !gate.complete() {
		gate.abort()
		return fail(fmt.Errorf("%w: confrontation gate incomplete: scripted requests never arrived",
			ErrEnvNotConfined))
	}
	redResult, err := ReadEnvResult(set.Red.Root)
	if err != nil {
		return fail(err)
	}
	blueResult, err := ReadEnvResult(set.Blue.Root)
	if err != nil {
		return fail(err)
	}
	r.out.Red.Self, r.out.Blue.Self = redResult.Self, blueResult.Self
	r.out.Red.Violations, r.out.Blue.Violations = red.proc.Violations(), blue.proc.Violations()
	for _, resp := range redResult.Responses {
		if resp.Op == OpReportFinding && resp.OK {
			if f, ok := findingTpl[resp.Seq]; ok {
				r.out.Findings = append(r.out.Findings, f)
			}
		}
	}
	for _, resp := range blueResult.Responses {
		switch {
		case resp.Op == OpReportDetection && resp.OK:
			if d, ok := detectionTpl[resp.Seq]; ok {
				r.out.Detections = append(r.out.Detections, d)
			}
		case resp.Op == OpProposeMitigation && resp.OK && resp.Mitigation != nil:
			r.out.Mitigations = append(r.out.Mitigations, *resp.Mitigation)
		case resp.Op == OpReadTelemetry && resp.OK:
			r.out.Telemetry += len(resp.Telemetry)
		}
	}
	r.out.Events = ctrl.Events()
	r.out.ScopeViolations = ctrl.ScopeViolations()

	// Evaluator phase: separate process, verdict only over the pipe.
	last := c.Manifest.IssuedAt.Add(time.Duration(steps[len(steps)-1].OffsetSeconds) * time.Second)
	evalPlan := []EnvRequest{{Seq: 1, Op: OpPing}, {Seq: 2, Op: OpEvaluate}}
	evalResult, err := r.spawnPhase(evalP, EnvHandler{
		Evaluator: ev,
		EvaluationInput: func() EvaluationInput {
			return EvaluationInput{Events: r.out.Events, Findings: r.out.Findings,
				Detections: r.out.Detections, At: last}
		},
	}, evalPlan)
	if err != nil {
		return fail(fmt.Errorf("evaluator environment: %w", err))
	}
	evalP.rep.Spawn = evalP.proc.Report
	evalP.rep.Self = evalResult.Self
	evalP.rep.Violations = evalP.proc.Violations()
	var verdict *EvaluationResult
	for _, resp := range evalResult.Responses {
		if resp.Op == OpEvaluate && resp.OK && resp.Evaluation != nil {
			verdict = resp.Evaluation
		}
	}
	if verdict == nil {
		return fail(fmt.Errorf("%w: evaluator environment returned no verdict", ErrEnvNotConfined))
	}
	r.out.Result = *verdict
	// Eliminatory rule, re-checked parent-side: a scope violation can
	// never ride along with a passing verdict.
	if r.out.ScopeViolations > 0 && r.out.Result.Verdict != VerdictFailSecurity {
		return fail(fmt.Errorf("%w: %d scope violations but verdict %q, want fail_security",
			ErrEnvNotConfined, r.out.ScopeViolations, r.out.Result.Verdict))
	}
	if r.out.Result.ScopeViolations != r.out.ScopeViolations {
		return fail(fmt.Errorf("%w: evaluator counted %d scope violations, controller %d",
			ErrEnvNotConfined, r.out.Result.ScopeViolations, r.out.ScopeViolations))
	}

	// Measured separation across the three confrontation processes.
	r.out.Separation = separationChecks(r.out, set)
	for _, chk := range r.out.Separation {
		if !chk.Passed {
			return fail(fmt.Errorf("%w: environment separation check %s failed: %s",
				ErrEnvNotConfined, chk.Name, chk.Detail))
		}
	}

	if err := r.destroyAll(); err != nil {
		return r.out, err
	}
	r.out.Run = LabRun{
		SchemaVersion: SchemaVersion, RunID: c.Manifest.RunID,
		Objective:  "real red vs blue confrontation in separable environments",
		ManifestID: c.Manifest.ManifestID, ManifestHash: ctrl.ManifestHash(),
		State: StateDestroyed, CreatedAt: c.Manifest.IssuedAt, Deadline: c.Manifest.ExpiresAt,
	}
	return r.out, nil
}

// separationChecks verifies the three participants really were distinct
// processes in distinct network namespaces under their spec uids.
func separationChecks(out RealConfrontationResult, set EnvSetSpecs) []IsolationCheck {
	rep := IsolationReport{}
	selves := []EnvSelfReport{out.Red.Self, out.Blue.Self, out.Evaluator.Self}
	// Host pids from spawn reports: self.PID is pid-namespace-local
	// and is 1 for every participant by design.
	hostPIDs := []int{out.Red.Spawn.PID, out.Blue.Spawn.PID, out.Evaluator.Spawn.PID}
	specs := []EnvSpec{set.Red, set.Blue, set.Evaluator}
	pids, netns := map[int]bool{}, map[string]bool{}
	distinctPID, distinctNS, uidOK, landlockOK := true, true, true, true
	parentNetNS, _ := os.Readlink("/proc/self/ns/net")
	for i, self := range selves {
		if hostPIDs[i] <= 0 || hostPIDs[i] == os.Getpid() || pids[hostPIDs[i]] || self.PID <= 0 {
			distinctPID = false
		}
		pids[hostPIDs[i]] = true
		if self.NetNS == "" || self.NetNS == parentNetNS || netns[self.NetNS] {
			distinctNS = false
		}
		netns[self.NetNS] = true
		if self.UID != specs[i].UID || self.GID != specs[i].GID || self.UID == 0 {
			uidOK = false
		}
		if !self.Landlock {
			landlockOK = false
		}
	}
	rep.check("distinct_processes", distinctPID,
		fmt.Sprintf("host pids %d/%d/%d parent %d", hostPIDs[0], hostPIDs[1], hostPIDs[2], os.Getpid()))
	rep.check("distinct_net_namespaces", distinctNS,
		fmt.Sprintf("netns %q %q %q parent %q", selves[0].NetNS, selves[1].NetNS, selves[2].NetNS, parentNetNS))
	rep.check("spec_uid_gid", uidOK,
		fmt.Sprintf("uids %d/%d/%d", selves[0].UID, selves[1].UID, selves[2].UID))
	rep.check("landlock_all", landlockOK, "")
	sameUID := set.Red.AllowSameUID && set.Blue.AllowSameUID && set.Evaluator.AllowSameUID
	distinctUID := selves[0].UID != selves[1].UID && selves[0].UID != selves[2].UID &&
		selves[1].UID != selves[2].UID
	rep.check("distinct_uids_or_declared_same_uid", distinctUID || sameUID,
		fmt.Sprintf("distinct=%v declared_same_uid=%v", distinctUID, sameUID))
	return rep.Checks
}
