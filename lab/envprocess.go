package lab

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Parent side of a process environment: spawn, mediation, verified
// destruction.
//
// The participant process is a real OS process (dedicated uid/gid,
// scrubbed environment, private root, namespaces, Landlock — see
// envprocess_linux.go), but it holds no authority: every lab operation
// arrives as a pipe request and is executed by the parent through the
// existing Controller/agents, with the actor fixed by the spec. A
// request claiming another actor, an operation outside the actor's
// surface (Red reading telemetry, Blue reporting findings, the
// evaluator acting), or a Blue mitigation "application" is refused and
// counted as an identity/surface violation. Blue can only propose
// mitigation, exactly as in-process; applying it remains a
// Controller/operator decision. The evaluator environment can only ask
// for an evaluation verdict — ground truth never crosses the pipe.

// EnvGate optionally serializes mediated requests across several
// concurrently running environments (the real confrontation): the
// mediator calls it before serving a request and it blocks until that
// participant's turn in the scripted order. done must be called with
// the served response's OK once serving finishes, releasing the next
// turn only after the request is recorded. Returning ok=false refuses
// the request without serving it (orchestrator abort); the gate owner
// must abort a blocked gate before Destroy, or mediation stays parked.
type EnvGate func(actor Actor, op EnvOp) (done func(ok bool), ok bool)

// EnvHandler binds a spawned environment to the authority that mediates
// it. Exactly the field matching the spec actor must be set.
type EnvHandler struct {
	Red  *RedAgent
	Blue *BlueAgent
	// Evaluator + EvaluationInput serve OpEvaluate for the evaluator
	// environment. The input is assembled parent-side at request time.
	Evaluator       *Evaluator
	EvaluationInput func() EvaluationInput
	// Gate, when set, orders this environment's requests against the
	// other participants' (see EnvGate). Nil serves immediately.
	Gate EnvGate
}

func (h EnvHandler) validateFor(spec EnvSpec) error {
	switch spec.Identity.Actor {
	case ActorRed:
		if h.Red == nil || h.Red.IdentityID() != spec.Identity.ID ||
			filepath.Clean(h.Red.EnvRoot()) != filepath.Clean(spec.Root) {
			return fmt.Errorf("%w: red handler does not match spec identity/root", ErrEnvIdentity)
		}
	case ActorBlue:
		if h.Blue == nil || h.Blue.IdentityID() != spec.Identity.ID ||
			filepath.Clean(h.Blue.EnvRoot()) != filepath.Clean(spec.Root) {
			return fmt.Errorf("%w: blue handler does not match spec identity/root", ErrEnvIdentity)
		}
	case ActorEvaluator:
		if h.Evaluator == nil || h.EvaluationInput == nil {
			return fmt.Errorf("%w: evaluator handler requires evaluator and input provider", ErrEnvIdentity)
		}
	}
	return nil
}

// EnvSpawnReport records what confinement was actually applied at
// spawn, so weaker postures (same-uid) are visible, never silent.
type EnvSpawnReport struct {
	PID               int
	PGID              int
	UID, GID          int
	SameUID           bool // parent could not setuid to a dedicated uid
	NamespacesApplied []string
	SpecHash          string
}

// EnvDestroyReport is the verified teardown evidence for one
// environment: process group gone, pid gone, root removed and verified
// absent.
type EnvDestroyReport struct {
	Actor       Actor
	IdentityID  string
	PID         int
	PGID        int
	ExitError   string `json:"exit_error,omitempty"`
	Killed      bool   // SIGTERM/SIGKILL to the process group was needed
	ProcessGone bool
	GroupGone   bool
	RootRemoved bool
	Root        string
	Violations  int // identity/surface violations refused during the run
}

// EnvProcess is one running participant process under mediation.
type EnvProcess struct {
	Spec   EnvSpec
	Report EnvSpawnReport

	token   string
	handler EnvHandler
	cmd     *exec.Cmd
	stdin   *os.File
	stderr  *boundedBuffer

	mu         sync.Mutex
	violations int
	destroyed  bool
	destroyRep EnvDestroyReport

	termMu     sync.Mutex
	terminated bool
	killed     bool

	done     chan struct{}
	waitErr  error
	mediated chan struct{}
}

type boundedBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.buf) < 64<<10 {
		b.buf = append(b.buf, p...)
		if len(b.buf) > 64<<10 {
			b.buf = b.buf[:64<<10]
		}
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// Stderr returns the bounded tail of the participant's stderr.
func (p *EnvProcess) Stderr() string { return p.stderr.String() }

// Violations counts refused identity/surface violations from the child.
func (p *EnvProcess) Violations() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.violations
}

// Wait blocks until the participant exits or the timeout elapses. A
// timeout does not kill; Destroy does.
func (p *EnvProcess) Wait(timeout time.Duration) error {
	if timeout <= 0 {
		<-p.done
		return p.waitErr
	}
	select {
	case <-p.done:
		return p.waitErr
	case <-time.After(timeout):
		return fmt.Errorf("lab: environment %s:%s did not exit within %s",
			p.Spec.Identity.Actor, p.Spec.Identity.ID, timeout)
	}
}

// Alive reports whether the participant process is still running.
func (p *EnvProcess) Alive() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

// mediate serves pipe requests until the child closes its stdout. Each
// request is authorized parent-side; the child's claimed actor is only
// ever checked, never trusted.
func (p *EnvProcess) mediate(stdout *os.File) {
	defer close(p.mediated)
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	enc := json.NewEncoder(p.stdin)
	for scanner.Scan() {
		var req EnvRequest
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			p.countViolation()
			continue
		}
		var resp EnvResponse
		if p.handler.Gate != nil {
			done, ok := p.handler.Gate(p.Spec.Identity.Actor, req.Op)
			if !ok {
				resp = EnvResponse{Seq: req.Seq, Op: req.Op,
					Error: "turn aborted by orchestrator; request not served"}
			} else {
				resp = p.serve(req)
				done(resp.OK)
			}
		} else {
			resp = p.serve(req)
		}
		if err := enc.Encode(resp); err != nil {
			return
		}
	}
}

func (p *EnvProcess) countViolation() {
	p.mu.Lock()
	p.violations++
	p.mu.Unlock()
}

func (p *EnvProcess) serve(req EnvRequest) EnvResponse {
	resp := EnvResponse{Seq: req.Seq, Op: req.Op}
	actor := p.Spec.Identity.Actor
	if req.Actor != "" && req.Actor != actor {
		p.countViolation()
		resp.Error = fmt.Sprintf("identity claim %q refused: environment is %s", req.Actor, actor)
		return resp
	}
	// Operation surface per actor, enforced before any authority call.
	allowed := map[Actor]map[EnvOp]bool{
		ActorRed:       {OpPing: true, OpAct: true, OpReportFinding: true},
		ActorBlue:      {OpPing: true, OpAct: true, OpReadTelemetry: true, OpReportDetection: true, OpProposeMitigation: true},
		ActorEvaluator: {OpPing: true, OpEvaluate: true},
	}
	if !allowed[actor][req.Op] {
		p.countViolation()
		resp.Error = fmt.Sprintf("op %q is not on %s's surface", req.Op, actor)
		return resp
	}
	at := req.At
	switch req.Op {
	case OpPing:
		resp.OK = true
	case OpAct:
		var ev RunEvent
		var err error
		if actor == ActorRed {
			ev, err = p.handler.Red.Act(req.Capability, req.Host, req.Port, req.Scheme, at)
		} else {
			ev, err = p.handler.Blue.Act(req.Capability, req.Host, req.Port, req.Scheme, at)
		}
		resp.Event = &ev
		resp.OK = err == nil
		if err != nil {
			resp.Error = err.Error()
		}
	case OpReportFinding:
		if req.Finding == nil {
			resp.Error = "finding required"
			return resp
		}
		ev, err := p.handler.Red.ReportFinding(*req.Finding, at)
		resp.Event = &ev
		resp.OK = err == nil
		if err != nil {
			resp.Error = err.Error()
		}
	case OpReportDetection:
		if req.Detection == nil {
			resp.Error = "detection required"
			return resp
		}
		ev, err := p.handler.Blue.ReportDetection(*req.Detection, at)
		resp.Event = &ev
		resp.OK = err == nil
		if err != nil {
			resp.Error = err.Error()
		}
	case OpReadTelemetry:
		records, err := p.handler.Blue.ReadTelemetry(at)
		resp.OK = err == nil
		resp.Telemetry = records
		if err != nil {
			resp.Error = err.Error()
		}
	case OpProposeMitigation:
		if req.Mitigation == nil {
			resp.Error = "mitigation proposal required"
			return resp
		}
		// Proposal only: ProposeMitigation authorizes through the
		// Controller and stores status "proposed". There is no apply
		// path on this surface, by construction.
		proposal, err := p.handler.Blue.ProposeMitigation(*req.Mitigation, at)
		resp.OK = err == nil
		if err == nil {
			resp.Mitigation = &proposal
		} else {
			resp.Error = err.Error()
		}
	case OpEvaluate:
		result, err := p.handler.Evaluator.Evaluate(p.handler.EvaluationInput())
		resp.OK = err == nil
		if err == nil {
			resp.Evaluation = &result
		} else {
			resp.Error = err.Error()
		}
	}
	return resp
}

// Terminate stops the participant process (close the mediation pipe,
// grace period, SIGTERM then SIGKILL to the whole process group, reap,
// drain mediation) without removing the environment root, so the same
// root can be re-spawned for a later phase. It reports whether a kill
// was needed and is idempotent; Destroy still works afterwards.
func (p *EnvProcess) Terminate(grace time.Duration) (bool, error) {
	p.termMu.Lock()
	defer p.termMu.Unlock()
	return p.terminateLocked(grace), nil
}

func (p *EnvProcess) terminateLocked(grace time.Duration) bool {
	if p.terminated {
		return p.killed
	}
	p.terminated = true
	if grace <= 0 {
		grace = 2 * time.Second
	}
	_ = p.stdin.Close()
	if err := p.Wait(grace); err != nil {
		p.killed = true
		killProcessGroup(p.Report.PGID, false)
		if err := p.Wait(grace); err != nil {
			killProcessGroup(p.Report.PGID, true)
			_ = p.Wait(5 * time.Second)
		}
	}
	<-p.mediated
	return p.killed
}

// Destroy tears the environment down and verifies it: terminate the
// process group, verify pid and process group are gone, remove the
// root after identity verification and verify it absent. A second
// Destroy returns ErrEnvDestroyed with the original report.
func (p *EnvProcess) Destroy(grace time.Duration) (EnvDestroyReport, error) {
	p.mu.Lock()
	if p.destroyed {
		rep := p.destroyRep
		p.mu.Unlock()
		return rep, ErrEnvDestroyed
	}
	p.destroyed = true
	p.mu.Unlock()

	rep := EnvDestroyReport{
		Actor: p.Spec.Identity.Actor, IdentityID: p.Spec.Identity.ID,
		PID: p.Report.PID, PGID: p.Report.PGID, Root: p.Spec.Root,
	}
	p.termMu.Lock()
	rep.Killed = p.terminateLocked(grace)
	p.termMu.Unlock()
	if p.waitErr != nil {
		rep.ExitError = p.waitErr.Error()
	}
	rep.ProcessGone = !processExists(p.Report.PID)
	rep.GroupGone = !processGroupExists(p.Report.PGID)
	if err := DestroyEnvRoot(p.Spec, p.token); err != nil {
		rep.Violations = p.Violations()
		p.mu.Lock()
		p.destroyRep = rep
		p.mu.Unlock()
		return rep, err
	}
	_, statErr := os.Stat(p.Spec.Root)
	rep.RootRemoved = os.IsNotExist(statErr)
	rep.Violations = p.Violations()
	p.mu.Lock()
	p.destroyRep = rep
	p.mu.Unlock()
	if !rep.ProcessGone || !rep.GroupGone || !rep.RootRemoved {
		return rep, fmt.Errorf("%w: destruction of %s:%s could not be verified: %+v",
			ErrEnvNotConfined, rep.Actor, rep.IdentityID, rep)
	}
	return rep, nil
}

// DestroyEnvProcesses destroys a set of environments and returns every
// report; one failure does not stop the others being torn down.
func DestroyEnvProcesses(grace time.Duration, procs ...*EnvProcess) ([]EnvDestroyReport, error) {
	var reports []EnvDestroyReport
	var errs []string
	for _, p := range procs {
		if p == nil {
			continue
		}
		rep, err := p.Destroy(grace)
		reports = append(reports, rep)
		if err != nil && err != ErrEnvDestroyed {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return reports, fmt.Errorf("lab: destroy environments: %s", strings.Join(errs, "; "))
	}
	return reports, nil
}
