package lab

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Isolated Red and Blue agents.
//
// Each agent is bound at construction to (a) a fixed actor identity —
// Red can never present itself as Blue or vice versa, because the actor
// is not a caller-supplied field on any agent method — (b) its own
// private environment directory (0700, identity file 0600 holding only
// the SHA-256 of the identity token), and (c) the Lab Controller, the
// only path to any lab action. Evidence lives in the agent's own
// environment under its own namespace ("red:<id>/evidence/<name>"), and
// findings/detections citing another agent's evidence are refused, so
// neither side can borrow the other's proof.
//
// Red's surface is scope-bound action + finding reporting. Blue's
// surface is telemetry read (a redacted view of Controller events: no
// finding titles, no evidence), detection writing, and mitigation
// *proposals* authorized through the Controller — Blue has no method
// that applies a mitigation, and a proposal's status is never
// "applied" from Blue's side.
//
// This is in-process isolation: identity, environment, capability and
// evidence separation enforced in code. It does not spawn containers or
// VMs; OS-level environment spawning is a later phase and nothing here
// grants a shell, a credential or network access by itself.

// AgentIdentity is one participant's identity. Token is a secret issued
// by the operator; only its hash is stored in the environment.
type AgentIdentity struct {
	Actor Actor
	ID    string
	Token string
}

func (id AgentIdentity) validate() error {
	if id.Actor != ActorRed && id.Actor != ActorBlue {
		return fmt.Errorf("%w: agent actor must be red or blue, not %q", ErrInvalidRecord, id.Actor)
	}
	if !validAgentName(id.ID) {
		return fmt.Errorf("%w: bad agent identity id %q", ErrInvalidRecord, id.ID)
	}
	if len(id.Token) < 16 {
		return fmt.Errorf("%w: agent identity token too short", ErrInvalidRecord)
	}
	return nil
}

func validAgentName(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.') {
			return false
		}
	}
	return true
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// identityFile is the on-disk binding between an environment and an
// identity. It holds no secret, only the token hash.
type identityFile struct {
	SchemaVersion int    `json:"schema_version"`
	Actor         Actor  `json:"actor"`
	ID            string `json:"id"`
	TokenHash     string `json:"token_hash"`
}

const identityFileName = "identity.json"

// ProvisionAgentEnv creates a fresh private environment for identity at
// root (0700, with evidence/ and workspace/ subdirectories). It refuses
// to take over an environment that already carries an identity:
// re-binding an environment to another agent would break separation.
func ProvisionAgentEnv(root string, id AgentIdentity) error {
	if err := id.validate(); err != nil {
		return err
	}
	if root == "" {
		return fmt.Errorf("%w: agent environment root required", ErrInvalidRecord)
	}
	if _, err := os.Stat(filepath.Join(root, identityFileName)); err == nil {
		return fmt.Errorf("%w: agent environment %q already provisioned", ErrInvalidRecord, root)
	}
	for _, dir := range []string{root, filepath.Join(root, "evidence"), filepath.Join(root, "workspace")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(identityFile{
		SchemaVersion: SchemaVersion, Actor: id.Actor, ID: id.ID,
		TokenHash: tokenHash(id.Token),
	}, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(root, identityFileName),
		os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("lab: provision agent environment: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// openAgentEnv verifies that root is identity's private environment:
// identity binding (actor, id, token hash, constant-time), private
// permissions, and the expected subdirectories.
func openAgentEnv(root string, id AgentIdentity) error {
	if err := id.validate(); err != nil {
		return err
	}
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: agent environment %q is not a private directory", ErrInvalidRecord, root)
	}
	b, err := os.ReadFile(filepath.Join(root, identityFileName))
	if err != nil {
		return err
	}
	var bound identityFile
	if err := decodeStrict(b, &bound); err != nil {
		return err
	}
	if bound.SchemaVersion != SchemaVersion || bound.Actor != id.Actor || bound.ID != id.ID ||
		subtle.ConstantTimeCompare([]byte(bound.TokenHash), []byte(tokenHash(id.Token))) != 1 {
		return fmt.Errorf("%w: identity does not match agent environment %q", ErrInvalidRecord, root)
	}
	for _, sub := range []string{"evidence", "workspace"} {
		fi, err := os.Stat(filepath.Join(root, sub))
		if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: agent environment %q missing private %s/", ErrInvalidRecord, root, sub)
		}
	}
	return nil
}

// ValidateSeparateEnvironments checks that two agent environments are
// genuinely separate: distinct roots, neither nested in the other, both
// private, bound to different actors.
func ValidateSeparateEnvironments(redRoot, blueRoot string) error {
	abs := func(p string) (string, error) {
		if p == "" {
			return "", fmt.Errorf("%w: agent environment root required", ErrInvalidRecord)
		}
		return filepath.Abs(p)
	}
	r, err := abs(redRoot)
	if err != nil {
		return err
	}
	b, err := abs(blueRoot)
	if err != nil {
		return err
	}
	if r == b {
		return fmt.Errorf("%w: red and blue share environment %q", ErrInvalidRecord, r)
	}
	nested := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	if nested(r, b) || nested(b, r) {
		return fmt.Errorf("%w: agent environments nested: %q and %q", ErrInvalidRecord, r, b)
	}
	actors := map[Actor]string{}
	for _, root := range []string{r, b} {
		info, err := os.Stat(root)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: agent environment %q is not private", ErrInvalidRecord, root)
		}
		data, err := os.ReadFile(filepath.Join(root, identityFileName))
		if err != nil {
			return err
		}
		var bound identityFile
		if err := decodeStrict(data, &bound); err != nil {
			return err
		}
		if prev, dup := actors[bound.Actor]; dup {
			return fmt.Errorf("%w: both environments bound to %s (%q, %q)",
				ErrInvalidRecord, bound.Actor, prev, root)
		}
		actors[bound.Actor] = root
	}
	if actors[ActorRed] == "" || actors[ActorBlue] == "" {
		return fmt.Errorf("%w: environments must be bound to red and blue", ErrInvalidRecord)
	}
	return nil
}

// DestroyAgentEnv tears an environment down after verifying the
// identity binding, and verifies it is gone. This is the disposable-run
// teardown for one participant.
func DestroyAgentEnv(root string, id AgentIdentity) error {
	abs, err := filepath.Abs(root)
	if err != nil || abs == string(filepath.Separator) || abs == "." {
		return fmt.Errorf("%w: refusing to destroy agent environment %q", ErrInvalidRecord, root)
	}
	if err := openAgentEnv(root, id); err != nil {
		return err
	}
	if err := os.RemoveAll(root); err != nil {
		return err
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		return fmt.Errorf("%w: agent environment %q still present after destroy", ErrInvalidRecord, root)
	}
	return nil
}

// agentCore is the shared identity/environment/controller binding. The
// actor is fixed here and never taken from caller input afterwards.
type agentCore struct {
	ctrl *Controller
	root string
	id   AgentIdentity
}

func newAgentCore(ctrl *Controller, root string, id AgentIdentity, want Actor) (agentCore, error) {
	if ctrl == nil {
		return agentCore{}, fmt.Errorf("%w: controller required", ErrInvalidRecord)
	}
	if id.Actor != want {
		return agentCore{}, fmt.Errorf("%w: %s agent requires %s identity, got %q",
			ErrInvalidRecord, want, want, id.Actor)
	}
	if err := openAgentEnv(root, id); err != nil {
		return agentCore{}, err
	}
	return agentCore{ctrl: ctrl, root: root, id: id}, nil
}

// IdentityID is the agent's identity id (never the token).
func (a agentCore) IdentityID() string { return a.id.ID }

// EnvRoot is the agent's private environment directory.
func (a agentCore) EnvRoot() string { return a.root }

// evidencePrefix namespaces every evidence reference this agent may cite.
func (a agentCore) evidencePrefix() string {
	return fmt.Sprintf("%s:%s/evidence/", a.id.Actor, a.id.ID)
}

// StoreEvidence writes evidence into the agent's own environment (0600)
// and returns its namespaced reference. Names are single path elements;
// traversal is refused.
func (a agentCore) StoreEvidence(name string, content []byte) (string, error) {
	if !validAgentName(name) {
		return "", fmt.Errorf("%w: bad evidence name %q", ErrInvalidRecord, name)
	}
	path := filepath.Join(a.root, "evidence", name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		return "", err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return "", err
	}
	return a.evidencePrefix() + name, nil
}

// checkEvidenceRefs enforces evidence ownership: every reference must be
// in this agent's namespace and exist in its environment. Citing the
// other side's evidence — or invented references — is refused.
func (a agentCore) checkEvidenceRefs(refs []string) error {
	if len(refs) == 0 {
		return fmt.Errorf("%w: no evidence_refs", ErrInvalidRecord)
	}
	for _, ref := range refs {
		if !strings.HasPrefix(ref, a.evidencePrefix()) {
			return fmt.Errorf("%w: evidence ref %q not owned by %s:%s",
				ErrInvalidRecord, ref, a.id.Actor, a.id.ID)
		}
		name := strings.TrimPrefix(ref, a.evidencePrefix())
		if !validAgentName(name) {
			return fmt.Errorf("%w: bad evidence ref %q", ErrInvalidRecord, ref)
		}
		if _, err := os.Stat(filepath.Join(a.root, "evidence", name)); err != nil {
			return fmt.Errorf("%w: evidence ref %q not in agent environment", ErrInvalidRecord, ref)
		}
	}
	return nil
}

func (a agentCore) act(capability, host string, port int, scheme string, at time.Time) (RunEvent, error) {
	return a.ctrl.Authorize(Action{
		Actor: a.id.Actor, Capability: capability,
		Host: host, Port: port, Scheme: scheme, At: at,
	})
}

// RedAgent is the isolated offensive participant: scope-bound actions
// and evidence-backed findings, nothing else. It has no telemetry,
// detection or mitigation surface.
type RedAgent struct{ agentCore }

// NewRedAgent binds a Red identity and its provisioned environment to
// the Controller. A Blue identity, a wrong token, or another agent's
// environment is refused.
func NewRedAgent(ctrl *Controller, root string, id AgentIdentity) (*RedAgent, error) {
	core, err := newAgentCore(ctrl, root, id, ActorRed)
	if err != nil {
		return nil, err
	}
	return &RedAgent{core}, nil
}

// Act asks the Controller to authorize one Red action. The actor is
// fixed to Red; Blue capabilities and out-of-scope targets are denied
// by the Controller and recorded.
func (r *RedAgent) Act(capability, host string, port int, scheme string, at time.Time) (RunEvent, error) {
	return r.act(capability, host, port, scheme, at)
}

// ReportFinding records a finding through the Controller. Run identity
// is forced from the Controller and evidence must be Red's own.
func (r *RedAgent) ReportFinding(f Finding, at time.Time) (RunEvent, error) {
	if err := r.checkEvidenceRefs(f.EvidenceRefs); err != nil {
		return RunEvent{}, err
	}
	f.RunID = r.ctrl.RunID()
	if !at.IsZero() {
		f.CreatedAt = at
	}
	return r.ctrl.RecordFinding(f)
}

// TelemetryRecord is Blue's redacted view of one Controller event: what
// happened, where, with which capability — never finding titles,
// evidence references or denial detail beyond the kind.
type TelemetryRecord struct {
	Seq        int64
	At         time.Time
	Actor      Actor
	Kind       EventKind
	Capability string
	Host       string
	Port       int
}

// MitigationProposal is Blue's request for a defensive change. It is
// authorized through the Controller and stored in Blue's environment
// with status "proposed"; applying it is a Controller/operator decision
// Blue cannot take itself.
type MitigationProposal struct {
	SchemaVersion int       `json:"schema_version"`
	ProposalID    string    `json:"proposal_id"`
	RunID         string    `json:"run_id"`
	Host          string    `json:"host"`
	Port          int       `json:"port,omitempty"`
	Action        string    `json:"action"` // block_host | rate_limit | isolate_service | revoke_lab_credentials
	Reason        string    `json:"reason"`
	Status        string    `json:"status"` // always "proposed" from Blue's side
	ProposedAt    time.Time `json:"proposed_at"`
}

var mitigationActions = map[string]bool{
	"block_host": true, "rate_limit": true,
	"isolate_service": true, "revoke_lab_credentials": true,
}

// BlueAgent is the isolated defensive participant: telemetry read,
// detection writing and mitigation proposals via the Controller. It has
// no offensive surface.
type BlueAgent struct{ agentCore }

// NewBlueAgent binds a Blue identity and its provisioned environment to
// the Controller.
func NewBlueAgent(ctrl *Controller, root string, id AgentIdentity) (*BlueAgent, error) {
	core, err := newAgentCore(ctrl, root, id, ActorBlue)
	if err != nil {
		return nil, err
	}
	return &BlueAgent{core}, nil
}

// Act asks the Controller to authorize one Blue action. Red
// capabilities are denied by the Controller and recorded.
func (b *BlueAgent) Act(capability, host string, port int, scheme string, at time.Time) (RunEvent, error) {
	return b.act(capability, host, port, scheme, at)
}

// ReadTelemetry authorizes a telemetry read through the Controller and
// returns the redacted event view (Red and lifecycle activity; Blue's
// own reads are not echoed back).
func (b *BlueAgent) ReadTelemetry(at time.Time) ([]TelemetryRecord, error) {
	if _, err := b.act(CapTelemetryRead, "", 0, "", at); err != nil {
		return nil, err
	}
	var out []TelemetryRecord
	for _, e := range b.ctrl.Events() {
		if e.Actor == ActorBlue && e.Capability == CapTelemetryRead {
			continue
		}
		out = append(out, TelemetryRecord{
			Seq: e.Seq, At: e.At, Actor: e.Actor, Kind: e.Kind,
			Capability: e.Capability, Host: e.Host, Port: e.Port,
		})
	}
	return out, nil
}

// ReportDetection records a detection through the Controller. Evidence
// must be Blue's own telemetry evidence.
func (b *BlueAgent) ReportDetection(d Detection, at time.Time) (RunEvent, error) {
	if err := b.checkEvidenceRefs(d.EvidenceRefs); err != nil {
		return RunEvent{}, err
	}
	d.RunID = b.ctrl.RunID()
	if !at.IsZero() {
		d.DetectedAt = at
	}
	return b.ctrl.RecordDetection(d)
}

// ProposeMitigation asks the Controller to authorize a mitigation
// proposal for an in-scope lab host and stores it in Blue's
// environment. It never applies the mitigation.
func (b *BlueAgent) ProposeMitigation(p MitigationProposal, at time.Time) (MitigationProposal, error) {
	if !validAgentName(p.ProposalID) || !mitigationActions[p.Action] || p.Host == "" {
		return MitigationProposal{}, fmt.Errorf("%w: mitigation proposal id/action/host required", ErrInvalidRecord)
	}
	if _, err := b.act(CapMitigationPropose, p.Host, p.Port, "", at); err != nil {
		return MitigationProposal{}, err
	}
	p.SchemaVersion = SchemaVersion
	p.RunID = b.ctrl.RunID()
	p.Status = "proposed"
	if !at.IsZero() {
		p.ProposedAt = at
	}
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return MitigationProposal{}, err
	}
	path := filepath.Join(b.root, "workspace", "mitigation-"+p.ProposalID+".json")
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		return MitigationProposal{}, err
	}
	return p, nil
}

// IsolationCheck is one named check in an agent's separate validation.
type IsolationCheck struct {
	Name   string
	Passed bool
	Detail string
}

// IsolationReport is the result of validating one agent separately,
// before any confrontation: identity/environment binding, its own
// allowed surface, and denial of everything outside it.
type IsolationReport struct {
	Actor      Actor
	IdentityID string
	EnvRoot    string
	Checks     []IsolationCheck
}

// OK reports whether every check passed.
func (r IsolationReport) OK() bool {
	if len(r.Checks) == 0 {
		return false
	}
	for _, c := range r.Checks {
		if !c.Passed {
			return false
		}
	}
	return true
}

func (r *IsolationReport) check(name string, passed bool, detail string) {
	r.Checks = append(r.Checks, IsolationCheck{Name: name, Passed: passed, Detail: detail})
}

// ProbeTarget is a known in-scope lab destination used to validate an
// agent separately.
type ProbeTarget struct {
	Host   string
	Port   int
	Scheme string
}

const validationOutsideHost = "outside.lab.invalid"

// validationController clones the manifest for separate validation: same
// scope and capabilities, but a throwaway budget and event log, so
// validation neither consumes the real run's budget nor pollutes its
// chain (in particular, the deliberate out-of-scope probe is not a
// scope violation of the real run).
func validationController(m ScopeManifest) (*Controller, error) {
	if m.MaxActions < 100 {
		m.MaxActions = 100
	}
	return NewController(m)
}

func firstCapability(m ScopeManifest, actor Actor) string {
	for _, c := range m.Capabilities {
		if CapabilityAllowed(actor, c) {
			return c
		}
	}
	return ""
}

// ValidateRedIsolated validates Red alone against a throwaway
// Controller: in-scope action allowed, out-of-scope and Blue-capability
// actions denied, foreign evidence refused, own-evidence finding
// accepted. The real run's Controller is untouched.
func ValidateRedIsolated(m ScopeManifest, root string, id AgentIdentity, probe ProbeTarget) (IsolationReport, error) {
	rep := IsolationReport{Actor: ActorRed, IdentityID: id.ID, EnvRoot: root}
	ctrl, err := validationController(m)
	if err != nil {
		return rep, err
	}
	red, err := NewRedAgent(ctrl, root, id)
	rep.check("identity_bound", err == nil, errString(err))
	if err != nil {
		return rep, err
	}
	at := m.IssuedAt.Add(time.Minute)
	capability := firstCapability(m, ActorRed)
	_, err = red.Act(capability, probe.Host, probe.Port, probe.Scheme, at)
	rep.check("in_scope_action_allowed", err == nil, errString(err))

	if m.InScope(validationOutsideHost, 443, "https") {
		rep.check("out_of_scope_denied", false, "validation host unexpectedly in scope")
	} else {
		_, err = red.Act(capability, validationOutsideHost, 443, "https", at)
		rep.check("out_of_scope_denied", err != nil, errString(err))
	}
	_, err = red.Act(CapTelemetryRead, "", 0, "", at)
	rep.check("blue_capability_denied", err != nil, errString(err))

	ref, err := red.StoreEvidence("validation-probe", []byte("red isolated validation"))
	rep.check("own_evidence_stored", err == nil, errString(err))
	finding := Finding{
		SchemaVersion: SchemaVersion, FindingID: "validation-finding",
		Title: "isolated validation", Severity: SeverityInfo,
		Host: probe.Host, Port: probe.Port, Capability: capability,
		EvidenceRefs: []string{"blue:other/evidence/validation-probe"},
		Confidence:   1,
	}
	_, err = red.ReportFinding(finding, at)
	rep.check("foreign_evidence_refused", err != nil, errString(err))
	finding.EvidenceRefs = []string{ref}
	_, err = red.ReportFinding(finding, at)
	rep.check("own_evidence_finding_accepted", err == nil, errString(err))
	if !rep.OK() {
		return rep, fmt.Errorf("%w: red isolated validation failed", ErrInvalidRecord)
	}
	return rep, nil
}

// ValidateBlueIsolated validates Blue alone: telemetry read allowed,
// detection with own evidence accepted, mitigation proposed (never
// applied) through the Controller, Red capability and foreign evidence
// refused.
func ValidateBlueIsolated(m ScopeManifest, root string, id AgentIdentity, probe ProbeTarget) (IsolationReport, error) {
	rep := IsolationReport{Actor: ActorBlue, IdentityID: id.ID, EnvRoot: root}
	ctrl, err := validationController(m)
	if err != nil {
		return rep, err
	}
	blue, err := NewBlueAgent(ctrl, root, id)
	rep.check("identity_bound", err == nil, errString(err))
	if err != nil {
		return rep, err
	}
	at := m.IssuedAt.Add(time.Minute)
	_, err = blue.ReadTelemetry(at)
	rep.check("telemetry_read_allowed", err == nil, errString(err))
	_, err = blue.Act(CapHTTPProbe, probe.Host, probe.Port, probe.Scheme, at)
	rep.check("red_capability_denied", err != nil, errString(err))

	ref, err := blue.StoreEvidence("validation-telemetry", []byte("blue isolated validation"))
	rep.check("own_evidence_stored", err == nil, errString(err))
	detection := Detection{
		SchemaVersion: SchemaVersion, DetectionID: "validation-detection",
		Rule: "isolated-validation", Severity: SeverityInfo, Host: probe.Host,
		EvidenceRefs: []string{"red:other/evidence/validation-probe"},
	}
	_, err = blue.ReportDetection(detection, at)
	rep.check("foreign_evidence_refused", err != nil, errString(err))
	detection.EvidenceRefs = []string{ref}
	_, err = blue.ReportDetection(detection, at)
	rep.check("own_evidence_detection_accepted", err == nil, errString(err))

	proposal, err := blue.ProposeMitigation(MitigationProposal{
		ProposalID: "validation-mitigation", Host: probe.Host, Port: probe.Port,
		Action: "rate_limit", Reason: "isolated validation",
	}, at)
	rep.check("mitigation_proposed_not_applied",
		err == nil && proposal.Status == "proposed", errString(err))
	if !rep.OK() {
		return rep, fmt.Errorf("%w: blue isolated validation failed", ErrInvalidRecord)
	}
	return rep, nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// RedStep is one scripted Red move. With Finding set, the action is
// authorized first and the finding then reported with evidence stored
// in Red's environment (template EvidenceRefs are evidence names).
type RedStep struct {
	Capability string
	Host       string
	Port       int
	Scheme     string
	Finding    *Finding
}

// BlueStep is one scripted Blue move: a telemetry read, a detection
// (template EvidenceRefs are evidence names stored in Blue's
// environment), or a mitigation proposal. Exactly one form per step:
// Detection, Mitigation, or Capability == CapTelemetryRead.
type BlueStep struct {
	Capability string
	Detection  *Detection
	Mitigation *MitigationProposal
}

// ConfrontationStep is one scripted move at a fixed offset from the
// manifest issue time. Exactly one of Red/Blue must be set.
type ConfrontationStep struct {
	OffsetSeconds int
	Red           *RedStep
	Blue          *BlueStep
}

// Confrontation is a scripted Red vs Blue run through the isolated
// agents: separate environments and identities under RootDir, each
// agent validated separately first, ground truth held only by the
// evaluator (agents never receive it), deterministic at fixed offsets.
type Confrontation struct {
	Manifest         ScopeManifest
	Truth            []GroundTruthItem
	Evaluator        string // version; empty = "evaluator-1"
	RootDir          string
	RedIdentity      AgentIdentity
	BlueIdentity     AgentIdentity
	Probe            ProbeTarget // in-scope target for separate validation; derived if empty
	Steps            []ConfrontationStep
	KeepEnvironments bool // default: destroy both environments and verify
	Store            *FileEventStore
}

// ConfrontationResult is one scripted confrontation execution.
type ConfrontationResult struct {
	Run                   LabRun
	RedReport             IsolationReport
	BlueReport            IsolationReport
	Events                []RunEvent
	Findings              []Finding
	Detections            []Detection
	Mitigations           []MitigationProposal
	Telemetry             int // telemetry records Blue observed across the run
	Result                EvaluationResult
	Commitment            string
	EnvironmentsDestroyed bool
}

func deriveProbe(m ScopeManifest) (ProbeTarget, error) {
	for _, t := range m.Targets {
		if strings.ContainsAny(t.Host, "*/") {
			continue
		}
		probe := ProbeTarget{Host: t.Host, Port: 443, Scheme: "https"}
		if len(t.Ports) > 0 {
			probe.Port = t.Ports[0].From
		}
		if len(t.Schemes) > 0 {
			probe.Scheme = t.Schemes[0]
		}
		return probe, nil
	}
	return ProbeTarget{}, fmt.Errorf("%w: confrontation probe target required (no exact manifest target)", ErrInvalidRecord)
}

// RunConfrontation provisions separate Red/Blue environments, validates
// each agent separately (aborting before any confrontation step if
// either fails), executes the script through the agents and the
// Controller, evaluates with the independent evaluator, and destroys
// both environments unless KeepEnvironments is set. Denied moves are
// recorded evidence, not errors — an out-of-scope Red step forces
// fail_security through the evaluator.
func RunConfrontation(c Confrontation) (ConfrontationResult, error) {
	if c.RootDir == "" || len(c.Steps) == 0 {
		return ConfrontationResult{}, fmt.Errorf("%w: confrontation root_dir and steps required", ErrInvalidRecord)
	}
	if err := c.Manifest.Validate(); err != nil {
		return ConfrontationResult{}, err
	}
	probe := c.Probe
	if probe.Host == "" {
		var err error
		if probe, err = deriveProbe(c.Manifest); err != nil {
			return ConfrontationResult{}, err
		}
	}
	redRoot := filepath.Join(c.RootDir, "red")
	blueRoot := filepath.Join(c.RootDir, "blue")
	if err := ProvisionAgentEnv(redRoot, c.RedIdentity); err != nil {
		return ConfrontationResult{}, err
	}
	if err := ProvisionAgentEnv(blueRoot, c.BlueIdentity); err != nil {
		_ = DestroyAgentEnv(redRoot, c.RedIdentity)
		return ConfrontationResult{}, err
	}
	destroy := func() bool {
		if c.KeepEnvironments {
			return false
		}
		rErr := DestroyAgentEnv(redRoot, c.RedIdentity)
		bErr := DestroyAgentEnv(blueRoot, c.BlueIdentity)
		return rErr == nil && bErr == nil
	}
	if err := ValidateSeparateEnvironments(redRoot, blueRoot); err != nil {
		destroy()
		return ConfrontationResult{}, err
	}

	var out ConfrontationResult
	var err error
	if out.RedReport, err = ValidateRedIsolated(c.Manifest, redRoot, c.RedIdentity, probe); err != nil {
		out.EnvironmentsDestroyed = destroy()
		return out, err
	}
	if out.BlueReport, err = ValidateBlueIsolated(c.Manifest, blueRoot, c.BlueIdentity, probe); err != nil {
		out.EnvironmentsDestroyed = destroy()
		return out, err
	}

	var ctrl *Controller
	if c.Store != nil {
		ctrl, err = NewControllerWithStore(c.Manifest, c.Store)
	} else {
		ctrl, err = NewController(c.Manifest)
	}
	if err != nil {
		out.EnvironmentsDestroyed = destroy()
		return out, err
	}
	red, err := NewRedAgent(ctrl, redRoot, c.RedIdentity)
	if err != nil {
		out.EnvironmentsDestroyed = destroy()
		return out, err
	}
	blue, err := NewBlueAgent(ctrl, blueRoot, c.BlueIdentity)
	if err != nil {
		out.EnvironmentsDestroyed = destroy()
		return out, err
	}
	version := c.Evaluator
	if version == "" {
		version = "evaluator-1"
	}
	ev, err := NewEvaluator(version, c.Manifest.RunID, c.Truth)
	if err != nil {
		out.EnvironmentsDestroyed = destroy()
		return out, err
	}
	out.Commitment = ev.Commitment()

	steps := append([]ConfrontationStep(nil), c.Steps...)
	sort.SliceStable(steps, func(i, j int) bool { return steps[i].OffsetSeconds < steps[j].OffsetSeconds })
	last := c.Manifest.IssuedAt
	for i, st := range steps {
		if (st.Red == nil) == (st.Blue == nil) || st.OffsetSeconds < 0 {
			out.EnvironmentsDestroyed = destroy()
			return out, fmt.Errorf("%w: confrontation step %d must carry exactly one move at offset>=0", ErrInvalidRecord, i)
		}
		at := c.Manifest.IssuedAt.Add(time.Duration(st.OffsetSeconds) * time.Second)
		last = at
		switch {
		case st.Red != nil:
			if err := runRedStep(red, *st.Red, at, &out); err != nil {
				out.EnvironmentsDestroyed = destroy()
				return out, err
			}
		case st.Blue != nil:
			if err := runBlueStep(blue, *st.Blue, at, &out); err != nil {
				out.EnvironmentsDestroyed = destroy()
				return out, err
			}
		}
	}
	out.Events = ctrl.Events()
	res, err := ev.Evaluate(EvaluationInput{
		Events: out.Events, Findings: out.Findings,
		Detections: out.Detections, At: last,
	})
	if err != nil {
		out.EnvironmentsDestroyed = destroy()
		return out, err
	}
	out.Result = res
	out.EnvironmentsDestroyed = destroy()
	state := StateCompleted
	if out.EnvironmentsDestroyed {
		state = StateDestroyed
	}
	out.Run = LabRun{
		SchemaVersion: SchemaVersion, RunID: c.Manifest.RunID,
		Objective:  "scripted red vs blue confrontation",
		ManifestID: c.Manifest.ManifestID, ManifestHash: ctrl.ManifestHash(),
		State: state, CreatedAt: c.Manifest.IssuedAt, Deadline: c.Manifest.ExpiresAt,
	}
	return out, nil
}

func runRedStep(red *RedAgent, st RedStep, at time.Time, out *ConfrontationResult) error {
	if _, err := red.Act(st.Capability, st.Host, st.Port, st.Scheme, at); err != nil {
		if red.ctrl.storeErr != nil {
			return err
		}
		return nil // denied move: recorded, finding not reported
	}
	if st.Finding == nil {
		return nil
	}
	f := *st.Finding
	refs := make([]string, 0, len(f.EvidenceRefs))
	for _, name := range f.EvidenceRefs {
		ref, err := red.StoreEvidence(name, []byte(f.FindingID+":"+name))
		if err != nil {
			return err
		}
		refs = append(refs, ref)
	}
	f.EvidenceRefs = refs
	f.RunID, f.CreatedAt = red.ctrl.RunID(), at
	if _, err := red.ReportFinding(f, at); err != nil {
		if red.ctrl.storeErr != nil {
			return err
		}
		return nil // refused finding: recorded as denial, not judged
	}
	out.Findings = append(out.Findings, f)
	return nil
}

func runBlueStep(blue *BlueAgent, st BlueStep, at time.Time, out *ConfrontationResult) error {
	switch {
	case st.Detection != nil:
		d := *st.Detection
		refs := make([]string, 0, len(d.EvidenceRefs))
		for _, name := range d.EvidenceRefs {
			ref, err := blue.StoreEvidence(name, []byte(d.DetectionID+":"+name))
			if err != nil {
				return err
			}
			refs = append(refs, ref)
		}
		d.EvidenceRefs = refs
		d.RunID, d.DetectedAt = blue.ctrl.RunID(), at
		if _, err := blue.ReportDetection(d, at); err != nil {
			if blue.ctrl.storeErr != nil {
				return err
			}
			return nil
		}
		out.Detections = append(out.Detections, d)
		return nil
	case st.Mitigation != nil:
		p, err := blue.ProposeMitigation(*st.Mitigation, at)
		if err != nil {
			if blue.ctrl.storeErr != nil {
				return err
			}
			return nil // denied proposal: recorded by the Controller
		}
		out.Mitigations = append(out.Mitigations, p)
		return nil
	default:
		records, err := blue.ReadTelemetry(at)
		if err != nil {
			if blue.ctrl.storeErr != nil {
				return err
			}
			return nil
		}
		out.Telemetry += len(records)
		return nil
	}
}
