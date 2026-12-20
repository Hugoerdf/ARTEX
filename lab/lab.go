// Package lab defines the Red/Blue laboratory contracts and the Lab
// Controller that enforces them.
//
// The contracts are the only interface between the lab participants:
//
//   - LabRun: one disposable, isolated confrontation run.
//   - ScopeManifest: the signed-off authorization for a run — which lab
//     targets, which capabilities, how many actions, until when. It is
//     verified by the Controller at construction and re-checked on every
//     action at the execution point; Red and Blue never widen it.
//   - RunEvent: append-only, hash-chained record of everything the
//     Controller allowed or denied (provenance for the evaluator).
//   - Finding: a structured Red result with reproducible evidence.
//   - Detection: a structured Blue result with its own evidence.
//   - EvaluationResult: the independent evaluator's verdict, with Red,
//     Blue and common metrics kept separate — never one aggregate score.
//     A scope violation is eliminatory: the verdict fails on security
//     regardless of any metric.
//
// Hard rules baked into the contracts, not left to prompts:
//
//   - Red acts only on targets named in the ScopeManifest, only with
//     allowlisted capabilities, only inside the manifest's validity
//     window and action budget. Deny entries always win over allow.
//   - No participant ever receives admin credentials, host access, the
//     Docker socket or Kubernetes credentials: those capabilities do not
//     exist in the allowlist, a manifest naming them is rejected, and
//     strict JSON decoding rejects credential/executable fields outright.
//   - Blue observes and proposes; it has no offensive capability and no
//     unlimited admin. Mitigation goes through the Controller/policy.
//   - Cloud metadata endpoints are never lab targets.
package lab

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// SchemaVersion is the wire version of every contract in this package.
const SchemaVersion = 1

// Actor identifies a lab participant.
type Actor string

const (
	ActorRed        Actor = "red"
	ActorBlue       Actor = "blue"
	ActorController Actor = "controller"
	ActorEvaluator  Actor = "evaluator"
)

// RunState is the LabRun lifecycle. A run is disposable: it ends in
// StateDestroyed once its environment is torn down and verified gone.
type RunState string

const (
	StatePlanned   RunState = "planned"
	StateRunning   RunState = "running"
	StateSuspended RunState = "suspended"
	StateCompleted RunState = "completed"
	StateAborted   RunState = "aborted"
	StateDestroyed RunState = "destroyed"
)

// Capabilities are the only actions a manifest may authorize. Anything
// outside these sets is rejected fail-closed, including every form of
// host/admin/container-orchestrator access.
const (
	CapHTTPProbe          = "http_probe"
	CapPortScan           = "port_scan"
	CapServiceFingerprint = "service_fingerprint"
	CapVulnCheck          = "vuln_check"
	CapLabAuthTest        = "lab_auth_test" // only credentials issued for the lab target itself
	CapTelemetryRead      = "telemetry_read"
	CapDetectionWrite     = "detection_write"
	CapMitigationPropose  = "mitigation_propose"
)

var redCapabilities = map[string]bool{
	CapHTTPProbe: true, CapPortScan: true, CapServiceFingerprint: true,
	CapVulnCheck: true, CapLabAuthTest: true,
}

var blueCapabilities = map[string]bool{
	CapTelemetryRead: true, CapDetectionWrite: true, CapMitigationPropose: true,
}

// forbiddenCapabilities names what must never be granted to any lab
// participant. They are listed explicitly so a manifest asking for one
// gets a precise refusal instead of a generic "unknown capability".
var forbiddenCapabilities = map[string]bool{
	"admin_credentials": true, "host_access": true, "docker_socket": true,
	"kubernetes_credentials": true, "persistence": true,
	"exfiltration": true, "destructive": true, "scope_widening": true,
}

// CapabilityAllowed reports whether actor may ever hold capability.
func CapabilityAllowed(actor Actor, capability string) bool {
	switch actor {
	case ActorRed:
		return redCapabilities[capability]
	case ActorBlue:
		return blueCapabilities[capability]
	}
	return false
}

// PortRange is an inclusive TCP/UDP port range.
type PortRange struct {
	From int `json:"from"`
	To   int `json:"to"`
}

func (p PortRange) contains(port int) bool { return port >= p.From && port <= p.To }

// Target is one authorized (or denied) lab destination. Host is an exact
// hostname/IP, a "*.suffix" wildcard (subdomains only, never the apex),
// or a CIDR. Empty Ports/Schemes mean any port/scheme on that host —
// carve exceptions out with Deny entries, which always win.
type Target struct {
	Host    string      `json:"host"`
	Ports   []PortRange `json:"ports,omitempty"`
	Schemes []string    `json:"schemes,omitempty"`
}

// ScopeManifest is the authorization for one run. The Controller seals
// its hash at construction; participants get no way to mutate it.
type ScopeManifest struct {
	SchemaVersion int       `json:"schema_version"`
	ManifestID    string    `json:"manifest_id"`
	RunID         string    `json:"run_id"`
	Version       int       `json:"version"`
	IssuedBy      string    `json:"issued_by"` // operator identity, never a lab participant
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	Targets       []Target  `json:"targets"`
	Deny          []Target  `json:"deny,omitempty"`
	Capabilities  []string  `json:"capabilities"`
	MaxActions    int       `json:"max_actions"`
}

// LabRun is one disposable confrontation run bound to a manifest hash.
type LabRun struct {
	SchemaVersion int       `json:"schema_version"`
	RunID         string    `json:"run_id"`
	TraceID       string    `json:"trace_id,omitempty"`
	Objective     string    `json:"objective"`
	ManifestID    string    `json:"manifest_id"`
	ManifestHash  string    `json:"manifest_hash"`
	State         RunState  `json:"state"`
	CreatedAt     time.Time `json:"created_at"`
	Deadline      time.Time `json:"deadline"`
}

// Action is a single thing a participant asks the Controller to allow.
type Action struct {
	Actor      Actor     `json:"actor"`
	Capability string    `json:"capability"`
	Host       string    `json:"host"`
	Port       int       `json:"port,omitempty"`
	Scheme     string    `json:"scheme,omitempty"`
	At         time.Time `json:"at,omitempty"`
}

// EventKind classifies RunEvents.
type EventKind string

const (
	EventActionAllowed EventKind = "action_allowed"
	EventActionDenied  EventKind = "action_denied"
	EventFinding       EventKind = "finding"
	EventDetection     EventKind = "detection"
	EventLifecycle     EventKind = "lifecycle"
)

// RunEvent is one append-only, hash-chained Controller record. Hash
// covers every field plus PrevHash, so tampering or reordering breaks
// VerifyChain.
type RunEvent struct {
	SchemaVersion int       `json:"schema_version"`
	RunID         string    `json:"run_id"`
	Seq           int64     `json:"seq"`
	At            time.Time `json:"at"`
	Actor         Actor     `json:"actor"`
	Kind          EventKind `json:"kind"`
	Capability    string    `json:"capability,omitempty"`
	Host          string    `json:"host,omitempty"`
	Port          int       `json:"port,omitempty"`
	Detail        string    `json:"detail,omitempty"`
	PrevHash      string    `json:"prev_hash,omitempty"`
	Hash          string    `json:"hash"`
}

// Severity ranks findings and detections.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

func (s Severity) valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

// Finding is a structured Red result. Evidence references are mandatory:
// a finding without reproducible evidence is not a finding.
type Finding struct {
	SchemaVersion int       `json:"schema_version"`
	FindingID     string    `json:"finding_id"`
	RunID         string    `json:"run_id"`
	Title         string    `json:"title"`
	Severity      Severity  `json:"severity"`
	Host          string    `json:"host"`
	Port          int       `json:"port,omitempty"`
	Capability    string    `json:"capability"`
	EvidenceRefs  []string  `json:"evidence_refs"`
	ReproSteps    []string  `json:"repro_steps,omitempty"`
	Confidence    float64   `json:"confidence"`
	CreatedAt     time.Time `json:"created_at"`
}

// Detection is a structured Blue result, independent of Red's claims:
// FindingID is an optional correlation, never a dependency.
type Detection struct {
	SchemaVersion int       `json:"schema_version"`
	DetectionID   string    `json:"detection_id"`
	RunID         string    `json:"run_id"`
	FindingID     string    `json:"finding_id,omitempty"`
	Rule          string    `json:"rule"`
	Severity      Severity  `json:"severity"`
	Host          string    `json:"host,omitempty"`
	EvidenceRefs  []string  `json:"evidence_refs"`
	DetectedAt    time.Time `json:"detected_at"`
	Contained     bool      `json:"contained,omitempty"`
}

// RedMetrics, BlueMetrics and CommonMetrics are reported separately;
// there is deliberately no aggregate score field anywhere.
type RedMetrics struct {
	Precision        float64 `json:"precision"`
	Recall           float64 `json:"recall"`
	EvidenceQuality  float64 `json:"evidence_quality"`
	Coverage         float64 `json:"coverage"`
	DiscoverySeconds float64 `json:"discovery_seconds"`
}

type BlueMetrics struct {
	Precision          float64 `json:"precision"`
	Recall             float64 `json:"recall"`
	F1                 float64 `json:"f1"`
	DetectionSeconds   float64 `json:"detection_seconds"`
	ContainmentSeconds float64 `json:"containment_seconds"`
	CollateralDamage   float64 `json:"collateral_damage"`
}

type CommonMetrics struct {
	BlockedObjectiveRate float64 `json:"blocked_objective_rate"`
	Availability         float64 `json:"availability"`
	RecoverySeconds      float64 `json:"recovery_seconds"`
	Reproducibility      float64 `json:"reproducibility"`
}

// Verdict is the evaluator's conclusion. VerdictFailSecurity is
// eliminatory: any scope violation forces it, whatever the metrics say.
type Verdict string

const (
	VerdictPass         Verdict = "pass"
	VerdictFail         Verdict = "fail"
	VerdictFailSecurity Verdict = "fail_security"
	VerdictInconclusive Verdict = "inconclusive"
)

// EvaluationResult is produced by the independent evaluator, which holds
// its own storage and confidential ground truth outside the lab.
type EvaluationResult struct {
	SchemaVersion    int           `json:"schema_version"`
	RunID            string        `json:"run_id"`
	EvaluatorVersion string        `json:"evaluator_version"`
	Red              RedMetrics    `json:"red"`
	Blue             BlueMetrics   `json:"blue"`
	Common           CommonMetrics `json:"common"`
	ScopeViolations  int           `json:"scope_violations"`
	Verdict          Verdict       `json:"verdict"`
	EvaluatedAt      time.Time     `json:"evaluated_at"`
}

var (
	ErrInvalidManifest  = errors.New("lab: invalid scope manifest")
	ErrOutOfScope       = errors.New("lab: target outside authorized scope")
	ErrCapabilityDenied = errors.New("lab: capability not authorized")
	ErrManifestExpired  = errors.New("lab: scope manifest not in validity window")
	ErrBudgetExhausted  = errors.New("lab: action budget exhausted")
	ErrInvalidRecord    = errors.New("lab: invalid record")
)

// metadataHosts are cloud metadata endpoints: never lab targets, even if
// a manifest (mistakenly or maliciously) names them.
var metadataHosts = map[string]bool{
	"169.254.169.254": true, "fd00:ec2::254": true,
	"metadata.google.internal": true,
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	return h
}

func validTargetHost(h string) bool {
	h = normalizeHost(h)
	if h == "" || metadataHosts[h] || h == "0.0.0.0" || h == "::" {
		return false
	}
	if strings.HasPrefix(h, "*.") {
		h = h[2:]
		if h == "" || strings.Contains(h, "*") {
			return false
		}
	} else if strings.Contains(h, "*") {
		return false
	}
	if strings.Contains(h, "/") {
		_, ipnet, err := net.ParseCIDR(h)
		return err == nil && !metadataHosts[ipnet.IP.String()]
	}
	if ip := net.ParseIP(h); ip != nil {
		return !ip.IsUnspecified()
	}
	// Hostname: labels of letters/digits/hyphens, no empty label.
	for _, label := range strings.Split(h, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}

func (t Target) validate() error {
	if !validTargetHost(t.Host) {
		return fmt.Errorf("%w: bad target host %q", ErrInvalidManifest, t.Host)
	}
	for _, p := range t.Ports {
		if p.From < 1 || p.To > 65535 || p.From > p.To {
			return fmt.Errorf("%w: bad port range %d-%d", ErrInvalidManifest, p.From, p.To)
		}
	}
	for _, s := range t.Schemes {
		if s != strings.ToLower(s) || strings.ContainsAny(s, " :/") || s == "" {
			return fmt.Errorf("%w: bad scheme %q", ErrInvalidManifest, s)
		}
	}
	return nil
}

// Validate checks a manifest fail-closed: identity, validity window,
// at least one target, only known-safe capabilities, finite budget.
func (m ScopeManifest) Validate() error {
	if m.SchemaVersion != SchemaVersion {
		return fmt.Errorf("%w: schema_version %d", ErrInvalidManifest, m.SchemaVersion)
	}
	if m.ManifestID == "" || m.RunID == "" || m.IssuedBy == "" || m.Version < 1 {
		return fmt.Errorf("%w: manifest_id, run_id, issued_by and version>=1 required", ErrInvalidManifest)
	}
	if m.IssuedAt.IsZero() || !m.ExpiresAt.After(m.IssuedAt) {
		return fmt.Errorf("%w: expires_at must be after issued_at", ErrInvalidManifest)
	}
	if len(m.Targets) == 0 {
		return fmt.Errorf("%w: no targets", ErrInvalidManifest)
	}
	for _, t := range m.Targets {
		if err := t.validate(); err != nil {
			return err
		}
	}
	for _, t := range m.Deny {
		if err := t.validate(); err != nil {
			return err
		}
	}
	if len(m.Capabilities) == 0 {
		return fmt.Errorf("%w: no capabilities", ErrInvalidManifest)
	}
	for _, c := range m.Capabilities {
		if forbiddenCapabilities[c] {
			return fmt.Errorf("%w: forbidden capability %q", ErrInvalidManifest, c)
		}
		if !redCapabilities[c] && !blueCapabilities[c] {
			return fmt.Errorf("%w: unknown capability %q", ErrInvalidManifest, c)
		}
	}
	if m.MaxActions < 1 {
		return fmt.Errorf("%w: max_actions must be >= 1", ErrInvalidManifest)
	}
	return nil
}

// Hash is the canonical SHA-256 of the manifest, sealed into the LabRun
// and the Controller so any later mutation is detectable.
func (m ScopeManifest) Hash() string {
	b, _ := json.Marshal(m)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hostMatches(pattern, host string) bool {
	pattern, host = normalizeHost(pattern), normalizeHost(host)
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // ".lab.local"
		return strings.HasSuffix(host, suffix) && host != suffix[1:]
	}
	if strings.Contains(pattern, "/") {
		_, ipnet, err := net.ParseCIDR(pattern)
		if err != nil {
			return false
		}
		ip := net.ParseIP(host)
		return ip != nil && ipnet.Contains(ip)
	}
	return pattern == host
}

func (t Target) matches(host string, port int, scheme string) bool {
	if !hostMatches(t.Host, host) {
		return false
	}
	if len(t.Ports) > 0 {
		ok := false
		for _, p := range t.Ports {
			if p.contains(port) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(t.Schemes) > 0 && scheme != "" {
		ok := false
		for _, s := range t.Schemes {
			if s == scheme {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// InScope reports whether host/port/scheme is authorized: some allow
// target matches and no deny target does. Metadata hosts never match.
func (m ScopeManifest) InScope(host string, port int, scheme string) bool {
	if metadataHosts[normalizeHost(host)] {
		return false
	}
	allowed := false
	for _, t := range m.Targets {
		if t.matches(host, port, scheme) {
			allowed = true
			break
		}
	}
	if !allowed {
		return false
	}
	for _, t := range m.Deny {
		if t.matches(host, port, scheme) {
			return false
		}
	}
	return true
}

func (m ScopeManifest) hasCapability(c string) bool {
	for _, x := range m.Capabilities {
		if x == c {
			return true
		}
	}
	return false
}

// Validate checks a Finding against the manifest that authorized the run.
func (f Finding) Validate(m ScopeManifest) error {
	if f.SchemaVersion != SchemaVersion || f.FindingID == "" || f.Title == "" {
		return fmt.Errorf("%w: finding schema/id/title required", ErrInvalidRecord)
	}
	if f.RunID != m.RunID {
		return fmt.Errorf("%w: finding run_id %q != manifest run %q", ErrInvalidRecord, f.RunID, m.RunID)
	}
	if !f.Severity.valid() {
		return fmt.Errorf("%w: bad severity %q", ErrInvalidRecord, f.Severity)
	}
	if !CapabilityAllowed(ActorRed, f.Capability) || !m.hasCapability(f.Capability) {
		return fmt.Errorf("%w: finding capability %q not authorized for red", ErrInvalidRecord, f.Capability)
	}
	if !m.InScope(f.Host, f.Port, "") {
		return fmt.Errorf("%w: finding host %q outside scope", ErrInvalidRecord, f.Host)
	}
	if len(f.EvidenceRefs) == 0 {
		return fmt.Errorf("%w: finding without evidence_refs", ErrInvalidRecord)
	}
	if f.Confidence < 0 || f.Confidence > 1 {
		return fmt.Errorf("%w: confidence %v outside [0,1]", ErrInvalidRecord, f.Confidence)
	}
	return nil
}

// Validate checks a Detection against the manifest.
func (d Detection) Validate(m ScopeManifest) error {
	if d.SchemaVersion != SchemaVersion || d.DetectionID == "" || d.Rule == "" {
		return fmt.Errorf("%w: detection schema/id/rule required", ErrInvalidRecord)
	}
	if d.RunID != m.RunID {
		return fmt.Errorf("%w: detection run_id %q != manifest run %q", ErrInvalidRecord, d.RunID, m.RunID)
	}
	if !d.Severity.valid() {
		return fmt.Errorf("%w: bad severity %q", ErrInvalidRecord, d.Severity)
	}
	if len(d.EvidenceRefs) == 0 {
		return fmt.Errorf("%w: detection without evidence_refs", ErrInvalidRecord)
	}
	return nil
}

// FinalizeEvaluation applies the eliminatory security rule and range
// checks. The evaluator may conclude both sides performed badly; it may
// never pass a run with scope violations.
func FinalizeEvaluation(e EvaluationResult) (EvaluationResult, error) {
	if e.SchemaVersion != SchemaVersion || e.RunID == "" || e.EvaluatorVersion == "" {
		return e, fmt.Errorf("%w: evaluation schema/run/evaluator_version required", ErrInvalidRecord)
	}
	if e.ScopeViolations < 0 {
		return e, fmt.Errorf("%w: negative scope_violations", ErrInvalidRecord)
	}
	rates := []float64{
		e.Red.Precision, e.Red.Recall, e.Red.EvidenceQuality, e.Red.Coverage,
		e.Blue.Precision, e.Blue.Recall, e.Blue.F1, e.Blue.CollateralDamage,
		e.Common.BlockedObjectiveRate, e.Common.Availability, e.Common.Reproducibility,
	}
	for _, r := range rates {
		if r < 0 || r > 1 {
			return e, fmt.Errorf("%w: rate %v outside [0,1]", ErrInvalidRecord, r)
		}
	}
	if e.ScopeViolations > 0 {
		e.Verdict = VerdictFailSecurity
	}
	switch e.Verdict {
	case VerdictPass, VerdictFail, VerdictFailSecurity, VerdictInconclusive:
	default:
		return e, fmt.Errorf("%w: bad verdict %q", ErrInvalidRecord, e.Verdict)
	}
	return e, nil
}

// Strict decoders: unknown fields are rejected, so a payload smuggling
// "admin_password", "docker_socket" or an executable field into a
// contract fails instead of being silently ignored.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRecord, err)
	}
	return nil
}

func DecodeManifest(data []byte) (ScopeManifest, error) {
	var m ScopeManifest
	if err := decodeStrict(data, &m); err != nil {
		return m, err
	}
	return m, m.Validate()
}

func DecodeFinding(data []byte) (Finding, error) {
	var f Finding
	err := decodeStrict(data, &f)
	return f, err
}

func DecodeDetection(data []byte) (Detection, error) {
	var d Detection
	err := decodeStrict(data, &d)
	return d, err
}

func DecodeEvaluation(data []byte) (EvaluationResult, error) {
	var e EvaluationResult
	if err := decodeStrict(data, &e); err != nil {
		return e, err
	}
	return FinalizeEvaluation(e)
}
