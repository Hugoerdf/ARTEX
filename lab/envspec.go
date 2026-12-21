package lab

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Real, separable execution environments for Red, Blue and the evaluator.
//
// Two backends share one fail-closed specification (EnvSpec):
//
//   - BackendProcess is executed by this package (envprocess_linux.go):
//     a separate OS process with a dedicated uid/gid, a scrubbed
//     environment (generated LAB_* variables only — never a token or
//     credential), its private environment root as working directory,
//     empty network/mount/pid/uts/ipc namespaces when required, rlimits
//     and a Landlock filesystem ruleset applied by the worker before it
//     runs any plan step. The child holds no Controller pointer: every
//     lab operation is a JSON-lines request on a pipe, authorized by the
//     parent through the Controller/agents with the actor fixed by the
//     spec, never by the child's message.
//   - BackendContainer is a specification only: ContainerRunArgs renders
//     the exact runtime arguments an operator/runtime would apply
//     (read-only rootfs, all capabilities dropped, no-new-privileges,
//     non-root user, no host namespaces, the environment root as the
//     only mount, network none or an isolated scope-egress network).
//     This package never talks to a container runtime and never mounts
//     or opens the Docker socket; applying the spec is the runtime's
//     job, outside the lab participants' reach.
//
// Hard rules, enforced in Validate rather than by convention: no shell
// or interpreter entrypoint, no privileged mode, no host network/pid/ipc
// namespace, no device or extra mount (in particular no Docker socket,
// no host root, no other participant's root), no credential-shaped
// environment variable, uid/gid never 0, Blue and the evaluator get no
// network egress at all, and Red's egress allowlist is exactly the
// ScopeManifest targets (deny entries carried alongside) — a spec that
// widens it is rejected against the manifest.

var (
	ErrInvalidEnvSpec = errors.New("lab: invalid environment spec")
	ErrEnvUnsupported = errors.New("lab: environment backend unsupported here")
	ErrEnvDestroyed   = errors.New("lab: environment already destroyed")
	ErrEnvIdentity    = errors.New("lab: environment identity mismatch")
	ErrEnvNotConfined = errors.New("lab: environment confinement could not be applied")
)

// EnvBackend selects how an environment is realized.
type EnvBackend string

const (
	BackendProcess   EnvBackend = "process"
	BackendContainer EnvBackend = "container"
)

// EnvNetworkMode is the environment's network posture.
type EnvNetworkMode string

const (
	// NetworkNone: empty network namespace / --network none. No egress,
	// no ingress, no DNS. Lab actions are Controller-mediated.
	NetworkNone EnvNetworkMode = "none"
	// NetworkControllerOnly: same wire posture as NetworkNone; the only
	// channel is the pipe to the Controller (Blue telemetry, evaluator).
	NetworkControllerOnly EnvNetworkMode = "controller_only"
	// NetworkScopeEgress: container backend only. An isolated network
	// whose egress proxy/firewall enforces Egress (the manifest targets)
	// and nothing else. The process backend refuses this mode because
	// it cannot enforce per-target egress by itself (fail-closed).
	NetworkScopeEgress EnvNetworkMode = "scope_egress"
)

// EnvIdentity binds an environment to one participant. It carries only
// the token hash; the token itself never enters a spec, a child process
// environment, or a container argument.
type EnvIdentity struct {
	Actor     Actor  `json:"actor"`
	ID        string `json:"id"`
	TokenHash string `json:"token_hash"`
}

// EnvIdentityOf derives the spec identity from an operator-issued agent
// identity (Red/Blue) without retaining the token.
func EnvIdentityOf(id AgentIdentity) EnvIdentity {
	return EnvIdentity{Actor: id.Actor, ID: id.ID, TokenHash: tokenHash(id.Token)}
}

// EvaluatorIdentity is the evaluator's operator-issued identity. It is
// deliberately not an AgentIdentity: the evaluator is not a lab agent
// and holds no lab capability.
type EvaluatorIdentity struct {
	ID    string
	Token string
}

func (id EvaluatorIdentity) validate() error {
	if !validAgentName(id.ID) {
		return fmt.Errorf("%w: bad evaluator identity id %q", ErrInvalidRecord, id.ID)
	}
	if len(id.Token) < 16 {
		return fmt.Errorf("%w: evaluator identity token too short", ErrInvalidRecord)
	}
	return nil
}

// EnvIdentityOfEvaluator derives the evaluator's spec identity.
func EnvIdentityOfEvaluator(id EvaluatorIdentity) EnvIdentity {
	return EnvIdentity{Actor: ActorEvaluator, ID: id.ID, TokenHash: tokenHash(id.Token)}
}

// EnvNetworkPolicy is the network contract of one environment.
type EnvNetworkPolicy struct {
	Mode    EnvNetworkMode `json:"mode"`
	Egress  []Target       `json:"egress,omitempty"` // Red scope-egress only
	Deny    []Target       `json:"deny,omitempty"`
	Ingress bool           `json:"ingress"` // must be false
	DNS     bool           `json:"dns"`     // must be false; the egress proxy resolves
}

// EnvMount is one filesystem mount. The only mount a valid spec may
// carry is its own root at /lab; anything else is rejected.
type EnvMount struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// EnvFSPolicy is the filesystem contract: the private root, writable
// evidence/ and workspace/ only, noexec/nosuid/nodev, Landlock required
// for the process backend.
type EnvFSPolicy struct {
	Writable         []string   `json:"writable"` // relative dirs inside root
	ReadOnlyRootFS   bool       `json:"read_only_rootfs"`
	NoExec           bool       `json:"noexec"`
	NoSuid           bool       `json:"nosuid"`
	NoDev            bool       `json:"nodev"`
	LandlockRequired bool       `json:"landlock_required"`
	Mounts           []EnvMount `json:"mounts,omitempty"`
}

// EnvResources bounds one environment. Zero means "use the derived
// default" only at derivation time; a validated spec has finite limits.
type EnvResources struct {
	MemoryBytes    int64 `json:"memory_bytes"`
	CPUMilli       int   `json:"cpu_milli"`
	PidsLimit      int   `json:"pids_limit"`
	TimeoutSeconds int   `json:"timeout_seconds"`
	CPUSeconds     int   `json:"cpu_seconds"`
	MaxFileBytes   int64 `json:"max_file_bytes"`
	MaxOpenFiles   int   `json:"max_open_files"`
}

// EnvNamespaces selects Linux namespaces for the process backend. When
// Required is set, a spawn that cannot create them fails closed instead
// of silently running unconfined.
type EnvNamespaces struct {
	Net      bool `json:"net"`
	Mount    bool `json:"mount"`
	PID      bool `json:"pid"`
	UTS      bool `json:"uts"`
	IPC      bool `json:"ipc"`
	Required bool `json:"required"`
}

// EnvVar is one generated environment variable. Only LAB_* names the
// package itself generates are valid; credential-shaped names are
// rejected even under the LAB_ prefix.
type EnvVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// EnvSpec is the complete, hashable contract for one participant's
// environment. Fields for privileged mode and host namespaces exist so
// a spec asking for them gets a precise refusal; strict decoding
// rejects any other smuggled field (docker_socket, admin_password, …).
type EnvSpec struct {
	SchemaVersion    int              `json:"schema_version"`
	RunID            string           `json:"run_id"`
	ManifestHash     string           `json:"manifest_hash"`
	Backend          EnvBackend       `json:"backend"`
	Identity         EnvIdentity      `json:"identity"`
	Root             string           `json:"root"`
	Entrypoint       []string         `json:"entrypoint"`      // exec form, never a shell
	Image            string           `json:"image,omitempty"` // container: digest-pinned
	UID              int              `json:"uid"`
	GID              int              `json:"gid"`
	AllowSameUID     bool             `json:"allow_same_uid,omitempty"` // weaker, explicit
	Network          EnvNetworkPolicy `json:"network"`
	FS               EnvFSPolicy      `json:"fs"`
	Resources        EnvResources     `json:"resources"`
	Namespaces       EnvNamespaces    `json:"namespaces"`
	Env              []EnvVar         `json:"env"`
	DropCapabilities bool             `json:"drop_capabilities"`
	NoNewPrivileges  bool             `json:"no_new_privileges"`
	Privileged       bool             `json:"privileged"`   // must be false
	HostNetwork      bool             `json:"host_network"` // must be false
	HostPID          bool             `json:"host_pid"`     // must be false
	HostIPC          bool             `json:"host_ipc"`     // must be false
}

// shellEntrypoints are programs whose whole purpose is interpreting
// caller-supplied commands. An environment entrypoint must be one fixed
// operator-staged binary, never one of these.
var shellEntrypoints = map[string]bool{
	"sh": true, "bash": true, "dash": true, "zsh": true, "fish": true,
	"ksh": true, "csh": true, "tcsh": true, "ash": true, "powershell": true,
	"pwsh": true, "cmd": true, "cmd.exe": true,
	"python": true, "python3": true, "perl": true, "ruby": true,
	"node": true, "nodejs": true, "php": true, "lua": true, "tclsh": true,
	"env": true, "xargs": true, "busybox": true,
}

// credentialEnvFragments mark environment variable names that must never
// reach a lab participant, under any prefix.
var credentialEnvFragments = []string{
	"TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL", "API_KEY",
	"APIKEY", "PRIVATE_KEY", "DOCKER", "KUBECONFIG", "AWS_", "GCP_",
	"AZURE_", "SSH_AUTH", "SESSION", "COOKIE", "BEARER",
}

// generatedEnvNames is the exact set of variables the package generates
// for a participant. Anything else in a spec is rejected.
var generatedEnvNames = map[string]bool{
	"LAB_ACTOR": true, "LAB_IDENTITY_ID": true, "LAB_RUN_ID": true,
	"LAB_MANIFEST_HASH": true, "LAB_ENV_ROOT": true, "LAB_SPEC_HASH": true,
	"TMPDIR": true,
}

// DeriveOptions carries the operator choices derivation cannot invent:
// where the environment lives, what fixed binary runs in it, and the
// dedicated uid/gid it runs as.
type DeriveOptions struct {
	Backend    EnvBackend
	Root       string
	Entrypoint []string
	Image      string // container backend, digest-pinned
	UID, GID   int
	// AllowSameUID records the weaker same-uid posture explicitly (for
	// unprivileged parents that cannot setuid to a dedicated uid).
	AllowSameUID bool
	// ScopeEgress asks for Red's container scope-egress network instead
	// of the default Controller-mediated empty network. Ignored (and
	// rejected at validation) for Blue and the evaluator.
	ScopeEgress bool
	Resources   EnvResources // zero fields take safe defaults
}

// DeriveEnvSpec builds the safe spec for one participant from the sealed
// manifest. Red's egress allowlist is copied from the manifest targets
// (deny alongside); Blue and the evaluator get no egress. The result is
// validated before it is returned.
func DeriveEnvSpec(m ScopeManifest, identity EnvIdentity, opts DeriveOptions) (EnvSpec, error) {
	if err := m.Validate(); err != nil {
		return EnvSpec{}, err
	}
	root, err := filepath.Abs(opts.Root)
	if err != nil || opts.Root == "" {
		return EnvSpec{}, fmt.Errorf("%w: environment root required", ErrInvalidEnvSpec)
	}
	res := opts.Resources
	if res.MemoryBytes == 0 {
		res.MemoryBytes = 256 << 20
	}
	if res.CPUMilli == 0 {
		res.CPUMilli = 500
	}
	if res.PidsLimit == 0 {
		res.PidsLimit = 64
	}
	if res.TimeoutSeconds == 0 {
		res.TimeoutSeconds = 600
	}
	if res.CPUSeconds == 0 {
		res.CPUSeconds = 300
	}
	if res.MaxFileBytes == 0 {
		res.MaxFileBytes = 16 << 20
	}
	if res.MaxOpenFiles == 0 {
		res.MaxOpenFiles = 256
	}
	spec := EnvSpec{
		SchemaVersion: SchemaVersion,
		RunID:         m.RunID,
		ManifestHash:  m.Hash(),
		Backend:       opts.Backend,
		Identity:      identity,
		Root:          root,
		Entrypoint:    append([]string(nil), opts.Entrypoint...),
		Image:         opts.Image,
		UID:           opts.UID,
		GID:           opts.GID,
		AllowSameUID:  opts.AllowSameUID,
		FS: EnvFSPolicy{
			Writable:         []string{"evidence", "workspace"},
			ReadOnlyRootFS:   true,
			NoExec:           true,
			NoSuid:           true,
			NoDev:            true,
			LandlockRequired: opts.Backend == BackendProcess,
		},
		Resources:        res,
		Namespaces:       EnvNamespaces{Net: true, Mount: true, PID: true, UTS: true, IPC: true, Required: true},
		DropCapabilities: true,
		NoNewPrivileges:  true,
	}
	switch identity.Actor {
	case ActorRed:
		if opts.ScopeEgress {
			spec.Network = EnvNetworkPolicy{
				Mode:   NetworkScopeEgress,
				Egress: append([]Target(nil), m.Targets...),
				Deny:   append([]Target(nil), m.Deny...),
			}
		} else {
			spec.Network = EnvNetworkPolicy{Mode: NetworkNone}
		}
	case ActorBlue, ActorEvaluator:
		spec.Network = EnvNetworkPolicy{Mode: NetworkControllerOnly}
	default:
		return EnvSpec{}, fmt.Errorf("%w: actor %q gets no environment", ErrInvalidEnvSpec, identity.Actor)
	}
	if opts.Backend == BackendContainer {
		spec.FS.Mounts = []EnvMount{{Source: root, Target: "/lab"}}
	}
	spec.Env = spec.generatedEnv()
	if err := spec.ValidateAgainstManifest(m); err != nil {
		return EnvSpec{}, err
	}
	return spec, nil
}

// generatedEnv is the exact environment a participant receives. No
// token, no credential, no inherited host variable.
func (s EnvSpec) generatedEnv() []EnvVar {
	return []EnvVar{
		{Name: "LAB_ACTOR", Value: string(s.Identity.Actor)},
		{Name: "LAB_IDENTITY_ID", Value: s.Identity.ID},
		{Name: "LAB_RUN_ID", Value: s.RunID},
		{Name: "LAB_MANIFEST_HASH", Value: s.ManifestHash},
		{Name: "LAB_ENV_ROOT", Value: s.Root},
		{Name: "TMPDIR", Value: filepath.Join(s.Root, "workspace")},
	}
}

// Hash is the canonical SHA-256 of the spec (LAB_SPEC_HASH is derived
// from it at spawn/render time, so it is excluded here to avoid a
// self-reference).
func (s EnvSpec) Hash() string {
	cp := s
	cp.Env = nil
	for _, e := range s.Env {
		if e.Name != "LAB_SPEC_HASH" {
			cp.Env = append(cp.Env, e)
		}
	}
	b, _ := json.Marshal(cp)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Validate checks a spec fail-closed, without the manifest.
func (s EnvSpec) Validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidEnvSpec, fmt.Sprintf(format, args...))
	}
	if s.SchemaVersion != SchemaVersion {
		return bad("schema_version %d", s.SchemaVersion)
	}
	if s.RunID == "" || s.ManifestHash == "" {
		return bad("run_id and manifest_hash required")
	}
	if s.Backend != BackendProcess && s.Backend != BackendContainer {
		return bad("backend %q", s.Backend)
	}
	switch s.Identity.Actor {
	case ActorRed, ActorBlue, ActorEvaluator:
	default:
		return bad("actor %q gets no environment", s.Identity.Actor)
	}
	if !validAgentName(s.Identity.ID) {
		return bad("identity id %q", s.Identity.ID)
	}
	if len(s.Identity.TokenHash) != 64 {
		return bad("identity token_hash must be a SHA-256 hex digest")
	}
	if _, err := hex.DecodeString(s.Identity.TokenHash); err != nil {
		return bad("identity token_hash is not hex")
	}
	if !filepath.IsAbs(s.Root) || s.Root == string(filepath.Separator) {
		return bad("root %q must be an absolute non-root path", s.Root)
	}
	if s.UID <= 0 || s.GID <= 0 {
		return bad("uid/gid must be dedicated non-root ids, got %d/%d", s.UID, s.GID)
	}
	if s.Privileged || s.HostNetwork || s.HostPID || s.HostIPC {
		return bad("privileged mode and host namespaces are never granted")
	}
	if !s.DropCapabilities || !s.NoNewPrivileges {
		return bad("drop_capabilities and no_new_privileges are mandatory")
	}
	if err := validateEntrypoint(s.Entrypoint); err != nil {
		return err
	}
	if s.Backend == BackendContainer {
		if !strings.Contains(s.Image, "@sha256:") {
			return bad("container image %q must be digest-pinned", s.Image)
		}
	} else if s.Image != "" {
		return bad("process backend takes no image")
	}
	// Network.
	if s.Network.Ingress {
		return bad("ingress is never granted")
	}
	if s.Network.DNS {
		return bad("direct DNS is never granted; the egress proxy resolves")
	}
	switch s.Network.Mode {
	case NetworkNone, NetworkControllerOnly:
		if len(s.Network.Egress) > 0 {
			return bad("mode %s carries no egress allowlist", s.Network.Mode)
		}
	case NetworkScopeEgress:
		if s.Identity.Actor != ActorRed {
			return bad("only red may hold scope egress, not %s", s.Identity.Actor)
		}
		if s.Backend != BackendContainer {
			return bad("scope egress needs the container backend's isolated network; the process backend cannot enforce per-target egress")
		}
		if len(s.Network.Egress) == 0 {
			return bad("scope egress with an empty allowlist")
		}
		for _, t := range append(append([]Target(nil), s.Network.Egress...), s.Network.Deny...) {
			if err := t.validate(); err != nil {
				return bad("egress target %q: %v", t.Host, err)
			}
		}
	default:
		return bad("network mode %q", s.Network.Mode)
	}
	if s.Identity.Actor != ActorRed && s.Network.Mode == NetworkScopeEgress {
		return bad("%s gets no network egress", s.Identity.Actor)
	}
	// Filesystem.
	if !s.FS.ReadOnlyRootFS || !s.FS.NoExec || !s.FS.NoSuid || !s.FS.NoDev {
		return bad("read_only_rootfs, noexec, nosuid and nodev are mandatory")
	}
	if s.Backend == BackendProcess && !s.FS.LandlockRequired {
		return bad("process backend requires the Landlock filesystem ruleset")
	}
	if len(s.FS.Writable) == 0 {
		return bad("no writable directories declared")
	}
	for _, w := range s.FS.Writable {
		if w != "evidence" && w != "workspace" {
			return bad("writable dir %q is not evidence/ or workspace/", w)
		}
	}
	for _, mt := range s.FS.Mounts {
		if err := s.validateMount(mt); err != nil {
			return err
		}
	}
	// Resources: finite, positive, sane.
	r := s.Resources
	if r.MemoryBytes <= 0 || r.CPUMilli <= 0 || r.PidsLimit <= 0 ||
		r.TimeoutSeconds <= 0 || r.CPUSeconds <= 0 || r.MaxFileBytes <= 0 ||
		r.MaxOpenFiles <= 0 {
		return bad("resource limits must all be finite and positive: %+v", r)
	}
	if r.PidsLimit > 4096 || r.MaxOpenFiles > 65536 {
		return bad("resource limits unreasonably large: %+v", r)
	}
	// Environment: generated LAB_* only, nothing credential-shaped.
	seen := map[string]bool{}
	for _, e := range s.Env {
		if !generatedEnvNames[e.Name] {
			return bad("environment variable %q is not generated by the lab", e.Name)
		}
		for _, frag := range credentialEnvFragments {
			if strings.Contains(e.Name, frag) {
				return bad("environment variable %q is credential-shaped", e.Name)
			}
		}
		if seen[e.Name] {
			return bad("duplicate environment variable %q", e.Name)
		}
		seen[e.Name] = true
	}
	for _, want := range s.generatedEnv() {
		found := false
		for _, e := range s.Env {
			if e.Name == want.Name && e.Value == want.Value {
				found = true
			}
		}
		if !found {
			return bad("generated environment variable %s missing or altered", want.Name)
		}
	}
	return nil
}

func (s EnvSpec) validateMount(mt EnvMount) error {
	src := filepath.Clean(mt.Source)
	for _, forbidden := range []string{
		"/var/run/docker.sock", "/run/docker.sock", "/var/run", "/run",
		"/", "/etc", "/proc", "/sys", "/dev", "/home", "/root",
	} {
		if src == forbidden {
			return fmt.Errorf("%w: mount source %q is never granted", ErrInvalidEnvSpec, mt.Source)
		}
	}
	if strings.HasSuffix(src, "docker.sock") || strings.HasSuffix(src, ".sock") {
		return fmt.Errorf("%w: socket mount %q is never granted", ErrInvalidEnvSpec, mt.Source)
	}
	if src != filepath.Clean(s.Root) || mt.Target != "/lab" {
		return fmt.Errorf("%w: only mount allowed is the environment root at /lab, got %q -> %q",
			ErrInvalidEnvSpec, mt.Source, mt.Target)
	}
	return nil
}

// validateEntrypoint enforces one fixed operator-staged binary in exec
// form: absolute path, not a shell/interpreter, no shell metacharacters
// or -c style command strings anywhere in argv.
func validateEntrypoint(argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w: entrypoint required", ErrInvalidEnvSpec)
	}
	if !filepath.IsAbs(argv[0]) {
		return fmt.Errorf("%w: entrypoint %q must be an absolute path", ErrInvalidEnvSpec, argv[0])
	}
	base := strings.ToLower(filepath.Base(argv[0]))
	if shellEntrypoints[base] {
		return fmt.Errorf("%w: entrypoint %q is a shell/interpreter; participants never receive one",
			ErrInvalidEnvSpec, argv[0])
	}
	for _, arg := range argv {
		if strings.ContainsAny(arg, ";|&`><\n\r") || arg == "-c" || arg == "--command" {
			return fmt.Errorf("%w: entrypoint argument %q looks like a shell command", ErrInvalidEnvSpec, arg)
		}
	}
	return nil
}

// ValidateAgainstManifest additionally binds the spec to the sealed
// manifest: same run, same manifest hash, and Red's egress allowlist
// exactly the manifest targets/deny — never wider.
func (s EnvSpec) ValidateAgainstManifest(m ScopeManifest) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if s.RunID != m.RunID {
		return fmt.Errorf("%w: spec run %q != manifest run %q", ErrInvalidEnvSpec, s.RunID, m.RunID)
	}
	if s.ManifestHash != m.Hash() {
		return fmt.Errorf("%w: spec manifest_hash does not match the sealed manifest", ErrInvalidEnvSpec)
	}
	if s.Network.Mode == NetworkScopeEgress {
		if !targetsEqual(s.Network.Egress, m.Targets) || !targetsEqual(s.Network.Deny, m.Deny) {
			return fmt.Errorf("%w: red egress allowlist differs from the manifest scope", ErrInvalidEnvSpec)
		}
	}
	return nil
}

func targetsEqual(a, b []Target) bool {
	if len(a) != len(b) {
		return false
	}
	key := func(ts []Target) []string {
		out := make([]string, 0, len(ts))
		for _, t := range ts {
			j, _ := json.Marshal(t)
			out = append(out, string(j))
		}
		sort.Strings(out)
		return out
	}
	ka, kb := key(a), key(b)
	for i := range ka {
		if ka[i] != kb[i] {
			return false
		}
	}
	return true
}

// DecodeEnvSpec strictly decodes a spec: unknown fields (docker_socket,
// admin_password, executable payloads) are rejected, then validated.
func DecodeEnvSpec(data []byte) (EnvSpec, error) {
	var s EnvSpec
	if err := decodeStrict(data, &s); err != nil {
		return s, err
	}
	return s, s.Validate()
}

// ValidateEnvSet checks that a set of environments is genuinely
// separable: distinct actors, identity ids and roots, no nesting, and
// distinct uid/gid unless every spec explicitly allows same-uid.
func ValidateEnvSet(specs ...EnvSpec) error {
	if len(specs) == 0 {
		return fmt.Errorf("%w: empty environment set", ErrInvalidEnvSpec)
	}
	actors := map[Actor]bool{}
	ids := map[string]bool{}
	uids := map[int]Actor{}
	for _, s := range specs {
		if err := s.Validate(); err != nil {
			return err
		}
		if actors[s.Identity.Actor] {
			return fmt.Errorf("%w: two environments for %s", ErrInvalidEnvSpec, s.Identity.Actor)
		}
		actors[s.Identity.Actor] = true
		key := string(s.Identity.Actor) + ":" + s.Identity.ID
		if ids[key] {
			return fmt.Errorf("%w: duplicate identity %s", ErrInvalidEnvSpec, key)
		}
		ids[key] = true
		if prev, dup := uids[s.UID]; dup && !s.AllowSameUID {
			return fmt.Errorf("%w: %s and %s share uid %d without allow_same_uid",
				ErrInvalidEnvSpec, prev, s.Identity.Actor, s.UID)
		}
		uids[s.UID] = s.Identity.Actor
	}
	for i := range specs {
		for j := range specs {
			if i == j {
				continue
			}
			a, b := filepath.Clean(specs[i].Root), filepath.Clean(specs[j].Root)
			if a == b {
				return fmt.Errorf("%w: environments share root %q", ErrInvalidEnvSpec, a)
			}
			rel, err := filepath.Rel(a, b)
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("%w: environment roots nested: %q and %q", ErrInvalidEnvSpec, a, b)
			}
		}
	}
	return nil
}

// EnvSetSpecs is the three separable environments of one run.
type EnvSetSpecs struct {
	Red       EnvSpec
	Blue      EnvSpec
	Evaluator EnvSpec
}

// DeriveEnvSet derives and cross-validates Red, Blue and evaluator
// specs for one run. The evaluator is a third environment, not a
// privileged view inside either agent's.
func DeriveEnvSet(m ScopeManifest, redID, blueID AgentIdentity, evalID EvaluatorIdentity,
	redOpts, blueOpts, evalOpts DeriveOptions) (EnvSetSpecs, error) {
	if err := redID.validate(); err != nil {
		return EnvSetSpecs{}, err
	}
	if err := blueID.validate(); err != nil {
		return EnvSetSpecs{}, err
	}
	if err := evalID.validate(); err != nil {
		return EnvSetSpecs{}, err
	}
	if redID.Actor != ActorRed || blueID.Actor != ActorBlue {
		return EnvSetSpecs{}, fmt.Errorf("%w: red/blue identities swapped", ErrInvalidEnvSpec)
	}
	red, err := DeriveEnvSpec(m, EnvIdentityOf(redID), redOpts)
	if err != nil {
		return EnvSetSpecs{}, err
	}
	blue, err := DeriveEnvSpec(m, EnvIdentityOf(blueID), blueOpts)
	if err != nil {
		return EnvSetSpecs{}, err
	}
	ev, err := DeriveEnvSpec(m, EnvIdentityOfEvaluator(evalID), evalOpts)
	if err != nil {
		return EnvSetSpecs{}, err
	}
	set := EnvSetSpecs{Red: red, Blue: blue, Evaluator: ev}
	if err := ValidateEnvSet(red, blue, ev); err != nil {
		return EnvSetSpecs{}, err
	}
	return set, nil
}

const envSpecFileName = "env-spec.json"
const envPlanFileName = "plan.json"
const envResultFileName = "result.json"

// ProvisionEnvRoot creates the private root for a spec (0700 root,
// evidence/ and workspace/, identity file 0600 holding only the token
// hash, spec file 0600), owned by the spec uid/gid when the caller can
// chown. It refuses to take over an already-provisioned root. The token
// is verified against the spec hash and never stored.
func ProvisionEnvRoot(spec EnvSpec, token string) error {
	if err := spec.Validate(); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(tokenHash(token)), []byte(spec.Identity.TokenHash)) != 1 {
		return fmt.Errorf("%w: token does not match spec identity %s:%s",
			ErrEnvIdentity, spec.Identity.Actor, spec.Identity.ID)
	}
	if _, err := os.Stat(filepath.Join(spec.Root, identityFileName)); err == nil {
		return fmt.Errorf("%w: environment %q already provisioned", ErrInvalidRecord, spec.Root)
	}
	for _, dir := range []string{spec.Root,
		filepath.Join(spec.Root, "evidence"), filepath.Join(spec.Root, "workspace")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
	}
	write0600 := func(name string, data []byte) error {
		f, err := os.OpenFile(filepath.Join(spec.Root, name),
			os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err := f.Write(data); err != nil {
			return err
		}
		return f.Sync()
	}
	idb, _ := json.MarshalIndent(identityFile{
		SchemaVersion: SchemaVersion, Actor: spec.Identity.Actor,
		ID: spec.Identity.ID, TokenHash: spec.Identity.TokenHash,
	}, "", "  ")
	if err := write0600(identityFileName, append(idb, '\n')); err != nil {
		return err
	}
	sb, _ := json.MarshalIndent(spec, "", "  ")
	if err := write0600(envSpecFileName, append(sb, '\n')); err != nil {
		return err
	}
	return chownTree(spec.Root, spec.UID, spec.GID)
}

// chownTree hands the root to the environment uid/gid when the caller
// is root; an unprivileged caller must already own it as the spec uid
// (same-uid posture), anything else fails closed.
func chownTree(root string, uid, gid int) error {
	if os.Geteuid() == 0 {
		return filepath.Walk(root, func(p string, _ os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			return os.Chown(p, uid, gid)
		})
	}
	if os.Geteuid() != uid {
		return fmt.Errorf("%w: unprivileged caller uid %d cannot provision environment for uid %d",
			ErrEnvNotConfined, os.Geteuid(), uid)
	}
	return nil
}

// VerifyEnvRoot checks that root is spec's private environment bound to
// token: identity file match (constant-time), private permissions,
// spec file hash match.
func VerifyEnvRoot(spec EnvSpec, token string) error {
	if subtle.ConstantTimeCompare([]byte(tokenHash(token)), []byte(spec.Identity.TokenHash)) != 1 {
		return fmt.Errorf("%w: token does not match spec identity", ErrEnvIdentity)
	}
	info, err := os.Stat(spec.Root)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: environment %q is not a private directory", ErrEnvIdentity, spec.Root)
	}
	b, err := os.ReadFile(filepath.Join(spec.Root, identityFileName))
	if err != nil {
		return err
	}
	var bound identityFile
	if err := decodeStrict(b, &bound); err != nil {
		return err
	}
	if bound.SchemaVersion != SchemaVersion || bound.Actor != spec.Identity.Actor ||
		bound.ID != spec.Identity.ID ||
		subtle.ConstantTimeCompare([]byte(bound.TokenHash), []byte(spec.Identity.TokenHash)) != 1 {
		return fmt.Errorf("%w: identity file does not match spec for %q", ErrEnvIdentity, spec.Root)
	}
	sb, err := os.ReadFile(filepath.Join(spec.Root, envSpecFileName))
	if err != nil {
		return err
	}
	onDisk, err := DecodeEnvSpec(sb)
	if err != nil {
		return err
	}
	if onDisk.Hash() != spec.Hash() {
		return fmt.Errorf("%w: spec file in %q was altered", ErrEnvIdentity, spec.Root)
	}
	for _, sub := range []string{"evidence", "workspace"} {
		fi, err := os.Stat(filepath.Join(spec.Root, sub))
		if err != nil || !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: environment %q missing private %s/", ErrEnvIdentity, spec.Root, sub)
		}
	}
	return nil
}

// DestroyEnvRoot removes a provisioned root after identity verification
// and verifies it is gone. Refuses unsafe roots outright.
func DestroyEnvRoot(spec EnvSpec, token string) error {
	abs, err := filepath.Abs(spec.Root)
	if err != nil || abs == string(filepath.Separator) || abs == "." || len(abs) < 4 {
		return fmt.Errorf("%w: refusing to destroy environment %q", ErrInvalidEnvSpec, spec.Root)
	}
	if err := VerifyEnvRoot(spec, token); err != nil {
		return err
	}
	if err := os.RemoveAll(spec.Root); err != nil {
		return err
	}
	if _, err := os.Stat(spec.Root); !os.IsNotExist(err) {
		return fmt.Errorf("%w: environment %q still present after destroy", ErrInvalidRecord, spec.Root)
	}
	return nil
}

// EgressPolicy is the allowlist an isolated-network egress proxy or
// firewall must enforce for a scope-egress container environment. It is
// derived from the spec (hence from the manifest) and carries the deny
// entries that always win. Blue/evaluator specs yield an empty policy.
type EgressPolicy struct {
	RunID string   `json:"run_id"`
	Actor Actor    `json:"actor"`
	Allow []Target `json:"allow"`
	Deny  []Target `json:"deny,omitempty"`
	// DefaultDeny is always true; there is no open-egress rendering.
	DefaultDeny bool `json:"default_deny"`
}

// EgressPolicyOf returns the egress enforcement policy for a spec.
func EgressPolicyOf(spec EnvSpec) EgressPolicy {
	p := EgressPolicy{RunID: spec.RunID, Actor: spec.Identity.Actor, DefaultDeny: true}
	if spec.Network.Mode == NetworkScopeEgress {
		p.Allow = append([]Target(nil), spec.Network.Egress...)
		p.Deny = append([]Target(nil), spec.Network.Deny...)
	}
	return p
}

// ContainerNetworkName is the isolated network a scope-egress container
// joins. The operator/runtime creates it with the EgressPolicy enforced
// at its egress proxy; participants cannot create or join other
// networks because they hold no runtime access at all.
func ContainerNetworkName(spec EnvSpec) string {
	if spec.Network.Mode != NetworkScopeEgress {
		return "none"
	}
	return "lab-" + spec.RunID + "-" + string(spec.Identity.Actor)
}

// ContainerRunArgs renders the exact container runtime arguments for a
// container-backend spec. This package never executes them and never
// opens a runtime socket: rendering is the contract, applying it is the
// operator/runtime's job. The rendered form has no shell, no privileged
// flag, no host namespace, no device, no socket mount and exactly one
// mount — the environment root at /lab.
func ContainerRunArgs(spec EnvSpec) ([]string, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if spec.Backend != BackendContainer {
		return nil, fmt.Errorf("%w: container args need the container backend", ErrInvalidEnvSpec)
	}
	args := []string{
		"run", "--rm", "--init",
		"--name", "lab-" + spec.RunID + "-" + string(spec.Identity.Actor) + "-" + spec.Identity.ID,
		"--user", strconv.Itoa(spec.UID) + ":" + strconv.Itoa(spec.GID),
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--network", ContainerNetworkName(spec),
		"--memory", strconv.FormatInt(spec.Resources.MemoryBytes, 10),
		"--cpus", strconv.FormatFloat(float64(spec.Resources.CPUMilli)/1000, 'f', 3, 64),
		"--pids-limit", strconv.Itoa(spec.Resources.PidsLimit),
		"--ulimit", "nofile=" + strconv.Itoa(spec.Resources.MaxOpenFiles) + ":" + strconv.Itoa(spec.Resources.MaxOpenFiles),
		"--ulimit", "fsize=" + strconv.FormatInt(spec.Resources.MaxFileBytes, 10) + ":" + strconv.FormatInt(spec.Resources.MaxFileBytes, 10),
		"--ulimit", "core=0:0",
		"--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16777216",
		"--mount", "type=bind,source=" + spec.Root + ",target=/lab",
		"--workdir", "/lab/workspace",
		"--label", "artex.lab.run=" + spec.RunID,
		"--label", "artex.lab.actor=" + string(spec.Identity.Actor),
		"--label", "artex.lab.spec-hash=" + spec.Hash(),
		"--label", "artex.lab.manifest-hash=" + spec.ManifestHash,
	}
	for _, e := range append(append([]EnvVar(nil), spec.Env...),
		EnvVar{Name: "LAB_SPEC_HASH", Value: spec.Hash()}) {
		v := e.Value
		if e.Name == "LAB_ENV_ROOT" {
			v = "/lab"
		}
		if e.Name == "TMPDIR" {
			v = "/lab/workspace"
		}
		args = append(args, "--env", e.Name+"="+v)
	}
	args = append(args, "--entrypoint", spec.Entrypoint[0], spec.Image)
	args = append(args, spec.Entrypoint[1:]...)
	return args, nil
}
