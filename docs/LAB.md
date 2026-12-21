# Red/Blue laboratory contracts

Package `lab/` defines the contracts for controlled Red vs Blue runs and
the Lab Controller that enforces them. It is deliberately independent of
the Core: participants interact only through these types.

## Contracts (`schema_version: 1`)

- **LabRun** — one disposable run, bound to a `manifest_hash`, with a
  lifecycle ending in `destroyed` once teardown is verified.
- **ScopeManifest** — the operator-issued authorization: lab targets
  (exact host/IP, `*.suffix` wildcard, or CIDR; optional port ranges and
  schemes), deny entries (always win), a capability allowlist, a finite
  `max_actions` budget, and a validity window.
- **RunEvent** — append-only, hash-chained Controller record of every
  allowed and denied action, finding and detection. `VerifyChain`
  detects tampering or reordering.
- **Finding** — structured Red result; evidence references are
  mandatory, the host must be in scope, the capability must be
  authorized for Red in the manifest.
- **Detection** — structured Blue result with its own evidence;
  correlation to a finding is optional, never a dependency.
- **EvaluationResult** — independent evaluator verdict with Red, Blue
  and common metrics kept separate (no aggregate score). Any scope
  violation forces `fail_security`, whatever the metrics say.

## Enforcement

`lab.NewController(manifest)` validates and seals the manifest
(deep-copied; later caller mutation cannot widen scope).
`Controller.Authorize(action)` re-verifies every action at the
execution point: actor capability set, manifest allowlist, validity
window, target scope and remaining budget. Denials are recorded as
events and counted by `ScopeViolations()`.

Hard rules, in code rather than prompts:

- Red acts only on manifest targets with allowlisted capabilities.
- Blue only reads telemetry, writes detections and proposes mitigation
  (applied through the Controller/policy, never directly).
- Admin credentials, host access, the Docker socket and Kubernetes
  credentials do not exist as capabilities; a manifest naming them is
  rejected, and strict JSON decoding (`DecodeManifest`, `DecodeFinding`,
  …) rejects smuggled credential/executable fields.
- Cloud metadata endpoints (169.254.169.254, fd00:ec2::254,
  metadata.google.internal) are never lab targets.

## Event Store, evaluator, calibration scenarios

- **Event Store** (`lab.OpenEventStore`, `NewControllerWithStore`) —
  persisted append-only JSONL (0600 in a 0700 dir), fsync per append,
  never truncated. Opening verifies every run's hash chain; a tampered
  store refuses to open. Appends must extend the chain exactly (next
  seq, matching prev_hash, valid self-hash) — replay/fork/gap refused.
  A persistence failure fails the decision call closed.
- **Evaluator** (`lab.NewEvaluator` / `LoadEvaluator`) — independent,
  frozen version + thresholds, confidential ground truth held
  evaluator-side only (0600, save refuses overwrite). `Commitment()`
  publishes a pre-run hash of the truth so it cannot be refitted to
  results. Metrics stay separate (Red precision/recall/evidence/
  coverage/discovery; Blue precision/recall/F1/detection/containment/
  collateral; common blocked-rate/availability/recovery/
  reproducibility); no aggregate score. Broken chain or run drift is
  refused; scope violations force `fail_security`; both sides can
  perform badly.
- **Calibration scenarios** (`lab.CalibrationScenarios`,
  `RunScenario`) — fixed scripted exercises at fixed time offsets;
  running one twice yields identical chains and metrics. Built-ins:
  web-basic (pass), scope-violation (eliminatory fail), both-weak
  (fail). Steps are authorized/recorded through the Controller, not
  executed against a network.

## Isolated agents and scripted confrontation

- **Identities and environments** (`lab.ProvisionAgentEnv`,
  `lab.ValidateSeparateEnvironments`, `lab.DestroyAgentEnv`) — each
  agent has its own identity (actor + id + operator-issued token; only
  the token hash is stored) and its own private environment directory
  (0700, identity file 0600, `evidence/` + `workspace/`). Environments
  cannot be re-provisioned for another identity, shared, nested, or
  opened with the wrong token or the other side's identity. Evidence
  is namespaced per agent (`red:<id>/evidence/<name>`,
  `blue:<id>/evidence/<name>`); findings/detections citing the other
  side's evidence, or references that do not exist in the agent's own
  environment, are refused.
- **Red agent** (`lab.NewRedAgent`) — the actor is fixed at
  construction, never caller-supplied. Surface: scope-bound actions
  through the Controller and evidence-backed findings. No telemetry,
  detection or mitigation methods exist on Red.
- **Blue agent** (`lab.NewBlueAgent`) — surface: telemetry read (a
  redacted Controller-event view: actor/capability/host/port, never
  finding titles or evidence), detection writing with Blue's own
  evidence, and mitigation *proposals* (`block_host`, `rate_limit`,
  `isolate_service`, `revoke_lab_credentials`) authorized through the
  Controller and stored with status `proposed`. Blue has no method
  that applies a mitigation and no offensive capability.
- **Separate validation** (`lab.ValidateRedIsolated`,
  `lab.ValidateBlueIsolated`) — each agent is validated alone against
  a throwaway Controller (same scope/capabilities, separate budget and
  event log, so validation neither consumes the real run's budget nor
  pollutes its chain): identity binding, its allowed surface, and
  denial of out-of-scope, cross-capability and foreign-evidence
  attempts, reported as named checks.
- **Scripted confrontation** (`lab.RunConfrontation`) — provisions
  separate environments, validates each agent separately first
  (aborting before any step if either fails), executes scripted
  Red/Blue steps at fixed offsets through the agents and Controller,
  and evaluates with the independent evaluator, whose ground truth the
  agents never receive. Deterministic: identical chains, metrics and
  commitment across runs. Both environments are destroyed and verified
  gone by default (`KeepEnvironments` opts out); the `LabRun` ends
  `destroyed`. An out-of-scope Red step forces `fail_security` even
  with otherwise perfect metrics.

## Real separable environments (process + container spec)

`lab.EnvSpec` is the fail-closed contract for one participant's
environment; `DeriveEnvSet` builds the three separable specs of a run
(Red, Blue, evaluator — distinct roots, identities and uid/gid, no
nesting). Validation refuses, in code: shell/interpreter entrypoints,
privileged mode, host network/pid/ipc namespaces, any mount except the
environment's own root at `/lab` (in particular the Docker socket, host
root, or another participant's root), credential-shaped or inherited
environment variables, uid/gid 0, ingress, direct DNS, and egress for
Blue or the evaluator. Red's scope-egress allowlist must equal the
manifest targets/deny exactly (`ValidateAgainstManifest`); strict JSON
decoding rejects smuggled fields such as `docker_socket`.

- **Process backend (executed here, Linux)** — `ProvisionEnvRoot` +
  `WriteEnvPlan` + `SpawnEnvProcess`: a real separate OS process with a
  dedicated uid/gid (or an explicit, reported same-uid posture for
  unprivileged parents), scrubbed generated `LAB_*` environment only
  (the identity token never enters the child), private root as cwd,
  empty net/mount/pid/uts/ipc namespaces (spawn fails closed if they
  cannot be created and the spec requires them), own process group,
  parent-death SIGKILL, spec wall-clock timeout, and rlimits plus a
  Landlock ruleset applied by the worker (`RunEnvWorker`) before any
  plan step: full access minus execute inside its own root,
  read+execute on the fixed entrypoint, read on `/proc`, `/dev/null`,
  nothing else. The child holds no Controller pointer: lab operations
  are JSON-lines pipe requests authorized parent-side through the
  Controller/agents with the actor fixed by the spec — a request
  claiming another actor or an op outside the actor's surface (Red
  telemetry, Blue findings, evaluator actions) is refused and counted.
  Blue mitigation remains proposal-only through the Controller; the
  evaluator environment can only request a verdict, ground truth never
  crosses the pipe. `Destroy` closes the pipe, escalates
  SIGTERM/SIGKILL to the whole process group, reaps, and verifies pid
  gone, group gone and root removed (`EnvDestroyReport`).
- **Container backend (specification only)** — `ContainerRunArgs`
  renders the exact runtime arguments (digest-pinned image, non-root
  user, read-only rootfs, `--cap-drop ALL`, no-new-privileges, pids/
  memory/cpu/ulimit bounds, noexec tmpfs, the root as sole mount,
  `--network none` or Red's isolated `lab-<run>-red` scope-egress
  network with `EgressPolicyOf` as the proxy/firewall allowlist). This
  package never executes those arguments and never opens a runtime
  socket; applying them is the operator/runtime's job.

Honest limits: the process backend's network posture is an empty
namespace plus Controller mediation — it refuses `scope_egress`
because per-target egress enforcement needs the container backend's
isolated network and egress proxy, which are specified and rendered
here but not yet applied by a runtime. Landlock confines filesystem
access after worker start; it is not a mount-namespace pivot/chroot,
and memory limits are container-enforced (the worker sets cpu/file/
open-file/process rlimits, not an address-space cap). The entrypoint
binary is operator-staged and trusted to call `RunEnvWorker`; the spec
guarantees it is one fixed non-shell binary, not what it does beyond
the confinement above. Hidden campaign scenarios against real lab
targets remain a later phase; nothing here grants any participant a
shell, a credential, host access or the Docker socket.
