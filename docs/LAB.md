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

## Not yet wired

This is the contract + enforcement layer. Spawning isolated Red/Blue
environments, the append-only Event Store persistence, the evaluator
service and scenario calibration are later phases; nothing here grants
any participant a shell, a credential or network access by itself.
