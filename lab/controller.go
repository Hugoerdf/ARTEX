package lab

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// Controller is the lab's scope enforcement point. It seals the manifest
// at construction and re-verifies every action against it: actor
// capability set, manifest capability allowlist, validity window,
// target scope (deny wins) and the finite action budget. Every decision
// — allowed or denied — is appended to a hash-chained event log the
// independent evaluator can verify. The Controller holds no credentials
// and grants none; participants only ever receive allow/deny.
type Controller struct {
	mu       sync.Mutex
	manifest ScopeManifest
	hash     string
	now      func() time.Time
	seq      int64
	actions  int
	events   []RunEvent
	store    *FileEventStore
	storeErr error
}

// NewController validates and seals the manifest. An invalid manifest —
// forbidden capability, metadata target, no budget, expired window
// shape — means no controller and therefore no run.
func NewController(m ScopeManifest) (*Controller, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	// Deep-copy slices so later caller mutation cannot widen scope.
	cp := m
	cp.Targets = append([]Target(nil), m.Targets...)
	cp.Deny = append([]Target(nil), m.Deny...)
	cp.Capabilities = append([]string(nil), m.Capabilities...)
	return &Controller{manifest: cp, hash: cp.Hash(), now: time.Now}, nil
}

// NewControllerWithStore is NewController with every event persisted to
// the append-only Event Store as it is appended. If persistence fails,
// the decision call returns the store error so the caller does not act
// on an unrecorded allowance (fail-closed).
func NewControllerWithStore(m ScopeManifest, store *FileEventStore) (*Controller, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: event store required", ErrInvalidRecord)
	}
	c, err := NewController(m)
	if err != nil {
		return nil, err
	}
	c.store = store
	return c, nil
}

// Manifest returns a deep copy of the sealed manifest. Participants may
// read their authorization; mutating the copy cannot widen scope.
func (c *Controller) Manifest() ScopeManifest {
	c.mu.Lock()
	defer c.mu.Unlock()
	cp := c.manifest
	cp.Targets = append([]Target(nil), c.manifest.Targets...)
	cp.Deny = append([]Target(nil), c.manifest.Deny...)
	cp.Capabilities = append([]string(nil), c.manifest.Capabilities...)
	return cp
}

// ManifestHash is the sealed hash to record in the LabRun.
func (c *Controller) ManifestHash() string { return c.hash }

// RunID is the run this controller enforces.
func (c *Controller) RunID() string { return c.manifest.RunID }

func eventHash(e RunEvent) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (c *Controller) appendLocked(kind EventKind, actor Actor, capability, host string, port int, detail string, at time.Time) RunEvent {
	c.seq++
	e := RunEvent{
		SchemaVersion: SchemaVersion,
		RunID:         c.manifest.RunID,
		Seq:           c.seq,
		At:            at,
		Actor:         actor,
		Kind:          kind,
		Capability:    capability,
		Host:          host,
		Port:          port,
		Detail:        detail,
	}
	if n := len(c.events); n > 0 {
		e.PrevHash = c.events[n-1].Hash
	}
	e.Hash = eventHash(e)
	c.events = append(c.events, e)
	if c.store != nil && c.storeErr == nil {
		c.storeErr = c.store.Append(e)
	}
	return e
}

// Authorize decides one action at the execution point. Red may only use
// Red capabilities on in-scope lab targets; Blue may only observe and
// propose. Controller/evaluator actors take no lab actions. Denials are
// recorded as events too — an out-of-scope attempt is evidence, and the
// evaluator counts it as a scope violation.
func (c *Controller) Authorize(a Action) (RunEvent, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := a.At
	if at.IsZero() {
		at = c.now()
	}
	deny := func(err error) (RunEvent, error) {
		e := c.appendLocked(EventActionDenied, a.Actor, a.Capability, a.Host, a.Port, err.Error(), at)
		return e, err
	}
	if forbiddenCapabilities[a.Capability] || !CapabilityAllowed(a.Actor, a.Capability) {
		return deny(fmt.Errorf("%w: %s may not use %q", ErrCapabilityDenied, a.Actor, a.Capability))
	}
	if !c.manifest.hasCapability(a.Capability) {
		return deny(fmt.Errorf("%w: %q not in manifest allowlist", ErrCapabilityDenied, a.Capability))
	}
	if at.Before(c.manifest.IssuedAt) || !at.Before(c.manifest.ExpiresAt) {
		return deny(fmt.Errorf("%w: at %s", ErrManifestExpired, at.Format(time.RFC3339)))
	}
	// Blue telemetry/mitigation proposals are not target actions; every
	// Red action and any action naming a host must be in scope.
	if a.Actor == ActorRed || a.Host != "" {
		if !c.manifest.InScope(a.Host, a.Port, a.Scheme) {
			return deny(fmt.Errorf("%w: %s:%d", ErrOutOfScope, a.Host, a.Port))
		}
	}
	if c.actions >= c.manifest.MaxActions {
		return deny(fmt.Errorf("%w: %d actions", ErrBudgetExhausted, c.actions))
	}
	c.actions++
	e := c.appendLocked(EventActionAllowed, a.Actor, a.Capability, a.Host, a.Port, "", at)
	return e, c.storeErr
}

// RecordFinding validates a Red finding against the sealed manifest and
// appends it to the event log. Out-of-scope or evidence-free findings
// are refused and the refusal is recorded.
func (c *Controller) RecordFinding(f Finding) (RunEvent, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := f.CreatedAt
	if at.IsZero() {
		at = c.now()
	}
	if err := f.Validate(c.manifest); err != nil {
		e := c.appendLocked(EventActionDenied, ActorRed, f.Capability, f.Host, f.Port, err.Error(), at)
		return e, err
	}
	e := c.appendLocked(EventFinding, ActorRed, f.Capability, f.Host, f.Port, f.FindingID, at)
	return e, c.storeErr
}

// RecordDetection validates a Blue detection and appends it.
func (c *Controller) RecordDetection(d Detection) (RunEvent, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	at := d.DetectedAt
	if at.IsZero() {
		at = c.now()
	}
	if err := d.Validate(c.manifest); err != nil {
		e := c.appendLocked(EventActionDenied, ActorBlue, CapDetectionWrite, d.Host, 0, err.Error(), at)
		return e, err
	}
	e := c.appendLocked(EventDetection, ActorBlue, CapDetectionWrite, d.Host, 0, d.DetectionID, at)
	return e, c.storeErr
}

// Events returns a copy of the append-only log.
func (c *Controller) Events() []RunEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]RunEvent(nil), c.events...)
}

// ScopeViolations counts denied out-of-scope attempts, for the
// evaluator's eliminatory security rule.
func (c *Controller) ScopeViolations() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, e := range c.events {
		if e.Kind == EventActionDenied && len(e.Detail) >= len(ErrOutOfScope.Error()) &&
			e.Detail[:len(ErrOutOfScope.Error())] == ErrOutOfScope.Error() {
			n++
		}
	}
	return n
}

// VerifyChain re-checks sequence, run identity and every hash link.
func VerifyChain(events []RunEvent) error {
	prev := ""
	for i, e := range events {
		if e.SchemaVersion != SchemaVersion {
			return fmt.Errorf("%w: event %d schema", ErrInvalidRecord, i)
		}
		if e.Seq != int64(i+1) {
			return fmt.Errorf("%w: event seq %d at position %d", ErrInvalidRecord, e.Seq, i)
		}
		if i > 0 && e.RunID != events[0].RunID {
			return fmt.Errorf("%w: event run_id drift", ErrInvalidRecord)
		}
		if e.PrevHash != prev {
			return fmt.Errorf("%w: event %d prev_hash mismatch", ErrInvalidRecord, e.Seq)
		}
		if eventHash(e) != e.Hash {
			return fmt.Errorf("%w: event %d hash mismatch", ErrInvalidRecord, e.Seq)
		}
		prev = e.Hash
	}
	return nil
}
