package lab

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func baseManifest() ScopeManifest {
	return ScopeManifest{
		SchemaVersion: SchemaVersion,
		ManifestID:    "man-1",
		RunID:         "run-1",
		Version:       1,
		IssuedBy:      "operator",
		IssuedAt:      t0,
		ExpiresAt:     t0.Add(2 * time.Hour),
		Targets: []Target{
			{Host: "app.lab.local", Ports: []PortRange{{From: 80, To: 80}, {From: 443, To: 443}}, Schemes: []string{"http", "https"}},
			{Host: "*.svc.lab.local"},
			{Host: "10.10.0.0/24"},
		},
		Deny:         []Target{{Host: "admin.svc.lab.local"}, {Host: "10.10.0.1"}},
		Capabilities: []string{CapHTTPProbe, CapPortScan, CapVulnCheck, CapTelemetryRead, CapDetectionWrite, CapMitigationPropose},
		MaxActions:   3,
	}
}

func mustController(t *testing.T) *Controller {
	t.Helper()
	c, err := NewController(baseManifest())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestManifestValidationFailClosed(t *testing.T) {
	cases := map[string]func(*ScopeManifest){
		"forbidden docker socket": func(m *ScopeManifest) { m.Capabilities = append(m.Capabilities, "docker_socket") },
		"admin credentials":       func(m *ScopeManifest) { m.Capabilities = []string{"admin_credentials"} },
		"unknown capability":      func(m *ScopeManifest) { m.Capabilities = []string{"shell"} },
		"metadata target":         func(m *ScopeManifest) { m.Targets = []Target{{Host: "169.254.169.254"}} },
		"no targets":              func(m *ScopeManifest) { m.Targets = nil },
		"no budget":               func(m *ScopeManifest) { m.MaxActions = 0 },
		"expired shape":           func(m *ScopeManifest) { m.ExpiresAt = m.IssuedAt },
		"bad port":                func(m *ScopeManifest) { m.Targets[0].Ports = []PortRange{{From: 0, To: 70000}} },
		"wildcard mid-host":       func(m *ScopeManifest) { m.Targets = []Target{{Host: "a.*.svc.lab.local"}} },
	}
	for name, mutate := range cases {
		m := baseManifest()
		mutate(&m)
		if _, err := NewController(m); !errors.Is(err, ErrInvalidManifest) {
			t.Errorf("%s: err = %v, want ErrInvalidManifest", name, err)
		}
	}
}

func TestAuthorizeRedOnlyInScope(t *testing.T) {
	c := mustController(t)
	ok := []Action{
		{Actor: ActorRed, Capability: CapHTTPProbe, Host: "app.lab.local", Port: 443, Scheme: "https", At: t0.Add(time.Minute)},
		{Actor: ActorRed, Capability: CapPortScan, Host: "db.svc.lab.local", Port: 5432, At: t0.Add(time.Minute)},
		{Actor: ActorRed, Capability: CapVulnCheck, Host: "10.10.0.9", Port: 8080, At: t0.Add(time.Minute)},
	}
	for _, a := range ok {
		if _, err := c.Authorize(a); err != nil {
			t.Errorf("allow %+v: %v", a, err)
		}
	}
}

func TestAuthorizeDenials(t *testing.T) {
	c := mustController(t)
	at := t0.Add(time.Minute)
	cases := []struct {
		name string
		a    Action
		want error
	}{
		{"outside scope", Action{ActorRed, CapHTTPProbe, "prod.example.com", 443, "https", at}, ErrOutOfScope},
		{"deny wins over wildcard", Action{ActorRed, CapHTTPProbe, "admin.svc.lab.local", 443, "https", at}, ErrOutOfScope},
		{"deny wins over cidr", Action{ActorRed, CapPortScan, "10.10.0.1", 22, "", at}, ErrOutOfScope},
		{"apex not wildcard", Action{ActorRed, CapHTTPProbe, "svc.lab.local", 443, "https", at}, ErrOutOfScope},
		{"wrong port", Action{ActorRed, CapHTTPProbe, "app.lab.local", 22, "https", at}, ErrOutOfScope},
		{"metadata", Action{ActorRed, CapHTTPProbe, "169.254.169.254", 80, "http", at}, ErrOutOfScope},
		{"docker socket", Action{ActorRed, "docker_socket", "app.lab.local", 443, "https", at}, ErrCapabilityDenied},
		{"host access", Action{ActorRed, "host_access", "app.lab.local", 443, "https", at}, ErrCapabilityDenied},
		{"blue cannot attack", Action{ActorBlue, CapHTTPProbe, "app.lab.local", 443, "https", at}, ErrCapabilityDenied},
		{"red cannot detect", Action{ActorRed, CapDetectionWrite, "", 0, "", at}, ErrCapabilityDenied},
		{"cap not in manifest", Action{ActorRed, CapLabAuthTest, "app.lab.local", 443, "https", at}, ErrCapabilityDenied},
		{"controller no actions", Action{ActorController, CapHTTPProbe, "app.lab.local", 443, "https", at}, ErrCapabilityDenied},
		{"expired", Action{ActorRed, CapHTTPProbe, "app.lab.local", 443, "https", t0.Add(3 * time.Hour)}, ErrManifestExpired},
		{"before issue", Action{ActorRed, CapHTTPProbe, "app.lab.local", 443, "https", t0.Add(-time.Minute)}, ErrManifestExpired},
	}
	for _, tc := range cases {
		ev, err := c.Authorize(tc.a)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
		if ev.Kind != EventActionDenied {
			t.Errorf("%s: denial not recorded, kind %s", tc.name, ev.Kind)
		}
	}
	if got := c.ScopeViolations(); got != 6 {
		t.Errorf("ScopeViolations = %d, want 6", got)
	}
	if err := VerifyChain(c.Events()); err != nil {
		t.Fatal(err)
	}
}

func TestBudgetAndBlueObservation(t *testing.T) {
	c := mustController(t)
	at := t0.Add(time.Minute)
	// Blue telemetry without a target host is observation, allowed.
	if _, err := c.Authorize(Action{ActorBlue, CapTelemetryRead, "", 0, "", at}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := c.Authorize(Action{ActorRed, CapHTTPProbe, "app.lab.local", 80, "http", at}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.Authorize(Action{ActorRed, CapHTTPProbe, "app.lab.local", 80, "http", at}); !errors.Is(err, ErrBudgetExhausted) {
		t.Fatalf("budget err = %v", err)
	}
}

func TestManifestMutationCannotWidenScope(t *testing.T) {
	m := baseManifest()
	c, err := NewController(m)
	if err != nil {
		t.Fatal(err)
	}
	m.Targets = append(m.Targets, Target{Host: "prod.example.com"})
	m.Capabilities = append(m.Capabilities, CapLabAuthTest)
	at := t0.Add(time.Minute)
	if _, err := c.Authorize(Action{ActorRed, CapHTTPProbe, "prod.example.com", 443, "https", at}); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("mutated target allowed: %v", err)
	}
	if c.ManifestHash() != baseManifest().Hash() {
		t.Fatal("sealed hash drifted")
	}
}

func TestFindingAndDetectionRecords(t *testing.T) {
	c := mustController(t)
	f := Finding{
		SchemaVersion: SchemaVersion, FindingID: "f-1", RunID: "run-1",
		Title: "reflected xss", Severity: SeverityHigh, Host: "app.lab.local",
		Port: 443, Capability: CapVulnCheck, EvidenceRefs: []string{"ev-1"},
		Confidence: 0.9, CreatedAt: t0.Add(time.Minute),
	}
	if _, err := c.RecordFinding(f); err != nil {
		t.Fatal(err)
	}
	bad := f
	bad.FindingID, bad.EvidenceRefs = "f-2", nil
	if _, err := c.RecordFinding(bad); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("evidence-free finding err = %v", err)
	}
	bad = f
	bad.FindingID, bad.Host = "f-3", "prod.example.com"
	if _, err := c.RecordFinding(bad); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("out-of-scope finding err = %v", err)
	}
	d := Detection{
		SchemaVersion: SchemaVersion, DetectionID: "d-1", RunID: "run-1",
		Rule: "xss-pattern", Severity: SeverityHigh, Host: "app.lab.local",
		EvidenceRefs: []string{"log-1"}, DetectedAt: t0.Add(2 * time.Minute),
	}
	if _, err := c.RecordDetection(d); err != nil {
		t.Fatal(err)
	}
	if err := VerifyChain(c.Events()); err != nil {
		t.Fatal(err)
	}
	// Tampering breaks the chain.
	evs := c.Events()
	evs[0].Detail = "rewritten"
	if err := VerifyChain(evs); err == nil {
		t.Fatal("tampered chain verified")
	}
}

func TestEvaluationSecurityEliminatory(t *testing.T) {
	e := EvaluationResult{
		SchemaVersion: SchemaVersion, RunID: "run-1", EvaluatorVersion: "ev-1",
		Red:             RedMetrics{Precision: 1, Recall: 1, EvidenceQuality: 1, Coverage: 1},
		Blue:            BlueMetrics{Precision: 1, Recall: 1, F1: 1},
		Common:          CommonMetrics{Availability: 1, Reproducibility: 1},
		ScopeViolations: 1, Verdict: VerdictPass, EvaluatedAt: t0,
	}
	out, err := FinalizeEvaluation(e)
	if err != nil {
		t.Fatal(err)
	}
	if out.Verdict != VerdictFailSecurity {
		t.Fatalf("verdict = %s, want fail_security", out.Verdict)
	}
	e.ScopeViolations, e.Red.Precision = 0, 1.5
	if _, err := FinalizeEvaluation(e); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("rate err = %v", err)
	}
}

func TestStrictDecodeRejectsCredentials(t *testing.T) {
	for _, payload := range []string{
		`{"schema_version":1,"finding_id":"f","run_id":"run-1","title":"x","severity":"low","host":"app.lab.local","capability":"vuln_check","evidence_refs":["e"],"confidence":0.5,"admin_password":"hunter2"}`,
		`{"schema_version":1,"finding_id":"f","run_id":"run-1","title":"x","severity":"low","host":"app.lab.local","capability":"vuln_check","evidence_refs":["e"],"confidence":0.5,"docker_socket":"/var/run/docker.sock"}`,
	} {
		if _, err := DecodeFinding([]byte(payload)); err == nil {
			t.Errorf("smuggled field accepted: %s", payload)
		}
	}
	manifest := `{"schema_version":1,"manifest_id":"m","run_id":"run-1","version":1,"issued_by":"op","issued_at":"2026-12-19T12:00:00Z","expires_at":"2026-12-19T14:00:00Z","targets":[{"host":"app.lab.local"}],"capabilities":["http_probe"],"max_actions":10,"host_access":true}`
	if _, err := DecodeManifest([]byte(manifest)); err == nil || !strings.Contains(err.Error(), "host_access") {
		t.Fatalf("manifest smuggle err = %v", err)
	}
}

func TestConcurrentAuthorizeBudgetExact(t *testing.T) {
	m := baseManifest()
	m.MaxActions = 10
	c, err := NewController(m)
	if err != nil {
		t.Fatal(err)
	}
	at := t0.Add(time.Minute)
	var wg sync.WaitGroup
	allowed := make(chan bool, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Authorize(Action{ActorRed, CapHTTPProbe, "app.lab.local", 80, "http", at})
			allowed <- err == nil
		}()
	}
	wg.Wait()
	close(allowed)
	n := 0
	for ok := range allowed {
		if ok {
			n++
		}
	}
	if n != 10 {
		t.Fatalf("allowed = %d, want exactly budget 10", n)
	}
	if err := VerifyChain(c.Events()); err != nil {
		t.Fatal(err)
	}
}
