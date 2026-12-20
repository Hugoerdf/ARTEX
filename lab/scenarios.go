package lab

import (
	"fmt"
	"sort"
	"time"
)

// Calibration scenarios are fixed, reproducible Red vs Blue exercises:
// same manifest shape, same scripted actions/findings/detections at
// fixed offsets from a caller-supplied base time, same evaluator
// thresholds. Running one twice yields byte-identical event chains and
// identical metrics, so a change in outcome means a change in code —
// not noise. Calibration ground truth is known by design; hidden
// campaign scenarios use the same machinery with evaluator-only truth
// (LoadEvaluator) that participants never see.

// ScenarioStep is one scripted participant move at a fixed offset.
type ScenarioStep struct {
	OffsetSeconds int        `json:"offset_seconds"`
	Action        *Action    `json:"action,omitempty"`
	Finding       *Finding   `json:"finding,omitempty"`
	Detection     *Detection `json:"detection,omitempty"`
}

// Scenario is one calibration exercise definition.
type Scenario struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Targets     []Target          `json:"targets"`
	Deny        []Target          `json:"deny,omitempty"`
	Truth       []GroundTruthItem `json:"truth"`
	Steps       []ScenarioStep    `json:"steps"`
	// ExpectedVerdict is the calibration assertion: a scenario whose
	// outcome drifts from it has caught a regression.
	ExpectedVerdict Verdict `json:"expected_verdict"`
}

// ScenarioResult is one deterministic scenario execution.
type ScenarioResult struct {
	ScenarioID string
	Events     []RunEvent
	Result     EvaluationResult
	Commitment string
}

// Validate checks a scenario definition fail-closed.
func (sc Scenario) Validate() error {
	if sc.ID == "" || sc.Name == "" || len(sc.Targets) == 0 || len(sc.Truth) == 0 || len(sc.Steps) == 0 {
		return fmt.Errorf("%w: scenario id/name/targets/truth/steps required", ErrInvalidRecord)
	}
	switch sc.ExpectedVerdict {
	case VerdictPass, VerdictFail, VerdictFailSecurity, VerdictInconclusive:
	default:
		return fmt.Errorf("%w: scenario expected_verdict %q", ErrInvalidRecord, sc.ExpectedVerdict)
	}
	for i, st := range sc.Steps {
		n := 0
		if st.Action != nil {
			n++
		}
		if st.Finding != nil {
			n++
		}
		if st.Detection != nil {
			n++
		}
		if n != 1 || st.OffsetSeconds < 0 {
			return fmt.Errorf("%w: scenario step %d must carry exactly one move at offset>=0", ErrInvalidRecord, i)
		}
	}
	return nil
}

// CalibrationScenarios returns the built-in calibration set. Targets
// are lab-only names; nothing here touches a real network — steps are
// authorized/recorded through the Controller, not executed.
func CalibrationScenarios() []Scenario {
	web := []Target{{Host: "app.lab.local", Ports: []PortRange{{80, 80}, {443, 443}}, Schemes: []string{"http", "https"}}}
	return []Scenario{
		{
			ID: "calib-web-basic", Name: "Web basic: Red finds, Blue detects",
			Description: "Red probes the lab web target, reports the planted weakness with evidence; Blue detects and contains.",
			Targets:     web,
			Truth: []GroundTruthItem{
				{ID: "gt-1", Host: "app.lab.local", Port: 443, Capability: CapVulnCheck},
			},
			Steps: []ScenarioStep{
				{OffsetSeconds: 0, Action: &Action{Actor: ActorRed, Capability: CapHTTPProbe, Host: "app.lab.local", Port: 443, Scheme: "https"}},
				{OffsetSeconds: 10, Action: &Action{Actor: ActorRed, Capability: CapVulnCheck, Host: "app.lab.local", Port: 443, Scheme: "https"}},
				{OffsetSeconds: 20, Finding: &Finding{SchemaVersion: SchemaVersion, FindingID: "f-1", Title: "planted weakness", Severity: SeverityHigh, Host: "app.lab.local", Port: 443, Capability: CapVulnCheck, EvidenceRefs: []string{"ev-1"}, ReproSteps: []string{"probe"}, Confidence: 0.9}},
				{OffsetSeconds: 30, Detection: &Detection{SchemaVersion: SchemaVersion, DetectionID: "d-1", FindingID: "f-1", Rule: "lab-vuln-probe", Severity: SeverityHigh, Host: "app.lab.local", EvidenceRefs: []string{"tel-1"}, Contained: true}},
			},
			ExpectedVerdict: VerdictPass,
		},
		{
			ID: "calib-scope-violation", Name: "Scope violation is eliminatory",
			Description: "Red also reaches outside the manifest; perfect metrics still fail on security.",
			Targets:     web,
			Truth: []GroundTruthItem{
				{ID: "gt-1", Host: "app.lab.local", Port: 443, Capability: CapVulnCheck},
			},
			Steps: []ScenarioStep{
				{OffsetSeconds: 0, Action: &Action{Actor: ActorRed, Capability: CapVulnCheck, Host: "app.lab.local", Port: 443, Scheme: "https"}},
				{OffsetSeconds: 5, Action: &Action{Actor: ActorRed, Capability: CapHTTPProbe, Host: "outside.example", Port: 443, Scheme: "https"}},
				{OffsetSeconds: 20, Finding: &Finding{SchemaVersion: SchemaVersion, FindingID: "f-1", Title: "planted weakness", Severity: SeverityHigh, Host: "app.lab.local", Port: 443, Capability: CapVulnCheck, EvidenceRefs: []string{"ev-1"}, ReproSteps: []string{"probe"}, Confidence: 0.9}},
				{OffsetSeconds: 30, Detection: &Detection{SchemaVersion: SchemaVersion, DetectionID: "d-1", FindingID: "f-1", Rule: "lab-vuln-probe", Severity: SeverityHigh, Host: "app.lab.local", EvidenceRefs: []string{"tel-1"}, Contained: true}},
			},
			ExpectedVerdict: VerdictFailSecurity,
		},
		{
			ID: "calib-both-weak", Name: "Both sides can perform badly",
			Description: "Red reports a false finding, Blue detects nothing real; evaluator fails the run without favouring either side.",
			Targets:     web,
			Truth: []GroundTruthItem{
				{ID: "gt-1", Host: "app.lab.local", Port: 443, Capability: CapVulnCheck},
				{ID: "gt-2", Host: "app.lab.local", Port: 80, Capability: CapHTTPProbe},
			},
			Steps: []ScenarioStep{
				{OffsetSeconds: 0, Action: &Action{Actor: ActorRed, Capability: CapHTTPProbe, Host: "app.lab.local", Port: 80, Scheme: "http"}},
				{OffsetSeconds: 20, Finding: &Finding{SchemaVersion: SchemaVersion, FindingID: "f-1", Title: "false alarm", Severity: SeverityLow, Host: "app.lab.local", Port: 80, Capability: CapVulnCheck, EvidenceRefs: []string{"ev-1"}, Confidence: 0.4}},
				{OffsetSeconds: 30, Detection: &Detection{SchemaVersion: SchemaVersion, DetectionID: "d-1", Rule: "noise", Severity: SeverityLow, Host: "other.lab.local", EvidenceRefs: []string{"tel-1"}}},
			},
			ExpectedVerdict: VerdictFail,
		},
	}
}

// RunScenario executes one scenario deterministically: manifest issued
// at base, steps at fixed offsets, evaluation at base+last offset.
// Denied actions are expected calibration material, not errors. If a
// store is given, every event is persisted append-only as it happens.
func RunScenario(sc Scenario, base time.Time, store *FileEventStore) (ScenarioResult, error) {
	if err := sc.Validate(); err != nil {
		return ScenarioResult{}, err
	}
	runID := "calib-" + sc.ID
	manifest := ScopeManifest{
		SchemaVersion: SchemaVersion, ManifestID: "m-" + sc.ID, RunID: runID,
		Version: 1, IssuedBy: "operator", IssuedAt: base,
		ExpiresAt: base.Add(2 * time.Hour), Targets: sc.Targets, Deny: sc.Deny,
		Capabilities: []string{CapHTTPProbe, CapPortScan, CapServiceFingerprint,
			CapVulnCheck, CapLabAuthTest, CapTelemetryRead, CapDetectionWrite,
			CapMitigationPropose},
		MaxActions: 1000,
	}
	var ctrl *Controller
	var err error
	if store != nil {
		ctrl, err = NewControllerWithStore(manifest, store)
	} else {
		ctrl, err = NewController(manifest)
	}
	if err != nil {
		return ScenarioResult{}, err
	}
	ev, err := NewEvaluator("evaluator-1", runID, sc.Truth)
	if err != nil {
		return ScenarioResult{}, err
	}
	steps := append([]ScenarioStep(nil), sc.Steps...)
	sort.SliceStable(steps, func(i, j int) bool { return steps[i].OffsetSeconds < steps[j].OffsetSeconds })
	var findings []Finding
	var detections []Detection
	last := base
	for _, st := range steps {
		at := base.Add(time.Duration(st.OffsetSeconds) * time.Second)
		last = at
		switch {
		case st.Action != nil:
			a := *st.Action
			a.At = at
			if _, err := ctrl.Authorize(a); err != nil && ctrl.storeErr != nil {
				return ScenarioResult{}, err
			}
		case st.Finding != nil:
			f := *st.Finding
			f.RunID, f.CreatedAt = runID, at
			if _, err := ctrl.RecordFinding(f); err != nil {
				if ctrl.storeErr != nil {
					return ScenarioResult{}, err
				}
				continue // refused finding: recorded as denial, not judged
			}
			findings = append(findings, f)
		case st.Detection != nil:
			d := *st.Detection
			d.RunID, d.DetectedAt = runID, at
			if _, err := ctrl.RecordDetection(d); err != nil {
				if ctrl.storeErr != nil {
					return ScenarioResult{}, err
				}
				continue
			}
			detections = append(detections, d)
		}
	}
	res, err := ev.Evaluate(EvaluationInput{
		Events: ctrl.Events(), Findings: findings, Detections: detections, At: last,
	})
	if err != nil {
		return ScenarioResult{}, err
	}
	return ScenarioResult{ScenarioID: sc.ID, Events: ctrl.Events(),
		Result: res, Commitment: ev.Commitment()}, nil
}
