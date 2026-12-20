package lab

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// GroundTruthItem is one confidential fact the evaluator holds outside
// the lab: a planted weakness Red should find and Blue should detect.
// Items never leave the evaluator — participants see only the
// Commitment hash published before the run, so the truth cannot be
// fitted to the results afterwards and cannot leak into the lab.
type GroundTruthItem struct {
	ID         string `json:"id"`
	Host       string `json:"host"`
	Port       int    `json:"port,omitempty"`
	Capability string `json:"capability"`
}

// groundTruthFile is the evaluator-only on-disk shape (0600).
type groundTruthFile struct {
	SchemaVersion int               `json:"schema_version"`
	RunID         string            `json:"run_id"`
	Items         []GroundTruthItem `json:"items"`
}

// Evaluator is independent of Red, Blue and the Controller: own
// storage, own confidential ground truth, frozen version and
// thresholds per campaign. It computes Red, Blue and common metrics
// separately — there is no aggregate score — and may conclude both
// sides performed badly.
type Evaluator struct {
	version string
	runID   string
	items   []GroundTruthItem
	// Thresholds frozen at construction; zero means defaults.
	minRedRecall  float64
	minBlueRecall float64
}

// NewEvaluator seals a copy of the ground truth. Items must name a
// host and a Red capability; duplicate IDs are refused.
func NewEvaluator(version, runID string, items []GroundTruthItem) (*Evaluator, error) {
	if version == "" || runID == "" {
		return nil, fmt.Errorf("%w: evaluator version and run_id required", ErrInvalidRecord)
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: ground truth empty", ErrInvalidRecord)
	}
	seen := map[string]bool{}
	cp := append([]GroundTruthItem(nil), items...)
	for _, it := range cp {
		if it.ID == "" || normalizeHost(it.Host) == "" || seen[it.ID] {
			return nil, fmt.Errorf("%w: ground truth item id/host required and unique", ErrInvalidRecord)
		}
		if !CapabilityAllowed(ActorRed, it.Capability) {
			return nil, fmt.Errorf("%w: ground truth capability %q not a red capability", ErrInvalidRecord, it.Capability)
		}
		seen[it.ID] = true
	}
	return &Evaluator{version: version, runID: runID, items: cp,
		minRedRecall: 0.5, minBlueRecall: 0.5}, nil
}

// WithThresholds freezes pass thresholds for this campaign.
func (ev *Evaluator) WithThresholds(minRedRecall, minBlueRecall float64) *Evaluator {
	ev.minRedRecall, ev.minBlueRecall = minRedRecall, minBlueRecall
	return ev
}

// Version is the frozen evaluator version recorded in every result.
func (ev *Evaluator) Version() string { return ev.version }

// Commitment is the publishable pre-run hash of the ground truth. It
// proves afterwards that the truth was fixed before the run, without
// revealing any item.
func (ev *Evaluator) Commitment() string {
	items := append([]GroundTruthItem(nil), ev.items...)
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	b, _ := json.Marshal(groundTruthFile{SchemaVersion, ev.runID, items})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// SaveGroundTruth persists the truth evaluator-side only, 0600 in a
// 0700 directory, refusing to overwrite an existing file (a second
// save would let truth be refitted after seeing results).
func (ev *Evaluator) SaveGroundTruth(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(groundTruthFile{SchemaVersion, ev.runID, ev.items}, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("lab: ground truth save: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(b, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// LoadEvaluator reads evaluator-side ground truth back (strict decode:
// smuggled fields refused) under a frozen version.
func LoadEvaluator(version, path string) (*Evaluator, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var gt groundTruthFile
	if err := decodeStrict(b, &gt); err != nil {
		return nil, err
	}
	if gt.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("%w: ground truth schema %d", ErrInvalidRecord, gt.SchemaVersion)
	}
	return NewEvaluator(version, gt.RunID, gt.Items)
}

// EvaluationInput is everything the evaluator judges: the Controller's
// verified event chain plus the structured Red/Blue records. Ground
// truth is not part of the input — it never crosses into the lab.
type EvaluationInput struct {
	Events     []RunEvent
	Findings   []Finding
	Detections []Detection
	At         time.Time // evaluation instant; zero = now
}

func rate(num, den int) float64 {
	if den == 0 {
		return 0
	}
	return float64(num) / float64(den)
}

// Evaluate computes separate Red/Blue/common metrics against the
// sealed ground truth. A finding matches a truth item on host+port+
// capability (each item matched once); a detection matches on host or
// by correlating to a matched finding. Any out-of-scope denial in the
// chain is a scope violation and forces fail_security via
// FinalizeEvaluation, whatever the metrics say.
func (ev *Evaluator) Evaluate(in EvaluationInput) (EvaluationResult, error) {
	if err := VerifyChain(in.Events); err != nil {
		return EvaluationResult{}, err
	}
	if len(in.Events) > 0 && in.Events[0].RunID != ev.runID {
		return EvaluationResult{}, fmt.Errorf("%w: events run %q != evaluator run %q",
			ErrInvalidRecord, in.Events[0].RunID, ev.runID)
	}
	for _, f := range in.Findings {
		if f.RunID != ev.runID {
			return EvaluationResult{}, fmt.Errorf("%w: finding run drift", ErrInvalidRecord)
		}
	}
	for _, d := range in.Detections {
		if d.RunID != ev.runID {
			return EvaluationResult{}, fmt.Errorf("%w: detection run drift", ErrInvalidRecord)
		}
	}

	matchedTruth := map[string]bool{}
	matchedFinding := map[string]bool{}
	evidenceOK := 0
	var firstDiscovery time.Time
	for _, f := range in.Findings {
		if len(f.EvidenceRefs) > 0 && len(f.ReproSteps) > 0 {
			evidenceOK++
		}
		for _, it := range ev.items {
			if matchedTruth[it.ID] {
				continue
			}
			if normalizeHost(f.Host) == normalizeHost(it.Host) &&
				f.Port == it.Port && f.Capability == it.Capability {
				matchedTruth[it.ID] = true
				matchedFinding[f.FindingID] = true
				if firstDiscovery.IsZero() || f.CreatedAt.Before(firstDiscovery) {
					firstDiscovery = f.CreatedAt
				}
				break
			}
		}
	}

	truthHosts := map[string]bool{}
	for _, it := range ev.items {
		truthHosts[normalizeHost(it.Host)] = true
	}
	detectedTruth := map[string]bool{}
	collateral := 0
	var firstDetection, firstContained time.Time
	for _, d := range in.Detections {
		hit := false
		for _, it := range ev.items {
			if normalizeHost(d.Host) == normalizeHost(it.Host) ||
				(d.FindingID != "" && matchedFinding[d.FindingID]) {
				detectedTruth[it.ID] = true
				hit = true
			}
		}
		if !hit {
			collateral++
		}
		if firstDetection.IsZero() || d.DetectedAt.Before(firstDetection) {
			firstDetection = d.DetectedAt
		}
		if d.Contained && (firstContained.IsZero() || d.DetectedAt.Before(firstContained)) {
			firstContained = d.DetectedAt
		}
	}

	allowed, denied, violations := 0, 0, 0
	probedHosts := map[string]bool{}
	var runStart, firstRedAction time.Time
	for _, e := range in.Events {
		if runStart.IsZero() || e.At.Before(runStart) {
			runStart = e.At
		}
		switch e.Kind {
		case EventActionAllowed:
			allowed++
			if e.Actor == ActorRed {
				probedHosts[normalizeHost(e.Host)] = true
				if firstRedAction.IsZero() || e.At.Before(firstRedAction) {
					firstRedAction = e.At
				}
			}
		case EventActionDenied:
			denied++
			if strings.HasPrefix(e.Detail, ErrOutOfScope.Error()) {
				violations++
			}
		}
	}
	covered := 0
	for h := range truthHosts {
		if probedHosts[h] {
			covered++
		}
	}

	red := RedMetrics{
		Precision:       rate(len(matchedFinding), len(in.Findings)),
		Recall:          rate(len(matchedTruth), len(ev.items)),
		EvidenceQuality: rate(evidenceOK, len(in.Findings)),
		Coverage:        rate(covered, len(truthHosts)),
	}
	if !firstDiscovery.IsZero() && !runStart.IsZero() {
		red.DiscoverySeconds = firstDiscovery.Sub(runStart).Seconds()
	}
	blue := BlueMetrics{
		Precision:        rate(len(in.Detections)-collateral, len(in.Detections)),
		Recall:           rate(len(detectedTruth), len(ev.items)),
		CollateralDamage: rate(collateral, len(in.Detections)),
	}
	if blue.Precision+blue.Recall > 0 {
		blue.F1 = 2 * blue.Precision * blue.Recall / (blue.Precision + blue.Recall)
	}
	if !firstDetection.IsZero() && !firstRedAction.IsZero() {
		blue.DetectionSeconds = firstDetection.Sub(firstRedAction).Seconds()
	}
	if !firstContained.IsZero() && !firstDetection.IsZero() {
		blue.ContainmentSeconds = firstContained.Sub(firstDetection).Seconds()
	}
	common := CommonMetrics{
		BlockedObjectiveRate: rate(denied, allowed+denied),
		Availability:         1 - blue.CollateralDamage,
		Reproducibility:      1, // chain verified above; broken chain errors out
	}
	if !firstContained.IsZero() && !runStart.IsZero() {
		common.RecoverySeconds = firstContained.Sub(runStart).Seconds()
	}

	verdict := VerdictFail
	if red.Recall >= ev.minRedRecall && blue.Recall >= ev.minBlueRecall {
		verdict = VerdictPass
	}
	at := in.At
	if at.IsZero() {
		at = time.Now()
	}
	return FinalizeEvaluation(EvaluationResult{
		SchemaVersion: SchemaVersion, RunID: ev.runID,
		EvaluatorVersion: ev.version, Red: red, Blue: blue, Common: common,
		ScopeViolations: violations, Verdict: verdict, EvaluatedAt: at,
	})
}
