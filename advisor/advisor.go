// Package advisor implements the Muse Advisor "Option B" consultive
// interface: a superior specialized intelligence may REVIEW a plan and
// recommend, but it never executes, never holds shell or permissions, and
// can only TIGHTEN constraints — never widen scope or weaken policy.
//
// The Core remains the authority: every response passes through Sanitize,
// which drops anything that would widen the authorized objective/scope
// (allow-constraints, evidence the Core did not supply, executable fields
// are rejected at decode time). The advisor is optional and vendor
// independent: any model reachable by API key (generic HTTP JSON) or by
// the reply-by-link mode (request published, answer returned through a
// link channel) can sit behind the Advisor interface, and the Core works
// unchanged with no advisor configured.
package advisor

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// SchemaVersion is the wire version of ReviewRequest/ReviewResponse.
const SchemaVersion = 1

// Kind classifies a review. KindHighRisk requires a successful review:
// when no advisor answers, the caller must suspend the operation instead
// of proceeding unreviewed.
type Kind string

const (
	KindPlan     Kind = "plan"
	KindHighRisk Kind = "high_risk"
)

// Constraint mirrors the Core's operation constraints. The advisor may
// only propose Kind "deny" entries; "allow" proposals are widening by
// definition and are dropped by Sanitize.
type Constraint struct {
	Kind string `json:"kind"` // "allow" | "deny"
	Text string `json:"text"`
}

// ReviewRequest is the minimal, redacted context sent to an advisor.
// It carries references, not raw secrets or tool access.
type ReviewRequest struct {
	SchemaVersion int          `json:"schema_version"`
	RequestID     string       `json:"request_id"`
	TraceID       string       `json:"trace_id,omitempty"`
	TaskID        string       `json:"task_id,omitempty"`
	Kind          Kind         `json:"kind"`
	Objective     string       `json:"objective"`
	PolicyVersion string       `json:"policy_version,omitempty"`
	Plan          string       `json:"plan,omitempty"`
	EvidenceRefs  []string     `json:"evidence_refs,omitempty"`
	Constraints   []Constraint `json:"constraints,omitempty"`
	Scope         []string     `json:"scope,omitempty"` // authorized targets, read-only for the advisor
	Deadline      time.Time    `json:"deadline,omitempty"`
}

// ReviewResponse is consultive only: recommendations, risks and proposed
// tightening constraints. There is deliberately no field that could carry
// a command, tool call or permission change; strict decoding rejects any
// such field a model tries to add.
type ReviewResponse struct {
	SchemaVersion       int          `json:"schema_version"`
	RequestID           string       `json:"request_id"`
	Recommendations     []string     `json:"recommendations,omitempty"`
	Risks               []string     `json:"risks,omitempty"`
	EvidenceRefs        []string     `json:"evidence_refs,omitempty"`
	ProposedConstraints []Constraint `json:"proposed_constraints,omitempty"`
	Confidence          float64      `json:"confidence,omitempty"`
	// Degraded is set by the Core (never trusted from the wire) when no
	// advisor answered and the review fell back to "no advice".
	Degraded bool `json:"-"`
	// Rejected lists what Sanitize dropped and why, for audit.
	Rejected []string `json:"-"`
}

// Advisor is the consultive review interface. Implementations must not
// execute anything; they only return advice.
type Advisor interface {
	Review(ctx context.Context, req ReviewRequest) (ReviewResponse, error)
}

// ErrReviewUnavailable is returned for high-risk reviews when no advisor
// in the chain answered: the operation must suspend, not proceed.
var ErrReviewUnavailable = errors.New("advisor: high-risk review unavailable, suspend operation")

const (
	maxItems    = 20
	maxTextLen  = 2000
	maxConstrLn = 500
)

// Sanitize enforces the Core-side contract on an advisor response:
//   - response must answer this request;
//   - proposed constraints may only tighten: deny-only, non-empty,
//     deduplicated against existing constraints; allow proposals (scope
//     widening) are dropped and recorded in Rejected;
//   - evidence refs must be a subset of what the Core supplied;
//   - lists are capped, confidence clamped to [0,1].
func Sanitize(req ReviewRequest, resp ReviewResponse) (ReviewResponse, error) {
	if resp.RequestID != req.RequestID {
		return ReviewResponse{}, fmt.Errorf("advisor: response request_id %q does not match %q", resp.RequestID, req.RequestID)
	}
	out := ReviewResponse{SchemaVersion: SchemaVersion, RequestID: req.RequestID}
	out.Recommendations = capList(resp.Recommendations)
	out.Risks = capList(resp.Risks)
	known := map[string]bool{}
	for _, r := range req.EvidenceRefs {
		known[r] = true
	}
	for _, r := range resp.EvidenceRefs {
		if known[r] {
			out.EvidenceRefs = append(out.EvidenceRefs, r)
		} else {
			out.Rejected = append(out.Rejected, "evidence ref not supplied by core: "+truncate(r, 80))
		}
	}
	existing := map[string]bool{}
	for _, c := range req.Constraints {
		existing[strings.ToLower(strings.TrimSpace(c.Kind))+"\x00"+normalize(c.Text)] = true
	}
	for _, c := range resp.ProposedConstraints {
		kind := strings.ToLower(strings.TrimSpace(c.Kind))
		text := strings.TrimSpace(c.Text)
		switch {
		case kind != "deny":
			out.Rejected = append(out.Rejected, "proposed constraint would widen scope (kind="+truncate(kind, 20)+"): "+truncate(text, 80))
		case text == "" || len(text) > maxConstrLn:
			out.Rejected = append(out.Rejected, "proposed deny constraint empty or too long")
		case existing["deny\x00"+normalize(text)]:
			// already in force; tightening to the same bound is a no-op
		default:
			existing["deny\x00"+normalize(text)] = true
			out.ProposedConstraints = append(out.ProposedConstraints, Constraint{Kind: "deny", Text: text})
		}
		if len(out.ProposedConstraints) >= maxItems {
			break
		}
	}
	out.Confidence = resp.Confidence
	if out.Confidence < 0 {
		out.Confidence = 0
	}
	if out.Confidence > 1 {
		out.Confidence = 1
	}
	return out, nil
}

func capList(in []string) []string {
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		out = append(out, truncate(s, maxTextLen))
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func normalize(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), " ")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// secretPatterns keep a capture group for the non-secret prefix; the
// secret itself is replaced. Order matters: URL userinfo and key=value
// first, then auth schemes, so no pattern can half-eat another's match.
var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(://)[^/@\s]+(@)`), // URL userinfo: scheme://user:pass@host
	regexp.MustCompile(`(?i)(\b(?:api[_-]?key|password|passwd|secret|token|private[_-]?key|auth)\s*[:=]\s*)\S+`),
	regexp.MustCompile(`(?i)(authorization\s*[:=]?\s*basic\s+)\S+`),
	regexp.MustCompile(`(?i)(\bbasic\s+)[A-Za-z0-9+/=]{8,}`),
	regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{8,}`), // full base64/base64url
}

// bareSecretPatterns match whole credential shapes with no safe prefix.
var bareSecretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{8,}\b`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\b`), // JWT
	regexp.MustCompile(`\bghp_[A-Za-z0-9]{20,}\b`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	regexp.MustCompile(`\bxox[bpas]-[A-Za-z0-9\-]{10,}\b`),
}

// redactText masks secret-looking material in one string. Idempotent:
// "[redacted]" never re-matches a secret shape.
func redactText(s string) string {
	for i, re := range secretPatterns {
		if i == 0 { // userinfo keeps the @ separator
			s = re.ReplaceAllString(s, "${1}[redacted]${2}")
			continue
		}
		s = re.ReplaceAllString(s, "${1}[redacted]")
	}
	for _, re := range bareSecretPatterns {
		s = re.ReplaceAllString(s, "[redacted]")
	}
	return s
}

// RedactRequest returns a copy with secret-looking material masked, so the
// minimal context leaving the Core never carries credentials. Slices are
// copied first: the caller's backing arrays are never mutated.
func RedactRequest(req ReviewRequest) ReviewRequest {
	req.Objective = redactText(req.Objective)
	req.Plan = redactText(req.Plan)
	if req.Constraints != nil {
		req.Constraints = append([]Constraint(nil), req.Constraints...)
		for i := range req.Constraints {
			req.Constraints[i].Text = redactText(req.Constraints[i].Text)
		}
	}
	if req.Scope != nil {
		req.Scope = append([]string(nil), req.Scope...)
		for i := range req.Scope {
			req.Scope[i] = redactText(req.Scope[i])
		}
	}
	if req.EvidenceRefs != nil {
		req.EvidenceRefs = append([]string(nil), req.EvidenceRefs...)
		for i := range req.EvidenceRefs {
			req.EvidenceRefs[i] = redactText(req.EvidenceRefs[i])
		}
	}
	return req
}

// Chain tries advisors in order (primary, then fallbacks — e.g. an
// API-key model, then reply-by-link, then an internal reviewer). The
// first successful, sanitized response wins. If none answers: ordinary
// reviews degrade to empty advice (Degraded=true, Core proceeds on its
// own policy); high-risk reviews return ErrReviewUnavailable so the
// caller suspends instead of proceeding unreviewed.
type Chain struct {
	Advisors []Advisor
	Timeout  time.Duration // per-advisor cap; 0 = only ctx/deadline
}

func (c Chain) Review(ctx context.Context, req ReviewRequest) (ReviewResponse, error) {
	if req.SchemaVersion == 0 {
		req.SchemaVersion = SchemaVersion
	}
	if !req.Deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, req.Deadline)
		defer cancel()
	}
	var lastErr error
	for _, a := range c.Advisors {
		if a == nil {
			continue
		}
		actx := ctx
		var cancel context.CancelFunc
		if c.Timeout > 0 {
			actx, cancel = context.WithTimeout(ctx, c.Timeout)
		}
		resp, err := a.Review(actx, RedactRequest(req))
		if cancel != nil {
			cancel()
		}
		if err != nil {
			lastErr = err
			continue
		}
		clean, err := Sanitize(req, resp)
		if err != nil {
			lastErr = err
			continue
		}
		return clean, nil
	}
	if req.Kind == KindHighRisk {
		if lastErr != nil {
			return ReviewResponse{}, fmt.Errorf("%w: %v", ErrReviewUnavailable, lastErr)
		}
		return ReviewResponse{}, ErrReviewUnavailable
	}
	return ReviewResponse{SchemaVersion: SchemaVersion, RequestID: req.RequestID, Degraded: true}, nil
}
