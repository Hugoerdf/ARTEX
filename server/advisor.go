package server

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/advisor"
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Muse Advisor (Option B) wiring. The advisor is an optional, consultive
// reviewer: it can recommend and propose TIGHTENING constraints, never
// widen scope, execute, or change permissions. With nothing configured
// the Core behaves exactly as before (ReviewPlan degrades to no advice;
// high-risk reviews report unavailable so callers suspend).
//
// Configuration (all optional, vendor independent):
//
//	ARTEX_ADVISOR_ENDPOINT   generic HTTP JSON endpoint (API-key mode);
//	                         any model gateway works, no vendor SDK.
//	ARTEX_ADVISOR_API_KEY_ENV name of the env var holding the API key
//	                         (default ARTEX_ADVISOR_API_KEY); the key
//	                         itself is read at call time, never stored.
//	ARTEX_ADVISOR_LINK_DIR   reply-by-link mode: requests are published
//	                         as files in this directory and answers are
//	                         read back from it (operator/external model
//	                         replies through the link surface).
//
// When both are set the chain is API-key first, reply-by-link fallback.
func advisorFromEnv() advisor.Advisor {
	var chain []advisor.Advisor
	if ep := strings.TrimSpace(os.Getenv("ARTEX_ADVISOR_ENDPOINT")); ep != "" {
		keyEnv := strings.TrimSpace(os.Getenv("ARTEX_ADVISOR_API_KEY_ENV"))
		if keyEnv == "" {
			keyEnv = "ARTEX_ADVISOR_API_KEY"
		}
		chain = append(chain, advisor.APIKeyAdvisor{Endpoint: ep, APIKeyEnv: keyEnv})
	}
	if dir := strings.TrimSpace(os.Getenv("ARTEX_ADVISOR_LINK_DIR")); dir != "" {
		chain = append(chain, advisor.LinkAdvisor{
			Channel: advisor.FileLinkChannel{Dir: dir},
			OnLink: func(requestID, link string) {
				log.Printf("[advisor] review %s published for reply-by-link: %s", requestID, link)
			},
		})
	}
	if len(chain) == 0 {
		return nil
	}
	return advisor.Chain{Advisors: chain, Timeout: 2 * time.Minute}
}

// SetAdvisor installs a consultive advisor (nil disables). Used by tests
// and by NewEngine's env wiring.
func (e *Engine) SetAdvisor(a advisor.Advisor) { e.advisor = a }

// ReviewPlan asks the advisor to review a plan/objective. It is purely
// consultive: the returned response is already sanitized by the advisor
// package (deny-only tightening, evidence subset, no executable fields),
// and applying proposed constraints remains a Core/operator decision via
// the existing constraint path — this method writes nothing.
//
// With no advisor configured, ordinary reviews return Degraded advice and
// high-risk reviews return advisor.ErrReviewUnavailable.
func (e *Engine) ReviewPlan(ctx context.Context, req advisor.ReviewRequest) (advisor.ReviewResponse, error) {
	if e.advisor == nil {
		return advisor.Chain{}.Review(ctx, req)
	}
	return e.advisor.Review(ctx, req)
}

// advisorHighRiskFromEnv reports whether planner rounds are high-risk
// reviews (ARTEX_ADVISOR_HIGH_RISK=1/true): a round then requires a
// successful advisor answer and suspends without one. Default off.
func advisorHighRiskFromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_ADVISOR_HIGH_RISK"))) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// SetAdvisorHighRisk marks planner rounds as high-risk reviews.
func (e *Engine) SetAdvisorHighRisk(v bool) { e.advisorHighRisk = v }

// advisorBeforePlan invokes the advisor before a planner round and
// reports whether the round must suspend. Without an advisor configured
// it is a strict no-op (no store reads, no behaviour change). Ordinary
// reviews fall back to no advice on any advisor failure; high-risk
// reviews suspend the round when no advisor answers. Proposed
// constraints are re-sanitized here (deny-only) and applied through the
// existing task-constraint path, so the advisor can only tighten.
func (e *Engine) advisorBeforePlan(ctx context.Context, t *Task, triggers []agent.TriggerEvent, emit func(db.Activity)) (suspend bool) {
	if e.advisor == nil {
		return false
	}
	kind := advisor.KindPlan
	if e.advisorHighRisk {
		kind = advisor.KindHighRisk
	}
	var current []advisor.Constraint
	if t.Store != nil {
		if cs, err := t.Store.ListConstraints(); err == nil {
			for _, c := range cs {
				current = append(current, advisor.Constraint{Kind: c.Kind, Text: c.Text})
			}
		} else {
			log.Printf("[advisor] task %s could not list constraints: %v", t.ID, err)
		}
	}
	var plan strings.Builder
	for _, tr := range triggers {
		fmt.Fprintf(&plan, "%s %s\n", tr.Kind, tr.Detail)
	}
	req := advisor.ReviewRequest{
		SchemaVersion: advisor.SchemaVersion,
		RequestID:     fmt.Sprintf("plan-%s-%d", t.ID, time.Now().UnixNano()),
		TaskID:        t.ID,
		Kind:          kind,
		Objective:     t.Goal,
		Plan:          plan.String(),
		Constraints:   current,
	}
	resp, err := e.ReviewPlan(ctx, advisor.RedactRequest(req))
	if err != nil {
		if kind == advisor.KindHighRisk {
			log.Printf("[advisor] task %s high-risk review unavailable, planner round suspended: %v", t.ID, err)
			if emit != nil {
				emit(db.Activity{Worker: "system", Kind: "text", Summary: "Planner round suspended: high-risk advisor review unavailable"})
			}
			return true
		}
		log.Printf("[advisor] task %s review failed, planning without advice: %v", t.ID, err)
		return false
	}
	if resp.Degraded {
		if kind == advisor.KindHighRisk {
			log.Printf("[advisor] task %s high-risk review degraded, planner round suspended", t.ID)
			return true
		}
		return false
	}
	// Re-sanitize even for non-Chain advisors: only deny tightening survives.
	clean, err := advisor.Sanitize(req, resp)
	if err != nil {
		if kind == advisor.KindHighRisk {
			log.Printf("[advisor] task %s high-risk review invalid, planner round suspended: %v", t.ID, err)
			return true
		}
		log.Printf("[advisor] task %s review invalid, planning without advice: %v", t.ID, err)
		return false
	}
	for _, r := range clean.Rejected {
		log.Printf("[advisor] task %s rejected advisor proposal: %s", t.ID, r)
	}
	for _, c := range clean.ProposedConstraints {
		if err := e.applyAdvisorConstraint(t, c); err != nil {
			log.Printf("[advisor] task %s could not apply advisor deny constraint %q: %v", t.ID, c.Text, err)
			continue
		}
		log.Printf("[advisor] task %s applied advisor deny constraint: %s", t.ID, c.Text)
		if emit != nil {
			emit(db.Activity{Worker: "system", Kind: "text", Summary: "Advisor tightened constraints (deny): " + c.Text})
		}
	}
	if emit != nil && (len(clean.Recommendations) > 0 || len(clean.Risks) > 0) {
		emit(db.Activity{Worker: "system", Kind: "text", Summary: "Advisor review: " + strings.Join(append(clean.Recommendations, clean.Risks...), "; ")})
	}
	return false
}

func (e *Engine) applyAdvisorConstraint(t *Task, c advisor.Constraint) error {
	if c.Kind != "deny" {
		return fmt.Errorf("advisor constraint kind %q is not deny", c.Kind)
	}
	if e.advisorApply != nil {
		return e.advisorApply(t, c)
	}
	if t.Store == nil {
		return fmt.Errorf("task has no store")
	}
	_, err := t.Store.AddConstraint("deny", c.Text, "system")
	return err
}
