package server

import (
	"context"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Autumn-27/artex/advisor"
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
