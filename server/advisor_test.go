package server

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/advisor"
)

// No advisor configured: ordinary review degrades to no advice (Core
// unchanged), high-risk review reports unavailable so callers suspend.
func TestEngineReviewPlanWithoutAdvisor(t *testing.T) {
	e := &Engine{}
	out, err := e.ReviewPlan(context.Background(), advisor.ReviewRequest{RequestID: "r1", Kind: advisor.KindPlan})
	if err != nil || !out.Degraded {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	_, err = e.ReviewPlan(context.Background(), advisor.ReviewRequest{RequestID: "r1", Kind: advisor.KindHighRisk})
	if !errors.Is(err, advisor.ErrReviewUnavailable) {
		t.Fatalf("err=%v, want ErrReviewUnavailable", err)
	}
}

func TestAdvisorFromEnvModes(t *testing.T) {
	t.Setenv("ARTEX_ADVISOR_ENDPOINT", "")
	t.Setenv("ARTEX_ADVISOR_LINK_DIR", "")
	if advisorFromEnv() != nil {
		t.Fatal("advisor configured with empty env")
	}
	t.Setenv("ARTEX_ADVISOR_LINK_DIR", t.TempDir())
	if advisorFromEnv() == nil {
		t.Fatal("reply-by-link mode not configured from env")
	}
}
