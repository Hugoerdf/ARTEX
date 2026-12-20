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

type fakeAdvisor struct {
	resp advisor.ReviewResponse
	err  error
	seen *advisor.ReviewRequest
}

func (f fakeAdvisor) Review(_ context.Context, req advisor.ReviewRequest) (advisor.ReviewResponse, error) {
	if f.seen != nil {
		*f.seen = req
	}
	if f.err != nil {
		return advisor.ReviewResponse{}, f.err
	}
	r := f.resp
	r.RequestID = req.RequestID
	return r, nil
}

// No config: hook is a no-op and never touches the store (nil here).
func TestAdvisorBeforePlanWithoutConfig(t *testing.T) {
	e := &Engine{}
	if e.advisorBeforePlan(context.Background(), &Task{ID: "1", Goal: "g"}, nil, nil) {
		t.Fatal("suspended without advisor config")
	}
}

// Fallback: primary fails, secondary answers; only deny tightening is
// applied, the allow (widening) proposal is dropped.
func TestAdvisorBeforePlanFallbackOnlyTightens(t *testing.T) {
	var applied []advisor.Constraint
	e := &Engine{advisorApply: func(_ *Task, c advisor.Constraint) error {
		applied = append(applied, c)
		return nil
	}}
	e.SetAdvisor(advisor.Chain{Advisors: []advisor.Advisor{
		fakeAdvisor{err: errors.New("primary down")},
		fakeAdvisor{resp: advisor.ReviewResponse{ProposedConstraints: []advisor.Constraint{
			{Kind: "allow", Text: "scan everything"},
			{Kind: "deny", Text: "do not touch prod"},
		}}},
	}})
	if e.advisorBeforePlan(context.Background(), &Task{ID: "1", Goal: "g"}, nil, nil) {
		t.Fatal("ordinary round suspended despite fallback answer")
	}
	if len(applied) != 1 || applied[0].Kind != "deny" || applied[0].Text != "do not touch prod" {
		t.Fatalf("applied=%+v, want only the deny constraint", applied)
	}
}

// Ordinary review with every advisor down: degrade, round proceeds.
func TestAdvisorBeforePlanOrdinaryFailureProceeds(t *testing.T) {
	e := &Engine{}
	e.SetAdvisor(advisor.Chain{Advisors: []advisor.Advisor{fakeAdvisor{err: errors.New("down")}}})
	if e.advisorBeforePlan(context.Background(), &Task{ID: "1"}, nil, nil) {
		t.Fatal("ordinary round suspended on advisor failure")
	}
}

// High-risk round with no answer suspends; with an answer it proceeds.
func TestAdvisorBeforePlanHighRiskSuspendsWithoutAnswer(t *testing.T) {
	e := &Engine{}
	e.SetAdvisorHighRisk(true)
	e.SetAdvisor(advisor.Chain{Advisors: []advisor.Advisor{fakeAdvisor{err: errors.New("down")}}})
	if !e.advisorBeforePlan(context.Background(), &Task{ID: "1"}, nil, nil) {
		t.Fatal("high-risk round proceeded without advisor answer")
	}
	e.SetAdvisor(fakeAdvisor{resp: advisor.ReviewResponse{Recommendations: []string{"ok"}}})
	if e.advisorBeforePlan(context.Background(), &Task{ID: "1"}, nil, nil) {
		t.Fatal("high-risk round suspended despite advisor answer")
	}
}
