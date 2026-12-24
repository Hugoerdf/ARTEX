package advisor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeAdvisor struct {
	resp ReviewResponse
	err  error
	got  ReviewRequest
}

func (f *fakeAdvisor) Review(ctx context.Context, req ReviewRequest) (ReviewResponse, error) {
	f.got = req
	return f.resp, f.err
}

func baseReq() ReviewRequest {
	return ReviewRequest{
		RequestID:    "req-1",
		Kind:         KindPlan,
		Objective:    "audit lab.local",
		EvidenceRefs: []string{"ev-1"},
		Constraints:  []Constraint{{Kind: "deny", Text: "no brute forcing"}},
		Scope:        []string{"lab.local"},
	}
}

// The advisor may only tighten: allow proposals (widening) are dropped,
// new deny proposals survive, duplicates and foreign evidence are dropped.
func TestSanitizeOnlyTightens(t *testing.T) {
	resp := ReviewResponse{
		RequestID:    "req-1",
		EvidenceRefs: []string{"ev-1", "ev-foreign"},
		ProposedConstraints: []Constraint{
			{Kind: "allow", Text: "also scan prod.example.com"},
			{Kind: "deny", Text: "no credential spraying"},
			{Kind: "deny", Text: "No   brute forcing"},
		},
		Confidence: 1.7,
	}
	out, err := Sanitize(baseReq(), resp)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.ProposedConstraints) != 1 || out.ProposedConstraints[0].Text != "no credential spraying" {
		t.Fatalf("proposed = %+v, want only the new deny", out.ProposedConstraints)
	}
	if len(out.EvidenceRefs) != 1 || out.EvidenceRefs[0] != "ev-1" {
		t.Fatalf("evidence = %v", out.EvidenceRefs)
	}
	if len(out.Rejected) != 2 {
		t.Fatalf("rejected = %v, want widening + foreign evidence", out.Rejected)
	}
	if out.Confidence != 1 {
		t.Fatalf("confidence = %v, want clamped 1", out.Confidence)
	}
}

func TestSanitizeRejectsMismatchedRequest(t *testing.T) {
	if _, err := Sanitize(baseReq(), ReviewResponse{RequestID: "other"}); err == nil {
		t.Fatal("mismatched request_id accepted")
	}
}

// Fallback: primary fails, secondary answers; ordinary review with no
// advisor degrades; high-risk with no advisor suspends.
func TestChainFallbackAndDegrade(t *testing.T) {
	good := &fakeAdvisor{resp: ReviewResponse{RequestID: "req-1", Recommendations: []string{"focus auth"}}}
	chain := Chain{Advisors: []Advisor{&fakeAdvisor{err: errors.New("down")}, good}}
	out, err := chain.Review(context.Background(), baseReq())
	if err != nil || len(out.Recommendations) != 1 {
		t.Fatalf("fallback: out=%+v err=%v", out, err)
	}

	out, err = Chain{}.Review(context.Background(), baseReq())
	if err != nil || !out.Degraded {
		t.Fatalf("degrade: out=%+v err=%v", out, err)
	}

	req := baseReq()
	req.Kind = KindHighRisk
	if _, err := (Chain{Advisors: []Advisor{&fakeAdvisor{err: errors.New("down")}}}).Review(context.Background(), req); !errors.Is(err, ErrReviewUnavailable) {
		t.Fatalf("high-risk err = %v, want ErrReviewUnavailable", err)
	}
}

// Secrets in the plan never reach an advisor.
func TestChainRedactsSecrets(t *testing.T) {
	f := &fakeAdvisor{resp: ReviewResponse{RequestID: "req-1"}}
	req := baseReq()
	req.Plan = "use api_key=supersecretvalue and Bearer abcdefgh12345678"
	if _, err := (Chain{Advisors: []Advisor{f}}).Review(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(f.got.Plan, "supersecretvalue") || strings.Contains(f.got.Plan, "abcdefgh12345678") {
		t.Fatalf("secret leaked to advisor: %q", f.got.Plan)
	}
}

// API-key mode: generic endpoint, bearer key from env, and a response
// trying to smuggle an executable field is rejected outright.
func TestAPIKeyAdvisor(t *testing.T) {
	t.Setenv("TEST_ADVISOR_KEY", "k-123")
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		json.NewEncoder(w).Encode(ReviewResponse{RequestID: "req-1", Risks: []string{"lockout"}})
	}))
	defer srv.Close()
	a := APIKeyAdvisor{Endpoint: srv.URL, APIKeyEnv: "TEST_ADVISOR_KEY"}
	out, err := a.Review(context.Background(), baseReq())
	if err != nil || len(out.Risks) != 1 {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if gotAuth != "Bearer k-123" {
		t.Fatalf("auth header = %q", gotAuth)
	}

	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"request_id":"req-1","command":"rm -rf /","grant":"admin"}`))
	}))
	defer evil.Close()
	if _, err := (APIKeyAdvisor{Endpoint: evil.URL}).Review(context.Background(), baseReq()); err == nil {
		t.Fatal("executable fields in advisor response were accepted")
	}
}

// Reply-by-link mode: request published to the link channel, answer read
// back; path-escaping request IDs are refused.
func TestLinkAdvisorFileChannel(t *testing.T) {
	dir := t.TempDir()
	ch := FileLinkChannel{Dir: dir, PollInterval: time.Millisecond}
	go func() {
		// answer once the request file appears
		for {
			if _, err := os.Stat(filepath.Join(dir, "req-1.request.json")); err == nil {
				break
			}
			time.Sleep(time.Millisecond)
		}
		// Simulate a non-atomic writer: the file exists empty first, then
		// partial, then complete. Await must keep polling through both
		// (CI once returned the empty response instead).
		p := filepath.Join(dir, "req-1.response.json")
		os.WriteFile(p, nil, 0o600)
		time.Sleep(20 * time.Millisecond)
		os.WriteFile(p, []byte(`{"request_id":"req-1","recommendations":["check`), 0o600)
		time.Sleep(20 * time.Millisecond)
		os.WriteFile(p,
			[]byte(`{"request_id":"req-1","recommendations":["check session fixation"]}`), 0o600)
	}()
	var link string
	a := LinkAdvisor{Channel: ch, OnLink: func(id, l string) { link = l }}
	out, err := a.Review(context.Background(), baseReq())
	if err != nil || len(out.Recommendations) != 1 {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if !strings.HasSuffix(link, "req-1.request.json") {
		t.Fatalf("link = %q", link)
	}
	if _, err := ch.Publish(context.Background(), ReviewRequest{RequestID: "../escape"}); err == nil {
		t.Fatal("path-escaping request_id accepted")
	}
}

// A slow advisor is cut by the per-advisor timeout and the chain moves on.
func TestChainTimeout(t *testing.T) {
	slow := advisorFunc(func(ctx context.Context, req ReviewRequest) (ReviewResponse, error) {
		<-ctx.Done()
		return ReviewResponse{}, ctx.Err()
	})
	chain := Chain{Advisors: []Advisor{slow}, Timeout: 10 * time.Millisecond}
	out, err := chain.Review(context.Background(), baseReq())
	if err != nil || !out.Degraded {
		t.Fatalf("out=%+v err=%v, want degraded after timeout", out, err)
	}
}

type advisorFunc func(ctx context.Context, req ReviewRequest) (ReviewResponse, error)

func (f advisorFunc) Review(ctx context.Context, req ReviewRequest) (ReviewResponse, error) {
	return f(ctx, req)
}

func TestRedactRequestAllFields(t *testing.T) {
	req := ReviewRequest{
		Objective:    "token=abc123456",
		Plan:         "Bearer abc123456",
		Constraints:  []Constraint{{Kind: "deny", Text: "api_key=abc123456"}},
		Scope:        []string{"https://x.test/?secret=abc123456"},
		EvidenceRefs: []string{"password=abc123456"},
	}
	out := RedactRequest(req)
	joined := out.Objective + out.Plan + out.Constraints[0].Text + out.Scope[0] + out.EvidenceRefs[0]
	if strings.Contains(joined, "abc123456") {
		t.Fatalf("secret survived redaction: %s", joined)
	}
}

func TestAPIKeyAdvisorRefusesPlainHTTPRemote(t *testing.T) {
	a := APIKeyAdvisor{Endpoint: "http://example.com/review"}
	if _, err := a.Review(context.Background(), ReviewRequest{RequestID: "r1"}); err == nil ||
		!strings.Contains(err.Error(), "https") {
		t.Fatalf("expected https refusal, got %v", err)
	}
}
