package advisor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// P2 audit: a redirect must never re-send body or bearer key anywhere.
func TestAPIKeyAdvisorRefusesRedirects(t *testing.T) {
	var targetHits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		body, _ := io.ReadAll(r.Body)
		t.Errorf("redirect target reached: auth=%q body=%s", r.Header.Get("Authorization"), body)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	t.Setenv("ARTEX_TEST_ADVISOR_KEY", "sekret-key-123")
	a := APIKeyAdvisor{Endpoint: redir.URL, APIKeyEnv: "ARTEX_TEST_ADVISOR_KEY"}
	if _, err := a.Review(context.Background(), ReviewRequest{RequestID: "r1", Objective: "plan"}); err == nil {
		t.Fatal("redirect response accepted")
	}
	if n := targetHits.Load(); n != 0 {
		t.Fatalf("redirect target hits = %d, want 0", n)
	}
}

// P2 audit: every credential shape is masked, in every field, without
// mutating the caller's slices; redaction is idempotent.
func TestRedactRequestAllCredentialShapes(t *testing.T) {
	secrets := []string{
		"Authorization: Basic dXNlcjpwYXNz",
		"https://user:s3cr3tpass@example.com/x",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
		"ghp_1234567890abcdefghijklmnopqrstuv",
		"github_pat_11ABCDEFG0abcdefghijklmnopqrstuvwxyz0123456789",
		"AKIAIOSFODNN7EXAMPLE",
		"xoxb-1234567890-abcdefghijkl",
		"private_key=-----BEGIN",
		"auth=hunter2hunter2",
		"Bearer abcDEF123+/ghiJKL456==",
	}
	req := ReviewRequest{
		Objective:    strings.Join(secrets, " "),
		Plan:         strings.Join(secrets, " "),
		Constraints:  []Constraint{{Kind: "deny", Text: strings.Join(secrets, " ")}},
		Scope:        []string{strings.Join(secrets, " ")},
		EvidenceRefs: []string{strings.Join(secrets, " ")},
	}
	orig := ReviewRequest{
		Constraints:  append([]Constraint(nil), req.Constraints...),
		Scope:        append([]string(nil), req.Scope...),
		EvidenceRefs: append([]string(nil), req.EvidenceRefs...),
	}
	out := RedactRequest(req)
	joined := out.Objective + out.Plan + out.Constraints[0].Text + out.Scope[0] + out.EvidenceRefs[0]
	for _, leak := range []string{"dXNlcjpwYXNz", "s3cr3tpass", "eyJhbGciOiJIUzI1NiJ9", "ghp_1234",
		"github_pat_11", "AKIAIOSFODNN7EXAMPLE", "xoxb-1234", "-----BEGIN", "hunter2hunter2", "abcDEF123+/ghiJKL456"} {
		if strings.Contains(joined, leak) {
			t.Fatalf("secret %q survived redaction: %s", leak, joined)
		}
	}
	if req.Constraints[0].Text != orig.Constraints[0].Text || req.Scope[0] != orig.Scope[0] ||
		req.EvidenceRefs[0] != orig.EvidenceRefs[0] {
		t.Fatal("RedactRequest mutated caller's slices")
	}
	if again := RedactRequest(out); again.Objective != out.Objective || again.Scope[0] != out.Scope[0] {
		t.Fatal("redaction not idempotent")
	}
}

// P2 audit: endpoint errors never echo userinfo.
func TestAPIKeyAdvisorErrorRedactsUserinfo(t *testing.T) {
	a := APIKeyAdvisor{Endpoint: "http://user:s3cr3tpass@evil.example.com/review"}
	_, err := a.Review(context.Background(), ReviewRequest{RequestID: "r1"})
	if err == nil || strings.Contains(err.Error(), "s3cr3tpass") {
		t.Fatalf("error leaks userinfo: %v", err)
	}
}

// P2 audit: direct APIKeyAdvisor / LinkAdvisor use redacts too.
func TestTransportsRedactDirectly(t *testing.T) {
	var gotBody atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody.Store(string(b))
		io.WriteString(w, `{"schema_version":1,"request_id":"r1"}`)
	}))
	defer srv.Close()
	a := APIKeyAdvisor{Endpoint: srv.URL}
	if _, err := a.Review(context.Background(), ReviewRequest{RequestID: "r1", Objective: "token=supersecretvalue"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(gotBody.Load().(string), "supersecretvalue") {
		t.Fatal("APIKeyAdvisor sent unredacted secret")
	}

	dir := t.TempDir()
	la := LinkAdvisor{Channel: FileLinkChannel{Dir: dir}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Publish runs, Await returns ctx error
	_, _ = la.Review(ctx, ReviewRequest{RequestID: "r2", Plan: "password=supersecretvalue"})
	data, err := os.ReadFile(filepath.Join(dir, "r2.request.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "supersecretvalue") {
		t.Fatal("LinkAdvisor published unredacted secret")
	}
}
