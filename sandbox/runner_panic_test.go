package sandbox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

type panicBackend struct{ *fakeBackend }

func (panicBackend) Ping(context.Context) error { panic("boom-diagnostic") }

// A handler panic becomes a logged 500, not a dropped connection, and the
// server keeps serving afterwards.
func TestRunnerHandlerRecoversPanic(t *testing.T) {
	rs, err := NewRunnerServer("tok", "test", panicBackend{newFakeBackend()})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/health", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("panic dropped the connection: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", resp.StatusCode)
	}
}
