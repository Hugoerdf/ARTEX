package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestSharedBrowserE2ENetGuard is the runtime proof for delivery B: a real
// Chromium, driven through the shared browser with the in-path Fetch guard
// installed, must not reach a destination the guard refuses — not by direct
// navigation, not by redirect, not as a subresource, and not as a WebSocket
// handshake. The guard here allows exactly one local origin; everything else
// is refused, and the refused origin must observe zero hits.
//
// Enable with ARTEX_BROWSER_E2E=1 and a Chromium discoverable by
// findChromium (ARTEX_BROWSER_EXECUTABLE, Playwright browsers path, or PATH).
// No internet access is required; both origins are local test servers.
//
// Known limitation, deliberately not asserted here: requests issued from a
// service worker or dedicated worker target are not covered by the page
// Fetch interception. That path is contained by the proxy every request
// traverses (mandatory egress proxy in production, internal guard proxy
// here) plus QUIC/WebRTC being disabled.
func TestSharedBrowserE2ENetGuard(t *testing.T) {
	if os.Getenv("ARTEX_BROWSER_E2E") != "1" {
		t.Skip("set ARTEX_BROWSER_E2E=1 to run the real-Chromium egress guard test")
	}
	if _, err := findChromium(); err != nil {
		t.Fatalf("ARTEX_BROWSER_E2E=1 but no Chromium found: %v", err)
	}

	var blockedHits atomic.Int64
	var blockedPathsMu sync.Mutex
	var blockedPaths []string
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockedHits.Add(1)
		blockedPathsMu.Lock()
		blockedPaths = append(blockedPaths, r.Method+" "+r.URL.Path)
		blockedPathsMu.Unlock()
		fmt.Fprint(w, "BLOCKED_ORIGIN_REACHED")
	}))
	defer blocked.Close()

	var allowedHits atomic.Int64
	var allowed *httptest.Server
	allowed = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, blocked.URL+"/via-redirect", http.StatusFound)
		default:
			// Subresource, fetch and WebSocket attempts against the refused
			// origin, fired by the page itself after load.
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<!doctype html><title>allowed</title>
<img src="%s/subresource">
<script>
fetch("%s/fetch").catch(() => {});
try { new WebSocket("%s/ws"); } catch (e) {}
</script>allowed origin`, blocked.URL, blocked.URL, "ws"+strings.TrimPrefix(blocked.URL, "http"))
		}
	}))
	defer allowed.Close()

	guard := func(_ context.Context, rawURL string) error {
		if strings.HasPrefix(rawURL, allowed.URL) {
			return nil
		}
		return fmt.Errorf("destination refused by e2e guard: %s", rawURL)
	}

	b := newSharedBrowser(context.Background(), sharedBrowserConfig{ProfileDir: t.TempDir()})
	defer b.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// No external proxy is passed: EnsureWithNetGuard must start its
	// internal guard proxy so the WebSocket handshake — invisible to
	// Fetch interception and to Network.setBlockedURLs — is decided by
	// the guard before it can reach the refused origin. The patterns
	// carry an exception for exactly the allowed origin's host:port.
	allowedHost := strings.TrimPrefix(allowed.URL, "http://")
	wsPatterns := websocketBlockPatterns([]string{allowedHost}, nil)
	if err := b.EnsureWithNetGuard(ctx, "e2e-guard", "", "", "e2e", "e2e-guard-1", guard, nil, wsPatterns); err != nil {
		t.Fatalf("start shared browser: %v", err)
	}

	waitAllowed := func(want int64) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if allowedHits.Load() >= want {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("allowed origin hits = %d, want >= %d", allowedHits.Load(), want)
	}
	assertBlockedSilent := func(stage string) {
		t.Helper()
		// Give refused attempts time to (incorrectly) arrive before judging.
		time.Sleep(2 * time.Second)
		if n := blockedHits.Load(); n != 0 {
			blockedPathsMu.Lock()
			paths := strings.Join(blockedPaths, ", ")
			blockedPathsMu.Unlock()
			t.Fatalf("%s: refused origin received %d hits (%s), want 0", stage, n, paths)
		}
	}

	// 1) Allowed navigation loads; its subresource/fetch/WebSocket attempts
	//    against the refused origin never arrive.
	if err := b.Navigate(ctx, "goto", allowed.URL+"/"); err != nil {
		t.Fatalf("navigate to allowed origin: %v", err)
	}
	waitAllowed(1)
	assertBlockedSilent("subresource/fetch/websocket")

	// 2) A redirect from the allowed origin to the refused origin is stopped
	//    at the redirect hop.
	if err := b.Navigate(ctx, "goto", allowed.URL+"/redirect"); err != nil {
		t.Fatalf("navigate to redirect: %v", err)
	}
	assertBlockedSilent("redirect")

	// 3) Direct navigation to the refused origin never arrives either.
	if err := b.Navigate(ctx, "goto", blocked.URL+"/direct"); err != nil {
		t.Fatalf("navigate to refused origin: %v", err)
	}
	assertBlockedSilent("direct navigation")
}
