package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestWebSocketBlockPatternsExactE2ECase pins the pattern list for the
// browser-negatives E2E shape: allowed and refused origins share the host
// 127.0.0.1 and differ only by port. The allow exception must name the
// allowed port exactly and must not cover the refused port; the catch-all
// block follows. (Pattern semantics verified against the URLPattern spec:
// ws://127.0.0.1:<allowed>/* does not match ws://127.0.0.1:<refused>/ws,
// ws://*:*/* matches both — so the CI escape was Chromium not consulting
// setBlockedURLs for the handshake, not a pattern covering the refusal.)
func TestWebSocketBlockPatternsExactE2ECase(t *testing.T) {
	got := websocketBlockPatterns([]string{"127.0.0.1:1111"}, nil)
	want := []wsBlockPattern{
		{Block: false, URLPattern: "ws://127.0.0.1:1111/*"},
		{Block: false, URLPattern: "wss://127.0.0.1:1111/*"},
		{Block: true, URLPattern: "ws://*:*/*"},
		{Block: true, URLPattern: "wss://*:*/*"},
	}
	if len(got) != len(want) {
		t.Fatalf("patterns = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("pattern[%d] = %+v, want %+v (all: %+v)", i, got[i], want[i], got)
		}
		if strings.Contains(got[i].URLPattern, "2222") {
			t.Fatalf("pattern %q mentions the refused port", got[i].URLPattern)
		}
	}
}

// TestGuardProxyEnforcesGuardBeforeDial proves the internal guard proxy
// decides before contacting the destination: refused HTTP, refused
// WebSocket handshake (absolute-form GET with Upgrade) and refused CONNECT
// all get 403 with zero hits on the refused origin, while allowed HTTP and
// an allowed handshake are forwarded.
func TestGuardProxyEnforcesGuardBeforeDial(t *testing.T) {
	var blockedHits atomic.Int64
	blocked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blockedHits.Add(1)
		fmt.Fprint(w, "BLOCKED_ORIGIN_REACHED")
	}))
	defer blocked.Close()

	var allowedHits atomic.Int64
	allowed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		allowedHits.Add(1)
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			// Not a real 101 upgrade; forwarding the handshake request and
			// returning this response is enough to prove the path.
			w.Header().Set("X-Handshake-Seen", "1")
		}
		fmt.Fprint(w, "allowed origin")
	}))
	defer allowed.Close()

	guard := func(_ context.Context, rawURL string) error {
		if strings.HasPrefix(rawURL, allowed.URL) ||
			strings.HasPrefix(rawURL, "https://"+strings.TrimPrefix(allowed.URL, "http://")) {
			return nil
		}
		return fmt.Errorf("destination refused by test guard: %s", rawURL)
	}
	p, proxyURL, err := startGuardProxy(guard)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	proxyAddr := strings.TrimPrefix(proxyURL, "http://")

	roundTrip := func(request string) string {
		t.Helper()
		c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(c, request); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("read response to %q: %v", strings.SplitN(request, "\r\n", 2)[0], err)
		}
		body, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %s %s", resp.StatusCode, resp.Header.Get("X-Handshake-Seen"), body)
	}

	wsHandshake := func(origin string) string {
		return "GET " + origin + "/ws HTTP/1.1\r\nHost: " + strings.TrimPrefix(origin, "http://") +
			"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
	}

	if got := roundTrip("GET " + blocked.URL + "/fetch HTTP/1.1\r\nHost: x\r\n\r\n"); !strings.HasPrefix(got, "403") {
		t.Fatalf("refused HTTP via guard proxy = %q, want 403", got)
	}
	if got := roundTrip(wsHandshake(blocked.URL)); !strings.HasPrefix(got, "403") {
		t.Fatalf("refused WebSocket handshake via guard proxy = %q, want 403", got)
	}
	blockedHost := strings.TrimPrefix(blocked.URL, "http://")
	if got := roundTrip("CONNECT " + blockedHost + " HTTP/1.1\r\nHost: " + blockedHost + "\r\n\r\n"); !strings.HasPrefix(got, "403") {
		t.Fatalf("refused CONNECT via guard proxy = %q, want 403", got)
	}
	if n := blockedHits.Load(); n != 0 {
		t.Fatalf("refused origin received %d hits through guard proxy, want 0", n)
	}

	if got := roundTrip("GET " + allowed.URL + "/ HTTP/1.1\r\nHost: x\r\n\r\n"); !strings.HasPrefix(got, "200") || !strings.Contains(got, "allowed origin") {
		t.Fatalf("allowed HTTP via guard proxy = %q, want 200 allowed origin", got)
	}
	if got := roundTrip(wsHandshake(allowed.URL)); !strings.HasPrefix(got, "200 1") {
		t.Fatalf("allowed WebSocket handshake via guard proxy = %q, want forwarded with X-Handshake-Seen", got)
	}
	if n := allowedHits.Load(); n != 2 {
		t.Fatalf("allowed origin hits = %d, want 2", n)
	}
}
