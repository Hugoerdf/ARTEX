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

// P2 audit: Close tears down live tunnels, the pinned dialer is used
// (no hostname re-resolution), and scope ports are enforced.
func TestGuardProxyCloseTearsDownTunnelAndPins(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer upstream.Close()
	upHost := strings.TrimPrefix(upstream.URL, "http://")

	var dialedHost atomic.Value
	dial := func(ctx context.Context, checkURL, host string, port int) (net.Conn, error) {
		dialedHost.Store(fmt.Sprintf("%s:%d", host, port))
		var d net.Dialer
		return d.DialContext(ctx, "tcp", upHost) // pinned target for the test
	}
	guard := func(context.Context, string) error { return nil }
	p, proxyURL, err := startGuardProxyDial(guard, dial)
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := strings.TrimPrefix(proxyURL, "http://")
	c, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "CONNECT example.com:8443 HTTP/1.1\r\nHost: example.com:8443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT via pinned dial: resp=%v err=%v", resp, err)
	}
	if got := dialedHost.Load(); got != "example.com:8443" {
		t.Fatalf("pinned dialer got %v, want example.com:8443", got)
	}
	// Tunnel is live; Close must tear it down.
	p.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("tunnel survived guard proxy Close")
	}
}

func TestScopePortAllowed(t *testing.T) {
	cases := []struct {
		scope []string
		host  string
		port  int
		want  bool
	}{
		{[]string{"example.com:8443"}, "example.com", 8443, true},
		{[]string{"example.com:8443"}, "example.com", 443, false},
		{[]string{"*.example.com:8443"}, "api.example.com", 8443, true},
		{[]string{"example.com"}, "example.com", 22, true},
		{[]string{"other.com:8443"}, "example.com", 443, true}, // policy decides host
		{nil, "example.com", 443, true},
	}
	for _, tc := range cases {
		if got := scopePortAllowed(tc.scope, tc.host, tc.port); got != tc.want {
			t.Fatalf("scopePortAllowed(%v,%s,%d)=%v want %v", tc.scope, tc.host, tc.port, got, tc.want)
		}
	}
}

// P2 audit: simultaneous connections are capped; excess gets 503.
func TestGuardProxyConnectionCap(t *testing.T) {
	guard := func(context.Context, string) error { return nil }
	p, proxyURL, err := startGuardProxy(guard)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// Exhaust the semaphore directly: deterministic, no 64 sockets.
	for i := 0; i < guardProxyMaxConns; i++ {
		p.sem <- struct{}{}
	}
	c, err := net.DialTimeout("tcp", strings.TrimPrefix(proxyURL, "http://"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("over-cap connection: resp=%v err=%v, want 503", resp, err)
	}
}
