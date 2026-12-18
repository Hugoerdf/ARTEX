package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/gorilla/websocket"
)

// Delivery G (real E2E proofs), browser half. Runs wherever a real Chromium
// is discoverable the same way production discovers it (findChromium) —
// including the existing GitHub Actions go job (Chrome preinstalled on the
// runner) with no workflow change — and skips honestly where there is none.
// ARTEX_E2E_REAL=0 opts out.
//
// What is real: the production sharedBrowser launches the actual Chromium
// with the production argument builder (proxy forced, loopback bypass
// removed, QUIC/WebRTC-UDP controlled), navigation goes through the real
// sandbox EgressProxy with a scope policy, and assertions observe the page,
// the origin server and the proxy audit log. The origin is a local test
// server reached as app.target.test via the proxy's resolver, so no public
// internet is needed. NoSandbox is set for this test only: it proves network
// isolation, while the Chromium sandbox flag decision is covered by
// TestSharedBrowserNoSandboxDecision and the args tests.
func TestRealChromiumEgressAndProfileIsolation(t *testing.T) {
	if os.Getenv("ARTEX_E2E_REAL") == "0" {
		t.Skip("ARTEX_E2E_REAL=0: real Chromium E2E opted out")
	}
	exe, err := findChromium()
	if err != nil {
		t.Skipf("no Chromium discoverable: %v", err)
	}
	t.Logf("chromium: %s", exe)

	var mu sync.Mutex
	hits := map[string]int{}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "gprobe", Value: "profile-a", Path: "/"})
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!doctype html><title>g-origin</title>
<img src="/pixel">
<script>
localStorage.setItem("gprobe","profile-a");
if ("serviceWorker" in navigator) { navigator.serviceWorker.register("/sw.js").then(()=>{window.__sw="registered"}).catch(e=>{window.__sw="err:"+e}); }
const ws = new WebSocket("ws://" + location.host + "/ws");
ws.onopen = () => { window.__ws = "open"; ws.send("ping"); };
ws.onmessage = e => { window.__wsmsg = e.data; };
</script>ORIGIN_OK`)
		case "/redir":
			http.Redirect(w, r, "/", http.StatusFound)
		case "/pixel":
			w.Header().Set("Content-Type", "image/gif")
			_, _ = w.Write([]byte("GIF89a"))
		case "/sw.js":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `self.addEventListener("fetch", e => {});`)
		case "/ws":
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			defer c.Close()
			_, msg, err := c.ReadMessage()
			if err == nil {
				_ = c.WriteMessage(websocket.TextMessage, append([]byte("echo:"), msg...))
			}
			time.Sleep(100 * time.Millisecond)
		default:
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()
	originPort := origin.Listener.Addr().(*net.TCPAddr).Port

	var auditBuf bytes.Buffer
	logger := sandbox.NewEgressLogger("g-browser", "", &auditBuf)
	pol, err := sandbox.NewEgressPolicy("g-browser", []string{"target.test"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "app.target.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	proxy := sandbox.NewEgressProxy(pol)
	proxyPort := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = proxy.ListenAndServe(ctx, fmt.Sprintf("127.0.0.1:%d", proxyPort), "") }()
	defer proxy.Close()
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	waitTCP(t, proxyPort)

	b := newSharedBrowser(context.Background(), sharedBrowserConfig{
		Executable: exe,
		ProfileDir: t.TempDir(),
		NoSandbox:  true, // network proof only; see header comment
	})
	defer b.Stop()

	eval := func(expr string) string {
		t.Helper()
		sid, conn, _, _, err := b.viewedSession(context.Background())
		if err != nil {
			t.Fatalf("viewedSession: %v", err)
		}
		raw, err := conn.Call(context.Background(), sid, "Runtime.evaluate", map[string]any{
			"expression": expr, "returnByValue": true,
		})
		if err != nil {
			t.Fatalf("evaluate %q: %v", expr, err)
		}
		var r struct {
			Result struct {
				Value any `json:"value"`
			} `json:"result"`
		}
		_ = json.Unmarshal(raw, &r)
		return fmt.Sprint(r.Result.Value)
	}
	waitEval := func(expr, want string) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if got := eval(expr); strings.Contains(got, want) {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("eval %q never contained %q (last body: %q)", expr, want, eval("document.body ? document.body.innerText : ''"))
	}

	// Profile A: allowed navigation (via redirect), subresource, cookie,
	// localStorage, Service Worker registration, WebSocket through proxy.
	if err := b.Ensure(context.Background(), "g-profile-a", proxyURL, "", "g-test"); err != nil {
		t.Fatalf("Ensure profile A: %v", err)
	}
	if err := b.Navigate(context.Background(), "goto", fmt.Sprintf("http://app.target.test:%d/redir", originPort)); err != nil {
		t.Fatalf("Navigate allowed: %v", err)
	}
	waitEval("document.body.innerText", "ORIGIN_OK")
	waitEval("window.__wsmsg || ''", "echo:ping")
	if got := eval("document.cookie"); !strings.Contains(got, "gprobe=profile-a") {
		t.Errorf("profile A cookie = %q", got)
	}
	if got := eval(`localStorage.getItem("gprobe")`); got != "profile-a" {
		t.Errorf("profile A localStorage = %q", got)
	}
	waitEval("window.__sw || ''", "registered")
	_ = eval(`localStorage.setItem("only-a","1"); document.cookie="onlya=1; path=/"`)

	// Denied destinations must not reach an origin: metadata and an
	// out-of-scope name are refused by the proxy policy.
	for _, u := range []string{
		"http://169.254.169.254/latest/meta-data/",
		fmt.Sprintf("http://other.test:%d/", originPort),
	} {
		_ = b.Navigate(context.Background(), "goto", u)
		time.Sleep(1500 * time.Millisecond)
		if body := eval("document.body ? document.body.innerText : ''"); strings.Contains(body, "ORIGIN_OK") {
			t.Errorf("denied navigation %s reached origin", u)
		}
	}

	// Loopback must traverse the proxy (bypass removed), not go direct:
	// the proxy audit log must record the 127.0.0.1 request.
	before := auditBuf.Len()
	_ = b.Navigate(context.Background(), "goto", fmt.Sprintf("http://127.0.0.1:%d/", originPort))
	waitEval("document.body.innerText", "ORIGIN_OK")
	if !strings.Contains(auditBuf.String()[before:], "127.0.0.1") {
		t.Errorf("loopback navigation did not traverse proxy; audit tail: %s", auditBuf.String()[before:])
	}

	// Profile B: same origin, none of profile A's state.
	if err := b.Ensure(context.Background(), "g-profile-b", proxyURL, "", "g-test"); err != nil {
		t.Fatalf("Ensure profile B: %v", err)
	}
	if err := b.Navigate(context.Background(), "goto", fmt.Sprintf("http://app.target.test:%d/", originPort)); err != nil {
		t.Fatalf("Navigate profile B: %v", err)
	}
	waitEval("document.body.innerText", "ORIGIN_OK")
	// State written only in profile A must not exist in profile B. (The
	// origin re-sets gprobe on every load, so assert on the A-only keys.)
	if got := eval(`localStorage.getItem("only-a")`); got != "<nil>" {
		t.Errorf("profile B sees profile A localStorage only-a=%q", got)
	}
	if got := eval("document.cookie"); strings.Contains(got, "onlya=") {
		t.Errorf("profile B sees profile A cookie: %q", got)
	}
	if _, err := os.Stat(b.profileDirFor("g-profile-a")); err != nil {
		t.Errorf("profile A dir: %v", err)
	}
	if _, err := os.Stat(b.profileDirFor("g-profile-b")); err != nil {
		t.Errorf("profile B dir: %v", err)
	}
	if b.profileDirFor("g-profile-a") == b.profileDirFor("g-profile-b") {
		t.Error("profiles share a directory")
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range []string{"/redir", "/", "/pixel", "/sw.js", "/ws"} {
		if hits[p] == 0 {
			t.Errorf("origin never saw %s (hits=%v)", p, hits)
		}
	}
	if !strings.Contains(auditBuf.String(), `"decision":"deny"`) {
		t.Errorf("proxy audit log lacks deny decision:\n%s", auditBuf.String())
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func waitTCP(t *testing.T, port int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("proxy on %d never came up", port)
}
