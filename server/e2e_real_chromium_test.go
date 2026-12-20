package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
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
// the origin server and the proxy audit log. The origin is a local HTTPS
// test server reached as app.target.test via the proxy's resolver, so no
// public internet is needed. HTTPS is required, not cosmetic: a Service
// Worker only registers in a secure context, and plain
// http://app.target.test is not one (the first CI run failed exactly there:
// window.__sw never became "registered"). The test certificate is accepted
// through the production path — Ensure's caCertPath becomes Chromium's
// --ignore-certificate-errors-spki-list pin for this cert only, never
// --ignore-certificate-errors — so TLS verification is narrowed to the test
// origin exactly as the recording-CA flow narrows it in production.
// NoSandbox is set for this test only: it proves network isolation, while
// the Chromium sandbox flag decision is covered by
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

	// Self-signed test certificate for app.target.test (+ 127.0.0.1 for the
	// loopback-through-proxy navigation). It is its own CA so the SPKI pin
	// production passes to Chromium matches the serving certificate.
	caCertPath, serverCert := e2eTestCert(t)

	var mu sync.Mutex
	hits := map[string]int{}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
const ws = new WebSocket("wss://" + location.host + "/ws");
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
	origin.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}}
	origin.StartTLS()
	defer origin.Close()
	originPort := origin.Listener.Addr().(*net.TCPAddr).Port

	auditBuf := &e2eLockedBuffer{}
	logger := sandbox.NewEgressLogger("g-browser", "", auditBuf)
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

	// Own the profile root instead of t.TempDir: Chromium child processes
	// can keep writing into the profile briefly after the main process
	// exits, and t.TempDir's single RemoveAll then fails the whole test
	// with "directory not empty". Retry removal for a bounded window.
	profileRoot, err := os.MkdirTemp("", "artex-e2e-chromium-*")
	if err != nil {
		t.Fatal(err)
	}
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{
		Executable: exe,
		ProfileDir: profileRoot,
		NoSandbox:  true, // network proof only; see header comment
	})
	t.Cleanup(func() {
		b.Stop()
		deadline := time.Now().Add(15 * time.Second)
		for {
			if err := os.RemoveAll(profileRoot); err == nil {
				return
			} else if time.Now().After(deadline) {
				t.Errorf("remove profile root: %v", err)
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	})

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
	if err := b.Ensure(context.Background(), "g-profile-a", proxyURL, caCertPath, "g-test"); err != nil {
		t.Fatalf("Ensure profile A: %v", err)
	}
	if err := b.Navigate(context.Background(), "goto", fmt.Sprintf("https://app.target.test:%d/redir", originPort)); err != nil {
		t.Fatalf("Navigate allowed: %v", err)
	}
	waitEval("document.body.innerText", "ORIGIN_OK")
	if got := eval("String(window.isSecureContext)"); got != "true" {
		t.Fatalf("origin is not a secure context (isSecureContext=%s, __sw=%s); Service Worker cannot register", got, eval("window.__sw || ''"))
	}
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

	// Loopback must traverse the proxy (bypass removed by the production
	// --proxy-bypass-list=<-loopback> arg), not go direct: the proxy audit
	// log must record an allow decision for host 127.0.0.1. That record
	// cannot be asserted yet: the audit contract is one line per
	// connection, and a CONNECT tunnel's allow line is written when its
	// relay ends (sandbox/proxy.go handleConnect), while Chromium pools
	// the tunnel keep-alive after the page loads — reading the audit here
	// sees only unrelated background denials (the third CI run of this
	// test failed exactly there). The profile-B switch below restarts the
	// browser, closing the tunnel; the audit assertion runs after it and
	// polls for the flushed record. A direct loopback navigation would
	// never produce that record, so the proof is not weakened.
	loopbackAuditFrom := auditBuf.Len()
	_ = b.Navigate(context.Background(), "goto", fmt.Sprintf("https://127.0.0.1:%d/", originPort))
	waitEval("document.body.innerText", "ORIGIN_OK")

	// Profile B: same origin, none of profile A's state. Navigate is the
	// operator's address-bar action, so it took operator control above;
	// hand the browser back through the real release path first, or Ensure
	// correctly refuses to switch profiles under the operator's hold (the
	// second CI run of this test failed exactly there).
	b.SetOperator(false)
	if err := b.Ensure(context.Background(), "g-profile-b", proxyURL, caCertPath, "g-test"); err != nil {
		t.Fatalf("Ensure profile B: %v", err)
	}
	if err := b.Navigate(context.Background(), "goto", fmt.Sprintf("https://app.target.test:%d/", originPort)); err != nil {
		t.Fatalf("Navigate profile B: %v", err)
	}
	waitEval("document.body.innerText", "ORIGIN_OK")

	// The profile switch restarted the browser, so profile A's pooled
	// CONNECT tunnels are closed and their audit records flushed: the
	// loopback navigation must now be on record as an allow for host
	// 127.0.0.1 (see the loopback navigation above for why this could
	// not be asserted before the restart). Poll briefly for the proxy
	// relay goroutine to write it.
	loopbackAudited := false
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		for _, line := range strings.Split(auditBuf.String()[loopbackAuditFrom:], "\n") {
			if strings.Contains(line, `"host":"127.0.0.1"`) && strings.Contains(line, `"decision":"allow"`) {
				loopbackAudited = true
			}
		}
		if loopbackAudited || time.Now().After(deadline) {
			break
		}
	}
	if !loopbackAudited {
		t.Errorf("loopback navigation did not traverse proxy; audit tail: %s", auditBuf.String()[loopbackAuditFrom:])
	}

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
	if !t.Failed() {
		// Explicit marker: CI runs without -v, so a passing real proof
		// would otherwise be indistinguishable from a skip in the log.
		fmt.Println("ARTEX_E2E_REAL_CHROMIUM=PASS")
	}
}

// e2eLockedBuffer is the proxy audit sink: EgressLogger writes from proxy
// handler goroutines while the test reads, so every access is mutex-guarded
// (a plain bytes.Buffer here was the DATA RACE in the -race CI job).
type e2eLockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *e2eLockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *e2eLockedBuffer) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Len()
}

func (l *e2eLockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// e2eTestCert mints a self-signed CA certificate for app.target.test and
// 127.0.0.1, writes its PEM to a temp file (the caCertPath production
// Ensure turns into Chromium's SPKI pin) and returns it with the serving
// tls.Certificate. Test-only material; never a real credential.
func e2eTestCert(t *testing.T) (string, tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "app.target.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"app.target.test"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(t.TempDir(), "e2e-origin-ca.pem")
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return caPath, pair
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
