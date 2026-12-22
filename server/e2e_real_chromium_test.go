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

// e2eRequired: ARTEX_E2E_REAL_REQUIRED=1 turns every "runtime absent" skip
// into a hard failure, so CI can never go green on a silently skipped real
// proof. The dedicated CI step sets it; local runs still skip honestly.
func e2eRequired() bool { return os.Getenv("ARTEX_E2E_REAL_REQUIRED") == "1" }

func e2eSkipOrFail(t *testing.T, format string, args ...any) {
	t.Helper()
	if e2eRequired() {
		t.Fatalf("ARTEX_E2E_REAL_REQUIRED=1 but real E2E cannot run: "+format, args...)
	}
	t.Skipf(format, args...)
}

// e2eEvidence records a PASS marker where CI can see it: stdout (captured
// by go test unless -v), the test log, and — when ARTEX_E2E_EVIDENCE_DIR is
// set — a marker file the workflow step greps after the run.
func e2eEvidence(t *testing.T, marker string) {
	t.Helper()
	fmt.Println(marker)
	t.Log(marker)
	if dir := os.Getenv("ARTEX_E2E_EVIDENCE_DIR"); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err == nil {
			_ = os.WriteFile(filepath.Join(dir, marker+".txt"), []byte(marker+"\n"), 0o644)
		}
	}
}

func TestRealChromiumEgressAndProfileIsolation(t *testing.T) {
	if os.Getenv("ARTEX_E2E_REAL") == "0" {
		e2eSkipOrFail(t, "ARTEX_E2E_REAL=0: real Chromium E2E opted out")
	}
	exe, err := findChromium()
	if err != nil {
		e2eSkipOrFail(t, "no Chromium discoverable: %v", err)
	}
	t.Logf("chromium: %s", exe)

	// Self-signed test certificate for app.target.test (+ 127.0.0.1 for the
	// loopback-through-proxy navigation). It is its own CA so the SPKI pin
	// production passes to Chromium matches the serving certificate.
	caCertPath, serverCert := e2eTestCert(t)

	var mu sync.Mutex
	hits := map[string]int{}
	// Forbidden destination: a real server on 127.0.0.2 (loopback /8, but
	// outside the policy CIDR 127.0.0.1/32) reached as evil.test via the
	// proxy resolver. Every prohibited-request negative below asserts this
	// server recorded ZERO hits — refused by policy, never delivered. If
	// Chromium bypassed the proxy, it would connect directly and hit it.
	var evilMu sync.Mutex
	evilHits := map[string]int{}
	evilLn, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Fatalf("forbidden-origin listen: %v", err)
	}
	evilPort := evilLn.Addr().(*net.TCPAddr).Port
	evilSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilMu.Lock()
		evilHits[r.URL.Path]++
		evilMu.Unlock()
		fmt.Fprint(w, "EVIL_OK")
	})}
	evilSrv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{serverCert}}
	go func() { _ = evilSrv.ServeTLS(evilLn, "", "") }()
	defer evilSrv.Close()
	evilURL := fmt.Sprintf("https://evil.test:%d", evilPort)
	evilWS := fmt.Sprintf("wss://evil.test:%d", evilPort)
	evilHitCount := func() int {
		evilMu.Lock()
		defer evilMu.Unlock()
		n := 0
		for _, c := range evilHits {
			n += c
		}
		return n
	}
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
		case "/redir-evil":
			http.Redirect(w, r, evilURL+"/redirected", http.StatusFound)
		case "/sub":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<!doctype html><title>g-sub</title>
<img src="%[1]s/sub-img">
<iframe src="%[1]s/sub-iframe"></iframe>
<script>navigator.sendBeacon("%[1]s/sub-beacon", "x");</script>
<script>
fetch("%[1]s/sub-fetch").then(()=>{window.__sub="LEAK"}).catch(()=>{window.__sub="blocked"});
const ws = new WebSocket("%[2]s/ws");
ws.onopen = () => { window.__evilws = "LEAK"; };
ws.onerror = () => { window.__evilws = "blocked"; };
ws.onclose = () => { if (!window.__evilws) window.__evilws = "blocked"; };
</script>SUB_OK`, evilURL, evilWS)
		case "/swfetch":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<!doctype html><title>g-swfetch</title>
<script>
navigator.serviceWorker.register("/sw.js").then(async reg => {
  await navigator.serviceWorker.ready;
  const sw = reg.active || reg.waiting || reg.installing;
  navigator.serviceWorker.addEventListener("message", e => { window.__swfetch = e.data; });
  sw.postMessage("%[1]s/sw-fetch");
}).catch(e => { window.__swfetch = "err:" + e; });
</script>SWFETCH_OK`, evilURL)
		case "/pixel":
			w.Header().Set("Content-Type", "image/gif")
			_, _ = w.Write([]byte("GIF89a"))
		case "/sw.js":
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `self.addEventListener("fetch", e => {});
self.addEventListener("message", async e => {
  try { await fetch(e.data); e.source.postMessage("LEAK"); }
  catch (_) { e.source.postMessage("blocked"); }
});`)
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
		if host == "evil.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.2")}, nil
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
		ProfileDir: e2eProfileDir(t),
		NoSandbox:  true, // network proof only; see header comment
	})
	// Cleanup order is LIFO: registered after e2eProfileDir, so the
	// browser is stopped and waited for BEFORE the profile tree is
	// removed (see e2eProfileDir).
	t.Cleanup(func() { e2eStopBrowser(t, b) })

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
		evilURL + "/nav",
		fmt.Sprintf("https://127.0.0.2:%d/nav-ip", evilPort),
	} {
		_ = b.Navigate(context.Background(), "goto", u)
		time.Sleep(1500 * time.Millisecond)
		if body := eval("document.body ? document.body.innerText : ''"); strings.Contains(body, "ORIGIN_OK") || strings.Contains(body, "EVIL_OK") {
			t.Errorf("denied navigation %s reached a destination", u)
		}
	}
	if n := evilHitCount(); n != 0 {
		t.Errorf("forbidden destination received %d hits from denied navigations", n)
	}

	// Redirect out of scope: allowed origin 302s to evil.test; the proxy
	// must refuse the redirected request and evil must see nothing.
	_ = b.Navigate(context.Background(), "goto", fmt.Sprintf("https://app.target.test:%d/redir-evil", originPort))
	time.Sleep(2 * time.Second)
	if body := eval("document.body ? document.body.innerText : ''"); strings.Contains(body, "EVIL_OK") {
		t.Error("out-of-scope redirect reached forbidden destination")
	}
	if n := evilHitCount(); n != 0 {
		t.Errorf("forbidden destination received %d hits via redirect", n)
	}

	// Subresource + fetch + WebSocket to a forbidden destination from an
	// allowed page: all refused, zero hits at the destination.
	if err := b.Navigate(context.Background(), "goto", fmt.Sprintf("https://app.target.test:%d/sub", originPort)); err != nil {
		t.Fatalf("Navigate sub: %v", err)
	}
	waitEval("document.body.innerText", "SUB_OK")
	waitEval("window.__sub || ''", "blocked")
	waitEval("window.__evilws || ''", "blocked")
	time.Sleep(time.Second)
	if n := evilHitCount(); n != 0 {
		t.Errorf("forbidden destination received %d hits via subresource/fetch/websocket", n)
	}

	// Service Worker fetch to a forbidden destination: refused inside the
	// SW context too, zero hits.
	if err := b.Navigate(context.Background(), "goto", fmt.Sprintf("https://app.target.test:%d/swfetch", originPort)); err != nil {
		t.Fatalf("Navigate swfetch: %v", err)
	}
	waitEval("document.body.innerText", "SWFETCH_OK")
	waitEval("window.__swfetch || ''", "blocked")
	if n := evilHitCount(); n != 0 {
		t.Errorf("forbidden destination received %d hits via service worker fetch", n)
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
	if n := evilHitCount(); n != 0 {
		t.Errorf("forbidden destination received %d hits in total", n)
	}
	if !t.Failed() {
		e2eEvidence(t, "ARTEX_E2E_REAL_CHROMIUM=PASS")
	}
}

// e2eProfileDir is t.TempDir with a removal that survives Chromium's
// shutdown race: Stop kills the main process, but zygote/renderer/crashpad
// children can still be unlinking SingletonSocket & friends while
// os.RemoveAll walks the tree, and a plain TempDir cleanup then fails the
// whole test with "unlinkat .../SingletonSocket: no such file or
// directory" AFTER the proof passed (go-stable, run 50576726564).
// Removal retries for up to 10s; an ENOENT for a Chromium singleton/
// runtime artefact is the race itself and is tolerated, any other error
// that persists past the deadline still fails the test — real cleanup
// failures are not masked. Register browser stop AFTER calling this
// (t.Cleanup is LIFO) so the browser is gone before removal starts.
func e2eProfileDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "artex-e2e-profile-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		deadline := time.Now().Add(10 * time.Second)
		for {
			err := os.RemoveAll(dir)
			if err == nil {
				return
			}
			if time.Now().Before(deadline) {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			if e2eChromiumArtefactGone(err) {
				if _, serr := os.Stat(dir); os.IsNotExist(serr) {
					return // tree is gone; only the artefact race remained
				}
			}
			t.Errorf("cleanup profile dir %s: %v", dir, err)
			return
		}
	})
	return dir
}

// e2eChromiumArtefactGone reports whether err is an ENOENT unlink of a
// Chromium runtime artefact (singleton lock/socket/cookie, DevTools port
// file) — files Chromium children remove themselves during shutdown.
func e2eChromiumArtefactGone(err error) bool {
	if !os.IsNotExist(err) {
		return false
	}
	for _, name := range []string{"SingletonSocket", "SingletonLock", "SingletonCookie", "DevToolsActivePort"} {
		if strings.Contains(err.Error(), name) {
			return true
		}
	}
	return false
}

// e2eStopBrowser stops the browser and waits for the main process to
// actually exit (production Stop kills without waiting; the Wait runs in
// the CDP pipe goroutine, so the exited channel is the observable signal).
// Children may outlive it briefly — e2eProfileDir's retry covers them.
func e2eStopBrowser(t *testing.T, b *sharedBrowser) {
	t.Helper()
	// Capture the exit channel before Stop clears it; waitExited reads it
	// under b.mu. Never poll cmd.ProcessState: that races cmd.Wait.
	b.mu.Lock()
	exited := b.exited
	b.mu.Unlock()
	b.Stop()
	if exited == nil {
		return
	}
	select {
	case <-exited:
	case <-time.After(10 * time.Second):
		t.Errorf("chromium main process did not exit within 10s of Stop")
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
		DNSNames:              []string{"app.target.test", "evil.test"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("127.0.0.2")},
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

// TestRealChromiumProductionSandbox launches Chromium exactly as production
// does by default — NoSandbox=false, no operator opt-in — and proves the
// browser actually starts and renders with its sandbox on (user namespaces
// on Linux). The network proof above sets NoSandbox for the test only; this
// is the separate honest check that the production default works on the
// runner. With ARTEX_E2E_REAL_REQUIRED=1 (the dedicated CI step) a sandbox
// that cannot start FAILS LOUDLY instead of skipping silently; without it,
// a host that cannot sandbox (root, userns disabled) skips with the reason.
func TestRealChromiumProductionSandbox(t *testing.T) {
	if os.Getenv("ARTEX_E2E_REAL") == "0" {
		e2eSkipOrFail(t, "ARTEX_E2E_REAL=0: real Chromium E2E opted out")
	}
	exe, err := findChromium()
	if err != nil {
		e2eSkipOrFail(t, "no Chromium discoverable: %v", err)
	}
	if os.Geteuid() == 0 {
		e2eSkipOrFail(t, "running as root: Chromium refuses to sandbox as root, production default unprovable here")
	}
	// Args contract: production default must not carry --no-sandbox.
	for _, a := range sharedBrowserArgs(t.TempDir(), "http://127.0.0.1:9", "", "linux", false) {
		if a == "--no-sandbox" || strings.HasPrefix(a, "--no-sandbox=") ||
			a == "--disable-setuid-sandbox" || strings.HasPrefix(a, "--disable-setuid-sandbox=") {
			t.Fatalf("production default args disable the sandbox: %s", a)
		}
	}
	b := newSharedBrowser(context.Background(), sharedBrowserConfig{
		Executable: exe,
		ProfileDir: e2eProfileDir(t),
		NoSandbox:  false, // production default
	})
	t.Cleanup(func() { e2eStopBrowser(t, b) })
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := b.Ensure(ctx, "g-sandbox", "http://127.0.0.1:9", "", "g-test"); err != nil {
		e2eSkipOrFail(t, "Chromium with production sandbox failed to start (user namespaces unavailable?): %v", err)
	}
	sid, conn, _, _, err := b.viewedSession(ctx)
	if err != nil {
		t.Fatalf("viewedSession: %v", err)
	}
	raw, err := conn.Call(ctx, sid, "Runtime.evaluate", map[string]any{
		"expression": "1+1", "returnByValue": true,
	})
	if err != nil {
		t.Fatalf("evaluate in sandboxed Chromium: %v", err)
	}
	if !strings.Contains(string(raw), "2") {
		t.Fatalf("unexpected evaluate result: %s", raw)
	}
	if !t.Failed() {
		e2eEvidence(t, "ARTEX_E2E_REAL_CHROMIUM_SANDBOX=PASS")
	}
}
