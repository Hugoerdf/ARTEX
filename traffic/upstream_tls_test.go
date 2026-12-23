package traffic

import (
	"bufio"
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// httpsConnectProxy is a global egress proxy served over TLS with a
// self-signed certificate (httptest). It records every CONNECT it receives,
// with the Proxy-Authorization it was sent, and tunnels it.
func httpsConnectProxy(t *testing.T) (proxyURL string, cert *x509.Certificate, connects func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		seen = append(seen, r.Host+" "+r.Header.Get("Proxy-Authorization"))
		mu.Unlock()
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer up.Close()
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { _, _ = io.Copy(up, client) }()
		_, _ = io.Copy(client, up)
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	u.User = url.UserPassword("u", "p")
	return u.String(), srv.Certificate(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// The global HTTPS egress proxy's certificate is verified before the proxy
// credentials are sent: a self-signed certificate is refused and the proxy
// never sees a CONNECT, let alone the credentials. With the proxy's CA
// trusted the same dial tunnels and the credentials arrive.
func TestOpenUpstreamHTTPSProxyVerifiesCertificate(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "target %s", r.Host)
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")

	proxyURL, cert, connects := httpsConnectProxy(t)
	tr := &Traffic{}
	if err := tr.SetUpstreamProxy(proxyURL); err != nil {
		t.Fatal(err)
	}

	conn, err := tr.openUpstream(context.Background(), "tcp", targetAddr)
	if err == nil {
		conn.Close()
		t.Fatal("openUpstream through an HTTPS proxy with a self-signed certificate succeeded, want refusal")
	}
	if got := connects(); len(got) != 0 {
		t.Fatalf("the unverified proxy saw %q, want no CONNECT and no credentials", got)
	}

	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tr.upstreamRoots = pool
	conn, err = tr.openUpstream(context.Background(), "tcp", targetAddr)
	if err != nil {
		t.Fatalf("openUpstream with the proxy CA trusted: %v", err)
	}
	defer conn.Close()
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetAddr); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "target "+targetAddr {
		t.Fatalf("through the verified proxy: %d %q", resp.StatusCode, body)
	}
	// "dTpw" is base64("u:p"), sent only after verification.
	if got, want := connects(), []string{targetAddr + " Basic dTpw"}; len(got) != 1 || got[0] != want[0] {
		t.Fatalf("the verified proxy saw %q, want %q", got, want)
	}
}

// The same holds on the recording proxy's own path, not only a pin's:
// go-mitmproxy is handed the loopback leg for an HTTPS global proxy, never
// the proxy itself, so its SslInsecure (for target certificates) cannot
// skip verifying the proxy it sends credentials to.
func TestRecordingProxyHTTPSUpstreamVerifiesCertificate(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "target %s", r.Host)
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")

	proxyURL, cert, connects := httpsConnectProxy(t)
	tr, _, recordingURL := startProxy(t)
	if err := tr.SetUpstreamProxy(proxyURL); err != nil {
		t.Fatal(err)
	}
	client := proxyClient(t, tr, recordingURL)

	resp, err := client.Get(target.URL + "/")
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatalf("request through an unverified HTTPS upstream proxy succeeded: %d %q", resp.StatusCode, body)
		}
	}
	if got := connects(); len(got) != 0 {
		t.Fatalf("the unverified proxy saw %q, want no CONNECT and no credentials", got)
	}

	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tr.upstreamRoots = pool
	resp, err = client.Get(target.URL + "/")
	if err != nil {
		t.Fatalf("request with the proxy CA trusted: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "target "+targetAddr {
		t.Fatalf("through the verified proxy: %d %q", resp.StatusCode, body)
	}
	if got, want := connects(), []string{targetAddr + " Basic dTpw"}; len(got) != 1 || got[0] != want[0] {
		t.Fatalf("the verified proxy saw %q, want %q", got, want)
	}
}
