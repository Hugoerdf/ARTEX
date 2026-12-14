package sandbox

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

// authProxyFixture is an egress proxy with a task token in front of a
// loopback target the policy allows.
func authProxyFixture(t *testing.T, token string) (proxyAddr, socksAddr, target string) {
	t.Helper()
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Error("Proxy-Authorization leaked to target")
		}
		_, _ = io.WriteString(w, "hello-auth-target")
	}))
	t.Cleanup(targetSrv.Close)
	target = strings.TrimPrefix(targetSrv.URL, "http://")

	pol, err := NewEgressPolicy("auth-task", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	ep := NewEgressProxy(pol)
	ep.AuthToken = token
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { httpLn.Close() })
	go func() { _ = ep.httpServer.Serve(httpLn) }()
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socksLn.Close() })
	go func() { _ = ep.ServeSOCKS5(context.Background(), socksLn) }()
	return httpLn.Addr().String(), socksLn.Addr().String(), target
}

func proxyGet(t *testing.T, proxyAddr, userinfo, target string) int {
	t.Helper()
	u, err := url.Parse("http://" + userinfo + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}, Timeout: 5 * time.Second}
	resp, err := cl.Get("http://" + target + "/")
	if err != nil {
		t.Fatalf("GET via proxy: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestEgressProxyRequiresTokenHTTP(t *testing.T) {
	const token = "task-token-0123456789abcdef"
	proxyAddr, _, target := authProxyFixture(t, token)
	if code := proxyGet(t, proxyAddr, "", target); code != http.StatusProxyAuthRequired {
		t.Fatalf("no auth: status %d, want 407", code)
	}
	if code := proxyGet(t, proxyAddr, EgressProxyUser+":wrong@", target); code != http.StatusProxyAuthRequired {
		t.Fatalf("wrong token: status %d, want 407", code)
	}
	if code := proxyGet(t, proxyAddr, "other:"+token+"@", target); code != http.StatusProxyAuthRequired {
		t.Fatalf("wrong user: status %d, want 407", code)
	}
	if code := proxyGet(t, proxyAddr, EgressProxyUser+":"+token+"@", target); code != http.StatusOK {
		t.Fatalf("right token: status %d, want 200", code)
	}
	// CONNECT without auth is refused before any dial.
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("CONNECT no auth: status %d, want 407", resp.StatusCode)
	}
}

func socksConnect(t *testing.T, socksAddr, user, pass, target string) byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(conn)
	// Offer NO AUTH and user/pass; the proxy must pick user/pass.
	if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
		t.Fatal(err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(br, sel); err != nil {
		t.Fatal(err)
	}
	if sel[0] != 0x05 || sel[1] != 0x02 {
		t.Fatalf("method selection = %v, want [5 2]", sel)
	}
	auth := []byte{0x01, byte(len(user))}
	auth = append(auth, user...)
	auth = append(auth, byte(len(pass)))
	auth = append(auth, pass...)
	if _, err := conn.Write(auth); err != nil {
		t.Fatal(err)
	}
	res := make([]byte, 2)
	if _, err := io.ReadFull(br, res); err != nil {
		t.Fatal(err)
	}
	if res[1] != 0x00 {
		return res[1]
	}
	host, portStr, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	ip := net.ParseIP(host).To4()
	req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)}
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(br, reply); err != nil {
		t.Fatal(err)
	}
	return reply[1]
}

func TestEgressProxyRequiresTokenSOCKS5(t *testing.T) {
	const token = "task-token-0123456789abcdef"
	_, socksAddr, target := authProxyFixture(t, token)
	if code := socksConnect(t, socksAddr, EgressProxyUser, "wrong", target); code == 0x00 {
		t.Fatal("SOCKS5 wrong token accepted")
	}
	if code := socksConnect(t, socksAddr, "", "", target); code == 0x00 {
		t.Fatal("SOCKS5 empty credentials accepted")
	}
	if code := socksConnect(t, socksAddr, EgressProxyUser, token, target); code != 0x00 {
		t.Fatalf("SOCKS5 right token: reply %#x, want 0", code)
	}
	// A client offering only NO AUTH is refused outright (0xff).
	conn, err := net.DialTimeout("tcp", socksAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(conn, sel); err != nil {
		t.Fatal(err)
	}
	if sel[1] != 0xff {
		t.Fatalf("NO AUTH only: selection %v, want [5 255]", sel)
	}
}

// The capture direct leg is the same proxy without the chain: it must
// require the same token, so reaching it directly does not bypass
// capture. The recording proxy presents the token from the marker.
func TestCaptureDirectLegRequiresToken(t *testing.T) {
	const token = "task-token-0123456789abcdef"
	directAddr, _, target := authProxyFixture(t, token)
	if code := proxyGet(t, directAddr, "", target); code != http.StatusProxyAuthRequired {
		t.Fatalf("direct leg no auth: status %d, want 407", code)
	}
	if code := proxyGet(t, directAddr, EgressProxyUser+":"+token+"@", target); code != http.StatusOK {
		t.Fatalf("direct leg right token: status %d, want 200", code)
	}
	chain := &CaptureChain{DirectPort: 3129, Token: "capture-token", TaskID: "task-1", EgressToken: token}
	if got, want := chain.markerPassword(), "3129:capture-token:task-1:"+token; got != want {
		t.Fatalf("marker password = %q, want %q", got, want)
	}
	chain.TaskID = ""
	if got, want := chain.markerPassword(), "3129:capture-token::"+token; got != want {
		t.Fatalf("marker password without task = %q, want %q", got, want)
	}
}
