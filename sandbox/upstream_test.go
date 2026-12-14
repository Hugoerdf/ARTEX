package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// upstreamPolicy is an egress policy for example.com resolving to a public
// address, with raw as its upstream proxy.
func upstreamPolicy(t *testing.T, raw string) *EgressPolicy {
	t.Helper()
	p, err := NewEgressPolicy("t1", []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	if err := p.SetUpstreamProxy(raw); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDialPinnedViaHTTPUpstreamConnect(t *testing.T) {
	var gotTarget, gotAuth atomic.Value
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		br := bufio.NewReader(c)
		line, _ := br.ReadString('\n')
		gotTarget.Store(strings.TrimSpace(line))
		for {
			h, err := br.ReadString('\n')
			if err != nil || h == "\r\n" {
				break
			}
			if strings.HasPrefix(h, "Proxy-Authorization:") {
				gotAuth.Store(strings.TrimSpace(h))
			}
		}
		fmt.Fprintf(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		// Any bytes the client pipelined sit in br; echo from there.
		rest, _ := br.ReadString('\n')
		fmt.Fprintf(c, "echo:%s", rest)
		c.Close()
	}()

	p := upstreamPolicy(t, "http://user:s3cret@"+ln.Addr().String())
	conn, addr, err := p.DialPinned(context.Background(), "example.com", 443, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if addr.String() != "93.184.216.34" {
		t.Fatalf("pinned addr = %s, want the audited resolution", addr)
	}
	fmt.Fprintf(conn, "ping\n")
	out, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || out != "echo:ping\n" {
		t.Fatalf("tunnel echo = %q, %v", out, err)
	}
	if got := gotTarget.Load(); got != "CONNECT example.com:443 HTTP/1.1" {
		t.Fatalf("CONNECT line = %v", got)
	}
	wantAuth := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("user:s3cret"))
	if got := gotAuth.Load(); got != wantAuth {
		t.Fatalf("auth header = %v, want %q", got, wantAuth)
	}
}

func TestDialPinnedUpstreamDownFailsClosedNoDirectDial(t *testing.T) {
	// Destination listener: a direct fallback would land here.
	dest, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dest.Close()
	var destHits atomic.Int32
	go func() {
		for {
			c, err := dest.Accept()
			if err != nil {
				return
			}
			destHits.Add(1)
			c.Close()
		}
	}()
	destPort := dest.Addr().(*net.TCPAddr).Port

	// A port nothing listens on: the upstream is down.
	down, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	downAddr := down.Addr().String()
	down.Close()

	p, err := NewEgressPolicy("t1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Never = nil // test destination is a loopback listener; production policies hard-deny it
	if err := p.SetUpstreamProxy("http://" + downAddr); err != nil {
		t.Fatal(err)
	}
	_, _, err = p.DialPinned(context.Background(), "127.0.0.1", destPort, "test")
	if err == nil {
		t.Fatal("upstream down must error, not dial directly")
	}
	if !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("error = %v, want ErrEgressUpstream", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := destHits.Load(); n != 0 {
		t.Fatalf("destination got %d direct connections, want 0", n)
	}
}

func TestDialPinnedPolicyRefusalNeverTouchesUpstream(t *testing.T) {
	var hits atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			c.Close()
		}
	}()
	upstream := "http://" + ln.Addr().String()

	// Out of scope.
	p := upstreamPolicy(t, upstream)
	if _, _, err := p.DialPinned(context.Background(), "other.example", 443, "test"); err == nil {
		t.Fatal("out-of-scope host must be refused")
	}
	// Deny rule wins over scope.
	if err := p.SetDeny([]DenyRule{{Kind: "exact_domain", Pattern: "example.com"}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.DialPinned(context.Background(), "example.com", 443, "test"); err == nil {
		t.Fatal("denied host must be refused")
	}
	time.Sleep(50 * time.Millisecond)
	if n := hits.Load(); n != 0 {
		t.Fatalf("upstream got %d connections for refused destinations, want 0", n)
	}
}

func TestDialPinnedViaSOCKS5Upstream(t *testing.T) {
	var gotUser, gotDest atomic.Value
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		head := make([]byte, 2)
		if _, err := io.ReadFull(br, head); err != nil {
			return
		}
		methods := make([]byte, int(head[1]))
		if _, err := io.ReadFull(br, methods); err != nil {
			return
		}
		c.Write([]byte{0x05, 0x02}) // user/password
		authHead := make([]byte, 2)
		if _, err := io.ReadFull(br, authHead); err != nil {
			return
		}
		user := make([]byte, int(authHead[1]))
		io.ReadFull(br, user)
		plen := make([]byte, 1)
		io.ReadFull(br, plen)
		pass := make([]byte, int(plen[0]))
		io.ReadFull(br, pass)
		gotUser.Store(string(user) + ":" + string(pass))
		c.Write([]byte{0x01, 0x00})
		req := make([]byte, 4)
		if _, err := io.ReadFull(br, req); err != nil {
			return
		}
		if req[3] != 0x03 {
			return
		}
		nlen := make([]byte, 1)
		io.ReadFull(br, nlen)
		name := make([]byte, int(nlen[0]))
		io.ReadFull(br, name)
		port := make([]byte, 2)
		io.ReadFull(br, port)
		gotDest.Store(fmt.Sprintf("%s:%d", name, int(port[0])<<8|int(port[1])))
		c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		line, _ := br.ReadString('\n')
		fmt.Fprintf(c, "echo:%s", line)
	}()

	p := upstreamPolicy(t, "socks5://user:s3cret@"+ln.Addr().String())
	conn, _, err := p.DialPinned(context.Background(), "example.com", 8443, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "ping\n")
	out, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || out != "echo:ping\n" {
		t.Fatalf("tunnel echo = %q, %v", out, err)
	}
	if got := gotUser.Load(); got != "user:s3cret" {
		t.Fatalf("socks auth = %v", got)
	}
	if got := gotDest.Load(); got != "example.com:8443" {
		t.Fatalf("socks dest = %v", got)
	}
}

func TestDialPinnedUpstreamConnectRefusedFailsClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			h, err := br.ReadString('\n')
			if err != nil || h == "\r\n" {
				break
			}
		}
		fmt.Fprintf(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
	}()
	p := upstreamPolicy(t, "http://user:wrong@"+ln.Addr().String())
	if _, _, err := p.DialPinned(context.Background(), "example.com", 443, "test"); err == nil ||
		!strings.Contains(err.Error(), "407") {
		t.Fatalf("refused CONNECT error = %v, want a 407 refusal", err)
	}
}

func TestParseUpstreamProxyValidation(t *testing.T) {
	for _, raw := range []string{
		"http://proxy.example:3128", "https://user:pass@proxy.example",
		"socks5://127.0.0.1:1080", "http://[::1]:3128",
	} {
		if _, err := ParseUpstreamProxy(raw); err != nil {
			t.Errorf("ParseUpstreamProxy(%q) = %v", raw, err)
		}
	}
	for _, raw := range []string{
		"", "ftp://user:s3cret@proxy.example:21", "proxy.example:3128",
		"http://", "http://proxy.example:99999", "http://proxy.example/path",
		"http://proxy.example/?q=1",
	} {
		_, err := ParseUpstreamProxy(raw)
		if err == nil {
			t.Errorf("ParseUpstreamProxy(%q) accepted", raw)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("ParseUpstreamProxy(%q) error leaks credentials: %v", raw, err)
		}
	}
}

func TestValidateExecRequestUpstreamProxy(t *testing.T) {
	req := ExecRequest{Argv: []string{"true"}, UpstreamProxy: "socks5://user:s3cret@127.0.0.1:1080"}
	if err := ValidateExecRequest(&req); err != nil {
		t.Fatal(err)
	}
	req.UpstreamProxy = "ftp://user:s3cret@proxy.example:21"
	err := ValidateExecRequest(&req)
	if err == nil {
		t.Fatal("invalid upstream scheme accepted")
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("validation error leaks credentials: %v", err)
	}
}

func TestUpstreamFingerprintPartHidesCredentials(t *testing.T) {
	raw := "http://user:s3cret@proxy.example:3128"
	part := upstreamFingerprintPart(raw)
	if part == "" || strings.Contains(part, "s3cret") || strings.Contains(part, "proxy.example") {
		t.Fatalf("fingerprint part = %q, want a bare hash", part)
	}
	if upstreamFingerprintPart("") != "" {
		t.Fatal("empty upstream must keep the old fingerprint")
	}
	if upstreamFingerprintPart(raw) == upstreamFingerprintPart("http://user:other@proxy.example:3128") {
		t.Fatal("credential change must change the fingerprint")
	}
}

// The upstream env belongs to the proxy pod only, never the worker pod.
func TestKubeProxyPodUpstreamEnvOnlyOnProxy(t *testing.T) {
	b := &KubernetesBackend{}
	kt := &kubeTask{taskID: "t1", hash: kubeTaskHash("t1"), scopeHash: "x"}
	raw := "http://user:s3cret@proxy.example:3128"
	obj, err := b.proxyPodObj("artex-p-x", kt, []string{"example.com"}, nil, nil, raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(fmt.Sprint(obj), EnvUpstreamProxy) {
		t.Fatal("proxy pod env missing upstream proxy")
	}
	if strings.Contains(fmt.Sprint(b.workerPodObj("artex-w-x", kt)), "s3cret") {
		t.Fatal("worker pod env carries upstream credentials")
	}
}

// An https upstream that does not speak TLS fails the handshake closed:
// no CONNECT in clear, no direct fallback.
func TestDialPinnedHTTPSUpstreamTLSFailureFailsClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		io.Copy(io.Discard, c)
	}()
	p := upstreamPolicy(t, "https://"+ln.Addr().String())
	_, _, err = p.DialPinned(context.Background(), "example.com", 443, "test")
	if err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("https upstream to plain server error = %v, want TLS failure", err)
	}
}
