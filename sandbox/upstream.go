package sandbox

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Upstream proxy support (#907): the operator's global_proxy. The panel sends
// it on each exec/MCP request (ExecRequest.UpstreamProxy); the runner hands it
// to the task's egress proxy container only (EnvUpstreamProxy), never to the
// worker, and DialPinned dials through it after the policy decision. A set
// upstream that cannot be reached, refuses auth or refuses the tunnel is an
// error: egress never falls back to a direct dial.

// MaxUpstreamProxyBytes bounds ExecRequest.UpstreamProxy.
const MaxUpstreamProxyBytes = 2048

// ParseUpstreamProxy validates an upstream proxy URL: http, https or socks5,
// a host, and no path/query/fragment. Errors never quote the value, which may
// carry credentials.
func ParseUpstreamProxy(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("upstream proxy is empty")
	}
	if len(raw) > MaxUpstreamProxyBytes {
		return nil, fmt.Errorf("upstream proxy exceeds %d bytes", MaxUpstreamProxyBytes)
	}
	if strings.ContainsFunc(raw, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, errors.New("upstream proxy contains control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("upstream proxy is not a valid URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5":
		u.Scheme = strings.ToLower(u.Scheme)
	default:
		return nil, errors.New("unsupported upstream proxy scheme (use http, https, or socks5)")
	}
	if u.Hostname() == "" {
		return nil, errors.New("upstream proxy is missing a host")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n <= 0 || n > 65535 {
			return nil, errors.New("upstream proxy port is invalid")
		}
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("upstream proxy must not carry a path, query or fragment")
	}
	u.Path = ""
	return u, nil
}

// upstreamAddr is the host:port to dial for the upstream, with the scheme's
// default port when the URL names none.
func upstreamAddr(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "socks5":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// upstreamFingerprintPart is the fingerprint contribution of an upstream
// proxy: a hash only, so credentials never land in a scope hash, label or
// annotation. Empty upstream contributes nothing, keeping the fingerprint of
// tasks that never set one.
func upstreamFingerprintPart(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	return "|upstream=" + fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))
}

// SetUpstreamProxy parses raw and makes it the policy's upstream. An empty
// raw clears it (direct dials). A parse error leaves the policy unchanged.
func (p *EgressPolicy) SetUpstreamProxy(raw string) error {
	if strings.TrimSpace(raw) == "" {
		p.UpstreamProxy = nil
		return nil
	}
	u, err := ParseUpstreamProxy(raw)
	if err != nil {
		return err
	}
	p.UpstreamProxy = u
	return nil
}

// dialUpstream opens a tunnel through p.UpstreamProxy to host:port. host is
// the name the policy approved (the upstream resolves it; the local pin was
// for the policy decision and audit), or the pinned address for IP-literal
// targets. Any failure is returned; there is no direct fallback.
func (p *EgressPolicy) dialUpstream(ctx context.Context, dialFn func(ctx context.Context, network, addr string) (net.Conn, error), host string, addr netip.Addr, port int) (net.Conn, error) {
	u := p.UpstreamProxy
	destHost := host
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && addr.IsValid() {
		destHost = addr.String()
	}
	dest := net.JoinHostPort(destHost, strconv.Itoa(port))

	conn, err := dialFn(ctx, "tcp", upstreamAddr(u))
	if err != nil {
		return nil, fmt.Errorf("dial upstream proxy: %w", err)
	}
	// Bound the handshake even when ctx has no deadline; cleared on success.
	deadline := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	fail := func(err error) (net.Conn, error) {
		conn.Close()
		return nil, err
	}
	switch u.Scheme {
	case "https":
		tconn := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tconn.HandshakeContext(ctx); err != nil {
			return fail(fmt.Errorf("upstream proxy TLS: %w", err))
		}
		conn = tconn
		fallthrough
	case "http":
		out, err := connectTunnel(conn, u, dest)
		if err != nil {
			return fail(err)
		}
		conn = out
	case "socks5":
		if err := socks5Tunnel(conn, u, destHost, port); err != nil {
			return fail(err)
		}
	default:
		return fail(fmt.Errorf("unsupported upstream proxy scheme %q", u.Scheme))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// connectTunnel issues an HTTP CONNECT to dest on conn and returns the tunnel
// connection, preserving any bytes the proxy sent past the response head.
func connectTunnel(conn net.Conn, u *url.URL, dest string) (net.Conn, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", dest, dest)
	if u.User != nil {
		pass, _ := u.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pass))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		return nil, fmt.Errorf("upstream CONNECT: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, fmt.Errorf("upstream CONNECT response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		// Drain a bounded error body so the refusal is complete, then fail:
		// a refused tunnel (auth, policy) must never become a direct dial.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, fmt.Errorf("upstream CONNECT refused: HTTP %d", resp.StatusCode)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// socks5Tunnel runs the SOCKS5 greeting, optional user/password auth and a
// CONNECT to host:port on conn (RFC 1928/1929).
func socks5Tunnel(conn net.Conn, u *url.URL, host string, port int) error {
	methods := []byte{0x00}
	if u.User != nil {
		methods = append(methods, 0x02)
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("upstream SOCKS5 greeting: %w", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		return fmt.Errorf("upstream SOCKS5 greeting response: %w", err)
	}
	if sel[0] != 0x05 {
		return errors.New("upstream SOCKS5: bad version in greeting response")
	}
	switch sel[1] {
	case 0x00:
	case 0x02:
		if u.User == nil {
			return errors.New("upstream SOCKS5: proxy demands auth but none is configured")
		}
		user := u.User.Username()
		pass, _ := u.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			return errors.New("upstream SOCKS5: credentials too long")
		}
		auth := []byte{0x01, byte(len(user))}
		auth = append(auth, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err := conn.Write(auth); err != nil {
			return fmt.Errorf("upstream SOCKS5 auth: %w", err)
		}
		var res [2]byte
		if _, err := io.ReadFull(conn, res[:]); err != nil {
			return fmt.Errorf("upstream SOCKS5 auth response: %w", err)
		}
		if res[1] != 0x00 {
			return errors.New("upstream SOCKS5: auth refused")
		}
	default:
		return fmt.Errorf("upstream SOCKS5: no acceptable auth method (0x%02x)", sel[1])
	}

	req := []byte{0x05, 0x01, 0x00}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			b := addr.As4()
			req = append(req, 0x01)
			req = append(req, b[:]...)
		} else {
			b := addr.As16()
			req = append(req, 0x04)
			req = append(req, b[:]...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("upstream SOCKS5: destination name too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portb [2]byte
	binary.BigEndian.PutUint16(portb[:], uint16(port))
	req = append(req, portb[:]...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("upstream SOCKS5 CONNECT: %w", err)
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return fmt.Errorf("upstream SOCKS5 CONNECT response: %w", err)
	}
	if head[0] != 0x05 {
		return errors.New("upstream SOCKS5: bad version in CONNECT response")
	}
	if head[1] != 0x00 {
		return fmt.Errorf("upstream SOCKS5 CONNECT refused: reply 0x%02x", head[1])
	}
	// Skip the bound address.
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x03:
		var n [1]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return fmt.Errorf("upstream SOCKS5 CONNECT response: %w", err)
		}
		skip = int(n[0])
	case 0x04:
		skip = 16
	default:
		return fmt.Errorf("upstream SOCKS5: bad address type 0x%02x in CONNECT response", head[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip+2)); err != nil {
		return fmt.Errorf("upstream SOCKS5 CONNECT response: %w", err)
	}
	return nil
}
