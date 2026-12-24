package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// guardProxy is the enforcement point for traffic CDP interception cannot
// see. Chromium never surfaces a WebSocket handshake as Fetch.requestPaused,
// and Network.setBlockedURLs patterns — although armed per session as
// defence in depth — are not consulted for the handshake in the Chromium
// builds we run (CI browser-negatives: refused origin received the GET /ws
// handshake despite a correct catch-all block pattern; the pattern semantics
// themselves were verified against the URLPattern spec). A handshake is an
// HTTP request, so routing the browser through a proxy puts it back in a
// path where the guard decides before any byte reaches the destination:
// plain ws:// arrives as an absolute-form GET, wss:// and https:// as
// CONNECT, plain http:// as absolute-form. In production the mandatory
// egress proxy already plays this role; this internal proxy exists for
// guarded runs without an external proxy (the E2E guard test, non-sandbox
// guarded use) so the guard is never silently weaker there.
//
// The listener is loopback-only and forwards only destinations the guard
// approves, so another local process using it gains nothing beyond the
// guard's own policy. When a pinned dialer is supplied (production), the
// connection goes to the exact IP the policy validated — no second DNS
// resolution between check and dial. Tunnels are registered so Close
// (browser stop / guard revocation) tears them down instead of leaving
// approved sockets alive under a revoked policy, carry a maximum
// lifetime, and simultaneous connections are capped.
const (
	guardProxyMaxConns     = 64
	guardProxyTunnelMaxAge = time.Hour
)

// guardDialFunc dials host:port after policy validation, pinning the
// validated IP. checkURL is the full URL the guard approved.
type guardDialFunc func(ctx context.Context, checkURL, host string, port int) (net.Conn, error)

type guardProxy struct {
	ln    net.Listener
	guard func(context.Context, string) error
	dial  guardDialFunc // nil = resolve once and dial that IP (test guards)

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool
	sem    chan struct{}
}

func startGuardProxy(guard func(context.Context, string) error) (*guardProxy, string, error) {
	return startGuardProxyDial(guard, nil)
}

func startGuardProxyDial(guard func(context.Context, string) error, dial guardDialFunc) (*guardProxy, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", fmt.Errorf("guard proxy listen: %w", err)
	}
	p := &guardProxy{ln: ln, guard: guard, dial: dial,
		conns: map[net.Conn]struct{}{}, sem: make(chan struct{}, guardProxyMaxConns)}
	go p.serve()
	return p, "http://" + ln.Addr().String(), nil
}

// Close stops listening and tears down every live tunnel.
func (p *guardProxy) Close() {
	p.mu.Lock()
	p.closed = true
	conns := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	_ = p.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (p *guardProxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *guardProxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *guardProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return // listener closed
		}
		select {
		case p.sem <- struct{}{}:
			go func() {
				defer func() { <-p.sem }()
				p.handle(c)
			}()
		default:
			writeProxyRefusal(c, http.StatusServiceUnavailable, "guard proxy connection limit")
			_ = c.Close()
		}
	}
}

// handle reads one proxy request, asks the guard, and only then dials.
// Anything malformed or unapproved is refused without contacting the
// destination, so a refused origin observes zero hits — handshake included.
func (p *guardProxy) handle(client net.Conn) {
	if !p.track(client) {
		_ = client.Close()
		return
	}
	defer p.untrack(client)
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	var checkURL, host string
	port := 0
	if req.Method == http.MethodConnect {
		// CONNECT authority is host:port; the inner scheme is https/wss.
		// The guard policy treats https and wss identically (host scope).
		checkURL = "https://" + req.Host + "/"
		host, port = splitHostPortDefault(req.Host, 443)
	} else {
		if req.URL == nil || req.URL.Host == "" || req.URL.Scheme == "" {
			writeProxyRefusal(client, http.StatusBadRequest, "absolute-form proxy request required")
			return
		}
		checkURL = req.URL.String()
		def := 80
		if strings.EqualFold(req.URL.Scheme, "https") || strings.EqualFold(req.URL.Scheme, "wss") {
			def = 443
		}
		host, port = req.URL.Hostname(), def
		if ps := req.URL.Port(); ps != "" {
			port, _ = strconv.Atoi(ps)
		}
	}
	if host == "" || port <= 0 || port > 65535 {
		writeProxyRefusal(client, http.StatusBadRequest, "invalid destination")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err = p.guard(ctx, checkURL)
	cancel()
	if err != nil {
		log.Printf("[browser] guard proxy blocked %s: %v", checkURL, err)
		writeProxyRefusal(client, http.StatusForbidden, "destination refused by egress guard")
		return
	}

	dialCtx, dialCancel := context.WithTimeout(context.Background(), 15*time.Second)
	upstream, err := p.dialPinned(dialCtx, checkURL, host, port)
	dialCancel()
	if err != nil {
		writeProxyRefusal(client, http.StatusBadGateway, "dial failed")
		return
	}
	if !p.track(upstream) {
		_ = upstream.Close()
		return
	}
	defer p.untrack(upstream)
	defer upstream.Close()
	// Approved tunnels are long-lived but not immortal: a hard lifetime
	// cap plus Close-teardown bounds a revoked policy's residue.
	deadline := time.Now().Add(guardProxyTunnelMaxAge)
	_ = client.SetDeadline(deadline)
	_ = upstream.SetDeadline(deadline)

	if req.Method == http.MethodConnect {
		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
	} else {
		// Forward in origin form; the absolute form was for us.
		req.RequestURI = req.URL.RequestURI()
		req.URL.Scheme, req.URL.Host = "", ""
		req.Header.Del("Proxy-Connection")
		if err := req.Write(upstream); err != nil {
			return
		}
	}
	// Bytes already buffered past the request head belong to the tunnel
	// (e.g. a pipelined frame); flush them before splicing.
	if n := br.Buffered(); n > 0 {
		if _, err := io.CopyN(upstream, br, int64(n)); err != nil {
			return
		}
	}
	spliceConns(client, upstream)
}

// dialPinned uses the policy dialer when present (validated IP, no
// re-resolution); otherwise it resolves once and dials that exact IP
// instead of handing the hostname to a second resolver inside Dial.
func (p *guardProxy) dialPinned(ctx context.Context, checkURL, host string, port int) (net.Conn, error) {
	if p.dial != nil {
		return p.dial(ctx, checkURL, host, port)
	}
	if ip := net.ParseIP(host); ip != nil {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	var d net.Dialer
	var lastErr error
	for _, a := range addrs {
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(a.IP.String(), strconv.Itoa(port)))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func splitHostPortDefault(authority string, def int) (string, int) {
	h, ps, err := net.SplitHostPort(authority)
	if err != nil {
		return strings.Trim(authority, "[]"), def
	}
	port, err := strconv.Atoi(ps)
	if err != nil {
		return h, 0
	}
	return h, port
}

func writeProxyRefusal(c net.Conn, status int, msg string) {
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(msg), msg)
}

// spliceConns copies both directions until either side ends, the tunnel
// lifetime cap hits, or Close tears the conns down.
func spliceConns(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(a, b)
		if tc, ok := a.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(b, a)
		if tc, ok := b.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}
