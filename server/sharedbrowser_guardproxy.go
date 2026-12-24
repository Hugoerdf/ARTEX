package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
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
// guard's own policy. It does not pin DNS answers: the guard resolves, then
// the dial resolves again (same TOCTOU the browser-direct path had; the
// production egress proxy is the pinning layer).
type guardProxy struct {
	ln    net.Listener
	guard func(context.Context, string) error
}

func startGuardProxy(guard func(context.Context, string) error) (*guardProxy, string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", fmt.Errorf("guard proxy listen: %w", err)
	}
	p := &guardProxy{ln: ln, guard: guard}
	go p.serve()
	return p, "http://" + ln.Addr().String(), nil
}

func (p *guardProxy) Close() {
	_ = p.ln.Close()
}

func (p *guardProxy) serve() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return // listener closed
		}
		go p.handle(c)
	}
}

// handle reads one proxy request, asks the guard, and only then dials.
// Anything malformed or unapproved is refused without contacting the
// destination, so a refused origin observes zero hits — handshake included.
func (p *guardProxy) handle(client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	var checkURL, dialAddr string
	if req.Method == http.MethodConnect {
		// CONNECT authority is host:port; the inner scheme is https/wss.
		// The guard policy treats https and wss identically (host scope).
		checkURL = "https://" + req.Host + "/"
		dialAddr = req.Host
		if _, _, err := net.SplitHostPort(dialAddr); err != nil {
			dialAddr = net.JoinHostPort(req.Host, "443")
		}
	} else {
		if req.URL == nil || req.URL.Host == "" || req.URL.Scheme == "" {
			writeProxyRefusal(client, http.StatusBadRequest, "absolute-form proxy request required")
			return
		}
		checkURL = req.URL.String()
		dialAddr = req.URL.Host
		if _, _, err := net.SplitHostPort(dialAddr); err != nil {
			port := "80"
			if strings.EqualFold(req.URL.Scheme, "https") || strings.EqualFold(req.URL.Scheme, "wss") {
				port = "443"
			}
			dialAddr = net.JoinHostPort(req.URL.Hostname(), port)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err = p.guard(ctx, checkURL)
	cancel()
	if err != nil {
		log.Printf("[browser] guard proxy blocked %s: %v", checkURL, err)
		writeProxyRefusal(client, http.StatusForbidden, "destination refused by egress guard")
		return
	}

	upstream, err := net.DialTimeout("tcp", dialAddr, 10*time.Second)
	if err != nil {
		writeProxyRefusal(client, http.StatusBadGateway, "dial failed")
		return
	}
	defer upstream.Close()
	_ = client.SetDeadline(time.Time{})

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

func writeProxyRefusal(c net.Conn, status int, msg string) {
	_, _ = fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(msg), msg)
}

// spliceConns copies both directions until either side ends. No deadline:
// an approved WebSocket is legitimately long-lived.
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
