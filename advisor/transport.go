package advisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// maxResponseBytes caps an advisor reply; advice is small by design.
const maxResponseBytes = 256 << 10

// decodeResponse strictly decodes a ReviewResponse: unknown fields (for
// example a model inventing "command", "tool_call" or "grant") are an
// error, not silently ignored — the advisor has no executable channel.
func decodeResponse(r io.Reader) (ReviewResponse, error) {
	dec := json.NewDecoder(io.LimitReader(r, maxResponseBytes))
	dec.DisallowUnknownFields()
	var resp ReviewResponse
	if err := dec.Decode(&resp); err != nil {
		return ReviewResponse{}, fmt.Errorf("advisor: decode response: %w", err)
	}
	return resp, nil
}

// APIKeyAdvisor talks to any model gateway over generic HTTP JSON with a
// bearer API key. Vendor independence: the endpoint is operator-chosen
// (OpenAI-compatible gateways, Anthropic proxies, local models, ...);
// the key is read from the named environment variable at call time and
// never stored, logged or sent anywhere but the Authorization header.
type APIKeyAdvisor struct {
	Endpoint  string // POST target accepting ReviewRequest JSON
	APIKeyEnv string // env var holding the key; empty = no auth header
	Client    *http.Client
}

func (a APIKeyAdvisor) Review(ctx context.Context, req ReviewRequest) (ReviewResponse, error) {
	// Defence in depth: redact here too, not only in Chain, so a direct
	// caller can never send credentials. Redaction is idempotent.
	req = RedactRequest(req)
	if a.Endpoint == "" {
		return ReviewResponse{}, fmt.Errorf("advisor: api endpoint not configured")
	}
	// The request carries plan context and possibly a bearer key: plain
	// http is only acceptable to a loopback bridge on this machine.
	if u, err := url.Parse(a.Endpoint); err != nil || u.Host == "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
		return ReviewResponse{}, fmt.Errorf("advisor: endpoint must be https (http only to loopback): %q", redactText(a.Endpoint))
	}
	body, err := json.Marshal(req)
	if err != nil {
		return ReviewResponse{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Endpoint, bytes.NewReader(body))
	if err != nil {
		return ReviewResponse{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if a.APIKeyEnv != "" {
		if key := os.Getenv(a.APIKeyEnv); key != "" {
			httpReq.Header.Set("Authorization", "Bearer "+key)
		}
	}
	client := a.Client
	if client == nil {
		client = &http.Client{Timeout: 60 * time.Second}
	}
	// Never follow redirects: a 3xx could re-send the plan body (and,
	// for a same-host hop, the bearer key) to plain http or another
	// host. The 3xx surfaces as a non-200 status below instead.
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	httpResp, err := noRedirect.Do(httpReq)
	if err != nil {
		// url.Error echoes the full endpoint, userinfo included.
		return ReviewResponse{}, fmt.Errorf("advisor: api call: %s", redactText(err.Error()))
	}
	defer httpResp.Body.Close()
	if httpResp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(httpResp.Body, 4096))
		return ReviewResponse{}, fmt.Errorf("advisor: api status %d", httpResp.StatusCode)
	}
	return decodeResponse(httpResp.Body)
}

// LinkChannel is the reply-by-link mode: the Core publishes the review
// request and receives the answer through a link the operator (or an
// external model session) replies on. No API key and no vendor SDK are
// involved; the same ReviewRequest/ReviewResponse schema travels.
type LinkChannel interface {
	// Publish makes the request available and returns its link/reference.
	Publish(ctx context.Context, req ReviewRequest) (string, error)
	// Await blocks until the reply for requestID arrives or ctx ends.
	Await(ctx context.Context, requestID string) (ReviewResponse, error)
}

// LinkAdvisor adapts a LinkChannel to the Advisor interface.
type LinkAdvisor struct {
	Channel LinkChannel
	// OnLink, if set, is told the published link (e.g. to surface it to
	// the operator). It receives no secrets.
	OnLink func(requestID, link string)
}

func (a LinkAdvisor) Review(ctx context.Context, req ReviewRequest) (ReviewResponse, error) {
	if a.Channel == nil {
		return ReviewResponse{}, fmt.Errorf("advisor: link channel not configured")
	}
	link, err := a.Channel.Publish(ctx, RedactRequest(req))
	if err != nil {
		return ReviewResponse{}, fmt.Errorf("advisor: publish link request: %w", err)
	}
	if a.OnLink != nil {
		a.OnLink(req.RequestID, link)
	}
	return a.Channel.Await(ctx, req.RequestID)
}

// FileLinkChannel is a filesystem reply-by-link channel: Publish writes
// <dir>/<request_id>.request.json and returns its path as the link;
// whoever answers (operator UI, external model bridge) writes
// <dir>/<request_id>.response.json, which Await polls for. Request IDs
// are validated so they can never escape the directory.
type FileLinkChannel struct {
	Dir          string
	PollInterval time.Duration // 0 = 500ms
}

func (c FileLinkChannel) path(requestID, suffix string) (string, error) {
	if requestID == "" || strings.ContainsAny(requestID, "/\\") || strings.Contains(requestID, "..") {
		return "", fmt.Errorf("advisor: invalid request_id %q", requestID)
	}
	return filepath.Join(c.Dir, requestID+suffix), nil
}

func (c FileLinkChannel) Publish(ctx context.Context, req ReviewRequest) (string, error) {
	p, err := c.path(req.RequestID, ".request.json")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return "", err
	}
	body, err := json.MarshalIndent(RedactRequest(req), "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(p, body, 0o600); err != nil {
		return "", err
	}
	return p, nil
}

func (c FileLinkChannel) Await(ctx context.Context, requestID string) (ReviewResponse, error) {
	p, err := c.path(requestID, ".response.json")
	if err != nil {
		return ReviewResponse{}, err
	}
	interval := c.PollInterval
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	for {
		f, err := os.Open(p)
		switch {
		case err == nil:
			resp, derr := decodeResponse(f)
			f.Close()
			if derr == nil {
				return resp, nil
			}
			if !errors.Is(derr, io.EOF) && !errors.Is(derr, io.ErrUnexpectedEOF) &&
				!strings.Contains(derr.Error(), "unexpected end of JSON input") {
				return ReviewResponse{}, derr
			}
			// empty/partial file: the reply is still being written; keep
			// polling instead of returning an empty response.
		case !os.IsNotExist(err):
			return ReviewResponse{}, err
		}
		select {
		case <-ctx.Done():
			return ReviewResponse{}, ctx.Err()
		case <-time.After(interval):
		}
	}
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
