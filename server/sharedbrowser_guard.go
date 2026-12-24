package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/google/uuid"
)

// sharedBrowserToolNote is appended to the description of every browser MCP tool
// while the shared browser is on, so the model knows the operator can see and
// take over the page, and what to do at a CAPTCHA.
const sharedBrowserToolNote = "\nThis browser is shared with the human operator, who watches it live and can take over. " +
	"At a CAPTCHA, a \"verify you are human\" page, an email/SMS code or a 2FA prompt: do not try to solve or bypass it; " +
	"call ask_operator (attach a screenshot) and the operator completes it in this same browser, then continue after their reply."

// isSharedBrowserMCP reports whether an MCP row is the browser MCP the shared
// browser takes over: the seeded "browser" server running Playwright MCP.
func isSharedBrowserMCP(m *db.MCPServer) bool {
	if m == nil || m.Name != browserMCPName || m.Transport != "stdio" {
		return false
	}
	line := m.Command + " " + strings.Join(jsonStrSlice(m.Args), " ")
	return strings.Contains(line, "playwright-mcp") || strings.Contains(line, "@playwright/mcp")
}

// browserMCPProxy reads the proxy that syncBrowserMCPProxy put on the row, and
// the recording proxy CA PEM path (NODE_EXTRA_CA_CERTS) when capture is on.
// Chromium trusts only that CA's SPKI pin (--ignore-certificate-errors-spki-list)
// rather than disabling certificate verification globally.
func browserMCPProxy(args []string, env map[string]string) (proxy string, caCertPath string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" && i+1 < len(args) {
			proxy = args[i+1]
			i++
		} else if v, ok := strings.CutPrefix(a, "--proxy-server="); ok {
			proxy = v
		}
	}
	if proxy != "" && env != nil {
		caCertPath = strings.TrimSpace(env["NODE_EXTRA_CA_CERTS"])
	}
	return proxy, caCertPath
}

// isPreparedSharedBrowserMCP reports whether the row is the known Playwright
// browser MCP pointed at the per-run authenticated CDP proxy. Requiring a
// loopback endpoint prevents this exception from becoming a general stdio
// escape hatch in ARTEX_SANDBOX=required mode.
func isPreparedSharedBrowserMCP(m *db.MCPServer) bool {
	if !isSharedBrowserMCP(m) {
		return false
	}
	// The endpoint (with its per-run token) travels in the child env, never
	// argv: /proc/<pid>/cmdline is world-readable, environ is owner-only.
	endpoint := jsonStrMap(m.Env)["PLAYWRIGHT_MCP_CDP_ENDPOINT"]
	if endpoint == "" {
		return false
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "ws" || u.Hostname() != "127.0.0.1" || u.Port() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	return len(parts) == 4 && parts[0] == "cdp" && parts[1] != "" && parts[2] == "devtools" && parts[3] == "browser"
}

// sharedBrowserMCPArgs rewrites the browser MCP's arguments to drive the shared
// browser: launch options that no longer apply (headless, isolated profile, proxy,
// a browser binary or profile of its own) are dropped. The authenticated CDP
// endpoint is NOT put in argv (world-readable via /proc/<pid>/cmdline); it goes
// in PLAYWRIGHT_MCP_CDP_ENDPOINT in the child env instead.
func sharedBrowserMCPArgs(args []string) []string {
	withValue := map[string]bool{
		"--proxy-server": true, "--proxy-bypass": true, "--user-data-dir": true, "--cdp-endpoint": true,
		"--executable-path": true, "--storage-state": true, "--device": true, "--user-agent": true,
	}
	flags := map[string]bool{"--headless": true, "--isolated": true, "--headed": true}
	out := make([]string, 0, len(args)+2)
	for i := 0; i < len(args); i++ {
		a := args[i]
		name, _, hasEq := strings.Cut(a, "=")
		if flags[name] {
			continue
		}
		if withValue[name] {
			if !hasEq {
				i++ // its value is the next argument
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

// browserRunHolder names the agent run for the browser lease: the worker intent
// when there is one (the key ask_operator uses too), else the task and agent, the
// chat session, or a per-run id.
func browserRunHolder(ri agent.RunInfo, agentKey string) (key, label string) {
	switch {
	case ri.TaskID != 0 && ri.IntentID != 0:
		return fmt.Sprintf("t%d/i%d", ri.TaskID, ri.IntentID), fmt.Sprintf("task %d · intent %d (%s)", ri.TaskID, ri.IntentID, agentKey)
	case ri.TaskID != 0:
		return fmt.Sprintf("t%d/%s", ri.TaskID, agentKey), fmt.Sprintf("task %d (%s)", ri.TaskID, agentKey)
	case ri.SessionID != "":
		return "chat/" + ri.SessionID, fmt.Sprintf("chat (%s)", agentKey)
	}
	return "run/" + uuid.NewString(), agentKey
}

// browserProfileScope returns the isolated profile directory name for a run:
// per task ("task-<id>"), per chat session ("session-<sanitized>"), or a fresh
// ephemeral scope when neither is present. Different tasks and sessions never
// share cookies, storage, or history.
func browserProfileScope(ri agent.RunInfo) string {
	switch {
	case ri.TaskID != 0:
		return fmt.Sprintf("task-%d", ri.TaskID)
	case strings.TrimSpace(ri.SessionID) != "":
		return "session-" + sanitizeProfileScope(ri.SessionID)
	}
	return "run-" + sanitizeProfileScope(uuid.NewString())
}

// sanitizeProfileScope restricts a profile scope segment to [A-Za-z0-9_-]
// (max 64 bytes) so untrusted session IDs can never traverse out of ProfileDir.
func sanitizeProfileScope(in string) string {
	var b strings.Builder
	for i := 0; i < len(in) && b.Len() < 64; i++ {
		c := in[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_-")
	if out == "" {
		return "default"
	}
	return out
}

// sharedBrowserTool wraps one browser MCP tool with the shared-browser gate:
// operator control, the one-run-at-a-time lease, and the CAPTCHA handoff.
type sharedBrowserTool struct {
	actool.CoreTool
	b      *sharedBrowser
	holder string
	label  string
}

func (t *sharedBrowserTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if agent.SandboxRequired() {
		if err := sandboxCheckBrowserInput(ctx, t.Name(), in); err != nil {
			return actool.Errorf(fmt.Sprintf("sandbox browser navigation blocked: %v", err)), nil
		}
	}
	if t.b != nil {
		if refusal := t.b.AgentGate(ctx, t.holder, t.label, t.Name()); refusal != "" {
			return actool.Errorf(refusal), nil
		}
	}
	return t.CoreTool.Call(ctx, in, tc)
}

// sandboxCheckBrowserInput extracts every URL argument from a browser MCP tool
// invocation and enforces the task's sandbox.EgressPolicy (deny by default;
// blocks non-scope IPs, IMDS, loopback, RFC1918, non-scope domains, and
// dangerous schemes like file:// or chrome://).
func sandboxCheckBrowserInput(ctx context.Context, toolName string, raw json.RawMessage) error {
	info, _ := agent.ResolveSandboxRunInfo(ctx)
	policy, err := sandbox.NewPanelEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		return fmt.Errorf("invalid task egress policy: %w", err)
	}
	urls := extractBrowserInputURLs(toolName, raw)
	for _, u := range urls {
		if err := policy.CheckURL(ctx, u); err != nil {
			return err
		}
	}
	return nil
}

func extractBrowserInputURLs(toolName string, raw json.RawMessage) []string {
	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	navTool := strings.Contains(strings.ToLower(toolName), "navigat") ||
		strings.Contains(strings.ToLower(toolName), "goto") ||
		strings.Contains(strings.ToLower(toolName), "open")
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				walk(strings.ToLower(k), val)
			}
		case []any:
			for _, item := range x {
				walk(key, item)
			}
		case string:
			s := strings.TrimSpace(x)
			if s == "" {
				return
			}
			if key == "url" || key == "href" || key == "uri" || key == "target_url" || key == "target" {
				add(s)
				return
			}
			low := strings.ToLower(s)
			if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") ||
				strings.HasPrefix(low, "ws://") || strings.HasPrefix(low, "wss://") ||
				strings.HasPrefix(low, "file://") || strings.HasPrefix(low, "chrome://") ||
				strings.HasPrefix(low, "javascript:") || (navTool && strings.Contains(s, "://")) {
				add(s)
			}
		}
	}
	walk("", parsed)
	return out
}

// AcceptsRawInput forwards the wrapped tool's opt-out of the harness schema check.
func (t *sharedBrowserTool) AcceptsRawInput() bool {
	r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool })
	return ok && r.AcceptsRawInput()
}

// prepareSharedBrowserMCP starts (or reuses) the shared browser for the run's
// isolated task/session profile, issues a per-run authenticated CDP proxy token,
// and returns a copy of the MCP row pointed at that authenticated endpoint plus
// a revoke callback for cleanup. ok is false when the browser could not start.
func prepareSharedBrowserMCP(ctx context.Context, b *sharedBrowser, m *db.MCPServer, ri agent.RunInfo, holder string) (*db.MCPServer, bool, func()) {
	args := jsonStrSlice(m.Args)
	proxy, caCertPath := browserMCPProxy(args, jsonStrMap(m.Env))
	scope := browserProfileScope(ri)
	if agent.SandboxRequired() {
		// Egress is mandatory, not optional: without the controlled proxy
		// the panel-hosted browser would reach the network directly,
		// outside the task policy. Fail closed; no private fallback.
		if err := requireBrowserEgress(proxy); err != nil {
			logSharedBrowserFallback(err)
			return m, false, nil
		}
		guard, guardID, wsPatterns, err := browserNetGuard(ctx)
		if err != nil {
			logSharedBrowserFallback(err)
			return m, false, nil
		}
		if err := b.EnsureWithNetGuard(ctx, scope, proxy, caCertPath, holder, guardID, guard, wsPatterns); err != nil {
			logSharedBrowserFallback(err)
			return m, false, nil
		}
	} else if err := b.Ensure(ctx, scope, proxy, caCertPath, holder); err != nil {
		logSharedBrowserFallback(err)
		return m, false, nil
	}
	endpoint, revoke, err := b.IssueMCPEndpoint(holder)
	if err != nil {
		logSharedBrowserFallback(err)
		return m, false, nil
	}
	cp := *m
	cp.Args = encodeJSON(sharedBrowserMCPArgs(args))
	env := jsonStrMap(m.Env)
	env["PLAYWRIGHT_MCP_CDP_ENDPOINT"] = endpoint
	cp.Env = encodeJSON(env)
	return &cp, true, revoke
}

// logSharedBrowserFallback logs a failed shared-browser start once per distinct
// error, so a missing Chromium does not repeat on every agent run.
func logSharedBrowserFallback(err error) {
	logExecOnce("[browser] shared browser unavailable, agents fall back to a private headless browser: %v", err)
}

// requireBrowserEgress fails closed when a sandbox-required run has no
// controlled egress proxy for the browser.
func requireBrowserEgress(proxy string) error {
	if strings.TrimSpace(proxy) == "" {
		return errors.New("sandbox-required browser has no controlled egress proxy; refusing direct network access")
	}
	return nil
}

// browserNetGuard builds the per-request egress check from the task's
// sandbox run info. Scope and deny rules are re-read on every request via
// the run info callbacks, so operator approvals/revocations apply to
// redirects and subresources mid-navigation, not only to the first URL.
//
// It also returns the WebSocket block patterns for the scope snapshot at
// browser start: Chromium never pauses a handshake in Fetch, so handshakes
// are blocked in the network stack with in-scope exceptions. Unlike the
// Fetch guard these patterns do not refresh mid-run — a newly approved
// domain's handshakes stay blocked until restart (fail-closed), and a
// revoked domain's exception lasts until restart, contained in production
// by the mandatory egress proxy every handshake traverses.
func browserNetGuard(ctx context.Context) (func(context.Context, string) error, string, []wsBlockPattern, error) {
	info, ok := agent.SandboxRunInfoFromContext(ctx)
	if !ok {
		return nil, "", nil, errors.New("sandbox-required browser has no task sandbox context")
	}
	guard := func(cctx context.Context, rawURL string) error {
		fresh, err := agent.CurrentSandboxRunInfo(agent.WithSandboxRunInfo(cctx, info))
		if err != nil {
			return err
		}
		policy, err := sandbox.NewPanelEgressPolicy(fresh.TaskID, fresh.ScopeDomains, fresh.ScopeCIDRs, nil)
		if err == nil {
			err = policy.SetDeny(fresh.DenyRules)
		}
		if err != nil {
			return fmt.Errorf("invalid task egress policy: %w", err)
		}
		return policy.CheckURL(cctx, rawURL)
	}
	return guard, "task-" + info.TaskID, scopeWebSocketPatterns(info), nil
}

// scopeWebSocketPatterns expresses the task scope as ordered WebSocket
// block patterns: deny hosts first, in-scope exceptions, catch-all last.
// Scope domains allow the domain and its subdomains; scope CIDRs allow only
// exact-host prefixes (/32, /128) — a wider prefix cannot be enumerated as
// URL patterns, so handshakes to it stay blocked (fail-closed). A
// fuzzy_domain deny cannot be expressed either; while one is present all
// allow exceptions are dropped rather than risk one overlapping the deny.
func scopeWebSocketPatterns(info agent.SandboxRunInfo) []wsBlockPattern {
	var allow, deny []string
	fuzzyDeny := false
	for _, r := range info.DenyRules {
		pat := strings.ToLower(strings.TrimSpace(r.Pattern))
		switch r.Kind {
		case "exact_domain", "exact_ip":
			deny = append(deny, pat)
		case "domain_suffix":
			pat = strings.TrimPrefix(strings.TrimPrefix(pat, "*."), ".")
			deny = append(deny, pat, "*."+pat)
		case "fuzzy_domain":
			fuzzyDeny = true
		}
	}
	if !fuzzyDeny {
		for _, d := range info.ScopeDomains {
			d = strings.ToLower(strings.TrimSpace(d))
			d = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(d, "*."), "."), ".")
			if d != "" {
				allow = append(allow, d, "*."+d)
			}
		}
		for _, raw := range info.ScopeCIDRs {
			raw = strings.TrimSpace(raw)
			if pfx, err := netip.ParsePrefix(raw); err == nil {
				if pfx.Bits() == pfx.Addr().BitLen() {
					allow = append(allow, bracketIP(pfx.Addr()))
				}
			} else if addr, err := netip.ParseAddr(raw); err == nil {
				allow = append(allow, bracketIP(addr.Unmap()))
			}
		}
	}
	return websocketBlockPatterns(allow, deny)
}

func bracketIP(addr netip.Addr) string {
	if addr.Is6() {
		return "[" + addr.String() + "]"
	}
	return addr.String()
}
