package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/sandbox"
)

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	taskID := strings.TrimSpace(os.Getenv("ARTEX_TASK_ID"))
	domains := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_CIDRS"))
	httpPort := envInt("ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOG_PATH"))
	if logPath == "" && taskID != "" {
		logPath = fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}

	logger := sandbox.NewEgressLogger(taskID, logPath, os.Stdout)
	defer logger.Close()

	policy, err := sandbox.NewEgressPolicy(taskID, domains, cidrs, logger)
	if err != nil {
		log.Fatalf("[egress-proxy] invalid scope policy: %v", err)
	}
	// Ranges no scope may open, set by both backends (loopback, link-local,
	// metadata; cluster ranges, or the Docker networks and bridge gateways).
	for _, c := range sandbox.ParseCSV(os.Getenv("ARTEX_NEVER_CIDRS")) {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			log.Fatalf("[egress-proxy] invalid ARTEX_NEVER_CIDRS entry %q: %v", c, err)
		}
		policy.Never = append(policy.Never, pfx.Masked())
	}
	var deny []sandbox.DenyRule
	if raw := strings.TrimSpace(os.Getenv("ARTEX_DENY_RULES")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &deny); err != nil {
			log.Fatalf("[egress-proxy] invalid ARTEX_DENY_RULES: %v", err)
		}
	}
	if err := policy.SetDeny(deny); err != nil {
		log.Fatalf("[egress-proxy] invalid deny policy: %v", err)
	}
	// The operator's global proxy (#907): an invalid one refuses to start,
	// like invalid scope/deny — starting direct would silently bypass it.
	// The value itself is never logged: it may carry credentials.
	if raw := strings.TrimSpace(os.Getenv(sandbox.EnvUpstreamProxy)); raw != "" {
		if err := policy.SetUpstreamProxy(raw); err != nil {
			log.Fatalf("[egress-proxy] invalid %s: %v", sandbox.EnvUpstreamProxy, err)
		}
		log.Printf("[egress-proxy] task=%s upstream proxy set (%s)", taskID, policy.UpstreamProxy.Scheme)
	}
	proxy := sandbox.NewEgressProxy(policy)
	// Per-task auth token from the runner. Without one the proxy would
	// serve anyone who can reach it (and the capture direct leg would
	// bypass recording), so refuse to start; the only opt-out is the
	// explicit dev/test flag. The token is never logged.
	egressToken := strings.TrimSpace(os.Getenv(sandbox.EnvEgressToken))
	if egressToken == "" && os.Getenv(sandbox.EnvEgressAllowNoAuth) != "1" {
		log.Fatalf("[egress-proxy] %s is not set (set %s=1 only for dev/tests)", sandbox.EnvEgressToken, sandbox.EnvEgressAllowNoAuth)
	}
	proxy.AuthToken = egressToken

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Traffic capture: the HTTP proxy hands allowed requests to the recording
	// proxy, which sends them back through the direct leg. The direct leg is
	// the same policy without the chain (sandbox.CaptureChain).
	if upstream := strings.TrimSpace(os.Getenv(sandbox.EnvCaptureUpstream)); upstream != "" {
		directPort := envInt("ARTEX_CAPTURE_DIRECT_PORT", sandbox.DefaultCaptureDirectPort)
		// The recording proxy opens the chain only for its capture token:
		// without one every allowed request would be refused there.
		token := strings.TrimSpace(os.Getenv(sandbox.EnvCaptureToken))
		if token == "" {
			log.Fatalf("[egress-proxy] %s is set without %s", sandbox.EnvCaptureUpstream, sandbox.EnvCaptureToken)
		}
		proxy.Capture = &sandbox.CaptureChain{Upstream: upstream, DirectPort: directPort, Token: token, TaskID: taskID, EgressToken: egressToken}
		direct := sandbox.NewEgressProxy(policy)
		direct.AuthToken = egressToken
		direct.LogPrefix = "capture-"
		directAddr := fmt.Sprintf(":%d", directPort)
		go func() {
			if err := direct.ListenAndServe(ctx, directAddr, ""); err != nil {
				log.Fatalf("[egress-proxy] capture direct leg failed: %v", err)
			}
		}()
		log.Printf("[egress-proxy] task=%s traffic capture via %s, direct leg %s", taskID, upstream, directAddr)
	}

	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s domains=%d cidrs=%d never=%d deny=%d", taskID, httpAddr, socksAddr, len(domains), len(cidrs), len(policy.Never), len(deny))
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-proxy] failed: %v", err)
	}
}
