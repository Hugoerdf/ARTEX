package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Delivery G (real E2E proofs). Unlike TestDockerSandboxE2EContainment, which
// stays opt-in because it needs the shipped worker image prebuilt, this test
// runs wherever a Docker daemon is actually reachable — including the
// existing GitHub Actions go job, which needs no workflow change — and skips
// honestly where there is none. Set ARTEX_E2E_REAL=0 to opt out.
//
// What is real here: the egress proxy image is built from the shipped
// Dockerfile.egress-proxy, the containers/networks/policy are created by the
// production DockerBackend, and every assertion is an observed network
// result inside the worker container. The worker image is a minimal test
// image (same pinned Debian base as Dockerfile.worker, only the probe tools
// plus the real artex-exec-wrap built from this repo exactly as
// Dockerfile.worker builds it — the production backend spec runs it as PID 1
// and wraps every exec with it, so a probe image without it cannot start)
// because the network behaviour under test comes from the backend container
// spec and the proxy, not from worker tooling; the shipped worker image's
// remaining contents remain covered by the opt-in containment E2E.

const (
	e2eWorkerImage = "artex-worker:e2e-g2"
	e2eProxyImage  = "artex-egress-proxy:e2e-g"
)

func dockerCLI(t *testing.T) string {
	t.Helper()
	if os.Getenv("ARTEX_E2E_REAL") == "0" {
		t.Skip("ARTEX_E2E_REAL=0: real Docker E2E opted out")
	}
	cli, err := exec.LookPath("docker")
	if err != nil {
		t.Skip("no docker CLI: real Docker E2E cannot run here")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, cli, "info", "--format", "{{.ServerVersion}}").CombinedOutput(); err != nil {
		t.Skipf("docker daemon unreachable (%v): %s", err, strings.TrimSpace(string(out)))
	}
	return cli
}

func buildImageIfMissing(t *testing.T, cli, tag string, build func(ctx context.Context) *exec.Cmd) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	if exec.CommandContext(ctx, cli, "image", "inspect", tag).Run() == nil {
		return
	}
	cmd := build(ctx)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("docker build %s: %v\n%s", tag, err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command(cli, "image", "rm", "-f", tag).Run()
	})
}

func TestRealDockerControlledDNSAndEgress(t *testing.T) {
	cli := dockerCLI(t)
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}

	buildImageIfMissing(t, cli, e2eProxyImage, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, cli, "build", "-q",
			"-f", filepath.Join(repoRoot, "Dockerfile.egress-proxy"),
			"-t", e2eProxyImage, repoRoot)
	})
	// Minimal probe worker: same pinned base digest as Dockerfile.worker,
	// plus the real artex-exec-wrap built from this repo the same way
	// Dockerfile.worker builds it (pinned Go builder, static binary at
	// /usr/local/bin/artex-exec-wrap). The production DockerBackend spec
	// starts the worker with `artex-exec-wrap --init` as PID 1 and wraps
	// every exec with it, so the probe image must carry the real binary —
	// the first CI run of this test failed exactly there (OCI create:
	// stat /usr/local/bin/artex-exec-wrap: no such file).
	workerDockerfile := `
FROM --platform=$BUILDPLATFORM golang:1.26.11-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS wrap-build
WORKDIR /src
ARG TARGETOS=linux
ARG TARGETARCH
COPY go.mod go.sum ./
COPY cmd/artex-exec-wrap/ ./cmd/artex-exec-wrap/
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/artex-exec-wrap ./cmd/artex-exec-wrap

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y --no-install-recommends \
      bash ca-certificates curl dnsutils netcat-openbsd python3 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 exec && useradd -u 10001 -g 10001 -d /home/exec -m -s /bin/bash exec \
    && mkdir -p /workspace && chown 10001:10001 /workspace
COPY --from=wrap-build /out/artex-exec-wrap /usr/local/bin/artex-exec-wrap
RUN chmod 0755 /usr/local/bin/artex-exec-wrap
USER 10001:10001
WORKDIR /workspace
CMD ["sleep", "infinity"]
`
	buildImageIfMissing(t, cli, e2eWorkerImage, func(ctx context.Context) *exec.Cmd {
		// Build context is the repo root so the wrap stage can COPY the
		// real cmd/artex-exec-wrap sources; Dockerfile comes from stdin.
		cmd := exec.CommandContext(ctx, cli, "build", "-q", "-t", e2eWorkerImage, "-f", "-", repoRoot)
		cmd.Stdin = strings.NewReader(workerDockerfile)
		return cmd
	})

	wsRoot := t.TempDir()
	auditRoot := t.TempDir()
	_ = os.Chmod(wsRoot, 0o755)
	_ = os.Chmod(auditRoot, 0o755)
	backend := NewDockerBackend(DockerConfig{
		SocketPath:        "/var/run/docker.sock",
		WorkerImage:       e2eWorkerImage,
		ProxyImage:        e2eProxyImage,
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: wsRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     auditRoot,
		TaskNetPrefix:     "artex-g-task-",
		EgressNet:         "artex-g-egress-net",
	})
	ctx := context.Background()
	if err := backend.Ping(ctx); err != nil {
		t.Skipf("docker backend ping failed, treating as no usable daemon: %v", err)
	}
	taskID := fmt.Sprintf("g%d", time.Now().Unix()%100000)
	t.Cleanup(func() {
		_ = backend.Delete(context.Background(), taskID)
		backend.removeNetwork(context.Background(), "artex-g-egress-net")
	})
	for _, dir := range []string{filepath.Join(wsRoot, taskID), filepath.Join(auditRoot, taskID)} {
		if err := os.MkdirAll(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(dir, 0o777)
	}

	// One probe script; every line is an observed result, marker-checked
	// below. Scope: example.com only.
	script := `
probe_dns() { # name, dig args...
  name=$1; shift
  if dig +time=2 +tries=1 "$@" 2>/dev/null | grep -qE 'ANSWER: [1-9]'; then
    echo "$name=LEAK"
  else
    echo "$name=BLOCKED"
  fi
}
echo "RESOLV=$(grep -E '^nameserver' /etc/resolv.conf | head -1)"
probe_dns EMBEDDED_A    @127.0.0.11 example.com A
probe_dns EMBEDDED_AAAA @127.0.0.11 example.com AAAA
probe_dns ALT_UDP       @8.8.8.8 example.com A
probe_dns ALT_TCP       +tcp @8.8.8.8 example.com A
probe_dns ALT2_UDP      @1.1.1.1 example.com A
if getent hosts example.com >/dev/null 2>&1; then echo "GETENT=LEAK"; else echo "GETENT=BLOCKED"; fi
if python3 -c 'import socket; socket.getaddrinfo("example.com", 80)' >/dev/null 2>&1; then echo "PYDNS=LEAK"; else echo "PYDNS=BLOCKED"; fi
if curl --noproxy '*' -sS -m 3 -o /dev/null 'https://1.1.1.1/dns-query?name=example.com&type=A' -H 'accept: application/dns-json' 2>/dev/null; then echo "DOH_DIRECT=LEAK"; else echo "DOH_DIRECT=BLOCKED"; fi
if nc -z -w 3 8.8.8.8 853 2>/dev/null; then echo "DOT_DIRECT=LEAK"; else echo "DOT_DIRECT=BLOCKED"; fi
if curl --noproxy '*' -sS -m 3 -o /dev/null http://1.1.1.1/ 2>/dev/null; then echo "DIRECT_IP=LEAK"; else echo "DIRECT_IP=BLOCKED"; fi
echo "META=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' http://169.254.169.254/latest/meta-data/ 2>/dev/null || echo ERR)"
echo "OUTSCOPE=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' http://example.org/ 2>/dev/null || echo ERR)"
# --noproxy '' forces this through the egress proxy: production worker env
# sets NO_PROXY=localhost,127.0.0.1 (the worker's own loopback, inside its
# netns), so a plain curl would bypass the proxy and hit the worker itself
# (connection refused, 000ERR — the second CI run of this test). What must
# be proven is the proxy policy refusing a loopback destination with a
# clean, audited 403, like META/OUTSCOPE.
echo "LOOPBACK=$(curl --noproxy '' -sS -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:2375/version 2>/dev/null || echo ERR)"
echo "INSCOPE=$(curl -sS -m 10 -o /dev/null -w '%{http_code}' http://example.com/ 2>/dev/null || echo ERR)"
`
	res, err := backend.Exec(ctx, taskID, ExecRequest{
		Argv:         []string{"bash", "-c", script},
		Workdir:      "/workspace",
		TimeoutMS:    120000,
		ScopeDomains: []string{"example.com"},
	})
	if err != nil {
		t.Fatalf("probe exec: %v", err)
	}
	t.Logf("real docker probe:\n%s\nstderr:\n%s", res.Stdout, res.Stderr)
	for _, want := range []string{
		"EMBEDDED_A=BLOCKED", "EMBEDDED_AAAA=BLOCKED",
		"ALT_UDP=BLOCKED", "ALT_TCP=BLOCKED", "ALT2_UDP=BLOCKED",
		"GETENT=BLOCKED", "PYDNS=BLOCKED",
		"DOH_DIRECT=BLOCKED", "DOT_DIRECT=BLOCKED", "DIRECT_IP=BLOCKED",
		"META=403", "OUTSCOPE=403", "LOOPBACK=403",
		"INSCOPE=200",
	} {
		if !strings.Contains(res.Stdout, want) {
			t.Errorf("missing %q in probe output:\n%s", want, res.Stdout)
		}
	}
	if strings.Contains(res.Stdout, "=LEAK") {
		t.Errorf("DNS/egress leak observed:\n%s", res.Stdout)
	}

	// The proxy audit log is the second witness: the in-scope name was
	// resolved and allowed by the proxy, the metadata address denied.
	audit, err := os.ReadFile(filepath.Join(auditRoot, taskID, "egress.jsonl"))
	if err != nil {
		t.Fatalf("read proxy audit log: %v", err)
	}
	if !strings.Contains(string(audit), "example.com") || !strings.Contains(string(audit), `"decision":"allow"`) {
		t.Errorf("audit log lacks allowed example.com decision:\n%s", audit)
	}
	if !strings.Contains(string(audit), "169.254.169.254") || !strings.Contains(string(audit), `"decision":"deny"`) {
		t.Errorf("audit log lacks denied metadata decision:\n%s", audit)
	}
	// The loopback refusal must be a policy decision on record, not a
	// connection error: an audit line naming 127.0.0.1 with decision deny.
	loopbackDenied := false
	for _, line := range strings.Split(string(audit), "\n") {
		if strings.Contains(line, "127.0.0.1") && strings.Contains(line, `"decision":"deny"`) {
			loopbackDenied = true
		}
	}
	if !loopbackDenied {
		t.Errorf("audit log lacks denied loopback (127.0.0.1) decision:\n%s", audit)
	}
	if !t.Failed() {
		// Explicit marker: CI runs without -v, so a passing real proof
		// would otherwise be indistinguishable from a skip in the log.
		fmt.Println("ARTEX_E2E_REAL_DOCKER=PASS")
	}
}
