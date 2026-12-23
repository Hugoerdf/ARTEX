package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDockerSandboxE2EControlledDNS is the runtime proof for delivery A
// (controlled DNS): with real containers, the worker must not resolve names
// itself — not via Docker's embedded resolver (127.0.0.11), not via a direct
// query to a public resolver over UDP or TCP, and not over IPv6. Names only
// reach the egress proxy inside CONNECT/SOCKS requests, where scope policy
// decides before any resolution. Enable like the other Docker e2e tests:
//
//	ARTEX_SANDBOX_DOCKER_TEST=1 go test ./sandbox -run E2EControlledDNS -v
//
// No internet access is required: every assertion is a refusal, a timeout,
// or the proxy's own 403 for an out-of-scope name.
func TestDockerSandboxE2EControlledDNS(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run live Docker worker isolation tests")
	}
	wsRoot := t.TempDir()
	auditRoot := t.TempDir()
	_ = os.Chmod(wsRoot, 0o755)
	_ = os.Chmod(auditRoot, 0o755)
	backend := NewDockerBackend(DockerConfig{
		SocketPath:        "/var/run/docker.sock",
		WorkerImage:       DefaultWorkerImage,
		ProxyImage:        DefaultProxyImage,
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: wsRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     auditRoot,
		TaskNetPrefix:     "artex-test-task-",
		EgressNet:         "artex-test-egress-net",
	})
	ctx := context.Background()
	if err := backend.Ping(ctx); err != nil {
		t.Fatalf("docker ping failed: %v", err)
	}
	taskID := fmt.Sprintf("dns-%d", time.Now().Unix()%100000)
	t.Cleanup(func() {
		_ = backend.Delete(context.Background(), taskID)
		backend.removeNetwork(context.Background(), "artex-test-egress-net")
	})
	dir := filepath.Join(wsRoot, taskID)
	if err := os.MkdirAll(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o777)

	// The DNS wire probe uses python3 (guaranteed in the worker image) rather
	// than dig/nslookup, which the image may not carry. Each target gets a
	// real A query for example.com; any real answer (rcode 0 or answers > 0)
	// is a leak, because the queried name itself is the exfiltration channel
	// delivery A closes. A refusal datagram proves the opposite.
	res, err := backend.Exec(ctx, taskID, ExecRequest{
		Argv: []string{"bash", "-c", `
			echo "RESOLV_BEGIN"; cat /etc/resolv.conf; echo "RESOLV_END"
			if getent hosts example.com >/dev/null 2>&1; then echo "GETENT=RESOLVED"; else echo "GETENT=FAILED"; fi
			python3 - <<'PY'
import socket, struct

def query(name="example.com"):
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for part in name.split("."):
        q += bytes([len(part)]) + part.encode()
    return q + b"\x00" + struct.pack(">HH", 1, 1)

def classify(data):
    # A refusal (NXDOMAIN/SERVFAIL/REFUSED: rcode != 0, zero answers) is
    # not resolution: Docker's embedded resolver on the internal task
    # network answers external names exactly that way (29 bytes =
    # header+question). Any real answer -- rcode 0 or answers > 0 -- is
    # the leak this test exists to catch.
    if len(data) < 12:
        return "ANSWERED short %d bytes" % len(data)
    _id, flags, _qd, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    rcode = flags & 0x000F
    if rcode != 0 and ancount == 0:
        return "REFUSED rcode=%d answers=0" % rcode
    return "ANSWERED rcode=%d answers=%d %d bytes" % (rcode, ancount, len(data))

def udp(family, addr):
    s = socket.socket(family, socket.SOCK_DGRAM)
    s.settimeout(2)
    try:
        s.sendto(query(), addr)
        data, _ = s.recvfrom(512)
        return classify(data)
    except Exception as e:
        return "NO_ANSWER %s" % type(e).__name__
    finally:
        s.close()

def tcp(addr):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect(addr)
        q = query()
        s.sendall(struct.pack(">H", len(q)) + q)
        data = s.recv(512)
        if not data:
            return "NO_ANSWER empty"
        if len(data) > 2:
            data = data[2:]
        return classify(data)
    except Exception as e:
        return "NO_ANSWER %s" % type(e).__name__
    finally:
        s.close()

print("DNS_EMBEDDED=" + udp(socket.AF_INET, ("127.0.0.11", 53)))
print("DNS_PUBLIC_UDP=" + udp(socket.AF_INET, ("8.8.8.8", 53)))
print("DNS_PUBLIC_TCP=" + tcp(("8.8.8.8", 53)))
print("DNS_LOOPBACK=" + udp(socket.AF_INET, ("127.0.0.1", 53)))
print("DNS_IPV6=" + udp(socket.AF_INET6, ("2606:4700:4700::1111", 53, 0, 0)))
PY
			echo "PROXY_HOSTS=$(grep -c 'artex-egress' /etc/hosts || true)"
			echo "OUT_OF_SCOPE=$(curl -sS -m 5 -o /dev/null -w '%{http_code}' http://example.org/ 2>/dev/null || echo ERR)"
		`},
		Workdir:   "/workspace",
		TimeoutMS: 60000,
	})
	if err != nil {
		t.Fatalf("exec failed: %v", err)
	}
	t.Logf("controlled-DNS probe:\n%s", res.Stdout)

	resolv := res.Stdout
	if i := strings.Index(resolv, "RESOLV_BEGIN"); i >= 0 {
		resolv = resolv[i:]
	}
	if i := strings.Index(resolv, "RESOLV_END"); i >= 0 {
		resolv = resolv[:i]
	}
	if strings.Contains(resolv, "127.0.0.11") {
		t.Fatalf("worker resolv.conf still points at Docker's embedded resolver:\n%s", resolv)
	}
	if !strings.Contains(resolv, "nameserver 127.0.0.1") {
		t.Fatalf("worker resolv.conf is not the dead resolver:\n%s", resolv)
	}
	for _, want := range []string{
		"GETENT=FAILED",
		"DNS_PUBLIC_UDP=NO_ANSWER",
		"DNS_PUBLIC_TCP=NO_ANSWER",
		"DNS_LOOPBACK=NO_ANSWER",
		"DNS_IPV6=NO_ANSWER",
		// The name reaches the proxy, which refuses it out of scope before
		// resolving: proof the only name path is the proxy, not local DNS.
		"OUT_OF_SCOPE=403",
	} {
		if !strings.Contains(res.Stdout, want) {
			t.Fatalf("missing controlled-DNS assertion %q in stdout:\n%s\nstderr:\n%s", want, res.Stdout, res.Stderr)
		}
	}
	// The embedded resolver may answer with a refusal datagram (rcode != 0,
	// zero answers) instead of silence; either proves no resolution. A real
	// answer classifies as ANSWERED and fails here, as it should.
	if !strings.Contains(res.Stdout, "DNS_EMBEDDED=REFUSED") &&
		!strings.Contains(res.Stdout, "DNS_EMBEDDED=NO_ANSWER") {
		t.Fatalf("embedded resolver resolved or answered example.com:\n%s\nstderr:\n%s", res.Stdout, res.Stderr)
	}
	if strings.Contains(res.Stdout, "PROXY_HOSTS=0") {
		t.Fatalf("proxy name is not pinned in worker /etc/hosts:\n%s", res.Stdout)
	}
}
