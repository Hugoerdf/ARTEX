package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// The Docker worker must not resolve names itself: Docker's embedded
// resolver (127.0.0.11) forwards lookups to the host upstream even on an
// internal network, leaking queried names. The worker gets a dead
// resolver bound over /etc/resolv.conf, Dns pinned to loopback, and the
// proxy name pinned in /etc/hosts; names are resolved only by the egress
// proxy under scope policy.
func TestWorkerControlledDNS(t *testing.T) {
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot: filepath.Join(root, "tasks"),
		AuditRoot:     filepath.Join(root, "audit"),
	})
	var mu sync.Mutex
	var workerSpec struct {
		Labels     map[string]string
		HostConfig struct {
			Binds      []string
			Dns        []string
			DnsSearch  []string
			ExtraHosts []string
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "GET /networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}},
 {"Name":"artex-task-d1","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.25.0.0/16","Gateway":"172.25.0.1"}]}}]`))
		case "GET /networks/artex-task-d1":
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true,
				"Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "d1"}})
		case "GET /networks/egress-net":
			_, _ = w.Write([]byte(`{}`))
		case "POST /containers/create":
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "artex-worker-") {
				_ = json.NewDecoder(r.Body).Decode(&workerSpec)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": strings.TrimPrefix(name, "artex-")})
		case "GET /containers/egress-d1/json":
			_ = json.NewEncoder(w).Encode(map[string]any{"NetworkSettings": map[string]any{
				"Networks": map[string]any{"artex-task-d1": map[string]any{"IPAddress": "172.25.0.2"}}}})
		case "POST /containers/worker-d1/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(srv.Close)
	tr := b.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	t.Cleanup(tr.CloseIdleConnections)

	if _, err := b.Exec(context.Background(), "d1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 5000}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	hc := workerSpec.HostConfig
	if len(hc.Dns) != 1 || hc.Dns[0] != "127.0.0.1" {
		t.Fatalf("worker Dns = %v, want [127.0.0.1] (dead resolver, never 127.0.0.11 upstream)", hc.Dns)
	}
	if len(hc.DnsSearch) != 0 {
		t.Fatalf("worker DnsSearch = %v, want none", hc.DnsSearch)
	}
	var resolvBind string
	for _, bind := range hc.Binds {
		if src, ok := strings.CutSuffix(bind, ":/etc/resolv.conf:ro"); ok {
			resolvBind = src
		}
	}
	if resolvBind == "" {
		t.Fatalf("worker binds no dead resolv.conf: %q", hc.Binds)
	}
	got, err := os.ReadFile(resolvBind)
	if err != nil || string(got) != deadResolverFile {
		t.Fatalf("bound resolver = %q (%v), want dead resolver %q", got, err, deadResolverFile)
	}
	if strings.Contains(string(got), "127.0.0.11") {
		t.Fatal("worker resolver must not point at Docker's embedded resolver")
	}
	if len(hc.ExtraHosts) != 1 || hc.ExtraHosts[0] != "artex-egress-d1:172.25.0.2" {
		t.Fatalf("worker ExtraHosts = %v, want proxy name pinned to its address", hc.ExtraHosts)
	}
	if workerSpec.Labels[labelControlledDNS] != controlledDNSVersion {
		t.Fatalf("worker label %s = %q, want %q", labelControlledDNS, workerSpec.Labels[labelControlledDNS], controlledDNSVersion)
	}
}

// A name outside scope is refused before any DNS query is emitted, and an
// in-scope name is resolved once and dialled at the pinned address: a
// second, rebound answer never gets a chance to redirect the dial.
func TestControlledDNSRefusesOutOfScopeBeforeResolvingAndPins(t *testing.T) {
	p, err := NewEgressPolicy("dns-egress", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	p.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		calls++
		if calls > 1 {
			// Rebound second answer: must never be consulted for this dial.
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	if _, err := p.ResolveAndCheck(context.Background(), "leak.evil.example"); err == nil {
		t.Fatal("out-of-scope name allowed")
	}
	if calls != 0 {
		t.Fatalf("resolver called %d times for an out-of-scope name; the name leaked", calls)
	}
	var dialed string
	p.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = addr
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	conn, ip, err := p.DialPinned(context.Background(), "ok.allowed.example", 443, "tcp")
	if err != nil {
		t.Fatalf("DialPinned: %v", err)
	}
	_ = conn.Close()
	if ip.String() != "93.184.216.34" || dialed != "93.184.216.34:443" || calls != 1 {
		t.Fatalf("pinned dial = ip %v addr %q resolver calls %d, want 93.184.216.34 once", ip, dialed, calls)
	}
}
