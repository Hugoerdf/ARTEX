package sandbox

import (
	"context"
	"net/netip"
	"testing"
)

// A panel-side policy is born with the base hard denies: a wide scope CIDR
// cannot open loopback, IMDS or management networks that the worker proxy
// blocks (#1210 residue). Explicit RFC1918 scope still opens, mirroring the
// worker, whose never-list does not cover private ranges.
func TestPanelPolicyBaseNeverDeniesLoopbackAndIMDS(t *testing.T) {
	ctx := context.Background()
	p, err := NewPanelEgressPolicy("panel", []string{"allowed.example"},
		[]string{"127.0.0.1/32", "169.254.169.254/32", "100.64.0.42/32", "192.168.1.0/24", "::1/128"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{
		"http://127.0.0.1:8787/",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.42/",
		"http://[::1]:8787/",
	} {
		if err := p.CheckURL(ctx, raw); err == nil {
			t.Errorf("CheckURL(%s) allowed, want hard deny", raw)
		}
	}
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "::1"} {
		if _, err := p.ResolveAndCheck(ctx, host); err == nil {
			t.Errorf("ResolveAndCheck(%s) allowed, want hard deny", host)
		}
		if p.HostInScope(host) {
			t.Errorf("HostInScope(%s) = true, want false", host)
		}
	}
	// A scoped domain resolving to loopback is denied too.
	p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if err := p.CheckURL(ctx, "http://allowed.example/"); err == nil {
		t.Error("domain resolving to loopback allowed, want deny")
	}
	// Explicit private scope still opens, as on the worker.
	if err := p.CheckURL(ctx, "http://192.168.1.10/"); err != nil {
		t.Errorf("explicit RFC1918 scope denied: %v", err)
	}
}

// The task policy is the opposite: operator-approved scope decides, so an
// explicitly scoped loopback target opens; management networks never do.
func TestTaskPolicyApprovedLoopbackOpensManagementDenied(t *testing.T) {
	ctx := context.Background()
	p, err := NewEgressPolicy("task", nil, []string{"127.0.0.1/32", "100.64.0.42/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckURL(ctx, "http://127.0.0.1:8787/"); err != nil {
		t.Errorf("approved loopback denied: %v", err)
	}
	if err := p.CheckURL(ctx, "http://100.64.0.42/"); err == nil {
		t.Error("management network allowed, want deny")
	}
}
