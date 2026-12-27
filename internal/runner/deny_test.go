package runner

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// denyResolver answers each name with a fixed list of addresses.
type denyResolver map[string][]netip.Addr

func (r denyResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a, ok := r[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return a, nil
}

// TestScopeDenyStripsIPv6Zones: the scope's own deny list is checked against
// the address without its zone, so a zoned form of a listed address cannot
// get around an entry (a link-local or loopback target written with a zone).
func TestScopeDenyStripsIPv6Zones(t *testing.T) {
	d := parseDeny([]string{"::1", "fe80::1"})
	for _, a := range []string{"::1%lo0", "fe80::1%eth0"} {
		if !d.addr(netip.MustParseAddr(a)) {
			t.Errorf("%s not denied", a)
		}
	}
	// Through Plan: a literal zoned target is left out of the plan.
	sc := testScope(scope.Target{Host: "::1%lo0", Port: 443})
	sc.Policy.Deny = []string{"::1"}
	jobs, denied := Plan(sc)
	if len(denied) != 1 || len(jobs) != 0 {
		t.Fatalf("jobs %d, denied %d: a zoned target on the scope's deny list must not be planned", len(jobs), len(denied))
	}
}

// TestScopeDenyParsesMappedCIDRAsIPv4: a scope deny entry written as an
// IPv4-mapped block is the IPv4 block it carries, so a listed IPv4 target in
// it is not planned.
func TestScopeDenyParsesMappedCIDRAsIPv4(t *testing.T) {
	sc := testScope(scope.Target{Host: "10.1.2.3", Port: 443})
	sc.Policy.Deny = []string{"::ffff:10.1.2.0/120"}
	jobs, denied := Plan(sc)
	if len(denied) != 1 || len(jobs) != 0 {
		t.Fatalf("jobs %d, denied %d: a target in ::ffff:10.1.2.0/120 must be denied", len(jobs), len(denied))
	}
}

// TestInternalDenyWinsOverTheScope: a listed target whose name resolves to a
// denied address is not contacted, and produces no observation, although the
// scope itself lists it and its own deny list does not cover the address.
func TestInternalDenyWinsOverTheScope(t *testing.T) {
	p := newPKI(t)
	srv := tlsServer(t, p)
	d, err := probe.ParseDeny("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	sc := testScope(scope.Target{Host: "app.example.test", Port: srv.port(), Protocol: scope.ProtocolTLS})
	resolver := denyResolver{"app.example.test": {netip.MustParseAddr("127.0.0.1")}}
	var s sink
	rep, err := New(Options{Roots: p.roots, Resolver: resolver, Deny: d}).Run(context.Background(), sc, s.emit)
	if err != nil {
		t.Fatal(err)
	}
	if srv.conns.Load() != 0 {
		t.Fatalf("%d connections to a denied address", srv.conns.Load())
	}
	if len(s.obs) != 0 {
		t.Fatalf("%d observations from a denied target", len(s.obs))
	}
	if rep.NotRun != 1 || rep.Attempts != 0 {
		t.Fatalf("report %+v, want one not-run attempt and no connection", rep)
	}
}
