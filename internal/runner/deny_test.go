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
