package runner

import (
	"context"
	"net"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// TestRefusedAddressesNeverDialled: an address outside the internal allow
// list, an address on the deny list and a link-local address are never
// dialled, while an approved address is. Each loopback target has its own
// listener that counts every accept, so a wrong dial is caught. The private
// ranges are pointed at loopback so a loopback address stands in for a private
// one without dialling a real private network.
func TestRefusedAddressesNeverDialled(t *testing.T) {
	useLoopbackPrivateRanges(t)

	t.Run("outside allow list", func(t *testing.T) {
		allow, err := probe.ParseInternalAllow("127.0.0.2")
		if err != nil {
			t.Fatal(err)
		}
		l := listen(t, func(net.Conn) {})
		sc := testScope(scope.Target{Host: "127.0.0.1", Port: l.port()})
		sc.Policy.CanaryPercent = 100
		var s sink
		rep, err := New(Options{InternalAllow: allow}).Run(context.Background(), sc, s.emit)
		if err != nil {
			t.Fatal(err)
		}
		if l.conns.Load() != 0 {
			t.Fatalf("address outside the internal allow list: %d connections, want 0", l.conns.Load())
		}
		if rep.Attempts != 0 || rep.NotRun != 1 {
			t.Fatalf("report %+v, want 0 attempts and 1 not run", rep)
		}
	})

	t.Run("denied", func(t *testing.T) {
		allow, err := probe.ParseInternalAllow("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		deny, err := probe.ParseDeny("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		l := listen(t, func(net.Conn) {})
		sc := testScope(scope.Target{Host: "127.0.0.1", Port: l.port()})
		sc.Policy.CanaryPercent = 100
		var s sink
		rep, err := New(Options{InternalAllow: allow, Deny: deny}).Run(context.Background(), sc, s.emit)
		if err != nil {
			t.Fatal(err)
		}
		if l.conns.Load() != 0 {
			t.Fatalf("denied address: %d connections, want 0", l.conns.Load())
		}
		if rep.Attempts != 0 || rep.NotRun != 1 {
			t.Fatalf("report %+v, want 0 attempts and 1 not run", rep)
		}
	})

	t.Run("link-local", func(t *testing.T) {
		sc := testScope(scope.Target{Host: "169.254.169.254", Port: 443})
		sc.Policy.CanaryPercent = 100
		var s sink
		rep, err := New(Options{}).Run(context.Background(), sc, s.emit)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Attempts != 0 || rep.NotRun != 1 {
			t.Fatalf("report %+v, want 0 attempts and 1 not run", rep)
		}
		if len(s.obs) != 0 {
			t.Fatalf("%d observations from a link-local target, want 0", len(s.obs))
		}
	})

	t.Run("approved", func(t *testing.T) {
		allow, err := probe.ParseInternalAllow("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		p := newPKI(t)
		srv := tlsServer(t, p)
		sc := testScope(scope.Target{Host: "127.0.0.1", Port: srv.port(), Protocol: scope.ProtocolTLS})
		sc.Policy.CanaryPercent = 100
		var s sink
		rep, err := New(Options{Roots: p.roots, InternalAllow: allow}).Run(context.Background(), sc, s.emit)
		if err != nil {
			t.Fatal(err)
		}
		if srv.conns.Load() != 1 {
			t.Fatalf("approved address: %d connections, want 1", srv.conns.Load())
		}
		if rep.Attempts != 1 || rep.NotRun != 0 {
			t.Fatalf("report %+v, want 1 attempt and 0 not run", rep)
		}
	})
}
