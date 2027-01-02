package runner

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/health"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// TestNamedRefusalsFromTheRealScan: a name target that resolves to an address
// the collector's own settings refuse is remembered by its position and the
// reason, from the scan itself (no extra lookup). An address target is not
// remembered here (the report judges it without a scan), a dry run remembers
// nothing, and a position is only given for the version it was found in.
func TestNamedRefusalsFromTheRealScan(t *testing.T) {
	useLoopbackPrivateRanges(t)
	deny, err := probe.ParseDeny("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := probe.ParseInternalAllow("127.0.0.3")
	if err != nil {
		t.Fatal(err)
	}
	sc := testScope(
		scope.Target{Host: "denied.test", Port: 443, Protocol: scope.ProtocolTLS},
		scope.Target{Host: "127.0.0.9", Port: 443, Protocol: scope.ProtocolTLS},
		scope.Target{Host: "private.test", Port: 443, Protocol: scope.ProtocolTLS},
		scope.Target{Host: "meta.test", Port: 443, Protocol: scope.ProtocolTLS},
	)
	resolver := denyResolver{
		"denied.test":  {netip.MustParseAddr("127.0.0.1")},
		"private.test": {netip.MustParseAddr("127.0.0.2")},
		"meta.test":    {netip.MustParseAddr("169.254.169.254")},
	}
	r := New(Options{Resolver: resolver, Deny: deny, InternalAllow: allow})
	if got := r.NamedRefusals(sc.ID, sc.Version); got != nil {
		t.Fatalf("before any scan: %+v", got)
	}
	var s sink
	if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	want := []health.Refused{
		{Position: 0, Reason: health.ReasonDenied},
		{Position: 2, Reason: health.ReasonNotInAllow},
		{Position: 3, Reason: health.ReasonAlwaysRefused},
	}
	if got := r.NamedRefusals(sc.ID, sc.Version); !slices.Equal(got, want) {
		t.Fatalf("named refusals %+v, want %+v", got, want)
	}
	if got := r.NamedRefusals(sc.ID, sc.Version+1); got != nil {
		t.Fatalf("another version: %+v", got)
	}

	// An older version never replaces what a newer one found.
	old := *sc
	old.Version = 0
	old.Targets = sc.Targets[:1]
	if _, err := r.Run(context.Background(), &old, s.emit); err != nil {
		t.Fatal(err)
	}
	if got := r.NamedRefusals(sc.ID, sc.Version); !slices.Equal(got, want) {
		t.Fatalf("after a run of an older version: %+v", got)
	}

	dry := *sc
	dry.ID, dry.Policy.DryRun = "scope-dry", true
	if _, err := r.Run(context.Background(), &dry, s.emit); err != nil {
		t.Fatal(err)
	}
	if got := r.NamedRefusals(dry.ID, dry.Version); got != nil {
		t.Fatalf("a dry run remembered %+v", got)
	}
}

// hookResolver answers from names and calls onLookup first, if set.
type hookResolver struct {
	names    denyResolver
	onLookup func(host string)
}

func (h *hookResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if h.onLookup != nil {
		h.onLookup(host)
	}
	return h.names.LookupNetIP(ctx, network, host)
}

// TestNamedRefusalsKeptWhenARunStops: a run that stopped before it scanned
// every target (here the run is cancelled while the first name is looked
// up) has only a partial picture of the refused names, so it never replaces
// the full list of the last finished run of the same version.
func TestNamedRefusalsKeptWhenARunStops(t *testing.T) {
	useLoopbackPrivateRanges(t)
	deny, err := probe.ParseDeny("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := probe.ParseInternalAllow("127.0.0.3")
	if err != nil {
		t.Fatal(err)
	}
	sc := testScope(
		scope.Target{Host: "denied.test", Port: 443, Protocol: scope.ProtocolTLS},
		scope.Target{Host: "private.test", Port: 443, Protocol: scope.ProtocolTLS},
		scope.Target{Host: "meta.test", Port: 443, Protocol: scope.ProtocolTLS},
	)
	res := &hookResolver{names: denyResolver{
		"denied.test":  {netip.MustParseAddr("127.0.0.1")},
		"private.test": {netip.MustParseAddr("127.0.0.2")},
		"meta.test":    {netip.MustParseAddr("169.254.169.254")},
	}}
	r := New(Options{Resolver: res, Deny: deny, InternalAllow: allow, Workers: 1})
	var s sink
	if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	want := []health.Refused{
		{Position: 0, Reason: health.ReasonDenied},
		{Position: 1, Reason: health.ReasonNotInAllow},
		{Position: 2, Reason: health.ReasonAlwaysRefused},
	}
	if got := r.NamedRefusals(sc.ID, sc.Version); !slices.Equal(got, want) {
		t.Fatalf("after the full run: %+v, want %+v", got, want)
	}

	// The same version again, stopped at its first target: at most the first
	// refusal is seen, the other two never are.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	res.onLookup = func(string) { cancel() }
	if _, err := r.Run(ctx, sc, s.emit); err == nil {
		t.Fatal("a cancelled run reported that it finished")
	}
	if got := r.NamedRefusals(sc.ID, sc.Version); !slices.Equal(got, want) {
		t.Fatalf("a stopped run replaced the full list with %+v, want %+v", got, want)
	}
}
