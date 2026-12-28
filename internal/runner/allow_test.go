package runner

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/uvamai/meiscope-collector/internal/privacy"
	"github.com/uvamai/meiscope-collector/internal/scope"
	"github.com/uvamai/meiscope-collector/pkg/probe"
)

// TestInternalAllowRefusesPrivateTargets: the internal allow list reaches the
// probe through the runner, so a name that resolves to a private address not on
// the list is refused before any connection and produces no observation.
func TestInternalAllowRefusesPrivateTargets(t *testing.T) {
	allow, err := probe.ParseInternalAllow("192.168.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	sc := testScope(scope.Target{Host: "private.test", Port: 443, Protocol: scope.ProtocolTLS})
	resolver := denyResolver{"private.test": {netip.MustParseAddr("10.1.2.3")}}
	var s sink
	rep, err := New(Options{Resolver: resolver, InternalAllow: allow}).Run(context.Background(), sc, s.emit)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.obs) != 0 || rep.Attempts != 0 || rep.NotRun != 1 {
		t.Fatalf("observations %d, report %+v: want no observation and one not-run attempt", len(s.obs), rep)
	}
}

// TestInternalAllowLogsOneLinePerRun: a run with several refused private
// targets writes one line with the count and a line to copy, not one line per
// target.
func TestInternalAllowLogsOneLinePerRun(t *testing.T) {
	sc := testScope(
		scope.Target{Host: "a.test", Port: 443},
		scope.Target{Host: "b.test", Port: 443},
		scope.Target{Host: "c.test", Port: 443},
	)
	resolver := denyResolver{
		"a.test": {netip.MustParseAddr("10.1.2.1")},
		"b.test": {netip.MustParseAddr("10.1.2.2")},
		"c.test": {netip.MustParseAddr("10.1.2.3")},
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var s sink
	rep, err := New(Options{Resolver: resolver, Logger: log}).Run(context.Background(), sc, s.emit)
	if err != nil {
		t.Fatal(err)
	}
	if rep.NotRun != 3 {
		t.Fatalf("NotRun %d, want 3", rep.NotRun)
	}
	if n := strings.Count(buf.String(), "private targets not contacted: not on MEISCOPE_INTERNAL_ALLOW"); n != 1 {
		t.Fatalf("%d summary lines, want 1:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "count=3") {
		t.Fatalf("the summary does not give the count: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("the summary does not give a line to copy: %s", buf.String())
	}
}

// TestInternalAllowLineLimit: up to 100 distinct refused private addresses are
// listed in the line; above that the log only gives the count and points at the
// portal.
func TestInternalAllowLineLimit(t *testing.T) {
	targets := func(n int) ([]scope.Target, denyResolver) {
		var ts []scope.Target
		r := denyResolver{}
		for i := range n {
			host := fmt.Sprintf("host-%d.test", i)
			r[host] = []netip.Addr{netip.MustParseAddr(fmt.Sprintf("10.1.0.%d", i))}
			ts = append(ts, scope.Target{Host: host, Port: 443})
		}
		return ts, r
	}

	ts, resolver := targets(101)
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var s sink
	if _, err := New(Options{Resolver: resolver, Logger: log}).Run(context.Background(), testScope(ts...), s.emit); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "count=101") {
		t.Fatalf("no count for 101 addresses: %s", buf.String())
	}
	if strings.Contains(buf.String(), "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("a line to copy for 101 addresses: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "portal") {
		t.Fatalf("no pointer to the portal: %s", buf.String())
	}

	ts, resolver = targets(100)
	buf.Reset()
	log = slog.New(slog.NewTextHandler(&buf, nil))
	if _, err := New(Options{Resolver: resolver, Logger: log}).Run(context.Background(), testScope(ts...), s.emit); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("no line to copy for 100 addresses: %s", buf.String())
	}
}

// TestInternalAllowLogMaskedInMetadataOnlyMode: under the privacy log handler
// the summary carries the count and never the addresses.
func TestInternalAllowLogMaskedInMetadataOnlyMode(t *testing.T) {
	sc := testScope(scope.Target{Host: "a.test", Port: 443})
	resolver := denyResolver{"a.test": {netip.MustParseAddr("10.1.2.3")}}
	var out bytes.Buffer
	p, err := privacy.MetadataOnly(privacy.NewKey())
	if err != nil {
		t.Fatal(err)
	}
	h := privacy.NewLogHandler(slog.NewTextHandler(&out, nil), func() privacy.Policy { return p }, func(error) string { return "an error" })
	log := slog.New(h)
	var s sink
	if _, err := New(Options{Resolver: resolver, Logger: log}).Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "count=1") {
		t.Fatalf("the summary does not carry the count: %s", text)
	}
	if strings.Contains(text, "10.1.2.3") {
		t.Fatalf("the summary shows an address: %s", text)
	}
}

// TestInternalAllowLineExcludesDeniedAndForbidden: the line to copy never holds
// an address that is on the deny list or in the always-refused block, whatever
// the current allow line or the refused addresses say.
func TestInternalAllowLineExcludesDeniedAndForbidden(t *testing.T) {
	deny, err := probe.ParseDeny("10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := probe.ParseInternalAllow("10.1.2.3,10.1.2.4,fd00:ec2::254")
	if err != nil {
		t.Fatal(err)
	}
	r := New(Options{Deny: deny, InternalAllow: allow})
	line := r.allowLine([]netip.Addr{netip.MustParseAddr("10.1.2.5")})
	if want := "MEISCOPE_INTERNAL_ALLOW='10.1.2.4/32,10.1.2.5'"; line != want {
		t.Fatalf("line = %q, want %q", line, want)
	}
}
