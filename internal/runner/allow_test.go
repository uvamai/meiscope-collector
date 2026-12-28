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
	useLoopbackPrivateRanges(t)
	allow, err := probe.ParseInternalAllow("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	sc := testScope(scope.Target{Host: "private.test", Port: 443, Protocol: scope.ProtocolTLS})
	resolver := denyResolver{"private.test": {netip.MustParseAddr("127.0.0.2")}}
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
	useLoopbackPrivateRanges(t)
	sc := testScope(
		scope.Target{Host: "a.test", Port: 443},
		scope.Target{Host: "b.test", Port: 443},
		scope.Target{Host: "c.test", Port: 443},
	)
	resolver := denyResolver{
		"a.test": {netip.MustParseAddr("127.0.0.1")},
		"b.test": {netip.MustParseAddr("127.0.0.2")},
		"c.test": {netip.MustParseAddr("127.0.0.3")},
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
	if n := strings.Count(buf.String(), "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 1 {
		t.Fatalf("%d summary lines, want 1:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "count=3") {
		t.Fatalf("the summary does not give the count: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("the summary does not give a line to copy: %s", buf.String())
	}
	if !strings.Contains(buf.String(), allowLineAdvice) {
		t.Fatalf("the summary does not give the advice before the line: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "this line replaces the one you have") {
		t.Fatalf("the summary does not say the line replaces the one you have: %s", buf.String())
	}
}

// TestInternalAllowLineLimit: up to 100 distinct refused private addresses are
// listed in the line; above that the log only gives the count and says the
// owner changes the line on the collector, never a pointer to the portal (the
// portal cannot change the line).
func TestInternalAllowLineLimit(t *testing.T) {
	useLoopbackPrivateRanges(t)
	targets := func(n int) ([]scope.Target, denyResolver) {
		var ts []scope.Target
		r := denyResolver{}
		for i := range n {
			host := fmt.Sprintf("host-%d.test", i)
			r[host] = []netip.Addr{netip.MustParseAddr(fmt.Sprintf("127.0.0.%d", i))}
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
	if !strings.Contains(buf.String(), "the owner changes MEISCOPE_INTERNAL_ALLOW on the collector") {
		t.Fatalf("no advice that the owner changes the line: %s", buf.String())
	}
	if strings.Contains(buf.String(), "portal") {
		t.Fatalf("a pointer to the portal, which cannot change the line: %s", buf.String())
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

// TestInternalAllowLineLimitOnALaterMessage: the 100-address limit applies to a
// later message too, not only the first. A run that refuses 100 addresses
// offers a line; a later run of the same order and version that refuses 101
// addresses counts all 101 and offers no line and no replace phrase, because no
// line is shown.
func TestInternalAllowLineLimitOnALaterMessage(t *testing.T) {
	useLoopbackPrivateRanges(t)
	var ts []scope.Target
	resolver := denyResolver{}
	for i := range 101 {
		host := fmt.Sprintf("host-%d.test", i)
		resolver[host] = []netip.Addr{netip.MustParseAddr(fmt.Sprintf("127.0.0.%d", i))}
		ts = append(ts, scope.Target{Host: host, Port: 443})
	}
	var buf bytes.Buffer
	r := New(Options{Resolver: resolver, Logger: slog.New(slog.NewTextHandler(&buf, nil))})
	var s sink
	if _, err := r.Run(context.Background(), testScope(ts[:100]...), s.emit); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("the first message offers no line for 100 addresses:\n%s", buf.String())
	}
	buf.Reset()
	if _, err := r.Run(context.Background(), testScope(ts...), s.emit); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	if !strings.Contains(text, "count=101") {
		t.Fatalf("the second message does not count all 101 addresses:\n%s", text)
	}
	if strings.Contains(text, "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("the second message offers a line for 101 addresses:\n%s", text)
	}
	if strings.Contains(text, "this line replaces the one you have") {
		t.Fatalf("the second message says the line replaces the one you have, though no line is shown:\n%s", text)
	}
}

// TestInternalAllowLogMaskedInMetadataOnlyMode: under the privacy log handler
// the summary carries the count and the one-line hint, never the addresses or
// the line to paste.
func TestInternalAllowLogMaskedInMetadataOnlyMode(t *testing.T) {
	useLoopbackPrivateRanges(t)
	sc := testScope(scope.Target{Host: "a.test", Port: 443})
	resolver := denyResolver{"a.test": {netip.MustParseAddr("127.0.0.2")}}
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
	if !strings.Contains(text, allowLineAdvice) {
		t.Fatalf("the one-line hint is hidden in metadata-only mode: %s", text)
	}
	if strings.Contains(text, "127.0.0.2") {
		t.Fatalf("the summary shows an address: %s", text)
	}
	if strings.Contains(text, "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("the summary shows a line to paste: %s", text)
	}
	if strings.Contains(text, "this line replaces the one you have") {
		t.Fatalf("the summary says the line replaces the one you have, though no line is shown: %s", text)
	}
}

// TestInternalAllowLineKeepsPresentEntries: the line to copy keeps the entries
// already in the allow list exactly as they are, even when one of them is on
// the deny list or always refused, so the line never takes a permission away.
func TestInternalAllowLineKeepsPresentEntries(t *testing.T) {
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
	if want := "MEISCOPE_INTERNAL_ALLOW='10.1.2.3/32,10.1.2.4/32,fd00:ec2::254/128,10.1.2.5'"; line != want {
		t.Fatalf("line = %q, want %q", line, want)
	}
}

// TestInternalAllowLineKeepsAnAllowedBlockWhoseBaseIsDenied: a block whose
// first address happens to be on the deny list stays in the offered line whole,
// instead of the whole block disappearing with its denied base address.
func TestInternalAllowLineKeepsAnAllowedBlockWhoseBaseIsDenied(t *testing.T) {
	deny, err := probe.ParseDeny("10.20.0.0/28")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := probe.ParseInternalAllow("10.20.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	r := New(Options{Deny: deny, InternalAllow: allow})
	line := r.allowLine([]netip.Addr{netip.MustParseAddr("192.168.1.5")})
	if want := "MEISCOPE_INTERNAL_ALLOW='10.20.0.0/16,192.168.1.5'"; line != want {
		t.Fatalf("line = %q, want %q", line, want)
	}
}

// TestInternalAllowLineRefusedExcludesDeniedAndForbidden: a refused address on
// the deny list or in the always-refused block is never added to the line.
func TestInternalAllowLineRefusedExcludesDeniedAndForbidden(t *testing.T) {
	deny, err := probe.ParseDeny("10.1.2.5")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := probe.ParseInternalAllow("10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	r := New(Options{Deny: deny, InternalAllow: allow})
	line := r.allowLine([]netip.Addr{netip.MustParseAddr("10.1.2.5"), netip.MustParseAddr("fd00:ec2::254")})
	if want := "MEISCOPE_INTERNAL_ALLOW='10.1.2.3/32'"; line != want {
		t.Fatalf("line = %q, want %q", line, want)
	}
}

// TestInternalAllowUnreadableOffersNoLine: when the present allow line cannot
// be read, the runner still counts the refused private addresses but offers no
// corrected line, because a corrected line would replace the operator's own.
func TestInternalAllowUnreadableOffersNoLine(t *testing.T) {
	useLoopbackPrivateRanges(t)
	sc := testScope(scope.Target{Host: "a.test", Port: 443})
	resolver := denyResolver{"a.test": {netip.MustParseAddr("127.0.0.2")}}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var s sink
	if _, err := New(Options{Resolver: resolver, Logger: log, InternalAllowUnreadable: true}).Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	if !strings.Contains(text, "count=1") {
		t.Fatalf("the summary does not carry the count: %s", text)
	}
	if strings.Contains(text, "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("a line to copy although the present line is unreadable: %s", text)
	}
	if !strings.Contains(text, "no corrected line is offered") {
		t.Fatalf("the summary does not say why no line is offered: %s", text)
	}
}

// TestInternalAllowUnreadableCountsAllRefusedAddresses: with an unreadable
// allow line a later scan that refuses an address offered before, plus a new
// one, still counts every address refused in that scan, not only the new one.
func TestInternalAllowUnreadableCountsAllRefusedAddresses(t *testing.T) {
	useLoopbackPrivateRanges(t)
	resolver := denyResolver{
		"a.test": {netip.MustParseAddr("127.0.0.1")},
		"b.test": {netip.MustParseAddr("127.0.0.2")},
	}
	var buf bytes.Buffer
	r := New(Options{Resolver: resolver, Logger: slog.New(slog.NewTextHandler(&buf, nil)), InternalAllowUnreadable: true})
	var s sink
	if _, err := r.Run(context.Background(), testScope(scope.Target{Host: "a.test", Port: 443}), s.emit); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if _, err := r.Run(context.Background(), testScope(
		scope.Target{Host: "a.test", Port: 443},
		scope.Target{Host: "b.test", Port: 443},
	), s.emit); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	if !strings.Contains(text, "count=2") {
		t.Fatalf("the second message does not count both refused addresses:\n%s", text)
	}
	if strings.Contains(text, "MEISCOPE_INTERNAL_ALLOW='") {
		t.Fatalf("the second message offers a line although the present line is unreadable:\n%s", text)
	}
}

// TestInternalAllowLogsOncePerVersion: the summary is one line per order and
// version, not one per scan. Three runs of the same order and version write
// one line; a new version writes one more.
func TestInternalAllowLogsOncePerVersion(t *testing.T) {
	useLoopbackPrivateRanges(t)
	sc := testScope(
		scope.Target{Host: "a.test", Port: 443},
		scope.Target{Host: "b.test", Port: 443},
	)
	resolver := denyResolver{
		"a.test": {netip.MustParseAddr("127.0.0.1")},
		"b.test": {netip.MustParseAddr("127.0.0.2")},
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	r := New(Options{Resolver: resolver, Logger: log})
	var s sink
	for range 3 {
		if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(buf.String(), "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 1 {
		t.Fatalf("%d summary lines after three runs of one version, want 1:\n%s", n, buf.String())
	}
	sc.Version = 2
	if _, err := r.Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(buf.String(), "private addresses not scanned: not on MEISCOPE_INTERNAL_ALLOW"); n != 2 {
		t.Fatalf("%d summary lines after a new version, want 2:\n%s", n, buf.String())
	}
}

// TestInternalAllowCollectsAllAddressesOfAName: a name that resolves to several
// private addresses not on the allow list puts all of them in the offered line,
// not only the first.
func TestInternalAllowCollectsAllAddressesOfAName(t *testing.T) {
	useLoopbackPrivateRanges(t)
	sc := testScope(scope.Target{Host: "multi.test", Port: 443})
	resolver := denyResolver{"multi.test": {
		netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("127.0.0.2"),
	}}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var s sink
	if _, err := New(Options{Resolver: resolver, Logger: log}).Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	if !strings.Contains(text, "MEISCOPE_INTERNAL_ALLOW='127.0.0.1,127.0.0.2'") {
		t.Fatalf("the line does not hold both addresses of the name: %s", text)
	}
}

// TestDryRunSaysWouldBeRefused: a dry run says "would be refused" for a literal
// private address the allow list does not cover, and "would probe" for a listed
// or non-private address; it connects to nothing either way. The addresses are
// loopback (or a private range pointed at loopback), so a broken check never
// leaves the machine.
func TestDryRunSaysWouldBeRefused(t *testing.T) {
	useLoopbackPrivateRanges(t)
	// 127.0.0.5 is private and listed, so the allow list would let it through:
	// the deny list alone must refuse it, and a dry run that stopped asking the
	// deny list would wrongly say "would probe" for it.
	allow, err := probe.ParseInternalAllow("127.0.0.1,127.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	deny, err := probe.ParseDeny("127.0.0.5")
	if err != nil {
		t.Fatal(err)
	}
	sc := testScope(
		scope.Target{Host: "127.0.0.1", Port: 443},       // listed: would probe
		scope.Target{Host: "127.0.0.2", Port: 443},       // private, unlisted: refused
		scope.Target{Host: "::1", Port: 443},             // loopback, not private: would probe
		scope.Target{Host: "127.0.0.5", Port: 443},       // on the deny list: refused
		scope.Target{Host: "169.254.169.254", Port: 443}, // always refused: refused
	)
	sc.Policy.DryRun = true
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var s sink
	if _, err := New(Options{Logger: log, InternalAllow: allow, Deny: deny}).Run(context.Background(), sc, s.emit); err != nil {
		t.Fatal(err)
	}
	text := buf.String()
	if n := strings.Count(text, "dry run: would be refused"); n != 3 {
		t.Fatalf("%d 'would be refused' lines, want 3 (unlisted private, denied, always refused):\n%s", n, text)
	}
	if n := strings.Count(text, "dry run: would probe"); n != 2 {
		t.Fatalf("%d 'would probe' lines, want 2 (listed, non-private):\n%s", n, text)
	}
	for _, host := range []string{"127.0.0.2", "127.0.0.5", "169.254.169.254"} {
		if !strings.Contains(text, "host="+host) {
			t.Fatalf("the dry run does not name %s:\n%s", host, text)
		}
	}
	if !strings.Contains(text, "host=127.0.0.1") || !strings.Contains(text, "host=::1") {
		t.Fatalf("the dry run does not name the listed and non-private addresses:\n%s", text)
	}
}
