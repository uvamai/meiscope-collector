package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uvamai/meiscope-collector/internal/privateranges"
)

// useLoopbackPrivateRanges points the internal allow list's private ranges at
// loopback for the rest of the test, so a test can use a loopback address as a
// private one without dialling a real private network. It is restored at the
// end of the test.
func useLoopbackPrivateRanges(t *testing.T) {
	t.Helper()
	privateranges.SetForTest([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	t.Cleanup(func() { privateranges.SetForTest(nil) })
}

func TestParseInternalAllow(t *testing.T) {
	al, err := ParseInternalAllow("10.20.7.14,10.20.9.0/28,192.168.0.0/16,fd00::/8")
	if err != nil {
		t.Fatal(err)
	}
	if got := al.String(); got != "10.20.7.14/32,10.20.9.0/28,192.168.0.0/16,fd00::/8" {
		t.Fatalf("parsed %q", got)
	}
	// An IPv4-mapped entry is normalised to the IPv4 address it carries.
	al, err = ParseInternalAllow("::ffff:10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if got := al.String(); got != "10.1.2.3/32" {
		t.Fatalf("mapped entry parsed as %q", got)
	}
	// Empty or blank: no private address is scanned.
	for _, s := range []string{"", "   "} {
		if al, err := ParseInternalAllow(s); al != nil || err != nil {
			t.Errorf("ParseInternalAllow(%q) = %v, %v; want nil, nil", s, al, err)
		}
	}
	// An entry that is not a private address or a private block is an error,
	// never silently dropped: a name, a bad block, a zone, a public address, a
	// loopback block, a block wider than /8, and a block that reaches outside a
	// private range.
	for _, bad := range []string{
		"example.test", "10.0.0.0/33", "a b", "10.0.0.0/8,,10.1.0.0/8",
		"fe80::1%eth0", "*.example.test", "10.0.0.0/8,not-an-address",
		"8.8.8.8", "127.0.0.0/8", "10.0.0.0/7", "172.16.0.0/8", "fc00::/6",
	} {
		if _, err := ParseInternalAllow(bad); err == nil {
			t.Errorf("ParseInternalAllow(%q) accepted", bad)
		}
	}
}

// TestInternalAllowErrorHidesTheEntry: the text of an allow error names the
// entry number and what is wrong, never the entry itself, so the content of a
// bad entry never reaches a log, in either mode.
func TestInternalAllowErrorHidesTheEntry(t *testing.T) {
	_, err := ParseInternalAllow("10.0.0.0/8,zz-secret-host")
	if err == nil {
		t.Fatal("accepted a bad entry")
	}
	got := err.Error()
	if strings.Contains(got, "zz-secret-host") || !strings.Contains(got, "entry 2") {
		t.Fatalf("error %q names the entry itself, or not the entry number", got)
	}
	if noName := err.(*internalAllowError).NoName(); noName != got {
		t.Fatalf("NoName %q differs from Error %q", noName, got)
	}
}

// TestInternalAllowWrongPrefixErrorText: a prefix wider than the address can
// hold is reported with the exact text naming the entry and the reason, so a
// change to that text is caught.
func TestInternalAllowWrongPrefixErrorText(t *testing.T) {
	_, err := ParseInternalAllow("10.0.0.0/99")
	if err == nil {
		t.Fatal("accepted 10.0.0.0/99")
	}
	if want := "the internal allow line is not valid: entry 1 is not a CIDR block"; err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
}

// TestInternalAllowRefusesPrivateAddressBeforeDial: a name that resolves to a
// private address not on the allow list is refused before the wait for the rate
// and before any connection, with the new error. The rate hook (Pace) must not
// run for a refused address.
func TestInternalAllowRefusesPrivateAddressBeforeDial(t *testing.T) {
	useLoopbackPrivateRanges(t)
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)
	srv := startServer(t, tlsCfg(t, p, p.inter.Cert), nil)
	var paced atomic.Bool
	pr := New(Options{
		Roots:    p.roots,
		Now:      func() time.Time { return now },
		Resolver: fakeResolver{"app.example.test": {netip.MustParseAddr("127.0.0.2")}},
		Pace:     func(context.Context, netip.Addr) error { paced.Store(true); return nil },
	})
	if _, err := pr.Probe(context.Background(), Target{Host: "app.example.test", Port: srv.port(), SNI: "www.example.test"}); !errors.Is(err, ErrNotInternalAllowed) {
		t.Fatalf("err = %v, want ErrNotInternalAllowed", err)
	}
	if paced.Load() {
		t.Fatal("Pace ran for a refused private address; the allow check must come before the rate wait")
	}
	_ = srv.ln.Close()
	srv.wg.Wait()
	if srv.conns.Load() != 0 {
		t.Fatalf("%d connections to a private address not on the allow list", srv.conns.Load())
	}
}

// TestInternalAllowRecheckedAtConnect: the allow list is re-checked at the
// moment of connecting, not only after name resolution, so an address that
// leaves the list only inside Pace still makes zero connections.
func TestInternalAllowRecheckedAtConnect(t *testing.T) {
	useLoopbackPrivateRanges(t)
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)
	srv := startServer(t, tlsCfg(t, p, p.inter.Cert), nil)

	allow, err := ParseInternalAllow("127.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	pr := New(Options{
		Roots:         p.roots,
		Now:           func() time.Time { return now },
		Resolver:      fakeResolver{"app.example.test": {netip.MustParseAddr("127.0.0.2")}},
		InternalAllow: allow,
		// Pace runs after the first (resolution) check and before the dial: it
		// removes the address from the list too late for that check, so only
		// the guard at the moment of connecting can refuse it.
		Pace: func(_ context.Context, _ netip.Addr) error {
			allow.prefixes = nil
			return nil
		},
	})
	if _, err := pr.Probe(context.Background(), Target{Host: "app.example.test", Port: srv.port()}); !errors.Is(err, ErrNotInternalAllowed) {
		t.Fatalf("err = %v, want ErrNotInternalAllowed", err)
	}
	_ = srv.ln.Close()
	srv.wg.Wait()
	if srv.conns.Load() != 0 {
		t.Fatalf("%d connections to an address refused at dial time", srv.conns.Load())
	}
}

// TestInternalAllowCheckedAtDialGuard: the dial guard itself re-checks the
// allow list, so a dial straight to a private address is refused before any
// connection.
func TestInternalAllowCheckedAtDialGuard(t *testing.T) {
	p := New(Options{}) // no allow list: no private address is scanned
	priv := netip.MustParseAddr("10.1.2.3")
	if err := p.dialGuard(priv)(context.Background(), "tcp", "10.1.2.3:80", nil); !errors.Is(err, ErrNotInternalAllowed) {
		t.Fatalf("err = %v, want ErrNotInternalAllowed", err)
	}
}

// TestInternalAllowChecksEveryResolvedAddress: a name with several addresses
// is refused if any one of them is a private address not on the allow list, and
// none is scanned, whatever the order of the addresses.
func TestInternalAllowChecksEveryResolvedAddress(t *testing.T) {
	useLoopbackPrivateRanges(t)
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)
	srv := startServer(t, tlsCfg(t, p, p.inter.Cert), nil)
	for name, answers := range map[string][]netip.Addr{
		"second.test": {netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.2")},
		"first.test":  {netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("::1")},
	} {
		pr := New(Options{
			Roots:    p.roots,
			Now:      func() time.Time { return now },
			Resolver: fakeResolver{name: answers},
		})
		if _, err := pr.Probe(context.Background(), Target{Host: name, Port: srv.port()}); !errors.Is(err, ErrNotInternalAllowed) {
			t.Errorf("%s: err = %v, want ErrNotInternalAllowed", name, err)
		}
	}
	_ = srv.ln.Close()
	srv.wg.Wait()
	if srv.conns.Load() != 0 {
		t.Fatalf("%d connections to a name with a private address", srv.conns.Load())
	}
}

// TestInternalAllowAllows: a listed private address is allowed, an unlisted one
// is refused, and an address that is not private is not gated at all.
func TestInternalAllowAllows(t *testing.T) {
	al, err := ParseInternalAllow("10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"10.1.2.3", "172.16.0.1", "172.31.255.254", "192.168.1.1", "fd00::1"} {
		if !al.allows(netip.MustParseAddr(a)) {
			t.Errorf("%s not allowed", a)
		}
	}
	for _, a := range []string{"8.8.8.8", "127.0.0.1", "::1", "192.0.2.1", "2001:db8::1"} {
		if !al.allows(netip.MustParseAddr(a)) {
			t.Errorf("%s gated though it is not private", a)
		}
	}
	al, err = ParseInternalAllow("192.168.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"10.1.2.3", "172.16.0.1", "fd00::1"} {
		if al.allows(netip.MustParseAddr(a)) {
			t.Errorf("%s allowed though it is not on the list", a)
		}
	}
	// No list at all: no private address is scanned, and nothing else is
	// gated.
	var none *InternalAllow
	if none.allows(netip.MustParseAddr("10.1.2.3")) {
		t.Error("a nil allow list allowed a private address")
	}
	if !none.allows(netip.MustParseAddr("8.8.8.8")) {
		t.Error("a nil allow list gated a public address")
	}
}

// TestInternalAllowPrivateRangeEdges proves the exact boundary of every private
// range the allow list covers: the first and last address inside a range are
// private, and an address just outside each edge is not.
func TestInternalAllowPrivateRangeEdges(t *testing.T) {
	cases := []struct {
		name    string
		inside  []string
		outside []string
	}{
		{
			name:    "10.0.0.0/8",
			inside:  []string{"10.0.0.0", "10.255.255.255"},
			outside: []string{"9.255.255.255", "11.0.0.0"},
		},
		{
			name:    "172.16.0.0/12",
			inside:  []string{"172.16.0.0", "172.31.255.255"},
			outside: []string{"172.15.255.255", "172.32.0.0"},
		},
		{
			name:    "192.168.0.0/16",
			inside:  []string{"192.168.0.0", "192.168.255.255"},
			outside: []string{"192.167.255.255", "192.169.0.0"},
		},
		{
			name:    "fc00::/7",
			inside:  []string{"fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
			outside: []string{"fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, a := range tc.inside {
				if !isPrivateAddr(netip.MustParseAddr(a)) {
					t.Errorf("%s is inside %s but not judged private", a, tc.name)
				}
			}
			for _, a := range tc.outside {
				if isPrivateAddr(netip.MustParseAddr(a)) {
					t.Errorf("%s is outside %s but judged private", a, tc.name)
				}
			}
		})
	}
}

// TestInternalAllowJudgesEmbeddedForms: an IPv6 zone, an IPv4-mapped address
// and a NAT64 address are judged by the address they carry, so none of them can
// get around the allow list.
func TestInternalAllowJudgesEmbeddedForms(t *testing.T) {
	for _, a := range []string{"fd00::1%eth0", "::ffff:10.1.2.3", "64:ff9b::a01:203"} {
		if !isPrivateAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s not judged private", a)
		}
	}
	if isPrivateAddr(netip.MustParseAddr("64:ff9b::808:808")) {
		t.Error("NAT64 of a public address judged private")
	}
	// Through the refusal: a zoned or mapped private address is refused by the
	// allow list, and a NAT64 of a private address is refused as always-refused.
	p := New(Options{})
	for a, want := range map[string]error{
		"fd00::1%eth0":     ErrNotInternalAllowed,
		"::ffff:10.1.2.3":  ErrNotInternalAllowed,
		"64:ff9b::a01:203": ErrForbiddenTarget,
	} {
		if err := p.refused(netip.MustParseAddr(a)); !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", a, err, want)
		}
	}
}

// TestInternalAllowOrderOfRules: the deny list wins over the allow list, and
// the always-refused block wins over both, whatever an allow entry says.
func TestInternalAllowOrderOfRules(t *testing.T) {
	deny, err := ParseDeny("10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	// The deny list wins over the allow list. The address is on the deny list
	// and NOT on the allow list, so an allow check that ran first would refuse
	// it with the allow error instead.
	allow, err := ParseInternalAllow("10.1.2.4")
	if err != nil {
		t.Fatal(err)
	}
	p := New(Options{Deny: deny, InternalAllow: allow})
	if err := p.refused(netip.MustParseAddr("10.1.2.3")); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied (the deny list wins over the allow list)", err)
	}
	// A private address on neither list is refused by the allow list, so the
	// deny win above is not just "everything is denied".
	if err := p.refused(netip.MustParseAddr("10.1.2.5")); !errors.Is(err, ErrNotInternalAllowed) {
		t.Fatalf("err = %v, want ErrNotInternalAllowed (a private address on neither list)", err)
	}

	// fd00:ec2::254 is a private address and an always-refused one; an allow
	// entry for it is accepted but never lets it through.
	forbiddenAllow, err := ParseInternalAllow("fd00:ec2::254")
	if err != nil {
		t.Fatalf("a private always-refused address should parse: %v", err)
	}
	p2 := New(Options{InternalAllow: forbiddenAllow})
	if err := p2.refused(netip.MustParseAddr("fd00:ec2::254")); !errors.Is(err, ErrForbiddenTarget) {
		t.Fatalf("err = %v, want ErrForbiddenTarget (the always-refused block wins over the allow list)", err)
	}
}

// TestInternalAllowRefusalIsNotAnObservation: a refused private address never
// becomes an observation, whether it is refused before the dial or at the dial
// itself (wrapped in a connect PhaseError), and never a timeout observation.
func TestInternalAllowRefusalIsNotAnObservation(t *testing.T) {
	for _, err := range []error{
		ErrNotInternalAllowed,
		&PhaseError{Phase: PhaseConnect, Err: ErrNotInternalAllowed},
	} {
		if got := Outcome(err); got != "" {
			t.Fatalf("Outcome(%v) = %q, want no outcome", err, got)
		}
		if got := Outcome(err); got == OutcomeTimeout {
			t.Fatalf("Outcome(%v) = %q, a refusal became a timeout observation", err, got)
		}
	}
}

// TestInternalAllowCollectsEveryRefusedAddress: a name with several private
// addresses not on the allow list carries all of them in the refusal, so the
// runner can offer a line that lists every one, not only the first.
func TestInternalAllowCollectsEveryRefusedAddress(t *testing.T) {
	useLoopbackPrivateRanges(t)
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)
	srv := startServer(t, tlsCfg(t, p, p.inter.Cert), nil)
	pr := New(Options{
		Roots:    p.roots,
		Now:      func() time.Time { return now },
		Resolver: fakeResolver{"multi.test": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}},
	})
	_, err := pr.Probe(context.Background(), Target{Host: "multi.test", Port: srv.port()})
	var nae *NotInternalAllowedError
	if !errors.As(err, &nae) {
		t.Fatalf("err = %v, want NotInternalAllowedError", err)
	}
	if len(nae.Addrs) != 2 {
		t.Fatalf("carried %d addresses, want 2: %v", len(nae.Addrs), nae.Addrs)
	}
	_ = srv.ln.Close()
	srv.wg.Wait()
	if srv.conns.Load() != 0 {
		t.Fatalf("%d connections to a name with private addresses", srv.conns.Load())
	}
}

// TestInternalAllowRejectsZonedEntry: a private address written with an IPv6
// zone on the allow line is refused as a parse error (the zone is not
// supported), never judged by the address inside.
func TestInternalAllowRejectsZonedEntry(t *testing.T) {
	_, err := ParseInternalAllow("fd00::1%eth0")
	if err == nil {
		t.Fatal("accepted a zoned entry")
	}
	if !strings.Contains(err.Error(), "has an IPv6 zone") {
		t.Fatalf("error %q does not say the zone is not supported", err)
	}
}

// TestInternalAllowJudgesAListedAddressWithoutItsZone: a listed address that
// the lookup returns with a zone is judged by the address inside, so the zoned
// form of a listed address is allowed and the zoned form of an unlisted one is
// refused.
func TestInternalAllowJudgesAListedAddressWithoutItsZone(t *testing.T) {
	al, err := ParseInternalAllow("fd00::1")
	if err != nil {
		t.Fatal(err)
	}
	if !al.allows(netip.MustParseAddr("fd00::1%eth0")) {
		t.Error("the zoned form of a listed address is not allowed")
	}
	al2, err := ParseInternalAllow("fd00::2")
	if err != nil {
		t.Fatal(err)
	}
	if al2.allows(netip.MustParseAddr("fd00::1%eth0")) {
		t.Error("the zoned form of an unlisted address is allowed")
	}
}

// TestInternalAllowContactsAListedZonedAddress: a name that resolves to a zoned
// form of a listed loopback address is contacted, and the same name is refused
// with zero connections when the address is not listed.
func TestInternalAllowContactsAListedZonedAddress(t *testing.T) {
	privateranges.SetForTest([]netip.Prefix{netip.MustParsePrefix("::1/128")})
	t.Cleanup(func() { privateranges.SetForTest(nil) })
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)

	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	var conns atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port

	allow, err := ParseInternalAllow("::1")
	if err != nil {
		t.Fatal(err)
	}
	listed := New(Options{
		Roots:         p.roots,
		Now:           func() time.Time { return now },
		Resolver:      fakeResolver{"zoned.test": {netip.MustParseAddr("::1%lo0")}},
		InternalAllow: allow,
	})
	_, _ = listed.Probe(context.Background(), Target{Host: "zoned.test", Port: port})
	if conns.Load() != 1 {
		t.Fatalf("listed zoned address: %d connections, want 1", conns.Load())
	}

	unlisted := New(Options{
		Roots:    p.roots,
		Now:      func() time.Time { return now },
		Resolver: fakeResolver{"zoned.test": {netip.MustParseAddr("::1%lo0")}},
	})
	if _, err := unlisted.Probe(context.Background(), Target{Host: "zoned.test", Port: port}); !errors.Is(err, ErrNotInternalAllowed) {
		t.Fatalf("unlisted zoned address: err = %v, want ErrNotInternalAllowed", err)
	}
	if conns.Load() != 1 {
		t.Fatalf("unlisted zoned address: %d connections, want still 1 (the listed one only)", conns.Load())
	}
}

// TestInternalAllowWrongBlockContentNeverInTheError: the content of a wrong
// block never reaches the error text; only the entry number and a reason do.
func TestInternalAllowWrongBlockContentNeverInTheError(t *testing.T) {
	for _, bad := range []string{"10.0.0.0/7", "fc00::/6", "172.16.0.0/8"} {
		_, err := ParseInternalAllow("10.0.0.0/8," + bad)
		if err == nil {
			t.Fatalf("accepted %q", bad)
		}
		got := err.Error()
		if strings.Contains(got, bad) {
			t.Fatalf("error %q names the block %q", got, bad)
		}
		if !strings.Contains(got, "entry 2") {
			t.Fatalf("error %q does not name the entry number", got)
		}
		if noName := err.(*internalAllowError).NoName(); noName != got {
			t.Fatalf("NoName %q differs from Error %q", noName, got)
		}
	}
}
