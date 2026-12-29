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
)

func TestParseDeny(t *testing.T) {
	d, err := ParseDeny("10.20.7.14,10.20.9.0/28,2001:db8:5::/48")
	if err != nil {
		t.Fatal(err)
	}
	if got := d.String(); got != "10.20.7.14/32,10.20.9.0/28,2001:db8:5::/48" {
		t.Fatalf("parsed %q", got)
	}
	// An IPv4-mapped entry is normalised to the IPv4 address it carries.
	d, err = ParseDeny("::ffff:10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if got := d.String(); got != "10.1.2.3/32" {
		t.Fatalf("mapped entry parsed as %q", got)
	}
	// Empty or blank: no extra rule.
	for _, s := range []string{"", "   "} {
		if d, err := ParseDeny(s); d != nil || err != nil {
			t.Errorf("ParseDeny(%q) = %v, %v; want nil, nil", s, d, err)
		}
	}
	// A value that is not an address or a block is an error.
	for _, bad := range []string{
		"example.test", "10.0.0.0/33", "a b", "10.0.0.0/8,,10.1.0.0/8",
		"1.2.3.4-5", "[2001:db8::1]", "fe80::1%eth0", "*.example.test",
		"10.0.0.0/8,not-an-address",
	} {
		if _, err := ParseDeny(bad); err == nil {
			t.Errorf("ParseDeny(%q) accepted", bad)
		}
	}
}

// TestDenyErrorHidesTheEntry: the text of a deny error names the entry number
// and what is wrong, never the entry itself, so the content of a bad entry
// never reaches a log, in either mode.
func TestDenyErrorHidesTheEntry(t *testing.T) {
	for name, c := range map[string]struct {
		line, secret, want string
	}{
		"not an address or CIDR block": {"10.0.0.0/8,zz-secret-host", "zz-secret-host", "entry 2 is not an address or CIDR block"},
		"not a CIDR block":             {"zz-secret-host/24", "zz-secret-host", "entry 1 is not a CIDR block"},
		"an IPv6 zone":                 {"fe80::1%zz-secret-zone", "zz-secret-zone", "entry 1 has an IPv6 zone, which is not supported"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseDeny(c.line)
			if err == nil {
				t.Fatal("accepted a bad entry")
			}
			got := err.Error()
			if strings.Contains(got, c.secret) || !strings.Contains(got, c.want) {
				t.Fatalf("error %q names the entry itself, or not %q", got, c.want)
			}
			if noName := err.(*denyError).NoName(); noName != got {
				t.Fatalf("NoName %q differs from Error %q", noName, got)
			}
		})
	}
}

// TestDenyRefusesResolvedAddressBeforeDial: a name that resolves to an
// address on the deny list is refused before any connection, against the
// address that would be dialled.
func TestDenyRefusesResolvedAddressBeforeDial(t *testing.T) {
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)
	srv := startServer(t, tlsCfg(t, p, p.inter.Cert), nil)
	d, err := ParseDeny("127.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	pr := New(Options{
		Roots:    p.roots,
		Now:      func() time.Time { return now },
		Resolver: fakeResolver{"app.example.test": {netip.MustParseAddr("127.0.0.1")}},
		Deny:     d,
	})
	if _, err := pr.Probe(context.Background(), Target{Host: "app.example.test", Port: srv.port(), SNI: "www.example.test"}); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	// A literal address on the deny list is refused the same way.
	if _, err := pr.Probe(context.Background(), Target{Host: "127.0.0.1", Port: srv.port()}); !errors.Is(err, ErrDenied) {
		t.Fatalf("literal: err = %v, want ErrDenied", err)
	}
	_ = srv.ln.Close()
	srv.wg.Wait()
	if srv.conns.Load() != 0 {
		t.Fatalf("%d connections to a denied address", srv.conns.Load())
	}
}

// TestDenyCheckedAtDialGuard: the deny list is re-checked at connect time, so
// even a dial straight to a denied address is refused.
func TestDenyCheckedAtDialGuard(t *testing.T) {
	d, err := ParseDeny("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	p := New(Options{Deny: d})
	loop := netip.MustParseAddr("127.0.0.1")
	if err := p.dialGuard(loop)(context.Background(), "tcp", "127.0.0.1:80", nil); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
}

// TestDenyGuardRefusesARealDial: the guard is wired into the dialer itself, so
// a real dial to a denied address on loopback is refused before any connection.
func TestDenyGuardRefusesARealDial(t *testing.T) {
	d, err := ParseDeny("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	p := New(Options{Deny: d})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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
	dialer := net.Dialer{ControlContext: p.dialGuard(netip.MustParseAddr("127.0.0.1"))}
	if _, err := dialer.DialContext(context.Background(), "tcp", ln.Addr().String()); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	if conns.Load() != 0 {
		t.Fatalf("%d connections to a denied address", conns.Load())
	}
}

// TestProbeDenyGuardAtDial: the deny list is re-checked at the moment of
// connecting, not only after name resolution, so an address that lands on the
// deny list only after the first check still makes zero connections. This goes
// through Probe itself, not a hand-built dialer.
func TestProbeDenyGuardAtDial(t *testing.T) {
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)
	srv := startServer(t, tlsCfg(t, p, p.inter.Cert), nil)

	d, err := ParseDeny("10.0.0.0/8") // does not cover loopback at resolution time
	if err != nil {
		t.Fatal(err)
	}
	pr := New(Options{
		Roots:    p.roots,
		Now:      func() time.Time { return now },
		Resolver: fakeResolver{"denied.test": {netip.MustParseAddr("127.0.0.1")}},
		Deny:     d,
		// Pace runs after the first (resolution) check and before the dial: it
		// puts the address on the deny list too late for that check, so only
		// the guard at the moment of connecting can refuse it.
		Pace: func(_ context.Context, addr netip.Addr) error {
			d.prefixes = append(d.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
			return nil
		},
	})
	if _, err := pr.Probe(context.Background(), Target{Host: "denied.test", Port: srv.port()}); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	_ = srv.ln.Close()
	srv.wg.Wait()
	if srv.conns.Load() != 0 {
		t.Fatalf("%d connections to an address denied at dial time", srv.conns.Load())
	}
}

// TestDenyChecksEveryResolvedAddress: a name with several addresses is
// refused if any one of them is on the deny list, and none is contacted,
// whatever the order of the addresses.
func TestDenyChecksEveryResolvedAddress(t *testing.T) {
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)
	srv := startServer(t, tlsCfg(t, p, p.inter.Cert), nil)
	d, err := ParseDeny("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	for name, answers := range map[string][]netip.Addr{
		"denied-second.test": {netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("127.0.0.1")},
		"denied-first.test":  {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.1")},
	} {
		pr := New(Options{
			Roots:    p.roots,
			Now:      func() time.Time { return now },
			Resolver: fakeResolver{name: answers},
			Deny:     d,
		})
		if _, err := pr.Probe(context.Background(), Target{Host: name, Port: srv.port()}); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: err = %v, want ErrDenied", name, err)
		}
	}
	_ = srv.ln.Close()
	srv.wg.Wait()
	if srv.conns.Load() != 0 {
		t.Fatalf("%d connections to a name with a denied address", srv.conns.Load())
	}
}

// TestDenyWinsOverAllowList: a target the allow list admits is still refused
// when its address is on the deny list.
func TestDenyWinsOverAllowList(t *testing.T) {
	now := time.Now()
	p := newPKI(t, now, now.Add(-time.Hour), 90*24*time.Hour)
	srv := startServer(t, tlsCfg(t, p, p.inter.Cert), nil)
	d, err := ParseDeny("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := ParseAllow("example.test")
	if err != nil {
		t.Fatal(err)
	}
	pr := New(Options{
		Roots:    p.roots,
		Now:      func() time.Time { return now },
		Resolver: fakeResolver{"app.example.test": {netip.MustParseAddr("127.0.0.1")}},
		Deny:     d,
		Allow:    allow,
	})
	if _, err := pr.Probe(context.Background(), Target{Host: "app.example.test", Port: srv.port()}); !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied (deny wins over the allow list)", err)
	}
	_ = srv.ln.Close()
	srv.wg.Wait()
	if srv.conns.Load() != 0 {
		t.Fatalf("%d connections", srv.conns.Load())
	}
}

// TestClassifyAddrNewRefusedRanges: the reserved ranges are always refused,
// listed or behind a name.
func TestClassifyAddrNewRefusedRanges(t *testing.T) {
	for _, a := range []string{
		"192.0.0.1",       // 192.0.0.0/24
		"198.18.0.1",      // 198.18.0.0/15
		"198.19.255.254",  // 198.18.0.0/15
		"240.0.0.1",       // 240.0.0.0/4
		"255.255.255.0",   // 240.0.0.0/4
		"fec0::1",         // fec0::/10
		"2002:1234::1",    // 2002::/16
		"2001::1",         // 2001::/32 (Teredo)
		"64:ff9b:1::1",    // 64:ff9b:1::/48
		"::192.0.2.1",     // ::/96
		"64:ff9b::a00:1",  // NAT64 of 10.0.0.1 (private)
		"64:ff9b::c0a8:1", // NAT64 of 192.168.0.1 (private)
		"64:ff9b::ac10:1", // NAT64 of 172.16.0.1 (private)
	} {
		if _, forbidden := ClassifyAddr(netip.MustParseAddr(a)); !forbidden {
			t.Errorf("%s not refused", a)
		}
	}
	// A NAT64 address of a public address is still public, not refused.
	if c, forbidden := ClassifyAddr(netip.MustParseAddr("64:ff9b::808:808")); c != ClassPublic || forbidden {
		t.Errorf("64:ff9b::808:808: class %s forbidden %v, want public, false", c, forbidden)
	}
}

// TestDenyParsesMappedCIDRAsIPv4: a block written in the IPv4-mapped form
// (::ffff:a.b.c.d/n) is the IPv4 block it carries, so it matches the IPv4
// addresses it names instead of a mapped address an IPv4 address never is.
func TestDenyParsesMappedCIDRAsIPv4(t *testing.T) {
	d, err := ParseDeny("::ffff:10.1.2.0/120")
	if err != nil {
		t.Fatal(err)
	}
	if got := d.String(); got != "10.1.2.0/24" {
		t.Fatalf("parsed as %q", got)
	}
	for _, a := range []string{"10.1.2.3", "10.1.2.255"} {
		if !d.Contains(netip.MustParseAddr(a)) {
			t.Errorf("%s not denied by ::ffff:10.1.2.0/120", a)
		}
	}
	// The mapped form itself is judged by the IPv4 address it carries too.
	if !d.Contains(netip.MustParseAddr("::ffff:10.1.2.3")) {
		t.Error("::ffff:10.1.2.3 not denied")
	}
	if d.Contains(netip.MustParseAddr("10.1.3.1")) {
		t.Error("10.1.3.1 denied by a /24 block")
	}
}

// TestClassifyAddrSharedAddressSpaceEdges: 100.64.0.0/10 is always refused, at
// its first and last address, and the neighbours just outside it are not.
func TestClassifyAddrSharedAddressSpaceEdges(t *testing.T) {
	for _, a := range []string{
		"100.64.0.0",         // first of 100.64.0.0/10
		"100.127.255.255",    // last of 100.64.0.0/10
		"64:ff9b::6440:0",    // NAT64 of 100.64.0.0
		"64:ff9b::647f:ffff", // NAT64 of 100.127.255.255
	} {
		if _, forbidden := ClassifyAddr(netip.MustParseAddr(a)); !forbidden {
			t.Errorf("%s not refused", a)
		}
	}
	for _, a := range []string{"100.63.255.255", "100.128.0.0"} {
		if _, forbidden := ClassifyAddr(netip.MustParseAddr(a)); forbidden {
			t.Errorf("%s refused though it is outside 100.64.0.0/10", a)
		}
	}
}

// TestClassifyAddrReservedRangeEdges proves the exact boundary of every
// always-refused range that was added with the local deny list, plus the IPv6
// multicast and unspecified ranges: the first and last address inside a
// range are refused, and an address just outside each edge is not, unless
// another range covers it. Each range is its own subtest, so widening or
// narrowing any one of them fails a test.
func TestClassifyAddrReservedRangeEdges(t *testing.T) {
	cases := []struct {
		name    string
		inside  []string // first and last address in the range
		outside []string // addresses just outside the edges, covered by no other range
	}{
		{
			name:    "192.0.0.0/24 IETF protocol assignments",
			inside:  []string{"192.0.0.0", "192.0.0.255"},
			outside: []string{"191.255.255.255", "192.0.1.0"},
		},
		{
			name:    "198.18.0.0/15 benchmarking",
			inside:  []string{"198.18.0.0", "198.19.255.255"},
			outside: []string{"198.17.255.255", "198.20.0.0"},
		},
		{
			// 240.0.0.0, the first address after 224.0.0.0/4, is inside the
			// class E block below, so the first address not covered by another
			// refused block is 223.255.255.255 just before it.
			name:    "224.0.0.0/4 IPv4 multicast",
			inside:  []string{"224.0.0.0", "239.255.255.255"},
			outside: []string{"223.255.255.255"},
		},
		{
			// 255.255.255.255, the very last address, is the broadcast /32 on
			// its own; 239.255.255.255 is IPv4 multicast (224.0.0.0/4), and
			// nothing is above 255.255.255.254 in this range but those two.
			name:    "240.0.0.0/4 class E",
			inside:  []string{"240.0.0.0", "255.255.255.254"},
			outside: []string{"223.255.255.255"},
		},
		{
			// The neighbours just outside are febf:ffff:... (fe80::/10,
			// link-local) and ff00:: (ff00::/8, multicast), both refused, so
			// the outside address is the one just below that whole region.
			name:    "fec0::/10 site-local",
			inside:  []string{"fec0::", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
			outside: []string{"fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		},
		{
			name:    "2002::/16 6to4",
			inside:  []string{"2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
			outside: []string{"2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2003::"},
		},
		{
			name:    "2001::/32 Teredo",
			inside:  []string{"2001::", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff"},
			outside: []string{"2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:1::"},
		},
		{
			name:    "64:ff9b:1::/48 NAT64 local-use",
			inside:  []string{"64:ff9b:1::", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff"},
			outside: []string{"64:ff9b:0:ffff:ffff:ffff:ffff:ffff", "64:ff9b:2::"},
		},
		{
			// :: has no neighbour below; ::1:0:0 is the first address after
			// ::ffff:ffff.
			name:    "::/96 IPv4-compatible",
			inside:  []string{"::", "::ffff:ffff"},
			outside: []string{"::1:0:0"},
		},
		{
			// feff:ffff:..., the address just below, is site-local (fec0::/10),
			// and ffff:ffff:... has no neighbour above.
			name:   "ff00::/8 IPv6 multicast",
			inside: []string{"ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		},
		{
			// ::1, the only neighbour, is loopback: it is judged before the
			// forbidden block and is not refused.
			name:    "::/128 unspecified",
			inside:  []string{"::"},
			outside: []string{"::1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, a := range tc.inside {
				if _, forbidden := ClassifyAddr(netip.MustParseAddr(a)); !forbidden {
					t.Errorf("%s is inside %s but not refused", a, tc.name)
				}
			}
			for _, a := range tc.outside {
				if _, forbidden := ClassifyAddr(netip.MustParseAddr(a)); forbidden {
					t.Errorf("%s is outside %s but refused", a, tc.name)
				}
			}
		})
	}
}

// TestClassifyAddrNAT64Embedded: a NAT64 address is refused when its embedded
// IPv4 address is loopback or in an always-refused range, not only when it is
// private.
func TestClassifyAddrNAT64Embedded(t *testing.T) {
	for _, a := range []string{
		"64:ff9b::7f00:1",    // NAT64 of 127.0.0.1 (loopback)
		"64:ff9b::a9fe:a9fe", // NAT64 of 169.254.169.254 (link-local)
		"64:ff9b::6440:1",    // NAT64 of 100.64.0.1
	} {
		if _, forbidden := ClassifyAddr(netip.MustParseAddr(a)); !forbidden {
			t.Errorf("%s not refused", a)
		}
	}
}

// TestDenyChecksEmbeddedIPv4: IPv4-mapped and NAT64 forms are checked by the
// IPv4 address they carry, so they cannot get around an IPv4 deny entry.
func TestDenyChecksEmbeddedIPv4(t *testing.T) {
	d, err := ParseDeny("10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"::ffff:10.1.2.3", "64:ff9b::a01:203"} {
		if !d.Contains(netip.MustParseAddr(a)) {
			t.Errorf("%s not denied", a)
		}
	}
}

// TestDenyRefusesZonedAddresses: an IPv6 zone (a scoped address such as
// fe80::1%eth0 or ::1%lo0) must not get around a deny rule or the
// always-refused block. A zone is stripped before any classification or deny
// check, so the zoned form is judged by the address it carries.
func TestDenyRefusesZonedAddresses(t *testing.T) {
	if _, forbidden := ClassifyAddr(netip.MustParseAddr("fe80::1%eth0")); !forbidden {
		t.Error("zoned link-local not refused")
	}
	if _, forbidden := ClassifyAddr(netip.MustParseAddr("fd00:ec2::254%eth0")); !forbidden {
		t.Error("zoned cloud metadata address not refused")
	}
	if c, forbidden := ClassifyAddr(netip.MustParseAddr("::1%lo0")); c != ClassLoopback || forbidden {
		t.Errorf("zoned loopback: class %s forbidden %v, want loopback", c, forbidden)
	}
	d, err := ParseDeny("::1,2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"::1%lo0", "2001:db8::1%eth0"} {
		if !d.Contains(netip.MustParseAddr(a)) {
			t.Errorf("%s not denied", a)
		}
	}

	var dials atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	for name, c := range map[string]struct {
		deny    string
		resolve []netip.Addr
		host    string
		want    error
	}{
		"zoned loopback on deny list": {"::1", []netip.Addr{netip.MustParseAddr("::1%lo0")}, "loopback.test", ErrDenied},
		"zoned link-local":            {"", []netip.Addr{netip.MustParseAddr("fe80::1%eth0")}, "ll.test", ErrForbiddenTarget},
		"zoned cloud metadata":        {"", []netip.Addr{netip.MustParseAddr("fd00:ec2::254%eth0")}, "meta.test", ErrForbiddenTarget},
		"zoned address on deny list":  {"2001:db8::1", []netip.Addr{netip.MustParseAddr("2001:db8::1%eth0")}, "denied.test", ErrDenied},
	} {
		t.Run(name, func(t *testing.T) {
			d, err := ParseDeny(c.deny)
			if err != nil {
				t.Fatal(err)
			}
			pr := New(Options{Resolver: fakeResolver{c.host: c.resolve}, Deny: d})
			if _, err := pr.Probe(context.Background(), Target{Host: c.host, Port: port}); !errors.Is(err, c.want) {
				t.Errorf("err = %v, want %v", err, c.want)
			}
		})
	}
	if dials.Load() != 0 {
		t.Fatalf("%d connections to a zoned refused address", dials.Load())
	}
}

// TestDenyRefusalIsNotAnObservation: a denied address never becomes an
// observation, and a name resolving to one of the new refused ranges is
// refused before any connection.
func TestDenyRefusalIsNotAnObservation(t *testing.T) {
	if got := Outcome(ErrDenied); got != "" {
		t.Fatalf("Outcome(ErrDenied) = %q, want no outcome", got)
	}

	var dials atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = c.Close()
		}
	}()
	pr := New(Options{Resolver: fakeResolver{"v4compat.test": {netip.MustParseAddr("192.0.0.1")}}})
	if _, err := pr.Probe(context.Background(), Target{Host: "v4compat.test", Port: ln.Addr().(*net.TCPAddr).Port}); !errors.Is(err, ErrForbiddenTarget) {
		t.Fatalf("err = %v, want ErrForbiddenTarget", err)
	}
	if dials.Load() != 0 {
		t.Fatalf("%d connections to a refused range", dials.Load())
	}
}
